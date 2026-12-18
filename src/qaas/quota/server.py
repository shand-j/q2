"""Discover or launch the Kimi local REST server and call its verified API."""

from __future__ import annotations

import json
import math
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Final

from qaas.contracts.redaction import redact_text
from qaas.quota.locks import is_kimi_process
from qaas.quota.models import QuotaType, QuotaWindowUsage

_LOOPBACK_HOSTS: Final[frozenset[str]] = frozenset({"127.0.0.1", "localhost", "::1"})
SESSION_OCCUPIED_CODE: Final[int] = 40931
GOAL_NOT_FOUND_CODE: Final[int] = 40914
GOAL_NOT_RESUMABLE_CODE: Final[int] = 40916
TURN_NOT_CONTINUABLE_CODE: Final[int] = 40940


class KimiServerError(RuntimeError):
    """Raised when the local Kimi server cannot be reached or read safely."""


class KimiApiError(KimiServerError):
    """Raised when the Kimi REST envelope reports a non-zero error code."""

    def __init__(
        self,
        code: int,
        message: str,
        http_status: int | None = None,
    ) -> None:
        """Initialize an API error with the provider code and safe message."""
        super().__init__(f"Kimi API error {code}: {message}")
        self.code = code
        self.http_status = http_status


class ServerInfo:
    """Connection details for a running Kimi local server on loopback."""

    def __init__(self, host: str, port: int, token: str) -> None:
        """Initialize server connection info, rejecting non-loopback hosts."""
        if host not in _LOOPBACK_HOSTS:
            msg = f"Refusing non-loopback Kimi server host: {host!r}"
            raise ValueError(msg)
        if (
            not isinstance(port, int)
            or isinstance(port, bool)
            or not (1 <= port <= 65535)
        ):
            msg = f"Invalid Kimi server port: {port!r}"
            raise ValueError(msg)
        self.host = "127.0.0.1"
        self.port = port
        self.token = token
        self.base_url = f"http://127.0.0.1:{port}"


def _read_token(token_path: Path) -> str:
    """Read the static bearer token from disk."""
    return token_path.read_text(encoding="utf-8").strip()


def _instances_dir(kimi_dir: Path) -> Path:
    """Return the directory where Kimi writes server instance JSON files."""
    return kimi_dir / "server" / "instances"


def _discover_running_instance(kimi_dir: Path) -> ServerInfo | None:
    """Parse server instance files and return a verified live loopback server."""
    instances = _instances_dir(kimi_dir)
    if not instances.exists():
        return None
    try:
        entries = sorted(
            instances.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True
        )
    except OSError:
        return None
    token_path = kimi_dir / "server.token"
    for path in entries:
        if not path.is_file() or path.suffix != ".json":
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError, UnicodeDecodeError):
            continue
        if not isinstance(data, dict):
            continue
        pid = data.get("pid")
        port = data.get("port")
        host = data.get("host", "127.0.0.1")
        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
            continue
        if not isinstance(port, int) or isinstance(port, bool):
            continue
        if not isinstance(host, str) or host not in _LOOPBACK_HOSTS:
            continue
        if not is_kimi_process(pid):
            continue
        try:
            token = _read_token(token_path)
            info = ServerInfo(host, port, token)
        except (OSError, ValueError, TypeError):
            continue
        return info
    return None


def _probe_server(info: ServerInfo) -> bool:
    """Return True if the server responds to a sessions list request."""
    try:
        list_sessions(info, timeout=5.0)
    except KimiServerError:
        return False
    return True


def _start_server(kimi_dir: Path, port: int = 7789) -> subprocess.Popen[str]:
    """Launch ``kimi web`` bound to a fixed loopback port."""
    binary = kimi_dir / "bin" / "kimi"
    return subprocess.Popen(
        [str(binary), "web", "--host", "127.0.0.1", "--port", str(port), "--no-open"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        text=True,
        start_new_session=True,
    )


def get_server(
    kimi_dir: Path,
    port: int = 7789,
    start: bool = False,
    timeout_seconds: float = 10.0,
) -> ServerInfo:
    """Discover or start a usable Kimi local server.

    Args:
        kimi_dir: The Kimi configuration directory (``~/.kimi-code``).
        port: Preferred port when starting a new server.
        start: If True and no running server is found, start one.
        timeout_seconds: Maximum time to wait for a started server.

    Returns:
        ``ServerInfo`` for a responding Kimi local server.

    Raises:
        RuntimeError: If no usable server can be found or started.
    """
    token_path = kimi_dir / "server.token"
    if not token_path.exists():
        msg = f"Kimi server token not found at {token_path}"
        raise RuntimeError(msg)
    token = _read_token(token_path)

    existing = _discover_running_instance(kimi_dir)
    if existing is not None and _probe_server(existing):
        return existing

    if not start:
        msg = "No running Kimi server found and start=False"
        raise RuntimeError(msg)

    process = _start_server(kimi_dir, port)
    info = ServerInfo("127.0.0.1", port, token)
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        if process.poll() is not None:
            break
        if _probe_server(info):
            return info
        time.sleep(0.5)

    process.terminate()
    msg = f"Kimi local server failed to become ready on port {port}"
    raise RuntimeError(msg)


def _extract_error_envelope(raw: bytes, fallback: str) -> tuple[int, str]:
    """Extract ``(code, redacted_message)`` from an error response body."""
    try:
        payload = json.loads(raw.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return -1, fallback
    if isinstance(payload, dict):
        err_code = payload.get("code")
        err_msg = payload.get("msg")
        if isinstance(err_code, int) and isinstance(err_msg, str):
            return err_code, err_msg
    return -1, fallback


def _request_json(
    info: ServerInfo,
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
    timeout: float = 10.0,
) -> Any:
    """Perform a loopback JSON request and unwrap Kimi's response envelope.

    Raises:
        KimiApiError: If the server returns a non-zero application code.
        KimiServerError: On connection, timeout, HTTP, or JSON decoding errors.
    """
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Authorization": f"Bearer {info.token}"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(
        f"{info.base_url}{path}",
        data=data,
        headers=headers,
        method=method,
    )
    extra = (info.token,) if info.token else ()
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read()
    except urllib.error.HTTPError as exc:
        try:
            raw_error = exc.read()
        except OSError:
            raw_error = b""
        code, msg = _extract_error_envelope(raw_error, str(exc.reason))
        safe_msg = redact_text(msg, extra)
        if code != -1:
            raise KimiApiError(code, safe_msg, http_status=exc.code) from exc
        raise KimiServerError(
            redact_text(f"HTTP {exc.code} from Kimi server: {safe_msg}", extra)
        ) from exc
    except urllib.error.URLError as exc:
        raise KimiServerError(
            redact_text(f"Kimi server unreachable: {exc.reason}", extra)
        ) from exc
    except TimeoutError as exc:
        raise KimiServerError("Kimi server request timed out") from exc
    except OSError as exc:
        raise KimiServerError(
            redact_text(f"Kimi server connection error: {exc}", extra)
        ) from exc

    try:
        payload = json.loads(raw.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise KimiServerError("Invalid JSON from Kimi server") from exc

    if isinstance(payload, dict) and "code" in payload:
        env_code = payload.get("code")
        if env_code != 0:
            env_msg = payload.get("msg")
            safe_msg = redact_text(
                env_msg if isinstance(env_msg, str) else "unknown error", extra
            )
            raise KimiApiError(
                env_code if isinstance(env_code, int) else -1,
                safe_msg,
                http_status=200,
            )
        return payload.get("data")
    return payload


def list_sessions(info: ServerInfo, timeout: float = 10.0) -> list[dict[str, Any]]:
    """Return sessions from ``GET /api/v1/sessions``.

    Raises:
        KimiServerError: If the request fails or returns an error envelope.
    """
    data = _request_json(info, "GET", "/api/v1/sessions", timeout=timeout)
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    if isinstance(data, dict):
        items = data.get("items")
        if isinstance(items, list):
            return [item for item in items if isinstance(item, dict)]
        sessions = data.get("sessions")
        if isinstance(sessions, list):
            return [item for item in sessions if isinstance(item, dict)]
    return []


def get_session(
    info: ServerInfo, session_id: str, timeout: float = 10.0
) -> dict[str, Any]:
    """Return a single session from ``GET /api/v1/sessions/{session_id}``."""
    data = _request_json(info, "GET", f"/api/v1/sessions/{session_id}", timeout=timeout)
    return data if isinstance(data, dict) else {}


def list_interactions(
    info: ServerInfo, session_id: str, timeout: float = 10.0
) -> list[dict[str, Any]]:
    """Return pending approval/question interactions for a session."""
    data = _request_json(
        info, "GET", f"/api/v1/sessions/{session_id}/interactions", timeout=timeout
    )
    if isinstance(data, dict) and isinstance(data.get("items"), list):
        return [item for item in data["items"] if isinstance(item, dict)]
    return []


def resume_session_goal(
    info: ServerInfo, session_id: str, timeout: float = 15.0
) -> dict[str, Any]:
    """Resume a paused/blocked goal via ``POST /api/v1/sessions/{id}/profile``.

    Kimi 2.10.0 maps ``agent_config.goal_control == "resume"`` to
    ``goal.resumeGoal({continueIfPaused: true, continueIfBlocked: true})``,
    which is the supported local-server equivalent of ``/goal resume``.
    """
    data = _request_json(
        info,
        "POST",
        f"/api/v1/sessions/{session_id}/profile",
        body={"agent_config": {"goal_control": "resume"}},
        timeout=timeout,
    )
    return data if isinstance(data, dict) else {}


def parse_oauth_usage(payload: Any) -> list[QuotaWindowUsage]:
    """Parse ``GET /api/v1/oauth/usage`` data into separate quota windows."""
    if not isinstance(payload, dict):
        return []
    quota = payload.get("quota")
    usages = quota.get("usages") if isinstance(quota, dict) else None
    if not isinstance(usages, dict):
        return []

    window_types: tuple[tuple[str, QuotaType], ...] = (
        ("limit5h", QuotaType.FIVE_HOUR),
        ("monthTotal", QuotaType.MONTHLY),
        ("monthCode", QuotaType.MONTHLY),
        ("weekTotal", QuotaType.WEEKLY),
        ("weekCode", QuotaType.WEEKLY),
    )
    windows: list[QuotaWindowUsage] = []
    for key, quota_type in window_types:
        entry = usages.get(key)
        if not isinstance(entry, dict):
            continue
        ratio = entry.get("usedRatio")
        if not isinstance(ratio, (int, float)) or isinstance(ratio, bool):
            continue
        if not math.isfinite(ratio) or ratio < 0.0:
            continue
        reset_at = entry.get("resetAt")
        windows.append(
            QuotaWindowUsage(
                quota_type=quota_type,
                used_ratio=float(ratio),
                reset_at=reset_at if isinstance(reset_at, str) else None,
                source_key=key,
            )
        )
    return windows


def get_oauth_usage(info: ServerInfo, timeout: float = 10.0) -> list[QuotaWindowUsage]:
    """Fetch and parse ``GET /api/v1/oauth/usage`` quota windows.

    Raises ``KimiServerError`` when the response contains no valid known
    quota windows (e.g. an empty/malformed HTTP-200 payload), because every
    healthy response reports at least one window even at zero usage.
    """
    data = _request_json(info, "GET", "/api/v1/oauth/usage", timeout=timeout)
    windows = parse_oauth_usage(data)
    if not windows:
        raise KimiServerError("Kimi server returned no valid quota usage windows")
    return windows
