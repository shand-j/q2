"""Discover or launch the Kimi local REST server."""

from __future__ import annotations

import json
import subprocess
import time
import urllib.request
from pathlib import Path
from typing import Any


class ServerInfo:
    """Connection details for a running Kimi local server."""

    def __init__(self, host: str, port: int, token: str) -> None:
        """Initialize server connection info."""
        self.host = host
        self.port = port
        self.token = token
        self.base_url = f"http://{host}:{port}"


def _read_token(token_path: Path) -> str:
    """Read the static bearer token from disk."""
    return token_path.read_text(encoding="utf-8").strip()


def _instances_dir(kimi_dir: Path) -> Path:
    """Return the directory where Kimi writes server instance JSON files."""
    return kimi_dir / "server" / "instances"


def _discover_running_instance(kimi_dir: Path) -> ServerInfo | None:
    """Parse any server instance files to find a live server."""
    instances = _instances_dir(kimi_dir)
    if not instances.exists():
        return None
    for path in sorted(
        instances.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True
    ):
        if not path.is_file() or path.suffix != ".json":
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            continue
        pid = data.get("pid")
        port = data.get("port")
        host = data.get("host", "127.0.0.1")
        if pid is None or port is None:
            continue
        if not Path(f"/proc/{pid}").exists():
            continue
        return ServerInfo(host, port, _read_token(kimi_dir / "server.token"))
    return None


def _probe_server(info: ServerInfo) -> bool:
    """Return True if the server responds to a sessions list request."""
    url = f"{info.base_url}/api/v1/sessions"
    request = urllib.request.Request(
        url,
        headers={"Authorization": f"Bearer {info.token}"},
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return int(response.status) == 200
    except (OSError, urllib.error.URLError):
        return False


def _start_server(kimi_dir: Path, port: int = 7789) -> subprocess.Popen[str]:
    """Launch ``kimi web`` bound to a fixed local port."""
    binary = kimi_dir / "bin" / "kimi"
    return subprocess.Popen(
        [str(binary), "web", "--port", str(port), "--no-open"],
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


def list_sessions(info: ServerInfo) -> list[dict[str, Any]]:
    """Return sessions from the Kimi local REST API."""
    url = f"{info.base_url}/api/v1/sessions"
    request = urllib.request.Request(
        url,
        headers={"Authorization": f"Bearer {info.token}"},
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        data = json.loads(response.read().decode("utf-8"))
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        if "data" in data and isinstance(data["data"], dict):
            items = data["data"].get("items", [])
            if isinstance(items, list):
                return items
        sessions = data.get("sessions", [])
        if isinstance(sessions, list):
            return sessions
    return []
