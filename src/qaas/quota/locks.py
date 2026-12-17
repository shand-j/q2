"""Inspection of Kimi single-writer session locks and live process identity.

Trust boundary: session locks are written by same-UID Kimi processes. Process
identity combines exact ``kimi``/``kimi-code`` executable/script basenames,
rejection of non-JS interpreter executables and inline-eval flags, hostname,
boot/start-time bounds, and optional workspace cwd verification. A hostile
same-UID process able to ptrace or rewrite another process's memory is outside
this boundary.
"""

from __future__ import annotations

import json
import math
import os
import socket
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

_CLOCK_TOLERANCE_MS = 5_000
_KIMI_EXECUTABLE_NAMES: Final[frozenset[str]] = frozenset({"kimi", "kimi-code"})
_SCRIPT_RUNTIMES: Final[frozenset[str]] = frozenset(
    {"node", "nodejs", "bun", "deno", "python", "python3"}
)
_KIMI_PACKAGE_ENTRYPOINTS: Final[frozenset[str]] = frozenset(
    {"main.mjs", "main.js", "cli.js", "index.js"}
)
_NON_KIMI_INTERPRETER_PREFIXES: Final[tuple[str, ...]] = (
    "python",
    "perl",
    "ruby",
    "php",
    "lua",
    "bash",
    "sh",
    "zsh",
    "fish",
    "dash",
)
_INLINE_EVAL_FLAGS: Final[frozenset[str]] = frozenset(
    {"-", "-c", "-e", "-m", "-p", "-r", "--eval", "--print", "--require"}
)


@dataclass(frozen=True)
class SessionLock:
    """Parsed single-writer lock record for a Kimi session."""

    session_id: str
    pid: int
    token: str | None
    hostname: str
    started_at_ms: float | None
    client_identity: str | None


def session_lock_path(kimi_dir: Path, session_id: str) -> Path:
    """Return the lock file path for a session ID."""
    safe_id = Path(session_id).name
    return kimi_dir / "locks" / "sessions" / f"{safe_id}.lock"


def read_session_lock(kimi_dir: Path, session_id: str) -> SessionLock | None:
    """Read a session lock file without following malformed data."""
    path = session_lock_path(kimi_dir, session_id)
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError:
        return None
    try:
        data: Any = json.loads(raw)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    pid = data.get("pid")
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return None
    started = data.get("startedAt")
    started_ms = (
        float(started)
        if isinstance(started, (int, float)) and not isinstance(started, bool)
        else None
    )
    token = data.get("token")
    hostname = data.get("hostname")
    identity = data.get("clientIdentity")
    return SessionLock(
        session_id=session_id,
        pid=pid,
        token=token if isinstance(token, str) else None,
        hostname=hostname if isinstance(hostname, str) else "",
        started_at_ms=started_ms,
        client_identity=identity if isinstance(identity, str) else None,
    )


def _boot_time_ms() -> float | None:
    """Return system boot time in epoch milliseconds from ``/proc/stat``."""
    try:
        with Path("/proc/stat").open("r", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("btime "):
                    return float(line.split()[1]) * 1000.0
    except (OSError, ValueError, IndexError):
        return None
    return None


def _proc_start_time_ms(pid: int) -> tuple[str, float | None]:
    """Return ``(state, process_start_epoch_ms)`` from ``/proc/<pid>/stat``."""
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        rparen = stat.rfind(")")
        if rparen == -1:
            return "", None
        fields = stat[rparen + 2 :].split()
        state = fields[0]
        start_ticks = float(fields[19])
        hz = float(os.sysconf("SC_CLK_TCK"))
        boot_ms = _boot_time_ms()
        start_ms = (boot_ms + (start_ticks / hz) * 1000.0) if boot_ms else None
        return state, start_ms
    except (OSError, ValueError, IndexError):
        return "", None


def _read_cmdline(pid: int) -> list[str]:
    """Read NUL-separated argv from ``/proc/<pid>/cmdline``."""
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return []
    return [part.decode("utf-8", errors="replace") for part in raw.split(b"\0") if part]


def _read_exe_name(pid: int) -> str:
    """Return the lowercased basename of ``/proc/<pid>/exe``, or ``""``."""
    try:
        return Path(f"/proc/{pid}/exe").readlink().name.lower()
    except OSError:
        return ""


def _is_kimi_argv(argv: list[str], exe_name: str = "") -> bool:
    """Return True when argv names a Kimi executable or package entrypoint."""
    if not argv:
        return False
    if len(argv) > 1 and argv[1] in _INLINE_EVAL_FLAGS:
        return False
    if exe_name.startswith(_NON_KIMI_INTERPRETER_PREFIXES):
        return False
    exe_arg = Path(argv[0]).name.lower()
    if exe_arg in _KIMI_EXECUTABLE_NAMES:
        return True
    if exe_arg not in _SCRIPT_RUNTIMES or len(argv) < 2:
        return False
    script = argv[1]
    if not script or script.startswith("-"):
        return False
    script_path = Path(script)
    if script_path.name.lower() in _KIMI_EXECUTABLE_NAMES:
        return True
    parts = tuple(part.lower() for part in script_path.parts)
    return (
        "@moonshot-ai" in parts
        and "kimi-code" in parts
        and script_path.name.lower() in _KIMI_PACKAGE_ENTRYPOINTS
    )


def is_kimi_process(pid: int) -> bool:
    """Return True when ``pid`` is a live (non-zombie) Kimi CLI/server process."""
    if pid <= 0:
        return False
    state, _ = _proc_start_time_ms(pid)
    if state in ("", "Z", "X"):
        return False
    return _is_kimi_argv(_read_cmdline(pid), _read_exe_name(pid))


def is_lock_holder_alive(
    lock: SessionLock,
    workspace_root: str | None = None,
) -> bool:
    """Verify the lock holder PID is still the same live Kimi process.

    Guards against PID reuse by checking hostname, boot time, process start
    time (from ``/proc/<pid>/stat``), zombie state, and ``kimi`` cmdline
    identity, plus an optional workspace cwd match.
    """
    hostname = socket.gethostname()
    if lock.hostname and lock.hostname != hostname:
        return False
    if not is_kimi_process(lock.pid):
        return False
    if lock.started_at_ms is None:
        return False
    if not math.isfinite(lock.started_at_ms) or lock.started_at_ms <= 0:
        return False
    now_ms = time.time() * 1000.0
    if lock.started_at_ms > now_ms + _CLOCK_TOLERANCE_MS:
        return False
    boot_ms = _boot_time_ms()
    if boot_ms is None:
        return False
    if lock.started_at_ms < boot_ms - _CLOCK_TOLERANCE_MS:
        return False
    _, proc_start_ms = _proc_start_time_ms(lock.pid)
    if proc_start_ms is None or not math.isfinite(proc_start_ms):
        return False
    if proc_start_ms > lock.started_at_ms + _CLOCK_TOLERANCE_MS:
        return False
    if workspace_root:
        try:
            cwd = Path(f"/proc/{lock.pid}/cwd").readlink()
        except OSError:
            return False
        if os.path.realpath(cwd) != os.path.realpath(workspace_root):
            return False
    return True


def get_live_lock_holder(
    kimi_dir: Path,
    session_id: str,
    workspace_root: str | None = None,
) -> SessionLock | None:
    """Return the lock record only if a verified live Kimi process holds it."""
    lock = read_session_lock(kimi_dir, session_id)
    if lock is None:
        return None
    if not is_lock_holder_alive(lock, workspace_root):
        return None
    return lock
