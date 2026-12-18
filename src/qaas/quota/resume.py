"""Execute verified resume commands for quota-paused Kimi sessions."""

from __future__ import annotations

import contextlib
import errno
import fcntl
import json
import logging
import os
import pty
import re
import selectors
import signal
import struct
import subprocess
import termios
import threading
import time
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

from qaas.quota.locks import get_live_lock_holder
from qaas.quota.models import SessionState
from qaas.quota.monitor import inspect_wire_jsonl
from qaas.quota.notifier import redact_secret_text
from qaas.quota.server import (
    GOAL_NOT_FOUND_CODE,
    GOAL_NOT_RESUMABLE_CODE,
    SESSION_OCCUPIED_CODE,
    KimiApiError,
    KimiServerError,
    ServerInfo,
    resume_session_goal,
)
from qaas.quota.workspaces import is_forbidden_workspace, is_workspace_allowed

_READY_PATTERN: Final[re.Pattern[str]] = re.compile(
    "(?:\u276f|\u256d|\u2570|/goal|Kimi|kimi|READY|\\$\\s*$|>\\s*$)"
)
_DIALOG_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"(?:in use by another|SESSION_OCCUPIED|session\.occupied|"
    r"take over|takeover|press .* to (?:take over|continue))",
    re.IGNORECASE,
)
_MAX_CAPTURE_BYTES: Final[int] = 65_536

logger = logging.getLogger(__name__)


class ResumeError(Exception):
    """Raised when a resume command cannot be executed."""


def _wire_path(session_base_dir: Path, session: SessionState) -> Path:
    """Return the main-agent ``wire.jsonl`` path for a session."""
    return (
        session_base_dir
        / session.workspace_id
        / session.session_id
        / "agents"
        / "main"
        / "wire.jsonl"
    )


def _read_wire_since(path: Path, offset: int) -> tuple[list[dict[str, Any]], int]:
    """Read complete JSONL records appended after ``offset``."""
    try:
        size = path.stat().st_size
        if size < offset:
            offset = 0
        if size == offset:
            return [], offset
        with path.open("rb") as handle:
            handle.seek(offset)
            chunk = handle.read()
    except OSError:
        return [], offset
    last_newline = chunk.rfind(b"\n")
    if last_newline == -1:
        return [], offset
    complete = chunk[:last_newline]
    records: list[dict[str, Any]] = []
    for line in complete.splitlines():
        try:
            record = json.loads(line.decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            continue
        if isinstance(record, dict):
            records.append(record)
    return records, offset + last_newline + 1


def _is_recovery_record(record: dict[str, Any]) -> bool:
    """Return True if a wire record proves the goal resumed or advanced."""
    rec_type = record.get("type")
    event = record.get("event")
    if (
        rec_type == "context.append_loop_event"
        and isinstance(event, dict)
        and event.get("type") in ("goal.update", "turn.started", "turn.prompt")
    ):
        record = event
        rec_type = record.get("type")
    if rec_type == "goal.update":
        status = record.get("status")
        return status in ("active", "complete") or (
            status is None and ("turnsUsed" in record or "tokensUsed" in record)
        )
    if rec_type in ("turn.started", "turn.prompt", "prompt.completed"):
        return True
    if rec_type == "turn.ended":
        return record.get("reason") == "completed"
    return False


def _is_turn_settled_record(record: dict[str, Any]) -> bool:
    """Return True when an active continuation turn reached a safe boundary."""
    rec_type = record.get("type")
    if rec_type in ("turn.ended", "prompt.completed"):
        return True
    return rec_type == "goal.update" and record.get("status") in (
        "complete",
        "paused",
        "blocked",
    )


class ResumeExecutor:
    """Resume quota-paused goals via the Kimi server API or a guarded PTY.

    The local server API (``POST /api/v1/sessions/{id}/profile`` with
    ``agent_config.goal_control="resume"``) is preferred because the detached
    server owns the continuation turn durably. The PTY fallback spawns Kimi
    directly in ``session.workspace_root``, drains output continuously, waits
    for TUI readiness, sends only ``/goal resume``, verifies recovery in
    ``wire.jsonl``, never closes the PTY master mid-turn, and kills the whole
    process group only when recovery was never verified or after a settled
    turn ignored ``/exit``.

    The PTY loop runs in two phases. The startup phase (spawn, readiness,
    ``/goal resume``, recovery verification) is bounded by ``timeout_seconds``
    and ``verify_timeout_seconds``; on expiry the never-verified child is
    terminated. Once ``wire.jsonl`` confirms ``goal.update status="active"``
    or a continuation turn, recovery is durably recorded and the executor
    never sends SIGTERM to the healthy TUI: it waits (up to
    ``turn_settle_timeout_seconds``) for the turn to settle, sends ``/exit``
    only after streaming settles, and gives the TUI ``exit_grace_seconds`` to
    exit before terminating the now-idle process group. If the turn is still
    active when the settle budget expires, the verified TUI is left running
    (it holds its own single-writer session lock, keeping its PTY master open
    so it never receives SIGHUP) and the result reports ``left_running`` with
    ``verified`` success; a background daemon thread keeps draining the PTY
    master (so heavy output never blocks the turn), reaps the child on
    natural exit, and closes the master.
    """

    def __init__(
        self,
        kimi_binary: Path,
        *,
        kimi_dir: Path | None = None,
        session_base_dir: Path | None = None,
        timeout_seconds: float = 30.0,
        verify_timeout_seconds: float = 15.0,
        turn_settle_timeout_seconds: float = 300.0,
        exit_grace_seconds: float = 5.0,
        poll_interval_seconds: float = 0.05,
        allow_pty_fallback: bool = True,
        extra_secrets: tuple[str, ...] = (),
        allowed_workspace_roots: Iterable[str] | None = None,
    ) -> None:
        """Initialize the executor with binary and session storage paths."""
        self.kimi_binary = kimi_binary
        self.kimi_dir = kimi_dir or kimi_binary.parent.parent
        self.session_base_dir = session_base_dir or self.kimi_dir / "sessions"
        self.timeout_seconds = timeout_seconds
        self.verify_timeout_seconds = verify_timeout_seconds
        self.turn_settle_timeout_seconds = turn_settle_timeout_seconds
        self.exit_grace_seconds = exit_grace_seconds
        self.poll_interval_seconds = poll_interval_seconds
        self.allow_pty_fallback = allow_pty_fallback
        self.extra_secrets = extra_secrets
        self.allowed_workspace_roots = (
            tuple(allowed_workspace_roots)
            if allowed_workspace_roots is not None
            else None
        )

    def _build_command(self, session_id: str) -> list[str]:
        """Return the resume command for a session."""
        return [str(self.kimi_binary), "-S", session_id]

    def _redact(self, text: str, server: ServerInfo | None = None) -> str:
        """Redact credentials (including the live server token) from text."""
        extra = list(self.extra_secrets)
        if server is not None and server.token:
            extra.append(server.token)
        return redact_secret_text(text, extra)

    def run(
        self,
        session: SessionState | str,
        server: ServerInfo | None = None,
        workspace_root: str | None = None,
    ) -> dict[str, Any]:
        """Resume a quota-paused session and verify recovery in ``wire.jsonl``.

        Args:
            session: Target ``SessionState`` (or session ID string for
                backward compatibility, paired with ``workspace_root``).
            server: Optional discovered Kimi local server for API resume.
            workspace_root: Workspace root when ``session`` is a string ID.

        Returns:
            A redacted result dictionary. ``verified`` is True only when
            ``wire.jsonl`` confirms ``goal.update status="active"`` or a new
            continuation turn; ``returncode`` is 0 only on verified success.
        """
        if isinstance(session, str):
            root = workspace_root or str(Path.cwd())
            workspace_id = Path(root).name
            session = SessionState(
                session_id=session,
                workspace_id=workspace_id,
                workspace_root=root,
            )
        return self._run_session(session, server)

    def _run_session(
        self, session: SessionState, server: ServerInfo | None
    ) -> dict[str, Any]:
        """Execute pre-flight checks and dispatch to API or PTY resume."""
        root = Path(session.workspace_root)
        if is_forbidden_workspace(session.workspace_root):
            return {
                "session_id": session.session_id,
                "returncode": -1,
                "verified": False,
                "skipped": True,
                "retryable": False,
                "reason": "forbidden legacy workspace",
            }
        if not is_workspace_allowed(
            session.workspace_root, self.allowed_workspace_roots
        ):
            return {
                "session_id": session.session_id,
                "returncode": -1,
                "verified": False,
                "skipped": True,
                "retryable": False,
                "reason": "workspace not in allowlist",
            }
        if not root.is_dir():
            return {
                "session_id": session.session_id,
                "returncode": -1,
                "verified": False,
                "retryable": False,
                "error": f"workspace root does not exist: {root}",
            }

        wire = _wire_path(self.session_base_dir, session)
        snapshot = inspect_wire_jsonl(wire)
        if snapshot.status in ("complete", "cleared", "none"):
            return {
                "session_id": session.session_id,
                "returncode": -1,
                "verified": False,
                "skipped": True,
                "retryable": False,
                "reason": f"goal state is {snapshot.status}",
            }

        holder = get_live_lock_holder(self.kimi_dir, session.session_id)
        if holder is not None:
            return {
                "session_id": session.session_id,
                "returncode": -1,
                "verified": False,
                "skipped": True,
                "retryable": False,
                "reason": "session_locked",
                "holder_pid": holder.pid,
            }

        if server is not None:
            return self._run_via_server(session, wire, server)
        if not self.allow_pty_fallback:
            return {
                "session_id": session.session_id,
                "returncode": -1,
                "verified": False,
                "retryable": True,
                "error": "no local server available and PTY fallback disabled",
            }
        if not self.kimi_binary.exists():
            msg = f"Kimi binary not found at {self.kimi_binary}"
            raise ResumeError(msg)
        return self._run_via_pty(session, wire)

    def _run_via_server(
        self,
        session: SessionState,
        wire: Path,
        server: ServerInfo,
    ) -> dict[str, Any]:
        """Resume through the verified local server goal-control endpoint."""
        try:
            offset = wire.stat().st_size if wire.exists() else 0
        except OSError:
            offset = 0
        try:
            resume_session_goal(server, session.session_id)
        except KimiApiError as exc:
            if exc.code == SESSION_OCCUPIED_CODE:
                return {
                    "session_id": session.session_id,
                    "returncode": -1,
                    "verified": False,
                    "skipped": True,
                    "retryable": False,
                    "method": "server_api",
                    "reason": "session_occupied",
                    "api_code": exc.code,
                }
            if exc.code in (GOAL_NOT_FOUND_CODE, GOAL_NOT_RESUMABLE_CODE):
                return {
                    "session_id": session.session_id,
                    "returncode": -1,
                    "verified": False,
                    "retryable": False,
                    "method": "server_api",
                    "reason": "goal_not_resumable",
                    "api_code": exc.code,
                    "error": self._redact(str(exc), server),
                }
            return {
                "session_id": session.session_id,
                "returncode": -1,
                "verified": False,
                "retryable": True,
                "method": "server_api",
                "api_code": exc.code,
                "error": self._redact(str(exc), server),
            }
        except KimiServerError as exc:
            return {
                "session_id": session.session_id,
                "returncode": -1,
                "verified": False,
                "retryable": True,
                "method": "server_api",
                "error": self._redact(str(exc), server),
            }

        deadline = time.monotonic() + self.verify_timeout_seconds
        while time.monotonic() < deadline:
            records, offset = _read_wire_since(wire, offset)
            for record in records:
                if _is_recovery_record(record):
                    goal_status = inspect_wire_jsonl(wire).status
                    return {
                        "session_id": session.session_id,
                        "returncode": 0,
                        "verified": True,
                        "timed_out": False,
                        "method": "server_api",
                        "goal_status": goal_status,
                    }
            time.sleep(self.poll_interval_seconds)

        return {
            "session_id": session.session_id,
            "returncode": -1,
            "verified": False,
            "timed_out": True,
            "retryable": True,
            "method": "server_api",
            "error": "resume accepted but goal recovery not observed in wire.jsonl",
        }

    def _terminate_group(self, proc: subprocess.Popen[bytes]) -> None:
        """Kill the entire child process group and reap the child."""
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            except PermissionError:
                proc.terminate()
            grace_deadline = time.monotonic() + 1.0
            while proc.poll() is None and time.monotonic() < grace_deadline:
                time.sleep(0.02)
            if proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except PermissionError:
                    proc.kill()
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()

    @staticmethod
    def _reap_detached(proc: subprocess.Popen[bytes], master_fd: int) -> None:
        """Drain a left-running TUI's PTY until exit, then reap and close it.

        Continuously discarding PTY output prevents the child from blocking
        in ``write()`` once the kernel PTY buffer (~64 KiB) fills during a
        long continuation turn.
        """
        selector = selectors.DefaultSelector()
        try:
            os.set_blocking(master_fd, False)
            selector.register(master_fd, selectors.EVENT_READ)
            eof = False
            while proc.poll() is None and not eof:
                for _key, _mask in selector.select(timeout=0.1):
                    try:
                        if not os.read(master_fd, 65536):
                            eof = True
                            break
                    except BlockingIOError:
                        continue
                    except OSError:
                        eof = True
                        break
            proc.wait()
        except Exception:
            logger.debug("detached PTY drain interrupted", exc_info=True)
            with contextlib.suppress(Exception):
                proc.wait(timeout=5.0)
        finally:
            selector.close()
            with contextlib.suppress(OSError):
                os.close(master_fd)

    def _drain_available(
        self,
        selector: selectors.BaseSelector,
        master_fd: int,
        chunks: list[bytes],
        total: list[int],
    ) -> bool:
        """Non-blockingly drain all available PTY output into ``chunks``."""
        got_data = False
        while True:
            events = selector.select(timeout=0)
            if not events:
                break
            try:
                data = os.read(master_fd, 65536)
            except BlockingIOError:
                break
            except OSError as exc:
                if exc.errno in (errno.EIO, errno.EBADF):
                    break
                raise
            if not data:
                break
            got_data = True
            remaining = _MAX_CAPTURE_BYTES - total[1]
            if remaining > 0:
                chunks.append(data[:remaining])
                total[1] += min(len(data), remaining)
            total[0] += len(data)
        return got_data

    def _run_via_pty(self, session: SessionState, wire: Path) -> dict[str, Any]:
        """Drive ``kimi -S`` through a continuously drained PTY safely."""
        if not self.kimi_binary.exists():
            msg = f"Kimi binary not found at {self.kimi_binary}"
            raise ResumeError(msg)

        try:
            offset = wire.stat().st_size if wire.exists() else 0
        except OSError:
            offset = 0

        master_fd, slave_fd = pty.openpty()
        fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 120, 0, 0))
        command = self._build_command(session.session_id)
        try:
            proc = subprocess.Popen(
                command,
                stdin=slave_fd,
                stdout=slave_fd,
                stderr=slave_fd,
                cwd=session.workspace_root,
                start_new_session=True,
                close_fds=True,
            )
        except OSError as exc:
            os.close(master_fd)
            os.close(slave_fd)
            raise ResumeError(f"failed to spawn Kimi PTY: {exc}") from exc
        finally:
            with contextlib.suppress(OSError):
                os.close(slave_fd)

        started_at = datetime.now(UTC).isoformat()
        os.set_blocking(master_fd, False)
        selector = selectors.DefaultSelector()
        selector.register(master_fd, selectors.EVENT_READ)
        chunks: list[bytes] = []
        total = [0, 0]
        deadline = time.monotonic() + self.timeout_seconds
        verify_deadline = time.monotonic() + self.verify_timeout_seconds
        settle_deadline: float | None = None
        exit_deadline: float | None = None
        last_output = time.monotonic()
        resume_sent = False
        verified = False
        settled = False
        timed_out = False
        left_running = False
        exit_sent = False
        dialog_detected = False

        detached = False
        try:
            try:
                while True:
                    if self._drain_available(selector, master_fd, chunks, total):
                        last_output = time.monotonic()

                    if not resume_sent:
                        if total[0] > 0 and (
                            time.monotonic() - last_output >= 0.2
                            or _READY_PATTERN.search(
                                b"".join(chunks).decode("utf-8", errors="replace")
                            )
                        ):
                            text_so_far = b"".join(chunks).decode(
                                "utf-8", errors="replace"
                            )
                            if _DIALOG_PATTERN.search(text_so_far):
                                dialog_detected = True
                                break
                            try:
                                os.write(master_fd, b"/goal resume\r")
                            except OSError:
                                # Child closed the PTY slave before accepting input.
                                if not verified:
                                    timed_out = True
                                break
                            resume_sent = True
                            verify_deadline = min(
                                deadline,
                                time.monotonic() + self.verify_timeout_seconds,
                            )
                    else:
                        records, offset = _read_wire_since(wire, offset)
                        for record in records:
                            if not verified and _is_recovery_record(record):
                                verified = True
                                settle_deadline = (
                                    time.monotonic() + self.turn_settle_timeout_seconds
                                )
                            if (
                                verified
                                and not settled
                                and _is_turn_settled_record(record)
                            ):
                                settled = True
                        if settled and not exit_sent:
                            with contextlib.suppress(OSError):
                                os.write(master_fd, b"/exit\r")
                            exit_sent = True
                            exit_deadline = time.monotonic() + self.exit_grace_seconds

                    if proc.poll() is not None:
                        self._drain_available(selector, master_fd, chunks, total)
                        break

                    now = time.monotonic()
                    if not verified:
                        # Startup phase: killing is safe because recovery was
                        # never verified in wire.jsonl.
                        if now >= verify_deadline or now >= deadline:
                            timed_out = True
                            break
                    elif exit_sent and now >= (exit_deadline or now):
                        # /exit went out only after the turn settled, so the goal
                        # state is durable; termination cannot lose in-flight work.
                        break
                    elif not settled and now >= (settle_deadline or now):
                        # The turn is verified active but still streaming: never
                        # SIGTERM it. Leave the healthy TUI running; its session
                        # lock keeps the scheduler away until the turn ends.
                        left_running = True
                        break
                    time.sleep(self.poll_interval_seconds)
            except BaseException:
                self._terminate_group(proc)
                raise

            if proc.poll() is None:
                if not left_running:
                    if not timed_out and not verified:
                        timed_out = True
                    self._terminate_group(proc)
            else:
                proc.wait()

            try:
                self._drain_available(selector, master_fd, chunks, total)
            finally:
                selector.close()
            if left_running:
                threading.Thread(
                    target=self._reap_detached,
                    args=(proc, master_fd),
                    daemon=True,
                ).start()
                detached = True

            output = self._redact(b"".join(chunks).decode("utf-8", errors="replace"))
            child_code = proc.returncode if proc.returncode is not None else -1
            success = verified and not timed_out and not dialog_detected
            result_code = 0 if success else (child_code if child_code != 0 else -1)
            result: dict[str, Any] = {
                "session_id": session.session_id,
                "returncode": result_code,
                "verified": verified and not dialog_detected,
                "timed_out": timed_out,
                "method": "pty",
                "started_at": started_at,
                "stdout": output,
                "stderr": "",
            }
            if left_running:
                result["left_running"] = True
            if dialog_detected:
                result["skipped"] = True
                result["retryable"] = False
                result["reason"] = "session_occupied_dialog"
            elif not verified:
                result["retryable"] = True
                result["error"] = "goal recovery not verified in wire.jsonl"
            return result
        finally:
            selector.close()
            if not detached:
                with contextlib.suppress(OSError):
                    os.close(master_fd)
