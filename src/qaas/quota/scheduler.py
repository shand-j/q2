"""Detached scheduler that polls sessions and schedules reset-aware resumes."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import time
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final

from qaas.quota.locks import get_live_lock_holder
from qaas.quota.models import (
    QuotaState,
    QuotaWindowUsage,
    Registry,
    ResumeJob,
    ResumeStatus,
    SessionState,
)
from qaas.quota.monitor import detect_quota_pause, inspect_wire_jsonl
from qaas.quota.notifier import LarkNotifier, redact_result, redact_secret_text
from qaas.quota.registry import load_registry, save_registry
from qaas.quota.reset import compute_reset_at, detect_quota_type, parse_timestamp
from qaas.quota.resume import ResumeError, ResumeExecutor
from qaas.quota.server import (
    KimiServerError,
    ServerInfo,
    get_oauth_usage,
    get_server,
    list_sessions,
)
from qaas.quota.workspaces import (
    FORBIDDEN_WORKSPACE_ROOTS,
    is_forbidden_workspace,
    is_workspace_allowed,
)

logger = logging.getLogger(__name__)

__all__ = ["FORBIDDEN_WORKSPACE_ROOTS", "QuotaScheduler", "compute_resume_time"]

RESET_SUPERSEDE_TOLERANCE_SECONDS: Final[float] = 30.0
FUTURE_SKEW_TOLERANCE_SECONDS: Final[float] = 300.0
_TERMINAL_GOAL_STATES: Final[frozenset[str]] = frozenset(
    {"complete", "cleared", "none"}
)

_ROLE_PATTERNS: Final[tuple[tuple[str, str], ...]] = (
    (r"technical\s+delivery\s+manager|delivery-quota-recovery|\btdm\b", "tdm"),
    (r"technical\s+lead|technical-lead\.txt|\blead\s+the\s+clean\b", "lead"),
    (r"lark[\s_-]+(?:event[\s_-]+)?router|lark-router", "lark"),
    (r"\bworker\b|\bspecialist\b", "worker"),
)


class QuotaScheduler:
    """Poll Kimi sessions and manage reset-aware resume jobs."""

    def __init__(
        self,
        registry_path: Path,
        session_base_dir: Path,
        kimi_dir: Path,
        notifier: LarkNotifier | None = None,
        executor: ResumeExecutor | None = None,
        poll_interval_seconds: float = 60.0,
        start_server: bool = False,
        role_map_path: Path | None = None,
        max_attempts: int = 3,
        retry_base_seconds: float = 60.0,
        retry_max_seconds: float = 900.0,
        allowed_workspace_roots: Iterable[str] | None = None,
    ) -> None:
        """Initialize the scheduler.

        Args:
            registry_path: Path to the JSON registry file.
            session_base_dir: Root directory containing workspace session folders.
            kimi_dir: Kimi configuration directory (``~/.kimi-code``).
            notifier: Optional Lark notifier for scheduling/recovery events.
            executor: Optional resume executor; defaults to ``ResumeExecutor``.
            poll_interval_seconds: Seconds between polling iterations.
            start_server: Whether to start a Kimi local server if none is found.
            role_map_path: Optional JSON file mapping session IDs to roles.
                Defaults to ``<kimi_dir>/quota-roles.json`` and is reloaded
                whenever its mtime changes.
            max_attempts: Maximum resume attempts per job before blocking.
            retry_base_seconds: Initial backoff after a failed resume attempt.
            retry_max_seconds: Upper bound on exponential retry backoff.
            allowed_workspace_roots: Optional explicit allowlist of workspace
                root directories. Defaults to built-in Q2 roots plus verified
                ``shand-j/q2`` git checkouts; legacy workspaces are always
                refused.
        """
        self.registry_path = registry_path
        self.session_base_dir = session_base_dir
        self.kimi_dir = kimi_dir
        self.notifier = notifier
        self.allowed_workspace_roots = (
            tuple(allowed_workspace_roots)
            if allowed_workspace_roots is not None
            else None
        )
        self.executor = executor or ResumeExecutor(
            kimi_dir / "bin" / "kimi",
            kimi_dir=kimi_dir,
            session_base_dir=session_base_dir,
            allowed_workspace_roots=self.allowed_workspace_roots,
        )
        self.poll_interval_seconds = max(1.0, poll_interval_seconds)
        self.start_server = start_server
        self.role_map_path = role_map_path or (kimi_dir / "quota-roles.json")
        self.max_attempts = max(1, max_attempts)
        self.retry_base_seconds = max(1.0, retry_base_seconds)
        self.retry_max_seconds = max(self.retry_base_seconds, retry_max_seconds)
        self._server_info: ServerInfo | None = None
        self._role_map: dict[str, str] = {}
        self._role_map_mtime_ns: int | None = None

    def _load_role_map(self) -> dict[str, str]:
        """Load the session-id -> role mapping, reloading when mtime changes."""
        path = self.role_map_path
        if path is None or not path.exists():
            self._role_map = {}
            self._role_map_mtime_ns = None
            return self._role_map
        try:
            mtime_ns = path.stat().st_mtime_ns
        except OSError:
            return self._role_map
        if mtime_ns == self._role_map_mtime_ns:
            return self._role_map
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                self._role_map = {
                    k.strip(): v.strip().lower()
                    for k, v in data.items()
                    if isinstance(k, str)
                    and isinstance(v, str)
                    and k.strip()
                    and v.strip()
                }
            else:
                self._role_map = {}
            self._role_map_mtime_ns = mtime_ns
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            self._role_map = {}
            self._role_map_mtime_ns = mtime_ns
        return self._role_map

    def _resolve_role(self, session_id: str, session_dir: Path | None = None) -> str:
        """Resolve a session role from config, env, or wire-log metadata."""
        role_map = self._load_role_map()
        if session_id in role_map:
            return role_map[session_id]
        if session_id == os.environ.get("KIMI_CODE_SESSION_ID"):
            env_role = os.environ.get("KIMI_CODE_ROLE", "tdm").strip().lower()
            return env_role or "tdm"
        if session_dir is not None:
            inferred = self._infer_role_from_wire(session_dir)
            if inferred != "unknown":
                return inferred.strip().lower()
        return "unknown"

    @staticmethod
    def _infer_role_from_wire(session_dir: Path) -> str:
        """Infer an agent role from goal/prompt metadata in ``wire.jsonl``."""
        import re

        wire = session_dir / "agents" / "main" / "wire.jsonl"
        try:
            with wire.open("r", encoding="utf-8", errors="replace") as handle:
                for _ in range(40):
                    line = handle.readline()
                    if not line:
                        break
                    try:
                        record = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(record, dict):
                        continue
                    rec_type = record.get("type")
                    text = ""
                    if rec_type == "goal.create":
                        text = str(record.get("objective") or "")
                    elif rec_type == "context.append_message":
                        message = record.get("message")
                        if isinstance(message, dict) and message.get("role") == "user":
                            text = json.dumps(message.get("content") or "")
                    if not text:
                        continue
                    lowered = text.lower()
                    for pattern, role in _ROLE_PATTERNS:
                        if re.search(pattern, lowered):
                            return role
        except OSError:
            return "unknown"
        return "unknown"

    @staticmethod
    def _verify_pid(pid: int | None, workspace_root: str) -> bool:
        """Confirm a PID is a live Kimi process in the session workspace."""
        if pid is None:
            return False
        from qaas.quota.locks import is_kimi_process

        if not is_kimi_process(pid):
            return False
        try:
            cwd = Path(f"/proc/{pid}/cwd").readlink()
        except OSError:
            return False
        return os.path.realpath(cwd) == os.path.realpath(workspace_root)

    @staticmethod
    def _is_forbidden_workspace(workspace_root: str) -> bool:
        """Return True for legacy workspaces that must never be resumed."""
        return is_forbidden_workspace(workspace_root)

    def _is_workspace_allowed(self, workspace_root: str) -> bool:
        """Return True when the workspace is inside the Q2 workspace allowlist."""
        return is_workspace_allowed(workspace_root, self.allowed_workspace_roots)

    def _is_registered_role(self, session_id: str) -> bool:
        """Return True if the session is registered in the role map or env."""
        if session_id in self._load_role_map():
            return True
        env_sid = os.environ.get("KIMI_CODE_SESSION_ID")
        return env_sid is not None and session_id == env_sid

    @staticmethod
    def _normalize_role(role: str) -> str:
        """Normalize a cloud role name for case-insensitive comparison."""
        return role.strip().lower()

    def _session_recency(self, session: SessionState) -> tuple[datetime, datetime, str]:
        """Return a bounded ``(created_at, updated_at, session_id)`` recency key.

        Implausible future timestamps (beyond ``FUTURE_SKEW_TOLERANCE_SECONDS``)
        are discarded (falling back to a plausible ``updated_at``) so a
        clock-stepped ``created_at`` cannot distort ordering in either
        direction. Ties break deterministically by ``session_id``.
        """
        min_dt = datetime.min.replace(tzinfo=UTC)
        max_plausible = self._utc_now() + timedelta(
            seconds=FUTURE_SKEW_TOLERANCE_SECONDS
        )
        created = parse_timestamp(session.created_at)
        if created is not None and created > max_plausible:
            created = None
        updated = parse_timestamp(session.updated_at)
        if updated is not None and updated > max_plausible:
            updated = None
        return created or updated or min_dt, updated or min_dt, session.session_id

    def _find_superseding_session(
        self, registry: Registry, session: SessionState
    ) -> SessionState | None:
        """Find the surviving same-role session in the same workspace, if any.

        Only registered, non-terminal sessions with the same normalized role
        and canonical ``workspace_root`` compete. A live running peer always
        blocks a concurrent resume; otherwise only the newest non-terminal
        peer (active or paused) survives, so two quota-paused peers never both
        resume into duplicate agents.
        """
        target_role = self._normalize_role(session.role)
        if not target_role or target_role == "unknown" or not session.workspace_root:
            return None
        target_root = os.path.realpath(session.workspace_root)
        target_recency = self._session_recency(session)
        for other in registry.sessions.values():
            if other.session_id == session.session_id:
                continue
            if (
                self._normalize_role(other.role) != target_role
                or not other.workspace_root
            ):
                continue
            if not self._is_registered_role(other.session_id):
                continue
            if os.path.realpath(other.workspace_root) != target_root:
                continue
            other_wire = (
                self.session_base_dir
                / other.workspace_id
                / other.session_id
                / "agents"
                / "main"
                / "wire.jsonl"
            )
            other_state = other.goal_state
            if other_wire.exists():
                snapshot = inspect_wire_jsonl(other_wire)
                other_state = snapshot.status
                if snapshot.status == "active" and snapshot.is_quota_paused:
                    other_state = "paused"
            if other_state in _TERMINAL_GOAL_STATES:
                continue
            if other.is_running or (
                get_live_lock_holder(
                    self.kimi_dir, other.session_id, other.workspace_root
                )
                is not None
            ):
                return other
            if self._session_recency(other) > target_recency:
                return other
        return None

    def _utc_now(self) -> datetime:
        """Return the current UTC datetime."""
        return datetime.now(UTC)

    def _extra_secrets(self) -> tuple[str, ...]:
        """Return loaded credentials to redact from logs and results."""
        if self._server_info is not None and self._server_info.token:
            return (self._server_info.token,)
        return ()

    def _ensure_server(self) -> ServerInfo | None:
        """Return a usable Kimi local server, starting one if configured."""
        if self._server_info is not None:
            return self._server_info
        try:
            self._server_info = get_server(
                self.kimi_dir,
                start=self.start_server,
            )
        except (RuntimeError, OSError, ValueError) as exc:
            logger.warning("Kimi server unavailable: %s", redact_secret_text(str(exc)))
            self._server_info = None
        return self._server_info

    def _read_session_index(self) -> dict[str, dict[str, Any]]:
        """Read ``session_index.jsonl`` mapping session IDs to workDir metadata."""
        index_path = self.kimi_dir / "session_index.jsonl"
        entries: dict[str, dict[str, Any]] = {}
        try:
            with index_path.open("r", encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    try:
                        record = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(record, dict) and isinstance(
                        record.get("sessionId"), str
                    ):
                        entries[record["sessionId"]] = record
        except OSError:
            pass
        return entries

    def _read_projects_index(self) -> dict[str, str]:
        """Read ``projects.json`` mapping workspace IDs to workspace roots."""
        path = self.kimi_dir / "projects.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            return {}
        projects = data.get("projects") if isinstance(data, dict) else None
        if not isinstance(projects, dict):
            return {}
        roots: dict[str, str] = {}
        for workspace_id, entry in projects.items():
            if isinstance(workspace_id, str) and isinstance(entry, dict):
                root = entry.get("root")
                if isinstance(root, str) and root:
                    roots[workspace_id] = root
        return roots

    def _scan_filesystem_sessions(self, registry: Registry) -> None:
        """Discover sessions on disk and refresh lock/goal state."""
        if not self.session_base_dir.exists():
            return
        index = self._read_session_index()
        project_roots = self._read_projects_index()
        try:
            workspaces = list(self.session_base_dir.iterdir())
        except OSError:
            return
        for workspace_dir in workspaces:
            if not workspace_dir.is_dir():
                continue
            try:
                session_dirs = list(workspace_dir.iterdir())
            except OSError:
                continue
            for session_dir in session_dirs:
                if not session_dir.is_dir():
                    continue
                session_id = session_dir.name
                wire = session_dir / "agents" / "main" / "wire.jsonl"
                snapshot = inspect_wire_jsonl(wire)
                created_at = self._wire_created_at(wire)
                existing = registry.sessions.get(session_id)
                meta = index.get(session_id, {})
                work_dir = meta.get("workDir")
                project_root = project_roots.get(workspace_dir.name)
                workspace_root = (
                    work_dir
                    if isinstance(work_dir, str) and work_dir
                    else (
                        project_root
                        or (
                            existing.workspace_root
                            if existing and existing.workspace_root
                            else str(session_dir)
                        )
                    )
                )
                holder = get_live_lock_holder(self.kimi_dir, session_id, workspace_root)
                role = (
                    existing.role
                    if existing and existing.role != "unknown"
                    else self._resolve_role(session_id, session_dir)
                )
                updated_at = (
                    snapshot.updated_at.isoformat()
                    if snapshot.updated_at is not None
                    else (existing.updated_at if existing else None)
                )
                registry.sessions[session_id] = SessionState(
                    session_id=session_id,
                    workspace_id=workspace_dir.name,
                    workspace_root=workspace_root,
                    pid=holder.pid if holder else None,
                    role=role,
                    model=snapshot.model or (existing.model if existing else None),
                    goal_state=snapshot.status,
                    last_checkpoint=(
                        snapshot.last_turn_ended_at.isoformat()
                        if snapshot.last_turn_ended_at is not None
                        else (existing.last_checkpoint if existing else None)
                    ),
                    created_at=created_at
                    or (existing.created_at if existing else None),
                    updated_at=updated_at,
                    is_running=holder is not None,
                    pending_interaction=(
                        existing.pending_interaction if existing else "none"
                    ),
                )

    @staticmethod
    def _wire_created_at(wire_path: Path) -> str | None:
        """Return the created_at timestamp from a wire.jsonl header."""
        try:
            with wire_path.open("r", encoding="utf-8", errors="replace") as handle:
                first = handle.readline()
            record = json.loads(first)
            ts = record.get("created_at")
            parsed = parse_timestamp(ts)
            if parsed is not None:
                return parsed.isoformat()
        except (OSError, json.JSONDecodeError):
            pass
        return None

    def _sync_sessions(self, registry: Registry) -> None:
        """Update registry sessions from disk, single-writer locks, and API."""
        self._scan_filesystem_sessions(registry)
        server = self._ensure_server()
        if server is None:
            return
        try:
            remote_sessions = list_sessions(server)
        except KimiServerError as exc:
            logger.warning("list_sessions failed: %s", exc)
            self._server_info = None
            return
        for raw in remote_sessions:
            session_id = raw.get("id")
            if not isinstance(session_id, str) or not session_id:
                continue
            existing = registry.sessions.get(session_id)
            workspace_id = raw.get(
                "workspace_id", existing.workspace_id if existing else ""
            )
            workspace_root = raw.get(
                "workspace_root",
                existing.workspace_root if existing else "",
            )
            if not isinstance(workspace_id, str) or not isinstance(workspace_root, str):
                continue
            session_dir = self.session_base_dir / workspace_id / session_id
            wire = session_dir / "agents" / "main" / "wire.jsonl"
            snapshot = inspect_wire_jsonl(wire)
            holder = get_live_lock_holder(self.kimi_dir, session_id, workspace_root)
            activity = raw.get("activity")
            is_running = holder is not None or activity in ("turn", "background")
            pid = holder.pid if holder else None
            role = (
                existing.role
                if existing and existing.role != "unknown"
                else self._resolve_role(session_id, session_dir)
            )
            pending = raw.get("pending_interaction", "none")
            if not isinstance(pending, str) or not pending:
                pending = "none"
            goal_state = snapshot.status
            if goal_state in ("unknown", "none") and existing is not None:
                goal_state = existing.goal_state
            registry.sessions[session_id] = SessionState(
                session_id=session_id,
                workspace_id=workspace_id,
                workspace_root=workspace_root,
                pid=pid,
                role=role,
                model=snapshot.model or (existing.model if existing else None),
                goal_state=goal_state,
                last_checkpoint=(
                    snapshot.last_turn_ended_at.isoformat()
                    if snapshot.last_turn_ended_at is not None
                    else (existing.last_checkpoint if existing else None)
                ),
                created_at=raw.get(
                    "created_at", existing.created_at if existing else None
                ),
                updated_at=raw.get(
                    "updated_at", existing.updated_at if existing else None
                ),
                is_running=is_running,
                pending_interaction=pending,
            )

    def _fetch_usage(self, registry: Registry) -> list[QuotaWindowUsage] | None:
        """Fetch provider quota windows and persist a redacted usage snapshot.

        Returns the provider windows, or ``None`` when usage is unavailable
        (no server or a transient fetch failure). Callers must distinguish
        ``None`` from an empty list: ``None`` means "skip usage-dependent
        re-evaluation for this tick", while ``[]`` means "fetched
        successfully and no window is near its limit".
        """
        server = self._ensure_server()
        if server is None:
            return None
        try:
            windows = get_oauth_usage(server)
        except KimiServerError as exc:
            logger.warning("get_oauth_usage failed: %s", exc)
            self._server_info = None
            return None
        if not windows:
            logger.warning("get_oauth_usage returned no valid quota windows")
            return None
        registry.usage = {
            window.source_key: {
                "quota_type": window.quota_type.value,
                "used_ratio": window.used_ratio,
                "usage_percent": window.usage_percent,
                "reset_at": window.reset_at,
                "approaching": window.is_approaching(),
            }
            for window in windows
        }
        return windows

    def _job_id(self, session_id: str, reset_at: str) -> str:
        """Return a deterministic job id for a session/reset pair."""
        digest = hashlib.sha256(f"{session_id}:{reset_at}".encode()).hexdigest()
        return f"qr-{digest[:16]}"

    def _cancel_job(self, job: ResumeJob, reason: str) -> None:
        """Mark a pending job cancelled with an audit reason."""
        if job.status in (
            ResumeStatus.SCHEDULED,
            ResumeStatus.FAILED,
            ResumeStatus.RUNNING,
        ):
            job.status = ResumeStatus.CANCELLED
            job.next_retry_at = None
            job.updated_at = self._utc_now().isoformat()
            job.result = {**job.result, "cancel_reason": reason}

    def _schedule_resume(
        self, registry: Registry, quota: QuotaState
    ) -> ResumeJob | None:
        """Create or return an active resume job for a quota state."""
        job_id = self._job_id(quota.session_id, quota.reset_at)
        existing = registry.jobs.get(job_id)
        if existing is not None and existing.status not in (
            ResumeStatus.CANCELLED,
            ResumeStatus.SKIPPED,
        ):
            return existing

        new_reset = parse_timestamp(quota.reset_at)
        for other in registry.jobs.values():
            if (
                other.session_id == quota.session_id
                and other.job_id != job_id
                and other.status
                in (ResumeStatus.SCHEDULED, ResumeStatus.FAILED, ResumeStatus.RUNNING)
            ):
                other_reset = parse_timestamp(other.scheduled_for)
                if (
                    new_reset is not None
                    and other_reset is not None
                    and other.quota_type == quota.quota_type
                    and abs((other_reset - new_reset).total_seconds())
                    <= RESET_SUPERSEDE_TOLERANCE_SECONDS
                ):
                    return other

        now = self._utc_now().isoformat()
        for other in registry.jobs.values():
            if (
                other.session_id == quota.session_id
                and other.job_id != job_id
                and other.status
                in (ResumeStatus.SCHEDULED, ResumeStatus.FAILED, ResumeStatus.RUNNING)
            ):
                self._cancel_job(other, f"superseded by {job_id} at {quota.reset_at}")

        if existing is None:
            job = ResumeJob(
                job_id=job_id,
                session_id=quota.session_id,
                scheduled_for=quota.reset_at,
                status=ResumeStatus.SCHEDULED,
                created_at=now,
                updated_at=now,
                quota_type=quota.quota_type,
            )
            registry.jobs[job_id] = job
        else:
            job = existing
            job.status = ResumeStatus.SCHEDULED
            job.result = {}
            job.next_retry_at = None
            job.updated_at = now

        if self.notifier is not None:
            self.notifier.notify_scheduled(
                event_id=job_id,
                session_id=quota.session_id,
                reset_at=quota.reset_at,
                job_id=job_id,
                usage_percent=quota.usage_percent,
            )
        return job

    def _cancel_stale_jobs(
        self, registry: Registry, active_quota_ids: set[str]
    ) -> None:
        """Cancel pending jobs for sessions that resumed, completed, or are active."""
        for job in registry.jobs.values():
            if job.status not in (ResumeStatus.SCHEDULED, ResumeStatus.FAILED):
                continue
            if job.job_id in active_quota_ids:
                continue
            session = registry.sessions.get(job.session_id)
            if session is None:
                self._cancel_job(job, "session no longer exists")
                continue
            if self._is_forbidden_workspace(session.workspace_root):
                self._cancel_job(job, "forbidden legacy workspace")
            elif not self._is_workspace_allowed(session.workspace_root):
                self._cancel_job(job, "workspace not in allowlist")
            elif not self._is_registered_role(job.session_id):
                self._cancel_job(job, "session is not a registered role")
            elif session.goal_state in ("complete", "cleared", "none"):
                self._cancel_job(job, f"goal is {session.goal_state}")
            elif session.is_running or session.goal_state == "active":
                self._cancel_job(job, "session resumed or is running")
            else:
                superseder = self._find_superseding_session(registry, session)
                if superseder is not None:
                    self._cancel_job(
                        job,
                        "superseded by newer "
                        f"{session.role} session {superseder.session_id}",
                    )

    def _backoff_seconds(self, attempts: int, job_id: str) -> float:
        """Return capped exponential backoff with deterministic sub-minute jitter."""
        exponent = max(0, attempts - 1)
        base: float = min(
            self.retry_max_seconds, self.retry_base_seconds * (2**exponent)
        )
        digest = hashlib.sha256(f"{job_id}:{attempts}".encode()).digest()
        jitter = digest[0] % 10
        return min(self.retry_max_seconds, base + jitter)

    def _recover_interrupted_jobs(self, registry: Registry, now: datetime) -> None:
        """Reconcile jobs left in ``RUNNING`` by a crashed scheduler process."""
        for job in registry.jobs.values():
            if job.status != ResumeStatus.RUNNING:
                continue
            session = registry.sessions.get(job.session_id)
            wire = (
                self.session_base_dir
                / (session.workspace_id if session else "")
                / job.session_id
                / "agents"
                / "main"
                / "wire.jsonl"
            )
            snapshot = inspect_wire_jsonl(wire)
            if snapshot.status == "active" and not snapshot.is_quota_paused:
                job.status = ResumeStatus.SUCCEEDED
                job.result = {
                    **job.result,
                    "verified": True,
                    "recovered_after_restart": True,
                }
                job.updated_at = now.isoformat()
                continue
            if job.attempts >= self.max_attempts:
                job.status = ResumeStatus.BLOCKED
                job.result = {
                    **job.result,
                    "error": "scheduler interrupted mid-resume; max attempts reached",
                }
                job.updated_at = now.isoformat()
                self._notify_blocked(job, "interrupted mid-resume; attempts exhausted")
                continue
            delay = self._backoff_seconds(job.attempts, job.job_id)
            job.status = ResumeStatus.FAILED
            job.next_retry_at = (now + timedelta(seconds=delay)).isoformat()
            job.result = {
                **job.result,
                "error": "scheduler restarted while job was RUNNING",
            }
            job.updated_at = now.isoformat()

    def _notify_blocked(self, job: ResumeJob, reason: str) -> None:
        """Emit a single blocked notification for an exhausted or invalid job."""
        if job.result.get("blocked_notified"):
            return
        job.result["blocked_notified"] = True
        if self.notifier is not None:
            self.notifier.notify_blocked(
                event_id=job.job_id,
                session_id=job.session_id,
                reason=reason,
            )

    def _run_due_jobs(self, registry: Registry) -> None:
        """Execute due resume jobs with persisted RUNNING state and bounded retries."""
        now = self._utc_now()
        self._recover_interrupted_jobs(registry, now)
        server = self._ensure_server()
        resumed_role_workspaces: set[tuple[str, str]] = set()

        for job in list(registry.jobs.values()):
            if job.status == ResumeStatus.BLOCKED:
                continue
            if job.status not in (ResumeStatus.SCHEDULED, ResumeStatus.FAILED):
                continue
            if job.attempts >= self.max_attempts:
                job.status = ResumeStatus.BLOCKED
                job.updated_at = now.isoformat()
                self._notify_blocked(
                    job, f"exhausted {self.max_attempts} resume attempts"
                )
                continue
            due_raw = job.next_retry_at or job.scheduled_for
            due = parse_timestamp(due_raw)
            if due is None or due > now:
                continue

            session = registry.sessions.get(job.session_id)
            if session is None:
                self._cancel_job(job, "session not found")
                continue
            if self._is_forbidden_workspace(session.workspace_root):
                self._cancel_job(job, "forbidden legacy workspace")
                continue
            if not self._is_workspace_allowed(session.workspace_root):
                self._cancel_job(job, "workspace not in allowlist")
                continue
            if not self._is_registered_role(job.session_id):
                self._cancel_job(job, "session is not a registered role")
                continue
            holder = get_live_lock_holder(
                self.kimi_dir, session.session_id, session.workspace_root
            )
            if session.is_running or holder is not None:
                job.status = ResumeStatus.SKIPPED
                job.result = {**job.result, "reason": "session already running"}
                job.updated_at = now.isoformat()
                continue
            superseder = self._find_superseding_session(registry, session)
            if superseder is not None:
                self._cancel_job(
                    job,
                    "superseded by newer "
                    f"{session.role} session {superseder.session_id}",
                )
                continue
            role_key = (
                self._normalize_role(session.role),
                os.path.realpath(session.workspace_root),
            )
            if (
                role_key[0]
                and role_key[0] != "unknown"
                and (role_key in resumed_role_workspaces)
            ):
                self._cancel_job(
                    job,
                    f"role {role_key[0]} already resumed in {role_key[1]} this tick",
                )
                continue

            wire = (
                self.session_base_dir
                / session.workspace_id
                / session.session_id
                / "agents"
                / "main"
                / "wire.jsonl"
            )
            snapshot = inspect_wire_jsonl(wire)
            if snapshot.status in ("complete", "cleared", "none") or (
                snapshot.status == "active" and not snapshot.is_quota_paused
            ):
                reason = f"goal no longer quota-paused ({snapshot.status})"
                self._cancel_job(job, reason)
                continue
            if session.pending_interaction != "none":
                job.status = ResumeStatus.SKIPPED
                job.result = {
                    **job.result,
                    "reason": f"pending interaction: {session.pending_interaction}",
                }
                job.updated_at = now.isoformat()
                continue

            job.status = ResumeStatus.RUNNING
            job.attempts += 1
            job.executed_at = now.isoformat()
            job.updated_at = now.isoformat()
            job.result = {"state": "running", "attempt": job.attempts}
            save_registry(registry, self.registry_path)

            try:
                result = self.executor.run(session, server=server)
            except ResumeError as exc:
                result = {"returncode": -1, "retryable": True, "error": str(exc)}
            except Exception as exc:
                logger.exception("unexpected resume error for %s", job.session_id)
                result = {"returncode": -1, "retryable": True, "error": str(exc)}

            job.result = redact_result(result, self._extra_secrets())
            finished_at = self._utc_now()
            job.updated_at = finished_at.isoformat()
            if job.result.get("skipped"):
                job.status = ResumeStatus.SKIPPED
                job.next_retry_at = None
            elif (
                job.result.get("verified") is True and job.result.get("returncode") == 0
            ):
                job.status = ResumeStatus.SUCCEEDED
                job.next_retry_at = None
                session.goal_state = "active"
                session.updated_at = finished_at.isoformat()
                session.is_running = bool(job.result.get("left_running"))
                if role_key[0] and role_key[0] != "unknown":
                    resumed_role_workspaces.add(role_key)
                if self.notifier is not None:
                    self.notifier.notify_recovered(
                        event_id=job.job_id,
                        session_id=job.session_id,
                        job_id=job.job_id,
                        result=job.result,
                    )
            elif job.result.get("retryable") is False:
                job.status = ResumeStatus.BLOCKED
                job.next_retry_at = None
                detail = job.result.get("reason") or job.result.get("error")
                reason = str(detail or "not resumable")
                self._notify_blocked(job, reason)
            elif job.attempts >= self.max_attempts:
                job.status = ResumeStatus.BLOCKED
                job.next_retry_at = None
                reason = str(job.result.get("error") or "resume failed")
                self._notify_blocked(
                    job,
                    f"failed after {job.attempts} attempts: {reason}",
                )
            else:
                delay = self._backoff_seconds(job.attempts, job.job_id)
                job.status = ResumeStatus.FAILED
                job.next_retry_at = (finished_at + timedelta(seconds=delay)).isoformat()
            save_registry(registry, self.registry_path)

    def tick(self) -> None:
        """Perform one scheduler iteration, failing closed on transient errors."""
        try:
            registry = load_registry(
                self.registry_path, on_quarantine=self._on_quarantine
            )
            self._sync_sessions(registry)
            usage = self._fetch_usage(registry)
            if usage is None:
                # Provider usage is unavailable this tick (server down or
                # transient fetch failure). Skip usage-dependent
                # re-evaluation so active jobs are not cancelled with false
                # reasons and paused jobs keep their provider-anchored
                # reset_at; still run any already-due jobs, which were
                # anchored by a previous successful fetch.
                logger.warning(
                    "quota usage unavailable; skipping re-evaluation this tick"
                )
                self._run_due_jobs(registry)
                save_registry(registry, self.registry_path)
                return
            now = self._utc_now()

            active_quota_ids: set[str] = set()
            for session in list(registry.sessions.values()):
                if not self._is_workspace_allowed(session.workspace_root):
                    continue
                if not self._is_registered_role(session.session_id):
                    continue
                if self._find_superseding_session(registry, session) is not None:
                    continue
                quota = detect_quota_pause(
                    session, self.session_base_dir, usage=usage, now=now
                )
                if quota is not None:
                    job = self._schedule_resume(registry, quota)
                    if job is not None:
                        active_quota_ids.add(job.job_id)
            self._cancel_stale_jobs(registry, active_quota_ids)
            self._run_due_jobs(registry)
            save_registry(registry, self.registry_path)
        except Exception as exc:
            safe_error = redact_secret_text(str(exc))
            logger.error("quota scheduler tick failed: %s", safe_error)

    def _on_quarantine(self, path: Path, reason: str) -> None:
        """Alert when a corrupt registry is quarantined."""
        safe_reason = redact_secret_text(reason, self._extra_secrets())
        logger.error("quarantined corrupt registry %s: %s", path, safe_reason)
        if self.notifier is not None:
            self.notifier.notify_blocked(
                event_id=f"registry-quarantine-{path.name}",
                session_id="registry",
                reason=f"corrupt registry moved to {path.name}: {safe_reason}",
            )

    def run(self) -> None:
        """Run the polling loop until interrupted."""
        while True:
            self.tick()
            time.sleep(self.poll_interval_seconds)


def compute_resume_time(provider_message: str, session: SessionState) -> str:
    """Public helper to compute the scheduled resume time for a session."""
    quota_type = detect_quota_type(provider_message)
    now = datetime.now(UTC)
    created = parse_timestamp(session.created_at)
    reset_at = compute_reset_at(quota_type, now, created)
    return reset_at.isoformat()
