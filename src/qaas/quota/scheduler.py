"""Detached scheduler that polls sessions and schedules reset-aware resumes."""

from __future__ import annotations

import hashlib
import json
import os
import time
from datetime import UTC, datetime
from pathlib import Path

from qaas.quota.models import (
    QuotaState,
    Registry,
    ResumeJob,
    ResumeStatus,
    SessionState,
)
from qaas.quota.monitor import detect_quota_pause
from qaas.quota.notifier import LarkNotifier
from qaas.quota.registry import load_registry, save_registry
from qaas.quota.reset import compute_reset_at, detect_quota_type
from qaas.quota.resume import ResumeError, ResumeExecutor
from qaas.quota.server import ServerInfo, get_server, list_sessions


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
        """
        self.registry_path = registry_path
        self.session_base_dir = session_base_dir
        self.kimi_dir = kimi_dir
        self.notifier = notifier
        self.executor = executor or ResumeExecutor(kimi_dir / "bin" / "kimi")
        self.poll_interval_seconds = poll_interval_seconds
        self.start_server = start_server
        self.role_map_path = role_map_path
        self._server_info: ServerInfo | None = None
        self._role_map: dict[str, str] | None = None

    def _load_role_map(self) -> dict[str, str]:
        """Load and cache the optional session-id -> role mapping."""
        if self._role_map is None:
            self._role_map = {}
            if self.role_map_path is not None and self.role_map_path.exists():
                try:
                    data = json.loads(self.role_map_path.read_text(encoding="utf-8"))
                    if isinstance(data, dict):
                        self._role_map = {str(k): str(v) for k, v in data.items() if v}
                except (OSError, json.JSONDecodeError):
                    self._role_map = {}
        return self._role_map

    def _resolve_role(self, session_id: str) -> str:
        """Resolve a session role from config, env, or self-identification."""
        role_map = self._load_role_map()
        if session_id in role_map:
            return role_map[session_id]
        if session_id == os.environ.get("KIMI_CODE_SESSION_ID"):
            return os.environ.get("KIMI_CODE_ROLE", "tdm")
        return "unknown"

    @staticmethod
    def _verify_pid(pid: int | None, workspace_root: str) -> bool:
        """Confirm a PID's cwd matches the session workspace root."""
        if pid is None:
            return False
        try:
            cwd = Path(f"/proc/{pid}/cwd").readlink()
        except OSError:
            return False
        return str(cwd) == workspace_root

    def _utc_now(self) -> datetime:
        """Return the current UTC datetime."""
        return datetime.now(UTC)

    def _ensure_server(self) -> ServerInfo | None:
        """Return a usable Kimi local server, starting one if configured."""
        if self._server_info is not None:
            return self._server_info
        try:
            self._server_info = get_server(
                self.kimi_dir,
                start=self.start_server,
            )
        except RuntimeError:
            self._server_info = None
        return self._server_info

    def _scan_filesystem_sessions(self, registry: Registry) -> None:
        """Discover sessions by scanning the session base directory."""
        if not self.session_base_dir.exists():
            return
        for workspace_dir in self.session_base_dir.iterdir():
            if not workspace_dir.is_dir():
                continue
            for session_dir in workspace_dir.iterdir():
                if not session_dir.is_dir():
                    continue
                session_id = session_dir.name
                wire = session_dir / "agents" / "main" / "wire.jsonl"
                created_at: str | None = None
                if wire.exists():
                    created_at = self._wire_created_at(wire)
                existing = registry.sessions.get(session_id)
                registry.sessions[session_id] = SessionState(
                    session_id=session_id,
                    workspace_id=workspace_dir.name,
                    workspace_root=str(session_dir),
                    pid=existing.pid if existing else None,
                    role=existing.role
                    if existing and existing.role != "unknown"
                    else self._resolve_role(session_id),
                    model=existing.model if existing else None,
                    goal_state=existing.goal_state if existing else "unknown",
                    last_checkpoint=existing.last_checkpoint if existing else None,
                    created_at=created_at
                    or (existing.created_at if existing else None),
                    updated_at=existing.updated_at if existing else None,
                    is_running=existing.is_running if existing else False,
                    pending_interaction=existing.pending_interaction
                    if existing
                    else False,
                )

    @staticmethod
    def _wire_created_at(wire_path: Path) -> str | None:
        """Return the created_at timestamp from a wire.jsonl header."""
        try:
            with wire_path.open("r", encoding="utf-8", errors="replace") as handle:
                first = handle.readline()
            record = json.loads(first)
            ts = record.get("created_at")
            if isinstance(ts, int):
                return datetime.fromtimestamp(ts / 1000, tz=UTC).isoformat()
            if isinstance(ts, str):
                return ts
        except (OSError, json.JSONDecodeError):
            pass
        return None

    def _sync_sessions(self, registry: Registry) -> None:
        """Update the registry with currently listed Kimi sessions."""
        self._scan_filesystem_sessions(registry)
        server = self._ensure_server()
        if server is None:
            return
        for raw in list_sessions(server):
            session_id = raw.get("id")
            if session_id is None:
                continue
            existing = registry.sessions.get(session_id)
            workspace_id = raw.get(
                "workspace_id", existing.workspace_id if existing else ""
            )
            workspace_root = raw.get(
                "workspace_root",
                existing.workspace_root if existing else "",
            )
            pid = raw.get("pid", existing.pid if existing else None)
            role = (
                existing.role
                if existing and existing.role != "unknown"
                else self._resolve_role(session_id)
            )
            is_running = raw.get("activity") == "active"
            if is_running and not self._verify_pid(pid, workspace_root):
                is_running = False
            registry.sessions[session_id] = SessionState(
                session_id=session_id,
                workspace_id=workspace_id,
                workspace_root=workspace_root,
                pid=pid,
                role=role,
                model=existing.model if existing else None,
                goal_state=existing.goal_state if existing else "unknown",
                last_checkpoint=existing.last_checkpoint if existing else None,
                created_at=raw.get(
                    "created_at", existing.created_at if existing else None
                ),
                updated_at=raw.get(
                    "updated_at", existing.updated_at if existing else None
                ),
                is_running=is_running,
                pending_interaction=raw.get("pending_interaction", False),
            )

    def _job_id(self, session_id: str, reset_at: str) -> str:
        """Return a deterministic job id for a session/reset pair."""
        digest = hashlib.sha256(f"{session_id}:{reset_at}".encode()).hexdigest()
        return f"qr-{digest[:16]}"

    def _schedule_resume(
        self, registry: Registry, quota: QuotaState
    ) -> ResumeJob | None:
        """Create or return an existing resume job for a quota state."""
        job_id = self._job_id(quota.session_id, quota.reset_at)
        existing = registry.jobs.get(job_id)
        if existing is not None:
            return existing

        now = self._utc_now().isoformat()
        job = ResumeJob(
            job_id=job_id,
            session_id=quota.session_id,
            scheduled_for=quota.reset_at,
            status=ResumeStatus.SCHEDULED,
            created_at=now,
        )
        registry.jobs[job_id] = job
        if self.notifier is not None:
            self.notifier.notify_scheduled(
                event_id=job_id,
                session_id=quota.session_id,
                reset_at=quota.reset_at,
                job_id=job_id,
            )
        return job

    def _run_due_jobs(self, registry: Registry) -> None:
        """Execute any resume jobs whose reset time has passed."""
        now = self._utc_now()
        for job in list(registry.jobs.values()):
            if job.status not in (ResumeStatus.SCHEDULED, ResumeStatus.FAILED):
                continue
            scheduled = datetime.fromisoformat(job.scheduled_for)
            if scheduled > now:
                continue
            session = registry.sessions.get(job.session_id)
            if session is not None and session.is_running:
                job.status = ResumeStatus.SKIPPED
                job.result = {"reason": "session already running"}
                continue

            job.status = ResumeStatus.RUNNING
            job.executed_at = now.isoformat()
            try:
                result = self.executor.run(job.session_id)
            except ResumeError as exc:
                result = {"returncode": -1, "error": str(exc)}
            job.result = result
            job.status = (
                ResumeStatus.SUCCEEDED
                if result.get("returncode") == 0
                else ResumeStatus.FAILED
            )
            if self.notifier is not None:
                self.notifier.notify_recovered(
                    event_id=job.job_id,
                    session_id=job.session_id,
                    job_id=job.job_id,
                    result=result,
                )

    def tick(self) -> None:
        """Perform one scheduler iteration."""
        registry = load_registry(self.registry_path)
        self._sync_sessions(registry)

        for session in list(registry.sessions.values()):
            quota = detect_quota_pause(session, self.session_base_dir)
            if quota is not None:
                self._schedule_resume(registry, quota)

        self._run_due_jobs(registry)
        save_registry(registry, self.registry_path)

    def run(self) -> None:
        """Run the polling loop until interrupted."""
        while True:
            self.tick()
            time.sleep(self.poll_interval_seconds)


def compute_resume_time(provider_message: str, session: SessionState) -> str:
    """Public helper to compute the scheduled resume time for a session."""
    quota_type = detect_quota_type(provider_message)
    now = datetime.now(UTC)
    created = (
        datetime.fromisoformat(session.created_at)
        if session.created_at is not None
        else None
    )
    reset_at = compute_reset_at(quota_type, now, created)
    return reset_at.isoformat()
