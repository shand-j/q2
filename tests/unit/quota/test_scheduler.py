import json
import os
import urllib.error
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from qaas.quota import scheduler as scheduler_module
from qaas.quota.models import (
    QuotaState,
    QuotaType,
    QuotaWindowUsage,
    Registry,
    ResumeJob,
    ResumeStatus,
    SessionState,
)
from qaas.quota.registry import load_registry, save_registry
from qaas.quota.resume import ResumeError, ResumeExecutor
from qaas.quota.scheduler import QuotaScheduler, compute_resume_time
from qaas.quota.server import KimiServerError, ServerInfo

SERVER = ServerInfo("127.0.0.1", 7789, "synthetic-server-token-0123456789")


class FakeExecutor(ResumeExecutor):
    """Resume executor that records calls without running a real binary."""

    def __init__(
        self,
        returncode: int = 0,
        raise_error: bool = False,
        verified: bool = True,
        extra: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(Path("/nonexistent/kimi"))
        self.calls: list[str] = []
        self._returncode = returncode
        self._raise_error = raise_error
        self._verified = verified
        self._extra = extra or {}
        self.on_run: Any = None

    def run(
        self,
        session: SessionState | str,
        server: ServerInfo | None = None,
        workspace_root: str | None = None,
    ) -> dict[str, Any]:
        sid = session.session_id if isinstance(session, SessionState) else session
        self.calls.append(sid)
        if self.on_run is not None:
            self.on_run()
        if self._raise_error:
            raise ResumeError("simulated failure")
        return {
            "returncode": self._returncode,
            "verified": self._verified,
            "timed_out": False,
            **self._extra,
        }


class FakeNotifier:
    """Records notification calls instead of sending them."""

    def __init__(self) -> None:
        self.scheduled: list[dict[str, Any]] = []
        self.recovered: list[dict[str, Any]] = []
        self.blocked: list[dict[str, Any]] = []

    def notify_scheduled(self, **kwargs: Any) -> dict[str, Any]:
        self.scheduled.append(kwargs)
        return kwargs

    def notify_recovered(self, **kwargs: Any) -> dict[str, Any]:
        self.recovered.append(kwargs)
        return kwargs

    def notify_blocked(self, **kwargs: Any) -> dict[str, Any]:
        self.blocked.append(kwargs)
        return kwargs


def _make_scheduler(
    tmp_path: Path,
    executor: ResumeExecutor | None = None,
    notifier: FakeNotifier | None = None,
    **kwargs: Any,
) -> QuotaScheduler:
    return QuotaScheduler(
        registry_path=tmp_path / "registry.json",
        session_base_dir=tmp_path / "sessions",
        kimi_dir=tmp_path / ".kimi-code",
        executor=executor or FakeExecutor(),
        notifier=notifier or FakeNotifier(),
        poll_interval_seconds=1.0,
        **kwargs,
    )


def _due_job(
    scheduler: QuotaScheduler,
    registry: Registry,
    session_id: str,
    scheduled_for: datetime | None = None,
) -> ResumeJob:
    when = (scheduled_for or datetime.now(UTC) - timedelta(minutes=1)).isoformat()
    job = ResumeJob(
        job_id=scheduler._job_id(session_id, when),
        session_id=session_id,
        scheduled_for=when,
        status=ResumeStatus.SCHEDULED,
        created_at=when,
    )
    registry.jobs[job.job_id] = job
    return job


def test_compute_resume_time(paused_session: SessionState) -> None:
    reset_at = compute_resume_time(
        "You've reached your 5-hour usage limit", paused_session
    )
    parsed = datetime.fromisoformat(reset_at)
    now = datetime.now(UTC)
    assert now + timedelta(hours=5) <= parsed <= now + timedelta(hours=5, minutes=3)


def test_deduplicated_job_id_is_deterministic(tmp_path: Path) -> None:
    scheduler = _make_scheduler(tmp_path)
    assert scheduler._job_id(
        "session_abc", "2026-12-16T03:52:20+00:00"
    ) == scheduler._job_id("session_abc", "2026-12-16T03:52:20+00:00")
    assert scheduler._job_id(
        "session_abc", "2026-12-16T03:52:20+00:00"
    ) != scheduler._job_id("session_def", "2026-12-16T03:52:20+00:00")


def test_schedule_resume_creates_job_and_notifies(tmp_path: Path) -> None:
    notifier = FakeNotifier()
    scheduler = _make_scheduler(tmp_path, notifier=notifier)
    registry = Registry()
    quota = QuotaState(
        session_id="session_abc",
        quota_type=QuotaType.FIVE_HOUR,
        detected_at="2026-12-15T22:52:20+00:00",
        reset_at="2026-12-16T03:52:20+00:00",
        provider_message="5-hour limit",
    )
    job1 = scheduler._schedule_resume(registry, quota)
    job2 = scheduler._schedule_resume(registry, quota)
    assert job1 is not None and job1.job_id == job2.job_id
    assert len(notifier.scheduled) == 1


def test_role_map_reloads_dynamically_on_mtime_change(tmp_path: Path) -> None:
    role_map = tmp_path / "roles.json"
    role_map.write_text('{"session_lead": "lead"}')
    scheduler = _make_scheduler(tmp_path, role_map_path=role_map)
    assert scheduler._resolve_role("session_lead") == "lead"
    assert scheduler._resolve_role("session_new") == "unknown"

    role_map.write_text('{"session_new": "worker"}')
    future = role_map.stat().st_mtime_ns + 1_000_000
    os.utime(role_map, ns=(future, future))
    assert scheduler._resolve_role("session_new") == "worker"
    assert scheduler._resolve_role("session_lead") == "unknown"


def test_role_map_corrupt_ignored(tmp_path: Path) -> None:
    role_map = tmp_path / "roles.json"
    role_map.write_text("not json")
    scheduler = _make_scheduler(tmp_path, role_map_path=role_map)
    assert scheduler._load_role_map() == {}


@pytest.mark.parametrize(
    ("objective", "expected"),
    [
        ("Act as Technical Delivery Manager for shand-j/q2", "tdm"),
        ("Lead the clean shand-j/q2 Railway-first delivery", "lead"),
        ("Maintain the lark event router", "lark"),
        ("Execute as a specialist worker on PRD-002", "worker"),
    ],
)
def test_role_inferred_from_wire_metadata(
    tmp_path: Path, session_factory: Any, objective: str, expected: str
) -> None:
    session_dir, _ = session_factory(
        records=[{"type": "goal.create", "goalId": "g1", "objective": objective}]
    )
    scheduler = _make_scheduler(tmp_path)
    assert scheduler._resolve_role(session_dir.name, session_dir) == expected


def test_role_infers_tdm_from_environment(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.setenv("KIMI_CODE_SESSION_ID", "session_tdm")
    monkeypatch.setenv("KIMI_CODE_ROLE", "tdm")
    scheduler = _make_scheduler(tmp_path)
    assert scheduler._resolve_role("session_tdm") == "tdm"


def test_pid_verification_rejects_non_kimi_process(tmp_path: Path) -> None:
    scheduler = _make_scheduler(tmp_path)
    assert scheduler._verify_pid(None, str(tmp_path)) is False
    assert scheduler._verify_pid(os.getpid(), str(tmp_path)) is False


def test_pending_interaction_none_string_does_not_block(
    tmp_path: Path, session_factory: Any
) -> None:
    executor = FakeExecutor()
    scheduler = _make_scheduler(tmp_path, executor=executor)
    _, session = session_factory(fixture="wire_quota_paused.jsonl")
    _write_roles(tmp_path / ".kimi-code", {session.session_id: "worker"})
    session.pending_interaction = "none"
    session.is_running = False
    registry = Registry(sessions={session.session_id: session})
    job = _due_job(scheduler, registry, session.session_id)
    scheduler._run_due_jobs(registry)
    assert job.status == ResumeStatus.SUCCEEDED
    assert executor.calls == [session.session_id]


def test_pending_approval_interaction_skips_resume(
    tmp_path: Path, session_factory: Any
) -> None:
    executor = FakeExecutor()
    scheduler = _make_scheduler(tmp_path, executor=executor)
    _, session = session_factory(fixture="wire_quota_paused.jsonl")
    _write_roles(tmp_path / ".kimi-code", {session.session_id: "worker"})
    session.pending_interaction = "approval"
    session.is_running = False
    registry = Registry(sessions={session.session_id: session})
    job = _due_job(scheduler, registry, session.session_id)
    scheduler._run_due_jobs(registry)
    assert job.status == ResumeStatus.SKIPPED
    assert executor.calls == []


def test_running_state_is_persisted_before_executor_runs(
    tmp_path: Path, session_factory: Any
) -> None:
    executor = FakeExecutor()
    notifier = FakeNotifier()
    scheduler = _make_scheduler(tmp_path, executor=executor, notifier=notifier)
    _, session = session_factory(fixture="wire_quota_paused.jsonl")
    _write_roles(tmp_path / ".kimi-code", {session.session_id: "worker"})
    session.is_running = False
    registry = Registry(sessions={session.session_id: session})
    job = _due_job(scheduler, registry, session.session_id)
    save_registry(registry, scheduler.registry_path)

    observed: list[tuple[str, int]] = []

    def _inspect_disk() -> None:
        on_disk = load_registry(scheduler.registry_path)
        persisted = on_disk.jobs[job.job_id]
        observed.append((persisted.status.value, persisted.attempts))

    executor.on_run = _inspect_disk
    scheduler._run_due_jobs(registry)
    assert observed == [("running", 1)]
    assert job.status == ResumeStatus.SUCCEEDED
    assert len(notifier.recovered) == 1


def test_unverified_zero_returncode_is_not_marked_succeeded(
    tmp_path: Path, session_factory: Any
) -> None:
    executor = FakeExecutor(returncode=0, verified=False)
    notifier = FakeNotifier()
    scheduler = _make_scheduler(tmp_path, executor=executor, notifier=notifier)
    _, session = session_factory(fixture="wire_quota_paused.jsonl")
    _write_roles(tmp_path / ".kimi-code", {session.session_id: "worker"})
    session.is_running = False
    registry = Registry(sessions={session.session_id: session})
    job = _due_job(scheduler, registry, session.session_id)
    scheduler._run_due_jobs(registry)
    assert job.status == ResumeStatus.FAILED
    assert notifier.recovered == []


def test_failed_retries_use_exponential_backoff_cap_and_notify_blocked(
    tmp_path: Path, session_factory: Any, monkeypatch: Any
) -> None:
    current = datetime(2026, 12, 16, 3, 0, 0, tzinfo=UTC)
    executor = FakeExecutor(returncode=-1, verified=False, extra={"error": "boom"})
    notifier = FakeNotifier()
    scheduler = _make_scheduler(
        tmp_path,
        executor=executor,
        notifier=notifier,
        max_attempts=3,
        retry_base_seconds=60.0,
        retry_max_seconds=900.0,
    )
    monkeypatch.setattr(scheduler, "_utc_now", lambda: current)
    monkeypatch.setattr(scheduler, "_ensure_server", lambda: None)
    _, session = session_factory(fixture="wire_quota_paused.jsonl")
    _write_roles(tmp_path / ".kimi-code", {session.session_id: "worker"})
    session.is_running = False
    registry = Registry(sessions={session.session_id: session})
    job = _due_job(
        scheduler, registry, session.session_id, current - timedelta(minutes=1)
    )

    scheduler._run_due_jobs(registry)
    assert job.status == ResumeStatus.FAILED
    assert job.attempts == 1
    retry1 = datetime.fromisoformat(job.next_retry_at or "")
    assert 60.0 <= (retry1 - current).total_seconds() <= 70.0

    # Tick before backoff expires must NOT re-run the job.
    scheduler._run_due_jobs(registry)
    assert executor.calls == [session.session_id]

    # Advance past first backoff -> attempt 2 gets ~120s backoff.
    current = retry1 + timedelta(seconds=1)
    scheduler._run_due_jobs(registry)
    assert job.status == ResumeStatus.FAILED
    assert job.attempts == 2
    retry2 = datetime.fromisoformat(job.next_retry_at or "")
    assert 120.0 <= (retry2 - current).total_seconds() <= 130.0

    # Advance past second backoff -> attempt 3 exhausts cap and blocks.
    current = retry2 + timedelta(seconds=1)
    scheduler._run_due_jobs(registry)
    assert job.status == ResumeStatus.BLOCKED
    assert job.attempts == 3
    assert len(notifier.blocked) == 1
    assert "3 attempts" in notifier.blocked[0]["reason"]

    # Further ticks never execute or re-notify.
    current += timedelta(hours=1)
    scheduler._run_due_jobs(registry)
    assert len(executor.calls) == 3
    assert len(notifier.blocked) == 1


def test_crash_mid_resume_recovers_running_job_without_blind_reexecute(
    tmp_path: Path, session_factory: Any
) -> None:
    executor = FakeExecutor(returncode=-1, verified=False)
    scheduler = _make_scheduler(tmp_path, executor=executor, max_attempts=3)
    _, session = session_factory(fixture="wire_quota_paused.jsonl")
    session.is_running = False
    now = datetime.now(UTC)
    job = ResumeJob(
        job_id="qr-crashed",
        session_id=session.session_id,
        scheduled_for=(now - timedelta(minutes=5)).isoformat(),
        status=ResumeStatus.RUNNING,
        created_at=(now - timedelta(minutes=5)).isoformat(),
        executed_at=now.isoformat(),
        attempts=1,
    )
    registry = Registry(sessions={session.session_id: session}, jobs={job.job_id: job})
    scheduler._run_due_jobs(registry)
    assert job.status == ResumeStatus.FAILED
    assert job.attempts == 1
    assert job.result["error"] == "scheduler restarted while job was RUNNING"
    assert executor.calls == []


def test_stale_jobs_cancelled_when_goal_completes_or_resumes(
    tmp_path: Path, session_factory: Any, monkeypatch: Any
) -> None:
    notifier = FakeNotifier()
    scheduler = _make_scheduler(tmp_path, notifier=notifier)
    session_dir, session = session_factory(fixture="wire_quota_paused.jsonl")
    wire = session_dir / "agents" / "main" / "wire.jsonl"
    session.is_running = False
    role_map = tmp_path / "roles.json"
    role_map.write_text(json.dumps({session.session_id: "tdm"}))
    scheduler.role_map_path = role_map
    registry = Registry(sessions={session.session_id: session})
    job = _due_job(
        scheduler, registry, session.session_id, datetime.now(UTC) + timedelta(hours=1)
    )
    monkeypatch.setattr(scheduler, "_ensure_server", lambda: None)
    monkeypatch.setattr(scheduler, "_fetch_usage", lambda _r: [])
    save_registry(registry, scheduler.registry_path)

    # Goal completes -> pending job is cancelled on tick.
    with wire.open("a", encoding="utf-8") as fh:
        fh.write(
            '{"type": "goal.update", "status": "complete"}\n{"type": "goal.clear"}\n'
        )
    scheduler.tick()
    loaded = load_registry(scheduler.registry_path)
    assert loaded.jobs[job.job_id].status == ResumeStatus.CANCELLED
    assert loaded.jobs[job.job_id].result["cancel_reason"] in (
        "goal is complete",
        "goal is cleared",
    )


def test_newer_reset_at_supersedes_and_cancels_older_job(tmp_path: Path) -> None:
    scheduler = _make_scheduler(tmp_path)
    registry = Registry()
    old = QuotaState(
        session_id="session_abc",
        quota_type=QuotaType.FIVE_HOUR,
        detected_at="2026-12-16T01:00:00+00:00",
        reset_at="2026-12-16T06:00:00+00:00",
        provider_message="5-hour limit",
    )
    new = QuotaState(
        session_id="session_abc",
        quota_type=QuotaType.MONTHLY,
        detected_at="2026-12-16T01:05:00+00:00",
        reset_at="2026-12-20T00:00:00+00:00",
        provider_message="monthly limit",
    )
    old_job = scheduler._schedule_resume(registry, old)
    new_job = scheduler._schedule_resume(registry, new)
    assert old_job is not None and new_job is not None
    assert old_job.status == ResumeStatus.CANCELLED
    assert new_job.job_id in old_job.result["cancel_reason"]
    assert new_job.status == ResumeStatus.SCHEDULED


def test_tick_with_usage_schedules_only_paused_not_active_or_completed(
    tmp_path: Path, session_factory: Any, monkeypatch: Any
) -> None:
    lead_id = "session_987943b8-74b2-4429-966f-e915d5f595fc"
    tdm_id = "session_84bc88ca-797f-4f2f-9241-e503e8513602"
    paused_id = "session_3e43351c-51b1-4b36-8bfb-627799bbca5c"

    session_factory(lead_id, fixture="wire_active_with_quoted_tool_result.jsonl")
    session_factory(tdm_id, fixture="wire_completed_with_quoted_tool_result.jsonl")
    session_factory(paused_id, fixture="wire_quota_paused.jsonl")
    unregistered_id = "session_unregistered_paused"
    session_factory(unregistered_id, fixture="wire_quota_paused.jsonl")
    session_factory(
        "session_legacy_paused",
        fixture="wire_quota_paused.jsonl",
    )
    kimi_dir = tmp_path / ".kimi-code"
    kimi_dir.mkdir(parents=True, exist_ok=True)
    (kimi_dir / "session_index.jsonl").write_text(
        json.dumps(
            {
                "sessionId": "session_legacy_paused",
                "sessionDir": str(
                    tmp_path / "sessions" / "wd_test" / "session_legacy_paused"
                ),
                "workDir": "/root/q-agent",
            }
        )
        + "\n"
    )
    (kimi_dir / "quota-roles.json").write_text(
        json.dumps(
            {
                lead_id: "lead",
                tdm_id: "tdm",
                paused_id: "worker",
                "session_legacy_paused": "worker",
            }
        )
    )

    notifier = FakeNotifier()
    scheduler = _make_scheduler(tmp_path, notifier=notifier)
    scheduler._server_info = SERVER
    monkeypatch.setattr(
        scheduler_module,
        "list_sessions",
        lambda _info: [
            {
                "id": lead_id,
                "workspace_id": "wd_test",
                "workspace_root": "/root/q2",
                "activity": "idle",
                "pending_interaction": "none",
            },
            {
                "id": tdm_id,
                "workspace_id": "wd_test",
                "workspace_root": "/root/q2",
                "activity": "idle",
                "pending_interaction": "none",
                "last_turn_outcome": "completed",
            },
        ],
    )
    monkeypatch.setattr(
        scheduler_module,
        "get_live_lock_holder",
        lambda _k, sid, _w: (
            type("Lock", (), {"pid": 63738})() if sid == lead_id else None
        ),
    )
    monkeypatch.setattr(
        scheduler_module,
        "get_oauth_usage",
        lambda _info: [
            QuotaWindowUsage(
                QuotaType.FIVE_HOUR, 0.95, "2026-12-16T05:31:35Z", "limit5h"
            ),
            QuotaWindowUsage(
                QuotaType.MONTHLY, 0.62, "2026-12-20T00:00:00Z", "monthTotal"
            ),
        ],
    )
    scheduler.tick()
    registry = load_registry(scheduler.registry_path)
    target_sessions = {j.session_id for j in registry.jobs.values()}
    assert lead_id not in target_sessions
    assert tdm_id not in target_sessions
    assert unregistered_id not in target_sessions
    assert "session_legacy_paused" not in target_sessions
    assert target_sessions == {paused_id}
    job = next(iter(registry.jobs.values()))
    reset_dt = datetime.fromisoformat(job.scheduled_for)
    provider = datetime(2026, 12, 16, 5, 31, 35, tzinfo=UTC)
    assert 60.0 <= (reset_dt - provider).total_seconds() <= 120.0
    assert registry.usage["limit5h"]["used_ratio"] == 0.95


def test_tick_survives_server_connection_refused_and_recovers_next_tick(
    tmp_path: Path, session_factory: Any, monkeypatch: Any
) -> None:
    session_factory(fixture="wire_quota_paused.jsonl")
    scheduler = _make_scheduler(tmp_path)
    scheduler._server_info = SERVER
    err = urllib.error.URLError(ConnectionRefusedError("connection refused"))
    with monkeypatch.context() as m:
        m.setattr("urllib.request.urlopen", lambda *a, **k: (_ for _ in ()).throw(err))
        scheduler.tick()
    assert scheduler._server_info is None

    calls = {"count": 0}

    def _flaky_list(_info: ServerInfo) -> list[dict[str, Any]]:
        calls["count"] += 1
        raise KimiServerError("401 unauthorized")

    scheduler._server_info = SERVER
    monkeypatch.setattr(scheduler_module, "list_sessions", _flaky_list)
    scheduler.tick()
    assert calls["count"] == 1
    assert scheduler._server_info is None


def test_tick_quarantines_corrupt_registry_and_alerts(tmp_path: Path) -> None:
    notifier = FakeNotifier()
    scheduler = _make_scheduler(tmp_path, notifier=notifier)
    scheduler.registry_path.write_text("{corrupt")
    scheduler.tick()
    assert list(tmp_path.glob("registry.json.corrupt-*"))
    assert len(notifier.blocked) == 1
    assert notifier.blocked[0]["session_id"] == "registry"


def test_child_stdout_stderr_redacted_before_registry_storage(
    tmp_path: Path, session_factory: Any
) -> None:
    secret = "syntheticregistrysecret987654"
    executor = FakeExecutor(
        returncode=-1,
        verified=False,
        extra={"stdout": f"Bearer {secret}", "stderr": f"token={secret}"},
    )
    scheduler = _make_scheduler(tmp_path, executor=executor)
    scheduler._server_info = ServerInfo("127.0.0.1", 7789, secret)
    _, session = session_factory(fixture="wire_quota_paused.jsonl")
    _write_roles(tmp_path / ".kimi-code", {session.session_id: "worker"})
    session.is_running = False
    registry = Registry(sessions={session.session_id: session})
    job = _due_job(scheduler, registry, session.session_id)
    scheduler._run_due_jobs(registry)
    raw = scheduler.registry_path.read_text()
    assert secret not in raw
    assert job.result["stdout"] != f"Bearer {secret}"


def test_sync_sessions_without_server_keeps_filesystem_sessions(
    tmp_path: Path, session_factory: Any
) -> None:
    _, session = session_factory(fixture="wire_quota_paused.jsonl")
    scheduler = _make_scheduler(tmp_path)
    registry = Registry()
    scheduler._sync_sessions(registry)
    assert session.session_id in registry.sessions
    synced = registry.sessions[session.session_id]
    assert synced.goal_state == "paused"
    assert synced.is_running is False


def test_ensure_server_handles_runtime_error(tmp_path: Path) -> None:
    scheduler = _make_scheduler(tmp_path)
    assert scheduler._ensure_server() is None


def test_recover_interrupted_jobs_marks_succeeded_if_wire_became_active(
    tmp_path: Path, session_factory: Any
) -> None:
    scheduler = _make_scheduler(tmp_path)
    session_dir, session = session_factory(
        records=[
            {"type": "goal.create", "goalId": "g1", "time": 1797369344904},
            {"type": "goal.update", "status": "active", "time": 1797369345000},
        ]
    )
    assert session_dir is not None
    now = datetime.now(UTC)
    job = ResumeJob(
        job_id="qr-running-ok",
        session_id=session.session_id,
        scheduled_for=now.isoformat(),
        status=ResumeStatus.RUNNING,
        created_at=now.isoformat(),
        attempts=1,
    )
    registry = Registry(sessions={session.session_id: session}, jobs={job.job_id: job})
    scheduler._recover_interrupted_jobs(registry, now)
    assert job.status == ResumeStatus.SUCCEEDED
    assert job.result["recovered_after_restart"] is True


def test_recover_interrupted_jobs_blocks_when_attempts_exhausted(
    tmp_path: Path, session_factory: Any
) -> None:
    notifier = FakeNotifier()
    scheduler = _make_scheduler(tmp_path, notifier=notifier, max_attempts=2)
    _, session = session_factory(fixture="wire_quota_paused.jsonl")
    now = datetime.now(UTC)
    job = ResumeJob(
        job_id="qr-running-blocked",
        session_id=session.session_id,
        scheduled_for=now.isoformat(),
        status=ResumeStatus.RUNNING,
        created_at=now.isoformat(),
        attempts=2,
    )
    registry = Registry(sessions={session.session_id: session}, jobs={job.job_id: job})
    scheduler._recover_interrupted_jobs(registry, now)
    assert job.status == ResumeStatus.BLOCKED
    assert len(notifier.blocked) == 1


def test_run_due_jobs_skips_live_lock_and_cancels_missing_session(
    tmp_path: Path, session_factory: Any, monkeypatch: Any
) -> None:
    executor = FakeExecutor()
    scheduler = _make_scheduler(tmp_path, executor=executor)
    _, session = session_factory(fixture="wire_quota_paused.jsonl")
    _write_roles(tmp_path / ".kimi-code", {session.session_id: "worker"})
    session.is_running = False
    registry = Registry(sessions={session.session_id: session})
    locked_job = _due_job(scheduler, registry, session.session_id)
    missing_job = ResumeJob(
        job_id="qr-missing",
        session_id="session_gone",
        scheduled_for=(datetime.now(UTC) - timedelta(minutes=1)).isoformat(),
        status=ResumeStatus.SCHEDULED,
        created_at=datetime.now(UTC).isoformat(),
    )
    registry.jobs[missing_job.job_id] = missing_job
    monkeypatch.setattr(
        scheduler_module,
        "get_live_lock_holder",
        lambda _k, sid, _w: (
            type("Lock", (), {"pid": 999})() if sid == session.session_id else None
        ),
    )
    scheduler._run_due_jobs(registry)
    assert locked_job.status == ResumeStatus.SKIPPED
    assert locked_job.result["reason"] == "session already running"
    assert missing_job.status == ResumeStatus.CANCELLED
    assert executor.calls == []


def test_run_due_jobs_handles_resume_error_and_non_retryable_block(
    tmp_path: Path, session_factory: Any
) -> None:
    raising = FakeExecutor(raise_error=True)
    notifier = FakeNotifier()
    scheduler = _make_scheduler(tmp_path, executor=raising, notifier=notifier)
    _, session = session_factory(fixture="wire_quota_paused.jsonl")
    _write_roles(tmp_path / ".kimi-code", {session.session_id: "worker"})
    session.is_running = False
    registry = Registry(sessions={session.session_id: session})
    job = _due_job(scheduler, registry, session.session_id)
    scheduler._run_due_jobs(registry)
    assert job.status == ResumeStatus.FAILED
    assert job.result["error"] == "simulated failure"

    permanent = FakeExecutor(
        returncode=-1,
        verified=False,
        extra={"retryable": False, "reason": "goal_not_resumable"},
    )
    scheduler.executor = permanent
    job2 = _due_job(
        scheduler,
        registry,
        session.session_id,
        datetime.now(UTC) - timedelta(minutes=2),
    )
    scheduler._run_due_jobs(registry)
    assert job2.status == ResumeStatus.BLOCKED
    assert len(notifier.blocked) == 1


def test_schedule_resume_tolerates_small_provider_reset_fluctuation(
    tmp_path: Path,
) -> None:
    notifier = FakeNotifier()
    scheduler = _make_scheduler(tmp_path, notifier=notifier)
    registry = Registry()
    first = QuotaState(
        session_id="session_abc",
        quota_type=QuotaType.FIVE_HOUR,
        detected_at="2026-12-16T02:00:00+00:00",
        reset_at="2026-12-16T05:31:35+00:00",
        provider_message="5-hour limit",
    )
    fluctuated = QuotaState(
        session_id="session_abc",
        quota_type=QuotaType.FIVE_HOUR,
        detected_at="2026-12-16T02:01:00+00:00",
        reset_at="2026-12-16T05:31:34+00:00",
        provider_message="5-hour limit",
    )
    job1 = scheduler._schedule_resume(registry, first)
    job2 = scheduler._schedule_resume(registry, fluctuated)
    assert job1 is job2
    assert job1 is not None and job1.status == ResumeStatus.SCHEDULED
    assert len(notifier.scheduled) == 1


def test_schedule_resume_reactivates_cancelled_job_on_reset_flap(
    tmp_path: Path,
) -> None:
    scheduler = _make_scheduler(tmp_path)
    registry = Registry()
    first = QuotaState(
        session_id="session_abc",
        quota_type=QuotaType.FIVE_HOUR,
        detected_at="2026-12-16T02:00:00+00:00",
        reset_at="2026-12-16T05:31:35+00:00",
        provider_message="5-hour limit",
    )
    second = QuotaState(
        session_id="session_abc",
        quota_type=QuotaType.FIVE_HOUR,
        detected_at="2026-12-16T02:01:00+00:00",
        reset_at="2026-12-16T05:31:00+00:00",
        provider_message="5-hour limit",
    )
    job1 = scheduler._schedule_resume(registry, first)
    job2 = scheduler._schedule_resume(registry, second)
    assert job1 is not None and job2 is not None
    assert job1.status == ResumeStatus.CANCELLED
    reactivated = scheduler._schedule_resume(registry, first)
    assert reactivated is job1
    assert job1.status == ResumeStatus.SCHEDULED
    assert job2.status == ResumeStatus.CANCELLED


def test_run_loop_ticks_until_interrupted(tmp_path: Path, monkeypatch: Any) -> None:
    scheduler = _make_scheduler(tmp_path)
    ticks: list[int] = []
    monkeypatch.setattr(scheduler, "tick", lambda: ticks.append(1))

    def _stop(_seconds: float) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr("time.sleep", _stop)
    with pytest.raises(KeyboardInterrupt):
        scheduler.run()
    assert ticks == [1]


def test_transient_usage_failure_skips_reevaluation_and_retains_jobs(
    tmp_path: Path, session_factory: Any, monkeypatch: Any
) -> None:
    """F2 regression: a transient get_oauth_usage outage must not cancel
    active jobs with a false reason nor re-anchor paused jobs into the past.

    Reproduces the QA 3-tick scenario: tick 1 schedules two jobs, tick 2
    raises KimiServerError, tick 3 restores usage. Jobs, anchors, and
    notifications must remain unchanged across the outage.
    """
    active_id = "session_active_approaching"
    paused_id = "session_paused_waiting"
    session_factory(active_id, fixture="wire_active_with_quoted_tool_result.jsonl")
    session_factory(paused_id, fixture="wire_quota_paused.jsonl")
    kimi_dir = tmp_path / ".kimi-code"
    kimi_dir.mkdir(parents=True, exist_ok=True)
    (kimi_dir / "quota-roles.json").write_text(
        json.dumps({active_id: "tdm", paused_id: "lead"})
    )
    windows = [
        QuotaWindowUsage(QuotaType.FIVE_HOUR, 0.85, "2026-12-16T05:31:35Z", "limit5h"),
    ]
    calls = {"count": 0}

    def _flaky_usage(_info: ServerInfo) -> list[QuotaWindowUsage]:
        calls["count"] += 1
        if calls["count"] == 2:
            raise KimiServerError("synthetic provider outage")
        return windows

    executor = FakeExecutor()
    notifier = FakeNotifier()
    scheduler = _make_scheduler(tmp_path, executor=executor, notifier=notifier)
    scheduler._server_info = SERVER
    monkeypatch.setattr(scheduler_module, "list_sessions", lambda _info: [])
    monkeypatch.setattr(scheduler_module, "get_oauth_usage", _flaky_usage)
    now = datetime(2026, 12, 16, 3, 0, 0, tzinfo=UTC)
    monkeypatch.setattr(scheduler, "_utc_now", lambda: now)

    # Tick 1: one preventive job (active, 85%) + one paused job, both
    # anchored at the provider reset in the future.
    scheduler.tick()
    registry = load_registry(scheduler.registry_path)
    assert len(registry.jobs) == 2
    assert len(notifier.scheduled) == 2
    job_ids = set(registry.jobs)
    anchors = {jid: registry.jobs[jid].scheduled_for for jid in job_ids}

    # Tick 2: usage fetch fails transiently -> skip usage-dependent
    # re-evaluation; retain jobs and provider-anchored reset_at.
    scheduler.tick()
    registry = load_registry(scheduler.registry_path)
    assert set(registry.jobs) == job_ids
    for jid in job_ids:
        job = registry.jobs[jid]
        assert job.status == ResumeStatus.SCHEDULED
        assert job.scheduled_for == anchors[jid]
        assert "cancel_reason" not in job.result
    assert len(notifier.scheduled) == 2
    assert executor.calls == []

    # Tick 3: usage restored -> same jobs reactivated in place, no churn.
    scheduler.tick()
    registry = load_registry(scheduler.registry_path)
    assert set(registry.jobs) == job_ids
    for jid in job_ids:
        assert registry.jobs[jid].status == ResumeStatus.SCHEDULED
    assert len(notifier.scheduled) == 2
    assert executor.calls == []


def _write_roles(kimi_dir: Path, mapping: dict[str, str]) -> None:
    kimi_dir.mkdir(parents=True, exist_ok=True)
    (kimi_dir / "quota-roles.json").write_text(json.dumps(mapping), encoding="utf-8")


def test_b6b_newer_active_same_role_same_workspace_blocks_schedule(
    tmp_path: Path, session_factory: Any, monkeypatch: Any
) -> None:
    """B6b regression (QA repro): an old quota-paused Lead must not be
    scheduled when a newer active Lead exists in the same workspace_root."""
    shared_root = tmp_path / "workspaces" / "shared-q2"
    session_factory(
        "session_old_lead",
        workspace_root=shared_root,
        fixture="wire_quota_paused.jsonl",
        created_at="2026-12-15T22:35:44.904000+00:00",
    )
    session_factory(
        "session_new_lead",
        workspace_root=shared_root,
        fixture="wire_active_with_quoted_tool_result.jsonl",
        created_at="2026-12-16T03:40:30.375000+00:00",
    )
    _write_roles(
        tmp_path / ".kimi-code",
        {"session_old_lead": "lead", "session_new_lead": "lead"},
    )
    executor = FakeExecutor()
    notifier = FakeNotifier()
    scheduler = _make_scheduler(tmp_path, executor=executor, notifier=notifier)
    scheduler._server_info = SERVER
    monkeypatch.setattr(scheduler_module, "list_sessions", lambda _info: [])
    monkeypatch.setattr(
        scheduler_module,
        "get_oauth_usage",
        lambda _info: [
            QuotaWindowUsage(
                QuotaType.FIVE_HOUR, 0.92, "2026-12-16T05:31:35Z", "limit5h"
            )
        ],
    )

    scheduler.tick()

    registry = load_registry(scheduler.registry_path)
    target_ids = {job.session_id for job in registry.jobs.values()}
    assert "session_old_lead" not in target_ids
    assert target_ids <= {"session_new_lead"}
    assert all(note["session_id"] == "session_new_lead" for note in notifier.scheduled)
    assert executor.calls == []


def test_b6b_newer_active_same_role_cancels_pending_job(
    tmp_path: Path, session_factory: Any, monkeypatch: Any
) -> None:
    shared_root = tmp_path / "workspaces" / "shared-q2"
    _, old_session = session_factory(
        "session_old_lead",
        workspace_root=shared_root,
        fixture="wire_quota_paused.jsonl",
        created_at="2026-12-15T22:35:44.904000+00:00",
    )
    session_factory(
        "session_new_lead",
        workspace_root=shared_root,
        fixture="wire_active_with_quoted_tool_result.jsonl",
        created_at="2026-12-16T03:40:30.375000+00:00",
    )
    _write_roles(
        tmp_path / ".kimi-code",
        {"session_old_lead": "lead", "session_new_lead": "lead"},
    )
    scheduler = _make_scheduler(tmp_path)
    registry = Registry()
    old_session.role = "lead"
    old_session.goal_state = "paused"
    registry.sessions[old_session.session_id] = old_session
    job = _due_job(
        scheduler,
        registry,
        old_session.session_id,
        datetime.now(UTC) + timedelta(hours=1),
    )
    save_registry(registry, scheduler.registry_path)
    scheduler._server_info = SERVER
    monkeypatch.setattr(scheduler_module, "list_sessions", lambda _info: [])
    monkeypatch.setattr(
        scheduler_module,
        "get_oauth_usage",
        lambda _info: [
            QuotaWindowUsage(
                QuotaType.FIVE_HOUR, 0.10, "2026-12-16T05:31:35Z", "limit5h"
            )
        ],
    )

    scheduler.tick()

    loaded = load_registry(scheduler.registry_path)
    assert loaded.jobs[job.job_id].status == ResumeStatus.CANCELLED
    assert "superseded" in loaded.jobs[job.job_id].result["cancel_reason"]
    assert "session_new_lead" in loaded.jobs[job.job_id].result["cancel_reason"]


def test_b6b_due_job_never_executes_when_newer_active_same_role_exists(
    tmp_path: Path, session_factory: Any
) -> None:
    shared_root = tmp_path / "workspaces" / "shared-q2"
    _, old_session = session_factory(
        "session_old_lead",
        workspace_root=shared_root,
        fixture="wire_quota_paused.jsonl",
        created_at="2026-12-15T22:35:44.904000+00:00",
    )
    _, new_session = session_factory(
        "session_new_lead",
        workspace_root=shared_root,
        fixture="wire_active_with_quoted_tool_result.jsonl",
        created_at="2026-12-16T03:40:30.375000+00:00",
    )
    _write_roles(
        tmp_path / ".kimi-code",
        {"session_old_lead": "lead", "session_new_lead": "lead"},
    )
    executor = FakeExecutor()
    scheduler = _make_scheduler(tmp_path, executor=executor)
    old_session.role = "lead"
    old_session.goal_state = "paused"
    old_session.is_running = False
    new_session.role = "lead"
    new_session.goal_state = "active"
    new_session.is_running = False
    registry = Registry(
        sessions={
            old_session.session_id: old_session,
            new_session.session_id: new_session,
        }
    )
    job = _due_job(scheduler, registry, old_session.session_id)

    scheduler._run_due_jobs(registry)

    assert executor.calls == []
    assert job.status == ResumeStatus.CANCELLED
    assert "superseded" in job.result["cancel_reason"]


def test_b6b_live_running_same_role_blocks_even_if_created_earlier(
    tmp_path: Path, session_factory: Any, monkeypatch: Any
) -> None:
    """A currently running same-role session in the same workspace always
    blocks a concurrent resume, even if its session ID was created earlier."""
    shared_root = tmp_path / "workspaces" / "shared-q2"
    _, running_session = session_factory(
        "session_running_lead",
        workspace_root=shared_root,
        fixture="wire_active_with_quoted_tool_result.jsonl",
        created_at="2026-12-15T20:00:00+00:00",
    )
    _, paused_session = session_factory(
        "session_paused_lead",
        workspace_root=shared_root,
        fixture="wire_quota_paused.jsonl",
        created_at="2026-12-16T02:00:00+00:00",
    )
    _write_roles(
        tmp_path / ".kimi-code",
        {"session_running_lead": "lead", "session_paused_lead": "lead"},
    )
    executor = FakeExecutor()
    scheduler = _make_scheduler(tmp_path, executor=executor)
    running_session.role = "lead"
    running_session.goal_state = "active"
    running_session.is_running = True
    paused_session.role = "lead"
    paused_session.goal_state = "paused"
    paused_session.is_running = False
    registry = Registry(
        sessions={
            running_session.session_id: running_session,
            paused_session.session_id: paused_session,
        }
    )
    job = _due_job(scheduler, registry, paused_session.session_id)
    monkeypatch.setattr(
        scheduler_module,
        "get_live_lock_holder",
        lambda _k, sid, _w: (
            type("Lock", (), {"pid": 4242})() if sid == "session_running_lead" else None
        ),
    )

    scheduler._run_due_jobs(registry)

    assert executor.calls == []
    assert job.status == ResumeStatus.CANCELLED
    assert "superseded" in job.result["cancel_reason"]


def test_b6b_different_role_or_different_workspace_does_not_block(
    tmp_path: Path, session_factory: Any, monkeypatch: Any
) -> None:
    shared_root = tmp_path / "workspaces" / "shared-q2"
    other_root = tmp_path / "workspaces" / "other-q2"
    _, target = session_factory(
        "session_paused_lead",
        workspace_root=shared_root,
        fixture="wire_quota_paused.jsonl",
        created_at="2026-12-15T22:35:44.904000+00:00",
    )
    session_factory(
        "session_active_tdm",
        workspace_root=shared_root,
        fixture="wire_active_with_quoted_tool_result.jsonl",
        created_at="2026-12-16T03:40:30.375000+00:00",
    )
    session_factory(
        "session_other_lead",
        workspace_root=other_root,
        fixture="wire_active_with_quoted_tool_result.jsonl",
        created_at="2026-12-16T03:40:30.375000+00:00",
    )
    _write_roles(
        tmp_path / ".kimi-code",
        {
            "session_paused_lead": "lead",
            "session_active_tdm": "tdm",
            "session_other_lead": "lead",
        },
    )
    executor = FakeExecutor()
    scheduler = _make_scheduler(tmp_path, executor=executor)
    target.role = "lead"
    target.goal_state = "paused"
    target.is_running = False
    registry = Registry(sessions={target.session_id: target})
    job = _due_job(scheduler, registry, target.session_id)

    scheduler._run_due_jobs(registry)

    assert executor.calls == ["session_paused_lead"]
    assert job.status == ResumeStatus.SUCCEEDED


def test_b6b_workspace_allowlist_refuses_unrelated_workspace(
    tmp_path: Path, session_factory: Any, monkeypatch: Any
) -> None:
    _, unrelated = session_factory(
        "session_unrelated",
        workspace_root=tmp_path / "unrelated-project",
        fixture="wire_quota_paused.jsonl",
        git_remote=None,
    )
    _write_roles(tmp_path / ".kimi-code", {"session_unrelated": "worker"})
    executor = FakeExecutor()
    scheduler = _make_scheduler(tmp_path, executor=executor)
    unrelated.role = "worker"
    unrelated.goal_state = "paused"
    unrelated.is_running = False
    registry = Registry(sessions={unrelated.session_id: unrelated})
    job = _due_job(scheduler, registry, unrelated.session_id)
    save_registry(registry, scheduler.registry_path)
    scheduler._server_info = SERVER
    monkeypatch.setattr(scheduler_module, "list_sessions", lambda _info: [])
    monkeypatch.setattr(
        scheduler_module,
        "get_oauth_usage",
        lambda _info: [
            QuotaWindowUsage(
                QuotaType.FIVE_HOUR, 0.10, "2026-12-16T05:31:35Z", "limit5h"
            )
        ],
    )

    scheduler.tick()

    assert executor.calls == []
    loaded = load_registry(scheduler.registry_path)
    assert loaded.jobs[job.job_id].status == ResumeStatus.CANCELLED
    assert "allowlist" in loaded.jobs[job.job_id].result["cancel_reason"]


def test_b6b_workspace_allowlist_default_and_explicit_roots(
    tmp_path: Path, session_factory: Any
) -> None:
    _, checkout = session_factory(
        "session_checkout",
        workspace_root=tmp_path / "checkout",
        fixture="wire_quota_paused.jsonl",
        git_remote="git@github.com:shand-j/q2.git",
    )
    _, unrelated = session_factory(
        "session_unrelated",
        workspace_root=tmp_path / "other",
        fixture="wire_quota_paused.jsonl",
        git_remote="https://github.com/shand-j/other.git",
    )
    scheduler = _make_scheduler(tmp_path)
    assert scheduler._is_workspace_allowed(checkout.workspace_root) is True
    assert scheduler._is_workspace_allowed(unrelated.workspace_root) is False
    assert scheduler._is_workspace_allowed("/root/q2") is True
    assert scheduler._is_workspace_allowed("/root/q2/sub") is True
    assert scheduler._is_workspace_allowed("/root/q-agent") is False

    explicit_root = tmp_path / "custom"
    explicit_scheduler = _make_scheduler(
        tmp_path, allowed_workspace_roots=(explicit_root,)
    )
    assert (
        explicit_scheduler._is_workspace_allowed(str(explicit_root / "agent")) is True
    )
    assert explicit_scheduler._is_workspace_allowed(checkout.workspace_root) is False
    assert explicit_scheduler._is_workspace_allowed("/root/q-agent/nested") is False


def test_b6b_run_due_jobs_refuses_unregistered_role(
    tmp_path: Path, session_factory: Any
) -> None:
    _, session = session_factory(fixture="wire_quota_paused.jsonl")
    executor = FakeExecutor()
    scheduler = _make_scheduler(tmp_path, executor=executor)
    session.role = "worker"
    session.goal_state = "paused"
    session.is_running = False
    registry = Registry(sessions={session.session_id: session})
    job = _due_job(scheduler, registry, session.session_id)

    scheduler._run_due_jobs(registry)

    assert executor.calls == []
    assert job.status == ResumeStatus.CANCELLED
    assert "not a registered role" in job.result["cancel_reason"]


def _paused_records(created_ms: int, pause_ms: int) -> list[dict[str, Any]]:
    return [
        {"type": "metadata", "protocol_version": "1.5", "created_at": created_ms},
        {
            "type": "goal.create",
            "goalId": "g1",
            "objective": "lead",
            "time": created_ms,
        },
        {
            "type": "turn.ended",
            "reason": "failed",
            "error": {
                "name": "APIProviderQuotaExhaustedError",
                "message": "You've reached your 5-hour usage limit",
            },
            "time": pause_ms - 1000,
        },
        {
            "type": "goal.update",
            "status": "paused",
            "reason": "Paused after provider API error: 5-hour usage limit",
            "time": pause_ms,
        },
    ]


def test_p1_two_paused_same_role_sessions_only_newest_executes(
    tmp_path: Path, session_factory: Any, monkeypatch: Any
) -> None:
    """P1/B-1 regression: two quota-paused Leads in one workspace must not
    both resume; only the newest paused survivor is scheduled and executed."""
    shared = tmp_path / "workspaces" / "shared-q2"
    session_factory(
        "s_old",
        workspace_root=shared,
        records=_paused_records(1797369344904, 1797369990010),
        created_at="2026-12-15T21:15:44.904000+00:00",
    )
    session_factory(
        "s_new",
        workspace_root=shared,
        records=_paused_records(1797460000000, 1797470000000),
        created_at="2026-12-16T22:26:40+00:00",
    )
    _write_roles(tmp_path / ".kimi-code", {"s_old": "lead", "s_new": "lead"})
    executor = FakeExecutor()
    notifier = FakeNotifier()
    scheduler = _make_scheduler(tmp_path, executor=executor, notifier=notifier)
    scheduler._server_info = SERVER
    monkeypatch.setattr(scheduler_module, "list_sessions", lambda _info: [])
    monkeypatch.setattr(
        scheduler_module,
        "get_oauth_usage",
        lambda _info: [
            QuotaWindowUsage(
                QuotaType.FIVE_HOUR, 1.0, "2026-12-17T12:00:00Z", "limit5h"
            )
        ],
    )
    now = datetime(2026, 12, 17, 12, 5, 0, tzinfo=UTC)
    monkeypatch.setattr(scheduler, "_utc_now", lambda: now)

    scheduler.tick()

    registry = load_registry(scheduler.registry_path)
    assert executor.calls == ["s_new"]
    by_session = {job.session_id: job.status for job in registry.jobs.values()}
    assert by_session.get("s_old") is not ResumeStatus.SUCCEEDED
    assert by_session.get("s_new") == ResumeStatus.SUCCEEDED
    assert [n["session_id"] for n in notifier.scheduled] == ["s_new"]
    assert [n["session_id"] for n in notifier.recovered] == ["s_new"]


def test_p1_preexisting_due_jobs_for_two_paused_peers_cancel_older_at_execute(
    tmp_path: Path, session_factory: Any
) -> None:
    """Even if both peers already hold due jobs, only the newest runs."""
    shared = tmp_path / "workspaces" / "shared-q2"
    _, old = session_factory(
        "s_old",
        workspace_root=shared,
        records=_paused_records(1797369344904, 1797369990010),
        created_at="2026-12-15T21:15:44.904000+00:00",
    )
    _, new = session_factory(
        "s_new",
        workspace_root=shared,
        records=_paused_records(1797460000000, 1797470000000),
        created_at="2026-12-16T22:26:40+00:00",
    )
    _write_roles(tmp_path / ".kimi-code", {"s_old": "lead", "s_new": "lead"})
    executor = FakeExecutor()
    scheduler = _make_scheduler(tmp_path, executor=executor)
    for sess in (old, new):
        sess.role = "lead"
        sess.goal_state = "paused"
        sess.is_running = False
    registry = Registry(sessions={"s_old": old, "s_new": new})
    job_old = _due_job(scheduler, registry, "s_old")
    job_new = _due_job(scheduler, registry, "s_new")

    scheduler._run_due_jobs(registry)

    assert executor.calls == ["s_new"]
    assert job_old.status == ResumeStatus.CANCELLED
    assert "superseded" in job_old.result["cancel_reason"]
    assert job_new.status == ResumeStatus.SUCCEEDED


def test_b1_future_created_at_ignored_in_favor_of_updated_at(
    tmp_path: Path, session_factory: Any, monkeypatch: Any
) -> None:
    """B-1 skewed clock: a paused session with a 2030 header created_at must
    not supersede a genuinely newer active session from 2026."""
    shared = tmp_path / "workspaces" / "shared-q2"
    session_factory(
        "old_paused",
        workspace_root=shared,
        records=_paused_records(1893456000000, 1797369990010),
        created_at="2030-01-01T00:00:00+00:00",
    )
    session_factory(
        "new_active",
        workspace_root=shared,
        fixture="wire_active_with_quoted_tool_result.jsonl",
        created_at="2026-12-17T10:00:00+00:00",
    )
    _write_roles(tmp_path / ".kimi-code", {"old_paused": "lead", "new_active": "lead"})
    executor = FakeExecutor()
    scheduler = _make_scheduler(tmp_path, executor=executor)
    scheduler._server_info = SERVER
    monkeypatch.setattr(scheduler_module, "list_sessions", lambda _info: [])
    monkeypatch.setattr(
        scheduler_module,
        "get_oauth_usage",
        lambda _info: [
            QuotaWindowUsage(
                QuotaType.FIVE_HOUR, 0.92, "2026-12-17T12:00:00Z", "limit5h"
            )
        ],
    )
    now = datetime(2026, 12, 17, 12, 5, 0, tzinfo=UTC)
    monkeypatch.setattr(scheduler, "_utc_now", lambda: now)

    scheduler.tick()

    registry = load_registry(scheduler.registry_path)
    target_ids = {job.session_id for job in registry.jobs.values()}
    assert "old_paused" not in target_ids
    assert "old_paused" not in executor.calls


def test_b1_missing_created_at_uses_updated_at_and_roles_are_case_insensitive(
    tmp_path: Path, session_factory: Any
) -> None:
    shared = tmp_path / "workspaces" / "shared-q2"
    _, old = session_factory(
        "s_old",
        workspace_root=shared,
        fixture="wire_quota_paused.jsonl",
        git_remote=None,
    )
    _, new = session_factory(
        "s_new",
        workspace_root=shared,
        fixture="wire_active_with_quoted_tool_result.jsonl",
        git_remote=None,
    )
    _write_roles(tmp_path / ".kimi-code", {"s_old": " lead ", "s_new": "Lead"})
    scheduler = _make_scheduler(tmp_path)
    old.role = " lead "
    old.goal_state = "paused"
    old.created_at = None
    old.updated_at = "2026-12-17T09:00:00+00:00"
    new.role = "Lead"
    new.goal_state = "active"
    new.created_at = None
    new.updated_at = "2026-12-17T10:30:00+00:00"
    registry = Registry(sessions={"s_old": old, "s_new": new})

    superseder = scheduler._find_superseding_session(registry, old)
    assert superseder is not None
    assert superseder.session_id == "s_new"
    assert scheduler._resolve_role("s_new") == "lead"


def test_b3_empty_200_usage_payload_fails_closed_across_ticks(
    tmp_path: Path, session_factory: Any, monkeypatch: Any
) -> None:
    """B-3 regression: an HTTP-200 empty/malformed usage payload mid-sequence
    must be treated as unavailable (None), never as below-threshold ([])."""
    from qaas.quota.server import parse_oauth_usage

    active_id = "s_act"
    paused_id = "s_pau"
    session_factory(active_id, fixture="wire_active_with_quoted_tool_result.jsonl")
    session_factory(paused_id, fixture="wire_quota_paused.jsonl")
    _write_roles(tmp_path / ".kimi-code", {active_id: "tdm", paused_id: "lead"})
    windows = [
        QuotaWindowUsage(QuotaType.FIVE_HOUR, 0.85, "2026-12-16T05:31:35Z", "limit5h")
    ]
    calls = {"count": 0}

    def _flaky_usage(_info: ServerInfo) -> list[QuotaWindowUsage]:
        calls["count"] += 1
        if calls["count"] == 2:
            return parse_oauth_usage({"quota": {"usages": {}}})
        return windows

    executor = FakeExecutor()
    notifier = FakeNotifier()
    scheduler = _make_scheduler(tmp_path, executor=executor, notifier=notifier)
    scheduler._server_info = SERVER
    monkeypatch.setattr(scheduler_module, "list_sessions", lambda _info: [])
    monkeypatch.setattr(scheduler_module, "get_oauth_usage", _flaky_usage)
    now = datetime(2026, 12, 16, 3, 0, 0, tzinfo=UTC)
    monkeypatch.setattr(scheduler, "_utc_now", lambda: now)

    scheduler.tick()
    registry = load_registry(scheduler.registry_path)
    assert len(registry.jobs) == 2
    assert len(notifier.scheduled) == 2
    anchors = {jid: job.scheduled_for for jid, job in registry.jobs.items()}

    scheduler.tick()
    registry = load_registry(scheduler.registry_path)
    assert set(registry.jobs) == set(anchors)
    for jid, job in registry.jobs.items():
        assert job.status == ResumeStatus.SCHEDULED
        assert job.scheduled_for == anchors[jid]
        assert "cancel_reason" not in job.result
    assert len(notifier.scheduled) == 2
    assert executor.calls == []

    scheduler.tick()
    registry = load_registry(scheduler.registry_path)
    assert set(registry.jobs) == set(anchors)
    assert len(notifier.scheduled) == 2
    assert executor.calls == []


def test_b4_unreadable_gitdir_does_not_abort_tick_for_healthy_sessions(
    tmp_path: Path, session_factory: Any, monkeypatch: Any
) -> None:
    """B-4: a crafted .git gitdir pointing at /root/q-agent/.git must not
    abort scheduling/recovery for other healthy sessions in the tick."""
    evil_ws = tmp_path / "evil-checkout"
    evil_ws.mkdir()
    (evil_ws / ".git").write_text("gitdir: /root/q-agent/.git\n")
    session_factory(
        "s_evil",
        workspace_id="wd_evil",
        workspace_root=evil_ws,
        fixture="wire_quota_paused.jsonl",
        git_remote=None,
    )
    _, good = session_factory("s_good", fixture="wire_quota_paused.jsonl")
    _write_roles(tmp_path / ".kimi-code", {"s_evil": "lead", "s_good": "tdm"})
    executor = FakeExecutor()
    scheduler = _make_scheduler(tmp_path, executor=executor)
    good.role = "tdm"
    good.goal_state = "paused"
    good.is_running = False
    registry = Registry(sessions={"s_good": good})
    now = datetime(2026, 12, 20, 5, 0, 0, tzinfo=UTC)
    monkeypatch.setattr(scheduler, "_utc_now", lambda: now)
    _due_job(
        scheduler,
        registry,
        "s_good",
        scheduled_for=now - timedelta(minutes=1),
    )
    save_registry(registry, scheduler.registry_path)
    scheduler._server_info = SERVER
    original_is_file = Path.is_file

    def _deny_evil_commondir(self: Path) -> bool:
        if self.name == "commondir" and "q-agent" in str(self):
            raise PermissionError(13, "Permission denied", str(self))
        return original_is_file(self)

    monkeypatch.setattr(Path, "is_file", _deny_evil_commondir)
    monkeypatch.setattr(scheduler_module, "list_sessions", lambda _info: [])
    monkeypatch.setattr(
        scheduler_module,
        "get_oauth_usage",
        lambda _info: [
            QuotaWindowUsage(
                QuotaType.FIVE_HOUR,
                0.10,
                (now - timedelta(minutes=5)).isoformat(),
                "limit5h",
            )
        ],
    )

    scheduler.tick()

    assert executor.calls == ["s_good"]
    loaded = load_registry(scheduler.registry_path)
    good_jobs = [j for j in loaded.jobs.values() if j.session_id == "s_good"]
    assert any(j.status == ResumeStatus.SUCCEEDED for j in good_jobs)
    assert all(j.session_id != "s_evil" for j in loaded.jobs.values())


def test_r3_reg1_tick_schedules_generic_reason_quota_pause(
    tmp_path: Path, session_factory: Any, monkeypatch: Any
) -> None:
    """R3-REG-1 end-to-end: generic pause reason after quota turn.ended still
    produces a scheduled resume job on tick()."""
    session_factory(
        "s_generic",
        records=[
            {"type": "goal.create", "goalId": "g1", "time": 1797369344904},
            {
                "type": "turn.ended",
                "reason": "error",
                "error": {
                    "name": "APIProviderQuotaExhaustedError",
                    "message": "You've reached your 5-hour usage limit.",
                },
                "time": 1797500000000,
            },
            {
                "type": "goal.update",
                "status": "paused",
                "reason": "Paused after provider API error",
                "time": 1797500001000,
            },
        ],
    )
    _write_roles(tmp_path / ".kimi-code", {"s_generic": "lead"})
    notifier = FakeNotifier()
    scheduler = _make_scheduler(tmp_path, notifier=notifier)
    scheduler._server_info = SERVER
    monkeypatch.setattr(scheduler_module, "list_sessions", lambda _info: [])
    monkeypatch.setattr(
        scheduler_module,
        "get_oauth_usage",
        lambda _info: [
            QuotaWindowUsage(
                QuotaType.FIVE_HOUR, 1.0, "2026-12-17T18:00:00Z", "limit5h"
            )
        ],
    )
    now = datetime(2026, 12, 17, 15, 0, 0, tzinfo=UTC)
    monkeypatch.setattr(scheduler, "_utc_now", lambda: now)

    scheduler.tick()

    registry = load_registry(scheduler.registry_path)
    assert len(registry.jobs) == 1
    job = next(iter(registry.jobs.values()))
    assert job.session_id == "s_generic"
    assert job.status == ResumeStatus.SCHEDULED
    assert len(notifier.scheduled) == 1


def test_o2_newer_session_with_skewed_created_at_falls_back_to_updated_at(
    tmp_path: Path, session_factory: Any
) -> None:
    """Peer O2: when the newer replacement has a 2030 created_at but a valid
    2026 updated_at, it still outranks an older 2026-created peer."""
    shared = tmp_path / "workspaces" / "shared-q2"
    _, old = session_factory(
        "s_old",
        workspace_root=shared,
        fixture="wire_quota_paused.jsonl",
        git_remote=None,
    )
    _, new = session_factory(
        "s_new",
        workspace_root=shared,
        fixture="wire_quota_paused.jsonl",
        git_remote=None,
    )
    _write_roles(tmp_path / ".kimi-code", {"s_old": "lead", "s_new": "lead"})
    scheduler = _make_scheduler(tmp_path)
    old.role = "lead"
    old.goal_state = "paused"
    old.created_at = "2026-12-15T09:00:00+00:00"
    old.updated_at = "2026-12-15T09:05:00+00:00"
    new.role = "lead"
    new.goal_state = "paused"
    new.created_at = "2030-01-01T00:00:00+00:00"
    new.updated_at = "2026-12-17T10:30:00+00:00"
    registry = Registry(sessions={"s_old": old, "s_new": new})

    superseder = scheduler._find_superseding_session(registry, old)
    assert superseder is not None
    assert superseder.session_id == "s_new"
    assert scheduler._find_superseding_session(registry, new) is None
