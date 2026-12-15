from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from qaas.quota.models import (
    QuotaState,
    QuotaType,
    Registry,
    ResumeJob,
    ResumeStatus,
    SessionState,
)
from qaas.quota.resume import ResumeError, ResumeExecutor
from qaas.quota.scheduler import QuotaScheduler, compute_resume_time


class FakeExecutor(ResumeExecutor):
    """Resume executor that records calls without running a real binary."""

    def __init__(self, returncode: int = 0, raise_error: bool = False) -> None:
        super().__init__(Path("/nonexistent/kimi"))
        self.calls: list[str] = []
        self._returncode = returncode
        self._raise_error = raise_error

    def run(self, session_id: str) -> dict[str, Any]:
        self.calls.append(session_id)
        if self._raise_error:
            raise ResumeError("simulated failure")
        return {"returncode": self._returncode, "timed_out": False}


class FakeNotifier:
    """Records notification calls instead of sending them."""

    def __init__(self) -> None:
        self.scheduled: list[dict[str, Any]] = []
        self.recovered: list[dict[str, Any]] = []

    def notify_scheduled(self, **kwargs: Any) -> dict[str, Any]:
        self.scheduled.append(kwargs)
        return kwargs

    def notify_recovered(self, **kwargs: Any) -> dict[str, Any]:
        self.recovered.append(kwargs)
        return kwargs


@pytest.fixture
def scheduler(tmp_path: Path) -> QuotaScheduler:
    return QuotaScheduler(
        registry_path=tmp_path / "registry.json",
        session_base_dir=tmp_path / "sessions",
        kimi_dir=tmp_path / ".kimi-code",
        executor=FakeExecutor(),
        notifier=FakeNotifier(),
        poll_interval_seconds=1.0,
    )


def test_compute_resume_time(paused_session: SessionState) -> None:
    message = "You've reached your 5-hour usage limit"
    reset_at = compute_resume_time(message, paused_session)
    parsed = datetime.fromisoformat(reset_at)
    created = datetime.fromisoformat(paused_session.created_at or "")
    assert parsed >= created + timedelta(hours=5)


def test_deduplicated_job_id_is_deterministic(scheduler: QuotaScheduler) -> None:
    job1 = scheduler._job_id("session_abc", "2026-12-16T03:52:20+00:00")
    job2 = scheduler._job_id("session_abc", "2026-12-16T03:52:20+00:00")
    job3 = scheduler._job_id("session_def", "2026-12-16T03:52:20+00:00")
    assert job1 == job2
    assert job1 != job3


def test_schedule_resume_creates_job_and_notifies(
    scheduler: QuotaScheduler,
) -> None:
    registry = Registry()
    quota = QuotaState(
        session_id="session_abc",
        quota_type=QuotaType.FIVE_HOUR,
        detected_at="2026-12-15T22:52:20+00:00",
        reset_at="2026-12-16T03:52:20+00:00",
        provider_message="5-hour limit",
    )
    job = scheduler._schedule_resume(registry, quota)
    assert job is not None
    assert job.session_id == quota.session_id
    assert job.status == ResumeStatus.SCHEDULED
    assert scheduler.notifier is not None
    assert len(scheduler.notifier.scheduled) == 1


def test_schedule_resume_is_deduplicated(scheduler: QuotaScheduler) -> None:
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
    assert job1.job_id == job2.job_id
    assert scheduler.notifier is not None
    assert len(scheduler.notifier.scheduled) == 1


def test_run_due_jobs_skips_running_sessions(scheduler: QuotaScheduler) -> None:
    registry = Registry()
    session_id = "session_abc"
    registry.sessions[session_id] = SessionState(
        session_id=session_id,
        workspace_id="wd_test",
        workspace_root="/tmp",
        is_running=True,
    )
    now = datetime.now(UTC)
    past = (now - timedelta(minutes=1)).isoformat()
    job = ResumeJob(
        job_id=scheduler._job_id(session_id, past),
        session_id=session_id,
        scheduled_for=past,
        status=ResumeStatus.SCHEDULED,
        created_at=past,
    )
    registry.jobs[job.job_id] = job
    scheduler._run_due_jobs(registry)
    assert job.status == ResumeStatus.SKIPPED
    assert scheduler.executor is not None
    assert scheduler.executor.calls == []


def test_run_due_jobs_executes_and_notifies(scheduler: QuotaScheduler) -> None:
    registry = Registry()
    session_id = "session_abc"
    registry.sessions[session_id] = SessionState(
        session_id=session_id,
        workspace_id="wd_test",
        workspace_root="/tmp",
        is_running=False,
    )
    now = datetime.now(UTC)
    past = (now - timedelta(minutes=1)).isoformat()
    job = ResumeJob(
        job_id=scheduler._job_id(session_id, past),
        session_id=session_id,
        scheduled_for=past,
        status=ResumeStatus.SCHEDULED,
        created_at=past,
    )
    registry.jobs[job.job_id] = job
    scheduler._run_due_jobs(registry)
    assert job.status == ResumeStatus.SUCCEEDED
    assert scheduler.executor is not None
    assert scheduler.executor.calls == [session_id]
    assert scheduler.notifier is not None
    assert len(scheduler.notifier.recovered) == 1


def test_run_due_jobs_marks_failure_on_resume_error(
    scheduler: QuotaScheduler,
) -> None:
    scheduler.executor = FakeExecutor(raise_error=True)
    registry = Registry()
    session_id = "session_abc"
    registry.sessions[session_id] = SessionState(
        session_id=session_id,
        workspace_id="wd_test",
        workspace_root="/tmp",
        is_running=False,
    )
    now = datetime.now(UTC)
    past = (now - timedelta(minutes=1)).isoformat()
    job = ResumeJob(
        job_id=scheduler._job_id(session_id, past),
        session_id=session_id,
        scheduled_for=past,
        status=ResumeStatus.SCHEDULED,
        created_at=past,
    )
    registry.jobs[job.job_id] = job
    scheduler._run_due_jobs(registry)
    assert job.status == ResumeStatus.FAILED
    assert job.result.get("error") == "simulated failure"


def test_ensure_server_returns_none_when_start_false(tmp_path: Path) -> None:
    scheduler = QuotaScheduler(
        registry_path=tmp_path / "registry.json",
        session_base_dir=tmp_path / "sessions",
        kimi_dir=tmp_path / ".kimi-code",
        executor=FakeExecutor(),
        start_server=False,
    )
    assert scheduler._ensure_server() is None


def test_sync_sessions_with_no_server_does_nothing(tmp_path: Path) -> None:
    scheduler = QuotaScheduler(
        registry_path=tmp_path / "registry.json",
        session_base_dir=tmp_path / "sessions",
        kimi_dir=tmp_path / ".kimi-code",
        executor=FakeExecutor(),
        start_server=False,
    )
    registry = Registry()
    scheduler._sync_sessions(registry)
    assert registry.sessions == {}


def test_scan_filesystem_sessions_discovers_wire_jsonl(
    tmp_path: Path,
) -> None:
    sessions_dir = tmp_path / "sessions"
    workspace = sessions_dir / "wd_test"
    session_dir = workspace / "session_abc"
    (session_dir / "agents" / "main").mkdir(parents=True)
    wire = session_dir / "agents" / "main" / "wire.jsonl"
    wire.write_text('{"type":"metadata","created_at":1797369344904}\n')
    scheduler = QuotaScheduler(
        registry_path=tmp_path / "registry.json",
        session_base_dir=sessions_dir,
        kimi_dir=tmp_path / ".kimi-code",
        executor=FakeExecutor(),
        start_server=False,
    )
    registry = Registry()
    scheduler._scan_filesystem_sessions(registry)
    assert "session_abc" in registry.sessions
    assert registry.sessions["session_abc"].workspace_id == "wd_test"


def test_wire_created_at_handles_string_and_int(tmp_path: Path) -> None:
    scheduler = QuotaScheduler(
        registry_path=tmp_path / "registry.json",
        session_base_dir=tmp_path / "sessions",
        kimi_dir=tmp_path / ".kimi-code",
        executor=FakeExecutor(),
        start_server=False,
    )
    int_wire = tmp_path / "int.jsonl"
    int_wire.write_text('{"created_at":1797369344904}\n')
    assert scheduler._wire_created_at(int_wire) is not None
    str_wire = tmp_path / "str.jsonl"
    str_wire.write_text('{"created_at":"2026-12-15T21:15:44.904Z"}\n')
    assert scheduler._wire_created_at(str_wire) == "2026-12-15T21:15:44.904Z"
    bad_wire = tmp_path / "bad.jsonl"
    bad_wire.write_text("not json")
    assert scheduler._wire_created_at(bad_wire) is None


def test_role_map_loads_and_assigns_roles(tmp_path: Path) -> None:
    role_map = tmp_path / "roles.json"
    role_map.write_text('{"session_lead": "lead", "session_lark": "lark-router"}')
    scheduler = QuotaScheduler(
        registry_path=tmp_path / "registry.json",
        session_base_dir=tmp_path / "sessions",
        kimi_dir=tmp_path / ".kimi-code",
        executor=FakeExecutor(),
        start_server=False,
        role_map_path=role_map,
    )
    assert scheduler._resolve_role("session_lead") == "lead"
    assert scheduler._resolve_role("session_lark") == "lark-router"
    assert scheduler._resolve_role("session_unknown") == "unknown"


def test_role_infers_tdm_from_environment(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.setenv("KIMI_CODE_SESSION_ID", "session_tdm")
    monkeypatch.setenv("KIMI_CODE_ROLE", "tdm")
    scheduler = QuotaScheduler(
        registry_path=tmp_path / "registry.json",
        session_base_dir=tmp_path / "sessions",
        kimi_dir=tmp_path / ".kimi-code",
        executor=FakeExecutor(),
        start_server=False,
    )
    assert scheduler._resolve_role("session_tdm") == "tdm"


def test_pid_verification_matches_cwd(tmp_path: Path) -> None:
    scheduler = QuotaScheduler(
        registry_path=tmp_path / "registry.json",
        session_base_dir=tmp_path / "sessions",
        kimi_dir=tmp_path / ".kimi-code",
        executor=FakeExecutor(),
        start_server=False,
    )
    assert scheduler._verify_pid(None, str(tmp_path)) is False
    assert scheduler._verify_pid(1, "/nonexistent/path") is False


def test_role_map_corrupt_ignored(tmp_path: Path) -> None:
    role_map = tmp_path / "roles.json"
    role_map.write_text("not json")
    scheduler = QuotaScheduler(
        registry_path=tmp_path / "registry.json",
        session_base_dir=tmp_path / "sessions",
        kimi_dir=tmp_path / ".kimi-code",
        executor=FakeExecutor(),
        start_server=False,
        role_map_path=role_map,
    )
    assert scheduler._load_role_map() == {}


def test_sync_sessions_marks_mismatched_pid_not_running(
    tmp_path: Path, monkeypatch: Any
) -> None:
    from qaas.quota import scheduler as scheduler_module
    from qaas.quota.server import ServerInfo

    scheduler = QuotaScheduler(
        registry_path=tmp_path / "registry.json",
        session_base_dir=tmp_path / "sessions",
        kimi_dir=tmp_path / ".kimi-code",
        executor=FakeExecutor(),
        start_server=False,
    )
    scheduler._server_info = ServerInfo("127.0.0.1", 7789, "token")
    monkeypatch.setattr(
        scheduler_module,
        "list_sessions",
        lambda _info: [
            {
                "id": "session_xyz",
                "workspace_id": "wd_xyz",
                "workspace_root": "/tmp",
                "pid": 123,
                "activity": "active",
                "created_at": "2026-12-15T21:15:44Z",
            }
        ],
    )
    monkeypatch.setattr(scheduler, "_verify_pid", lambda _pid, _root: False)
    registry = Registry()
    scheduler._sync_sessions(registry)
    assert registry.sessions["session_xyz"].is_running is False


def test_tick_detects_quota_pause_and_schedules_job(
    tmp_path: Path,
) -> None:
    sessions_dir = tmp_path / "sessions"
    workspace = sessions_dir / "wd_test"
    session_dir = workspace / "session_abc"
    log_dir = session_dir / "agents" / "main" / "tasks" / "bash-1"
    log_dir.mkdir(parents=True)
    log = log_dir / "output.log"
    log.write_text(
        "Goal [paused]: Paused after provider API error: "
        "You've reached your 5-hour usage limit. "
        "Your quota will reset when the current 5-hour window ends.\n"
    )
    scheduler = QuotaScheduler(
        registry_path=tmp_path / "registry.json",
        session_base_dir=sessions_dir,
        kimi_dir=tmp_path / ".kimi-code",
        executor=FakeExecutor(),
        notifier=FakeNotifier(),
        start_server=False,
    )
    scheduler.registry_path.write_text(
        '{"version": 1, "sessions": {"session_abc": '
        '{"session_id": "session_abc", "workspace_id": "wd_test", '
        '"workspace_root": "/tmp", "role": "tdm", '
        '"created_at": "2026-12-15T21:15:44.904000+00:00"}}, "jobs": {}}'
    )
    scheduler.tick()
    registry = scheduler.registry_path.read_text()
    assert "session_abc" in registry
    assert "scheduled" in registry
