from pathlib import Path

from qaas.quota.models import QuotaType, Registry, ResumeJob, ResumeStatus, SessionState
from qaas.quota.registry import load_registry, save_registry


def test_round_trip_registry(tmp_path: Path) -> None:
    registry = Registry()
    registry.sessions["s1"] = SessionState(
        session_id="s1",
        workspace_id="wd1",
        workspace_root="/tmp",
        role="tdm",
    )
    registry.jobs["j1"] = ResumeJob(
        job_id="j1",
        session_id="s1",
        scheduled_for="2026-12-16T03:52:20+00:00",
        status=ResumeStatus.SCHEDULED,
        created_at="2026-12-15T22:52:20+00:00",
    )
    path = tmp_path / "registry.json"
    save_registry(registry, path)
    loaded = load_registry(path)
    assert loaded.sessions["s1"].role == "tdm"
    assert loaded.jobs["j1"].status == ResumeStatus.SCHEDULED


def test_load_missing_registry_returns_empty(tmp_path: Path) -> None:
    path = tmp_path / "missing.json"
    registry = load_registry(path)
    assert registry.sessions == {}
    assert registry.jobs == {}


def test_registry_serializes_quota_type(tmp_path: Path) -> None:
    registry = Registry()
    registry.jobs["j1"] = ResumeJob(
        job_id="j1",
        session_id="s1",
        scheduled_for="2026-12-16T03:52:20+00:00",
        status=ResumeStatus.SCHEDULED,
        created_at="2026-12-15T22:52:20+00:00",
        result={"quota_type": QuotaType.FIVE_HOUR},
    )
    path = tmp_path / "registry.json"
    save_registry(registry, path)
    text = path.read_text()
    assert "five_hour" in text


def test_load_registry_with_full_data(tmp_path: Path) -> None:
    data = {
        "version": 1,
        "sessions": {
            "s1": {
                "session_id": "s1",
                "workspace_id": "wd1",
                "workspace_root": "/tmp",
                "pid": 1234,
                "role": "lead",
                "model": None,
                "goal_state": "running",
                "last_checkpoint": None,
                "created_at": None,
                "updated_at": None,
                "is_running": True,
                "pending_interaction": False,
            },
        },
        "jobs": {
            "j1": {
                "job_id": "j1",
                "session_id": "s1",
                "scheduled_for": "2026-12-16T03:52:20+00:00",
                "status": "scheduled",
                "created_at": "2026-12-15T22:52:20+00:00",
                "executed_at": None,
                "result": {},
            },
        },
    }
    path = tmp_path / "registry.json"
    path.write_text(__import__("json").dumps(data))
    loaded = load_registry(path)
    assert loaded.sessions["s1"].role == "lead"
    assert loaded.jobs["j1"].status == ResumeStatus.SCHEDULED


def test_load_corrupt_registry_returns_empty(tmp_path: Path) -> None:
    path = tmp_path / "registry.json"
    path.write_text("not valid json")
    loaded = load_registry(path)
    assert loaded.sessions == {}
    assert loaded.jobs == {}
