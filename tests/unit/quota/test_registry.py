import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from qaas.quota.models import QuotaType, Registry, ResumeJob, ResumeStatus, SessionState
from qaas.quota.registry import load_registry, save_registry


def test_round_trip_registry(tmp_path: Path) -> None:
    registry = Registry()
    registry.sessions["s1"] = SessionState(
        session_id="s1",
        workspace_id="wd1",
        workspace_root="/tmp",
        role="tdm",
        pending_interaction="none",
    )
    registry.jobs["j1"] = ResumeJob(
        job_id="j1",
        session_id="s1",
        scheduled_for="2026-12-16T03:52:20+00:00",
        status=ResumeStatus.SCHEDULED,
        created_at="2026-12-15T22:52:20+00:00",
        quota_type=QuotaType.FIVE_HOUR,
        attempts=1,
        next_retry_at="2026-12-16T03:53:20+00:00",
    )
    registry.usage["limit5h"] = {"used_ratio": 0.85}
    path = tmp_path / "registry.json"
    save_registry(registry, path)
    loaded = load_registry(path)
    assert loaded.version == 2
    assert loaded.sessions["s1"].role == "tdm"
    assert loaded.sessions["s1"].pending_interaction == "none"
    assert loaded.jobs["j1"].status == ResumeStatus.SCHEDULED
    assert loaded.jobs["j1"].attempts == 1
    assert loaded.jobs["j1"].quota_type == QuotaType.FIVE_HOUR
    assert loaded.usage["limit5h"]["used_ratio"] == 0.85
    assert not list(tmp_path.glob("*.tmp"))


def test_load_missing_registry_returns_empty(tmp_path: Path) -> None:
    registry = load_registry(tmp_path / "missing.json")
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
    assert "five_hour" in path.read_text()


def test_load_v1_registry_coerces_legacy_bool_pending_interaction(
    tmp_path: Path,
) -> None:
    data = {
        "version": 1,
        "sessions": {
            "s1": {
                "session_id": "s1",
                "workspace_id": "wd1",
                "workspace_root": "/tmp",
                "pid": 1234,
                "role": "lead",
                "goal_state": "running",
                "is_running": True,
                "pending_interaction": False,
            },
        },
        "jobs": {
            "j1": {
                "job_id": "j1",
                "session_id": "s1",
                "scheduled_for": "2026-12-16T03:52:20+00:00",
                "status": "cancelled",
                "created_at": "2026-12-15T22:52:20+00:00",
                "result": {},
            },
        },
    }
    path = tmp_path / "registry.json"
    path.write_text(json.dumps(data))
    loaded = load_registry(path)
    assert loaded.sessions["s1"].pending_interaction == "none"
    assert loaded.jobs["j1"].status == ResumeStatus.CANCELLED
    assert loaded.jobs["j1"].attempts == 0


@pytest.mark.parametrize(
    "raw",
    [
        "not valid json",
        "[1, 2, 3]",
        '{"version": 99, "sessions": {}, "jobs": {}}',
        '{"version": 2, "sessions": {"s1": {"session_id": "s1"}}, "jobs": {}}',
        '{"version": 2, "sessions": {}, "jobs": {"j1": {"job_id": "j1"}}}',
        '{"version": 2, "sessions": {}, "jobs": {}, "usage": []}',
    ],
)
def test_corrupt_or_drifted_registry_is_quarantined_with_alert(
    tmp_path: Path, raw: str
) -> None:
    path = tmp_path / "registry.json"
    path.write_text(raw)
    alerts: list[tuple[Path, str]] = []
    loaded = load_registry(path, on_quarantine=lambda p, r: alerts.append((p, r)))
    assert loaded.sessions == {}
    assert loaded.jobs == {}
    assert not path.exists()
    quarantined = list(tmp_path.glob("registry.json.corrupt-*"))
    assert len(quarantined) == 1
    assert quarantined[0].read_text() == raw
    assert len(alerts) == 1
    assert alerts[0][0] == quarantined[0]


def test_concurrent_saves_use_unique_temp_files_and_flock(tmp_path: Path) -> None:
    path = tmp_path / "registry.json"

    def _write(index: int) -> None:
        reg = Registry()
        for j in range(20):
            reg.jobs[f"job-{index}-{j}"] = ResumeJob(
                job_id=f"job-{index}-{j}",
                session_id="s1",
                scheduled_for="2026-12-16T03:52:20+00:00",
                status=ResumeStatus.SCHEDULED,
                created_at="2026-12-15T22:52:20+00:00",
            )
        save_registry(reg, path)

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(_write, range(8)))

    loaded = load_registry(path)
    assert len(loaded.jobs) == 20
    assert not list(tmp_path.glob("*.tmp"))
    assert not list(tmp_path.glob(".*.tmp"))


@pytest.mark.parametrize(
    "entry",
    [
        {"session_id": "s1", "workspace_id": "w", "workspace_root": "/t", "pid": "x"},
        {
            "session_id": "s1",
            "workspace_id": "w",
            "workspace_root": "/t",
            "pending_interaction": 3,
        },
        {"session_id": "s1", "workspace_id": "w", "workspace_root": "/t", "role": 1},
        {
            "session_id": "s1",
            "workspace_id": "w",
            "workspace_root": "/t",
            "is_running": "yes",
        },
        {
            "session_id": "s1",
            "workspace_id": "w",
            "workspace_root": "/t",
            "model": 5,
        },
    ],
)
def test_session_schema_drift_is_quarantined(tmp_path: Path, entry: dict) -> None:
    path = tmp_path / "registry.json"
    path.write_text(json.dumps({"version": 2, "sessions": {"s1": entry}, "jobs": {}}))
    alerts: list[str] = []
    loaded = load_registry(path, on_quarantine=lambda _p, r: alerts.append(r))
    assert loaded.sessions == {}
    assert len(alerts) == 1


@pytest.mark.parametrize(
    "override",
    [
        {"status": "bogus"},
        {"quota_type": "bogus"},
        {"attempts": -1},
        {"attempts": True},
        {"result": []},
        {"executed_at": 123},
        {"next_retry_at": 123},
        {"updated_at": 123},
    ],
)
def test_job_schema_drift_is_quarantined(tmp_path: Path, override: dict) -> None:
    job = {
        "job_id": "j1",
        "session_id": "s1",
        "scheduled_for": "2026-12-16T03:52:20+00:00",
        "status": "scheduled",
        "created_at": "2026-12-15T22:52:20+00:00",
        **override,
    }
    path = tmp_path / "registry.json"
    path.write_text(json.dumps({"version": 2, "sessions": {}, "jobs": {"j1": job}}))
    assert load_registry(path).jobs == {}
    assert len(list(tmp_path.glob("registry.json.corrupt-*"))) == 1


def test_quarantine_collision_and_failure_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from qaas.quota import registry as registry_module

    path = tmp_path / "registry.json"
    path.write_text("{bad")
    fixed_stamp = "20261216T000000.000000Z"
    collision = tmp_path / f"registry.json.corrupt-{fixed_stamp}"
    collision.write_text("existing")

    class _FixedDatetime:
        @staticmethod
        def now(_tz: object) -> object:
            class _Stamp:
                @staticmethod
                def strftime(_fmt: str) -> str:
                    return fixed_stamp

            return _Stamp()

    monkeypatch.setattr(registry_module, "datetime", _FixedDatetime)
    quarantined = registry_module.quarantine_registry(path)
    assert quarantined.name.endswith(".1")
    assert collision.read_text() == "existing"

    path.write_text("{bad again")
    alerts: list[str] = []
    monkeypatch.setattr(
        registry_module,
        "quarantine_registry",
        lambda _p: (_ for _ in ()).throw(OSError("disk full")),
    )
    loaded = load_registry(path, on_quarantine=lambda _p, r: alerts.append(r))
    assert loaded.jobs == {}
    assert "quarantine failed" in alerts[0]
