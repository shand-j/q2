import json
from pathlib import Path

import pytest

from qaas.quota.models import QuotaType, SessionState
from qaas.quota.monitor import detect_quota_pause, find_session_log_paths


@pytest.fixture
def fake_session_dir(tmp_path: Path) -> Path:
    workspace = tmp_path / "wd_q2_15ab11bf2e73"
    session = workspace / "session_84bc88ca-797f-4f2f-9241-e503e8513602"
    (session / "agents" / "main" / "tasks" / "bash-p2nqu61r").mkdir(parents=True)
    return session


def test_find_session_log_paths_prefers_newest(fake_session_dir: Path) -> None:
    wire = fake_session_dir / "agents" / "main" / "wire.jsonl"
    wire.write_text("")
    log = (
        fake_session_dir / "agents" / "main" / "tasks" / "bash-p2nqu61r" / "output.log"
    )
    log.write_text("")
    paths = find_session_log_paths(fake_session_dir)
    assert paths[0].name in ("wire.jsonl", "output.log")


def test_detect_quota_pause_from_wire_jsonl(fake_session_dir: Path) -> None:
    wire = fake_session_dir / "agents" / "main" / "wire.jsonl"
    record = {
        "type": "context.append_loop_event",
        "event": {
            "type": "tool.result",
            "result": {
                "output": (
                    "Goal [paused]: Paused after provider API error: "
                    "You've reached your 5-hour usage limit. "
                    "Your quota will reset when the current 5-hour window ends."
                ),
            },
        },
        "time": 1797375140639,
    }
    wire.write_text(json.dumps(record) + "\n")
    session = SessionState(
        session_id="session_84bc88ca-797f-4f2f-9241-e503e8513602",
        workspace_id="wd_q2_15ab11bf2e73",
        workspace_root="/root/q2",
        created_at="2026-12-15T21:15:44.904000+00:00",
    )
    sessions_dir = fake_session_dir.parent.parent
    state = detect_quota_pause(session, sessions_dir)
    assert state is not None
    assert state.quota_type == QuotaType.FIVE_HOUR
    assert state.session_id == session.session_id


def test_detect_quota_pause_from_plain_log(fake_session_dir: Path) -> None:
    log = (
        fake_session_dir / "agents" / "main" / "tasks" / "bash-p2nqu61r" / "output.log"
    )
    log.write_text(
        "Goal [paused]: Paused after provider API error: "
        "You've reached your monthly quota. "
        "Your quota will reset on the first of next month.\n"
    )
    session = SessionState(
        session_id="session_84bc88ca-797f-4f2f-9241-e503e8513602",
        workspace_id="wd_q2_15ab11bf2e73",
        workspace_root="/root/q2",
    )
    sessions_dir = fake_session_dir.parent.parent
    state = detect_quota_pause(session, sessions_dir)
    assert state is not None
    assert state.quota_type == QuotaType.MONTHLY


def test_no_quota_error_returns_none(fake_session_dir: Path) -> None:
    log = (
        fake_session_dir / "agents" / "main" / "tasks" / "bash-p2nqu61r" / "output.log"
    )
    log.write_text("All tasks completed successfully.\n")
    session = SessionState(
        session_id="session_84bc88ca-797f-4f2f-9241-e503e8513602",
        workspace_id="wd_q2_15ab11bf2e73",
        workspace_root="/root/q2",
    )
    sessions_dir = fake_session_dir.parent.parent
    assert detect_quota_pause(session, sessions_dir) is None
