import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from qaas.quota.models import QuotaType, QuotaWindowUsage, SessionState
from qaas.quota.monitor import (
    approaching_windows,
    detect_quota_pause,
    find_session_log_paths,
    inspect_wire_jsonl,
    select_window,
)
from qaas.quota.server import parse_oauth_usage

FIXTURES = Path(__file__).parent / "fixtures"


def _load_usage(
    ratio_5h: float = 0.1771, ratio_month: float = 0.6211
) -> list[QuotaWindowUsage]:
    payload = json.loads((FIXTURES / "oauth_usage.json").read_text())
    payload["data"]["quota"]["usages"]["limit5h"]["usedRatio"] = ratio_5h
    payload["data"]["quota"]["usages"]["monthTotal"]["usedRatio"] = ratio_month
    return parse_oauth_usage(payload["data"])


def test_parse_oauth_usage_tracks_windows_separately() -> None:
    windows = _load_usage()
    five_h = select_window(windows, QuotaType.FIVE_HOUR)
    monthly = select_window(windows, QuotaType.MONTHLY)
    assert five_h is not None and five_h.used_ratio == 0.1771
    assert five_h.reset_at == "2026-12-16T05:31:35Z"
    assert monthly is not None and monthly.used_ratio == 0.6211
    assert monthly.reset_at == "2026-12-20T00:00:00Z"
    assert approaching_windows(windows) == []


def test_parse_oauth_usage_handles_malformed_payloads() -> None:
    assert parse_oauth_usage(None) == []
    assert parse_oauth_usage({}) == []
    assert (
        parse_oauth_usage({"quota": {"usages": {"limit5h": {"usedRatio": "bad"}}}})
        == []
    )


def test_detects_real_turn_ended_and_goal_update_paused(
    tmp_path: Path, session_factory: Any
) -> None:
    _, session = session_factory(fixture="wire_quota_paused.jsonl")
    state = detect_quota_pause(session, tmp_path / "sessions")
    assert state is not None
    assert state.quota_type == QuotaType.FIVE_HOUR
    assert state.session_id == session.session_id


def test_detects_monthly_pause_from_wire_fixture(
    tmp_path: Path, session_factory: Any
) -> None:
    _, session = session_factory(fixture="wire_monthly_paused.jsonl")
    state = detect_quota_pause(session, tmp_path / "sessions")
    assert state is not None
    assert state.quota_type == QuotaType.MONTHLY


def test_completed_goal_with_quoted_tool_results_is_suppressed(
    tmp_path: Path, session_factory: Any
) -> None:
    _, session = session_factory(fixture="wire_completed_with_quoted_tool_result.jsonl")
    assert (
        detect_quota_pause(
            session, tmp_path / "sessions", usage=_load_usage(0.99, 0.99)
        )
        is None
    )


def test_active_goal_with_quoted_tool_result_does_not_false_positive(
    tmp_path: Path, session_factory: Any
) -> None:
    _, session = session_factory(fixture="wire_active_with_quoted_tool_result.jsonl")
    assert (
        detect_quota_pause(session, tmp_path / "sessions", usage=_load_usage()) is None
    )


def test_approaching_limit_80_percent_schedules_for_non_running_active_goal(
    tmp_path: Path, session_factory: Any
) -> None:
    _, session = session_factory(fixture="wire_active_with_quoted_tool_result.jsonl")
    now = datetime(2026, 12, 16, 3, 0, 0, tzinfo=UTC)
    state = detect_quota_pause(
        session, tmp_path / "sessions", usage=_load_usage(ratio_5h=0.80), now=now
    )
    assert state is not None
    assert state.quota_type == QuotaType.FIVE_HOUR
    assert state.usage_percent == pytest.approx(80.0)
    reset_dt = datetime.fromisoformat(state.reset_at)
    provider = datetime(2026, 12, 16, 5, 31, 35, tzinfo=UTC)
    assert 60.0 <= (reset_dt - provider).total_seconds() <= 120.0


def test_approaching_limit_79_percent_does_not_schedule(
    tmp_path: Path, session_factory: Any
) -> None:
    _, session = session_factory(fixture="wire_active_with_quoted_tool_result.jsonl")
    state = detect_quota_pause(
        session, tmp_path / "sessions", usage=_load_usage(ratio_5h=0.7999)
    )
    assert state is None


def test_running_active_session_is_never_scheduled_for_preventive_resume(
    tmp_path: Path, session_factory: Any
) -> None:
    _, session = session_factory(fixture="wire_active_with_quoted_tool_result.jsonl")
    session.is_running = True
    state = detect_quota_pause(
        session,
        tmp_path / "sessions",
        usage=_load_usage(ratio_5h=0.95, ratio_month=0.98),
    )
    assert state is None


def test_exhausted_monthly_window_extends_five_hour_pause_reset(
    tmp_path: Path, session_factory: Any
) -> None:
    _, session = session_factory(fixture="wire_quota_paused.jsonl")
    state = detect_quota_pause(
        session, tmp_path / "sessions", usage=_load_usage(ratio_5h=1.0, ratio_month=1.0)
    )
    assert state is not None
    reset_dt = datetime.fromisoformat(state.reset_at)
    monthly_reset = datetime(2026, 12, 20, 0, 0, 0, tzinfo=UTC)
    assert 60.0 <= (reset_dt - monthly_reset).total_seconds() <= 120.0


def test_naive_wire_timestamp_with_aware_session_created_at(
    tmp_path: Path, session_factory: Any
) -> None:
    reason = "Paused after provider API error: You've reached your 5-hour usage limit"
    records = [
        {"type": "goal.create", "goalId": "g1", "time": "2026-12-15T22:00:00"},
        {
            "type": "goal.update",
            "status": "paused",
            "reason": reason,
            "time": "2026-12-15T22:52:20",
        },
    ]
    _, session = session_factory(records=records)
    session.created_at = "2026-12-15T21:15:44+00:00"
    state = detect_quota_pause(session, tmp_path / "sessions")
    assert state is not None
    assert datetime.fromisoformat(state.detected_at).tzinfo is not None


def test_wrapped_authoritative_events_are_unwrapped(
    tmp_path: Path, session_factory: Any
) -> None:
    records = [
        {"type": "goal.create", "goalId": "g1", "time": 1797369344904},
        {
            "type": "context.append_loop_event",
            "event": {
                "type": "goal.update",
                "status": "paused",
                "reason": "Paused after provider API error: weekly quota exhausted",
            },
            "time": 1797369990000,
        },
    ]
    session_dir, _ = session_factory(records=records)
    snapshot = inspect_wire_jsonl(session_dir / "agents" / "main" / "wire.jsonl")
    assert snapshot.status == "paused"
    assert snapshot.is_quota_paused is True


def test_plain_log_fallback_used_only_without_wire(tmp_path: Path) -> None:
    session_dir = tmp_path / "sessions" / "wd_test" / "session_plain"
    task_log = session_dir / "agents" / "main" / "tasks" / "bash-1" / "output.log"
    task_log.parent.mkdir(parents=True)
    task_log.write_text(
        "Goal [paused]: Paused after provider API error: 5-hour usage limit\n"
        "All good now\n"
        "Goal [paused]: Paused after provider API error: monthly quota\n"
    )
    session = SessionState(
        session_id="session_plain", workspace_id="wd_test", workspace_root="/tmp"
    )
    paths = find_session_log_paths(session_dir)
    assert paths[0].name == "output.log"
    state = detect_quota_pause(session, tmp_path / "sessions")
    assert state is not None
    assert state.quota_type == QuotaType.MONTHLY


def test_missing_session_dir_returns_none(tmp_path: Path) -> None:
    session = SessionState(
        session_id="session_missing", workspace_id="wd_test", workspace_root="/tmp"
    )
    assert detect_quota_pause(session, tmp_path / "sessions") is None


def test_approaching_windows_deduplicates_monthly_entries() -> None:
    windows = [
        QuotaWindowUsage(QuotaType.MONTHLY, 0.85, "2026-12-20T00:00:00Z", "monthCode"),
        QuotaWindowUsage(QuotaType.MONTHLY, 0.90, "2026-12-20T00:00:00Z", "monthTotal"),
    ]
    selected = approaching_windows(windows)
    assert len(selected) == 1
    assert selected[0].used_ratio == 0.90


_QUOTA_REASON = (
    "Paused after provider API error: You've reached your 5-hour usage limit"
)


@pytest.mark.parametrize(
    "resume_records",
    [
        [{"type": "goal.update", "status": "active", "time": 1797369500000}],
        [{"type": "turn.started", "time": 1797369500000}],
        [{"type": "turn.prompt", "time": 1797369500000}],
    ],
    ids=["goal_update_active", "turn_started", "turn_prompt"],
)
def test_manual_pause_after_resume_is_not_misclassified_as_quota(
    tmp_path: Path, session_factory: Any, resume_records: list[dict[str, Any]]
) -> None:
    """F3 regression: stale last_quota_error_* must be cleared when a goal
    goes active again, so a later manual pause is not auto-resumed."""
    records = [
        {"type": "goal.create", "goalId": "g1", "time": 1797369344904},
        {
            "type": "turn.ended",
            "reason": "error",
            "error": {
                "name": "APIProviderQuotaExhaustedError",
                "message": _QUOTA_REASON,
            },
            "time": 1797369400000,
        },
        {
            "type": "goal.update",
            "status": "paused",
            "reason": _QUOTA_REASON,
            "time": 1797369401000,
        },
        *resume_records,
        {
            "type": "goal.update",
            "status": "paused",
            "reason": "Paused by user",
            "time": 1797369600000,
        },
    ]
    session_dir, session = session_factory(records=records)
    snapshot = inspect_wire_jsonl(session_dir / "agents" / "main" / "wire.jsonl")
    assert snapshot.status == "paused"
    assert snapshot.is_quota_paused is False
    assert detect_quota_pause(session, tmp_path / "sessions") is None


@pytest.mark.parametrize(
    "resume_record",
    [
        {"type": "goal.update", "tokensUsed": 42, "time": 1797369500000},
        {"type": "goal.update", "turnsUsed": 4, "time": 1797369500000},
        {"type": "goal.update", "status": "resumed", "time": 1797369500000},
    ],
    ids=["tokens_used", "turns_used", "status_resumed"],
)
def test_h3_statusless_or_resumed_goal_update_clears_stale_quota_error(
    tmp_path: Path, session_factory: Any, resume_record: dict[str, Any]
) -> None:
    records = [
        {"type": "goal.create", "goalId": "g1", "time": 1797369344904},
        {
            "type": "turn.ended",
            "reason": "error",
            "error": {
                "name": "APIProviderQuotaExhaustedError",
                "message": _QUOTA_REASON,
            },
            "time": 1797369400000,
        },
        {
            "type": "goal.update",
            "status": "paused",
            "reason": _QUOTA_REASON,
            "time": 1797369401000,
        },
        resume_record,
        {
            "type": "goal.update",
            "status": "paused",
            "reason": "Paused by user",
            "time": 1797369600000,
        },
    ]
    session_dir, session = session_factory(records=records)
    snapshot = inspect_wire_jsonl(session_dir / "agents" / "main" / "wire.jsonl")
    assert snapshot.is_quota_paused is False
    assert detect_quota_pause(session, tmp_path / "sessions") is None


def test_h3_detect_quota_pause_bounds_provider_reset_horizon(
    tmp_path: Path, session_factory: Any
) -> None:
    now = datetime(2026, 12, 17, 12, 0, 0, tzinfo=UTC)
    _, paused = session_factory("s_paused", fixture="wire_quota_paused.jsonl")
    skewed = [
        QuotaWindowUsage(
            QuotaType.FIVE_HOUR, 1.0, (now + timedelta(days=365)).isoformat(), "limit5h"
        )
    ]
    state = detect_quota_pause(paused, tmp_path / "sessions", usage=skewed, now=now)
    assert state is not None
    assert datetime.fromisoformat(state.reset_at) <= now + timedelta(hours=5, minutes=3)

    _, active = session_factory(
        "s_active", fixture="wire_active_with_quoted_tool_result.jsonl"
    )
    active.goal_state = "active"
    active.is_running = False
    future_window = [
        QuotaWindowUsage(
            QuotaType.FIVE_HOUR, 0.95, (now + timedelta(days=30)).isoformat(), "limit5h"
        )
    ]
    assert (
        detect_quota_pause(active, tmp_path / "sessions", usage=future_window, now=now)
        is None
    )


@pytest.mark.parametrize(
    ("provider_message", "expected_type"),
    [
        ("You've reached your 5-hour usage limit.", QuotaType.FIVE_HOUR),
        ("Your monthly quota has been exceeded.", QuotaType.MONTHLY),
        ("weekly quota exhausted", QuotaType.WEEKLY),
    ],
)
@pytest.mark.parametrize("pause_status", ["paused", "blocked"])
@pytest.mark.parametrize(
    "pause_reason",
    [None, "Paused after provider API error", "Paused: quota exhausted"],
    ids=["no_reason", "generic_reason", "generic_quota_word"],
)
def test_r3_reg1_quota_turn_end_survives_pause_or_block_transition(
    tmp_path: Path,
    session_factory: Any,
    provider_message: str,
    expected_type: QuotaType,
    pause_status: str,
    pause_reason: str | None,
) -> None:
    """R3-REG-1 A/B regression: goal.update(paused/blocked) must NOT wipe the
    preceding turn.ended quota error when reason is omitted or generic."""
    pause_record: dict[str, Any] = {
        "type": "goal.update",
        "status": pause_status,
        "time": 1797369401000,
    }
    if pause_reason is not None:
        pause_record["reason"] = pause_reason
    records = [
        {"type": "goal.create", "goalId": "g1", "time": 1797369344904},
        {
            "type": "turn.ended",
            "reason": "error",
            "error": {
                "name": "APIProviderQuotaExhaustedError",
                "message": provider_message,
            },
            "time": 1797369400000,
        },
        pause_record,
    ]
    session_dir, session = session_factory(records=records)
    snapshot = inspect_wire_jsonl(session_dir / "agents" / "main" / "wire.jsonl")
    assert snapshot.status == pause_status
    assert snapshot.is_quota_paused is True

    state = detect_quota_pause(session, tmp_path / "sessions")
    assert state is not None
    assert state.quota_type == expected_type
    assert state.provider_message
    reset_dt = datetime.fromisoformat(state.reset_at)
    assert reset_dt.year in (2026, 2027)
    if pause_reason == "Paused: quota exhausted":
        assert state.provider_message == "Paused: quota exhausted"
        assert state.quota_type == expected_type
