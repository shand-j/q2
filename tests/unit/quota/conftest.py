import pytest

from qaas.quota.models import SessionState


@pytest.fixture
def paused_session() -> SessionState:
    return SessionState(
        session_id="session_84bc88ca-797f-4f2f-9241-e503e8513602",
        workspace_id="wd_q2_15ab11bf2e73",
        workspace_root="/root/q2",
        pid=58932,
        role="tdm",
        model="kimi-code/kimi-for-coding-highspeed",
        goal_state="paused",
        created_at="2026-12-15T21:15:44.904000+00:00",
        updated_at="2026-12-15T22:52:20.639000+00:00",
    )
