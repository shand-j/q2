"""Tests for Kimi correspondent output parsing."""

from __future__ import annotations

from qaas.lark_router.correspondent import KimiCorrespondent
from qaas.lark_router.models import Role


def test_extract_answer_from_stream_json() -> None:
    events = [
        {"role": "meta", "type": "system.version", "version": "2.10.0"},
        {"role": "assistant", "content": "Hello!"},
        {"role": "meta", "type": "session.resume_hint", "session_id": "session_abc"},
    ]
    answer = KimiCorrespondent._extract_answer_from_events(events)
    assert answer == "Hello!"


def test_extract_session_id() -> None:
    events = [
        {"role": "assistant", "content": "Acknowledged."},
        {
            "role": "meta",
            "type": "session.resume_hint",
            "session_id": "session_08d85db6-eac0-4c49-8d58-2dc3d3983b72",
        },
    ]
    sid = KimiCorrespondent._extract_session_id_from_events(events)
    assert sid == "session_08d85db6-eac0-4c49-8d58-2dc3d3983b72"


def test_role_prompts_cover_all_roles() -> None:
    checks = {
        Role.TECHNICAL_LEAD: ["technical lead"],
        Role.DELIVERY_MANAGER: ["delivery manager"],
        Role.DEVELOPER_QA: ["developer", "qa"],
    }
    for role in Role:
        prompt = KimiCorrespondent._role_prompt(None, role)  # type: ignore[arg-type]
        for fragment in checks[role]:
            assert fragment in prompt.lower()
