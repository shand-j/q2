"""Tests for the router daemon dispatch and state recovery."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from qaas.lark_router.config import LarkRoutingConfig, RouterSettings
from qaas.lark_router.correspondent import KimiCorrespondent
from qaas.lark_router.daemon import MessageDispatcher
from qaas.lark_router.messaging import LarkMessenger
from qaas.lark_router.models import (
    LarkMessageEvent,
    OutboundMessage,
    Role,
    RoleSession,
    RouterState,
    utc_now,
)
from qaas.lark_router.state import StateStore


class FakeCorrespondent(KimiCorrespondent):
    def __init__(self) -> None:
        pass

    def ensure_session(self, session: RoleSession) -> RoleSession:
        if not session.session_id:
            session.session_id = f"session_fake_{session.role.value}"
        return session

    def ask(self, session: RoleSession, question: str) -> str:
        return f"answer for {session.role.value}: {question[:40]}"


class FakeMessenger(LarkMessenger):
    def __init__(self) -> None:
        pass

    def send(self, message: OutboundMessage) -> dict[str, Any]:
        return {"ok": True, "chat_id": message.chat_id, "text": message.text}


@pytest.fixture
def config() -> LarkRoutingConfig:
    return LarkRoutingConfig(
        schema_version="1.0.0",
        cto={"open_id": "ou_cto", "name": "CTO"},
        groups={
            "delivery": {"chat_id": "oc_delivery", "name": "Delivery"},
            "dev_updates": {"chat_id": "oc_dev", "name": "Dev"},
        },
        bot={"open_id": "ou_bot", "name": "Bot"},
    )


@pytest.fixture
def settings(tmp_path: Path) -> RouterSettings:
    (tmp_path / "kimi").write_text("#!/bin/sh\necho ok", encoding="utf-8")
    (tmp_path / "kimi").chmod(0o700)
    (tmp_path / "lark-cli").write_text("#!/bin/sh\necho ok", encoding="utf-8")
    (tmp_path / "lark-cli").chmod(0o700)
    (tmp_path / "routing.json").write_text(
        '{"schema_version":"1.0.0","cto":{"open_id":"ou_cto"},'
        '"groups":{"delivery":{"chat_id":"oc_delivery"},'
        '"dev_updates":{"chat_id":"oc_dev"}},"bot":{"open_id":"ou_bot"}}',
        encoding="utf-8",
    )
    return RouterSettings(
        routing_config_path=tmp_path / "routing.json",
        state_dir=tmp_path / "state",
        kimi_bin=tmp_path / "kimi",
        lark_cli_bin=tmp_path / "lark-cli",
        worktree_path=tmp_path / "worktree",
        repo_path=tmp_path,
    )


def make_event(**kwargs: object) -> LarkMessageEvent:
    defaults = {
        "chat_id": "oc_delivery",
        "chat_type": "group",
        "content": "TL: hello",
        "create_time": "1234567890000",
        "event_id": "ev_n",
        "message_id": "om_n",
        "message_type": "text",
        "sender_id": "ou_cto",
        "sender_type": "user",
        "type": "im.message.receive_v1",
    }
    defaults.update(kwargs)
    return LarkMessageEvent.model_validate(defaults)


def test_dispatch_recovers_state(
    tmp_path: Path, config: LarkRoutingConfig, settings: RouterSettings
) -> None:
    state = RouterState(updated_at=utc_now(), seen_message_ids=["om_old"])
    store = StateStore(tmp_path / "state")
    store.save(state)

    dispatcher = MessageDispatcher(
        settings,
        config,
        store.load(),
        store,
        FakeCorrespondent(),
        FakeMessenger(),
    )

    event = make_event(message_id="om_new", content="TL: status")
    replies = dispatcher.handle(event)

    assert len(replies) == 1
    assert replies[0].chat_id == "oc_delivery"
    assert Role.TECHNICAL_LEAD.value in replies[0].text
    assert "om_new" in store.load().seen_message_ids
    assert "om_old" in store.load().seen_message_ids


def test_approval_request_rejected(
    tmp_path: Path, config: LarkRoutingConfig, settings: RouterSettings
) -> None:
    store = StateStore(tmp_path / "state")
    dispatcher = MessageDispatcher(
        settings,
        config,
        RouterState(updated_at=utc_now()),
        store,
        FakeCorrespondent(),
        FakeMessenger(),
    )

    digest = "a" * 64
    event = make_event(message_id="om_app", content=f"approve: {digest}")
    replies = dispatcher.handle(event)

    assert len(replies) == 1
    assert "not accepted via Lark" in replies[0].text
    assert digest[:16] in replies[0].text


def test_queue_serialization(
    tmp_path: Path, config: LarkRoutingConfig, settings: RouterSettings
) -> None:
    store = StateStore(tmp_path / "state")
    dispatcher = MessageDispatcher(
        settings,
        config,
        RouterState(updated_at=utc_now()),
        store,
        FakeCorrespondent(),
        FakeMessenger(),
    )

    for i in range(3):
        event = make_event(message_id=f"om_{i}", content="DM: status")
        dispatcher.handle(event)

    state = store.load()
    assert len(state.seen_message_ids) == 3
    assert "om_0" in state.seen_message_ids


def test_subprocess_failure_handled(
    tmp_path: Path, config: LarkRoutingConfig, settings: RouterSettings
) -> None:
    class BrokenCorrespondent(KimiCorrespondent):
        def __init__(self) -> None:
            pass

        def ensure_session(self, session: RoleSession) -> RoleSession:
            session.session_id = "session_broken"
            return session

        def ask(self, session: RoleSession, question: str) -> str:
            from qaas.lark_router.correspondent import KimiCorrespondentError

            raise KimiCorrespondentError("simulated failure")

    store = StateStore(tmp_path / "state")
    dispatcher = MessageDispatcher(
        settings,
        config,
        RouterState(updated_at=utc_now()),
        store,
        BrokenCorrespondent(),
        FakeMessenger(),
    )

    event = make_event(message_id="om_fail", content="TL: broken")
    replies = dispatcher.handle(event)

    assert len(replies) == 1
    assert "correspondent error" in replies[0].text
