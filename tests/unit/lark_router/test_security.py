"""Tests for Lark router security controls."""

from __future__ import annotations

import pytest

from qaas.lark_router.config import LarkRoutingConfig
from qaas.lark_router.models import LarkMessageEvent, Role
from qaas.lark_router.security import MessageRouterSecurity, ReplayChecker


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
def base_event() -> LarkMessageEvent:
    return LarkMessageEvent(
        chat_id="oc_delivery",
        chat_type="group",
        content="TL: status",
        create_time="1234567890000",
        event_id="ev_1",
        message_id="om_1",
        message_type="text",
        sender_id="ou_cto",
        sender_type="user",
        type="im.message.receive_v1",
    )


def make_event(**kwargs: object) -> LarkMessageEvent:
    defaults = {
        "chat_id": "oc_delivery",
        "chat_type": "group",
        "content": "hello",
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


class TestAllowlist:
    def test_cto_delivery_allowed(
        self, config: LarkRoutingConfig, base_event: LarkMessageEvent
    ) -> None:
        security = MessageRouterSecurity(config, set(), 4000)
        decision = security.evaluate(base_event)
        assert decision.allowed
        assert decision.route is not None
        assert decision.route.roles == [Role.TECHNICAL_LEAD]

    def test_non_cto_sender_denied(
        self, config: LarkRoutingConfig, base_event: LarkMessageEvent
    ) -> None:
        event = base_event.model_copy(update={"sender_id": "ou_other"})
        security = MessageRouterSecurity(config, set(), 4000)
        decision = security.evaluate(event)
        assert not decision.allowed
        assert "denied" in decision.reason

    def test_non_allowlisted_chat_denied(
        self, config: LarkRoutingConfig, base_event: LarkMessageEvent
    ) -> None:
        event = base_event.model_copy(update={"chat_id": "oc_other"})
        security = MessageRouterSecurity(config, set(), 4000)
        decision = security.evaluate(event)
        assert not decision.allowed
        assert "not allowlisted" in decision.reason

    def test_cto_p2p_allowed(self, config: LarkRoutingConfig) -> None:
        event = make_event(chat_type="p2p", chat_id="oc_p2p", content="TL: hello")
        security = MessageRouterSecurity(config, set(), 4000)
        decision = security.evaluate(event)
        assert decision.allowed

    def test_non_cto_p2p_denied(self, config: LarkRoutingConfig) -> None:
        event = make_event(chat_type="p2p", chat_id="oc_p2p", sender_id="ou_other")
        security = MessageRouterSecurity(config, set(), 4000)
        decision = security.evaluate(event)
        assert not decision.allowed
        assert "non-CTO p2p" in decision.reason


class TestSelfIgnore:
    def test_bot_sender_ignored(
        self, config: LarkRoutingConfig, base_event: LarkMessageEvent
    ) -> None:
        event = base_event.model_copy(update={"sender_type": "bot"})
        security = MessageRouterSecurity(config, set(), 4000)
        decision = security.evaluate(event)
        assert not decision.allowed
        assert "bot sender" in decision.reason

    def test_self_open_id_ignored(
        self, config: LarkRoutingConfig, base_event: LarkMessageEvent
    ) -> None:
        event = base_event.model_copy(update={"sender_id": config.bot_open_id})
        security = MessageRouterSecurity(config, set(), 4000)
        decision = security.evaluate(event)
        assert not decision.allowed
        assert "self message" in decision.reason


class TestDuplicate:
    def test_duplicate_message_rejected(
        self, config: LarkRoutingConfig, base_event: LarkMessageEvent
    ) -> None:
        security = MessageRouterSecurity(config, {"om_1"}, 4000)
        decision = security.evaluate(base_event)
        assert not decision.allowed
        assert "duplicate" in decision.reason


class TestMalformed:
    def test_missing_content_allowed_with_empty_body(
        self, config: LarkRoutingConfig, base_event: LarkMessageEvent
    ) -> None:
        event = base_event.model_copy(update={"content": ""})
        security = MessageRouterSecurity(config, set(), 4000)
        decision = security.evaluate(event)
        assert decision.allowed
        assert decision.route is not None
        assert decision.route.body == ""

    def test_oversized_content_rejected(
        self, config: LarkRoutingConfig, base_event: LarkMessageEvent
    ) -> None:
        event = base_event.model_copy(update={"content": "x" * 4001})
        security = MessageRouterSecurity(config, set(), 4000)
        decision = security.evaluate(event)
        assert not decision.allowed
        assert "exceeds length" in decision.reason


class TestRouteSelection:
    def test_tl_prefix(self, config: LarkRoutingConfig) -> None:
        event = make_event(content="TL: check PR status")
        security = MessageRouterSecurity(config, set(), 4000)
        route = security.evaluate(event).route
        assert route is not None
        assert route.roles == [Role.TECHNICAL_LEAD]
        assert route.body == "check PR status"

    def test_dm_prefix(self, config: LarkRoutingConfig) -> None:
        event = make_event(content="DM: scope change")
        security = MessageRouterSecurity(config, set(), 4000)
        route = security.evaluate(event).route
        assert route is not None
        assert route.roles == [Role.DELIVERY_MANAGER]

    def test_both_prefix(self, config: LarkRoutingConfig) -> None:
        event = make_event(content="BOTH: release readiness")
        security = MessageRouterSecurity(config, set(), 4000)
        route = security.evaluate(event).route
        assert route is not None
        assert route.roles == [Role.TECHNICAL_LEAD, Role.DELIVERY_MANAGER]

    def test_default_delivery_to_tech_lead(self, config: LarkRoutingConfig) -> None:
        event = make_event(chat_id="oc_delivery", content="status")
        security = MessageRouterSecurity(config, set(), 4000)
        route = security.evaluate(event).route
        assert route is not None
        assert route.roles == [Role.TECHNICAL_LEAD]

    def test_default_dev_to_developer_qa(self, config: LarkRoutingConfig) -> None:
        event = make_event(chat_id="oc_dev", content="tests passed")
        security = MessageRouterSecurity(config, set(), 4000)
        route = security.evaluate(event).route
        assert route is not None
        assert route.roles == [Role.DEVELOPER_QA]

    def test_approval_request(self, config: LarkRoutingConfig) -> None:
        digest = "a" * 64
        event = make_event(content=f"approve: {digest}")
        security = MessageRouterSecurity(config, set(), 4000)
        route = security.evaluate(event).route
        assert route is not None
        assert route.is_approval_request
        assert route.approval_digest == digest


class TestReplayChecker:
    def test_replay_bounds(self) -> None:
        checker = ReplayChecker([], max_size=3)
        assert checker.record("a")
        assert checker.record("b")
        assert checker.record("c")
        assert not checker.record("a")
        assert checker.record("d")
        assert checker.is_duplicate("b")  # still in set
        assert "a" not in checker.snapshot()
