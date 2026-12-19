"""Shared synthetic fixtures for Lark router tests."""

from __future__ import annotations

import time
from collections.abc import Callable
from pathlib import Path

import pytest

from qaas.lark_router.config import LarkRoutingConfig, RouterSettings
from qaas.lark_router.models import LarkMessageEvent

CTO_OPEN_ID = "ou_" + "1" * 32
BOT_OPEN_ID = "ou_" + "2" * 32
OTHER_OPEN_ID = "ou_" + "3" * 32
DELIVERY_CHAT_ID = "oc_" + "a" * 32
DEV_CHAT_ID = "oc_" + "b" * 32
OTHER_CHAT_ID = "oc_" + "c" * 32
APP_ID = "cli_0123456789abcdef"
NOW = float(int(time.time()))
NOW_MS = str(int(NOW * 1000))


@pytest.fixture
def config() -> LarkRoutingConfig:
    return LarkRoutingConfig(
        schema_version="1.0.0",
        workspace="Synthetic Workspace",
        app_id=APP_ID,
        cto={"open_id": CTO_OPEN_ID, "name": "Synthetic CTO"},
        groups={
            "delivery": {"chat_id": DELIVERY_CHAT_ID, "name": "Delivery"},
            "dev_updates": {"chat_id": DEV_CHAT_ID, "name": "Dev Updates"},
        },
        bot={"open_id": BOT_OPEN_ID, "name": "Synthetic Bot"},
    )


@pytest.fixture
def settings(tmp_path: Path) -> RouterSettings:
    kimi = tmp_path / "kimi"
    kimi.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    kimi.chmod(0o700)
    lark_cli = tmp_path / "lark-cli"
    lark_cli.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    lark_cli.chmod(0o700)
    return RouterSettings(
        state_dir=tmp_path / "state",
        kimi_bin=kimi,
        lark_cli_bin=lark_cli,
        worktree_path=tmp_path / "worktree",
        repo_path=tmp_path,
        correspondent_home=tmp_path / "correspondent-home",
        correspondent_mode="local",
    )


@pytest.fixture
def make_event() -> Callable[..., LarkMessageEvent]:
    def _make(**kwargs: object) -> LarkMessageEvent:
        defaults: dict[str, object] = {
            "chat_id": DELIVERY_CHAT_ID,
            "chat_type": "group",
            "content": "TL: status",
            "create_time": NOW_MS,
            "timestamp": NOW_MS,
            "event_id": "ev_1",
            "message_id": "om_1",
            "message_type": "text",
            "sender_id": CTO_OPEN_ID,
            "sender_type": "user",
            "type": "im.message.receive_v1",
        }
        defaults.update(kwargs)
        return LarkMessageEvent.model_validate(defaults)

    return _make
