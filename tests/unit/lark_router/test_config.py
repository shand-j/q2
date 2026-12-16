"""Tests for typed routing configuration and runtime settings."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from conftest import (
    APP_ID,
    BOT_OPEN_ID,
    CTO_OPEN_ID,
    DELIVERY_CHAT_ID,
    DEV_CHAT_ID,
    OTHER_CHAT_ID,
)
from qaas.lark_router.config import (
    LarkRoutingConfig,
    RouterSettings,
    RoutingConfigError,
    load_routing_config,
)


def _valid_payload() -> dict[str, object]:
    return {
        "schema_version": "1.0.0",
        "workspace": "Synthetic",
        "app_id": APP_ID,
        "cto": {"open_id": CTO_OPEN_ID, "name": "CTO"},
        "groups": {
            "delivery": {"chat_id": DELIVERY_CHAT_ID, "name": "Delivery"},
            "dev_updates": {"chat_id": DEV_CHAT_ID, "name": "Dev"},
        },
        "bot": {"open_id": BOT_OPEN_ID, "name": "Bot"},
    }


def test_valid_config_exposes_typed_properties(config: LarkRoutingConfig) -> None:
    assert config.cto_open_id == CTO_OPEN_ID
    assert config.bot_open_id == BOT_OPEN_ID
    assert config.delivery_chat_id == DELIVERY_CHAT_ID
    assert config.dev_updates_chat_id == DEV_CHAT_ID
    assert config.rules.thread_replies_preferred is True


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("cto_open_id", "ou_short"),
        ("cto_open_id", "ou_" + "Z" * 32),
        ("bot_open_id", "user_123"),
        ("delivery_chat_id", "oc_delivery"),
        ("dev_updates_chat_id", "oc_" + "g" * 32),
        ("app_id", "cli_short"),
        ("app_id", "app_0123456789abcdef"),
    ],
)
def test_strict_id_patterns_rejected(field: str, value: str) -> None:
    payload = _valid_payload()
    if field == "cto_open_id":
        payload["cto"] = {"open_id": value, "name": "CTO"}
    elif field == "bot_open_id":
        payload["bot"] = {"open_id": value, "name": "Bot"}
    elif field == "app_id":
        payload["app_id"] = value
    else:
        group = "delivery" if field == "delivery_chat_id" else "dev_updates"
        groups = dict(payload["groups"])  # type: ignore[arg-type]
        groups[group] = {"chat_id": value, "name": group}
        payload["groups"] = groups
    with pytest.raises(ValidationError):
        LarkRoutingConfig.model_validate(payload)


def test_missing_group_key_rejected_with_clear_error(tmp_path: Path) -> None:
    payload = _valid_payload()
    payload["groups"] = {"delivery": {"chat_id": DELIVERY_CHAT_ID, "name": "Delivery"}}
    target = tmp_path / "routing.json"
    target.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(RoutingConfigError, match="dev_updates"):
        load_routing_config(target)


def test_missing_file_rejected_with_clear_error(tmp_path: Path) -> None:
    with pytest.raises(RoutingConfigError, match="not found"):
        load_routing_config(tmp_path / "missing.json")


def test_invalid_json_rejected_with_clear_error(tmp_path: Path) -> None:
    target = tmp_path / "routing.json"
    target.write_text("{bad", encoding="utf-8")
    with pytest.raises(RoutingConfigError, match="not valid JSON"):
        load_routing_config(target)


def test_extra_keys_rejected() -> None:
    payload = _valid_payload()
    payload["unexpected"] = True
    with pytest.raises(ValidationError, match="extra_forbidden"):
        LarkRoutingConfig.model_validate(payload)


def test_duplicate_group_ids_rejected() -> None:
    payload = _valid_payload()
    payload["groups"] = {
        "delivery": {"chat_id": DELIVERY_CHAT_ID, "name": "Delivery"},
        "dev_updates": {"chat_id": DELIVERY_CHAT_ID, "name": "Dev"},
    }
    with pytest.raises(ValidationError, match="must differ"):
        LarkRoutingConfig.model_validate(payload)


def test_same_group_ids_allowed_when_distinct() -> None:
    payload = _valid_payload()
    groups = dict(payload["groups"])  # type: ignore[arg-type]
    groups["dev_updates"] = {"chat_id": OTHER_CHAT_ID, "name": "Dev"}
    payload["groups"] = groups
    cfg = LarkRoutingConfig.model_validate(payload)
    assert cfg.dev_updates_chat_id == OTHER_CHAT_ID


def test_root_correspondent_uid_rejected(settings: RouterSettings) -> None:
    with pytest.raises(ValidationError):
        RouterSettings(
            state_dir=settings.state_dir,
            kimi_bin=settings.kimi_bin,
            lark_cli_bin=settings.lark_cli_bin,
            correspondent_uid=0,
        )


def test_registered_chat_ids_cover_groups_only_by_default(
    config: LarkRoutingConfig,
) -> None:
    assert config.registered_chat_ids == frozenset({DELIVERY_CHAT_ID, DEV_CHAT_ID})


def test_registered_chat_ids_include_cto_p2p_chat_when_configured(
    config: LarkRoutingConfig,
) -> None:
    p2p_chat_id = "oc_" + "d" * 32
    cto = config.cto.model_copy(update={"p2p_chat_id": p2p_chat_id})
    p2p_config = config.model_copy(update={"cto": cto})
    assert p2p_config.registered_chat_ids == frozenset(
        {DELIVERY_CHAT_ID, DEV_CHAT_ID, p2p_chat_id}
    )


def test_malformed_cto_p2p_chat_id_rejected() -> None:
    payload = _valid_payload()
    payload["cto"] = {
        "open_id": CTO_OPEN_ID,
        "name": "CTO",
        "p2p_chat_id": "oc_not_hex",
    }
    with pytest.raises(ValidationError):
        LarkRoutingConfig.model_validate(payload)
