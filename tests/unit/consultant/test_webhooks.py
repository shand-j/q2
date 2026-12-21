"""Webhook setup and test-delivery tests."""

from __future__ import annotations

import pytest

from qaas.consultant.models import WebhookConfig
from qaas.consultant.webhooks import (
    WebhookGuideError,
    generate_instructions,
    run_test_delivery,
)


@pytest.mark.at("AT-011-01")
def test_instructions_never_expose_secret() -> None:
    cfg = WebhookConfig(
        provider="github",
        endpoint="https://example.com/webhook",
        secret_ref="secret://hmac-key",
        event_types=["push"],
    )
    instructions = generate_instructions(cfg)
    assert "hmac-key" not in instructions
    assert "secret://" not in instructions
    assert "https://example.com/webhook" in instructions


@pytest.mark.at("AT-011-01")
def test_delivery_verifies_without_exposing_secret() -> None:
    cfg = WebhookConfig(
        provider="github",
        endpoint="https://example.com/webhook",
        secret_ref="secret://hmac-key",
        event_types=["push"],
    )
    result = run_test_delivery(cfg, "super-secret-value")
    assert result["verified"] is True
    assert result["secret_exposed"] is False
    assert "super-secret-value" not in str(result)
    assert result["verification_mac"]


@pytest.mark.at("AT-011-01")
def test_delivery_requires_secret() -> None:
    cfg = WebhookConfig(
        provider="github",
        endpoint="https://example.com/webhook",
        secret_ref="secret://hmac-key",
    )
    with pytest.raises(WebhookGuideError, match="secret value is required"):
        run_test_delivery(cfg, "")
