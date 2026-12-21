"""Secret-safe webhook setup and test delivery for PRD-011."""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

from qaas.consultant.models import WebhookConfig
from qaas.events.errors import EventAuthenticationError
from qaas.events.verify import verify_hmac_signature


class WebhookGuideError(Exception):
    """Raised when webhook setup or verification fails."""


_PROVIDER_TEMPLATES: dict[str, str] = {
    "github": (
        "1. Open Settings > Webhooks in the target repository.\n"
        "2. Payload URL: {endpoint}\n"
        "3. Content type: application/json.\n"
        "4. Secret: use the value stored at the configured secret reference "
        "(never paste here).\n"
        "5. Select the events: {event_types}.\n"
        "6. Enable SSL verification and create the webhook."
    ),
    "gitlab": (
        "1. Open Settings > Webhooks in the target project.\n"
        "2. URL: {endpoint}\n"
        "3. Secret token: use the configured secret reference from your vault.\n"
        "4. Select triggers: {event_types}.\n"
        "5. Keep SSL verification enabled."
    ),
    "generic": (
        "1. Configure your source to POST JSON to {endpoint}.\n"
        "2. Set an HMAC-SHA256 secret and store it at the configured secret "
        "reference.\n"
        "3. Include a signature header matching 'sha256=<hex>'.\n"
        "4. Subscribe to event types: {event_types}."
    ),
}


def generate_instructions(config: WebhookConfig) -> str:
    """Return provider-specific setup instructions with secret values redacted."""
    template = _PROVIDER_TEMPLATES.get(config.provider, _PROVIDER_TEMPLATES["generic"])
    return template.format(
        endpoint=config.endpoint,
        event_types=(", ".join(config.event_types) or "push, pull_request"),
    )


def run_test_delivery(
    config: WebhookConfig,
    secret_value: str,
    *,
    delivery_id: str = "test-delivery-1",
) -> dict[str, Any]:
    """Synthetically verify a webhook delivery without exposing the secret.

    The returned dictionary includes a redacted verification MAC but never the
    raw secret value. The supplied ``WebhookConfig`` is not mutated.
    """
    if not config.endpoint:
        msg = "webhook endpoint is required"
        raise WebhookGuideError(msg)
    if not secret_value:
        msg = "secret value is required for test delivery"
        raise WebhookGuideError(msg)

    body = _synthetic_payload(delivery_id)
    signature = _sign_body(secret_value, body)
    try:
        mac = verify_hmac_signature(secret_value, body, signature)
    except EventAuthenticationError as exc:
        return {
            "delivery_id": delivery_id,
            "verified": False,
            "provider": config.provider,
            "endpoint": config.endpoint,
            "error": str(exc),
            "dedupe_key": _delivery_dedupe_key(delivery_id),
            "secret_exposed": False,
        }

    return {
        "delivery_id": delivery_id,
        "verified": True,
        "provider": config.provider,
        "endpoint": config.endpoint,
        "verification_mac": mac,
        "dedupe_key": _delivery_dedupe_key(delivery_id),
        "routing": {"event_type": "push", "repository": "synthetic-client/repo"},
        "secret_exposed": False,
    }


def _synthetic_payload(delivery_id: str) -> bytes:
    payload = json.dumps(
        {
            "action": "opened",
            "number": 1,
            "repository": {"full_name": "synthetic-client/repo"},
            "delivery_id": delivery_id,
        },
        sort_keys=True,
    )
    return payload.encode()


def _sign_body(secret: str, body: bytes) -> str:
    key = secret.encode("utf-8")
    return "sha256=" + hmac.new(key, body, hashlib.sha256).hexdigest()


def _delivery_dedupe_key(delivery_id: str) -> str:
    return hashlib.sha256(f"webhook:{delivery_id}".encode()).hexdigest()
