"""Provider connection definitions, secret resolution, and header extraction."""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Literal, Protocol

from qaas.contracts.common import ContractModel, EnvironmentClass, Identifier, JsonInt
from qaas.contracts.models import InstanceConfig
from qaas.deployment.secrets import validate_secret_ref
from qaas.events.errors import EventAuthenticationError, EventScopeDeniedError

SourceKind = Literal[
    "source_control", "ci", "issue", "deployment", "incident", "schedule", "manual"
]


class ProviderKind(StrEnum):
    """Supported webhook and polling provider adapters."""

    GITHUB = "github"
    GENERIC_HMAC = "generic_hmac"
    BEARER = "bearer"
    MANUAL = "manual"
    SCHEDULE = "schedule"
    CDEVENTS = "cdevents"
    POLLING = "polling"


class SecretResolver(Protocol):
    """Resolves instance-scoped secret references without persisting plaintext."""

    async def resolve(self, secret_ref: str) -> str:
        """Return the UTF-8 secret material for ``secret_ref``."""
        ...


class EnvSecretResolver:
    """Resolves ``env-ref://VAR`` references from an environment mapping."""

    def __init__(self, env: Mapping[str, str] | None = None) -> None:
        """Bind to ``os.environ`` or an explicit environment mapping."""
        self._env = env

    async def resolve(self, secret_ref: str) -> str:
        """Resolve an ``env-ref://`` reference or fail closed."""
        if not secret_ref.startswith("env-ref://"):
            msg = "only env-ref:// secrets are supported by EnvSecretResolver"
            raise EventAuthenticationError(msg)
        var = secret_ref.removeprefix("env-ref://")
        source = os.environ if self._env is None else self._env
        value = source.get(var, "")
        if not value:
            msg = "referenced webhook secret is not configured"
            raise EventAuthenticationError(msg)
        return value


class MappingSecretResolver:
    """Deterministic in-memory secret resolver for offline tests and harnesses."""

    def __init__(self, secrets: Mapping[str, str]) -> None:
        """Copy the secret-reference-to-value mapping."""
        self._secrets = dict(secrets)

    async def resolve(self, secret_ref: str) -> str:
        """Return the configured secret or fail closed when missing."""
        value = self._secrets.get(secret_ref, "")
        if not value:
            msg = "referenced webhook secret is not configured"
            raise EventAuthenticationError(msg)
        return value


class EventSourceConnection(ContractModel):
    """Allowlisted inbound connection bound to one engagement instance."""

    connection_id: str
    instance_id: Identifier
    provider: ProviderKind
    kind: SourceKind
    repository_or_project: str
    project: str | None = None
    secret_ref: str | None = None
    enabled: bool = True
    max_payload_bytes: JsonInt = 262144
    timestamp_tolerance_seconds: JsonInt = 300
    require_timestamp: bool = False
    allowed_events: tuple[str, ...] = ()
    allowed_actions: tuple[str, ...] = ()
    allowed_environments: tuple[EnvironmentClass, ...] = (
        EnvironmentClass.EPHEMERAL_NONPROD,
        EnvironmentClass.INSTANCE_LOCAL_INTEGRATION,
        EnvironmentClass.STAGING,
        EnvironmentClass.SYNTHETIC,
    )


@dataclass(frozen=True)
class ExtractedDelivery:
    """Transport-level delivery metadata extracted from HTTP headers."""

    delivery_id: str | None = None
    provider_event: str | None = None
    signature: str | None = None
    timestamp: str | None = None
    bearer_token: str | None = None
    content_type: str | None = None


def extract_github_delivery(headers: Mapping[str, str]) -> ExtractedDelivery:
    """Extract GitHub webhook signature, delivery GUID, event name, and timestamp."""
    signature = headers.get("x-hub-signature-256") or headers.get("X-Hub-Signature-256")
    delivery = headers.get("x-github-delivery") or headers.get("X-GitHub-Delivery")
    event = headers.get("x-github-event") or headers.get("X-GitHub-Event")
    timestamp = (
        headers.get("x-hub-timestamp")
        or headers.get("X-Hub-Timestamp")
        or headers.get("x-github-timestamp")
        or headers.get("X-GitHub-Timestamp")
    )
    auth = headers.get("authorization") or headers.get("Authorization")
    token = auth.removeprefix("Bearer ").strip() if auth else None
    return ExtractedDelivery(
        delivery_id=delivery.strip() if delivery and delivery.strip() else None,
        provider_event=event.strip() if event and event.strip() else None,
        signature=signature.strip() if signature and signature.strip() else None,
        timestamp=timestamp.strip() if timestamp and timestamp.strip() else None,
        bearer_token=token or None,
        content_type=headers.get("content-type") or headers.get("Content-Type"),
    )


def extract_generic_hmac_delivery(headers: Mapping[str, str]) -> ExtractedDelivery:
    """Extract generic HMAC-SHA256 signature, timestamp, delivery ID, and event."""
    signature = (
        headers.get("x-qaas-signature-256")
        or headers.get("X-QaaS-Signature-256")
        or headers.get("x-signature-256")
        or headers.get("X-Signature-256")
    )
    timestamp = (
        headers.get("x-qaas-timestamp")
        or headers.get("X-QaaS-Timestamp")
        or headers.get("x-timestamp")
        or headers.get("X-Timestamp")
    )
    delivery = (
        headers.get("x-qaas-delivery")
        or headers.get("X-QaaS-Delivery")
        or headers.get("x-delivery-id")
        or headers.get("X-Delivery-Id")
    )
    event = (
        headers.get("x-qaas-event")
        or headers.get("X-QaaS-Event")
        or headers.get("x-event-type")
        or headers.get("X-Event-Type")
    )
    auth = headers.get("authorization") or headers.get("Authorization")
    token = auth.removeprefix("Bearer ").strip() if auth else None
    return ExtractedDelivery(
        delivery_id=delivery.strip() if delivery and delivery.strip() else None,
        provider_event=event.strip() if event and event.strip() else None,
        signature=signature.strip() if signature and signature.strip() else None,
        timestamp=timestamp.strip() if timestamp and timestamp.strip() else None,
        bearer_token=token or None,
        content_type=headers.get("content-type") or headers.get("Content-Type"),
    )


def extract_bearer_delivery(headers: Mapping[str, str]) -> ExtractedDelivery:
    """Extract bearer token and optional delivery/event headers."""
    extracted = extract_generic_hmac_delivery(headers)
    if extracted.bearer_token:
        return extracted
    auth = headers.get("authorization") or headers.get("Authorization")
    if auth and auth.lower().startswith("bearer "):
        token = auth[7:].strip()
        return ExtractedDelivery(
            delivery_id=extracted.delivery_id,
            provider_event=extracted.provider_event,
            timestamp=extracted.timestamp,
            bearer_token=token or None,
            content_type=extracted.content_type,
        )
    return extracted


def connections_from_instance_config(
    config: InstanceConfig,
) -> dict[str, EventSourceConnection]:
    """Build the fail-closed connection allowlist from canonical ``InstanceConfig``.

    Sources opt into provider adapters through ``endpoint`` or connector type;
    every source must belong to ``config.instance_id`` and carry a valid
    instance-scoped ``secret_ref`` before it can receive webhook traffic.
    """
    connector_types = {c.source_id: c.type for c in config.connectors}
    connections: dict[str, EventSourceConnection] = {}
    project = config.hosting.project
    for source in config.sources:
        if source.instance_id != config.instance_id:
            msg = f"cross-engagement source rejected: {source.source_id}"
            raise EventScopeDeniedError(msg)
        if not source.secret_ref:
            msg = f"source {source.source_id} requires an instance-scoped secret_ref"
            raise EventScopeDeniedError(msg)
        validate_secret_ref(
            source.secret_ref,
            instance_id=config.instance_id,
            project=project or "",
            path=f"$.sources[{source.source_id}].secret_ref",
        )
        hint = f"{source.endpoint or ''} {connector_types.get(source.source_id, '')}"
        if source.kind == "schedule":
            provider = ProviderKind.SCHEDULE
        elif "cdevents" in hint.lower():
            provider = ProviderKind.CDEVENTS
        elif "github" in hint.lower():
            provider = ProviderKind.GITHUB
        elif "bearer" in hint.lower():
            provider = ProviderKind.BEARER
        elif "poll" in hint.lower():
            provider = ProviderKind.POLLING
        else:
            provider = ProviderKind.GENERIC_HMAC
        connections[source.source_id] = EventSourceConnection(
            connection_id=source.source_id,
            instance_id=source.instance_id,
            provider=provider,
            kind=source.kind,
            repository_or_project=source.repository_or_project,
            project=source.project or project,
            secret_ref=source.secret_ref,
            enabled=True,
            allowed_events=tuple(source.allowed_events or ()),
            allowed_actions=tuple(source.allowed_actions or ()),
        )
    return connections


def is_valid_connection_id(connection_id: str) -> bool:
    """Return True for bounded, safe connection identifiers."""
    return (
        bool(connection_id)
        and len(connection_id) <= 128
        and bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]*", connection_id))
    )


__all__ = [
    "EnvSecretResolver",
    "EventSourceConnection",
    "ExtractedDelivery",
    "MappingSecretResolver",
    "ProviderKind",
    "SecretResolver",
    "SourceKind",
    "connections_from_instance_config",
    "extract_bearer_delivery",
    "extract_generic_hmac_delivery",
    "extract_github_delivery",
    "is_valid_connection_id",
]
