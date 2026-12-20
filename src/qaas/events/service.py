"""``EventGatewayService`` coordinating verification, policy, outbox, and replay."""

from __future__ import annotations

import time
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from qaas.contracts.canonical import canonical_sha256, sha256_hex
from qaas.contracts.common import DataClassification
from qaas.contracts.models import EventEnvelope, InstanceConfig
from qaas.events.config import (
    DETERMINISTIC_M2_ACTIONS,
    EventPolicyBundle,
    ScheduleSpec,
    build_default_policy_bundle,
)
from qaas.events.errors import (
    CrossInstanceEventError,
    EventNotFoundError,
    EventPayloadValidationError,
    EventRateLimitedError,
    EventScopeDeniedError,
    EventsError,
    ReplayUnauthorizedError,
    SourceDisabledError,
)
from qaas.events.normalize import (
    ManualEventInput,
    ScheduleTriggerInput,
    build_event_envelope,
    canonical_payload_digest,
    normalize_manual_event,
    normalize_provider_event,
    normalize_schedule_event,
)
from qaas.events.outbox import DispatchSummary, OrchestrationPort, OutboxDispatcher
from qaas.events.policy import EventPolicyEngine
from qaas.events.polling import PolledRecord, PollIngestResult
from qaas.events.providers import (
    EnvSecretResolver,
    EventSourceConnection,
    ExtractedDelivery,
    ProviderKind,
    SecretResolver,
    connections_from_instance_config,
    extract_bearer_delivery,
    extract_generic_hmac_delivery,
    extract_github_delivery,
    is_valid_connection_id,
)
from qaas.events.redaction import GatewayRedactor
from qaas.events.replay import ReplayResult, ReplayService, authorize_replay
from qaas.events.store import (
    AcceptResult,
    EventAuditEntry,
    EventsStore,
    SourceState,
)
from qaas.events.telemetry import EventsTelemetry
from qaas.events.verify import (
    enforce_timestamp_window,
    parse_strict_json,
    read_bounded_body,
    validate_content_type,
    validate_provider_payload,
    verify_bearer_token,
    verify_hmac_signature,
)
from qaas.orchestration.api import CallerContext
from qaas.orchestration.models import Clock, SystemClock, to_utc_iso

CONSULTANT_WRITE_ROLES = frozenset({"consultant_launcher", "human_reviewer"})
CONSULTANT_READ_ROLES = frozenset(
    {"consultant_launcher", "human_reviewer", "viewer", "policy_service"}
)


class EventGatewayService:
    """Instance-scoped M2 event gateway with transactional outbox activation."""

    def __init__(
        self,
        *,
        instance_config: InstanceConfig,
        orchestrator: OrchestrationPort,
        store: EventsStore | None = None,
        session_factory: async_sessionmaker[AsyncSession] | None = None,
        policy_bundle: EventPolicyBundle | None = None,
        connections: Mapping[str, EventSourceConnection] | None = None,
        secret_resolver: SecretResolver | None = None,
        telemetry: EventsTelemetry | None = None,
        clock: Clock | None = None,
    ) -> None:
        """Wire the gateway for one engagement instance.

        Either ``store`` or ``session_factory`` must be supplied. When a custom
        ``policy_bundle`` is supplied, the store's policy engine is rebound so
        policy corrections apply uniformly to ingress, outbox, and replay.
        """
        self.instance_config = instance_config
        self.instance_id = instance_config.instance_id
        self.orchestrator = orchestrator
        self.clock = clock or SystemClock()
        self.telemetry = telemetry or EventsTelemetry.noop()
        self.redactor = GatewayRedactor()
        self.secret_resolver = secret_resolver or EnvSecretResolver()
        self.connections: dict[str, EventSourceConnection] = dict(
            connections
            if connections is not None
            else connections_from_instance_config(instance_config)
        )
        self.policy_bundle = policy_bundle or build_default_policy_bundle(
            instance_config, self.connections
        )
        self.policy_engine = EventPolicyEngine(
            instance_config=instance_config,
            bundle=self.policy_bundle,
            connections=self.connections,
            clock=self.clock,
        )
        if store is None:
            if session_factory is None:
                msg = "either store or session_factory is required"
                raise ValueError(msg)
            store = EventsStore(
                session_factory, policy_engine=self.policy_engine, clock=self.clock
            )
        else:
            store.policy_engine = self.policy_engine
        self.store = store
        self.store.redactor = self.redactor
        self.dispatcher = OutboxDispatcher(
            store,
            orchestrator,
            telemetry=self.telemetry,
            clock=self.clock,
            max_concurrent=self.policy_bundle.outbox_concurrency,
        )
        self.dispatcher.redactor = self.redactor
        self.replay_service = ReplayService(
            store,
            self.policy_engine,
            connections=self.connections,
            telemetry=self.telemetry,
            clock=self.clock,
        )

    def update_policy(
        self,
        bundle: EventPolicyBundle,
        *,
        connections: Mapping[str, EventSourceConnection] | None = None,
    ) -> None:
        """Activate a corrected policy bundle across ingress, outbox, and replay."""
        self.policy_bundle = bundle
        if connections is not None:
            self.connections = dict(connections)
        self.policy_engine = EventPolicyEngine(
            instance_config=self.instance_config,
            bundle=bundle,
            connections=self.connections,
            clock=self.clock,
        )
        self.store.policy_engine = self.policy_engine
        self.replay_service = ReplayService(
            self.store,
            self.policy_engine,
            connections=self.connections,
            telemetry=self.telemetry,
            clock=self.clock,
        )

    def _now_dt(self) -> datetime:
        return datetime.fromisoformat(
            self.clock.now_iso().replace("Z", "+00:00")
        ).astimezone(UTC)

    def authorize_consultant(
        self, caller: CallerContext, *, write: bool = False
    ) -> None:
        """Enforce instance ownership and consultant role for manual/read APIs."""
        if caller.instance_id != self.instance_id:
            msg = "caller instance does not match this engagement instance"
            raise CrossInstanceEventError(msg)
        allowed = CONSULTANT_WRITE_ROLES if write else CONSULTANT_READ_ROLES
        roles = set(caller.roles)
        if write and "events:write" in roles:
            return
        if not write and "events:replay" in roles:
            return
        if not roles & allowed:
            msg = "caller lacks role for event gateway operation"
            raise ReplayUnauthorizedError(msg)

    def _connection_or_raise(self, connection_id: str) -> EventSourceConnection:
        if not is_valid_connection_id(connection_id):
            msg = "invalid connection_id"
            raise EventScopeDeniedError(msg)
        connection = self.connections.get(connection_id)
        if connection is None or connection.instance_id != self.instance_id:
            msg = "source connection is not allowlisted for this engagement instance"
            raise EventScopeDeniedError(msg)
        return connection

    async def _assert_source_enabled(self, connection: EventSourceConnection) -> None:
        if not connection.enabled:
            msg = "source connection is disabled by kill switch"
            raise SourceDisabledError(msg)
        state = await self.store.get_source_state(
            self.instance_id, connection.connection_id
        )
        if state is not None and not state.enabled:
            msg = "source connection is disabled by kill switch"
            raise SourceDisabledError(msg)

    def _raise_for_disposition(self, result: AcceptResult) -> None:
        exc: EventsError | None = None
        if result.disposition == "rejected":
            if result.reason_code == "source_disabled":
                exc = SourceDisabledError(result.reason_detail)
            elif "cross_instance" in result.reason_code:
                exc = CrossInstanceEventError(result.reason_detail)
            else:
                exc = EventScopeDeniedError(result.reason_detail)
        elif result.disposition == "rate_limited":
            exc = EventRateLimitedError(
                result.reason_detail,
                retry_after_seconds=result.retry_after_seconds,
                retryable=True,
            )
        if exc is not None:
            exc.audited = True  # type: ignore[attr-defined]
            raise exc

    def _enforce_action_allowlist(
        self, connection: EventSourceConnection, requested_action: str
    ) -> None:
        if requested_action not in DETERMINISTIC_M2_ACTIONS or (
            bool(connection.allowed_actions)
            and requested_action not in connection.allowed_actions
        ):
            msg = "requested_action is not allowlisted for deterministic M2 activation"
            raise EventScopeDeniedError(msg, code="action_not_allowed")

    async def _verify_webhook(
        self, connection: EventSourceConnection, request: Request
    ) -> tuple[bytes, ExtractedDelivery, str, str | None, str | None]:
        validate_content_type(request.headers.get("content-type"))
        body = await read_bounded_body(request, connection.max_payload_bytes)
        headers = dict(request.headers)
        provider = connection.provider
        if provider == ProviderKind.GITHUB:
            delivery = extract_github_delivery(headers)
        elif provider == ProviderKind.BEARER:
            delivery = extract_bearer_delivery(headers)
        else:
            delivery = extract_generic_hmac_delivery(headers)

        secret = (
            await self.secret_resolver.resolve(connection.secret_ref)
            if connection.secret_ref
            else ""
        )
        self.redactor.add_secret(secret)
        if provider == ProviderKind.BEARER:
            verify_bearer_token(secret, delivery.bearer_token)
            method = "bearer_token"
            signature_digest: str | None = None
        elif provider in (
            ProviderKind.GITHUB,
            ProviderKind.GENERIC_HMAC,
            ProviderKind.CDEVENTS,
            ProviderKind.POLLING,
        ):
            signature_digest = verify_hmac_signature(secret, body, delivery.signature)
            method = "hmac_sha256"
        else:
            msg = f"provider {provider} does not accept webhook ingress"
            raise EventScopeDeniedError(msg)

        require_ts = connection.require_timestamp or (
            provider in (ProviderKind.GENERIC_HMAC, ProviderKind.CDEVENTS)
        )
        signed_dt = enforce_timestamp_window(
            delivery.timestamp,
            now=self._now_dt(),
            tolerance_seconds=connection.timestamp_tolerance_seconds,
            required=require_ts,
        )
        signed_at = to_utc_iso(signed_dt) if signed_dt is not None else None
        return body, delivery, method, signature_digest, signed_at

    @staticmethod
    def _validate_webhook_schema(
        connection: EventSourceConnection,
        delivery: ExtractedDelivery,
        payload: dict[str, Any],
    ) -> None:
        if connection.provider == ProviderKind.GITHUB:
            if not delivery.provider_event:
                msg = "missing X-GitHub-Event header"
                raise EventPayloadValidationError(msg)
            validate_provider_payload(delivery.provider_event, payload)
        elif connection.provider == ProviderKind.CDEVENTS or (
            isinstance(payload.get("type"), str)
            and str(payload["type"]).startswith("dev.cdevents.")
        ):
            validate_provider_payload("cdevents", payload)
        else:
            validate_provider_payload("generic", payload)

    async def handle_webhook(
        self, connection_id: str, request: Request
    ) -> AcceptResult:
        """Verify, normalize, policy-check, and persist a webhook before ``202``."""
        started = time.monotonic()
        outcome = "error"
        try:
            connection = self._connection_or_raise(connection_id)
            await self._assert_source_enabled(connection)
            (
                body,
                delivery,
                method,
                signature_digest,
                signed_at,
            ) = await self._verify_webhook(connection, request)
            payload = parse_strict_json(body)
            self._validate_webhook_schema(connection, delivery, payload)
            received_at = self.clock.now_iso()
            data = normalize_provider_event(
                connection, delivery, payload, received_at=received_at
            )
            if (
                connection.allowed_events
                and data.event_type not in connection.allowed_events
            ):
                msg = "event_type is not in the connection allowed_events list"
                raise EventScopeDeniedError(msg)
            payload_sha256 = canonical_payload_digest(payload)
            mapping = self.policy_bundle.find_mapping(
                data.provider_event, data.provider_action
            )
            effective_signed_at = (
                signed_at
                if signed_at is not None
                else (received_at if method == "hmac_sha256" else None)
            )
            envelope = build_event_envelope(
                connection=connection,
                data=data,
                payload_sha256=payload_sha256,
                provider_delivery_id=delivery.delivery_id,
                received_at=received_at,
                verification_method=method,
                policy_version=self.policy_bundle.policy_version,
                signature=signature_digest,
                signed_at=effective_signed_at,
                payload_classification=(
                    mapping.data_classification
                    if mapping
                    else DataClassification.INTERNAL
                ),
                requested_action=(
                    mapping.requested_action if mapping else "run_deterministic_tests"
                ),
                intent_type=mapping.intent_type if mapping else "deterministic_test",
            )
            result = await self.store.accept_envelope(
                envelope,
                connection=connection,
                failure_signature=data.failure_signature,
            )
            self._raise_for_disposition(result)
            outcome = result.disposition
            if result.disposition == "duplicate":
                self.telemetry.record_duplicate(
                    instance_id=self.instance_id,
                    event_id=envelope.event_id,
                    basis=result.dedupe_basis or "unknown",
                )
            elif result.disposition == "grouped":
                self.telemetry.record_grouped(
                    instance_id=self.instance_id,
                    group_id=result.group_id or "",
                )
            elif result.disposition == "stale":
                self.telemetry.record_stale(
                    instance_id=self.instance_id, event_id=envelope.event_id
                )
            elif result.disposition == "dead_lettered":
                self.telemetry.record_dead_letter(
                    instance_id=self.instance_id,
                    event_id=envelope.event_id,
                    reason_code=result.reason_code,
                )
            return result
        except EventRateLimitedError:
            outcome = "rate_limited"
            self.telemetry.record_rate_limited(
                instance_id=self.instance_id, connection_id=connection_id
            )
            raise
        except Exception as exc:
            code = getattr(exc, "code", "verification_failed")
            if not getattr(exc, "audited", False):
                if not isinstance(exc, (EventScopeDeniedError, SourceDisabledError)):
                    self.telemetry.record_verification_failure(
                        connection_id=connection_id, reason=code
                    )
                await self._audit_ingress_exception(connection_id, exc)
            raise
        finally:
            self.telemetry.record_acceptance_latency(
                instance_id=self.instance_id,
                connection_id=connection_id,
                outcome=outcome,
                seconds=time.monotonic() - started,
            )

    async def _audit_ingress_exception(
        self, connection_id: str, exc: Exception
    ) -> None:
        code = getattr(exc, "code", "ingress_rejected")
        await self.store.record_rejection_audit(
            connection_id=connection_id,
            action="event.ingress",
            target_id=f"conn:{connection_id}",
            reason_code=code,
            reason=self.redactor.redact(str(exc)),
            request_digest=canonical_sha256(
                {"connection_id": connection_id, "code": code}
            ),
        )

    def _build_manual_envelope(
        self,
        connection: EventSourceConnection,
        request: ManualEventInput,
        *,
        actor: str,
    ) -> EventEnvelope:
        received_at = self.clock.now_iso()
        data = normalize_manual_event(request, received_at=received_at)
        document = {
            "kind": "manual",
            "connection_id": connection.connection_id,
            "repository_or_project": request.repository_or_project,
            "revision": request.revision.lower(),
            "requested_action": request.requested_action,
            "environment": request.environment,
            "pull_request": request.pull_request,
            "actor": actor,
            "reason": request.reason,
        }
        delivery_id = request.idempotency_key or (
            f"manual:{sha256_hex(canonical_sha256(document))[:48]}"
        )
        mapping = self.policy_bundle.find_mapping("manual", "requested")
        return build_event_envelope(
            connection=connection,
            data=data,
            payload_sha256=canonical_payload_digest(document),
            provider_delivery_id=delivery_id,
            received_at=received_at,
            verification_method="manual",
            policy_version=self.policy_bundle.policy_version,
            payload_classification=(
                mapping.data_classification if mapping else DataClassification.INTERNAL
            ),
            requested_action=request.requested_action,
            intent_parameters={"requested_action": request.requested_action},
        )

    async def submit_manual(
        self, caller: CallerContext, request: ManualEventInput
    ) -> AcceptResult:
        """Submit an authenticated consultant manual event through the shared path."""
        self.authorize_consultant(caller, write=True)
        connection = self._connection_or_raise(request.connection_id)
        await self._assert_source_enabled(connection)
        if connection.repository_or_project != request.repository_or_project:
            msg = "manual request repository is not allowlisted on this connection"
            raise EventScopeDeniedError(msg)
        try:
            self._enforce_action_allowlist(connection, request.requested_action)
        except EventScopeDeniedError as exc:
            await self._audit_ingress_exception(connection.connection_id, exc)
            raise
        envelope = self._build_manual_envelope(
            connection, request, actor=caller.subject
        )
        result = await self.store.accept_envelope(
            envelope, connection=connection, actor=caller.subject
        )
        self._raise_for_disposition(result)
        return result

    def _schedule_or_raise(self, schedule_id: str) -> ScheduleSpec:
        for schedule in self.policy_bundle.schedules:
            if schedule.schedule_id == schedule_id:
                if not schedule.enabled:
                    msg = "schedule is disabled"
                    raise SourceDisabledError(msg)
                return schedule
        msg = f"schedule not found in this instance: {schedule_id}"
        raise EventNotFoundError(msg)

    async def trigger_schedule(
        self,
        caller: CallerContext | None,
        schedule_id: str,
        request: ScheduleTriggerInput,
    ) -> AcceptResult:
        """Trigger a configured schedule through the shared envelope/policy path."""
        if caller is not None:
            self.authorize_consultant(caller, write=True)
        schedule = self._schedule_or_raise(schedule_id)
        connection = self._connection_or_raise(schedule.connection_id)
        await self._assert_source_enabled(connection)
        try:
            self._enforce_action_allowlist(connection, schedule.requested_action)
        except EventScopeDeniedError as exc:
            await self._audit_ingress_exception(connection.connection_id, exc)
            raise
        received_at = self.clock.now_iso()
        observed_at = request.observed_at or received_at
        trigger_id = request.trigger_id or (
            f"trigger:{sha256_hex(f'{schedule_id}:{observed_at}')[:40]}"
        )
        data = normalize_schedule_event(
            schedule_id=schedule.schedule_id,
            repository_or_project=schedule.repository_or_project,
            trigger_id=trigger_id,
            observed_at=observed_at,
            requested_action=schedule.requested_action,
            revision=request.revision,
            environment=request.environment,
        )
        document = {
            "kind": "schedule",
            "schedule_id": schedule.schedule_id,
            "connection_id": connection.connection_id,
            "trigger_id": trigger_id,
            "observed_at": observed_at,
            "revision": request.revision,
            "environment": request.environment,
        }
        envelope = build_event_envelope(
            connection=connection,
            data=data,
            payload_sha256=canonical_payload_digest(document),
            provider_delivery_id=f"schedule:{schedule.schedule_id}:{trigger_id}",
            received_at=received_at,
            verification_method="manual" if caller is not None else "bearer_token",
            policy_version=self.policy_bundle.policy_version,
            requested_action=schedule.requested_action,
        )
        result = await self.store.accept_envelope(
            envelope,
            connection=connection,
            actor=caller.subject if caller is not None else "schedule_timer",
        )
        self._raise_for_disposition(result)
        return result

    async def ingest_polled_record(
        self, connection: EventSourceConnection, record: PolledRecord
    ) -> PollIngestResult:
        """Normalize a polled record into the exact webhook EventEnvelope path."""
        await self._assert_source_enabled(connection)
        received_at = self.clock.now_iso()
        validate_provider_payload("generic", record.payload)
        data = normalize_provider_event(
            connection,
            ExtractedDelivery(delivery_id=record.record_id),
            record.payload,
            received_at=received_at,
        )
        payload_sha256 = canonical_payload_digest(record.payload)
        mapping = self.policy_bundle.find_mapping(
            data.provider_event, data.provider_action
        )
        envelope = build_event_envelope(
            connection=connection,
            data=data,
            payload_sha256=payload_sha256,
            provider_delivery_id=f"poll:{connection.connection_id}:{record.record_id}",
            received_at=received_at,
            verification_method="bearer_token",
            policy_version=self.policy_bundle.policy_version,
            payload_classification=(
                mapping.data_classification if mapping else DataClassification.INTERNAL
            ),
            requested_action=(
                mapping.requested_action if mapping else "run_deterministic_tests"
            ),
        )
        result = await self.store.accept_envelope(
            envelope,
            connection=connection,
            failure_signature=data.failure_signature,
            actor=f"poller:{connection.connection_id}",
        )
        return PollIngestResult(
            disposition=result.disposition, event_id=envelope.event_id
        )

    async def dispatch_outbox(self, *, limit: int = 20) -> DispatchSummary:
        """Dispatch pending outbox rows idempotently to PRD-003."""
        return await self.dispatcher.dispatch_pending(limit=limit)

    async def replay_event(
        self,
        caller: CallerContext,
        event_id: str,
        *,
        reason: str = "consultant policy-corrected replay",
    ) -> ReplayResult:
        """Replay an event under current policy with consultant authorization."""
        authorize_replay(
            caller,
            expected_instance_id=self.instance_id,
            reviewers=self.instance_config.reviewers,
        )
        return await self.replay_service.replay(caller, event_id, reason=reason)

    async def set_source_enabled(
        self,
        caller: CallerContext,
        connection_id: str,
        *,
        enabled: bool,
        reason: str,
    ) -> SourceState:
        """Toggle a source kill switch while retaining all audit history."""
        authorize_replay(
            caller,
            expected_instance_id=self.instance_id,
            reviewers=self.instance_config.reviewers,
        )
        connection = self._connection_or_raise(connection_id)
        if not enabled:
            self.telemetry.record_source_quarantine(
                instance_id=self.instance_id, connection_id=connection_id
            )
        return await self.store.set_source_state(
            connection=connection,
            enabled=enabled,
            actor=caller.subject,
            reason=reason,
        )

    async def list_audits_for_event(
        self, caller: CallerContext, event_id: str
    ) -> Sequence[EventAuditEntry]:
        """Return audit history for an event after consultant/read authorization."""
        self.authorize_consultant(caller, write=False)
        return await self.store.list_audits(self.instance_id, target_id=event_id)


__all__ = [
    "CONSULTANT_READ_ROLES",
    "CONSULTANT_WRITE_ROLES",
    "EventGatewayService",
]
