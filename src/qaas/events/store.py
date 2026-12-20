"""Transactional SQLAlchemy 2.0 async store for PRD-006 events and outbox."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import timedelta
from typing import Any, Literal, TypeVar

from pydantic import model_validator
from sqlalchemy import func, select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from qaas.contracts.adapter_spi import StartRequest
from qaas.contracts.canonical import canonical_sha256, sha256_digest
from qaas.contracts.common import ContractModel
from qaas.contracts.models import EventEnvelope, EventSubject
from qaas.events.config import StormPolicy
from qaas.events.errors import EventConflictError, EventNotFoundError
from qaas.events.models import (
    EventAuditRow,
    EventDeadLetterRow,
    EventEnvelopeRow,
    EventOutboxRow,
    EventPollCheckpointRow,
    EventSourceStateRow,
    EventStatus,
    EventStormGroupRow,
    EventSubjectRevisionRow,
    OutboxStatus,
)
from qaas.events.policy import EventPolicyEngine, SubjectRevisionState
from qaas.events.providers import EventSourceConnection
from qaas.events.ratelimit import compute_storm_group_key, consume_rate_limit
from qaas.events.redaction import DEFAULT_REDACTOR, GatewayRedactor
from qaas.orchestration.models import (
    Clock,
    SystemClock,
    deterministic_id,
    parse_iso,
    to_utc_iso,
)

_T = TypeVar("_T")

AcceptDisposition = Literal[
    "accepted",
    "duplicate",
    "grouped",
    "queued",
    "stale",
    "dead_lettered",
    "rejected",
    "rate_limited",
]


class AcceptResult(ContractModel):
    """Outcome of transactional event acceptance."""

    disposition: AcceptDisposition
    event_id: str | None = None
    envelope: EventEnvelope | None = None
    outbox_id: str | None = None
    intent_id: str | None = None
    run_id: str | None = None
    group_id: str | None = None
    reason_code: str = ""
    reason_detail: str = ""
    retryable: bool = False
    retry_after_seconds: float = 0.0
    dedupe_basis: str | None = None

    @model_validator(mode="after")
    def _populate_event_id(self) -> AcceptResult:
        if self.event_id is None and self.envelope is not None:
            self.event_id = self.envelope.event_id
        return self


def serialize_start_request(request: StartRequest) -> dict[str, Any]:
    """Serialize an SPI ``StartRequest`` omitting unset optional fields.

    Preserves the canonical ``RunSpec`` wire mapping verbatim (including its
    explicit ``null`` defaults) while omitting unset ``deadline_at`` and
    ``shard_id`` keys rejected by ``orchestration-adapter.json``.
    """
    return {
        "contract_version": request.contract_version,
        "identity": request.identity.model_dump(mode="json", exclude_none=True),
        "deadline": request.deadline.model_dump(mode="json", exclude_none=True),
        "payload": {
            "intent_id": request.payload["intent_id"],
            "run_spec": request.payload["run_spec"],
        },
    }


class OutboxEntry(ContractModel):
    """Durable outbox record submitted to the orchestration SPI."""

    instance_id: str
    outbox_id: str
    event_id: str
    intent_id: str
    run_id: str
    idempotency_key: str
    start_request: StartRequest
    status: OutboxStatus
    attempts: int
    max_attempts: int
    next_attempt_at: str
    provider_handle: str | None = None
    last_error_code: str | None = None
    last_error_message: str | None = None


class DeadLetterRecord(ContractModel):
    """Redacted dead-letter projection safe for consultant inspection."""

    instance_id: str
    dead_letter_id: str
    event_id: str | None
    source_connection: str
    reason_code: str
    reason_detail: str
    safe_payload_ref: str
    payload_sha256: str
    policy_version: str
    retryable: bool
    attempts: int
    replayed_at: str | None = None
    replayed_by: str | None = None
    replay_event_id: str | None = None
    created_at: str


class EventStatusView(ContractModel):
    """Inspectable event envelope joined with its current outbox state."""

    envelope: EventEnvelope
    status: EventStatus
    policy_version: str
    group_id: str | None = None
    outbox: OutboxEntry | None = None
    created_at: str
    updated_at: str


class PollCheckpoint(ContractModel):
    """Durable polling cursor plus any uncommitted in-flight page."""

    instance_id: str
    connection_id: str
    cursor: str | None = None
    high_watermark: str | None = None
    in_flight: dict[str, Any] | None = None
    version: int = 0
    updated_at: str = ""


class EventAuditEntry(ContractModel):
    """Hash-chained audit entry for gateway and replay actions."""

    instance_id: str
    sequence: int
    audit_id: str
    actor: str
    connection_id: str | None
    action: str
    target_id: str
    outcome: str
    reason_code: str
    reason: str
    request_digest: str
    previous_digest: str | None
    record_digest: str
    occurred_at: str


class SourceState(ContractModel):
    """Effective enabled/disabled state of a source connection."""

    instance_id: str
    connection_id: str
    enabled: bool
    reason: str
    updated_by: str
    updated_at: str


def compute_event_audit_digest(
    *,
    audit_id: str,
    instance_id: str,
    sequence: int,
    actor: str,
    connection_id: str | None,
    action: str,
    target_id: str,
    outcome: str,
    reason_code: str,
    reason: str,
    request_digest: str,
    previous_digest: str | None,
    occurred_at: str,
) -> str:
    """Compute the tamper-evident hash-chain digest binding all audit fields."""
    return canonical_sha256(
        {
            "audit_id": audit_id,
            "instance_id": instance_id,
            "sequence": sequence,
            "actor": actor,
            "connection_id": connection_id,
            "action": action,
            "target_id": target_id,
            "outcome": outcome,
            "reason_code": reason_code,
            "reason": reason,
            "request_digest": request_digest,
            "previous_digest": previous_digest,
            "occurred_at": occurred_at,
        }
    )


_SHARED_WRITE_LOCKS: dict[str, asyncio.Lock] = {}


def _shared_write_lock(
    session_factory: async_sessionmaker[AsyncSession],
) -> asyncio.Lock:
    bind = getattr(session_factory, "kw", {}).get("bind")
    url = getattr(bind, "url", None)
    key = url.render_as_string(hide_password=True) if url is not None else "default"
    lock = _SHARED_WRITE_LOCKS.get(key)
    if lock is None:
        lock = asyncio.Lock()
        _SHARED_WRITE_LOCKS[key] = lock
    return lock


class EventsStore:
    """SQLAlchemy 2.0 async transactional store for the ``events`` schema."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        *,
        policy_engine: EventPolicyEngine,
        clock: Clock | None = None,
    ) -> None:
        """Initialize over an ``AsyncSession`` factory bound to ``qaas_app``."""
        self._sessions = session_factory
        self.policy_engine = policy_engine
        self.clock = clock or SystemClock()
        self.redactor: GatewayRedactor = DEFAULT_REDACTOR
        self._write_lock = _shared_write_lock(session_factory)

    @asynccontextmanager
    async def transaction(self) -> Any:
        """Open an ``AsyncSession`` transaction committing on success."""
        async with self._sessions() as session, session.begin():
            yield session

    async def _run_serialized_write(
        self,
        instance_id: str,
        fn: Callable[[AsyncSession], Awaitable[_T]],
    ) -> _T:
        """Serialize audit-writing transactions across stores and retry PK races."""
        async with self._write_lock:
            for attempt in range(8):
                try:
                    async with self.transaction() as session:
                        await self._lock_instance(session, instance_id)
                        return await fn(session)
                except IntegrityError:
                    if attempt == 7:
                        raise
                    await asyncio.sleep(0.005 * (attempt + 1))
        msg = "unreachable serialized write state"
        raise EventConflictError(msg, code="serialized_write_exhausted")

    async def _lock_instance(self, session: AsyncSession, instance_id: str) -> None:
        bind = session.get_bind()
        if bind.dialect.name == "postgresql":
            await session.execute(
                text("SELECT pg_advisory_xact_lock(hashtext(:iid))"),
                {"iid": instance_id},
            )

    async def _append_audit(
        self,
        session: AsyncSession,
        *,
        instance_id: str,
        actor: str,
        connection_id: str | None,
        action: str,
        target_id: str,
        outcome: str,
        reason_code: str,
        reason: str,
        request_digest: str,
        occurred_at: str,
    ) -> EventAuditEntry:
        max_seq = await session.scalar(
            select(func.max(EventAuditRow.sequence)).where(
                EventAuditRow.instance_id == instance_id
            )
        )
        sequence = int(max_seq or 0) + 1
        previous = (
            await session.scalar(
                select(EventAuditRow.record_digest)
                .where(
                    EventAuditRow.instance_id == instance_id,
                    EventAuditRow.sequence == sequence - 1,
                )
                .limit(1)
            )
            if sequence > 1
            else None
        )
        audit_id = deterministic_id(
            "event-audit", instance_id, str(sequence), action, target_id
        )
        clean_reason = self.redactor.redact(reason)[:1024]
        record_digest = compute_event_audit_digest(
            audit_id=audit_id,
            instance_id=instance_id,
            sequence=sequence,
            actor=actor,
            connection_id=connection_id,
            action=action,
            target_id=target_id,
            outcome=outcome,
            reason_code=reason_code,
            reason=clean_reason,
            request_digest=request_digest,
            previous_digest=previous,
            occurred_at=occurred_at,
        )
        row = EventAuditRow(
            instance_id=instance_id,
            sequence=sequence,
            audit_id=audit_id,
            actor=actor,
            connection_id=connection_id,
            action=action,
            target_id=target_id,
            outcome=outcome,
            reason_code=reason_code,
            reason=clean_reason,
            request_digest=request_digest,
            previous_digest=previous,
            record_digest=record_digest,
            occurred_at=occurred_at,
        )
        session.add(row)
        await session.flush()
        return EventAuditEntry(
            instance_id=instance_id,
            sequence=sequence,
            audit_id=audit_id,
            actor=actor,
            connection_id=connection_id,
            action=action,
            target_id=target_id,
            outcome=outcome,
            reason_code=reason_code,
            reason=clean_reason,
            request_digest=request_digest,
            previous_digest=previous,
            record_digest=record_digest,
            occurred_at=occurred_at,
        )

    @staticmethod
    def _envelope_row(
        envelope: EventEnvelope,
        *,
        status: EventStatus,
        policy_version: str,
        now: str,
        group_id: str | None = None,
    ) -> EventEnvelopeRow:
        return EventEnvelopeRow(
            instance_id=envelope.instance_id,
            event_id=envelope.event_id,
            source_connection=envelope.source.connection_id,
            provider_delivery_id=envelope.provider_delivery_id,
            dedupe_key=envelope.dedupe_key,
            payload_sha256=envelope.payload_sha256,
            event_type=envelope.event_type,
            repository_or_project=envelope.source.repository_or_project,
            status=status.value,
            envelope=envelope.model_dump(mode="json"),
            policy_version=policy_version,
            group_id=group_id,
            observed_at=envelope.observed_at,
            received_at=envelope.received_at,
            created_at=now,
            updated_at=now,
        )

    def _build_dead_letter(
        self,
        envelope: EventEnvelope,
        *,
        reason_code: str,
        reason_detail: str,
        policy_version: str,
        retryable: bool,
        attempts: int,
        now: str,
    ) -> EventDeadLetterRow:
        dead_letter_id = deterministic_id(
            "dead-letter",
            envelope.instance_id,
            envelope.event_id,
            reason_code,
            policy_version,
            str(attempts),
            now,
        )
        return EventDeadLetterRow(
            instance_id=envelope.instance_id,
            dead_letter_id=dead_letter_id,
            event_id=envelope.event_id,
            source_connection=envelope.source.connection_id,
            reason_code=reason_code,
            reason_detail=self.redactor.redact(reason_detail)[:1024],
            safe_payload_ref=f"event://{envelope.event_id}",
            payload_sha256=envelope.payload_sha256,
            policy_version=policy_version,
            retryable=retryable,
            attempts=attempts,
            created_at=now,
        )

    async def _get_subject_revision(
        self, session: AsyncSession, envelope: EventEnvelope
    ) -> SubjectRevisionState | None:
        if envelope.subject.pull_request is None:
            return None
        subject_key = f"pr:{envelope.subject.pull_request}"
        row = await session.get(
            EventSubjectRevisionRow,
            (envelope.instance_id, envelope.source.connection_id, subject_key),
            with_for_update=True,
        )
        if row is None:
            return None
        return SubjectRevisionState(
            revision=row.revision,
            observed_at=row.observed_at,
            event_id=row.event_id,
        )

    async def _upsert_subject_revision(
        self, session: AsyncSession, envelope: EventEnvelope, *, now: str
    ) -> None:
        if envelope.subject.pull_request is None or not envelope.subject.revision:
            return
        if (
            envelope.normalized_intent.parameters.get("observed_at_authoritative", True)
            is False
        ):
            return
        subject_key = f"pr:{envelope.subject.pull_request}"
        row = await session.get(
            EventSubjectRevisionRow,
            (envelope.instance_id, envelope.source.connection_id, subject_key),
            with_for_update=True,
        )
        if row is None:
            session.add(
                EventSubjectRevisionRow(
                    instance_id=envelope.instance_id,
                    source_connection=envelope.source.connection_id,
                    subject_key=subject_key,
                    revision=envelope.subject.revision.lower(),
                    observed_at=envelope.observed_at,
                    event_id=envelope.event_id,
                    updated_at=now,
                )
            )
        elif parse_iso(envelope.observed_at) >= parse_iso(row.observed_at):
            row.revision = envelope.subject.revision.lower()
            row.observed_at = envelope.observed_at
            row.event_id = envelope.event_id
            row.updated_at = now

    @staticmethod
    def _outbox_from_row(row: EventOutboxRow) -> OutboxEntry:
        return OutboxEntry(
            instance_id=row.instance_id,
            outbox_id=row.outbox_id,
            event_id=row.event_id,
            intent_id=row.intent_id,
            run_id=row.run_id,
            idempotency_key=row.idempotency_key,
            start_request=StartRequest.model_validate(row.start_request),
            status=OutboxStatus(row.status),
            attempts=row.attempts,
            max_attempts=row.max_attempts,
            next_attempt_at=row.next_attempt_at,
            provider_handle=row.provider_handle,
            last_error_code=row.last_error_code,
            last_error_message=row.last_error_message,
        )

    @staticmethod
    def _dead_letter_from_row(row: EventDeadLetterRow) -> DeadLetterRecord:
        return DeadLetterRecord(
            instance_id=row.instance_id,
            dead_letter_id=row.dead_letter_id,
            event_id=row.event_id,
            source_connection=row.source_connection,
            reason_code=row.reason_code,
            reason_detail=row.reason_detail,
            safe_payload_ref=row.safe_payload_ref,
            payload_sha256=row.payload_sha256,
            policy_version=row.policy_version,
            retryable=row.retryable,
            attempts=row.attempts,
            replayed_at=row.replayed_at,
            replayed_by=row.replayed_by,
            replay_event_id=row.replay_event_id,
            created_at=row.created_at,
        )

    async def _find_duplicate(
        self, session: AsyncSession, envelope: EventEnvelope
    ) -> tuple[EventEnvelopeRow | None, str | None]:
        if envelope.provider_delivery_id:
            by_delivery = (
                await session.execute(
                    select(EventEnvelopeRow).where(
                        EventEnvelopeRow.instance_id == envelope.instance_id,
                        EventEnvelopeRow.source_connection
                        == envelope.source.connection_id,
                        EventEnvelopeRow.provider_delivery_id
                        == envelope.provider_delivery_id,
                    )
                )
            ).scalar_one_or_none()
            if by_delivery is not None:
                existing_subject = EventSubject.model_validate(
                    by_delivery.envelope.get("subject", {})
                )
                if (
                    by_delivery.payload_sha256 != envelope.payload_sha256
                    or existing_subject != envelope.subject
                ):
                    msg = (
                        "provider_delivery_id reused with a different payload "
                        "hash or normalized subject"
                    )
                    raise EventConflictError(msg)
                return by_delivery, "provider_delivery_id"
        by_content = (
            await session.execute(
                select(EventEnvelopeRow).where(
                    EventEnvelopeRow.instance_id == envelope.instance_id,
                    EventEnvelopeRow.dedupe_key == envelope.dedupe_key,
                )
            )
        ).scalar_one_or_none()
        if by_content is not None:
            return by_content, "payload_subject_hash"
        return None, None

    async def accept_envelope(
        self,
        envelope: EventEnvelope,
        *,
        connection: EventSourceConnection,
        failure_signature: str | None = None,
        actor: str = "event_gateway",
    ) -> AcceptResult:
        """Persist event, rate-limit, dedupe, storm-group, and outbox atomically.

        Returns only after the transaction commits so ``202 Accepted`` is never
        emitted before durable event/outbox state exists (FR-006-03, NFR-006-01).
        """
        bundle = self.policy_engine.bundle
        now = self.clock.now_iso()
        now_epoch = parse_iso(now).timestamp()
        async with self._write_lock:
            try:
                async with self.transaction() as session:
                    await self._lock_instance(session, envelope.instance_id)
                    state = await session.get(
                        EventSourceStateRow,
                        (envelope.instance_id, connection.connection_id),
                    )
                    if state is not None and not state.enabled:
                        await self._append_audit(
                            session,
                            instance_id=envelope.instance_id,
                            actor=actor,
                            connection_id=connection.connection_id,
                            action="event.ingress",
                            target_id=envelope.event_id,
                            outcome="rejected",
                            reason_code="source_disabled",
                            reason=state.reason or "source kill switch is active",
                            request_digest=envelope.payload_sha256,
                            occurred_at=now,
                        )
                        return AcceptResult(
                            disposition="rejected",
                            envelope=envelope,
                            reason_code="source_disabled",
                            reason_detail=(
                                "source connection is disabled by kill switch"
                            ),
                            retryable=True,
                        )

                    duplicate, basis = await self._find_duplicate(session, envelope)
                    if duplicate is not None:
                        existing_outbox = await self._outbox_for_event(
                            session, duplicate.instance_id, duplicate.event_id
                        )
                        await self._append_audit(
                            session,
                            instance_id=envelope.instance_id,
                            actor=actor,
                            connection_id=connection.connection_id,
                            action="event.dedupe",
                            target_id=duplicate.event_id,
                            outcome="duplicate",
                            reason_code="duplicate_suppressed",
                            reason=f"duplicate suppressed by {basis}",
                            request_digest=envelope.payload_sha256,
                            occurred_at=now,
                        )
                        return AcceptResult(
                            disposition="duplicate",
                            envelope=EventEnvelope.model_validate(duplicate.envelope),
                            outbox_id=(
                                existing_outbox.outbox_id if existing_outbox else None
                            ),
                            intent_id=(
                                existing_outbox.intent_id if existing_outbox else None
                            ),
                            run_id=(
                                existing_outbox.run_id if existing_outbox else None
                            ),
                            group_id=duplicate.group_id,
                            reason_code="duplicate_suppressed",
                            reason_detail=f"duplicate delivery suppressed by {basis}",
                            dedupe_basis=basis,
                        )

                    rate = await consume_rate_limit(
                        session,
                        instance_id=envelope.instance_id,
                        connection_id=connection.connection_id,
                        policy=bundle.rate_limit,
                        now_epoch=now_epoch,
                    )
                    if not rate.allowed:
                        return await self._handle_rate_limited(
                            session,
                            envelope,
                            connection=connection,
                            retry_after=rate.retry_after_seconds,
                            on_exceed=bundle.rate_limit.on_exceed,
                            now=now,
                            actor=actor,
                        )

                    latest = await self._get_subject_revision(session, envelope)
                    evaluation = self.policy_engine.evaluate(
                        envelope, latest_revision=latest
                    )
                    if evaluation.disposition == "reject":
                        await self._append_audit(
                            session,
                            instance_id=envelope.instance_id,
                            actor=actor,
                            connection_id=connection.connection_id,
                            action="event.policy",
                            target_id=envelope.event_id,
                            outcome="rejected",
                            reason_code=evaluation.reason_code,
                            reason=evaluation.reason_detail,
                            request_digest=envelope.payload_sha256,
                            occurred_at=now,
                        )
                        return AcceptResult(
                            disposition="rejected",
                            envelope=envelope,
                            reason_code=evaluation.reason_code,
                            reason_detail=evaluation.reason_detail,
                            retryable=evaluation.retryable,
                        )
                    if evaluation.disposition == "suppress_stale":
                        session.add(
                            self._envelope_row(
                                envelope,
                                status=EventStatus.STALE,
                                policy_version=bundle.policy_version,
                                now=now,
                            )
                        )
                        await self._append_audit(
                            session,
                            instance_id=envelope.instance_id,
                            actor=actor,
                            connection_id=connection.connection_id,
                            action="event.ordering",
                            target_id=envelope.event_id,
                            outcome="suppressed",
                            reason_code=evaluation.reason_code,
                            reason=evaluation.reason_detail,
                            request_digest=envelope.payload_sha256,
                            occurred_at=now,
                        )
                        return AcceptResult(
                            disposition="stale",
                            envelope=envelope,
                            reason_code=evaluation.reason_code,
                            reason_detail=evaluation.reason_detail,
                        )
                    if evaluation.disposition == "dead_letter":
                        return await self._dead_letter_in_tx(
                            session,
                            envelope,
                            reason_code=evaluation.reason_code,
                            reason_detail=evaluation.reason_detail,
                            retryable=evaluation.retryable,
                            attempts=0,
                            now=now,
                            actor=actor,
                        )

                    mapping = evaluation.mapping
                    if mapping is None:
                        return await self._dead_letter_in_tx(
                            session,
                            envelope,
                            reason_code="unmapped_event",
                            reason_detail="allowed evaluation missing action mapping",
                            retryable=True,
                            attempts=0,
                            now=now,
                            actor=actor,
                        )
                    try:
                        start_request = self.policy_engine.compile_start_request(
                            envelope, mapping
                        )
                    except Exception as exc:
                        return await self._dead_letter_in_tx(
                            session,
                            envelope,
                            reason_code="mapping_failed",
                            reason_detail=str(exc),
                            retryable=True,
                            attempts=0,
                            now=now,
                            actor=actor,
                        )

                    spec = start_request.payload["run_spec"]
                    existing_outbox = await self._outbox_by_intent(
                        session,
                        envelope.instance_id,
                        str(spec["intent_id"]),
                        str(spec["idempotency_key"]),
                    )
                    if existing_outbox is not None:
                        return await self._record_intent_duplicate_in_tx(
                            session,
                            envelope,
                            existing_outbox,
                            now=now,
                            actor=actor,
                        )

                    group_key = compute_storm_group_key(
                        instance_id=envelope.instance_id,
                        connection_id=connection.connection_id,
                        event_type=envelope.event_type,
                        repository_or_project=envelope.source.repository_or_project,
                        subject=envelope.subject,
                        failure_signature=failure_signature,
                        policy=bundle.storm,
                    )
                    if group_key is not None:
                        grouped = await self._try_group_in_tx(
                            session,
                            envelope,
                            group_key=group_key,
                            start_request=start_request,
                            storm=bundle.storm,
                            max_attempts=bundle.max_outbox_attempts,
                            now=now,
                            now_epoch=now_epoch,
                            actor=actor,
                        )
                        if grouped is not None:
                            return grouped

                    return await self._insert_accepted_in_tx(
                        session,
                        envelope,
                        start_request=start_request,
                        group_key=group_key,
                        storm=bundle.storm,
                        max_attempts=bundle.max_outbox_attempts,
                        now=now,
                        now_epoch=now_epoch,
                        actor=actor,
                    )
            except IntegrityError as exc:
                raced_envelope, raced_basis = await self._read_existing_after_race(
                    envelope
                )
                if raced_envelope is not None:
                    return AcceptResult(
                        disposition="duplicate",
                        envelope=raced_envelope,
                        reason_code="duplicate_suppressed",
                        reason_detail=(
                            f"concurrent duplicate suppressed by {raced_basis}"
                        ),
                        dedupe_basis=raced_basis,
                    )
                msg = "concurrent event persistence conflict"
                raise EventConflictError(msg) from exc

    async def _read_existing_after_race(
        self, envelope: EventEnvelope
    ) -> tuple[EventEnvelope | None, str | None]:
        async with self._sessions() as session:
            row, basis = await self._find_duplicate(session, envelope)
            if row is None:
                return None, None
            return EventEnvelope.model_validate(row.envelope), basis

    async def _handle_rate_limited(
        self,
        session: AsyncSession,
        envelope: EventEnvelope,
        *,
        connection: EventSourceConnection,
        retry_after: float,
        on_exceed: str,
        now: str,
        actor: str,
    ) -> AcceptResult:
        if on_exceed == "reject":
            await self._append_audit(
                session,
                instance_id=envelope.instance_id,
                actor=actor,
                connection_id=connection.connection_id,
                action="event.rate_limit",
                target_id=envelope.event_id,
                outcome="rate_limited",
                reason_code="rate_limited",
                reason="per-source or instance rate limit exceeded",
                request_digest=envelope.payload_sha256,
                occurred_at=now,
            )
            return AcceptResult(
                disposition="rate_limited",
                envelope=envelope,
                reason_code="rate_limited",
                reason_detail="per-source or instance rate limit exceeded",
                retryable=True,
                retry_after_seconds=retry_after,
            )
        status = EventStatus.QUEUED if on_exceed == "queue" else EventStatus.GROUPED
        session.add(
            self._envelope_row(
                envelope,
                status=status,
                policy_version=self.policy_engine.bundle.policy_version,
                now=now,
            )
        )
        await self._append_audit(
            session,
            instance_id=envelope.instance_id,
            actor=actor,
            connection_id=connection.connection_id,
            action="event.rate_limit",
            target_id=envelope.event_id,
            outcome=status.value,
            reason_code="rate_limited_retained",
            reason="rate limit exceeded; event retained without new outbox dispatch",
            request_digest=envelope.payload_sha256,
            occurred_at=now,
        )
        return AcceptResult(
            disposition="queued" if on_exceed == "queue" else "grouped",
            envelope=envelope,
            reason_code="rate_limited_retained",
            reason_detail="rate limit exceeded; event retained for inspection",
            retryable=True,
            retry_after_seconds=retry_after,
        )

    async def _dead_letter_in_tx(
        self,
        session: AsyncSession,
        envelope: EventEnvelope,
        *,
        reason_code: str,
        reason_detail: str,
        retryable: bool,
        attempts: int,
        now: str,
        actor: str,
    ) -> AcceptResult:
        session.add(
            self._envelope_row(
                envelope,
                status=EventStatus.DEAD_LETTERED,
                policy_version=self.policy_engine.bundle.policy_version,
                now=now,
            )
        )
        await session.flush()
        dl = self._build_dead_letter(
            envelope,
            reason_code=reason_code,
            reason_detail=reason_detail,
            policy_version=self.policy_engine.bundle.policy_version,
            retryable=retryable,
            attempts=attempts,
            now=now,
        )
        session.add(dl)
        await self._append_audit(
            session,
            instance_id=envelope.instance_id,
            actor=actor,
            connection_id=envelope.source.connection_id,
            action="event.dead_letter",
            target_id=envelope.event_id,
            outcome="dead_lettered",
            reason_code=reason_code,
            reason=reason_detail,
            request_digest=envelope.payload_sha256,
            occurred_at=now,
        )
        return AcceptResult(
            disposition="dead_lettered",
            envelope=envelope,
            reason_code=reason_code,
            reason_detail=self.redactor.redact(reason_detail)[:512],
            retryable=retryable,
        )

    async def _record_intent_duplicate_in_tx(
        self,
        session: AsyncSession,
        envelope: EventEnvelope,
        existing_outbox: OutboxEntry,
        *,
        now: str,
        actor: str,
    ) -> AcceptResult:
        session.add(
            self._envelope_row(
                envelope,
                status=EventStatus.GROUPED,
                policy_version=self.policy_engine.bundle.policy_version,
                now=now,
            )
        )
        await self._append_audit(
            session,
            instance_id=envelope.instance_id,
            actor=actor,
            connection_id=envelope.source.connection_id,
            action="event.dedupe",
            target_id=envelope.event_id,
            outcome="duplicate",
            reason_code="intent_already_queued",
            reason="deterministic intent already has an outbox entry",
            request_digest=envelope.payload_sha256,
            occurred_at=now,
        )
        return AcceptResult(
            disposition="duplicate",
            envelope=envelope,
            outbox_id=existing_outbox.outbox_id,
            intent_id=existing_outbox.intent_id,
            run_id=existing_outbox.run_id,
            reason_code="intent_already_queued",
            reason_detail="deterministic intent already queued",
            dedupe_basis="intent_identity",
        )

    async def _try_group_in_tx(
        self,
        session: AsyncSession,
        envelope: EventEnvelope,
        *,
        group_key: str,
        start_request: StartRequest,
        storm: StormPolicy,
        max_attempts: int,
        now: str,
        now_epoch: float,
        actor: str,
    ) -> AcceptResult | None:
        active = (
            await session.execute(
                select(EventStormGroupRow)
                .where(
                    EventStormGroupRow.instance_id == envelope.instance_id,
                    EventStormGroupRow.group_key == group_key,
                    EventStormGroupRow.window_expires_at > now,
                )
                .order_by(EventStormGroupRow.created_at.desc())
                .limit(1)
                .with_for_update()
            )
        ).scalar_one_or_none()
        if active is None:
            return None
        run_count = (
            await session.scalar(
                select(func.count(EventEnvelopeRow.event_id)).where(
                    EventEnvelopeRow.instance_id == envelope.instance_id,
                    EventEnvelopeRow.group_id == active.group_id,
                    EventEnvelopeRow.status.in_(
                        (
                            EventStatus.ACCEPTED.value,
                            EventStatus.DISPATCHED.value,
                            EventStatus.DEAD_LETTERED.value,
                        )
                    ),
                )
            )
            or 0
        )
        if run_count < storm.max_runs_per_group:
            active.event_count += 1
            active.updated_at = now
            return await self._insert_accepted_in_tx(
                session,
                envelope,
                start_request=start_request,
                group_key=group_key,
                storm=storm,
                max_attempts=max_attempts,
                now=now,
                now_epoch=now_epoch,
                actor=actor,
                existing_group=active,
            )
        if active.event_count - run_count >= storm.max_grouped_events:
            session.add(
                self._envelope_row(
                    envelope,
                    status=EventStatus.QUEUED,
                    policy_version=self.policy_engine.bundle.policy_version,
                    now=now,
                    group_id=active.group_id,
                )
            )
            await self._append_audit(
                session,
                instance_id=envelope.instance_id,
                actor=actor,
                connection_id=envelope.source.connection_id,
                action="event.group",
                target_id=envelope.event_id,
                outcome="queued",
                reason_code="storm_group_capacity_exceeded",
                reason=(
                    f"storm group {active.group_id} reached "
                    f"max_grouped_events={storm.max_grouped_events}"
                ),
                request_digest=envelope.payload_sha256,
                occurred_at=now,
            )
            return AcceptResult(
                disposition="queued",
                envelope=envelope,
                group_id=active.group_id,
                reason_code="storm_group_capacity_exceeded",
                reason_detail=(
                    "storm group reached max_grouped_events ceiling; "
                    "event retained for inspection"
                ),
                retryable=True,
            )
        active.event_count += 1
        active.updated_at = now
        session.add(
            self._envelope_row(
                envelope,
                status=EventStatus.GROUPED,
                policy_version=self.policy_engine.bundle.policy_version,
                now=now,
                group_id=active.group_id,
            )
        )
        await self._append_audit(
            session,
            instance_id=envelope.instance_id,
            actor=actor,
            connection_id=envelope.source.connection_id,
            action="event.group",
            target_id=envelope.event_id,
            outcome="grouped",
            reason_code="storm_grouped",
            reason=f"grouped under primary event {active.primary_event_id}",
            request_digest=envelope.payload_sha256,
            occurred_at=now,
        )
        return AcceptResult(
            disposition="grouped",
            envelope=envelope,
            intent_id=active.intent_id,
            run_id=active.run_id,
            group_id=active.group_id,
            reason_code="storm_grouped",
            reason_detail="event grouped under existing storm group",
        )

    async def _insert_accepted_in_tx(
        self,
        session: AsyncSession,
        envelope: EventEnvelope,
        *,
        start_request: StartRequest,
        group_key: str | None,
        storm: StormPolicy,
        max_attempts: int,
        now: str,
        now_epoch: float,
        actor: str,
        existing_group: EventStormGroupRow | None = None,
    ) -> AcceptResult:
        spec = start_request.payload["run_spec"]
        intent_id = str(spec["intent_id"])
        run_id = str(spec["run_id"])
        new_group_id: str | None = None
        if existing_group is not None:
            group_id = existing_group.group_id
        elif group_key is not None and storm.enabled:
            group_id = deterministic_id("storm", envelope.instance_id, group_key, now)
            new_group_id = group_id
        else:
            group_id = None

        session.add(
            self._envelope_row(
                envelope,
                status=EventStatus.ACCEPTED,
                policy_version=self.policy_engine.bundle.policy_version,
                now=now,
                group_id=group_id,
            )
        )
        outbox_id = deterministic_id(
            "outbox", envelope.instance_id, intent_id, str(spec["idempotency_key"])
        )
        session.add(
            EventOutboxRow(
                instance_id=envelope.instance_id,
                outbox_id=outbox_id,
                event_id=envelope.event_id,
                intent_id=intent_id,
                run_id=run_id,
                idempotency_key=str(spec["idempotency_key"]),
                start_request=serialize_start_request(start_request),
                status=OutboxStatus.PENDING.value,
                attempts=0,
                max_attempts=max_attempts,
                next_attempt_at=now,
                created_at=now,
                updated_at=now,
            )
        )
        await self._upsert_subject_revision(session, envelope, now=now)
        if new_group_id is not None and group_key is not None:
            expires = to_utc_iso(
                parse_iso(now) + timedelta(seconds=storm.window_seconds)
            )
            session.add(
                EventStormGroupRow(
                    instance_id=envelope.instance_id,
                    group_id=new_group_id,
                    group_key=group_key,
                    source_connection=envelope.source.connection_id,
                    primary_event_id=envelope.event_id,
                    intent_id=intent_id,
                    run_id=run_id,
                    event_count=1,
                    window_started_at=now,
                    window_expires_at=expires,
                    created_at=now,
                    updated_at=now,
                )
            )
        await self._append_audit(
            session,
            instance_id=envelope.instance_id,
            actor=actor,
            connection_id=envelope.source.connection_id,
            action="event.accept",
            target_id=envelope.event_id,
            outcome="accepted",
            reason_code="accepted",
            reason=f"event and outbox persisted for intent {intent_id}",
            request_digest=envelope.payload_sha256,
            occurred_at=now,
        )
        return AcceptResult(
            disposition="accepted",
            envelope=envelope,
            outbox_id=outbox_id,
            intent_id=intent_id,
            run_id=run_id,
            group_id=group_id,
            reason_code="accepted",
            reason_detail="event and outbox persisted transactionally",
        )

    async def _outbox_for_event(
        self, session: AsyncSession, instance_id: str, event_id: str
    ) -> OutboxEntry | None:
        row = (
            await session.execute(
                select(EventOutboxRow).where(
                    EventOutboxRow.instance_id == instance_id,
                    EventOutboxRow.event_id == event_id,
                )
            )
        ).scalar_one_or_none()
        return self._outbox_from_row(row) if row is not None else None

    async def _outbox_by_intent(
        self,
        session: AsyncSession,
        instance_id: str,
        intent_id: str,
        idempotency_key: str,
    ) -> OutboxEntry | None:
        row = (
            await session.execute(
                select(EventOutboxRow).where(
                    EventOutboxRow.instance_id == instance_id,
                    EventOutboxRow.intent_id == intent_id,
                    EventOutboxRow.idempotency_key == idempotency_key,
                )
            )
        ).scalar_one_or_none()
        return self._outbox_from_row(row) if row is not None else None

    async def claim_outbox(
        self,
        *,
        limit: int,
        worker_id: str,
        lease_seconds: float,
        max_concurrent: int,
    ) -> list[OutboxEntry]:
        """Atomically lease pending or expired outbox rows up to the ceiling."""
        now = self.clock.now_iso()
        expires = to_utc_iso(parse_iso(now) + timedelta(seconds=lease_seconds))
        async with self._write_lock, self.transaction() as session:
            instance_id = self.policy_engine.instance_id
            in_flight_count = int(
                await session.scalar(
                    select(func.count(EventOutboxRow.outbox_id)).where(
                        EventOutboxRow.instance_id == instance_id,
                        EventOutboxRow.status == OutboxStatus.IN_FLIGHT.value,
                        EventOutboxRow.lease_expires_at > now,
                    )
                )
                or 0
            )
            available = max(0, min(limit, max_concurrent - in_flight_count))
            if available == 0:
                return []
            candidates = (
                select(EventOutboxRow.outbox_id)
                .where(
                    EventOutboxRow.instance_id == instance_id,
                    EventOutboxRow.next_attempt_at <= now,
                    (
                        (EventOutboxRow.status == OutboxStatus.PENDING.value)
                        | (
                            (EventOutboxRow.status == OutboxStatus.IN_FLIGHT.value)
                            & (EventOutboxRow.lease_expires_at <= now)
                        )
                    ),
                )
                .order_by(EventOutboxRow.created_at.asc())
                .limit(available)
            )
            if session.get_bind().dialect.name == "postgresql":
                candidates = candidates.with_for_update(skip_locked=True)
            stmt = (
                update(EventOutboxRow)
                .where(
                    EventOutboxRow.outbox_id.in_(candidates),
                    EventOutboxRow.instance_id == instance_id,
                )
                .values(
                    status=OutboxStatus.IN_FLIGHT.value,
                    lease_owner=worker_id,
                    lease_expires_at=expires,
                    updated_at=now,
                )
                .returning(EventOutboxRow)
            )
            rows = (await session.execute(stmt)).scalars().all()
            return [self._outbox_from_row(row) for row in rows]

    async def complete_outbox(
        self, instance_id: str, outbox_id: str, *, provider_handle: str | None
    ) -> None:
        """Mark an outbox entry dispatched and its event ``dispatched``."""
        now = self.clock.now_iso()

        async def _op(session: AsyncSession) -> None:
            row = await session.get(EventOutboxRow, (instance_id, outbox_id))
            if row is None:
                msg = f"outbox entry not found: {outbox_id}"
                raise EventNotFoundError(msg)
            row.status = OutboxStatus.DISPATCHED.value
            row.provider_handle = provider_handle
            row.dispatched_at = now
            row.updated_at = now
            row.lease_owner = None
            row.lease_expires_at = None
            row.last_error_code = None
            row.last_error_message = None
            event_row = await session.get(EventEnvelopeRow, (instance_id, row.event_id))
            if event_row is not None and event_row.status == EventStatus.ACCEPTED.value:
                event_row.status = EventStatus.DISPATCHED.value
                event_row.updated_at = now
            await self._append_audit(
                session,
                instance_id=instance_id,
                actor="event_outbox_dispatcher",
                connection_id=(
                    event_row.source_connection if event_row is not None else None
                ),
                action="event.outbox.dispatch",
                target_id=row.event_id,
                outcome="dispatched",
                reason_code="dispatched",
                reason=f"orchestration workflow {provider_handle or 'accepted'}",
                request_digest=row.start_request["identity"]["request_sha256"],
                occurred_at=now,
            )

        await self._run_serialized_write(instance_id, _op)

    async def fail_outbox(
        self,
        instance_id: str,
        outbox_id: str,
        *,
        error_code: str,
        error_message: str,
        retryable: bool,
        retry_delay_seconds: float,
    ) -> bool:
        """Record a failed outbox attempt, scheduling retry or dead-lettering."""
        now = self.clock.now_iso()
        clean_message = self.redactor.redact(error_message)[:1024]

        async def _op(session: AsyncSession) -> bool:
            row = await session.get(EventOutboxRow, (instance_id, outbox_id))
            if row is None:
                msg = f"outbox entry not found: {outbox_id}"
                raise EventNotFoundError(msg)
            row.attempts += 1
            row.last_error_code = error_code
            row.last_error_message = clean_message
            row.lease_owner = None
            row.lease_expires_at = None
            row.updated_at = now
            event_row = await session.get(EventEnvelopeRow, (instance_id, row.event_id))
            exhausted = not retryable or row.attempts >= row.max_attempts
            if exhausted:
                row.status = OutboxStatus.DEAD_LETTERED.value
                if event_row is not None:
                    event_row.status = EventStatus.DEAD_LETTERED.value
                    event_row.updated_at = now
                    session.add(
                        self._build_dead_letter(
                            EventEnvelope.model_validate(event_row.envelope),
                            reason_code=error_code,
                            reason_detail=clean_message,
                            policy_version=event_row.policy_version,
                            retryable=retryable,
                            attempts=row.attempts,
                            now=now,
                        )
                    )
                await self._append_audit(
                    session,
                    instance_id=instance_id,
                    actor="event_outbox_dispatcher",
                    connection_id=(
                        event_row.source_connection if event_row is not None else None
                    ),
                    action="event.dead_letter",
                    target_id=row.event_id,
                    outcome="dead_lettered",
                    reason_code=error_code,
                    reason=(
                        f"outbox exhausted after {row.attempts} attempts: "
                        f"{clean_message}"
                    ),
                    request_digest=row.start_request["identity"]["request_sha256"],
                    occurred_at=now,
                )
                return True
            row.status = OutboxStatus.PENDING.value
            row.next_attempt_at = to_utc_iso(
                parse_iso(now) + timedelta(seconds=retry_delay_seconds)
            )
            await self._append_audit(
                session,
                instance_id=instance_id,
                actor="event_outbox_dispatcher",
                connection_id=(
                    event_row.source_connection if event_row is not None else None
                ),
                action="event.outbox.retry",
                target_id=row.event_id,
                outcome="retry_scheduled",
                reason_code=error_code,
                reason=f"attempt {row.attempts} failed; retry scheduled",
                request_digest=row.start_request["identity"]["request_sha256"],
                occurred_at=now,
            )
            return False

        return await self._run_serialized_write(instance_id, _op)

    async def record_rejection_audit(
        self,
        *,
        connection_id: str,
        action: str,
        target_id: str,
        reason_code: str,
        reason: str,
        request_digest: str,
        actor: str = "event_gateway",
    ) -> EventAuditEntry:
        """Durably audit an ingress rejection that never creates an envelope."""
        now = self.clock.now_iso()
        instance_id = self.policy_engine.instance_id
        async with self._write_lock, self.transaction() as session:
            await self._lock_instance(session, instance_id)
            return await self._append_audit(
                session,
                instance_id=instance_id,
                actor=actor,
                connection_id=connection_id,
                action=action,
                target_id=target_id,
                outcome="rejected",
                reason_code=reason_code,
                reason=reason,
                request_digest=request_digest,
                occurred_at=now,
            )

    async def record_dead_letter_direct(
        self,
        envelope: EventEnvelope,
        *,
        reason_code: str,
        reason_detail: str,
        retryable: bool,
        actor: str,
    ) -> DeadLetterRecord:
        """Persist a dead-letter record for an already-stored event (e.g. replay)."""
        now = self.clock.now_iso()
        policy_version = self.policy_engine.bundle.policy_version

        async def _op(session: AsyncSession) -> DeadLetterRecord:
            existing = (
                await session.execute(
                    select(EventDeadLetterRow).where(
                        EventDeadLetterRow.instance_id == envelope.instance_id,
                        EventDeadLetterRow.event_id == envelope.event_id,
                        EventDeadLetterRow.reason_code == reason_code,
                        EventDeadLetterRow.policy_version == policy_version,
                        EventDeadLetterRow.replayed_at.is_(None),
                    )
                )
            ).scalar_one_or_none()
            if existing is None:
                row = self._build_dead_letter(
                    envelope,
                    reason_code=reason_code,
                    reason_detail=reason_detail,
                    policy_version=policy_version,
                    retryable=retryable,
                    attempts=0,
                    now=now,
                )
                session.add(row)
                await session.flush()
            else:
                row = existing
            await self._append_audit(
                session,
                instance_id=envelope.instance_id,
                actor=actor,
                connection_id=envelope.source.connection_id,
                action="event.dead_letter",
                target_id=envelope.event_id,
                outcome="dead_lettered",
                reason_code=reason_code,
                reason=reason_detail,
                request_digest=envelope.payload_sha256,
                occurred_at=now,
            )
            return self._dead_letter_from_row(row)

        return await self._run_serialized_write(envelope.instance_id, _op)

    async def get_event(
        self, instance_id: str, event_id: str
    ) -> EventStatusView | None:
        """Load an event envelope and its outbox state scoped to ``instance_id``."""
        async with self._sessions() as session:
            row = await session.get(EventEnvelopeRow, (instance_id, event_id))
            if row is None:
                return None
            outbox = await self._outbox_for_event(session, instance_id, event_id)
            return EventStatusView(
                envelope=EventEnvelope.model_validate(row.envelope),
                status=EventStatus(row.status),
                policy_version=row.policy_version,
                group_id=row.group_id,
                outbox=outbox,
                created_at=row.created_at,
                updated_at=row.updated_at,
            )

    async def list_events(
        self,
        instance_id: str,
        *,
        status: EventStatus | None = None,
        limit: int = 100,
    ) -> list[EventStatusView]:
        """List inspectable events for one instance, optionally filtered by status."""
        stmt = select(EventEnvelopeRow).where(
            EventEnvelopeRow.instance_id == instance_id
        )
        if status is not None:
            stmt = stmt.where(EventEnvelopeRow.status == status.value)
        stmt = stmt.order_by(EventEnvelopeRow.created_at.asc()).limit(min(limit, 500))
        async with self._sessions() as session:
            rows = (await session.execute(stmt)).scalars().all()
            views: list[EventStatusView] = []
            for row in rows:
                outbox = await self._outbox_for_event(
                    session, instance_id, row.event_id
                )
                views.append(
                    EventStatusView(
                        envelope=EventEnvelope.model_validate(row.envelope),
                        status=EventStatus(row.status),
                        policy_version=row.policy_version,
                        group_id=row.group_id,
                        outbox=outbox,
                        created_at=row.created_at,
                        updated_at=row.updated_at,
                    )
                )
            return views

    async def list_dead_letters(
        self, instance_id: str, *, limit: int = 100
    ) -> list[DeadLetterRecord]:
        """List redacted dead-letter records scoped to ``instance_id``."""
        stmt = (
            select(EventDeadLetterRow)
            .where(EventDeadLetterRow.instance_id == instance_id)
            .order_by(EventDeadLetterRow.created_at.asc())
            .limit(min(limit, 500))
        )
        async with self._sessions() as session:
            rows = (await session.execute(stmt)).scalars().all()
            return [self._dead_letter_from_row(r) for r in rows]

    async def list_audits(
        self, instance_id: str, *, target_id: str | None = None
    ) -> list[EventAuditEntry]:
        """List hash-chained audit entries for one instance."""
        stmt = select(EventAuditRow).where(EventAuditRow.instance_id == instance_id)
        if target_id is not None:
            stmt = stmt.where(EventAuditRow.target_id == target_id)
        stmt = stmt.order_by(EventAuditRow.sequence.asc())
        async with self._sessions() as session:
            rows = (await session.execute(stmt)).scalars().all()
            return [
                EventAuditEntry(
                    instance_id=r.instance_id,
                    sequence=r.sequence,
                    audit_id=r.audit_id,
                    actor=r.actor,
                    connection_id=r.connection_id,
                    action=r.action,
                    target_id=r.target_id,
                    outcome=r.outcome,
                    reason_code=r.reason_code,
                    reason=r.reason,
                    request_digest=r.request_digest,
                    previous_digest=r.previous_digest,
                    record_digest=r.record_digest,
                    occurred_at=r.occurred_at,
                )
                for r in rows
            ]

    async def prepare_replay(
        self,
        envelope: EventEnvelope,
        *,
        start_request: StartRequest,
        actor: str,
        reason: str,
    ) -> OutboxEntry:
        """Requeue an event under current policy reusing its dedupe identities.

        Existing pending/in-flight/transient-retrying outbox entries keep their
        original immutable ``start_request`` and ``request_sha256`` so PRD-003
        reconciles retries to the already-accepted ``(intent_id, idempotency_key)``
        without an idempotency conflict. Already-dispatched entries are never
        regressed to ``accepted`` or rewritten.
        """
        now = self.clock.now_iso()
        spec = start_request.payload["run_spec"]
        intent_id = str(spec["intent_id"])
        run_id = str(spec["run_id"])
        idempotency_key = str(spec["idempotency_key"])
        policy_version = self.policy_engine.bundle.policy_version

        async def _op(session: AsyncSession) -> OutboxEntry:
            row = await session.get(
                EventEnvelopeRow, (envelope.instance_id, envelope.event_id)
            )
            if row is None:
                msg = f"event not found: {envelope.event_id}"
                raise EventNotFoundError(msg)
            updated_envelope = envelope.model_copy(
                update={
                    "verification": envelope.verification.model_copy(
                        update={"policy_version": policy_version}
                    )
                }
            )
            row.envelope = updated_envelope.model_dump(mode="json")
            row.policy_version = policy_version
            row.updated_at = now

            outbox = await self._outbox_by_intent(
                session, envelope.instance_id, intent_id, idempotency_key
            )
            if outbox is None:
                row.status = EventStatus.ACCEPTED.value
                outbox_id = deterministic_id(
                    "outbox", envelope.instance_id, intent_id, idempotency_key
                )
                orm = EventOutboxRow(
                    instance_id=envelope.instance_id,
                    outbox_id=outbox_id,
                    event_id=envelope.event_id,
                    intent_id=intent_id,
                    run_id=run_id,
                    idempotency_key=idempotency_key,
                    start_request=serialize_start_request(start_request),
                    status=OutboxStatus.PENDING.value,
                    attempts=0,
                    max_attempts=self.policy_engine.bundle.max_outbox_attempts,
                    next_attempt_at=now,
                    created_at=now,
                    updated_at=now,
                )
                session.add(orm)
                await session.flush()
                outbox = self._outbox_from_row(orm)
            elif outbox.status == OutboxStatus.DISPATCHED:
                row.status = EventStatus.DISPATCHED.value
            else:
                replace_payload = (
                    outbox.status == OutboxStatus.DEAD_LETTERED
                    and outbox.last_error_code
                    in ("invalid_start_payload", "mapping_failed", "policy_fail_closed")
                )
                row.status = EventStatus.ACCEPTED.value
                values: dict[str, Any] = {
                    "status": OutboxStatus.PENDING.value,
                    "attempts": 0,
                    "max_attempts": self.policy_engine.bundle.max_outbox_attempts,
                    "next_attempt_at": now,
                    "lease_owner": None,
                    "lease_expires_at": None,
                    "last_error_code": None,
                    "last_error_message": None,
                    "updated_at": now,
                }
                if replace_payload:
                    values["start_request"] = serialize_start_request(start_request)
                stmt = (
                    update(EventOutboxRow)
                    .where(
                        EventOutboxRow.instance_id == envelope.instance_id,
                        EventOutboxRow.outbox_id == outbox.outbox_id,
                    )
                    .values(**values)
                )
                await session.execute(stmt)
                outbox = outbox.model_copy(
                    update={
                        "status": OutboxStatus.PENDING,
                        "attempts": 0,
                        "max_attempts": self.policy_engine.bundle.max_outbox_attempts,
                        "next_attempt_at": now,
                        "start_request": (
                            start_request if replace_payload else outbox.start_request
                        ),
                    }
                )

            dls = (
                (
                    await session.execute(
                        select(EventDeadLetterRow).where(
                            EventDeadLetterRow.instance_id == envelope.instance_id,
                            EventDeadLetterRow.event_id == envelope.event_id,
                            EventDeadLetterRow.replayed_at.is_(None),
                        )
                    )
                )
                .scalars()
                .all()
            )
            for dl in dls:
                dl.replayed_at = now
                dl.replayed_by = actor
                dl.replay_event_id = envelope.event_id
            await self._append_audit(
                session,
                instance_id=envelope.instance_id,
                actor=actor,
                connection_id=envelope.source.connection_id,
                action="event.replay",
                target_id=envelope.event_id,
                outcome="accepted",
                reason_code="replay_accepted",
                reason=f"{reason}; policy={policy_version}",
                request_digest=envelope.payload_sha256,
                occurred_at=now,
            )
            return outbox

        return await self._run_serialized_write(envelope.instance_id, _op)

    async def get_source_state(
        self, instance_id: str, connection_id: str
    ) -> SourceState | None:
        """Return the persisted kill-switch state for a connection, if any."""
        async with self._sessions() as session:
            row = await session.get(EventSourceStateRow, (instance_id, connection_id))
            if row is None:
                return None
            return SourceState(
                instance_id=row.instance_id,
                connection_id=row.connection_id,
                enabled=row.enabled,
                reason=row.reason,
                updated_by=row.updated_by,
                updated_at=row.updated_at,
            )

    async def set_source_state(
        self,
        *,
        connection: EventSourceConnection,
        enabled: bool,
        actor: str,
        reason: str,
    ) -> SourceState:
        """Enable or disable a source without deleting any audit history."""
        now = self.clock.now_iso()
        instance_id = self.policy_engine.instance_id
        async with self._write_lock, self.transaction() as session:
            row = await session.get(
                EventSourceStateRow, (instance_id, connection.connection_id)
            )
            if row is None:
                row = EventSourceStateRow(
                    instance_id=instance_id,
                    connection_id=connection.connection_id,
                    enabled=enabled,
                    reason=self.redactor.redact(reason)[:1024],
                    updated_by=actor,
                    updated_at=now,
                )
                session.add(row)
            else:
                row.enabled = enabled
                row.reason = self.redactor.redact(reason)[:1024]
                row.updated_by = actor
                row.updated_at = now
            await self._append_audit(
                session,
                instance_id=instance_id,
                actor=actor,
                connection_id=connection.connection_id,
                action="source.enable" if enabled else "source.disable",
                target_id=connection.connection_id,
                outcome="succeeded",
                reason_code="source_enabled" if enabled else "source_disabled",
                reason=reason,
                request_digest=sha256_digest(
                    f"{instance_id}:{connection.connection_id}:{enabled}"
                ),
                occurred_at=now,
            )
            return SourceState(
                instance_id=instance_id,
                connection_id=connection.connection_id,
                enabled=enabled,
                reason=self.redactor.redact(reason)[:1024],
                updated_by=actor,
                updated_at=now,
            )

    async def get_checkpoint(
        self, instance_id: str, connection_id: str
    ) -> PollCheckpoint:
        """Load the polling checkpoint for a connection (version 0 if absent)."""
        async with self._sessions() as session:
            row = await session.get(
                EventPollCheckpointRow, (instance_id, connection_id)
            )
            if row is None:
                return PollCheckpoint(
                    instance_id=instance_id, connection_id=connection_id
                )
            return PollCheckpoint(
                instance_id=row.instance_id,
                connection_id=row.connection_id,
                cursor=row.cursor,
                high_watermark=row.high_watermark,
                in_flight=row.in_flight,
                version=row.version,
                updated_at=row.updated_at,
            )

    async def save_checkpoint(
        self,
        checkpoint: PollCheckpoint,
        *,
        expected_version: int,
    ) -> PollCheckpoint:
        """Persist a polling checkpoint with optimistic version checking."""
        now = self.clock.now_iso()
        next_version = expected_version + 1
        async with self._write_lock, self.transaction() as session:
            row = await session.get(
                EventPollCheckpointRow,
                (checkpoint.instance_id, checkpoint.connection_id),
                with_for_update=True,
            )
            current_version = row.version if row is not None else 0
            if current_version != expected_version:
                msg = "polling checkpoint was concurrently modified"
                raise EventConflictError(msg, code="checkpoint_version_conflict")
            if row is None:
                session.add(
                    EventPollCheckpointRow(
                        instance_id=checkpoint.instance_id,
                        connection_id=checkpoint.connection_id,
                        cursor=checkpoint.cursor,
                        high_watermark=checkpoint.high_watermark,
                        in_flight=checkpoint.in_flight,
                        version=next_version,
                        updated_at=now,
                    )
                )
            else:
                row.cursor = checkpoint.cursor
                row.high_watermark = checkpoint.high_watermark
                row.in_flight = checkpoint.in_flight
                row.version = next_version
                row.updated_at = now
            return checkpoint.model_copy(
                update={"version": next_version, "updated_at": now}
            )


__all__ = [
    "AcceptDisposition",
    "AcceptResult",
    "DeadLetterRecord",
    "EventAuditEntry",
    "EventStatusView",
    "EventsStore",
    "OutboxEntry",
    "PollCheckpoint",
    "SourceState",
    "compute_event_audit_digest",
]
