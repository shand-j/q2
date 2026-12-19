"""SQLAlchemy 2.0 models for PRD-006 in the dedicated ``events`` schema."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    Float,
    ForeignKeyConstraint,
    Index,
    Integer,
    MetaData,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

EVENTS_SCHEMA = "events"

NAMING_CONVENTION = {
    "ix": "ix_%(table_name)s_%(column_0_name)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}

JsonDict = JSON().with_variant(JSONB(), "postgresql")


class EventStatus(StrEnum):
    """Durable lifecycle status of an accepted or suppressed event."""

    ACCEPTED = "accepted"
    DISPATCHED = "dispatched"
    GROUPED = "grouped"
    QUEUED = "queued"
    STALE = "stale"
    DEAD_LETTERED = "dead_lettered"


class OutboxStatus(StrEnum):
    """Durable state of a transactional outbox entry."""

    PENDING = "pending"
    IN_FLIGHT = "in_flight"
    DISPATCHED = "dispatched"
    DEAD_LETTERED = "dead_lettered"


class EventsBase(DeclarativeBase):
    """Declarative base for all PRD-006 tables in the ``events`` schema."""

    metadata = MetaData(schema=EVENTS_SCHEMA, naming_convention=NAMING_CONVENTION)


class EventSourceStateRow(EventsBase):
    """Per-source kill switch preserving audit history while blocking new work."""

    __tablename__ = "events_source_states"

    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    connection_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    updated_by: Mapped[str] = mapped_column(String(256), nullable=False)
    updated_at: Mapped[str] = mapped_column(String(40), nullable=False)


class EventEnvelopeRow(EventsBase):
    """Minimal accepted ``EventEnvelope`` and its dedupe/scope metadata."""

    __tablename__ = "events_event_envelopes"
    __table_args__ = (
        UniqueConstraint(
            "instance_id",
            "source_connection",
            "provider_delivery_id",
            name="uq_events_event_envelopes_delivery",
        ),
        UniqueConstraint(
            "instance_id",
            "dedupe_key",
            name="uq_events_event_envelopes_dedupe",
        ),
        Index("ix_events_event_envelopes_instance_status", "instance_id", "status"),
        Index(
            "ix_events_event_envelopes_instance_subject",
            "instance_id",
            "source_connection",
            "repository_or_project",
        ),
    )

    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    event_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    source_connection: Mapped[str] = mapped_column(String(128), nullable=False)
    provider_delivery_id: Mapped[str | None] = mapped_column(String(256), nullable=True)
    dedupe_key: Mapped[str] = mapped_column(String(96), nullable=False)
    payload_sha256: Mapped[str] = mapped_column(String(80), nullable=False)
    event_type: Mapped[str] = mapped_column(String(128), nullable=False)
    repository_or_project: Mapped[str] = mapped_column(String(512), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    envelope: Mapped[dict[str, Any]] = mapped_column(JsonDict, nullable=False)
    policy_version: Mapped[str] = mapped_column(String(64), nullable=False)
    group_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    observed_at: Mapped[str] = mapped_column(String(40), nullable=False)
    received_at: Mapped[str] = mapped_column(String(40), nullable=False)
    created_at: Mapped[str] = mapped_column(String(40), nullable=False)
    updated_at: Mapped[str] = mapped_column(String(40), nullable=False)


class EventOutboxRow(EventsBase):
    """Transactional outbox entry binding an event to an idempotent SPI start."""

    __tablename__ = "events_outbox"
    __table_args__ = (
        ForeignKeyConstraint(
            ["instance_id", "event_id"],
            ["events_event_envelopes.instance_id", "events_event_envelopes.event_id"],
            name="fk_events_outbox_event",
        ),
        UniqueConstraint(
            "instance_id",
            "intent_id",
            "idempotency_key",
            name="uq_events_outbox_intent_key",
        ),
        Index(
            "ix_events_outbox_status_next",
            "instance_id",
            "status",
            "next_attempt_at",
        ),
    )

    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    outbox_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    event_id: Mapped[str] = mapped_column(String(64), nullable=False)
    intent_id: Mapped[str] = mapped_column(String(64), nullable=False)
    run_id: Mapped[str] = mapped_column(String(64), nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(256), nullable=False)
    start_request: Mapped[dict[str, Any]] = mapped_column(JsonDict, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=5)
    next_attempt_at: Mapped[str] = mapped_column(String(40), nullable=False)
    lease_owner: Mapped[str | None] = mapped_column(String(128), nullable=True)
    lease_expires_at: Mapped[str | None] = mapped_column(String(40), nullable=True)
    last_error_code: Mapped[str | None] = mapped_column(String(128), nullable=True)
    last_error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    provider_handle: Mapped[str | None] = mapped_column(String(256), nullable=True)
    created_at: Mapped[str] = mapped_column(String(40), nullable=False)
    updated_at: Mapped[str] = mapped_column(String(40), nullable=False)
    dispatched_at: Mapped[str | None] = mapped_column(String(40), nullable=True)


class EventDeadLetterRow(EventsBase):
    """Redacted dead-letter record with reason, safe ref, policy, and retryability."""

    __tablename__ = "events_dead_letters"
    __table_args__ = (
        ForeignKeyConstraint(
            ["instance_id", "event_id"],
            ["events_event_envelopes.instance_id", "events_event_envelopes.event_id"],
            name="fk_events_dead_letters_event",
        ),
        Index("ix_events_dead_letters_instance_created", "instance_id", "created_at"),
        Index("ix_events_dead_letters_event", "instance_id", "event_id"),
    )

    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    dead_letter_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    event_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    source_connection: Mapped[str] = mapped_column(String(128), nullable=False)
    reason_code: Mapped[str] = mapped_column(String(128), nullable=False)
    reason_detail: Mapped[str] = mapped_column(Text, nullable=False)
    safe_payload_ref: Mapped[str] = mapped_column(String(256), nullable=False)
    payload_sha256: Mapped[str] = mapped_column(String(80), nullable=False)
    policy_version: Mapped[str] = mapped_column(String(64), nullable=False)
    retryable: Mapped[bool] = mapped_column(Boolean, nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    replayed_at: Mapped[str | None] = mapped_column(String(40), nullable=True)
    replayed_by: Mapped[str | None] = mapped_column(String(256), nullable=True)
    replay_event_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[str] = mapped_column(String(40), nullable=False)


class EventPollCheckpointRow(EventsBase):
    """Crash-safe polling cursor and in-flight page checkpoint."""

    __tablename__ = "events_poll_checkpoints"

    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    connection_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    cursor: Mapped[str | None] = mapped_column(Text, nullable=True)
    high_watermark: Mapped[str | None] = mapped_column(String(256), nullable=True)
    in_flight: Mapped[dict[str, Any] | None] = mapped_column(JsonDict, nullable=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    updated_at: Mapped[str] = mapped_column(String(40), nullable=False)


class EventSubjectRevisionRow(EventsBase):
    """Latest observed revision watermark per pull-request or CI subject."""

    __tablename__ = "events_subject_revisions"

    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    source_connection: Mapped[str] = mapped_column(String(128), primary_key=True)
    subject_key: Mapped[str] = mapped_column(String(256), primary_key=True)
    revision: Mapped[str] = mapped_column(String(64), nullable=False)
    observed_at: Mapped[str] = mapped_column(String(40), nullable=False)
    event_id: Mapped[str] = mapped_column(String(64), nullable=False)
    updated_at: Mapped[str] = mapped_column(String(40), nullable=False)


class EventStormGroupRow(EventsBase):
    """Active storm group bounding runs per repository/incident/revision/window."""

    __tablename__ = "events_storm_groups"
    __table_args__ = (
        Index(
            "ix_events_storm_groups_key_expiry",
            "instance_id",
            "group_key",
            "window_expires_at",
        ),
    )

    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    group_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    group_key: Mapped[str] = mapped_column(String(80), nullable=False)
    source_connection: Mapped[str] = mapped_column(String(128), nullable=False)
    primary_event_id: Mapped[str] = mapped_column(String(64), nullable=False)
    intent_id: Mapped[str] = mapped_column(String(64), nullable=False)
    run_id: Mapped[str] = mapped_column(String(64), nullable=False)
    event_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    window_started_at: Mapped[str] = mapped_column(String(40), nullable=False)
    window_expires_at: Mapped[str] = mapped_column(String(40), nullable=False)
    created_at: Mapped[str] = mapped_column(String(40), nullable=False)
    updated_at: Mapped[str] = mapped_column(String(40), nullable=False)


class EventRateBucketRow(EventsBase):
    """Durable per-source and per-instance token bucket and window counter."""

    __tablename__ = "events_rate_buckets"

    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    bucket_key: Mapped[str] = mapped_column(String(160), primary_key=True)
    tokens: Mapped[float] = mapped_column(Float, nullable=False)
    updated_epoch: Mapped[float] = mapped_column(Float, nullable=False)
    window_started_epoch: Mapped[float] = mapped_column(Float, nullable=False)
    window_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class EventAuditRow(EventsBase):
    """Append-only hash-chained audit log for ingress, dedupe, replay, and DLQ."""

    __tablename__ = "events_audit"
    __table_args__ = (
        Index("ix_events_audit_instance_target", "instance_id", "target_id"),
    )

    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    sequence: Mapped[int] = mapped_column(Integer, primary_key=True)
    audit_id: Mapped[str] = mapped_column(String(64), nullable=False)
    actor: Mapped[str] = mapped_column(String(256), nullable=False)
    connection_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    action: Mapped[str] = mapped_column(String(128), nullable=False)
    target_id: Mapped[str] = mapped_column(String(128), nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    reason_code: Mapped[str] = mapped_column(String(128), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    request_digest: Mapped[str] = mapped_column(String(80), nullable=False)
    previous_digest: Mapped[str | None] = mapped_column(String(80), nullable=True)
    record_digest: Mapped[str] = mapped_column(String(80), nullable=False)
    occurred_at: Mapped[str] = mapped_column(String(40), nullable=False)


__all__ = [
    "EVENTS_SCHEMA",
    "EventAuditRow",
    "EventDeadLetterRow",
    "EventEnvelopeRow",
    "EventOutboxRow",
    "EventPollCheckpointRow",
    "EventRateBucketRow",
    "EventSourceStateRow",
    "EventStatus",
    "EventStormGroupRow",
    "EventSubjectRevisionRow",
    "EventsBase",
    "OutboxStatus",
]
