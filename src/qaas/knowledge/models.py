"""SQLAlchemy 2.0 models for PRD-007 in the dedicated ``knowledge`` schema.

Every table lives in ``KnowledgeBase.metadata`` (schema ``knowledge``) so Alembic
revision ``0005_knowledge`` can create exact ORM-parity DDL on PostgreSQL and in
the attached SQLite ``<main_db>.knowledge`` sidecar without touching PRD-003,
PRD-005, or PRD-006 tables.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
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

KNOWLEDGE_SCHEMA = "knowledge"

NAMING_CONVENTION = {
    "ix": "ix_%(table_name)s_%(column_0_name)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}

JsonDict = JSON().with_variant(JSONB(), "postgresql")


class KnowledgeKind(StrEnum):
    """Knowledge record category from ``contracts/v1/knowledge-record.json``."""

    CURATED = "curated"
    EPISODIC = "episodic"
    CANDIDATE = "candidate"
    CONSULTANCY_HEURISTIC = "consultancy_heuristic"


class VerificationState(StrEnum):
    """Verification lifecycle state of a knowledge record version."""

    UNVERIFIED = "unverified"
    VERIFIED = "verified"
    DISPUTED = "disputed"
    EXPIRED = "expired"
    SUPERSEDED = "superseded"


class RecordGroup(StrEnum):
    """Knowledge record group from ``contracts/v1/knowledge-record.json``."""

    DOMAIN = "domain"
    TECHNICAL = "technical"
    QE_PRACTICE = "qe_practice"
    SIGNALS = "signals"
    OUTCOMES = "outcomes"


class RelationshipType(StrEnum):
    """Typed relationship between knowledge records."""

    DEPENDS_ON = "depends_on"
    CONTRADICTS = "contradicts"
    SUPPORTS = "supports"
    SUPERSEDES = "supersedes"
    DERIVED_FROM = "derived_from"


class ContradictionStatus(StrEnum):
    """Resolution state of a ``contradicts`` relationship."""

    OPEN = "open"
    RESOLVED = "resolved"


class IngestionHealthStatus(StrEnum):
    """Explicit connector health surfaced in preflight and ContextBundles."""

    HEALTHY = "healthy"
    PARTIAL = "partial"
    FAILED = "failed"
    STALE = "stale"
    NEVER_RUN = "never_run"


class InstructionTrust(StrEnum):
    """Trust classification of ingested text with respect to agent instructions."""

    UNTRUSTED_DATA = "untrusted_data"
    STEWARD_AUTHORED = "steward_authored"


class KnowledgeBase(DeclarativeBase):
    """Declarative base bound to the dedicated ``knowledge`` PostgreSQL schema."""

    metadata = MetaData(schema=KNOWLEDGE_SCHEMA, naming_convention=NAMING_CONVENTION)


class KnowledgeRecordRow(KnowledgeBase):
    """One immutable version of an instance-local ``KnowledgeRecord``."""

    __tablename__ = "knowledge_records"
    __table_args__ = (
        ForeignKeyConstraint(
            ["instance_id", "supersedes_knowledge_id", "supersedes_version"],
            [
                "knowledge_records.instance_id",
                "knowledge_records.knowledge_id",
                "knowledge_records.version",
            ],
            name="fk_knowledge_records_supersedes",
            ondelete="RESTRICT",
        ),
        CheckConstraint("version >= 1", name="version_positive"),
        CheckConstraint("confidence >= 0 AND confidence <= 1", name="confidence_range"),
        CheckConstraint(
            "NOT (knowledge_kind = 'candidate' AND verification_state = 'verified')",
            name="candidate_not_verified",
        ),
        CheckConstraint(
            "(supersedes_knowledge_id IS NULL AND supersedes_version IS NULL) "
            "OR (supersedes_knowledge_id IS NOT NULL "
            "AND supersedes_version IS NOT NULL)",
            name="supersedes_pair",
        ),
        Index("ix_knowledge_records_instance_current", "instance_id", "is_current"),
        Index(
            "ix_knowledge_records_instance_state",
            "instance_id",
            "verification_state",
            "is_current",
        ),
        Index(
            "ix_knowledge_records_instance_revision",
            "instance_id",
            "repository",
            "revision",
        ),
        Index(
            "ix_knowledge_records_instance_class",
            "instance_id",
            "classification",
        ),
    )

    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    knowledge_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    version: Mapped[int] = mapped_column(Integer, primary_key=True)
    record_group: Mapped[str] = mapped_column(String(32), nullable=False)
    knowledge_kind: Mapped[str] = mapped_column(String(32), nullable=False)
    verification_state: Mapped[str] = mapped_column(String(32), nullable=False)
    document: Mapped[dict[str, Any]] = mapped_column(JsonDict, nullable=False)
    provenance: Mapped[list[dict[str, Any]]] = mapped_column(JsonDict, nullable=False)
    observed_at: Mapped[str] = mapped_column(String(40), nullable=False)
    observed_at_ts: Mapped[float] = mapped_column(Float, nullable=False)
    valid_from: Mapped[str] = mapped_column(String(40), nullable=False)
    valid_from_ts: Mapped[float] = mapped_column(Float, nullable=False)
    valid_to: Mapped[str | None] = mapped_column(String(40), nullable=True)
    valid_to_ts: Mapped[float | None] = mapped_column(Float, nullable=True)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    owner: Mapped[str] = mapped_column(String(256), nullable=False)
    classification: Mapped[str] = mapped_column(String(32), nullable=False)
    retention: Mapped[str] = mapped_column(String(64), nullable=False)
    content_ref: Mapped[str] = mapped_column(Text, nullable=False)
    title: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    content_text: Mapped[str] = mapped_column(Text, nullable=False)
    content_sha256: Mapped[str] = mapped_column(String(71), nullable=False)
    source_connector_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    record_key: Mapped[str | None] = mapped_column(String(512), nullable=True)
    source_object_uri: Mapped[str | None] = mapped_column(Text, nullable=True)
    source_object_digest: Mapped[str | None] = mapped_column(String(71), nullable=True)
    source_object_media_type: Mapped[str | None] = mapped_column(
        String(128), nullable=True
    )
    repository: Mapped[str | None] = mapped_column(String(512), nullable=True)
    revision: Mapped[str | None] = mapped_column(String(64), nullable=True)
    environment: Mapped[str | None] = mapped_column(String(64), nullable=True)
    task_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    task_tags: Mapped[list[str]] = mapped_column(JsonDict, nullable=False, default=list)
    instruction_trust: Mapped[str] = mapped_column(
        String(32), nullable=False, default=InstructionTrust.UNTRUSTED_DATA.value
    )
    supersedes_knowledge_id: Mapped[str | None] = mapped_column(
        String(64), nullable=True
    )
    supersedes_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    is_current: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_by: Mapped[str] = mapped_column(String(256), nullable=False)
    created_by_role: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[str] = mapped_column(String(40), nullable=False)


class KnowledgeLinkRow(KnowledgeBase):
    """Typed, version-pinned relationship between two knowledge records."""

    __tablename__ = "knowledge_links"
    __table_args__ = (
        ForeignKeyConstraint(
            ["instance_id", "src_knowledge_id", "src_version"],
            [
                "knowledge_records.instance_id",
                "knowledge_records.knowledge_id",
                "knowledge_records.version",
            ],
            name="fk_knowledge_links_source",
            ondelete="RESTRICT",
        ),
        UniqueConstraint(
            "instance_id",
            "src_knowledge_id",
            "src_version",
            "relationship",
            "dst_knowledge_id",
            name="uq_knowledge_links_edge",
        ),
        Index(
            "ix_knowledge_links_contradictions",
            "instance_id",
            "relationship",
            "resolution_status",
        ),
    )

    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    src_knowledge_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    src_version: Mapped[int] = mapped_column(Integer, primary_key=True)
    relationship: Mapped[str] = mapped_column(String(32), primary_key=True)
    dst_knowledge_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    dst_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    resolution_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default=ContradictionStatus.OPEN.value
    )
    steward_endorsed: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    resolved_by: Mapped[str | None] = mapped_column(String(256), nullable=True)
    resolved_at: Mapped[str | None] = mapped_column(String(40), nullable=True)
    resolution_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[str] = mapped_column(String(256), nullable=False)
    created_at: Mapped[str] = mapped_column(String(40), nullable=False)


class KnowledgeObservationRow(KnowledgeBase):
    """Append-only immutable observation written by agents or ingestion workers."""

    __tablename__ = "knowledge_observations"
    __table_args__ = (
        Index("ix_knowledge_observations_run", "instance_id", "run_id"),
        Index("ix_knowledge_observations_evidence", "instance_id", "evidence_id"),
    )

    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    observation_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    run_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    evidence_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    knowledge_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    source: Mapped[str] = mapped_column(String(512), nullable=False)
    source_version: Mapped[str] = mapped_column(String(256), nullable=False)
    connector_version: Mapped[str] = mapped_column(String(64), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JsonDict, nullable=False)
    payload_sha256: Mapped[str] = mapped_column(String(71), nullable=False)
    classification: Mapped[str] = mapped_column(String(32), nullable=False)
    observed_by: Mapped[str] = mapped_column(String(256), nullable=False)
    observed_by_role: Mapped[str] = mapped_column(String(64), nullable=False)
    observed_at: Mapped[str] = mapped_column(String(40), nullable=False)
    created_at: Mapped[str] = mapped_column(String(40), nullable=False)


class KnowledgeCheckpointRow(KnowledgeBase):
    """Crash-safe resumable connector cursor, in-flight page, and health state."""

    __tablename__ = "knowledge_checkpoints"
    __table_args__ = (
        Index("ix_knowledge_checkpoints_health", "instance_id", "status"),
    )

    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    connector_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    connector_kind: Mapped[str] = mapped_column(String(32), nullable=False)
    connector_version: Mapped[str] = mapped_column(String(64), nullable=False)
    cursor: Mapped[str | None] = mapped_column(Text, nullable=True)
    high_watermark: Mapped[str | None] = mapped_column(String(256), nullable=True)
    in_flight: Mapped[dict[str, Any] | None] = mapped_column(JsonDict, nullable=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default=IngestionHealthStatus.NEVER_RUN.value
    )
    last_error_code: Mapped[str | None] = mapped_column(String(128), nullable=True)
    last_error_detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_run_rejected: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_started_at: Mapped[str | None] = mapped_column(String(40), nullable=True)
    last_committed_at: Mapped[str | None] = mapped_column(String(40), nullable=True)
    last_success_at: Mapped[str | None] = mapped_column(String(40), nullable=True)
    stale_after_seconds: Mapped[float] = mapped_column(
        Float, nullable=False, default=3600.0
    )
    updated_at: Mapped[str] = mapped_column(String(40), nullable=False)


class KnowledgeRejectedRecordRow(KnowledgeBase):
    """Safe rejected-record report containing digests and redacted field paths only."""

    __tablename__ = "knowledge_rejected_records"
    __table_args__ = (
        Index(
            "ix_knowledge_rejected_records_connector",
            "instance_id",
            "connector_id",
            "created_at",
        ),
    )

    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    rejection_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    connector_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    source: Mapped[str] = mapped_column(String(512), nullable=False)
    source_version: Mapped[str | None] = mapped_column(String(256), nullable=True)
    record_key_digest: Mapped[str] = mapped_column(String(71), nullable=False)
    reason_code: Mapped[str] = mapped_column(String(128), nullable=False)
    reason_detail: Mapped[str] = mapped_column(Text, nullable=False)
    field_paths: Mapped[list[str]] = mapped_column(JsonDict, nullable=False)
    policy_version: Mapped[str] = mapped_column(String(64), nullable=False)
    payload_sha256: Mapped[str] = mapped_column(String(71), nullable=False)
    created_at: Mapped[str] = mapped_column(String(40), nullable=False)


class KnowledgeSourceDedupeRow(KnowledgeBase):
    """Content-addressed source dedupe key preventing duplicate versions on restart."""

    __tablename__ = "knowledge_source_dedupe"
    __table_args__ = (
        ForeignKeyConstraint(
            ["instance_id", "knowledge_id", "version"],
            [
                "knowledge_records.instance_id",
                "knowledge_records.knowledge_id",
                "knowledge_records.version",
            ],
            name="fk_knowledge_source_dedupe_record",
            ondelete="RESTRICT",
        ),
        UniqueConstraint(
            "instance_id",
            "connector_id",
            "record_key_digest",
            "content_sha256",
            name="uq_knowledge_source_dedupe_content",
        ),
    )

    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    connector_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    record_key_digest: Mapped[str] = mapped_column(String(71), primary_key=True)
    content_sha256: Mapped[str] = mapped_column(String(71), primary_key=True)
    knowledge_id: Mapped[str] = mapped_column(String(64), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    source_version: Mapped[str] = mapped_column(String(256), nullable=False)
    created_at: Mapped[str] = mapped_column(String(40), nullable=False)


class KnowledgeContextBundleRow(KnowledgeBase):
    """Immutable emitted ContextBundle retained for historical explainability."""

    __tablename__ = "knowledge_context_bundles"
    __table_args__ = (
        UniqueConstraint(
            "instance_id", "bundle_sha256", name="uq_knowledge_context_bundles_digest"
        ),
        Index("ix_knowledge_context_bundles_task", "instance_id", "task_id"),
    )

    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    context_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    task_id: Mapped[str] = mapped_column(String(64), nullable=False)
    bundle_sha256: Mapped[str] = mapped_column(String(71), nullable=False)
    document: Mapped[dict[str, Any]] = mapped_column(JsonDict, nullable=False)
    entries: Mapped[list[dict[str, Any]]] = mapped_column(JsonDict, nullable=False)
    health_snapshot: Mapped[list[dict[str, Any]]] = mapped_column(
        JsonDict, nullable=False
    )
    created_at: Mapped[str] = mapped_column(String(40), nullable=False)


class KnowledgeEmbeddingRow(KnowledgeBase):
    """Optional embedding vector with approved route and index-version lineage."""

    __tablename__ = "knowledge_embeddings"
    __table_args__ = (
        ForeignKeyConstraint(
            ["instance_id", "knowledge_id", "version"],
            [
                "knowledge_records.instance_id",
                "knowledge_records.knowledge_id",
                "knowledge_records.version",
            ],
            name="fk_knowledge_embeddings_record",
            ondelete="RESTRICT",
        ),
        Index(
            "ix_knowledge_embeddings_route",
            "instance_id",
            "route_id",
            "index_version",
        ),
    )

    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    knowledge_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    version: Mapped[int] = mapped_column(Integer, primary_key=True)
    route_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    index_version: Mapped[str] = mapped_column(String(64), primary_key=True)
    dimensions: Mapped[int] = mapped_column(Integer, nullable=False)
    vector: Mapped[list[float]] = mapped_column(JsonDict, nullable=False)
    content_sha256: Mapped[str] = mapped_column(String(71), nullable=False)
    created_at: Mapped[str] = mapped_column(String(40), nullable=False)


class KnowledgeStewardshipAuditRow(KnowledgeBase):
    """Append-only hash-chained audit log for writes and stewardship decisions."""

    __tablename__ = "knowledge_stewardship_audit"
    __table_args__ = (
        UniqueConstraint(
            "instance_id", "sequence", name="uq_knowledge_stewardship_audit_sequence"
        ),
        Index(
            "ix_knowledge_stewardship_audit_target",
            "instance_id",
            "target_id",
        ),
    )

    audit_row_id: Mapped[int] = mapped_column(
        Integer, primary_key=True, autoincrement=True
    )
    instance_id: Mapped[str] = mapped_column(String(64), nullable=False)
    sequence: Mapped[int] = mapped_column(Integer, nullable=False)
    audit_id: Mapped[str] = mapped_column(String(64), nullable=False)
    actor: Mapped[str] = mapped_column(String(256), nullable=False)
    actor_role: Mapped[str] = mapped_column(String(64), nullable=False)
    action: Mapped[str] = mapped_column(String(128), nullable=False)
    target_type: Mapped[str] = mapped_column(String(64), nullable=False)
    target_id: Mapped[str] = mapped_column(String(128), nullable=False)
    target_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    previous_digest: Mapped[str | None] = mapped_column(String(71), nullable=True)
    record_digest: Mapped[str] = mapped_column(String(71), nullable=False)
    occurred_at: Mapped[str] = mapped_column(String(40), nullable=False)


__all__ = [
    "KNOWLEDGE_SCHEMA",
    "ContradictionStatus",
    "IngestionHealthStatus",
    "InstructionTrust",
    "KnowledgeBase",
    "KnowledgeCheckpointRow",
    "KnowledgeContextBundleRow",
    "KnowledgeEmbeddingRow",
    "KnowledgeKind",
    "KnowledgeLinkRow",
    "KnowledgeObservationRow",
    "KnowledgeRecordRow",
    "KnowledgeRejectedRecordRow",
    "KnowledgeSourceDedupeRow",
    "KnowledgeStewardshipAuditRow",
    "RecordGroup",
    "RelationshipType",
    "VerificationState",
]
