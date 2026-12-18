"""SQLAlchemy 2.0 models for PRD-005 in the dedicated ``evidence`` schema.

Every table uses the ``evidence_`` prefix and lives in ``EvidenceBase.metadata``
(schema ``evidence``) so PRD-003 can autogenerate Alembic migrations by adding
``EvidenceBase.metadata`` to its migration target without file conflicts.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    MetaData,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

EVIDENCE_SCHEMA = "evidence"
ID_MAX_LENGTH = 64

NAMING_CONVENTION = {
    "ix": "ix_%(table_name)s_%(column_0_name)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}

JsonDict = JSON().with_variant(JSONB(), "postgresql")


class UploadState(StrEnum):
    """Durable state of a resumable artifact upload."""

    ACCEPTED = "accepted"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"
    UNKNOWN = "unknown"


class ArtifactStatus(StrEnum):
    """Lifecycle status of a stored artifact."""

    UPLOADING = "uploading"
    VERIFIED = "verified"
    QUARANTINED = "quarantined"
    REJECTED = "rejected"
    PENDING_DELETION = "pending_deletion"
    DELETED = "deleted"


class DefectType(StrEnum):
    """Auditable evidence-defect categories."""

    DIGEST_MISMATCH = "digest_mismatch"
    SIZE_LIMIT_EXCEEDED = "size_limit_exceeded"
    UNSUPPORTED_MEDIA_TYPE = "unsupported_media_type"
    MIME_MISMATCH = "mime_mismatch"
    DISGUISED_EXECUTABLE = "disguised_executable"
    ARCHIVE_BOMB = "archive_bomb"
    ARCHIVE_TRAVERSAL = "archive_traversal"
    ACTIVE_CONTENT_SANITIZED = "active_content_sanitized"
    SECRET_DETECTED = "secret_detected"
    UNSCANNED_ARCHIVE_MEMBER = "unscanned_archive_member"
    FORBIDDEN_CLASSIFICATION = "forbidden_classification"
    MISSING_SHARD = "missing_shard"
    MISSING_ARTIFACT = "missing_artifact"
    UPLOAD_CANCELLED = "upload_cancelled"
    HOLD_PLACED = "hold_placed"


class DefectAction(StrEnum):
    """Disposition taken when an evidence defect is recorded."""

    REDACTED = "redacted"
    SANITIZED = "sanitized"
    QUARANTINED = "quarantined"
    REJECTED = "rejected"
    RECORDED_MISSING = "recorded_missing"


class DefectSeverity(StrEnum):
    """Severity classification for audit triage."""

    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"


class HoldType(StrEnum):
    """Legal, quarantine, security, or proposal hold category."""

    LEGAL = "legal"
    QUARANTINE = "quarantine"
    SECURITY = "security"
    PROPOSAL = "proposal"


class HoldScope(StrEnum):
    """Target scope protected by a hold."""

    ARTIFACT = "artifact"
    BUNDLE = "bundle"
    RUN = "run"


class RetentionAction(StrEnum):
    """Outcome of a retention evaluation for one artifact."""

    RETAINED = "retained"
    PROTECTED_HOLD = "protected_hold"
    PROTECTED_PROPOSAL = "protected_proposal"
    PENDING_DELETION = "pending_deletion"
    DELETED = "deleted"


PROPOSAL_STATUSES = frozenset(
    {
        "draft",
        "validated",
        "qualified",
        "accepted",
        "rejected",
        "promoted",
        "quarantined",
    }
)
ACTIVE_PROPOSAL_STATUSES = frozenset({"draft", "validated", "qualified"})
ACCEPTED_PROPOSAL_STATUSES = frozenset({"accepted", "promoted", "quarantined"})
PROTECTED_PROPOSAL_STATUSES = ACTIVE_PROPOSAL_STATUSES | ACCEPTED_PROPOSAL_STATUSES


class EvidenceBase(DeclarativeBase):
    """Declarative base bound to the dedicated ``evidence`` PostgreSQL schema."""

    metadata = MetaData(schema=EVIDENCE_SCHEMA, naming_convention=NAMING_CONVENTION)


class EvidenceRunRow(EvidenceBase):
    """Run-level evidence plan bound to the exact canonical RunSpec digest."""

    __tablename__ = "evidence_runs"

    run_id: Mapped[str] = mapped_column(String(ID_MAX_LENGTH), primary_key=True)
    instance_id: Mapped[str] = mapped_column(
        String(ID_MAX_LENGTH), nullable=False, index=True
    )
    attempt: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_spec_sha256: Mapped[str] = mapped_column(String(71), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="running")
    plan: Mapped[dict[str, Any]] = mapped_column(JsonDict, nullable=False)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class EvidenceBundleRow(EvidenceBase):
    """Immutable finalized EvidenceBundle document and integrity digest."""

    __tablename__ = "evidence_bundles"
    __table_args__ = (
        UniqueConstraint(
            "instance_id", "run_id", "attempt", name="uq_evidence_bundles_attempt"
        ),
    )

    evidence_id: Mapped[str] = mapped_column(String(ID_MAX_LENGTH), primary_key=True)
    instance_id: Mapped[str] = mapped_column(
        String(ID_MAX_LENGTH), nullable=False, index=True
    )
    run_id: Mapped[str] = mapped_column(
        String(ID_MAX_LENGTH), nullable=False, index=True
    )
    attempt: Mapped[int] = mapped_column(Integer, nullable=False)
    run_spec_sha256: Mapped[str] = mapped_column(String(71), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    bundle_sha256: Mapped[str] = mapped_column(String(71), nullable=False, unique=True)
    document: Mapped[dict[str, Any]] = mapped_column(JsonDict, nullable=False)
    completeness: Mapped[dict[str, Any]] = mapped_column(JsonDict, nullable=False)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    ended_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    finalized_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class EvidenceShardRow(EvidenceBase):
    """Per-shard terminal classification and attempt lineage within a bundle."""

    __tablename__ = "evidence_shards"
    __table_args__ = (
        UniqueConstraint("evidence_id", "shard_id", name="uq_evidence_shards_shard"),
    )

    shard_row_id: Mapped[int] = mapped_column(
        BigInteger().with_variant(Integer, "sqlite"),
        primary_key=True,
        autoincrement=True,
    )
    evidence_id: Mapped[str] = mapped_column(
        String(ID_MAX_LENGTH),
        ForeignKey("evidence_bundles.evidence_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    instance_id: Mapped[str] = mapped_column(
        String(ID_MAX_LENGTH), nullable=False, index=True
    )
    run_id: Mapped[str] = mapped_column(String(ID_MAX_LENGTH), nullable=False)
    shard_id: Mapped[str] = mapped_column(String(128), nullable=False)
    attempt: Mapped[int] = mapped_column(Integer, nullable=False)
    terminal_classification: Mapped[str] = mapped_column(String(32), nullable=False)
    required_artifacts_present: Mapped[bool] = mapped_column(Boolean, nullable=False)
    previous_attempt_id: Mapped[str | None] = mapped_column(String(128))
    sandbox_vm_id: Mapped[str | None] = mapped_column(String(128))
    exit_code: Mapped[int | None] = mapped_column(Integer)
    runner_identity: Mapped[str | None] = mapped_column(String(256))


class EvidenceArtifactRow(EvidenceBase):
    """Logical artifact manifest entry keyed by run, attempt, shard, and identity."""

    __tablename__ = "evidence_artifacts"
    __table_args__ = (
        UniqueConstraint(
            "instance_id",
            "run_id",
            "attempt",
            "shard_id",
            "artifact_id",
            name="uq_evidence_artifacts_identity",
        ),
        Index("ix_evidence_artifacts_retention", "instance_id", "status", "created_at"),
    )

    artifact_id: Mapped[str] = mapped_column(String(ID_MAX_LENGTH), primary_key=True)
    instance_id: Mapped[str] = mapped_column(String(ID_MAX_LENGTH), nullable=False)
    run_id: Mapped[str] = mapped_column(
        String(ID_MAX_LENGTH), nullable=False, index=True
    )
    attempt: Mapped[int] = mapped_column(Integer, nullable=False)
    evidence_id: Mapped[str | None] = mapped_column(
        String(ID_MAX_LENGTH),
        ForeignKey("evidence_bundles.evidence_id", ondelete="RESTRICT"),
        index=True,
    )
    shard_id: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    artifact_type: Mapped[str] = mapped_column(
        String(64), nullable=False, default="other"
    )
    uri: Mapped[str] = mapped_column(Text, nullable=False)
    storage_key: Mapped[str] = mapped_column(Text, nullable=False)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    media_type: Mapped[str] = mapped_column(String(128), nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    digest: Mapped[str] = mapped_column(String(71), nullable=False)
    declared_digest: Mapped[str] = mapped_column(String(71), nullable=False)
    classification: Mapped[str] = mapped_column(String(32), nullable=False)
    retention: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    runner_identity: Mapped[str | None] = mapped_column(String(256))
    sandbox_vm_id: Mapped[str | None] = mapped_column(String(128))
    quarantine_reason: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class EvidenceUploadRow(EvidenceBase):
    """Resumable upload session keyed by the Adapter SPI idempotency identity."""

    __tablename__ = "evidence_uploads"
    __table_args__ = (
        UniqueConstraint(
            "instance_id",
            "run_id",
            "attempt",
            "shard_id",
            "idempotency_key",
            name="uq_evidence_uploads_idempotency",
        ),
    )

    upload_id: Mapped[str] = mapped_column(String(ID_MAX_LENGTH), primary_key=True)
    instance_id: Mapped[str] = mapped_column(
        String(ID_MAX_LENGTH), nullable=False, index=True
    )
    run_id: Mapped[str] = mapped_column(
        String(ID_MAX_LENGTH), nullable=False, index=True
    )
    attempt: Mapped[int] = mapped_column(Integer, nullable=False)
    shard_id: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    idempotency_key: Mapped[str] = mapped_column(String(256), nullable=False)
    request_sha256: Mapped[str | None] = mapped_column(String(71))
    artifact_id: Mapped[str] = mapped_column(String(ID_MAX_LENGTH), nullable=False)
    artifact_type: Mapped[str] = mapped_column(
        String(64), nullable=False, default="other"
    )
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    media_type: Mapped[str] = mapped_column(String(128), nullable=False)
    expected_size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    expected_digest: Mapped[str] = mapped_column(String(71), nullable=False)
    classification: Mapped[str] = mapped_column(String(32), nullable=False)
    retention: Mapped[str] = mapped_column(String(64), nullable=False, default="90d")
    runner_identity: Mapped[str | None] = mapped_column(String(256))
    sandbox_vm_id: Mapped[str | None] = mapped_column(String(128))
    bytes_received: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    part_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    retry_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    state: Mapped[str] = mapped_column(String(32), nullable=False)
    provider_handle: Mapped[str] = mapped_column(String(256), nullable=False)
    error: Mapped[dict[str, Any] | None] = mapped_column(JsonDict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class EvidenceUploadPartRow(EvidenceBase):
    """Contiguous staging chunk recorded for resumable upload assembly."""

    __tablename__ = "evidence_upload_parts"
    __table_args__ = (
        UniqueConstraint(
            "upload_id", "part_number", name="uq_evidence_upload_parts_part"
        ),
    )

    part_row_id: Mapped[int] = mapped_column(
        BigInteger().with_variant(Integer, "sqlite"),
        primary_key=True,
        autoincrement=True,
    )
    upload_id: Mapped[str] = mapped_column(
        String(ID_MAX_LENGTH),
        ForeignKey("evidence_uploads.upload_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    part_number: Mapped[int] = mapped_column(Integer, nullable=False)
    byte_offset: Mapped[int] = mapped_column(BigInteger, nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    digest: Mapped[str] = mapped_column(String(71), nullable=False)
    storage_key: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class EvidenceDefectRow(EvidenceBase):
    """Append-only audit event for hostile content, secrets, or missing evidence."""

    __tablename__ = "evidence_defects"

    defect_id: Mapped[str] = mapped_column(String(ID_MAX_LENGTH), primary_key=True)
    instance_id: Mapped[str] = mapped_column(
        String(ID_MAX_LENGTH), nullable=False, index=True
    )
    run_id: Mapped[str] = mapped_column(
        String(ID_MAX_LENGTH), nullable=False, index=True
    )
    attempt: Mapped[int] = mapped_column(Integer, nullable=False)
    evidence_id: Mapped[str | None] = mapped_column(String(ID_MAX_LENGTH), index=True)
    artifact_id: Mapped[str | None] = mapped_column(String(ID_MAX_LENGTH), index=True)
    shard_id: Mapped[str | None] = mapped_column(String(128))
    defect_type: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    detail: Mapped[dict[str, Any]] = mapped_column(JsonDict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class EvidenceHoldRow(EvidenceBase):
    """Legal, quarantine, security, or proposal hold protecting evidence."""

    __tablename__ = "evidence_holds"
    __table_args__ = (
        Index(
            "ix_evidence_holds_target", "instance_id", "scope", "target_id", "active"
        ),
    )

    hold_id: Mapped[str] = mapped_column(String(ID_MAX_LENGTH), primary_key=True)
    instance_id: Mapped[str] = mapped_column(String(ID_MAX_LENGTH), nullable=False)
    scope: Mapped[str] = mapped_column(String(16), nullable=False)
    target_id: Mapped[str] = mapped_column(String(128), nullable=False)
    hold_type: Mapped[str] = mapped_column(String(32), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_by: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    released_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    released_by: Mapped[str | None] = mapped_column(String(128))


class EvidenceProposalRefRow(EvidenceBase):
    """Link from a Proposal to an EvidenceBundle protecting it from deletion."""

    __tablename__ = "evidence_proposal_refs"

    proposal_id: Mapped[str] = mapped_column(String(ID_MAX_LENGTH), primary_key=True)
    evidence_id: Mapped[str] = mapped_column(
        String(ID_MAX_LENGTH),
        ForeignKey("evidence_bundles.evidence_id", ondelete="RESTRICT"),
        primary_key=True,
    )
    instance_id: Mapped[str] = mapped_column(
        String(ID_MAX_LENGTH), nullable=False, index=True
    )
    proposal_status: Mapped[str] = mapped_column(String(32), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class EvidenceRetentionEventRow(EvidenceBase):
    """Auditable retention decision log (never silently deletes evidence)."""

    __tablename__ = "evidence_retention_events"

    event_id: Mapped[str] = mapped_column(String(ID_MAX_LENGTH), primary_key=True)
    instance_id: Mapped[str] = mapped_column(
        String(ID_MAX_LENGTH), nullable=False, index=True
    )
    artifact_id: Mapped[str] = mapped_column(
        String(ID_MAX_LENGTH), nullable=False, index=True
    )
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    policy: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class EvidenceProjectionRow(EvidenceBase):
    """Replaceable reporting projection (Allure per-run view) over a bundle."""

    __tablename__ = "evidence_projections"
    __table_args__ = (
        UniqueConstraint(
            "evidence_id", "projection_kind", name="uq_evidence_projections_kind"
        ),
    )

    projection_id: Mapped[str] = mapped_column(String(ID_MAX_LENGTH), primary_key=True)
    evidence_id: Mapped[str] = mapped_column(
        String(ID_MAX_LENGTH),
        ForeignKey("evidence_bundles.evidence_id", ondelete="CASCADE"),
        nullable=False,
    )
    instance_id: Mapped[str] = mapped_column(
        String(ID_MAX_LENGTH), nullable=False, index=True
    )
    projection_kind: Mapped[str] = mapped_column(String(32), nullable=False)
    state: Mapped[str] = mapped_column(String(32), nullable=False)
    uri: Mapped[str | None] = mapped_column(Text)
    error: Mapped[dict[str, Any] | None] = mapped_column(JsonDict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


__all__ = [
    "ACCEPTED_PROPOSAL_STATUSES",
    "ACTIVE_PROPOSAL_STATUSES",
    "EVIDENCE_SCHEMA",
    "ID_MAX_LENGTH",
    "PROPOSAL_STATUSES",
    "PROTECTED_PROPOSAL_STATUSES",
    "ArtifactStatus",
    "DefectAction",
    "DefectSeverity",
    "DefectType",
    "EvidenceArtifactRow",
    "EvidenceBase",
    "EvidenceBundleRow",
    "EvidenceDefectRow",
    "EvidenceHoldRow",
    "EvidenceProjectionRow",
    "EvidenceProposalRefRow",
    "EvidenceRetentionEventRow",
    "EvidenceRunRow",
    "EvidenceShardRow",
    "EvidenceUploadPartRow",
    "EvidenceUploadRow",
    "HoldScope",
    "HoldType",
    "RetentionAction",
    "UploadState",
]
