"""Internal Pydantic specifications and records for PRD-005 evidence services."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

from qaas.contracts.common import (
    CONTRACT_VERSION,
    DataClassification,
    Identifier,
    JsonInt,
    RunStatus,
    Sha256Digest,
    ShardStatus,
    UtcTimestamp,
    parse_utc_timestamp,
)
from qaas.contracts.models import (
    ArtifactManifest,
    Completeness,
    EvidenceEnvironment,
    RunSpec,
)
from qaas.evidence.models import (
    PROPOSAL_STATUSES,
    ArtifactStatus,
    DefectAction,
    DefectSeverity,
    DefectType,
    HoldScope,
    HoldType,
    RetentionAction,
    UploadState,
)


def utc_now() -> datetime:
    """Return the current timezone-aware UTC datetime."""
    return datetime.now(UTC)


def new_id() -> str:
    """Generate a canonical UUID string suitable for contract identifiers."""
    return str(uuid4())


def to_utc_iso(value: datetime) -> str:
    """Format a datetime as an RFC 3339 UTC timestamp ending in ``Z``."""
    aware = value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
    return aware.isoformat().replace("+00:00", "Z")


class EvidenceSpecModel(BaseModel):
    """Closed base model for internal evidence specifications."""

    model_config = ConfigDict(extra="forbid")


class ArtifactRequirement(EvidenceSpecModel):
    """Required workload artifact expectation for one shard."""

    artifact_type: str = Field(min_length=1, max_length=64)
    media_types: list[str] = Field(min_length=1)
    min_count: JsonInt = Field(default=1, ge=1, le=64)
    max_size_bytes: JsonInt = Field(default=64 * 1024 * 1024, ge=1)
    required: bool = True


class ShardRequirement(EvidenceSpecModel):
    """Required shard and its mandatory artifact expectations."""

    shard_id: str = Field(min_length=1, max_length=128)
    ordinal: JsonInt = Field(default=0, ge=0)
    required_artifacts: list[ArtifactRequirement] = Field(default_factory=list)


class RunEvidencePlan(EvidenceSpecModel):
    """Run attempt plan binding required shards/artifacts to a canonical RunSpec."""

    instance_id: Identifier
    run_id: Identifier
    attempt: JsonInt = Field(ge=1)
    run_spec: dict[str, Any]
    run_spec_sha256: Sha256Digest
    acceptance_profile_id: str = Field(min_length=1)
    acceptance_profile_version: str = Field(min_length=1)
    shards: list[ShardRequirement] = Field(min_length=1)
    environment: EvidenceEnvironment
    retention: str = Field(default="90d", min_length=1, max_length=64)
    started_at: UtcTimestamp

    @property
    def started_at_dt(self) -> datetime:
        """Return ``started_at`` as a timezone-aware UTC datetime."""
        return parse_utc_timestamp(self.started_at)

    @classmethod
    def from_run_spec(
        cls,
        run_spec: RunSpec | dict[str, Any],
        *,
        shards: list[ShardRequirement],
        environment: EvidenceEnvironment,
        started_at: str,
        attempt: int = 1,
        retention: str = "90d",
    ) -> RunEvidencePlan:
        """Build a plan from a RunSpec bound to ``run_spec_sha256``."""
        from qaas.contracts.canonical import run_spec_sha256

        spec = (
            run_spec
            if isinstance(run_spec, RunSpec)
            else RunSpec.model_validate(run_spec)
        )
        digest = run_spec_sha256(spec)
        return cls(
            instance_id=spec.instance_id,
            run_id=spec.run_id,
            attempt=attempt,
            run_spec=spec.canonical_wire_dict(),
            run_spec_sha256=digest,
            acceptance_profile_id=spec.acceptance_profile.profile_id,
            acceptance_profile_version=spec.acceptance_profile.version,
            shards=shards,
            environment=environment,
            retention=retention,
            started_at=started_at,
        )


class ShardExecutionResult(EvidenceSpecModel):
    """Terminal shard outcome reported by the sandbox broker / Temporal activity."""

    shard_id: str = Field(min_length=1, max_length=128)
    attempt: JsonInt = Field(ge=1)
    terminal_classification: ShardStatus
    previous_attempt_id: str | None = None
    sandbox_vm_id: str | None = Field(default=None, min_length=1)
    exit_code: JsonInt | None = None
    runner_identity: str | None = Field(default=None, min_length=1)


class ArtifactUploadSpec(EvidenceSpecModel):
    """Metadata describing one logical artifact before bytes are streamed."""

    artifact_id: Identifier
    shard_id: str = Field(default="", max_length=128)
    artifact_type: str = Field(default="other", min_length=1, max_length=64)
    filename: str = Field(min_length=1, max_length=255)
    media_type: str = Field(min_length=1, max_length=128)
    size_bytes: JsonInt = Field(ge=0)
    digest: Sha256Digest
    classification: DataClassification
    retention: str = Field(default="90d", min_length=1, max_length=64)
    runner_identity: str | None = Field(default=None, min_length=1)
    sandbox_vm_id: str | None = Field(default=None, min_length=1)

    @field_validator("filename")
    @classmethod
    def _reject_control_chars(cls, value: str) -> str:
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
            msg = "filename must not contain control characters"
            raise ValueError(msg)
        return value


class UploadPartRecord(EvidenceSpecModel):
    """One contiguous chunk persisted during a resumable upload."""

    part_number: JsonInt = Field(ge=1)
    byte_offset: JsonInt = Field(ge=0)
    size_bytes: JsonInt = Field(ge=0)
    digest: Sha256Digest
    storage_key: str = Field(min_length=1)
    created_at: datetime


class UploadSession(EvidenceSpecModel):
    """Durable resumable upload state."""

    upload_id: str = Field(min_length=1, max_length=64)
    instance_id: Identifier
    run_id: Identifier
    attempt: JsonInt = Field(ge=1)
    shard_id: str = ""
    idempotency_key: str = Field(min_length=8, max_length=256)
    request_sha256: Sha256Digest | None = None
    spec: ArtifactUploadSpec
    bytes_received: JsonInt = Field(default=0, ge=0)
    part_count: JsonInt = Field(default=0, ge=0)
    retry_count: JsonInt = Field(default=0, ge=0)
    state: UploadState = UploadState.ACCEPTED
    provider_handle: str = Field(min_length=1)
    error: dict[str, Any] | None = None
    created_at: datetime
    updated_at: datetime


class StoredArtifact(EvidenceSpecModel):
    """Persisted artifact manifest row and storage location."""

    artifact_id: Identifier
    instance_id: Identifier
    run_id: Identifier
    attempt: JsonInt = Field(ge=1)
    evidence_id: Identifier | None = None
    shard_id: str = ""
    artifact_type: str = "other"
    uri: str = Field(min_length=1)
    storage_key: str = Field(min_length=1)
    filename: str = Field(min_length=1)
    media_type: str = Field(min_length=1)
    size_bytes: JsonInt = Field(ge=0)
    digest: Sha256Digest
    declared_digest: Sha256Digest
    classification: DataClassification
    retention: str = Field(min_length=1)
    status: ArtifactStatus
    runner_identity: str | None = None
    sandbox_vm_id: str | None = None
    quarantine_reason: str | None = None
    created_at: datetime
    updated_at: datetime
    deleted_at: datetime | None = None

    def to_manifest(self) -> ArtifactManifest:
        """Project the stored record into the canonical v1 ``ArtifactManifest``."""
        return ArtifactManifest(
            artifact_id=self.artifact_id,
            uri=self.uri,
            media_type=self.media_type,
            size_bytes=self.size_bytes,
            digest=self.digest,
            classification=self.classification,
            retention=self.retention,
        )


class EvidenceDefect(EvidenceSpecModel):
    """Safe, redacted audit event for hostile content or missing evidence."""

    defect_id: Identifier = Field(default_factory=new_id)
    instance_id: Identifier
    run_id: Identifier
    attempt: JsonInt = Field(ge=1)
    evidence_id: Identifier | None = None
    artifact_id: Identifier | None = None
    shard_id: str | None = None
    defect_type: DefectType
    severity: DefectSeverity
    action: DefectAction
    detail: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class EvidenceHold(EvidenceSpecModel):
    """Legal, quarantine, security, or proposal hold record."""

    hold_id: Identifier = Field(default_factory=new_id)
    instance_id: Identifier
    scope: HoldScope
    target_id: str = Field(min_length=1)
    hold_type: HoldType
    reason: str = Field(min_length=1)
    active: bool = True
    created_by: str = Field(min_length=1)
    created_at: datetime
    released_at: datetime | None = None
    released_by: str | None = None


class ProposalEvidenceRef(EvidenceSpecModel):
    """Proposal-to-bundle link used by retention protection."""

    proposal_id: Identifier
    evidence_id: Identifier
    instance_id: Identifier
    proposal_status: str = Field(min_length=1)
    updated_at: datetime

    @field_validator("proposal_status")
    @classmethod
    def _validate_proposal_status(cls, value: str) -> str:
        if value not in PROPOSAL_STATUSES:
            msg = "proposal_status must be a canonical Proposal status"
            raise ValueError(msg)
        return value


class RetentionDecision(EvidenceSpecModel):
    """Auditable retention decision for one artifact."""

    decision_id: Identifier = Field(default_factory=new_id)
    artifact_id: Identifier
    instance_id: Identifier
    action: RetentionAction
    reason: str
    policy: str
    evaluated_at: datetime


ProjectionState = Literal[
    "accepted", "running", "waiting", "succeeded", "failed", "cancelled", "unknown"
]


class ProjectionRecord(EvidenceSpecModel):
    """Replaceable reporting projection state for an EvidenceBundle."""

    projection_id: Identifier = Field(default_factory=new_id)
    evidence_id: Identifier
    instance_id: Identifier
    projection_kind: str
    state: ProjectionState
    uri: str | None = None
    error: dict[str, Any] | None = None
    created_at: datetime
    updated_at: datetime


class BundleRecord(EvidenceSpecModel):
    """Finalized EvidenceBundle with denormalized run and attempt keys."""

    evidence_id: Identifier
    instance_id: Identifier
    run_id: Identifier
    attempt: JsonInt = Field(ge=1)
    bundle: dict[str, Any]
    finalized_at: datetime

    def completeness(self) -> Completeness:
        """Return the validated completeness decision for this bundle."""
        return Completeness.model_validate(self.bundle["completeness"])

    def status(self) -> RunStatus:
        """Return the terminal run status of the finalized bundle."""
        return RunStatus(self.bundle["status"])


class SafeDownload(EvidenceSpecModel):
    """Authorized download payload with separate-origin safe response headers."""

    artifact_id: Identifier
    content: bytes
    media_type: str
    headers: dict[str, str]
    url: str


def default_completeness() -> Completeness:
    """Return an empty incomplete completeness record."""
    return Completeness(complete=False, missing_required=[], reasons=[])


DEFAULT_SCHEMA_VERSION = CONTRACT_VERSION


__all__ = [
    "ArtifactRequirement",
    "ArtifactUploadSpec",
    "BundleRecord",
    "EvidenceDefect",
    "EvidenceHold",
    "EvidenceSpecModel",
    "ProjectionRecord",
    "ProjectionState",
    "ProposalEvidenceRef",
    "RetentionDecision",
    "RunEvidencePlan",
    "SafeDownload",
    "ShardExecutionResult",
    "ShardRequirement",
    "StoredArtifact",
    "UploadPartRecord",
    "UploadSession",
    "default_completeness",
    "new_id",
    "to_utc_iso",
    "utc_now",
]
