"""Domain models for engagement lifecycle export/restore/handover/teardown."""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import ConfigDict, Field

from qaas.contracts.common import (
    ContractModel,
    Identifier,
    SecretRef,
    Sha256Digest,
    UtcTimestamp,
)


class ExportedClass(StrEnum):
    """Object classes that may appear in a lifecycle export manifest."""

    TEST_LOCATION = "test_location"
    KNOWLEDGE_RECORD = "knowledge_record"
    KNOWLEDGE_LINK = "knowledge_link"
    EVENT_ENVELOPE = "event_envelope"
    RUN_METADATA = "run_metadata"
    PROPOSAL_METADATA = "proposal_metadata"
    EVIDENCE_BUNDLE = "evidence_bundle"
    ARTIFACT = "artifact"
    REPORT = "report"
    PLAYBOOK = "playbook"
    CONFIG_REFERENCE = "config_reference"
    IDENTITY = "identity"
    SCHEDULE = "schedule"
    CHECKPOINT = "checkpoint"
    HOLD = "hold"
    RETENTION_DECISION = "retention_decision"


class ObjectStatus(StrEnum):
    """Lifecycle status of an exported object."""

    EXPORTED = "exported"
    REDACTED = "redacted"
    OMITTED = "omitted"
    HELD = "held"
    ENCRYPTED = "encrypted"


class RedactionReason(ContractModel):
    """Accountable reason an object was redacted or omitted from export."""

    model_config = ConfigDict(extra="forbid")

    object_id: str
    object_class: ExportedClass
    reason_code: str = Field(min_length=1)
    reason_detail: str = Field(min_length=1)
    authorized_by: str = Field(min_length=1)
    policy_version: str = Field(default="1.0.0")


class ExportedObject(ContractModel):
    """One classified, digest-pinned object entry in a lifecycle export."""

    model_config = ConfigDict(extra="forbid")

    object_id: str
    object_class: ExportedClass
    schema_version: str = Field(default="1.1.0")
    digest: Sha256Digest
    content_ref: str | None = None
    native_ref: str | None = None
    classification: str = Field(default="internal")
    status: ObjectStatus = ObjectStatus.EXPORTED
    retention_period_days: int | None = None
    hold_ids: tuple[str, ...] = ()
    dependencies: tuple[str, ...] = ()


class ExportEncryptionEnvelope(ContractModel):
    """Access-controlled encryption envelope for an export bundle."""

    model_config = ConfigDict(extra="forbid")

    algorithm: Literal["fernet+aes256", "synthetic-hmac"] = "fernet+aes256"
    key_ref: SecretRef
    ciphertext: str = Field(min_length=1)
    ciphertext_digest: Sha256Digest
    ciphertext_bytes: int = Field(ge=0)
    iv_or_nonce: str | None = None
    wrapping_key_fingerprint: str | None = None
    encrypted_at: UtcTimestamp


class LifecycleExportManifest(ContractModel):
    """Signed, deterministic top-level manifest for a complete engagement export."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(default="1.1.0")
    manifest_id: Identifier
    instance_id: Identifier
    blueprint_version: str = Field(default="1.1.0")
    profile_version: str = Field(default="1.0.0")
    created_at: UtcTimestamp
    created_by: str = Field(min_length=1)
    approved_by: str | None = None
    objects: tuple[ExportedObject, ...]
    redactions: tuple[RedactionReason, ...] = ()
    encryption: ExportEncryptionEnvelope | None = None
    retention_holds: tuple[str, ...] = ()
    dependency_graph: tuple[tuple[str, str], ...] = ()
    manifest_digest: Sha256Digest
    signature: str | None = None
    signature_algorithm: Literal["hmac-sha256"] = "hmac-sha256"

    def object_by_id(self, object_id: str) -> ExportedObject | None:
        """Return the exported object with ``object_id`` if present."""
        for obj in self.objects:
            if obj.object_id == object_id:
                return obj
        return None


class RestoreVerification(ContractModel):
    """Result of a same-engagement restore rehearsal."""

    model_config = ConfigDict(extra="forbid")

    manifest_id: Identifier
    source_instance_id: Identifier
    target_instance_id: Identifier
    status: Literal["verified", "failed"]
    verified_object_classes: dict[str, int]
    missing_objects: list[str]
    digest_mismatches: list[str]
    policy_mismatches: list[str]
    link_verifications: int = 0
    discrepancy_count: int = 0


class SupportAccessTerm(ContractModel):
    """Time-bounded, revocable consultant support access term."""

    model_config = ConfigDict(extra="forbid")

    access_kind: str = Field(min_length=1)
    granted_to: str = Field(min_length=1)
    granted_by: str = Field(min_length=1)
    expires_at: UtcTimestamp
    revocable_by: tuple[str, ...] = ()
    scope: str = Field(min_length=1)
    approval_ref: str | None = None


class HandoverPackage(ContractModel):
    """Client-operated continuation package."""

    model_config = ConfigDict(extra="forbid")

    package_id: Identifier
    instance_id: Identifier
    blueprint_version: str = Field(default="1.1.0")
    created_at: UtcTimestamp
    approved_by: str = Field(min_length=1)
    ownership_matrix: dict[str, str]
    runbooks: tuple[str, ...]
    backup_refs: tuple[str, ...]
    credential_ownership: dict[str, str]
    upgrade_process: str = Field(min_length=1)
    rollback_process: str = Field(min_length=1)
    support_boundaries: tuple[str, ...]
    known_limitations: tuple[str, ...]
    support_access_terms: tuple[SupportAccessTerm, ...]
    configuration_export_ref: str | None = None
    smoke_test_command: str | None = None
    rollback_command: str | None = None
    package_digest: Sha256Digest
    signature: str | None = None


class IdentityKind(StrEnum):
    """Kind of identity revoked during closure."""

    CONSULTANT = "consultant"
    SOURCE = "source"
    MODEL = "model"
    RAILWAY = "railway"
    CLIENT = "client"


class IdentityRevocation(ContractModel):
    """Record of one identity revocation."""

    model_config = ConfigDict(extra="forbid")

    identity_id: str = Field(min_length=1)
    identity_kind: IdentityKind
    revoked_at: UtcTimestamp
    revoked_by: str = Field(min_length=1)
    reason: str = Field(min_length=1)
    provider_handle: str | None = None


class ResourceKind(StrEnum):
    """Blueprint-managed resource kinds for reconciliation."""

    SERVICE = "service"
    SANDBOX = "sandbox"
    CHECKPOINT = "checkpoint"
    DEPLOYMENT = "deployment"
    VOLUME = "volume"
    BUCKET = "bucket"
    DATABASE = "database"
    VARIABLE = "variable"
    DOMAIN = "domain"
    TOKEN = "token"
    SCHEDULE = "schedule"
    WORKFLOW = "workflow"
    IDENTITY = "identity"


class ResourceAction(StrEnum):
    """Reconciliation action for one resource."""

    DELETED = "deleted"
    RETAINED_HOLD = "retained_hold"
    HANDED_OVER = "handed_over"
    ALREADY_EMPTY = "already_empty"
    DISCREPANCY = "discrepancy"


class ResidualResource(ContractModel):
    """Explicitly accepted residual with owner, reason, retention, and follow-up."""

    model_config = ConfigDict(extra="forbid")

    resource_id: str = Field(min_length=1)
    resource_kind: ResourceKind
    owner: str = Field(min_length=1)
    reason: str = Field(min_length=1)
    retention_until: UtcTimestamp
    follow_up_action: str = Field(min_length=1)
    approved_by: str = Field(min_length=1)


class RetentionDecision(ContractModel):
    """Authorized retention decision for one object class or hold."""

    model_config = ConfigDict(extra="forbid")

    decision_id: str = Field(min_length=1)
    object_class: ExportedClass | ResourceKind
    object_id: str = Field(min_length=1)
    action: Literal["retain", "delete", "export_then_delete"]
    hold_type: str | None = None
    authorized_by: str = Field(min_length=1)
    authorized_at: UtcTimestamp
    retention_until: UtcTimestamp | None = None
    reason: str = Field(min_length=1)


class ClosureReport(ContractModel):
    """Final signed closure report proving export, revocation, deletion, residuals."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(default="1.1.0")
    report_id: Identifier
    instance_id: Identifier
    closed_at: UtcTimestamp
    closed_by: str = Field(min_length=1)
    export_manifest_id: Identifier | None = None
    handover_package_id: Identifier | None = None
    identities_revoked: tuple[IdentityRevocation, ...]
    retention_decisions: tuple[RetentionDecision, ...]
    deleted_resources: tuple[str, ...]
    residual_resources: tuple[ResidualResource, ...]
    unexplained_residuals: tuple[str, ...] = ()
    approval_chain: tuple[str, ...]
    report_digest: Sha256Digest
    signature: str | None = None

    def can_pass(self) -> bool:
        """A closure report cannot pass with unexplained residuals."""
        return not self.unexplained_residuals


class ResourceInventory(ContractModel):
    """Desired-empty state derived from the signed resource inventory."""

    model_config = ConfigDict(extra="forbid")

    instance_id: Identifier
    blueprint_version: str = Field(default="1.1.0")
    expected_resources: dict[ResourceKind, list[str]] = Field(default_factory=dict)
    approved_residuals: tuple[ResidualResource, ...] = ()

    def desired_empty(self) -> dict[ResourceKind, list[str]]:
        """Return resource IDs that should not exist after teardown."""
        residual_ids = {r.resource_id for r in self.approved_residuals}
        return {
            kind: [rid for rid in ids if rid not in residual_ids]
            for kind, ids in self.expected_resources.items()
        }
