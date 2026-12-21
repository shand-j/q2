"""Domain models for independent acceptance and publication."""

from __future__ import annotations

from enum import StrEnum
from typing import Any, Literal

from pydantic import Field, model_validator

from qaas.contracts.common import ContractModel, Identifier, Sha256Digest
from qaas.contracts.models import Proposal, ReviewerDecision


class AcceptanceState(StrEnum):
    """Independent acceptance lifecycle states."""

    PENDING = "pending"
    VALIDATED = "validated"
    QUALIFIED = "qualified"
    ACCEPTED = "accepted"
    REJECTED = "rejected"
    PROMOTED = "promoted"
    QUARANTINED = "quarantined"


class GateKind(StrEnum):
    """Mandatory and advisory independent acceptance gates."""

    PROVENANCE = "provenance"
    COMPILATION = "compilation"
    TEST_DISCOVERY = "test_discovery"
    INTENDED_TESTS = "intended_tests"
    HIDDEN_TESTS = "hidden_tests"
    REPRODUCTION = "reproduction"
    STABILITY = "stability"
    COVERAGE = "coverage"
    MUTATION = "mutation"
    ASSERTION_QUALITY = "assertion_quality"
    MAINTAINABILITY = "maintainability"
    SECURITY = "security"
    EVIDENCE_COMPLETENESS = "evidence_completeness"


class GateStatus(StrEnum):
    """Status of one gate evaluation."""

    PENDING = "pending"
    PASSED = "passed"
    FAILED = "failed"
    WAIVED = "waived"
    STALE = "stale"
    QUARANTINED = "quarantined"


class RejectionClass(StrEnum):
    """Canonical rejection reasons for the evaluation corpus."""

    INCORRECT_BEHAVIOR = "incorrect_behavior"
    WEAK_ORACLE = "weak_oracle"
    DUPLICATION = "duplication"
    STYLE = "style"
    MAINTENANCE = "maintenance"
    COST = "cost"
    CHANGED_REQUIREMENTS = "changed_requirements"
    MISSING_EVIDENCE = "missing_evidence"
    SELF_APPROVAL = "self_approval"
    OUT_OF_SCOPE = "out_of_scope"
    SECURITY = "security"
    FLAKY = "flaky"
    UNKNOWN = "unknown"


class FailureClass(StrEnum):
    """Classification of acceptance failures."""

    PRODUCT = "product"
    TEST_CODE = "test_code"
    ENVIRONMENT = "environment"
    MISSING_CONTEXT = "missing_context"
    UNKNOWN = "unknown"


class GateSpecification(ContractModel):
    """Versioned configuration for one acceptance gate."""

    gate_id: GateKind
    mandatory: bool = True
    evaluator_version: str = Field(default="1.0.0", min_length=1)
    params: dict[str, Any] = Field(default_factory=dict)


class AcceptanceProfile(ContractModel):
    """Versioned policy controlling which gates run and how they combine."""

    profile_id: str = Field(min_length=1)
    version: str = Field(min_length=1)
    profile_sha256: Sha256Digest | None = None
    gates: list[GateSpecification] = Field(min_length=1)
    max_parallel_stability_runs: int = Field(default=4, ge=1)
    stability_repeat_count: int = Field(default=3, ge=1)
    max_diff_lines: int = Field(default=200, ge=1)
    max_accepted_uncertainty: int = Field(default=3, ge=0)
    require_two_approvers_for_promote: bool = True

    @model_validator(mode="after")
    def _check_unique_gates(self) -> AcceptanceProfile:
        ids = [g.gate_id for g in self.gates]
        if len(ids) != len(set(ids)):
            msg = "duplicate gate_id in acceptance profile"
            raise ValueError(msg)
        return self


class GateResult(ContractModel):
    """Outcome of evaluating one gate against a proposal."""

    gate_id: GateKind
    status: GateStatus
    evidence_ref: str | None = None
    evaluator_version: str = Field(min_length=1)
    failure_class: FailureClass | None = None
    raw_output: list[str] = Field(default_factory=list)
    diagnostics: dict[str, Any] = Field(default_factory=dict)


class ReviewView(ContractModel):
    """Diff-centric review projection for a reviewer."""

    proposal_id: Identifier
    status: AcceptanceState
    patch_digest: Sha256Digest
    context_bundle_sha256: Sha256Digest
    profile: AcceptanceProfile
    gate_results: list[GateResult]
    reviewer_decisions: list[ReviewerDecision]
    uncertainty: list[str]
    changed_files: list[str]
    missing_gates: list[GateKind]
    limitations: list[str]
    rejection_class: RejectionClass | None = None


class AcceptanceRecord(ContractModel):
    """Immutable record of an independent acceptance evaluation."""

    record_id: Identifier
    proposal_id: Identifier
    instance_id: Identifier
    run_id: Identifier
    profile: AcceptanceProfile
    proposal_snapshot: Proposal
    gate_results: list[GateResult]
    reviewer_decisions: list[ReviewerDecision]
    state: AcceptanceState
    rejection_class: RejectionClass | None = None
    rejection_reason: str | None = None
    created_at: str = Field(min_length=1)
    decided_at: str | None = None
    decision_signatures: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _check_state_consistency(self) -> AcceptanceRecord:
        accepted_or_promoted = self.state in (
            AcceptanceState.ACCEPTED,
            AcceptanceState.PROMOTED,
        )
        if accepted_or_promoted and not any(
            d.decision == "approved" for d in self.reviewer_decisions
        ):
            msg = f"{self.state} requires an approving reviewer decision"
            raise ValueError(msg)
        if self.state == AcceptanceState.REJECTED and not self.rejection_class:
            msg = "rejected record requires a rejection_class"
            raise ValueError(msg)
        return self


class PublicationTarget(StrEnum):
    """Supported external publication targets."""

    PULL_REQUEST = "pull_request"
    ISSUE = "issue"
    REPORT = "report"
    QUARANTINE = "quarantine"


class PublicationHandle(ContractModel):
    """Synthetic provider handle for a published proposal."""

    target: PublicationTarget
    handle: str = Field(min_length=1)
    revision: str = Field(min_length=1)
    allowed_paths: list[str] = Field(default_factory=list)


class PublicationRecord(ContractModel):
    """Immutable record of one idempotent publication attempt."""

    publication_id: Identifier
    proposal_id: Identifier
    idempotency_key: str = Field(min_length=1)
    target: PublicationTarget
    handle: str | None = None
    status: Literal["published", "superseded", "revoked", "conflict", "denied"]
    published_at: str = Field(min_length=1)
    revoked_at: str | None = None
    revocation_reason: str | None = None
    published_by_activity: str = Field(min_length=1)
    accepted_record_id: Identifier


# Re-export canonical types used by acceptance code.
AcceptanceRecord.model_rebuild()
ReviewView.model_rebuild()

__all__ = [
    "AcceptanceProfile",
    "AcceptanceRecord",
    "AcceptanceState",
    "FailureClass",
    "GateKind",
    "GateResult",
    "GateSpecification",
    "GateStatus",
    "PublicationHandle",
    "PublicationRecord",
    "PublicationTarget",
    "RejectionClass",
    "ReviewView",
]
