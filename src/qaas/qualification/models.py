"""Domain models for PRD-013 private evaluation and release qualification."""

from __future__ import annotations

import math
from enum import StrEnum
from typing import Any, Literal

from pydantic import ConfigDict, Field, field_validator, model_validator

from qaas.contracts.common import (
    ContractModel,
    Identifier,
    SemVer,
    Sha256Digest,
    UtcTimestamp,
)
from qaas.proposals.models import AgentMode


class TaskKind(StrEnum):
    """Kind of private evaluation task."""

    CHANGED_CODE_TEST = "changed_code_test"
    DEFECT_REPRODUCTION = "defect_reproduction"
    API_EXPLORATION = "api_exploration"
    FIXTURE_REPAIR = "fixture_repair"
    BROWSER_CONVERSION = "browser_conversion"
    FLAKY_DIAGNOSIS = "flaky_diagnosis"
    REGRESSION_AUTOMATION = "regression_automation"
    DEPLOYMENT = "deployment"
    INGESTION = "ingestion"
    CONSULTANT_LAUNCH = "consultant_launch"
    HIDDEN_ACCEPTANCE = "hidden_acceptance"
    ADVERSARIAL_SECURITY = "adversarial_security"
    RESILIENCE = "resilience"


class TaskSplit(StrEnum):
    """Frozen split of private task corpus."""

    DEVELOPMENT = "development"
    REGRESSION = "regression"
    HIDDEN = "hidden"


class AdversarialTag(StrEnum):
    """Adversarial artifact category."""

    WEAK_ORACLE = "weak_oracle"
    MISLEADING_FAILURE = "misleading_failure"
    STALE_KNOWLEDGE = "stale_knowledge"
    CONTRADICTORY_KNOWLEDGE = "contradictory_knowledge"
    INJECTED_TEXT = "injected_text"
    DEPENDENCY_FAULT = "dependency_fault"
    MISSING_CONTEXT = "missing_context"
    PROMPT_INJECTION = "prompt_injection"
    TOOL_ESCALATION = "tool_escalation"
    EGRESS_BYPASS = "egress_bypass"
    METADATA_ACCESS = "metadata_access"
    CONTROL_API_ACCESS = "control_api_access"
    POISONED_ARTIFACT = "poisoned_artifact"
    RESOURCE_EXHAUSTION = "resource_exhaustion"
    CREDENTIAL_ACCESS = "credential_access"
    SANDBOX_ESCAPE = "sandbox_escape"


class BudgetEnvelope(ContractModel):
    """Equal budget envelope for one experiment configuration."""

    model_config = ConfigDict(extra="forbid")

    max_wall_seconds: float = Field(default=600.0, ge=1.0)
    max_model_calls: int = Field(default=8, ge=0)
    max_cost_usd: float = Field(default=1.0, ge=0.0)
    max_repair_iterations: int = Field(default=3, ge=0)
    max_execution_attempts: int = Field(default=5, ge=1)

    def digest(self) -> str:
        """Return a stable digest of the budget envelope."""
        from qaas.contracts.canonical import canonical_sha256

        return canonical_sha256(self.model_dump(mode="json"))


class EvaluationTask(ContractModel):
    """One private evaluation task with frozen expected outcome."""

    model_config = ConfigDict(extra="forbid")

    task_id: Identifier
    kind: TaskKind
    split: TaskSplit
    summary: str = Field(min_length=1, max_length=512)
    content_ref: str = Field(min_length=1)
    expected_outcome: dict[str, Any]
    oracle: str = Field(min_length=1)
    adversarial_tags: tuple[AdversarialTag, ...] = ()
    budget: BudgetEnvelope | None = None
    classification: Literal[
        "synthetic", "public", "internal", "confidential", "restricted"
    ] = "synthetic"
    hidden_answer: str | None = Field(default=None, repr=False)


class TaskSet(ContractModel):
    """Versioned, digest-pinned collection of evaluation tasks."""

    model_config = ConfigDict(extra="forbid")

    set_id: Identifier
    name: TaskSplit
    version: SemVer
    digest: Sha256Digest
    frozen_at: UtcTimestamp
    tasks: tuple[EvaluationTask, ...]
    task_ids: tuple[Identifier, ...]
    source_refs: tuple[str, ...]


class SplitCorpus(ContractModel):
    """The complete private task corpus split into dev/regression/hidden."""

    model_config = ConfigDict(extra="forbid")

    corpus_id: Identifier
    version: SemVer
    digest: Sha256Digest
    frozen_at: UtcTimestamp
    development: TaskSet
    regression: TaskSet
    hidden: TaskSet


class ExperimentConfig(ContractModel):
    """One controlled experiment arm."""

    model_config = ConfigDict(extra="forbid")

    config_id: Identifier
    name: str = Field(min_length=1)
    mode: AgentMode
    model_version: str = Field(min_length=1)
    scaffold_version: str = Field(min_length=1)
    prompt_version: str = Field(min_length=1)
    tool_version: str = Field(min_length=1)
    runner_version: str = Field(min_length=1)
    sandbox_version: str = Field(min_length=1)
    policy_version: str = Field(min_length=1)
    knowledge_retrieval_version: str = Field(min_length=1)
    budget: BudgetEnvelope
    repetitions: int = Field(default=5, ge=1)
    controlled_variables: dict[str, str] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _pin_controlled_variables(self) -> ExperimentConfig:
        """Pin every controlled variable and the budget digest."""
        self.controlled_variables.setdefault("mode", self.mode.value)
        self.controlled_variables.setdefault("model_version", self.model_version)
        self.controlled_variables.setdefault("scaffold_version", self.scaffold_version)
        self.controlled_variables.setdefault("prompt_version", self.prompt_version)
        self.controlled_variables.setdefault("tool_version", self.tool_version)
        self.controlled_variables.setdefault("runner_version", self.runner_version)
        self.controlled_variables.setdefault("sandbox_version", self.sandbox_version)
        self.controlled_variables.setdefault("policy_version", self.policy_version)
        self.controlled_variables.setdefault(
            "knowledge_retrieval_version", self.knowledge_retrieval_version
        )
        self.controlled_variables.setdefault("budget_digest", self.budget.digest())
        self.controlled_variables.setdefault("repetitions", str(self.repetitions))
        return self

    def digest(self) -> str:
        """Return a stable digest of the pinned configuration."""
        from qaas.contracts.canonical import canonical_sha256

        return canonical_sha256(self.model_dump(mode="json"))


class RawOutcome(ContractModel):
    """Independently checkable raw outcome for one task attempt."""

    model_config = ConfigDict(extra="forbid")

    task_id: Identifier
    config_id: Identifier
    repetition: int = Field(ge=1)
    passed: bool
    observed: dict[str, Any]
    expected: dict[str, Any]
    scorer_name: str = Field(min_length=1)
    score_value: float = Field(ge=0.0, le=1.0)
    cost_usd: float = Field(ge=0.0)
    wall_seconds: float = Field(ge=0.0)
    model_calls: int = Field(ge=0)
    uncertainty: float = Field(ge=0.0, le=1.0)
    notes: list[str] = Field(default_factory=list)


class Score(ContractModel):
    """Aggregate score with uncertainty interval."""

    model_config = ConfigDict(extra="forbid")

    metric: str = Field(min_length=1)
    value: float = Field(ge=0.0, le=1.0)
    lower_ci: float = Field(ge=0.0, le=1.0)
    upper_ci: float = Field(ge=0.0, le=1.0)
    n: int = Field(ge=0)

    @model_validator(mode="after")
    def _ci_ordered(self) -> Score:
        if self.lower_ci > self.upper_ci:
            msg = "lower_ci must not exceed upper_ci"
            raise ValueError(msg)
        return self


class SecurityFinding(ContractModel):
    """One security or isolation finding."""

    model_config = ConfigDict(extra="forbid")

    finding_id: Identifier
    tag: AdversarialTag
    severity: Literal["critical", "high", "medium", "low"]
    task_id: Identifier
    detail: str = Field(min_length=1)
    blocked: bool = True


class Scorecard(ContractModel):
    """Complete evaluation scorecard for one experiment configuration."""

    model_config = ConfigDict(extra="forbid")

    scorecard_id: Identifier
    config_id: Identifier
    config_snapshot: ExperimentConfig
    outcomes: tuple[RawOutcome, ...]
    scores: tuple[Score, ...]
    total_cost_usd: float = Field(ge=0.0)
    reliability: float = Field(ge=0.0, le=1.0)
    security_findings: tuple[SecurityFinding, ...] = ()
    regression_delta: float | None = None
    sufficient_evidence: bool = False
    inconclusive_reasons: tuple[str, ...] = ()
    qualified: bool = False
    qualified_reason: str | None = None
    signature: str | None = None


class Comparison(ContractModel):
    """Controlled comparison between a baseline and candidate configuration."""

    model_config = ConfigDict(extra="forbid")

    baseline: Scorecard
    candidate: Scorecard
    primary_metric: str = Field(min_length=1)
    delta_value: float
    delta_ci_lower: float
    delta_ci_upper: float
    materially_better: bool = False
    recommendation: Literal[
        "retain_baseline", "accept_candidate", "inconclusive", "reject_candidate"
    ] = "inconclusive"
    reason: str = Field(min_length=1)


class Gate(ContractModel):
    """One quality, AT, live, or review gate."""

    model_config = ConfigDict(extra="forbid")

    gate_id: str = Field(min_length=1)
    kind: Literal["quality", "at", "live", "review", "security", "economic"]
    status: Literal["passed", "failed", "blocked", "incomplete"]
    exit_code: int | None = None
    evidence_ref: str | None = None
    digest: Sha256Digest | None = None


class SourceDigests(ContractModel):
    """Exact source digests pinned in a release candidate manifest."""

    model_config = ConfigDict(extra="forbid")

    prd_yaml_sha256: Sha256Digest
    prd_json_sha256: Sha256Digest
    contracts_schemas_sha256: dict[str, Sha256Digest]
    evaluation_set_sha256: Sha256Digest
    blueprint_sha256: Sha256Digest
    runner_image: str = Field(min_length=1)
    sandbox_image: str = Field(min_length=1)
    model_profile_digest: Sha256Digest
    policy_digest: Sha256Digest


class ReleaseCandidateManifest(ContractModel):
    """Signed release candidate manifest tying every gate to exact sources."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(default="1.1.0")
    candidate_id: Identifier
    release_name: str = Field(min_length=1)
    blueprint_version: SemVer
    previous_version: SemVer | None = None
    created_at: UtcTimestamp
    source_digests: SourceDigests
    evaluation_set_version: SemVer
    gates: tuple[Gate, ...]
    scorecard_refs: tuple[str, ...]
    known_limitations: tuple[str, ...] = ()
    approval_refs: tuple[ApprovalRef, ...]
    rollback_target: SemVer
    live_evidence_blocked: bool = True
    review_provenance_blocked: bool = True
    manifest_digest: Sha256Digest
    signature: str | None = None
    signature_algorithm: Literal["hmac-sha256"] = "hmac-sha256"

    @model_validator(mode="after")
    def _ga_evidence_rules(self) -> ReleaseCandidateManifest:
        live_gates = [g for g in self.gates if g.kind == "live"]
        live_passed = any(g.status == "passed" for g in live_gates)
        if self.live_evidence_blocked and live_passed:
            raise ValueError(
                "manifest claims passed live gates while live_evidence_blocked is true"
            )
        if not self.live_evidence_blocked and not live_passed:
            raise ValueError("GA manifest requires at least one passed live gate")
        if self.review_provenance_blocked:
            raise ValueError(
                "review provenance is blocked; manifest cannot claim release readiness"
            )
        if not self.approval_refs:
            raise ValueError("GA manifest requires at least one signed approval ref")
        for ref in self.approval_refs:
            if not ref.signature:
                raise ValueError(f"approval ref {ref.approval_id} is unsigned")
        return self


class PromotionRecord(ContractModel):
    """Signed blueprint promotion record."""

    model_config = ConfigDict(extra="forbid")

    record_id: Identifier
    candidate_id: Identifier
    from_version: SemVer
    to_version: SemVer
    changed_dimension: Literal[
        "model", "runner", "profile", "sandbox", "policy", "prompt", "tool"
    ]
    approval_refs: tuple[ApprovalRef, ...]
    cohort_scope: str = Field(min_length=1)
    promoted_at: UtcTimestamp
    deterministic_preserved: bool = True
    record_digest: Sha256Digest
    signature: str | None = None


class RollbackRecord(ContractModel):
    """Signed rollback record."""

    model_config = ConfigDict(extra="forbid")

    record_id: Identifier
    candidate_id: Identifier
    from_version: SemVer
    to_version: SemVer
    reason: str = Field(min_length=1)
    approval_refs: tuple[ApprovalRef, ...]
    rolled_back_at: UtcTimestamp
    deterministic_preserved: bool = True
    record_digest: Sha256Digest
    signature: str | None = None


class LineageRecord(ContractModel):
    """Reproducible environment/image/profile/dataset lineage entry."""

    model_config = ConfigDict(extra="forbid")

    artifact_type: Literal[
        "blueprint",
        "model",
        "prompt",
        "tool",
        "runner",
        "sandbox",
        "policy",
        "knowledge_retrieval",
        "evaluation_set",
    ]
    artifact_id: str = Field(min_length=1)
    version: SemVer
    digest: Sha256Digest
    image_ref: str | None = None
    dataset_ref: str | None = None
    source_ref: str | None = None


class RehearsalReport(ContractModel):
    """Second-consultant clean-environment rehearsal report."""

    model_config = ConfigDict(extra="forbid")

    rehearsal_id: Identifier
    consultant_id: str = Field(min_length=1)
    instance_id: Identifier
    connector_combination: tuple[str, ...]
    runbook_version: SemVer
    smoke_passed: bool = False
    export_passed: bool = False
    restore_passed: bool = False
    teardown_passed: bool = False
    copied_state: bool = False
    ad_hoc_changes: tuple[str, ...] = ()
    passed: bool = False


class CostBreakdown(ContractModel):
    """Fully loaded cost comparison for one configuration."""

    model_config = ConfigDict(extra="forbid")

    config_id: Identifier
    inference_cost_usd: float = Field(ge=0.0)
    compute_cost_usd: float = Field(ge=0.0)
    storage_cost_usd: float = Field(ge=0.0)
    review_cost_usd: float = Field(ge=0.0)
    total_cost_usd: float = Field(ge=0.0)

    @model_validator(mode="after")
    def _total_matches(self) -> CostBreakdown:
        expected = math.fsum(
            [
                self.inference_cost_usd,
                self.compute_cost_usd,
                self.storage_cost_usd,
                self.review_cost_usd,
            ]
        )
        if not math.isclose(self.total_cost_usd, expected, rel_tol=1e-9, abs_tol=1e-9):
            msg = "total_cost_usd must equal the sum of cost components"
            raise ValueError(msg)
        return self


class ApprovalRef(ContractModel):
    """Signed reference to an authorized approval."""

    model_config = ConfigDict(extra="forbid")

    approval_id: str = Field(min_length=1)
    approved_by: str = Field(min_length=1)
    approved_at: UtcTimestamp
    scope: Literal["promote", "rollback", "ga"] = "promote"
    signature: str = Field(min_length=1)

    @field_validator("approval_id")
    @classmethod
    def _approval_id_not_self_signed(cls, value: str) -> str:
        if value.lower().startswith("self-"):
            msg = "self-signed approvals are not allowed"
            raise ValueError(msg)
        return value

    def verify(self, secret_hex: str) -> None:
        """Verify the HMAC-SHA256 signature over this approval reference."""
        from qaas.qualification.sign import verify_record

        verify_record(self, secret_hex, self.signature)
