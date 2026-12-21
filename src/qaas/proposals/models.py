"""Domain models for the PRD-009 proposal-only agent factory."""

from __future__ import annotations

from enum import StrEnum
from typing import Any, Literal

from pydantic import Field, field_validator, model_validator

from qaas.contracts.common import ContractModel, Identifier, Sha256Digest


class TaskKind(StrEnum):
    """Kind of QE work item that can become a proposal."""

    CHANGED_CODE_TEST = "changed_code_test"
    DEFECT_REPRODUCTION = "defect_reproduction"
    MISSING_ORACLE = "missing_oracle"
    EXPLORATORY = "exploratory"
    REGRESSION_AUTOMATION = "regression_automation"


class TaskSource(StrEnum):
    """Origin of a task admitted by the selector."""

    INSTANCE_CONFIG = "instance_config"
    EVENT_ENVELOPE = "event_envelope"
    KNOWLEDGE = "knowledge"
    OBJECTIVE = "objective"


class ReviewCapacity(StrEnum):
    """Capacity signal for reviewer availability."""

    AVAILABLE = "available"
    LIMITED = "limited"
    UNAVAILABLE = "unavailable"


class AuthoringStage(StrEnum):
    """Deterministic authoring pipeline stages."""

    ANALYZE = "analyze"
    SCAFFOLD = "scaffold"
    GENERATE = "generate"
    EXECUTE = "execute"
    DIAGNOSE = "diagnose"
    REPAIR = "repair"
    MINIMIZE = "minimize"


class FailureClass(StrEnum):
    """Failure classification used for routing, never assertion weakening."""

    PRODUCT = "product"
    TEST_CODE = "test_code"
    ENVIRONMENT = "environment"
    MISSING_CONTEXT = "missing_context"
    UNKNOWN = "unknown"


class CandidateStatus(StrEnum):
    """Lifecycle status of one candidate attempt."""

    PENDING = "pending"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    REJECTED = "rejected"
    HALTED = "halted"


class ProposalStatus(StrEnum):
    """Proposal review status."""

    DRAFT = "draft"
    VALIDATED = "validated"
    QUALIFIED = "qualified"
    ACCEPTED = "accepted"
    REJECTED = "rejected"


class AgentMode(StrEnum):
    """Authoring mode for a task or portfolio evaluation."""

    DETERMINISTIC = "deterministic"
    AGENT = "agent"
    MIXED = "mixed"
    MULTI_AGENT = "multi_agent"


class ToolKind(StrEnum):
    """Allowlisted tool categories."""

    READ = "read"
    WRITE_TEST = "write_test"
    SHELL = "shell"
    DIFF = "diff"
    RUN_TEST = "run_test"
    ORACLE = "oracle"


class Language(StrEnum):
    """Supported repository languages for deterministic scaffolds."""

    PYTHON = "python"
    JAVA = "java"


class RankSignal(StrEnum):
    """Reason codes for admission/rejection decisions."""

    ADMITTED = "admitted"
    UNCONSTRAINED_SCOPE = "unconstrained_scope"
    UNSAFE_TARGET = "unsafe_target"
    POOR_CONTEXT = "poor_context"
    NO_ORACLE = "no_oracle"
    NO_REVIEW_CAPACITY = "no_review_capacity"
    LOW_VALUE = "low_value"
    FORBIDDEN_ACTION = "forbidden_action"


class EvidenceLink(ContractModel):
    """Reference to evidence retained for a proposal."""

    evidence_id: str = Field(min_length=1)
    evidence_type: str = Field(min_length=1)
    description: str = Field(min_length=1)
    uri: str = Field(min_length=1)


class TaskContext(ContractModel):
    """Bounded context for one authoring task."""

    context_bundle_digest: Sha256Digest | None = None
    source_revision: str | None = Field(default=None, pattern=r"^[0-9a-f]{40}$")
    changed_files: list[str] = Field(default_factory=list)
    test_commands: list[str] = Field(default_factory=list)
    conventions: dict[str, Any] = Field(default_factory=dict)


class Task(ContractModel):
    """Work item considered by the selector."""

    task_id: Identifier
    kind: TaskKind
    source: TaskSource
    summary: str = Field(min_length=1, max_length=512)
    description: str | None = Field(default=None, max_length=4096)
    target_path: str | None = Field(default=None, max_length=512)
    oracle_available: bool = False
    context_completeness: float = Field(ge=0.0, le=1.0)
    user_value: int = Field(ge=1, le=5)
    risk: int = Field(ge=1, le=5)
    isolation_cost: int = Field(ge=1, le=5)
    review_burden: int = Field(ge=1, le=5)
    forbidden_actions: list[str] = Field(default_factory=list)
    context: TaskContext = Field(default_factory=TaskContext)
    tags: dict[str, str] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _check_context_completeness(self) -> Task:
        if self.oracle_available and self.context_completeness < 0.25:
            self.context_completeness = 0.25
        return self


class RankedTask(ContractModel):
    """Selector output with admission decision and rationale."""

    task: Task
    score: float = Field(ge=0.0, le=1.0)
    rank: int = Field(ge=1)
    admitted: bool
    signal: RankSignal
    reasons: list[str] = Field(default_factory=list)


class AuthoringProfile(ContractModel):
    """Versioned authoring policy for one task."""

    profile_version: str = Field(min_length=1)
    agent_authoring: bool = False
    allowed_languages: list[Language] = Field(default_factory=lambda: [Language.PYTHON])
    allowed_tool_kinds: list[ToolKind] = Field(
        default_factory=lambda: [
            ToolKind.READ,
            ToolKind.WRITE_TEST,
            ToolKind.SHELL,
            ToolKind.DIFF,
            ToolKind.RUN_TEST,
        ]
    )
    max_model_calls: int = Field(default=8, ge=0)
    max_repair_iterations: int = Field(default=3, ge=0)
    max_execution_attempts: int = Field(default=5, ge=1)
    max_candidates: int = Field(default=3, ge=1)
    max_diff_lines: int = Field(default=200, ge=1)
    max_actions: int = Field(default=50, ge=1)
    max_wall_seconds: float = Field(default=600.0, ge=1.0)
    repeated_signature_threshold: int = Field(default=2, ge=1)
    require_human_review: bool = True
    allowed_hosts: list[str] = Field(default_factory=list)
    forbidden_hosts: list[str] = Field(
        default_factory=lambda: [
            "api.railway.app",
            "backboard.railway.app",
            "kubernetes.default",
            "metadata.google.internal",
            "169.254.169.254",
        ]
    )

    @field_validator("allowed_hosts")
    @classmethod
    def _allowed_hosts_not_forbidden(cls, value: list[str]) -> list[str]:
        forbidden = {
            "api.railway.app",
            "backboard.railway.app",
            "kubernetes.default",
            "metadata.google.internal",
            "169.254.169.254",
        }
        for host in value:
            if host.lower() in forbidden:
                msg = f"forbidden host cannot be allowlisted: {host}"
                raise ValueError(msg)
        return value


class ToolCall(ContractModel):
    """One typed, authorized tool invocation."""

    tool_kind: ToolKind
    tool_name: str = Field(min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)
    authorized: bool = False
    evidence_id: str | None = None


class AttemptRecord(ContractModel):
    """One candidate generation or repair attempt."""

    attempt_id: str = Field(min_length=1)
    stage: AuthoringStage
    started_at: str = Field(min_length=1)
    finished_at: str | None = None
    status: CandidateStatus
    failure_class: FailureClass | None = None
    tool_calls: list[ToolCall] = Field(default_factory=list)
    diff_lines: int = 0
    model_calls: int = 0
    repair_count: int = 0
    execution_count: int = 0
    action_count: int = 0
    signature: str | None = None
    notes: list[str] = Field(default_factory=list)


class Candidate(ContractModel):
    """One generated candidate asset."""

    candidate_id: str = Field(min_length=1)
    mode: AgentMode
    status: CandidateStatus
    patch: str | None = None
    findings: list[str] = Field(default_factory=list)
    commands: list[str] = Field(default_factory=list)
    attempts: list[AttemptRecord] = Field(default_factory=list)
    evidence_links: list[EvidenceLink] = Field(default_factory=list)
    accepted: bool | None = None


class ExplorationStep(ContractModel):
    """One chronological exploration observation."""

    step_id: str = Field(min_length=1)
    sequence: int = Field(ge=0)
    action: str = Field(min_length=1)
    target: str | None = None
    observation: str | None = None
    confirmed: bool = False
    oracle_passed: bool | None = None
    forbidden: bool = False
    evidence_id: str | None = None


class ExplorationCharter(ContractModel):
    """Bounded exploratory charter."""

    charter_id: Identifier
    safe_target: str = Field(min_length=1)
    journey: str = Field(min_length=1)
    account_class: str = Field(min_length=1)
    forbidden_actions: list[str] = Field(default_factory=list)
    known_oracles: list[str] = Field(default_factory=list)
    max_actions: int = Field(ge=1)
    max_wall_seconds: float = Field(ge=1.0)


class ExplorationResult(ContractModel):
    """Output of a bounded exploratory worker."""

    charter: ExplorationCharter
    status: CandidateStatus
    steps: list[ExplorationStep] = Field(default_factory=list)
    candidate_reproduction: str | None = None
    unconfirmed_observations: list[str] = Field(default_factory=list)
    evidence_links: list[EvidenceLink] = Field(default_factory=list)


class ProposalDraft(ContractModel):
    """Reviewable proposal draft produced by the authoring pipeline.

    This is the internal domain representation. Publication as a canonical
    ``qaas.contracts.models.Proposal`` must go through ``ProposalMapper``.
    """

    proposal_id: Identifier
    task_id: Identifier
    profile_version: str = Field(min_length=1)
    status: ProposalStatus
    patch: str | None = None
    findings: list[str] = Field(default_factory=list)
    commands: list[str] = Field(default_factory=list)
    environment_provenance: dict[str, str] = Field(default_factory=dict)
    evidence_links: list[EvidenceLink] = Field(default_factory=list)
    rationale: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    questions: list[str] = Field(default_factory=list)
    candidates: list[Candidate] = Field(default_factory=list)
    mode: AgentMode


class PortfolioConfig(ContractModel):
    """One portfolio evaluation configuration."""

    name: str = Field(min_length=1)
    mode: AgentMode
    profile: AuthoringProfile
    agent_adapter: Literal["none", "fake_openhands", "fake_langgraph"] = "none"


class PortfolioResult(ContractModel):
    """Result of evaluating one portfolio configuration."""

    config: PortfolioConfig
    accepted_value: float = Field(ge=0.0)
    reliability: float = Field(ge=0.0, le=1.0)
    mean_diff_lines: float = Field(ge=0.0)
    total_cost_usd: float = Field(ge=0.0)
    retained: bool = False
    unique: bool = False


class SelectionInput(ContractModel):
    """Inputs to the task selector."""

    tasks: list[Task]
    review_capacity: ReviewCapacity
    profile: AuthoringProfile
    agent_authoring: bool = False


class SelectionOutput(ContractModel):
    """Outputs from the task selector."""

    ranked: list[RankedTask]
    admitted: list[RankedTask]
    rejected: list[RankedTask]
    stop: bool
    rationale: list[str]
