"""Domain models for the PRD-011 consultant launch console."""

from __future__ import annotations

from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from qaas.evidence.specs import new_id, utc_now


class LaunchStep(StrEnum):
    """Nine-step launch flow."""

    FRAME = "frame"
    DEPLOY = "deploy"
    IDENTITY_SECRETS = "identity_secrets"
    WEBHOOKS = "webhooks"
    CONNECTORS = "connectors"
    PROFILES = "profiles"
    SMOKE = "smoke"
    ACTIVATE = "activate"
    OPERATE_HANDOVER_TEARDOWN = "operate_handover_teardown"


class StepStatus(StrEnum):
    """Status of one launch step."""

    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    FAILED = "failed"
    ROLLED_BACK = "rolled_back"


class Capability(StrEnum):
    """Progressive capabilities activated after smoke success."""

    DETERMINISTIC_WEBHOOKS = "deterministic_webhooks"
    SCHEDULES = "schedules"
    DETERMINISTIC_GENERATORS = "deterministic_generators"
    PROPOSAL_ONLY_AGENTS = "proposal_only_agents"


class CapabilityState(StrEnum):
    """Lifecycle state of a capability."""

    INACTIVE = "inactive"
    PENDING = "pending"
    ACTIVE = "active"
    ROLLED_BACK = "rolled_back"


class QueueItemKind(StrEnum):
    """Kind of review queue item."""

    PROPOSAL = "proposal"
    STEWARDSHIP = "stewardship"
    PLAYBOOK_REVIEW = "playbook_review"


class QueuePriority(StrEnum):
    """Review priority."""

    CRITICAL = "critical"
    HIGH = "high"
    NORMAL = "normal"
    LOW = "low"


class ActivationState(StrEnum):
    """Overall instance activation state."""

    FRAMED = "framed"
    DEPLOYED = "deployed"
    CONFIGURED = "configured"
    SMOKED = "smoked"
    ACTIVATING = "activating"
    OPERATIONAL = "operational"
    ROLLING_BACK = "rolling_back"
    TEARDOWN = "teardown"


class ConsultantSession(BaseModel):
    """Authenticated consultant context."""

    model_config = ConfigDict(extra="forbid")

    consultant_id: str = Field(min_length=1)
    instance_id: str = Field(min_length=1)
    roles: list[str] = Field(default_factory=lambda: ["consultant_launcher"])
    authenticated_at: str = Field(default_factory=lambda: utc_now().isoformat())


class InstanceContext(BaseModel):
    """Explicit instance context displayed before consequential actions."""

    model_config = ConfigDict(extra="forbid")

    instance_id: str = Field(min_length=1, max_length=128)
    blueprint_version: str = Field(default="1.0.0")
    config_digest: str = Field(min_length=1)
    hosting: Literal["railway"] = "railway"
    inference_owner: Literal["consultancy", "client"] = "consultancy"
    activation_state: ActivationState = ActivationState.FRAMED
    consultant_id: str = Field(min_length=1)
    project: str | None = None
    environment: str | None = None
    region: str | None = None
    workspace_owner: Literal["consultancy", "client"] | None = "consultancy"


class LaunchStepRecord(BaseModel):
    """Mutable record of one launch step."""

    model_config = ConfigDict(extra="forbid")

    step: LaunchStep
    status: StepStatus = StepStatus.PENDING
    started_at: str | None = None
    completed_at: str | None = None
    evidence: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class CapabilityRecord(BaseModel):
    """Mutable record of a progressive capability."""

    model_config = ConfigDict(extra="forbid")

    capability: Capability
    state: CapabilityState = CapabilityState.INACTIVE
    activated_at: str | None = None
    rolled_back_at: str | None = None
    audit: list[dict[str, Any]] = Field(default_factory=list)


class WebhookConfig(BaseModel):
    """Secret-safe webhook configuration."""

    model_config = ConfigDict(extra="forbid")

    provider: str = Field(min_length=1)
    endpoint: str = Field(min_length=1)
    secret_ref: str = Field(min_length=1)
    event_types: list[str] = Field(default_factory=list)
    verified: bool = False
    verification_mac: str | None = None


class ConnectorConfig(BaseModel):
    """Read-only connector configuration with filters and minimization."""

    model_config = ConfigDict(extra="forbid")

    connection_id: str = Field(min_length=1)
    source_kind: str = Field(min_length=1)
    read_only: bool = True
    filters: dict[str, Any] = Field(default_factory=dict)
    checkpoint_id: str | None = None
    minimized_fields: list[str] = Field(default_factory=list)
    rejected_records_limit: int = Field(default=100, ge=0)


class ProfileConfig(BaseModel):
    """QE profile binding used by a playbook."""

    model_config = ConfigDict(extra="forbid")

    profile_id: str = Field(min_length=1)
    runner_profile_ref: str | None = None
    authoring_profile_ref: str | None = None
    reviewer_identities: list[str] = Field(default_factory=list)
    budget_usd: float = Field(default=0.0, ge=0)


class SmokeCase(BaseModel):
    """One synthetic smoke case."""

    model_config = ConfigDict(extra="forbid")

    case_id: str = Field(min_length=1)
    passed: bool = False
    fail_closed: bool = True
    evidence: list[str] = Field(default_factory=list)
    error: str | None = None


class SmokeResult(BaseModel):
    """Result of a smoke pack run."""

    model_config = ConfigDict(extra="forbid")

    instance_id: str = Field(min_length=1)
    overall: Literal["passed", "failed"] = "failed"
    cases: list[SmokeCase] = Field(default_factory=list)
    ran_at: str = Field(default_factory=lambda: utc_now().isoformat())


class QueueItem(BaseModel):
    """One capped/prioritized review queue item."""

    model_config = ConfigDict(extra="forbid")

    item_id: str = Field(default_factory=new_id)
    kind: QueueItemKind
    priority: QueuePriority = QueuePriority.NORMAL
    created_at: str = Field(default_factory=lambda: utc_now().isoformat())
    age_hours: float = 0.0
    reviewer_id: str | None = None
    title: str = ""
    raw_evidence_refs: list[str] = Field(default_factory=list)
    data: dict[str, Any] = Field(default_factory=dict)


class ReviewQueueState(BaseModel):
    """Mutable review queue and capacity state."""

    model_config = ConfigDict(extra="forbid")

    reviewer_capacity: int = Field(default=4, ge=1)
    active_reviewer_count: int = Field(default=0, ge=0)
    max_queue_size: int = Field(default=100, ge=1)
    items: list[QueueItem] = Field(default_factory=list)
    reviewer_loads: dict[str, int] = Field(default_factory=dict)


class PlaybookKind(StrEnum):
    """Supported playbook kinds."""

    DISCOVERY = "discovery"
    PLANNING = "planning"
    SPRINT = "sprint"
    EXPLORATORY = "exploratory"
    REGRESSION = "regression"
    TRIAGE = "triage"
    COACHING = "coaching"


class Playbook(BaseModel):
    """Versioned portable QE playbook."""

    model_config = ConfigDict(extra="forbid")

    playbook_id: str = Field(min_length=1)
    version: str = Field(default="1.0.0")
    kind: PlaybookKind
    title: str = Field(min_length=1)
    selected: bool = False
    event_mappings: dict[str, str] = Field(default_factory=dict)
    knowledge_refs: list[str] = Field(default_factory=list)
    profile_refs: list[str] = Field(default_factory=list)
    reviewer_identities: list[str] = Field(default_factory=list)
    budget_usd: float = Field(default=0.0, ge=0)
    evidence_templates: list[str] = Field(default_factory=list)
    output_templates: dict[str, str] = Field(default_factory=dict)


class OperationalRun(BaseModel):
    """Synthetic operational run entry."""

    model_config = ConfigDict(extra="forbid")

    run_id: str = Field(default_factory=new_id)
    status: str = Field(min_length=1)
    task_type: str = ""
    started_at: str = Field(default_factory=lambda: utc_now().isoformat())
    evidence_refs: list[str] = Field(default_factory=list)


class EvidenceGap(BaseModel):
    """Missing evidence entry."""

    model_config = ConfigDict(extra="forbid")

    gap_id: str = Field(default_factory=new_id)
    run_id: str = ""
    requirement: str = ""
    severity: str = "warning"


class DeadLetterEntry(BaseModel):
    """Synthetic dead-letter entry."""

    model_config = ConfigDict(extra="forbid")

    dead_letter_id: str = Field(default_factory=new_id)
    source_connection: str = ""
    reason_code: str = ""
    retryable: bool = False
    created_at: str = Field(default_factory=lambda: utc_now().isoformat())


class CheckpointEntry(BaseModel):
    """Synthetic connector checkpoint entry."""

    model_config = ConfigDict(extra="forbid")

    connection_id: str = ""
    cursor: str = ""
    stale: bool = False
    updated_at: str = Field(default_factory=lambda: utc_now().isoformat())


class KnowledgeCandidate(BaseModel):
    """Synthetic knowledge stewardship candidate."""

    model_config = ConfigDict(extra="forbid")

    candidate_id: str = Field(default_factory=new_id)
    source_connection: str = ""
    summary: str = ""
    approved: bool | None = None


class BudgetSnapshot(BaseModel):
    """Synthetic budget snapshot."""

    model_config = ConfigDict(extra="forbid")

    category: str = Field(min_length=1)
    budget_usd: float = Field(default=0.0, ge=0)
    spent_usd: float = Field(default=0.0, ge=0)
    currency: str = "USD"


class OperationalView(BaseModel):
    """Actionable operational view."""

    model_config = ConfigDict(extra="forbid")

    instance_id: str = Field(min_length=1)
    runs: list[OperationalRun] = Field(default_factory=list)
    evidence_gaps: list[EvidenceGap] = Field(default_factory=list)
    dead_letters: list[DeadLetterEntry] = Field(default_factory=list)
    checkpoints: list[CheckpointEntry] = Field(default_factory=list)
    knowledge_candidates: list[KnowledgeCandidate] = Field(default_factory=list)
    proposals: list[QueueItem] = Field(default_factory=list)
    budgets: list[BudgetSnapshot] = Field(default_factory=list)


class LaunchState(BaseModel):
    """Persistable consultant launch state for one instance."""

    model_config = ConfigDict(extra="forbid")

    context: InstanceContext
    consultant: ConsultantSession
    steps: dict[str, LaunchStepRecord] = Field(default_factory=dict)
    capabilities: dict[str, CapabilityRecord] = Field(default_factory=dict)
    webhooks: dict[str, WebhookConfig] = Field(default_factory=dict)
    connectors: dict[str, ConnectorConfig] = Field(default_factory=dict)
    profiles: dict[str, ProfileConfig] = Field(default_factory=dict)
    queue: ReviewQueueState = Field(default_factory=ReviewQueueState)
    playbooks: dict[str, Playbook] = Field(default_factory=dict)
    smoke_history: list[SmokeResult] = Field(default_factory=list)
    exports: list[dict[str, Any]] = Field(default_factory=list)
    created_at: str = Field(default_factory=lambda: utc_now().isoformat())
    updated_at: str = Field(default_factory=lambda: utc_now().isoformat())

    def model_post_init(self, __context: Any) -> None:
        """Ensure every launch step has a record."""
        for step in LaunchStep:
            if step.value not in self.steps:
                self.steps[step.value] = LaunchStepRecord(step=step)
        for capability in Capability:
            if capability.value not in self.capabilities:
                self.capabilities[capability.value] = CapabilityRecord(
                    capability=capability
                )


class ConfigValidationResult(BaseModel):
    """Result of validating a raw instance configuration."""

    model_config = ConfigDict(extra="forbid")

    valid: bool = False
    config_digest: str = ""
    errors: list[str] = Field(default_factory=list)
