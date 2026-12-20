"""Closed domain records for PRD-012 operations and engagement economics."""

from __future__ import annotations

import math
from enum import StrEnum
from typing import Any, Literal

from pydantic import Field, field_validator, model_validator

from qaas.contracts.common import (
    ContractModel,
    Identifier,
    JsonInt,
    SemVer,
    Sha256Digest,
    UtcTimestamp,
)
from qaas.orchestration.models import deterministic_id

from .correlation import CorrelationContext, ModelRoute


class OpsRole(StrEnum):
    """Least-privilege operational and security roles (FR-012-05)."""

    OPS_RESPONDER = "ops_responder"
    SECURITY_RESPONDER = "security_responder"
    RELEASE_MANAGER = "release_manager"
    INCIDENT_COMMANDER = "incident_commander"


class TelemetrySignalKind(StrEnum):
    """Supported telemetry signal kinds."""

    SPAN = "span"
    METRIC = "metric"
    LOG = "log"


class TelemetryEnvelope(ContractModel):
    """Sanitized telemetry envelope persisted in the durable outbox."""

    sequence: JsonInt = Field(ge=0)
    instance_id: Identifier
    signal_kind: TelemetrySignalKind
    name: str = Field(min_length=1, max_length=256)
    attributes: dict[str, str | int | float | bool] = Field(default_factory=dict)
    correlation: CorrelationContext
    redacted_keys: list[str] = Field(default_factory=list)
    recorded_at: UtcTimestamp

    @field_validator("attributes")
    @classmethod
    def _check_finite_attributes(
        cls, value: dict[str, str | int | float | bool]
    ) -> dict[str, str | int | float | bool]:
        for key, item in value.items():
            if isinstance(item, float) and not math.isfinite(item):
                msg = f"telemetry attribute {key!r} must be finite"
                raise ValueError(msg)
        return value


class ModelCallRecord(ContractModel):
    """Auditable model-call or disabled-route usage record."""

    call_id: Identifier
    instance_id: Identifier
    run_id: Identifier
    attempt: JsonInt = Field(ge=1)
    model_route: ModelRoute
    prompt_tokens: JsonInt = Field(default=0, ge=0)
    completion_tokens: JsonInt = Field(default=0, ge=0)
    cost_usd: float = Field(default=0.0, ge=0, allow_inf_nan=False)
    outcome: Literal["disabled", "succeeded", "failed", "fallback_blocked"]
    correlation: CorrelationContext
    occurred_at: UtcTimestamp

    @model_validator(mode="after")
    def _check_disabled_usage(self) -> ModelCallRecord:
        if self.model_route.is_disabled and (
            self.prompt_tokens
            or self.completion_tokens
            or self.cost_usd != 0.0
            or self.outcome != "disabled"
        ):
            msg = "disabled model route must record zero tokens, zero cost, disabled"
            raise ValueError(msg)
        return self


class ActionableCondition(StrEnum):
    """Operational/security conditions eligible to page (FR-012-04)."""

    WORKFLOW_BACKLOG = "workflow_backlog"
    EVIDENCE_INGESTION_FAILURE = "evidence_ingestion_failure"
    UNEXPECTED_EGRESS = "unexpected_egress"
    RAILWAY_CONTROL_API_ATTEMPT = "railway_control_api_attempt"
    ROUTE_FALLBACK = "route_fallback"
    CONFIGURATION_MISMATCH = "configuration_mismatch"
    RUNAWAY_SPEND = "runaway_spend"
    STUCK_CANCELLATION = "stuck_cancellation"
    DEAD_LETTER_BACKLOG = "dead_letter_backlog"
    CONNECTOR_CHECKPOINT_STALE = "connector_checkpoint_stale"
    SANDBOX_CAP_SATURATION = "sandbox_cap_saturation"
    DUPLICATE_SIDE_EFFECT = "duplicate_side_effect"
    ORPHAN_RESOURCE_LEAK = "orphan_resource_leak"
    STORAGE_OUTAGE = "storage_outage"


class AlertSeverity(StrEnum):
    """Operational page severity."""

    SEV1 = "SEV1"
    SEV2 = "SEV2"
    SEV3 = "SEV3"


class AlertStatus(StrEnum):
    """Lifecycle status of an operational alert."""

    FIRING = "firing"
    ACKNOWLEDGED = "acknowledged"
    RESOLVED = "resolved"


class OperationalAlert(ContractModel):
    """Actionable operational/security alert linked to a versioned runbook."""

    alert_id: Identifier
    instance_id: Identifier
    condition: ActionableCondition
    dedupe_key: str = Field(min_length=1, max_length=256)
    severity: AlertSeverity
    status: AlertStatus = AlertStatus.FIRING
    runbook_id: str = Field(min_length=1, max_length=128)
    title: str = Field(min_length=1, max_length=256)
    detail: str = Field(min_length=1, max_length=2048)
    metric_value: float = Field(allow_inf_nan=False)
    threshold: float = Field(allow_inf_nan=False)
    correlation: CorrelationContext | None = None
    opened_at: UtcTimestamp
    updated_at: UtcTimestamp
    resolved_at: UtcTimestamp | None = None
    acknowledged_by: str | None = None


class ReviewDecisionRecord(ContractModel):
    """Timestamped independent proposal review decision for latency/rates."""

    decision_id: Identifier
    instance_id: Identifier
    proposal_id: Identifier
    run_id: Identifier
    reviewer: str = Field(min_length=1, max_length=256)
    reviewer_kind: Literal["consultant", "client"]
    decision: Literal["approved", "rejected", "changes_requested"]
    proposed_at: UtcTimestamp
    decided_at: UtcTimestamp
    latency_seconds: float = Field(ge=0, allow_inf_nan=False)
    reason: str = Field(min_length=1, max_length=2048)


class QeWorkItemKind(StrEnum):
    """Ordinary QE outcomes tracked as inspectable work, never pages."""

    PRODUCT_TEST_FAILURE = "product_test_failure"
    TEST_CODE_FAILURE = "test_code_failure"
    REJECTED_PROPOSAL = "rejected_proposal"
    FLAKE_SUSPECTED = "flake_suspected"


class QeWorkItem(ContractModel):
    """Inspectable QE work item created for ordinary product/test outcomes."""

    work_item_id: Identifier
    instance_id: Identifier
    kind: QeWorkItemKind
    run_id: Identifier
    proposal_id: Identifier | None = None
    title: str = Field(min_length=1, max_length=256)
    detail: str = Field(min_length=1, max_length=2048)
    evidence_refs: list[str] = Field(default_factory=list)
    status: Literal["open", "triaged", "closed"] = "open"
    created_at: UtcTimestamp


class RunbookAction(StrEnum):
    """Policy-checked operations executable by PRD-012 runbooks."""

    DISABLE_AUTHORING = "disable_authoring"
    DISABLE_MODEL_ROUTE = "disable_model_route"
    QUARANTINE_SOURCE = "quarantine_source"
    PAUSE_CONNECTOR = "pause_connector"
    REVOKE_EPHEMERAL_CREDENTIALS = "revoke_ephemeral_credentials"
    REVOKE_CONSULTANT_ACCESS = "revoke_consultant_access"
    ROTATE_BROKER_TOKEN = "rotate_broker_token"
    ISOLATE_NODE = "isolate_node"
    DESTROY_SANDBOX = "destroy_sandbox"
    CANCEL_STUCK_RUN = "cancel_stuck_run"
    RECONCILE_ORPHANS = "reconcile_orphans"
    RECONNECT_STORAGE = "reconnect_storage"
    RESUME_TELEMETRY_OUTBOX = "resume_telemetry_outbox"
    REPLAY_DEAD_LETTERS = "replay_dead_letters"
    VERIFY_BACKUP = "verify_backup"
    RESTORE_EVIDENCE = "restore_evidence"
    ROLLBACK_DEPLOYMENT = "rollback_deployment"
    EXPORT_EVIDENCE = "export_evidence"
    REVOKE_INSTANCE_TOKENS = "revoke_instance_tokens"
    VERIFY_DETERMINISTIC_CAPABILITY = "verify_deterministic_capability"
    VERIFY_AUDIT_CHAIN = "verify_audit_chain"
    VERIFY_ZERO_ORPHANS = "verify_zero_orphans"


class RunbookStep(ContractModel):
    """One least-privilege step in a versioned incident runbook."""

    step_id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,63}$")
    action: RunbookAction
    required_role: OpsRole
    description: str = Field(min_length=1, max_length=1024)
    destructive: bool = False
    requires_approval: bool = False
    params: dict[str, Any] = Field(default_factory=dict)


class RecoveryCheck(ContractModel):
    """Post-runbook verification proving containment and recovery."""

    check_id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,63}$")
    action: RunbookAction
    description: str = Field(min_length=1, max_length=1024)
    params: dict[str, Any] = Field(default_factory=dict)


class RunbookDefinition(ContractModel):
    """Versioned, policy-checked incident runbook."""

    runbook_id: str = Field(pattern=r"^RB-012-[a-z0-9-]+$")
    version: SemVer
    title: str = Field(min_length=1, max_length=256)
    summary: str = Field(min_length=1, max_length=2048)
    allowed_roles: list[OpsRole] = Field(min_length=1)
    steps: list[RunbookStep] = Field(min_length=1)
    recovery_checks: list[RecoveryCheck] = Field(min_length=1)
    preserves_deterministic_execution: bool = True

    @property
    def versioned_id(self) -> str:
        """Return ``RB-012-... @vX.Y.Z`` without whitespace."""
        return f"{self.runbook_id}@v{self.version}"


class RunbookStepResult(ContractModel):
    """Outcome of one executed or skipped runbook step."""

    step_id: str
    action: RunbookAction
    outcome: Literal["succeeded", "failed", "skipped"]
    detail: str = Field(max_length=2048)
    evidence_refs: list[str] = Field(default_factory=list)
    audit_sequence: JsonInt = Field(ge=1)
    occurred_at: UtcTimestamp


class RunbookExecution(ContractModel):
    """Immutable-audited execution record for one incident runbook."""

    execution_id: Identifier
    instance_id: Identifier
    runbook_id: str
    runbook_version: SemVer
    incident_id: str = Field(min_length=1, max_length=128)
    operator: str = Field(min_length=1, max_length=256)
    operator_roles: list[OpsRole] = Field(min_length=1)
    approver: str | None = None
    status: Literal["running", "succeeded", "failed", "denied"]
    step_results: list[RunbookStepResult] = Field(default_factory=list)
    recovery_verified: bool = False
    started_at: UtcTimestamp
    finished_at: UtcTimestamp | None = None


class CapacityClass(StrEnum):
    """Isolated sandbox capacity pools (FR-012-06)."""

    CONTROL = "control"
    AUTHORING = "authoring"
    UNIT_API = "unit_api"
    BROWSER = "browser"
    LOAD = "load"
    HIGH_RISK = "high_risk"


class LeaseState(StrEnum):
    """Durable capacity lease or queue state."""

    ACTIVE = "active"
    QUEUED = "queued"
    RELEASED = "released"
    EXPIRED = "expired"


class CapacityLease(ContractModel):
    """Per-instance, per-source, per-class concurrency lease."""

    lease_id: Identifier
    instance_id: Identifier
    source_id: str = Field(min_length=1, max_length=128)
    capacity_class: CapacityClass
    run_id: Identifier
    attempt: JsonInt = Field(ge=1)
    shard_id: str = Field(min_length=1, max_length=128)
    sandbox_id: str | None = None
    state: LeaseState
    queue_position: JsonInt | None = Field(default=None, ge=1)
    warm_reused: bool = False
    allow_warm: bool = False
    ttl_seconds: float = Field(default=3600.0, gt=0, allow_inf_nan=False)
    acquired_at: UtcTimestamp
    expires_at: UtcTimestamp
    released_at: UtcTimestamp | None = None


class NetworkIdentity(ContractModel):
    """Network identity bound to one sandbox VM and runner session."""

    vm_id: str = Field(min_length=1, max_length=128)
    hostname: str = Field(min_length=1, max_length=256)
    ip_address: str = Field(min_length=1, max_length=64)
    session_id: str = Field(min_length=1, max_length=128)
    network_namespace: str = Field(min_length=1, max_length=128)


class ProcessInfo(ContractModel):
    """Running process observed inside a sandbox snapshot."""

    pid: JsonInt = Field(ge=1)
    uid: JsonInt = Field(ge=0)
    command: str = Field(min_length=1, max_length=512)


class SandboxProvenance(ContractModel):
    """Signed provenance for a sanitized toolchain-only checkpoint."""

    image_digest: Sha256Digest
    toolchain_digest: Sha256Digest
    checkpoint_version: SemVer
    sanitized: bool
    created_from_run_id: Identifier | None = None
    attested_by: str = Field(min_length=1, max_length=128)


class SandboxStateSnapshot(ContractModel):
    """Observed state of a candidate warm sandbox before reuse."""

    filesystem_paths: list[str] = Field(default_factory=list)
    processes: list[ProcessInfo] = Field(default_factory=list)
    browser_state_entries: list[str] = Field(default_factory=list)
    credential_refs: list[str] = Field(default_factory=list)
    network_identity: NetworkIdentity
    toolchain_digest: Sha256Digest | None = None


class NetworkResetProof(ContractModel):
    """Proof that per-tenant network identity and connection state were reset."""

    previous_session_id: str = Field(min_length=1)
    new_session_id: str = Field(min_length=1)
    conntrack_flushed: bool
    dns_cache_cleared: bool
    fresh_network_namespace: bool


class WarmPoolEntry(ContractModel):
    """Durable warm-pool entry with reset proof and provenance."""

    entry_id: Identifier
    instance_id: Identifier
    capacity_class: CapacityClass
    state: Literal["ready", "leased", "discarded"]
    snapshot: SandboxStateSnapshot
    provenance: SandboxProvenance
    network_reset: NetworkResetProof | None = None
    discard_reason: str | None = None


class InstanceControls(ContractModel):
    """Durable per-instance kill switches, quarantines, and lifecycle state."""

    instance_id: Identifier
    authoring_disabled: bool = False
    disabled_model_routes: list[str] = Field(default_factory=list)
    quarantined_sources: list[str] = Field(default_factory=list)
    paused_connectors: list[str] = Field(default_factory=list)
    revoked_consultants: list[str] = Field(default_factory=list)
    revoked_tokens: list[str] = Field(default_factory=list)
    isolated_nodes: list[str] = Field(default_factory=list)
    storage_connected: bool = True
    active_deployment_id: str | None = None
    restored_evidence_id: str | None = None
    updated_at: UtcTimestamp


class CostCategory(StrEnum):
    """Engagement cost categories (FR-012-08)."""

    INFRASTRUCTURE = "infrastructure"
    EXECUTION = "execution"
    STORAGE = "storage"
    NETWORK = "network"
    MODEL = "model"
    CONSULTANT_REVIEW = "consultant_review"
    CLIENT_REVIEW = "client_review"


class CostSource(StrEnum):
    """How a cost amount was obtained."""

    OBSERVED = "observed"
    ALLOCATED = "allocated"
    ESTIMATED = "estimated"


class CostRecord(ContractModel):
    """Cost attributed to exactly one ``instance_id`` and ``task_type``."""

    cost_id: Identifier
    instance_id: Identifier
    category: CostCategory
    task_type: str = Field(min_length=1, max_length=64)
    run_id: Identifier | None = None
    attempt: JsonInt | None = Field(default=None, ge=1)
    proposal_id: Identifier | None = None
    repository: str = Field(min_length=1, max_length=256)
    profile: str = Field(min_length=1, max_length=128)
    autonomy_level: str = Field(min_length=1, max_length=32)
    quantity: float = Field(ge=0, allow_inf_nan=False)
    unit: str = Field(min_length=1, max_length=32)
    unit_price_usd: float = Field(ge=0, allow_inf_nan=False)
    amount_usd: float = Field(ge=0, allow_inf_nan=False)
    currency: Literal["USD"] = "USD"
    source: CostSource
    allocation_basis: str | None = Field(default=None, max_length=512)
    invoice_id: Identifier | None = None
    model_route: ModelRoute = Field(default_factory=ModelRoute.disabled)
    occurred_at: UtcTimestamp

    @model_validator(mode="after")
    def _check_cost_consistency(self) -> CostRecord:
        expected = self.quantity * self.unit_price_usd
        if not math.isfinite(expected):
            msg = "quantity * unit_price_usd must be finite"
            raise ValueError(msg)
        expected = round(expected, 6)
        if not math.isclose(self.amount_usd, expected, rel_tol=0.0, abs_tol=1e-4):
            msg = "amount_usd must equal quantity * unit_price_usd"
            raise ValueError(msg)
        if (
            self.category == CostCategory.MODEL
            and self.model_route.is_disabled
            and self.amount_usd != 0.0
        ):
            msg = "disabled model route must carry zero model cost"
            raise ValueError(msg)
        if self.source != CostSource.OBSERVED and not self.allocation_basis:
            msg = "allocated/estimated costs require an explicit allocation_basis"
            raise ValueError(msg)
        return self


class InvoiceRecord(ContractModel):
    """Provider or review invoice reconciled against attributed cost rows."""

    invoice_id: Identifier
    instance_id: Identifier
    provider: str = Field(min_length=1, max_length=128)
    category: CostCategory
    period_start: UtcTimestamp
    period_end: UtcTimestamp
    amount_usd: float = Field(ge=0, allow_inf_nan=False)
    currency: Literal["USD"] = "USD"
    external_ref: str = Field(min_length=1, max_length=256)


class AttributionLabel(StrEnum):
    """Mandatory outcome claim attribution label (FR-012-10)."""

    OBSERVED = "observed"
    PLATFORM_CONTRIBUTED = "platform_contributed"
    ESTIMATED = "estimated"


class BaselineRecord(ContractModel):
    """Pre-platform or comparison baseline retained with every outcome claim."""

    metric: str = Field(min_length=1, max_length=128)
    value: float = Field(allow_inf_nan=False)
    window_start: UtcTimestamp
    window_end: UtcTimestamp
    cohort: str = Field(min_length=1, max_length=256)
    source: str = Field(min_length=1, max_length=256)
    sample_size: JsonInt = Field(ge=1)


class ClientAssumption(ContractModel):
    """Client-owned assumption underpinning a contributed or estimated claim."""

    assumption_id: str = Field(min_length=1, max_length=64)
    description: str = Field(min_length=1, max_length=1024)
    owner: str = Field(min_length=1, max_length=256)
    approved_by: str = Field(min_length=1, max_length=256)
    approved_at: UtcTimestamp


class OutcomeClaim(ContractModel):
    """Labeled delivery/QE outcome claim with baseline, cohort, and confounders."""

    claim_id: Identifier
    instance_id: Identifier
    label: AttributionLabel
    metric: str = Field(min_length=1, max_length=128)
    statement: str = Field(min_length=1, max_length=2048)
    absolute_numerator: float = Field(ge=0, allow_inf_nan=False)
    absolute_denominator: float | None = Field(default=None, ge=0, allow_inf_nan=False)
    baseline: BaselineRecord
    cohort: str = Field(min_length=1, max_length=256)
    confounders: list[str] = Field(default_factory=list)
    client_assumptions: list[ClientAssumption] = Field(default_factory=list)
    contribution_rationale: str | None = Field(default=None, max_length=2048)
    estimation_method: str | None = Field(default=None, max_length=2048)
    evidence_refs: list[str] = Field(min_length=1)
    created_at: UtcTimestamp

    @model_validator(mode="after")
    def _check_attribution_requirements(self) -> OutcomeClaim:
        if self.baseline.metric != self.metric:
            msg = "baseline.metric must match claim metric"
            raise ValueError(msg)
        if self.label == AttributionLabel.PLATFORM_CONTRIBUTED:
            if not self.confounders or not self.client_assumptions:
                msg = "platform_contributed claims require confounders and assumptions"
                raise ValueError(msg)
            if not self.contribution_rationale:
                msg = "platform_contributed claims require contribution_rationale"
                raise ValueError(msg)
        if self.label == AttributionLabel.ESTIMATED and (
            not self.estimation_method
            or not self.client_assumptions
            or not self.confounders
        ):
            msg = (
                "estimated claims require estimation_method, confounders, "
                "and client assumptions"
            )
            raise ValueError(msg)
        lowered = self.statement.lower()
        if ("prevented revenue" in lowered or "caused by the platform" in lowered) and (
            not self.client_assumptions or self.label == AttributionLabel.OBSERVED
        ):
            msg = (
                "prevented-revenue or causal claims require non-observed label "
                "and client-owned assumptions"
            )
            raise ValueError(msg)
        return self


class RatioMetric(ContractModel):
    """Ratio with explicit numerator/denominator and zero-denominator handling."""

    numerator: float = Field(ge=0, allow_inf_nan=False)
    denominator: float = Field(ge=0, allow_inf_nan=False)
    denominator_definition: str = Field(min_length=1, max_length=512)
    value: float | None = Field(default=None, allow_inf_nan=False)
    status: Literal["ok", "insufficient_data"]

    @classmethod
    def compute(
        cls,
        *,
        numerator: float,
        denominator: float,
        denominator_definition: str,
    ) -> RatioMetric:
        """Compute ``numerator / denominator`` or return explicit null status."""
        if not math.isfinite(numerator) or not math.isfinite(denominator):
            msg = "ratio inputs must be finite"
            raise ValueError(msg)
        if denominator <= 0:
            return cls(
                numerator=numerator,
                denominator=denominator,
                denominator_definition=denominator_definition,
                value=None,
                status="insufficient_data",
            )
        return cls(
            numerator=numerator,
            denominator=denominator,
            denominator_definition=denominator_definition,
            value=numerator / denominator,
            status="ok",
        )


def new_ops_id(kind: str, *parts: object) -> str:
    """Derive a deterministic UUID for an ops record."""
    return deterministic_id("ops", kind, *parts)


__all__ = [
    "ActionableCondition",
    "AlertSeverity",
    "AlertStatus",
    "AttributionLabel",
    "BaselineRecord",
    "CapacityClass",
    "CapacityLease",
    "ClientAssumption",
    "CostCategory",
    "CostRecord",
    "CostSource",
    "InstanceControls",
    "InvoiceRecord",
    "LeaseState",
    "ModelCallRecord",
    "NetworkIdentity",
    "NetworkResetProof",
    "OperationalAlert",
    "OpsRole",
    "OutcomeClaim",
    "ProcessInfo",
    "QeWorkItem",
    "QeWorkItemKind",
    "RatioMetric",
    "RecoveryCheck",
    "ReviewDecisionRecord",
    "RunbookAction",
    "RunbookDefinition",
    "RunbookExecution",
    "RunbookStep",
    "RunbookStepResult",
    "SandboxProvenance",
    "SandboxStateSnapshot",
    "TelemetryEnvelope",
    "TelemetrySignalKind",
    "WarmPoolEntry",
    "new_ops_id",
]
