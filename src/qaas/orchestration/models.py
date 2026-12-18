"""Domain models for durable orchestration and side-effect ownership (PRD-003)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any, Literal, Protocol
from uuid import NAMESPACE_URL, uuid5

from pydantic import Field

from qaas.contracts.adapter_spi import AdapterError, IdempotencyIdentity
from qaas.contracts.common import (
    ContractModel,
    ErrorClass,
    Identifier,
    JsonInt,
    RunState,
    Sha256Digest,
    ShardStatus,
    UtcTimestamp,
)


class Clock(Protocol):
    """Injectable clock separating wall time from Temporal workflow timers."""

    def now_iso(self) -> str:
        """Return the current RFC 3339 UTC timestamp."""
        ...

    def monotonic(self) -> float:
        """Return a monotonic reading in fractional seconds."""
        ...


class SystemClock:
    """Production UTC clock backed by the host system."""

    def now_iso(self) -> str:
        """Return the current UTC time formatted as RFC 3339."""
        return to_utc_iso(datetime.now(UTC))

    def monotonic(self) -> float:
        """Return the host monotonic clock in seconds."""
        import time

        return time.monotonic()


def to_utc_iso(value: datetime) -> str:
    """Format a timezone-aware datetime as canonical RFC 3339 UTC."""
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def parse_iso(value: str) -> datetime:
    """Parse an RFC 3339 UTC timestamp into an aware datetime."""
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def shift_iso(value: str, *, seconds: float) -> str:
    """Return ``value`` shifted by ``seconds`` in canonical RFC 3339 UTC."""
    return to_utc_iso(parse_iso(value) + timedelta(seconds=seconds))


def deterministic_id(*parts: object) -> str:
    """Derive a deterministic RFC 4122 UUID from canonical string parts."""
    name = "\x1f".join(str(p) for p in parts)
    return str(uuid5(NAMESPACE_URL, name))


def ephemeral_secret_ref(credential_id: str) -> str:
    """Return the ``env-ref://`` binding name for an ephemeral credential."""
    compact = credential_id.replace("-", "").upper()
    return f"env-ref://QAAS_EPHEMERAL_{compact}"


class SideEffectKind(StrEnum):
    """External effect classes owned by Temporal activities (FR-003-03)."""

    SANDBOX_CREATE = "sandbox_create"
    COMMAND_START = "command_start"
    TEST_EXECUTE = "test_execute"
    ARTIFACT_FINALIZE = "artifact_finalize"
    NOTIFICATION = "notification"
    CREDENTIAL_ISSUE = "credential_issue"
    CREDENTIAL_REVOKE = "credential_revoke"
    SANDBOX_DESTROY = "sandbox_destroy"
    INFERENCE = "inference"
    PROPOSAL_WRITE = "proposal_write"


class EffectOwner(StrEnum):
    """Single durable outer owner for every side effect (INV-004)."""

    TEMPORAL = "temporal"


class IdempotencyStrategy(StrEnum):
    """Idempotency mechanism applied to an external effect."""

    PROVIDER_KEY = "provider_key"
    QUERY_BEFORE_CREATE = "query_before_create"
    CONDITIONAL_WRITE = "conditional_write"
    APPEND_ONLY_DIGEST = "append_only_digest"
    DISABLED_FAIL_CLOSED = "disabled_fail_closed"


class SideEffectState(StrEnum):
    """Durable lifecycle states of a side-effect ledger entry."""

    PENDING = "pending"
    IN_FLIGHT = "in_flight"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    UNKNOWN = "unknown"
    RECONCILED = "reconciled"
    COMPENSATED = "compensated"


class RetryAction(StrEnum):
    """Action selected by the retry taxonomy (FR-003-04)."""

    RETRY = "retry"
    RECONCILE_FIRST = "reconcile_first"
    CLASSIFY_NO_RETRY = "classify_no_retry"
    REPAIR_BOUNDED = "repair_bounded"
    QUARANTINE = "quarantine"
    FAIL_CLOSED = "fail_closed"


class WaitKind(StrEnum):
    """Durable wait kinds that hold no worker thread or sandbox VM."""

    APPROVAL = "approval"
    CAPACITY = "capacity"


class WaitTimeoutAction(StrEnum):
    """Configured path when a durable wait deadline expires."""

    REJECT = "reject"
    DORMANT = "dormant"


class ShardPhase(StrEnum):
    """Lifecycle phase of an execution shard."""

    QUEUED = "queued"
    PROVISIONING = "provisioning"
    RUNNING = "running"
    TERMINATING = "terminating"
    COMPLETED = "completed"
    INCOMPLETE = "incomplete"
    CANCELLED = "cancelled"


class RunSubmissionRecord(ContractModel):
    """Links one caller submission (original or duplicate) to a durable run."""

    submission_id: Identifier
    instance_id: Identifier
    intent_id: Identifier
    idempotency_key: str = Field(min_length=8, max_length=256)
    run_id: Identifier
    submitted_by: str = Field(min_length=1)
    request_sha256: Sha256Digest
    submitted_at: UtcTimestamp
    is_duplicate: bool = False


class RunTransitionRecord(ContractModel):
    """Immutable guarded run-state transition (FR-003-01)."""

    transition_id: Identifier
    instance_id: Identifier
    run_id: Identifier
    sequence: JsonInt = Field(ge=1)
    from_state: RunState
    to_state: RunState
    guard: str = Field(min_length=1)
    actor: str = Field(min_length=1)
    causation_id: str = Field(min_length=1)
    policy_version: str = Field(min_length=1)
    input_digest: Sha256Digest
    occurred_at: UtcTimestamp


class RunRecord(ContractModel):
    """Durable run header and current state-machine position."""

    instance_id: Identifier
    run_id: Identifier
    intent_id: Identifier
    event_id: Identifier | None = None
    idempotency_key: str = Field(min_length=8, max_length=256)
    state: RunState
    policy_version: str = Field(min_length=1)
    input_digest: Sha256Digest
    run_spec: dict[str, Any]
    created_by: str = Field(min_length=1)
    causation_id: str = Field(min_length=1)
    created_at: UtcTimestamp
    updated_at: UtcTimestamp
    version: JsonInt = Field(default=1, ge=1)
    attempt: JsonInt = Field(default=1, ge=1)
    dormant: bool = False
    dormant_reason: str | None = None
    cancel_requested: bool = False
    cancellation_reason: str | None = None
    cancelled_by: str | None = None
    cancel_persisted_at: UtcTimestamp | None = None
    cancel_persisted_monotonic: float | None = None
    cancel_observed_monotonic: float | None = None
    cancel_term_grace_seconds: float | None = Field(
        default=None, ge=0, allow_inf_nan=False
    )


class EffectPolicy(ContractModel):
    """Static ownership and idempotency assignment for one effect kind."""

    kind: SideEffectKind
    owner: EffectOwner = EffectOwner.TEMPORAL
    activity_name: str = Field(min_length=1)
    strategy: IdempotencyStrategy
    enabled_in_m1: bool = True


class SideEffectRecord(ContractModel):
    """Transactional side-effect ownership ledger entry (FR-003-03)."""

    effect_id: Identifier
    instance_id: Identifier
    run_id: Identifier
    kind: SideEffectKind
    owner: EffectOwner
    activity_name: str = Field(min_length=1)
    strategy: IdempotencyStrategy
    identity: IdempotencyIdentity
    request_sha256: Sha256Digest
    state: SideEffectState
    attempt: JsonInt = Field(ge=1)
    previous_effect_id: Identifier | None = None
    provider_handle: str | None = None
    result: dict[str, Any] | None = None
    error: AdapterError | None = None
    lease_expires_at: UtcTimestamp | None = None
    created_at: UtcTimestamp
    updated_at: UtcTimestamp
    reconciled_at: UtcTimestamp | None = None
    reconcile_attempts: JsonInt = Field(default=0, ge=0)
    history: list[SideEffectState] = Field(default_factory=list)


class CampaignBudget(ContractModel):
    """Optional campaign-level ceiling across multiple runs."""

    campaign_id: str = Field(min_length=1)
    max_runs: JsonInt = Field(ge=1)
    max_spend_usd: float = Field(ge=0, strict=True, allow_inf_nan=False)


class BudgetLimits(ContractModel):
    """Hard budget ceilings enforced before each external effect (FR-003-07)."""

    deadline_at: UtcTimestamp
    max_repair_iterations: JsonInt = Field(ge=0)
    max_tokens: JsonInt = Field(ge=0)
    max_model_spend_usd: float = Field(ge=0, strict=True, allow_inf_nan=False)
    max_concurrent_shards: JsonInt = Field(ge=1)
    max_instance_sandboxes: JsonInt = Field(ge=1)
    campaign: CampaignBudget | None = None


class BudgetUsage(ContractModel):
    """Observed and requested consumption evaluated against ``BudgetLimits``."""

    repair_iterations: JsonInt = Field(default=0, ge=0)
    tokens_used: JsonInt = Field(default=0, ge=0)
    model_spend_usd: float = Field(default=0.0, ge=0, strict=True, allow_inf_nan=False)
    active_shards: JsonInt = Field(default=0, ge=0)
    active_instance_sandboxes: JsonInt = Field(default=0, ge=0)
    campaign_runs: JsonInt = Field(default=0, ge=0)
    campaign_spend_usd: float = Field(
        default=0.0, ge=0, strict=True, allow_inf_nan=False
    )
    requested_tokens: JsonInt = Field(default=0, ge=0)
    requested_model_spend_usd: float = Field(
        default=0.0, ge=0, strict=True, allow_inf_nan=False
    )
    requested_concurrency: JsonInt = Field(default=1, ge=1)
    requested_campaign_runs: JsonInt = Field(default=0, ge=0)


class RunExecutionOptions(ContractModel):
    """Server-side playbook/profile execution options resolved outside SPI payload.

    The canonical SPI ``start.payload`` carries only ``intent_id`` and
    ``run_spec``. Approval requirements, shard expansion, and wait policies are
    resolved deterministically from ``RunSpec`` fields and instance-scoped
    server-side profile configuration.
    """

    shard_count: JsonInt | None = Field(default=None, ge=1, le=64)
    max_concurrent_shards: JsonInt | None = Field(default=None, ge=1, le=64)
    require_approval: bool = False
    approval_timeout_seconds: JsonInt = Field(default=300, ge=1)
    capacity_timeout_seconds: JsonInt = Field(default=300, ge=1)
    approval_on_timeout: WaitTimeoutAction = WaitTimeoutAction.REJECT
    capacity_on_timeout: WaitTimeoutAction = WaitTimeoutAction.REJECT
    notify_on_complete: bool = True


class BudgetDecision(ContractModel):
    """Deterministic budget gate result recorded before an external effect."""

    allowed: bool
    reason: str = Field(min_length=1)
    exhausted: list[str] = Field(default_factory=list)
    checked_at: UtcTimestamp


class RetryDecision(ContractModel):
    """Permitted retry path for a classified failure (FR-003-04, FR-003-08)."""

    error_class: ErrorClass
    action: RetryAction
    retryable: bool
    reconcile_first: bool
    consumes_repair_budget: bool
    attempt: JsonInt = Field(ge=1)
    max_attempts: JsonInt = Field(ge=0)
    delay_seconds: float = Field(ge=0, allow_inf_nan=False)
    reason: str = Field(min_length=1)


class ShardState(ContractModel):
    """Durable per-shard state, attempt lineage, and partial evidence refs."""

    shard_id: str = Field(min_length=1)
    instance_id: Identifier
    run_id: Identifier
    attempt: JsonInt = Field(ge=1)
    ordinal: JsonInt = Field(ge=1)
    total: JsonInt = Field(ge=1)
    idempotency_key: str = Field(min_length=8, max_length=256)
    phase: ShardPhase = ShardPhase.QUEUED
    sandbox_vm_id: str | None = None
    command_handle: str | None = None
    credential_id: str | None = None
    evidence_refs: list[str] = Field(default_factory=list)
    classification: ShardStatus | None = None
    failure_signature: str | None = None
    repair_iteration: JsonInt = Field(default=0, ge=0)
    cleanup_stats: dict[str, int] = Field(default_factory=dict)
    provisioned_at: UtcTimestamp | None = None
    updated_at: UtcTimestamp


class CredentialRecord(ContractModel):
    """Short-lived, audience-restricted sandbox credential (INV-009)."""

    credential_id: Identifier
    instance_id: Identifier
    run_id: Identifier
    shard_id: str = Field(min_length=1)
    audience: str = Field(min_length=1)
    secret_ref: str = Field(min_length=1)
    issued_at: UtcTimestamp
    expires_at: UtcTimestamp
    revoked_at: UtcTimestamp | None = None


class WaitRecord(ContractModel):
    """Durable approval or capacity wait metadata (FR-003-05)."""

    wait_id: Identifier
    instance_id: Identifier
    run_id: Identifier
    kind: WaitKind
    opened_at: UtcTimestamp
    deadline_at: UtcTimestamp
    on_timeout: WaitTimeoutAction
    resume_state: RunState
    resolved_at: UtcTimestamp | None = None
    resolution: str | None = None
    decided_by: str | None = None
    resources_released: bool = True


class AuditRecord(ContractModel):
    """Immutable hash-chained audit entry for API and lifecycle actions."""

    audit_id: Identifier
    instance_id: Identifier
    sequence: JsonInt = Field(ge=1)
    actor: str = Field(min_length=1)
    roles: list[str] = Field(default_factory=list)
    action: str = Field(min_length=1)
    target_id: str = Field(min_length=1)
    outcome: Literal["allowed", "denied", "succeeded", "failed"]
    reason: str = Field(min_length=1)
    request_digest: Sha256Digest
    previous_digest: Sha256Digest | None = None
    record_digest: Sha256Digest
    occurred_at: UtcTimestamp


class CancellationSummary(ContractModel):
    """Outcome of authorized cancellation and active-work cleanup (FR-003-06)."""

    instance_id: Identifier
    run_id: Identifier
    cancelled_at: UtcTimestamp
    propagation_ms: float = Field(ge=0, allow_inf_nan=False)
    queued_shards_stopped: JsonInt = Field(ge=0)
    active_shards_terminated: JsonInt = Field(ge=0)
    term_signals: JsonInt = Field(ge=0)
    kill_signals: JsonInt = Field(ge=0)
    vms_destroyed: JsonInt = Field(ge=0)
    credentials_revoked: JsonInt = Field(ge=0)
    partial_evidence_refs: list[str] = Field(default_factory=list)
    incomplete_shards: list[str] = Field(default_factory=list)


class ReconcileReport(ContractModel):
    """Summary of one asynchronous reconciliation sweep (FR-003-09)."""

    instance_id: Identifier
    started_at: UtcTimestamp
    finished_at: UtcTimestamp
    unknown_resolved: JsonInt = Field(ge=0)
    unknown_still_pending: JsonInt = Field(ge=0)
    stuck_runs_recovered: JsonInt = Field(ge=0)
    orphan_sandboxes_destroyed: JsonInt = Field(ge=0)
    orphan_shards_closed: JsonInt = Field(ge=0)
    orphan_credentials_revoked: JsonInt = Field(ge=0)
    orphans_remaining: JsonInt = Field(ge=0)
    max_reconciliation_lag_seconds: float = Field(
        default=0.0, ge=0, allow_inf_nan=False
    )
    details: list[str] = Field(default_factory=list)


__all__ = [
    "AuditRecord",
    "BudgetDecision",
    "BudgetLimits",
    "BudgetUsage",
    "CampaignBudget",
    "CancellationSummary",
    "Clock",
    "CredentialRecord",
    "EffectOwner",
    "EffectPolicy",
    "IdempotencyStrategy",
    "ReconcileReport",
    "RetryAction",
    "RetryDecision",
    "RunExecutionOptions",
    "RunRecord",
    "RunSubmissionRecord",
    "RunTransitionRecord",
    "ShardPhase",
    "ShardState",
    "SideEffectKind",
    "SideEffectRecord",
    "SideEffectState",
    "SystemClock",
    "WaitKind",
    "WaitRecord",
    "WaitTimeoutAction",
    "deterministic_id",
    "ephemeral_secret_ref",
    "parse_iso",
    "shift_iso",
    "to_utc_iso",
]
