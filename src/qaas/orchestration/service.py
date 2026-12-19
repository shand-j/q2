"""``TemporalOrchestrationService`` implementing the PRD-001 Adapter SPI v1."""

from __future__ import annotations

import json
import math
from collections.abc import Mapping, Sequence
from functools import lru_cache
from typing import TYPE_CHECKING, Any, Protocol

from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012
from temporalio.service import RPCError, RPCStatusCode

from qaas.contracts.adapter_spi import (
    AdapterError,
    CancelRequest,
    HealthResult,
    OperationResult,
    ReconcileRequest,
    StartRequest,
    StatusRequest,
    check_adapter_version,
)
from qaas.contracts.canonical import run_spec_sha256
from qaas.contracts.common import CONTRACT_VERSION, ErrorClass, RunState
from qaas.contracts.models import InstanceConfig, RunSpec
from qaas.contracts.validation import REPO_ROOT
from qaas.orchestration.budgets import BudgetEnforcer
from qaas.orchestration.db import OrchestrationStore, assert_instance_owned
from qaas.orchestration.errors import (
    CrossInstanceAccessError,
    IdempotencyConflictError,
    InvalidPayloadError,
    InvalidTransitionError,
)
from qaas.orchestration.ledger import SideEffectLedger
from qaas.orchestration.models import (
    CampaignBudget,
    Clock,
    RunExecutionOptions,
    RunRecord,
    SystemClock,
    deterministic_id,
)
from qaas.orchestration.ports import EffectProvider
from qaas.orchestration.reconcile import TERMINAL_STATES, OrchestrationReconciler
from qaas.orchestration.retry import FailureSignatureGuard, RetryClassifier
from qaas.orchestration.state import RunStateService
from qaas.orchestration.telemetry import OrchestrationTelemetry
from qaas.orchestration.temporal_activities import (
    ActivityDeps,
    OrchestrationActivities,
)
from qaas.orchestration.temporal_workflows import (
    RunWorkflowInput,
    ensure_workflow_started,
)

if TYPE_CHECKING:
    from qaas.evidence.service import EvidenceService
    from qaas.orchestration.evidence_bridge import EvidenceRunRecorder, EvidenceRuntime

_RUNNING_STATES = frozenset(
    {
        RunState.REQUESTED,
        RunState.POLICY_CHECKED,
        RunState.PROVISIONING,
        RunState.AUTHORING,
        RunState.EXECUTING,
        RunState.EVALUATING,
    }
)
_WAITING_STATES = frozenset({RunState.WAITING_APPROVAL, RunState.WAITING_CAPACITY})
_FAILED_STATES = frozenset({RunState.REJECTED, RunState.FAILED, RunState.QUARANTINED})


def workflow_id_for(instance_id: str, run_id: str) -> str:
    """Return the deterministic Temporal workflow ID for a durable run."""
    return f"qaas-run-{instance_id}-{run_id}"


class WorkflowStarter(Protocol):
    """Boundary hiding Temporal client specifics from the SPI service."""

    async def start(self, inp: RunWorkflowInput) -> bool:
        """Start the workflow idempotently; return True if newly started."""
        ...

    async def signal(self, workflow_id: str, name: str, *args: Any) -> None:
        """Deliver a signal to a running workflow."""
        ...

    async def query(self, workflow_id: str, name: str) -> Any:
        """Query a running workflow."""
        ...


class TemporalClientWorkflowStarter:
    """Live Temporal client workflow starter for Railway deployment."""

    def __init__(
        self,
        client: Any,
        *,
        task_queue: str = "qaas-orchestration",
        task_timeout_seconds: float = 5.0,
    ) -> None:
        """Initialize with a connected ``temporalio.client.Client``."""
        self._client = client
        self._task_queue = task_queue
        self._task_timeout_seconds = task_timeout_seconds

    async def start(self, inp: RunWorkflowInput) -> bool:
        """Start ``DeterministicRunWorkflow`` idempotently on the task queue."""
        from datetime import timedelta

        return await ensure_workflow_started(
            self._client,
            workflow_id=workflow_id_for(inp.instance_id, inp.run_id),
            task_queue=self._task_queue,
            inp=inp,
            task_timeout=timedelta(seconds=self._task_timeout_seconds),
        )

    async def signal(self, workflow_id: str, name: str, *args: Any) -> None:
        """Send a signal to the workflow by ID."""
        handle = self._client.get_workflow_handle(workflow_id)
        await handle.signal(name, args=list(args))

    async def query(self, workflow_id: str, name: str) -> Any:
        """Query the workflow by ID."""
        handle = self._client.get_workflow_handle(workflow_id)
        return await handle.query(name)


class LocalWorkflowStarter:
    """Offline workflow starter recording inputs for deterministic local driving."""

    def __init__(self) -> None:
        """Initialize empty started-input and signal logs."""
        self.started: dict[str, RunWorkflowInput] = {}
        self.signals: list[tuple[str, str, tuple[Any, ...]]] = []

    async def start(self, inp: RunWorkflowInput) -> bool:
        """Record the workflow input once per workflow ID."""
        wf_id = workflow_id_for(inp.instance_id, inp.run_id)
        if wf_id in self.started:
            return False
        self.started[wf_id] = inp
        return True

    async def signal(self, workflow_id: str, name: str, *args: Any) -> None:
        """Record a signal delivered to a local run."""
        self.signals.append((workflow_id, name, args))

    async def query(self, workflow_id: str, name: str) -> Any:
        """Return the recorded local input as a snapshot."""
        return self.started.get(workflow_id)


@lru_cache(maxsize=1)
def _start_payload_validator() -> Draft202012Validator:
    resources: list[tuple[str, Resource[dict[str, Any]]]] = []
    for path in sorted((REPO_ROOT / "contracts").rglob("*.json")):
        doc = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(doc, dict) and "$id" in doc and "$schema" in doc:
            resources.append(
                (
                    str(doc["$id"]),
                    Resource.from_contents(doc, default_specification=DRAFT202012),
                )
            )
    wrapper = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://factory.internal/schemas/qaas/adapter-spi/v1/orchestration-start-request.json",
        "$ref": "orchestration-adapter.json#/properties/start",
    }
    resources.append(
        (
            wrapper["$id"],
            Resource.from_contents(wrapper, default_specification=DRAFT202012),
        )
    )
    return Draft202012Validator(wrapper, registry=Registry().with_resources(resources))


def validate_start_request(request: StartRequest) -> None:
    """Enforce ``orchestration-adapter.json`` ``start`` schema strictly.

    ``start.payload`` permits only ``intent_id`` and ``run_spec``
    (``additionalProperties: false``); any additional property is rejected
    before persistence or side effects.
    """
    wire = request.model_dump(mode="json", exclude_unset=True)
    payload = wire["payload"]
    extra = sorted(set(payload) - {"intent_id", "run_spec"})
    if extra or "intent_id" not in payload or "run_spec" not in payload:
        msg = f"start payload violates orchestration-adapter.json (extra={extra})"
        raise InvalidPayloadError(msg)
    errors = sorted(
        _start_payload_validator().iter_errors(wire),
        key=lambda e: list(e.absolute_path),
    )
    if errors:
        path = ".".join(str(p) for p in errors[0].absolute_path)
        msg = f"start schema violation at {path}: {errors[0].message[:256]}"
        raise InvalidPayloadError(msg)


def build_workflow_input(
    run: RunRecord,
    spec: RunSpec,
    options: RunExecutionOptions | None = None,
    *,
    instance_sandbox_cap: int = 64,
    term_grace_seconds: float = 10.0,
    provider: EffectProvider | None = None,
) -> RunWorkflowInput:
    """Construct deterministic workflow input from a durable run and options."""
    opts = options or RunExecutionOptions()
    ceiling = min(spec.resources.resolved_shard_limit, instance_sandbox_cap)
    shard_count = opts.shard_count or ceiling
    max_concurrent = min(opts.max_concurrent_shards or ceiling, ceiling)
    execution_timeout = 1800
    configured_timeout = (
        getattr(provider, "execution_timeout_seconds", None)
        if provider is not None
        else None
    )
    if (
        isinstance(configured_timeout, (int, float))
        and not isinstance(configured_timeout, bool)
        and math.isfinite(configured_timeout)
        and configured_timeout > 0
    ):
        execution_timeout = max(1, math.ceil(configured_timeout))
    return RunWorkflowInput(
        instance_id=run.instance_id,
        run_id=run.run_id,
        causation_id=run.causation_id,
        policy_version=run.policy_version,
        input_digest=run.input_digest,
        attempt=run.attempt,
        shard_count=max(1, shard_count),
        max_concurrent_shards=max(1, max_concurrent),
        require_approval=opts.require_approval,
        approval_timeout_seconds=opts.approval_timeout_seconds,
        capacity_timeout_seconds=opts.capacity_timeout_seconds,
        approval_on_timeout=opts.approval_on_timeout.value,
        capacity_on_timeout=opts.capacity_on_timeout.value,
        notify_on_complete=opts.notify_on_complete,
        term_grace_seconds=term_grace_seconds,
        execution_timeout_seconds=execution_timeout,
    )


class TemporalOrchestrationService:
    """PRD-001 ``OrchestrationAdapter`` SPI backed by Temporal and PostgreSQL."""

    def __init__(
        self,
        *,
        instance_config: InstanceConfig,
        store: OrchestrationStore,
        provider: EffectProvider,
        telemetry: OrchestrationTelemetry | None = None,
        clock: Clock | None = None,
        workflow_starter: WorkflowStarter | None = None,
        campaign: CampaignBudget | None = None,
        profile_options: Mapping[str, RunExecutionOptions] | None = None,
        evidence_recorder: EvidenceRunRecorder | None = None,
    ) -> None:
        """Wire the durable orchestration stack for one engagement instance."""
        self.instance_config = instance_config
        self.instance_id = instance_config.instance_id
        self.store = store
        self.provider = provider
        self.telemetry = telemetry or OrchestrationTelemetry.noop()
        self.clock = clock or SystemClock()
        self.workflow_starter = workflow_starter or LocalWorkflowStarter()
        self.campaign = campaign
        self.evidence_recorder = evidence_recorder
        self.evidence_service: EvidenceService | None = None
        self.evidence_runtime: EvidenceRuntime | None = None
        self.profile_options: dict[str, RunExecutionOptions] = dict(
            profile_options or {}
        )

        self.state = RunStateService(store, telemetry=self.telemetry, clock=self.clock)
        self.ledger = SideEffectLedger(
            store,
            agents_enabled=instance_config.feature_flags.agent_authoring,
            telemetry=self.telemetry,
            clock=self.clock,
        )
        self.budgets = BudgetEnforcer(telemetry=self.telemetry, clock=self.clock)
        self.retry = RetryClassifier()
        self.signatures = FailureSignatureGuard()
        self.reconciler = OrchestrationReconciler(
            store,
            ledger=self.ledger,
            provider=provider,
            state=self.state,
            telemetry=self.telemetry,
            clock=self.clock,
            instance_config=instance_config,
        )
        self.activities = OrchestrationActivities(
            ActivityDeps(
                instance_config=instance_config,
                store=store,
                state=self.state,
                ledger=self.ledger,
                budgets=self.budgets,
                retry=self.retry,
                signatures=self.signatures,
                provider=provider,
                reconciler=self.reconciler,
                telemetry=self.telemetry,
                clock=self.clock,
                evidence_recorder=evidence_recorder,
            )
        )

    def set_evidence_recorder(self, recorder: EvidenceRunRecorder | None) -> None:
        """Attach or clear the optional evidence recorder on activities."""
        self.evidence_recorder = recorder
        self.activities.set_evidence_recorder(recorder)

    @staticmethod
    def _now_result(
        request_identity: Any,
        state: str,
        *,
        provider_handle: str | None,
        accepted_at: str,
        updated_at: str,
        error: AdapterError | None = None,
    ) -> OperationResult:
        return OperationResult(
            contract_version=CONTRACT_VERSION,
            identity=request_identity,
            state=state,  # type: ignore[arg-type]
            provider_handle=provider_handle,
            accepted_at=accepted_at,
            updated_at=updated_at,
            error=error,
        )

    def _resolve_execution_options(self, spec: RunSpec) -> RunExecutionOptions:
        base = (
            self.profile_options.get(spec.execution_profile.profile_id)
            or self.profile_options.get(spec.playbook)
            or RunExecutionOptions()
        )
        shard_count = base.shard_count or (
            1
            if spec.resources.resolved_shard_limit == 1
            else spec.resources.resolved_shard_limit
        )
        ceiling = min(
            spec.resources.resolved_shard_limit,
            self.instance_config.execution_policy.quotas.max_concurrent_sandboxes,
        )
        max_concurrent = min(base.max_concurrent_shards or ceiling, ceiling)
        require_approval = base.require_approval or spec.write_scope.type in (
            "pull_request_only",
            "branch",
            "test_paths",
        )
        return base.model_copy(
            update={
                "shard_count": max(1, shard_count),
                "max_concurrent_shards": max(1, max_concurrent),
                "require_approval": require_approval,
            }
        )

    async def start(
        self,
        request: StartRequest,
        *,
        submitted_by: str = "consultant_launcher",
        causation_id: str | None = None,
    ) -> OperationResult:
        """Idempotently start a deterministic run from a validated RunSpec.

        The payload strictly conforms to ``orchestration-adapter.json`` (only
        ``intent_id`` and ``run_spec``). Execution options are resolved from
        canonical ``RunSpec`` fields and instance-scoped ``profile_options``.
        Duplicate ``(instance_id, intent_id, run_spec.idempotency_key)``
        submissions return the existing ``run_id`` linked to both submissions.
        """
        check_adapter_version(request.contract_version)
        identity = request.identity
        if identity.instance_id != self.instance_id:
            msg = "start request identity crosses instance boundary"
            raise CrossInstanceAccessError(msg)
        validate_start_request(request)
        intent_id = str(request.payload["intent_id"])
        spec = RunSpec.model_validate(request.payload["run_spec"])
        if spec.intent_id != intent_id:
            msg = "payload intent_id does not match run_spec.intent_id"
            raise CrossInstanceAccessError(msg)
        digest = run_spec_sha256(spec)
        if identity.request_sha256 and identity.request_sha256 != digest:
            msg = "identity.request_sha256 does not match canonical RunSpec digest"
            raise IdempotencyConflictError(msg)

        policy_version = (
            spec.policy.policy_version
            if spec.policy is not None
            else self.instance_config.profile_version
        )
        resolved_causation = causation_id or f"spi-start:{spec.event_id or intent_id}"
        run, _submission = await self.state.submit_intent(
            instance_id=self.instance_id,
            intent_id=intent_id,
            run_spec=spec,
            submitted_by=submitted_by,
            causation_id=resolved_causation,
            policy_version=policy_version,
            attempt=identity.attempt,
        )

        if run.state == RunState.REQUESTED and not run.cancel_requested:
            inp = build_workflow_input(
                run,
                spec,
                self._resolve_execution_options(spec),
                instance_sandbox_cap=self.instance_config.execution_policy.quotas.max_concurrent_sandboxes,
                term_grace_seconds=float(
                    self.instance_config.execution_policy.cancellation.term_grace_seconds
                ),
                provider=self.provider,
            )
            await self.workflow_starter.start(inp)

        return self._now_result(
            identity,
            "cancelled" if run.cancel_requested else "accepted",
            provider_handle=workflow_id_for(self.instance_id, run.run_id),
            accepted_at=run.created_at,
            updated_at=self.clock.now_iso(),
        )

    async def status(self, request: StatusRequest) -> OperationResult:
        """Return durable run status by original ``IdempotencyIdentity``."""
        check_adapter_version(request.contract_version)
        if request.identity.instance_id != self.instance_id:
            msg = "status request identity crosses instance boundary"
            raise CrossInstanceAccessError(msg)
        run = await self.store.get_run(self.instance_id, request.identity.run_id)
        now = self.clock.now_iso()
        if run is None:
            return self._now_result(
                request.identity,
                "unknown",
                provider_handle=request.provider_handle,
                accepted_at=now,
                updated_at=now,
                error=AdapterError(
                    error_class=ErrorClass.INFRASTRUCTURE_FAILURE,
                    code="run_not_found",
                    message="no run recorded for original identity",
                    retryable=False,
                    outcome_unknown=False,
                ),
            )
        if run.state in _RUNNING_STATES:
            spi_state = "running"
        elif run.state in _WAITING_STATES:
            spi_state = "waiting"
        elif run.state == RunState.PROPOSED:
            spi_state = "succeeded"
        elif run.state == RunState.CANCELLED:
            spi_state = "cancelled"
        else:
            spi_state = "failed"
        return self._now_result(
            request.identity,
            spi_state,
            provider_handle=workflow_id_for(self.instance_id, run.run_id),
            accepted_at=run.created_at,
            updated_at=run.updated_at,
        )

    async def cancel(
        self,
        request: CancelRequest,
        *,
        requested_by: str = "authenticated_caller",
        roles: Sequence[str] = ("consultant_launcher",),
    ) -> OperationResult:
        """Persist cancellation first, then terminate active work idempotently."""
        check_adapter_version(request.contract_version)
        if request.identity.instance_id != self.instance_id:
            msg = "cancel request identity crosses instance boundary"
            raise CrossInstanceAccessError(msg)
        run = await assert_instance_owned(
            self.store, self.instance_id, request.identity.run_id
        )
        if run.state == RunState.CANCELLED and run.cancel_requested:
            await self.activities.cancel_run_work(
                run.run_id, request.reason, float(request.term_grace_seconds)
            )
            return self._now_result(
                request.identity,
                "cancelled",
                provider_handle=workflow_id_for(self.instance_id, run.run_id),
                accepted_at=run.created_at,
                updated_at=self.clock.now_iso(),
            )

        was_dormant = run.dormant
        updated = await self.state.request_cancel(
            instance_id=self.instance_id,
            run_id=run.run_id,
            requested_by=requested_by,
            reason=request.reason,
            causation_id=f"cancel:{request.identity.idempotency_key}",
            policy_version=run.policy_version,
            term_grace_seconds=float(request.term_grace_seconds),
        )
        if isinstance(self.workflow_starter, LocalWorkflowStarter) or was_dormant:
            await self.activities.cancel_run_work(
                run.run_id, request.reason, float(request.term_grace_seconds)
            )
        else:
            try:
                await self.workflow_starter.signal(
                    workflow_id_for(self.instance_id, run.run_id),
                    "cancel",
                    request.reason,
                    float(request.term_grace_seconds),
                )
            except RPCError as exc:
                if exc.status != RPCStatusCode.NOT_FOUND and (
                    "completed workflow" not in str(exc).lower()
                    and "notfound" not in str(exc).lower()
                ):
                    raise
                await self.activities.cancel_run_work(
                    run.run_id, request.reason, float(request.term_grace_seconds)
                )
        await self.store.append_audit(
            instance_id=self.instance_id,
            actor=requested_by,
            roles=roles,
            action="run.cancel",
            target_id=run.run_id,
            outcome="succeeded",
            reason=request.reason,
            request_digest=run.input_digest,
            occurred_at=self.clock.now_iso(),
        )
        return self._now_result(
            request.identity,
            "cancelled",
            provider_handle=workflow_id_for(self.instance_id, run.run_id),
            accepted_at=updated.created_at,
            updated_at=self.clock.now_iso(),
        )

    async def approve(
        self,
        *,
        run_id: str,
        approver: str,
        approved: bool = True,
        reason: str = "approved",
        roles: Sequence[str] = ("human_reviewer",),
    ) -> RunRecord:
        """Signal an approval/rejection decision to a run in WAITING_APPROVAL."""
        run = await assert_instance_owned(self.store, self.instance_id, run_id)
        if run.state != RunState.WAITING_APPROVAL or run.dormant:
            msg = f"run {run_id} is not waiting for approval (state={run.state})"
            raise InvalidTransitionError(msg)
        if isinstance(self.workflow_starter, LocalWorkflowStarter):
            await self.activities.resolve_wait(
                run_id,
                "approval",
                "approved" if approved else "rejected",
                approver,
                False,
            )
        else:
            if approved:
                await self.workflow_starter.signal(
                    workflow_id_for(self.instance_id, run_id), "approve", approver
                )
            else:
                await self.workflow_starter.signal(
                    workflow_id_for(self.instance_id, run_id),
                    "reject",
                    approver,
                    reason,
                )
        await self.store.append_audit(
            instance_id=self.instance_id,
            actor=approver,
            roles=roles,
            action="run.approve" if approved else "run.reject",
            target_id=run_id,
            outcome="succeeded",
            reason=reason,
            request_digest=run.input_digest,
            occurred_at=self.clock.now_iso(),
        )
        return await assert_instance_owned(self.store, self.instance_id, run_id)

    async def replay(
        self,
        *,
        run_id: str,
        caller: str,
        causation_id: str,
        roles: Sequence[str] = ("consultant_launcher",),
    ) -> RunRecord:
        """Resume a dormant run in a new attempt; reject terminal-state runs.

        ``run-state-machine.json`` defines ``terminal_outbound_transitions: []``,
        so terminal runs (including ``FAILED``) are immutable and must be
        superseded by a new linked ``run_id`` rather than replayed in place.
        """
        run = await assert_instance_owned(self.store, self.instance_id, run_id)
        if run.cancel_requested or run.state in TERMINAL_STATES:
            msg = (
                f"terminal run in state {run.state.value} cannot be replayed; "
                "submit a new linked run_id"
            )
            raise InvalidTransitionError(msg, code="terminal_run_replay_forbidden")
        if not run.dormant or run.state not in (
            RunState.WAITING_CAPACITY,
            RunState.WAITING_APPROVAL,
        ):
            msg = f"run in state {run.state} is not eligible for replay"
            raise InvalidTransitionError(msg, code="run_not_replayable")

        spec = RunSpec.model_validate(run.run_spec)
        options = self._resolve_execution_options(spec)
        next_attempt = run.attempt + 1
        updated = run.model_copy(
            update={
                "dormant": False,
                "dormant_reason": None,
                "attempt": next_attempt,
            }
        )
        await self.store.save_run(updated, expected_version=run.version)
        if run.state == RunState.WAITING_CAPACITY:
            await self.activities.resolve_wait(
                run_id, "capacity", "granted", caller, False
            )
            options = options.model_copy(update={"require_approval": False})
        inp = build_workflow_input(
            updated,
            spec,
            options,
            instance_sandbox_cap=self.instance_config.execution_policy.quotas.max_concurrent_sandboxes,
            term_grace_seconds=float(
                self.instance_config.execution_policy.cancellation.term_grace_seconds
            ),
            provider=self.provider,
        )
        inp.causation_id = causation_id
        await self.workflow_starter.start(inp)
        await self.store.append_audit(
            instance_id=self.instance_id,
            actor=caller,
            roles=roles,
            action="run.replay",
            target_id=run_id,
            outcome="succeeded",
            reason=f"{causation_id} (attempt={next_attempt})",
            request_digest=run.input_digest,
            occurred_at=self.clock.now_iso(),
        )
        return await assert_instance_owned(self.store, self.instance_id, run_id)

    async def reconcile(self, request: ReconcileRequest) -> OperationResult:
        """Reconcile unknown outcomes by original idempotency identity."""
        check_adapter_version(request.contract_version)
        if request.identity.instance_id != self.instance_id:
            msg = "reconcile identity crosses instance boundary"
            raise CrossInstanceAccessError(msg)
        effects = await self.ledger.list_effects(
            self.instance_id, request.identity.run_id
        )
        matching = [e for e in effects if e.identity == request.identity]
        if request.provider_handle:
            matching = [
                e for e in effects if e.provider_handle == request.provider_handle
            ] or matching
        now = self.clock.now_iso()
        if not matching:
            await self.reconciler.reconcile_run(
                instance_id=self.instance_id, run_id=request.identity.run_id
            )
            return self._now_result(
                request.identity,
                "unknown",
                provider_handle=request.provider_handle,
                accepted_at=now,
                updated_at=now,
                error=AdapterError(
                    error_class=ErrorClass.INFRASTRUCTURE_FAILURE,
                    code="operation_not_found",
                    message="no side effect recorded for original identity",
                    retryable=False,
                    outcome_unknown=True,
                ),
            )
        resolved_states: list[str] = []
        handle = request.provider_handle
        for effect in matching:
            resolved = await self.reconciler.reconcile_effect(
                instance_id=self.instance_id,
                effect_id=effect.effect_id,
                reason=request.reason,
            )
            handle = resolved.provider_handle or handle
            resolved_states.append(
                "succeeded"
                if resolved.state.value in ("succeeded", "reconciled")
                and (resolved.result or {}).get("reconcile_applied", True)
                else "unknown"
            )
        return self._now_result(
            request.identity,
            resolved_states[0],
            provider_handle=handle,
            accepted_at=matching[0].created_at,
            updated_at=now,
        )

    async def health(self, contract_version: str = CONTRACT_VERSION) -> HealthResult:
        """Check store/provider readiness and M0/M1 fail-closed posture."""
        check_adapter_version(contract_version)
        await self.store.list_runs(self.instance_id, non_terminal_only=True)
        healthy = not self.instance_config.feature_flags.agent_authoring
        return HealthResult(
            contract_version=contract_version,
            healthy=healthy,
            checked_at=self.clock.now_iso(),
            capabilities=[
                "start",
                "status",
                "cancel",
                "reconcile",
                "health",
                "approve",
                "replay",
                "durable_waits",
                "side_effect_ledger",
                "ttl_reconciler",
            ],
            error=(
                None
                if healthy
                else AdapterError(
                    error_class=ErrorClass.SECURITY_SIGNAL,
                    code="agent_authoring_enabled",
                    message="agent_authoring must be false in M0/M1",
                    retryable=False,
                    outcome_unknown=False,
                )
            ),
        )

    def deterministic_submission_id(self, run_id: str, ordinal: int) -> str:
        """Derive a deterministic submission identifier for offline callers."""
        return deterministic_id("submission", self.instance_id, run_id, str(ordinal))


__all__ = [
    "LocalWorkflowStarter",
    "TemporalClientWorkflowStarter",
    "TemporalOrchestrationService",
    "WorkflowStarter",
    "build_workflow_input",
    "validate_start_request",
    "workflow_id_for",
]
