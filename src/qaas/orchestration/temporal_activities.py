"""Policy-checked Temporal activities backed by the ledger (FR-003-03..08)."""

from __future__ import annotations

import asyncio
import logging
from collections import Counter
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, NoReturn

from temporalio import activity
from temporalio.exceptions import ApplicationError
from temporalio.exceptions import CancelledError as TemporalCancelledError

from qaas.contracts.adapter_spi import AdapterError, IdempotencyIdentity
from qaas.contracts.canonical import canonical_sha256
from qaas.contracts.common import ErrorClass, RunState, ShardStatus
from qaas.contracts.models import InstanceConfig, RunSpec
from qaas.contracts.state_machine import default_state_machine
from qaas.evidence.errors import EvidenceError
from qaas.orchestration.budgets import BudgetEnforcer
from qaas.orchestration.db import OrchestrationStore
from qaas.orchestration.errors import (
    BudgetExceededError,
    FailClosedError,
    OrchestrationError,
    ProfileResolutionError,
    RepeatedFailureSignatureError,
    UnknownOutcomeError,
)
from qaas.orchestration.evidence_bridge import EvidenceBridgeError
from qaas.orchestration.ledger import SideEffectLedger
from qaas.orchestration.models import (
    BudgetUsage,
    Clock,
    CredentialRecord,
    RunRecord,
    ShardPhase,
    ShardState,
    SideEffectKind,
    SideEffectRecord,
    SideEffectState,
    WaitKind,
    WaitRecord,
    WaitTimeoutAction,
    deterministic_id,
    ephemeral_secret_ref,
    shift_iso,
)
from qaas.orchestration.ports import EffectOutcome, EffectProvider
from qaas.orchestration.reconcile import (
    TERMINAL_STATES,
    OrchestrationReconciler,
    is_genuine_pass_result,
    ledger_destroy,
    ledger_revoke,
    terminate_and_cleanup_shard,
)
from qaas.orchestration.retry import FailureSignatureGuard, RetryClassifier
from qaas.orchestration.sharding import shard_identity_parts
from qaas.orchestration.state import RunStateService
from qaas.orchestration.telemetry import OrchestrationTelemetry

if TYPE_CHECKING:
    from qaas.orchestration.evidence_bridge import EvidenceRunRecorder

logger = logging.getLogger("qaas.orchestration.activities")

_POLICY_VERSION = "1.1.0"
_IN_FLIGHT_RECONCILE_BUDGET_SECONDS = 30.0
_CLOSED_SHARD_PHASES = (
    ShardPhase.COMPLETED,
    ShardPhase.INCOMPLETE,
    ShardPhase.CANCELLED,
)
_ACTIVE_SHARD_PHASES = (
    ShardPhase.QUEUED,
    ShardPhase.PROVISIONING,
    ShardPhase.RUNNING,
    ShardPhase.TERMINATING,
)


def _is_worker_shutdown_cancel() -> bool:
    """Return True when activity cancellation stems from worker shutdown."""
    if not activity.in_activity():
        return False
    details = activity.cancellation_details()
    if details is not None:
        if getattr(details, "worker_shutdown", False):
            return True
        if (
            getattr(details, "cancel_requested", False)
            or getattr(details, "timed_out", False)
            or getattr(details, "not_found", False)
        ):
            return False
    return bool(activity.is_worker_shutdown())


@dataclass
class ActivityDeps:
    """Dependencies injected into the Temporal activity worker."""

    instance_config: InstanceConfig
    store: OrchestrationStore
    state: RunStateService
    ledger: SideEffectLedger
    budgets: BudgetEnforcer
    retry: RetryClassifier
    signatures: FailureSignatureGuard
    provider: EffectProvider
    reconciler: OrchestrationReconciler
    telemetry: OrchestrationTelemetry
    clock: Clock
    evidence_recorder: EvidenceRunRecorder | None = None
    halted_run_ids: set[str] = field(default_factory=set)


def _heartbeat(*details: Any) -> None:
    if activity.in_activity():
        activity.heartbeat(*details)


def _non_retryable(exc: OrchestrationError) -> ApplicationError:
    return ApplicationError(str(exc), type=exc.code, non_retryable=True)


class OrchestrationActivities:
    """Temporal activity implementations; no test commands run in workers."""

    def __init__(self, deps: ActivityDeps) -> None:
        """Bind activities to the instance-scoped orchestration dependencies."""
        self._deps = deps

    def set_evidence_recorder(self, recorder: EvidenceRunRecorder | None) -> None:
        """Attach or clear the optional evidence run recorder collaborator."""
        self._deps.evidence_recorder = recorder

    @property
    def instance_id(self) -> str:
        """Return the engagement instance this worker serves."""
        return self._deps.instance_config.instance_id

    async def _load_run(self, run_id: str) -> RunRecord:
        run = await self._deps.store.get_run(self.instance_id, run_id)
        if run is None:
            msg = f"unknown run {run_id}"
            raise ApplicationError(msg, type="run_not_found", non_retryable=True)
        return run

    def _check_cancelled(self, run: RunRecord) -> None:
        if run.cancel_requested or run.state == RunState.CANCELLED:
            raise ApplicationError(
                "run cancelled; no new external effects permitted",
                type="cancelled",
                non_retryable=True,
            )
        if run.dormant:
            raise ApplicationError(
                "run dormant; awaiting explicit replay",
                type="run_dormant",
                non_retryable=True,
            )
        if run.state in TERMINAL_STATES:
            raise ApplicationError(
                f"run is terminal ({run.state.value}); no new effects permitted",
                type="run_terminal",
                non_retryable=True,
            )

    async def _active_sandbox_count(
        self, *, exclude_shard_id: str | None = None
    ) -> int:
        active = await self._deps.provider.list_active_resources(
            instance_id=self.instance_id
        )
        if exclude_shard_id is None:
            return len(active.sandbox_vm_ids)
        count = 0
        for vm_id in active.sandbox_vm_ids:
            shard = await self._find_shard_by_vm(vm_id)
            if shard is None or shard.shard_id != exclude_shard_id:
                count += 1
        return count

    async def _find_shard_by_vm(self, vm_id: str) -> ShardState | None:
        for shard in await self._deps.store.list_shards(self.instance_id):
            if shard.sandbox_vm_id == vm_id:
                return shard
        return None

    async def _active_shard_count(
        self, run_id: str, *, exclude_shard_id: str | None = None
    ) -> int:
        shards = await self._deps.store.list_shards(self.instance_id, run_id)
        return sum(
            1
            for s in shards
            if s.phase in (ShardPhase.PROVISIONING, ShardPhase.RUNNING)
            and s.shard_id != exclude_shard_id
        )

    def _dispatch_error(
        self,
        outcome: EffectOutcome,
        *,
        attempt: int,
        identity: IdempotencyIdentity,
    ) -> ApplicationError:
        error = outcome.error or AdapterError(
            error_class=ErrorClass.UNKNOWN,
            code="provider_error",
            message="provider returned an unclassified failure",
            retryable=False,
            outcome_unknown=True,
        )
        decision = self._deps.retry.classify(
            error_class=error.error_class,
            attempt=attempt,
            effect_dispatched=error.outcome_unknown,
            agents_enabled=False,
            identity=identity,
        )
        retryable = decision.retryable and (
            error.retryable or error.error_class != ErrorClass.INFRASTRUCTURE_FAILURE
        )
        if retryable:
            self._deps.telemetry.record_retry(
                instance_id=self.instance_id,
                run_id=identity.run_id,
                attempt=attempt,
                error_class=error.error_class.value,
                retry_reason=decision.reason,
            )
        return ApplicationError(
            error.message,
            type=error.error_class.value,
            non_retryable=not retryable,
        )

    async def _run_effect(
        self,
        *,
        run: RunRecord,
        kind: SideEffectKind,
        identity: IdempotencyIdentity,
        request_digest: str,
        previous_effect_id: str | None = None,
        call: Any,
        raise_on_failure: bool = True,
        activity_attempt: int = 1,
    ) -> tuple[SideEffectRecord, EffectOutcome | None]:
        """Reserve in ledger, dispatch once if needed, and record outcome."""
        _heartbeat({"phase": "begin", "kind": kind.value, "run_id": run.run_id})
        try:
            record, dispatch = await self._deps.ledger.begin(
                instance_id=self.instance_id,
                run_id=run.run_id,
                kind=kind,
                identity=identity,
                request_sha256=request_digest,
                previous_effect_id=previous_effect_id,
            )
        except UnknownOutcomeError as exc:
            raise _non_retryable(exc) from exc
        except (FailClosedError, BudgetExceededError) as exc:
            raise _non_retryable(exc) from exc
        except OrchestrationError as exc:
            if exc.code == "effect_attempt_failed":
                existing = await self._deps.store.get_effect_by_identity(
                    self.instance_id, identity, kind
                )
                if existing is not None:
                    failure = EffectOutcome(
                        state="failed",
                        provider_handle=existing.provider_handle,
                        result=existing.result or {},
                        error=existing.error,
                    )
                    if not raise_on_failure:
                        return existing, failure
                    raise self._dispatch_error(
                        failure, attempt=activity_attempt, identity=identity
                    ) from exc
            raise

        if not dispatch and record.state == SideEffectState.IN_FLIGHT:
            loop = asyncio.get_running_loop()
            deadline = loop.time() + _IN_FLIGHT_RECONCILE_BUDGET_SECONDS
            while True:
                reconciled = await self._deps.reconciler.reconcile_effect(
                    instance_id=self.instance_id,
                    effect_id=record.effect_id,
                    reason="activity_reentry_after_worker_restart",
                    force=True,
                )
                if (
                    reconciled.state == SideEffectState.RECONCILED
                    and (reconciled.result or {}).get("reconcile_applied") is not False
                ):
                    return reconciled, EffectOutcome(
                        state="succeeded",
                        provider_handle=reconciled.provider_handle,
                        result=reconciled.result or {},
                    )
                if (
                    reconciled.state == SideEffectState.RECONCILED
                    and (reconciled.result or {}).get("reconcile_applied") is False
                ):
                    # Provider positively confirmed the original request was NOT
                    # applied; ledger.begin may now safely dispatch this identity.
                    record, dispatch = await self._deps.ledger.begin(
                        instance_id=self.instance_id,
                        run_id=run.run_id,
                        kind=kind,
                        identity=identity,
                        request_sha256=request_digest,
                        previous_effect_id=reconciled.effect_id,
                    )
                    if dispatch:
                        break
                elif reconciled.state == SideEffectState.FAILED:
                    reconcile_failure = EffectOutcome(
                        state="failed",
                        provider_handle=reconciled.provider_handle,
                        result=reconciled.result or {},
                        error=reconciled.error,
                    )
                    if not raise_on_failure:
                        return reconciled, reconcile_failure
                    raise self._dispatch_error(
                        reconcile_failure,
                        attempt=activity_attempt,
                        identity=identity,
                    )
                if await self._is_run_cancelled(run.run_id):
                    raise ApplicationError(
                        "run cancelled", type="cancelled", non_retryable=True
                    )
                if loop.time() >= deadline:
                    raise ApplicationError(
                        "effect in flight; retry after reconciliation window",
                        type=ErrorClass.INFRASTRUCTURE_FAILURE.value,
                        non_retryable=False,
                    )
                _heartbeat(
                    {
                        "phase": "reconcile_in_flight",
                        "kind": kind.value,
                        "run_id": run.run_id,
                    }
                )
                await asyncio.sleep(min(0.5, max(0.05, deadline - loop.time())))

        if not dispatch:
            if (
                record.state == SideEffectState.RECONCILED
                and (record.result or {}).get("reconcile_applied") is False
            ):
                record, dispatch = await self._deps.ledger.begin(
                    instance_id=self.instance_id,
                    run_id=run.run_id,
                    kind=kind,
                    identity=identity,
                    request_sha256=request_digest,
                    previous_effect_id=record.effect_id,
                )
            else:
                return record, None

        try:
            outcome: EffectOutcome = await call()
        except (asyncio.CancelledError, TemporalCancelledError, ApplicationError):
            raise
        except Exception as exc:
            call_error = AdapterError(
                error_class=ErrorClass.INFRASTRUCTURE_FAILURE,
                code="effect_call_exception",
                message=f"provider call raised {type(exc).__name__}",
                retryable=True,
                outcome_unknown=False,
            )
            saved_failure = await self._deps.ledger.fail(
                instance_id=self.instance_id,
                effect_id=record.effect_id,
                error=call_error,
            )
            if not raise_on_failure:
                return saved_failure, EffectOutcome(state="failed", error=call_error)
            # Record deliberate retryable ledger state, then preserve the original
            # exception type for callers while Temporal retries and re-invokes.
            raise
        if outcome.state == "succeeded":
            saved = await self._deps.ledger.succeed(
                instance_id=self.instance_id,
                effect_id=record.effect_id,
                provider_handle=outcome.provider_handle,
                result=outcome.result,
            )
            return saved, outcome
        if outcome.state == "unknown":
            error = outcome.error or AdapterError(
                error_class=ErrorClass.UNKNOWN,
                code="provider_timeout",
                message="provider timed out after possible application",
                retryable=False,
                outcome_unknown=True,
            )
            await self._deps.ledger.mark_unknown(
                instance_id=self.instance_id,
                effect_id=record.effect_id,
                error=error,
            )
            raise ApplicationError(
                error.message, type=ErrorClass.UNKNOWN.value, non_retryable=True
            )
        if outcome.error is not None:
            await self._deps.ledger.fail(
                instance_id=self.instance_id,
                effect_id=record.effect_id,
                error=outcome.error,
            )
        if not raise_on_failure:
            return record, outcome
        raise self._dispatch_error(outcome, attempt=activity_attempt, identity=identity)

    @activity.defn(name="orchestration.policy_check")
    async def policy_check(self, run_id: str) -> str:
        """Validate deterministic M0/M1 policy and transition REQUESTED."""
        run = await self._load_run(run_id)
        if run.state != RunState.REQUESTED:
            return run.state.value

        spec = RunSpec.model_validate(run.run_spec)
        cfg = self._deps.instance_config
        denial: str | None = None
        if cfg.feature_flags.agent_authoring or spec.authoring_profile is not None:
            denial = "agent authoring is disabled in M0/M1"
        elif not cfg.feature_flags.deterministic_execution:
            denial = "deterministic_execution flag is disabled"
        elif spec.resources.resolved_model_budget_usd > 0 and not (
            cfg.inference_profile.enabled
        ):
            denial = "model budget requested while inference is disabled"
        else:
            policy_ids = {p.policy_id for p in cfg.network_policy.egress_policies}
            if spec.environment.resolved_egress_policy_ref not in policy_ids:
                denial = "unknown egress policy reference"

        if denial is not None:
            await self._deps.state.transition(
                instance_id=self.instance_id,
                run_id=run_id,
                to_state=RunState.REJECTED,
                actor="policy_service",
                causation_id=f"{run.causation_id}:policy_denied",
                policy_version=run.policy_version,
            )
            await self._deps.store.append_audit(
                instance_id=self.instance_id,
                actor="policy_service",
                roles=["policy_service"],
                action="run.start_deterministic",
                target_id=run_id,
                outcome="denied",
                reason=denial,
                request_digest=run.input_digest,
                occurred_at=self._deps.clock.now_iso(),
            )
            return RunState.REJECTED.value

        record = await self._deps.state.transition(
            instance_id=self.instance_id,
            run_id=run_id,
            to_state=RunState.POLICY_CHECKED,
            actor="policy_service",
            causation_id=f"{run.causation_id}:policy_admitted",
            policy_version=run.policy_version,
        )
        return record.to_state.value

    @activity.defn(name="orchestration.check_capacity")
    async def check_capacity(self, run_id: str, attempt: int) -> str:
        """Return ``granted``, ``wait`` (capacity only), or ``failed``."""
        run = await self._load_run(run_id)
        if run.cancel_requested:
            return "failed"
        if run.state == RunState.PROVISIONING:
            return "granted"
        if run.state == RunState.WAITING_CAPACITY:
            return "wait"
        if run.state != RunState.POLICY_CHECKED:
            return "failed"

        spec = RunSpec.model_validate(run.run_spec)
        limits = self._deps.budgets.limits_for_run(
            run_spec=spec,
            instance_config=self._deps.instance_config,
            started_at=run.created_at,
        )
        usage = BudgetUsage(
            active_instance_sandboxes=await self._active_sandbox_count(),
            active_shards=await self._active_shard_count(run_id),
            requested_concurrency=1,
        )
        decision = self._deps.budgets.check(
            instance_id=self.instance_id,
            run_id=run_id,
            limits=limits,
            usage=usage,
            kind=SideEffectKind.SANDBOX_CREATE,
        )
        if decision.allowed:
            await self._deps.state.transition(
                instance_id=self.instance_id,
                run_id=run_id,
                to_state=RunState.PROVISIONING,
                actor="temporal",
                causation_id=f"{run.causation_id}:capacity_available:{attempt}",
                policy_version=run.policy_version,
            )
            return "granted"
        if (
            any(
                dim in decision.exhausted
                for dim in ("concurrency", "instance_sandbox_concurrency")
            )
            and "deadline" not in decision.exhausted
        ):
            await self._deps.state.transition(
                instance_id=self.instance_id,
                run_id=run_id,
                to_state=RunState.WAITING_CAPACITY,
                actor="temporal",
                causation_id=f"{run.causation_id}:capacity_exhausted:{attempt}",
                policy_version=run.policy_version,
            )
            return "wait"
        await self._deps.state.transition(
            instance_id=self.instance_id,
            run_id=run_id,
            to_state=RunState.FAILED,
            actor="temporal",
            causation_id=f"{run.causation_id}:policy_prerequisite_failed:{attempt}",
            policy_version=run.policy_version,
        )
        return "failed"

    @activity.defn(name="orchestration.open_wait")
    async def open_wait(
        self,
        run_id: str,
        kind: str,
        timeout_seconds: int,
        on_timeout: str,
        resume_state: str,
    ) -> str:
        """Open a durable approval/capacity wait holding zero VM resources."""
        run = await self._load_run(run_id)
        wait_kind = WaitKind(kind)
        now = self._deps.clock.now_iso()

        if (
            wait_kind == WaitKind.APPROVAL
            and run.state
            in (RunState.PROVISIONING, RunState.AUTHORING, RunState.EVALUATING)
            and not run.cancel_requested
        ):
            wait_actor = (
                "acceptance_service" if run.state == RunState.EVALUATING else "temporal"
            )
            await self._deps.state.transition(
                instance_id=self.instance_id,
                run_id=run_id,
                to_state=RunState.WAITING_APPROVAL,
                actor=wait_actor,
                causation_id=f"{run.causation_id}:approval_required:{run.version}",
                policy_version=run.policy_version,
            )

        # Release any pre-wait sandbox allocation so waits never hold VMs.
        for shard in await self._deps.store.list_shards(self.instance_id, run_id):
            if shard.sandbox_vm_id or shard.credential_id:
                await terminate_and_cleanup_shard(
                    store=self._deps.store,
                    ledger=self._deps.ledger,
                    provider=self._deps.provider,
                    instance_id=self.instance_id,
                    run_id=run_id,
                    attempt=shard.attempt,
                    shard_id=shard.shard_id,
                    reason="release_resources_for_durable_wait",
                    term_grace_seconds=0,
                    cancelled=False,
                    now=now,
                )

        wait_id = deterministic_id(
            "wait", self.instance_id, run_id, kind, str(run.version)
        )
        wait = WaitRecord(
            wait_id=wait_id,
            instance_id=self.instance_id,
            run_id=run_id,
            kind=wait_kind,
            opened_at=now,
            deadline_at=shift_iso(now, seconds=timeout_seconds),
            on_timeout=WaitTimeoutAction(on_timeout),
            resume_state=RunState(resume_state),
            resources_released=True,
        )
        await self._deps.store.upsert_wait(wait)
        await self._deps.store.append_audit(
            instance_id=self.instance_id,
            actor="temporal",
            roles=["temporal_worker"],
            action=f"wait.open.{kind}",
            target_id=run_id,
            outcome="succeeded",
            reason=(
                f"deadline={wait.deadline_at} "
                f"on_timeout={on_timeout} state={run.state.value}"
            ),
            request_digest=run.input_digest,
            occurred_at=now,
        )
        return wait_id

    @activity.defn(name="orchestration.resolve_wait")
    async def resolve_wait(
        self,
        run_id: str,
        kind: str,
        decision: str,
        decided_by: str,
        expired: bool,
    ) -> str:
        """Resolve a durable wait after signal or Temporal timer expiry."""
        run = await self._load_run(run_id)
        wait_kind = WaitKind(kind)
        waits = await self._deps.store.list_waits(self.instance_id, run_id)
        open_waits = [w for w in waits if w.kind == wait_kind and w.resolved_at is None]
        wait = open_waits[-1] if open_waits else None
        now = self._deps.clock.now_iso()
        timeout_action = wait.on_timeout if wait else WaitTimeoutAction.REJECT

        if run.cancel_requested:
            return run.state.value

        if wait_kind == WaitKind.CAPACITY and run.state == RunState.WAITING_CAPACITY:
            if decision == "granted" and not expired:
                await self._deps.state.transition(
                    instance_id=self.instance_id,
                    run_id=run_id,
                    to_state=RunState.PROVISIONING,
                    actor="temporal",
                    causation_id=f"{run.causation_id}:capacity_granted",
                    policy_version=run.policy_version,
                )
                resolution = "granted"
            elif timeout_action == WaitTimeoutAction.REJECT:
                await self._deps.state.transition(
                    instance_id=self.instance_id,
                    run_id=run_id,
                    to_state=RunState.FAILED,
                    actor="temporal",
                    causation_id=f"{run.causation_id}:capacity_deadline_exceeded",
                    policy_version=run.policy_version,
                )
                resolution = "expired_failed"
            else:
                await self._deps.state.mark_dormant(
                    instance_id=self.instance_id,
                    run_id=run_id,
                    reason="capacity_deadline_exceeded",
                    causation_id=f"{run.causation_id}:capacity_dormant",
                    policy_version=run.policy_version,
                )
                resolution = "expired_dormant"
        elif wait_kind == WaitKind.APPROVAL and run.state == RunState.WAITING_APPROVAL:
            if decision == "approved" and not expired:
                resume = wait.resume_state if wait else RunState.PROVISIONING
                if resume == RunState.PROPOSED:
                    await self._deps.state.transition(
                        instance_id=self.instance_id,
                        run_id=run_id,
                        to_state=RunState.PROPOSED,
                        actor="proposal_publisher",
                        causation_id=f"{run.causation_id}:approved_publish:{decided_by}",
                        policy_version=run.policy_version,
                    )
                    resolution = "approved_publish"
                else:
                    if resume not in (RunState.AUTHORING, RunState.EXECUTING):
                        resume = RunState.PROVISIONING
                    await self._deps.state.transition(
                        instance_id=self.instance_id,
                        run_id=run_id,
                        to_state=resume,
                        actor="authenticated_approver",
                        causation_id=f"{run.causation_id}:approved:{decided_by}",
                        policy_version=run.policy_version,
                    )
                    resolution = f"approved_resume_{resume.value.lower()}"
            elif decision == "rejected" or (
                expired and timeout_action == WaitTimeoutAction.REJECT
            ):
                await self._deps.state.transition(
                    instance_id=self.instance_id,
                    run_id=run_id,
                    to_state=RunState.REJECTED,
                    actor="authenticated_approver",
                    causation_id=f"{run.causation_id}:approval_denied_or_expired:{decided_by}",
                    policy_version=run.policy_version,
                )
                resolution = (
                    "rejected" if decision == "rejected" else "expired_rejected"
                )
            else:
                await self._deps.state.mark_dormant(
                    instance_id=self.instance_id,
                    run_id=run_id,
                    reason="approval_deadline_exceeded",
                    causation_id=f"{run.causation_id}:approval_dormant",
                    policy_version=run.policy_version,
                )
                resolution = "expired_dormant"
        else:
            resolution = "already_resolved"

        if wait is not None:
            await self._deps.store.upsert_wait(
                wait.model_copy(
                    update={
                        "resolved_at": now,
                        "resolution": resolution,
                        "decided_by": decided_by,
                    }
                )
            )
        updated = await self._load_run(run_id)
        return "DORMANT" if updated.dormant else updated.state.value

    @activity.defn(name="orchestration.provision_shard")
    async def provision_shard(
        self, run_id: str, attempt: int, ordinal: int, total: int
    ) -> dict[str, Any]:
        """Provision one fresh sandbox VM and scoped credential via the ledger.

        ``ordinal`` is the canonical 1-based shard ordinal (``1..total``) shared
        with ``runspec-v1-vector.json`` and PRD-004 ``computeShardKey``.
        """
        run = await self._load_run(run_id)
        self._check_cancelled(run)
        if total < 1 or ordinal < 1 or ordinal > total:
            raise ApplicationError(
                f"shard ordinal {ordinal} is outside canonical range 1..{total}",
                type="invalid_shard_ordinal",
                non_retryable=True,
            )
        spec = RunSpec.model_validate(run.run_spec)

        register_plan = getattr(self._deps.provider, "register_shard_plan", None)
        if callable(register_plan):
            register_plan(run_id=run_id, attempt=attempt, shard_count=total)

        resolve_profile = getattr(self._deps.provider, "resolve_profile_digest", None)
        try:
            resolved_profile = (
                await resolve_profile(spec) if callable(resolve_profile) else None
            )
        except ProfileResolutionError as exc:
            raise ApplicationError(
                str(exc),
                type=exc.error_class.value,
                non_retryable=not exc.retryable,
            ) from exc
        if spec.execution_profile.sha256 is None and not resolved_profile:
            raise ApplicationError(
                f"runner profile digest unresolved for "
                f"{spec.execution_profile.profile_id}@{spec.execution_profile.version}",
                type=ErrorClass.INFRASTRUCTURE_FAILURE.value,
                non_retryable=False,
            )
        shard_key, idem_key, shard_id = shard_identity_parts(
            spec,
            attempt=attempt,
            ordinal=ordinal,
            total=total,
            resolved_profile_digest=resolved_profile or None,
        )
        if self._deps.evidence_recorder is not None:
            await self._ensure_evidence_plan(run, spec, attempt=attempt, total=total)

        existing = await self._deps.store.get_shard(
            self.instance_id, run_id, attempt, shard_id
        )
        if existing is not None and existing.sandbox_vm_id and existing.credential_id:
            return existing.model_dump(mode="json")

        limits = self._deps.budgets.limits_for_run(
            run_spec=spec,
            instance_config=self._deps.instance_config,
            started_at=run.created_at,
        )
        usage = BudgetUsage(
            active_instance_sandboxes=await self._active_sandbox_count(
                exclude_shard_id=shard_id
            ),
            active_shards=await self._active_shard_count(
                run_id, exclude_shard_id=shard_id
            ),
            requested_concurrency=1,
        )
        try:
            self._deps.budgets.enforce(
                instance_id=self.instance_id,
                run_id=run_id,
                limits=limits,
                usage=usage,
                kind=SideEffectKind.SANDBOX_CREATE,
            )
        except (BudgetExceededError, FailClosedError) as exc:
            raise _non_retryable(exc) from exc

        identity = IdempotencyIdentity(
            instance_id=self.instance_id,
            run_id=run_id,
            attempt=attempt,
            shard_id=shard_id,
            idempotency_key=idem_key,
            request_sha256=run.input_digest,
        )
        if existing is None:
            await self._deps.store.upsert_shard(
                ShardState(
                    shard_id=shard_id,
                    instance_id=self.instance_id,
                    run_id=run_id,
                    attempt=attempt,
                    ordinal=ordinal,
                    total=total,
                    idempotency_key=idem_key,
                    phase=ShardPhase.PROVISIONING,
                    updated_at=self._deps.clock.now_iso(),
                )
            )
        activity_attempt = activity.info().attempt if activity.in_activity() else 1
        try:
            record, outcome = await self._run_effect(
                run=run,
                kind=SideEffectKind.SANDBOX_CREATE,
                identity=identity,
                request_digest=run.input_digest,
                activity_attempt=activity_attempt,
                call=lambda: self._deps.provider.provision_sandbox(
                    identity=identity,
                    run_spec=run.run_spec,
                    shard_id=shard_id,
                ),
            )
            vm_id = (
                outcome.provider_handle
                if outcome is not None
                else record.provider_handle
            )
            if vm_id is None:
                raise ApplicationError(
                    "sandbox provider returned no VM handle",
                    type=ErrorClass.INFRASTRUCTURE_FAILURE.value,
                    non_retryable=True,
                )

            cred_identity = IdempotencyIdentity(
                instance_id=self.instance_id,
                run_id=run_id,
                attempt=attempt,
                shard_id=shard_id,
                idempotency_key=f"{idem_key}:cred",
                request_sha256=canonical_sha256(
                    {"shard_key": shard_key, "audience": "artifact-upload"}
                ),
            )
            cred_record, cred_outcome = await self._run_effect(
                run=run,
                kind=SideEffectKind.CREDENTIAL_ISSUE,
                identity=cred_identity,
                request_digest=cred_identity.request_sha256 or run.input_digest,
                activity_attempt=activity_attempt,
                call=lambda: self._deps.provider.issue_credentials(
                    identity=cred_identity,
                    shard_id=shard_id,
                    audience="artifact-upload",
                    ttl_seconds=900,
                ),
            )
        except (asyncio.CancelledError, TemporalCancelledError) as exc:
            if _is_worker_shutdown_cancel() and not await self._durable_run_cancelled(
                run_id
            ):
                raise ApplicationError(
                    "worker shutdown during shard provisioning; reattach on retry",
                    type=ErrorClass.INFRASTRUCTURE_FAILURE.value,
                    non_retryable=False,
                ) from exc
            raise
        except ApplicationError as exc:
            if exc.non_retryable:
                # Close the PROVISIONING shard row so finalize_run can settle the
                # run without waiting on a dead provisioning attempt.
                current_shard = await self._deps.store.get_shard(
                    self.instance_id, run_id, attempt, shard_id
                )
                if current_shard is not None and current_shard.phase not in (
                    ShardPhase.COMPLETED,
                    ShardPhase.INCOMPLETE,
                    ShardPhase.CANCELLED,
                ):
                    await self._deps.store.upsert_shard(
                        current_shard.model_copy(
                            update={
                                "phase": ShardPhase.INCOMPLETE,
                                "classification": ShardStatus.INFRASTRUCTURE_FAILED,
                                "updated_at": self._deps.clock.now_iso(),
                            }
                        )
                    )
            raise
        cred_id = (
            cred_outcome.provider_handle
            if cred_outcome is not None
            else cred_record.provider_handle
        )
        if cred_id is None:
            raise ApplicationError(
                "credential provider returned no credential ID",
                type=ErrorClass.INFRASTRUCTURE_FAILURE.value,
            )

        now = self._deps.clock.now_iso()
        await self._deps.store.upsert_credential(
            CredentialRecord(
                credential_id=cred_id,
                instance_id=self.instance_id,
                run_id=run_id,
                shard_id=shard_id,
                audience="artifact-upload",
                secret_ref=ephemeral_secret_ref(cred_id),
                issued_at=now,
                expires_at=shift_iso(now, seconds=900),
            )
        )
        base_shard = existing or ShardState(
            shard_id=shard_id,
            instance_id=self.instance_id,
            run_id=run_id,
            attempt=attempt,
            ordinal=ordinal,
            total=total,
            idempotency_key=idem_key,
            phase=ShardPhase.PROVISIONING,
            updated_at=now,
        )
        shard = base_shard.model_copy(
            update={
                "phase": ShardPhase.RUNNING,
                "sandbox_vm_id": vm_id,
                "credential_id": cred_id,
                "provisioned_at": base_shard.provisioned_at or now,
                "updated_at": now,
            }
        )
        await self._deps.store.upsert_shard(shard)
        return shard.model_dump(mode="json")

    async def _release_completed_shard_resources(
        self, run: RunRecord, shard: ShardState
    ) -> bool:
        """Revoke shard credentials and destroy its VM via the ledger.

        Returns True only when both are confirmed; never sets ``revoked_at``
        locally for an unconfirmed revocation.
        """
        now = self._deps.clock.now_iso()
        confirmed = True
        try:
            if shard.credential_id:
                creds = await self._deps.store.list_credentials(
                    self.instance_id, run.run_id
                )
                for cred in creds:
                    if (
                        cred.credential_id == shard.credential_id
                        and cred.revoked_at is None
                    ):
                        revoked_ok = await ledger_revoke(
                            ledger=self._deps.ledger,
                            provider=self._deps.provider,
                            instance_id=self.instance_id,
                            run_id=run.run_id,
                            identity=IdempotencyIdentity(
                                instance_id=self.instance_id,
                                run_id=run.run_id,
                                attempt=shard.attempt,
                                shard_id=shard.shard_id,
                                idempotency_key=f"{shard.idempotency_key}:revoke",
                            ),
                            credential_id=cred.credential_id,
                            reason="shard_completed",
                            now=now,
                            reconciler=self._deps.reconciler,
                        )
                        if revoked_ok:
                            await self._deps.store.upsert_credential(
                                cred.model_copy(update={"revoked_at": now})
                            )
                        else:
                            confirmed = False
            if shard.sandbox_vm_id:
                destroyed_ok = await ledger_destroy(
                    ledger=self._deps.ledger,
                    provider=self._deps.provider,
                    instance_id=self.instance_id,
                    run_id=run.run_id,
                    identity=IdempotencyIdentity(
                        instance_id=self.instance_id,
                        run_id=run.run_id,
                        attempt=shard.attempt,
                        shard_id=shard.shard_id,
                        idempotency_key=f"{shard.idempotency_key}:destroy",
                    ),
                    sandbox_vm_id=shard.sandbox_vm_id,
                    reason="shard_completed",
                    now=now,
                    reconciler=self._deps.reconciler,
                )
                if not destroyed_ok:
                    confirmed = False
        except (asyncio.CancelledError, TemporalCancelledError):
            raise
        except Exception:
            return False
        return confirmed

    async def _durable_run_cancelled(self, run_id: str) -> bool:
        current = await self._deps.store.get_run(self.instance_id, run_id)
        return current is not None and (
            current.cancel_requested or current.state == RunState.CANCELLED
        )

    async def _is_run_cancelled(self, run_id: str) -> bool:
        current = await self._deps.store.get_run(self.instance_id, run_id)
        cancelled = (
            current is None
            or current.cancel_requested
            or current.state == RunState.CANCELLED
        )
        if cancelled and current is not None:
            await self._deps.state.mark_cancel_observed(self.instance_id, run_id)
        return cancelled

    async def _watch_run_cancelled(self, run_id: str) -> bool:
        while not (
            await self._is_run_cancelled(run_id) or run_id in self._deps.halted_run_ids
        ):
            await asyncio.sleep(0.05)
        return True

    async def _call_with_cancel_watch(
        self, run: RunRecord, shard: ShardState, call: Any
    ) -> EffectOutcome:
        call_task = asyncio.create_task(call())
        watch_task = asyncio.create_task(self._watch_run_cancelled(run.run_id))
        try:
            while True:
                done, _pending = await asyncio.wait(
                    {call_task, watch_task},
                    return_when=asyncio.FIRST_COMPLETED,
                    timeout=5.0,
                )
                if watch_task in done and watch_task.result():
                    durable_cancel = await self._is_run_cancelled(run.run_id)
                    call_task.cancel()
                    await asyncio.gather(call_task, return_exceptions=True)
                    if durable_cancel:
                        await self._cleanup_one_shard(run, shard, "cancel_requested")
                        raise ApplicationError(
                            "run cancelled",
                            type="cancelled",
                            non_retryable=True,
                        )
                    await self._cleanup_one_shard(run, shard, "sibling_failure_halt")
                    raise ApplicationError(
                        "run halted after non-retryable sibling shard failure",
                        type=ErrorClass.INFRASTRUCTURE_FAILURE.value,
                        non_retryable=True,
                    )
                if call_task in done:
                    break
                _heartbeat(
                    {
                        "phase": "test_execute_poll",
                        "run_id": run.run_id,
                        "shard_id": shard.shard_id,
                    }
                )
            outcome: EffectOutcome = await call_task
            if await self._is_run_cancelled(run.run_id):
                await self._cleanup_one_shard(run, shard, "cancel_requested")
                raise ApplicationError(
                    "run cancelled", type="cancelled", non_retryable=True
                )
            return outcome
        finally:
            for task in (watch_task, call_task):
                if not task.done():
                    task.cancel()
            await asyncio.gather(watch_task, call_task, return_exceptions=True)

    async def _cleanup_one_shard(
        self,
        run: RunRecord,
        shard: ShardState,
        reason: str,
        *,
        preserve_phase: bool = False,
    ) -> None:
        # Reload the durable run so mid-flight cancellation observes the caller's
        # persisted cancel_term_grace_seconds rather than the pre-cancel snapshot.
        durable = await self._deps.store.get_run(self.instance_id, run.run_id)
        default_grace = (
            self._deps.instance_config.execution_policy.cancellation.term_grace_seconds
        )
        grace = (
            durable.cancel_term_grace_seconds
            if durable is not None and durable.cancel_term_grace_seconds is not None
            else default_grace
        )
        await terminate_and_cleanup_shard(
            store=self._deps.store,
            ledger=self._deps.ledger,
            provider=self._deps.provider,
            instance_id=self.instance_id,
            run_id=run.run_id,
            attempt=shard.attempt,
            shard_id=shard.shard_id,
            reason=reason,
            term_grace_seconds=grace,
            cancelled=not preserve_phase,
            now=self._deps.clock.now_iso(),
            preserve_phase=preserve_phase,
            reconciler=self._deps.reconciler,
        )

    async def _mark_cleanup_unconfirmed(self, shard: ShardState) -> None:
        """Persist TERMINATING with preserved handles when release is unconfirmed."""
        current = await self._deps.store.get_shard(
            self.instance_id, shard.run_id, shard.attempt, shard.shard_id
        )
        base = current or shard
        await self._deps.store.upsert_shard(
            base.model_copy(
                update={
                    "phase": ShardPhase.TERMINATING,
                    "command_handle": base.command_handle or shard.command_handle,
                    "sandbox_vm_id": base.sandbox_vm_id or shard.sandbox_vm_id,
                    "credential_id": base.credential_id or shard.credential_id,
                    "cleanup_stats": {
                        **base.cleanup_stats,
                        "cleanup_unconfirmed": 1,
                    },
                    "updated_at": self._deps.clock.now_iso(),
                }
            )
        )

    async def _ensure_evidence_plan(
        self, run: RunRecord, spec: RunSpec, *, attempt: int, total: int
    ) -> None:
        recorder = self._deps.evidence_recorder
        if recorder is None:
            return
        try:
            await recorder.ensure_plan(run, spec, attempt=attempt, total=total)
        except EvidenceBridgeError as exc:
            raise ApplicationError(
                str(exc),
                type=exc.error_class.value,
                non_retryable=not exc.retryable,
            ) from exc
        except (asyncio.CancelledError, TemporalCancelledError):
            raise
        except Exception as exc:
            raise ApplicationError(
                f"evidence plan creation failed ({type(exc).__name__})",
                type=ErrorClass.INFRASTRUCTURE_FAILURE.value,
                non_retryable=False,
            ) from exc

    @staticmethod
    def _first_exec_handle(*candidates: Any) -> str | None:
        for value in candidates:
            if isinstance(value, str) and value.startswith("exec_"):
                return value
        return None

    async def _record_evidence_best_effort(
        self,
        run: RunRecord,
        attempt: int,
        shard: ShardState,
        *handle_candidates: Any,
    ) -> None:
        """Best-effort ingestion for already non-pass shards (never masks cause)."""
        recorder = self._deps.evidence_recorder
        if recorder is None:
            return
        exec_id = self._first_exec_handle(*handle_candidates)
        if exec_id is None:
            return
        try:
            spec = RunSpec.model_validate(run.run_spec)
            await self._ensure_evidence_plan(
                run, spec, attempt=attempt, total=shard.total
            )
            await recorder.record_shard(
                run=run,
                spec=spec,
                attempt=attempt,
                shard_id=shard.shard_id,
                ordinal=shard.ordinal,
                total=shard.total,
                execution_id=exec_id,
            )
        except (asyncio.CancelledError, TemporalCancelledError):
            raise
        except Exception as exc:
            logger.warning(
                "non-pass shard evidence ingest deferred run=%s shard=%s type=%s",
                run.run_id,
                shard.shard_id,
                type(exc).__name__,
            )

    async def _record_pass_evidence_or_fail_closed(
        self,
        run: RunRecord,
        attempt: int,
        shard: ShardState,
        test_result: dict[str, Any],
        test_outcome: EffectOutcome | None,
        test_record: SideEffectRecord,
    ) -> None:
        """Require verified evidence upload + result before a shard can pass."""
        recorder = self._deps.evidence_recorder
        if recorder is None:
            return
        exec_id = self._first_exec_handle(
            test_result.get("execution_id"),
            test_outcome.provider_handle if test_outcome else None,
            test_record.provider_handle,
            shard.command_handle,
            shard.sandbox_vm_id,
        )
        err_type = ErrorClass.INFRASTRUCTURE_FAILURE.value
        non_retryable = False
        failure_msg: str | None = None
        if exec_id is None:
            failure_msg = "broker execution id unavailable for evidence upload"
        else:
            try:
                spec = RunSpec.model_validate(run.run_spec)
                await self._ensure_evidence_plan(
                    run, spec, attempt=attempt, total=shard.total
                )
                summary = await recorder.record_shard(
                    run=run,
                    spec=spec,
                    attempt=attempt,
                    shard_id=shard.shard_id,
                    ordinal=shard.ordinal,
                    total=shard.total,
                    execution_id=exec_id,
                )
                if summary.get("complete") is True:
                    return
                failure_msg = "evidence ingestion did not verify shard pass"
                non_retryable = True
            except ApplicationError as exc:
                if exc.type == "cancelled":
                    raise
                failure_msg = exc.message
                err_type = exc.type or ErrorClass.INFRASTRUCTURE_FAILURE.value
                non_retryable = exc.non_retryable
            except EvidenceBridgeError as exc:
                failure_msg = str(exc)
                err_type = exc.error_class.value
                non_retryable = not exc.retryable
            except (asyncio.CancelledError, TemporalCancelledError):
                raise
            except Exception as exc:
                failure_msg = f"evidence ingestion failed ({type(exc).__name__})"

        current = (
            await self._deps.store.get_shard(
                self.instance_id, shard.run_id, shard.attempt, shard.shard_id
            )
            or shard
        )
        is_security = err_type == ErrorClass.SECURITY_SIGNAL.value
        await self._deps.store.upsert_shard(
            current.model_copy(
                update={
                    "phase": ShardPhase.COMPLETED
                    if is_security
                    else ShardPhase.INCOMPLETE,
                    "classification": (
                        ShardStatus.QUARANTINED
                        if is_security
                        else ShardStatus.INCOMPLETE
                    ),
                    "command_handle": None,
                    "cleanup_stats": {
                        **current.cleanup_stats,
                        "verified_pass": 0,
                        "cleanup_unconfirmed": 0,
                    },
                    "updated_at": self._deps.clock.now_iso(),
                }
            )
        )
        raise ApplicationError(
            failure_msg or "evidence verification failed",
            type=err_type,
            non_retryable=non_retryable,
        )

    async def _resolve_execution_handles(
        self, run_id: str, attempt: int, shards: list[ShardState]
    ) -> tuple[dict[str, str], str | None]:
        mapping: dict[str, str] = {}
        candidates: list[str] = []
        try:
            effects = await self._deps.store.list_effects(self.instance_id, run_id)
        except Exception:
            effects = []
        for effect in effects:
            if effect.attempt != attempt:
                continue
            handle = (
                effect.provider_handle
                if isinstance(effect.provider_handle, str)
                and effect.provider_handle.startswith("exec_")
                else None
            )
            if handle is None and isinstance(effect.result, dict):
                raw = effect.result.get("execution_id")
                handle = (
                    raw if isinstance(raw, str) and raw.startswith("exec_") else None
                )
            if handle:
                candidates.append(handle)
                if effect.identity.shard_id:
                    mapping.setdefault(effect.identity.shard_id, handle)
        for item in shards:
            if item.shard_id in mapping:
                continue
            found = self._first_exec_handle(item.command_handle, item.sandbox_vm_id)
            if found:
                mapping[item.shard_id] = found
                candidates.append(found)
        fallback: str | None = None
        if candidates:
            counts = Counter(candidates)
            fallback = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
        return mapping, fallback

    async def _safe_evidence_finalize(
        self,
        *,
        run: RunRecord,
        spec: RunSpec,
        attempt: int,
        local_shards: list[ShardState],
        exec_ids: dict[str, str],
        fallback_exec: str | None,
        local_all_passed: bool,
    ) -> dict[str, Any] | None:
        recorder = self._deps.evidence_recorder
        if recorder is None:
            return None
        total = (
            local_shards[0].total
            if local_shards
            else spec.resources.resolved_shard_limit
        )
        try:
            return await recorder.finalize(
                run=run,
                spec=spec,
                attempt=attempt,
                total=max(1, total),
                local_shards=[s.model_dump(mode="json") for s in local_shards],
                local_all_passed=local_all_passed,
                execution_ids=exec_ids,
                fallback_execution_id=fallback_exec,
                run_state=run.state.value,
            )
        except (asyncio.CancelledError, TemporalCancelledError):
            raise
        except EvidenceBridgeError as exc:
            if exc.retryable:
                raise ApplicationError(
                    str(exc),
                    type=exc.error_class.value,
                    non_retryable=False,
                ) from None
            logger.warning(
                "evidence bundle finalize rejected run=%s code=%s",
                run.run_id,
                exc.code,
            )
            return None
        except EvidenceError as exc:
            if exc.retryable:
                raise ApplicationError(
                    f"transient evidence finalize error ({exc.code})",
                    type=exc.error_class.value,
                    non_retryable=False,
                ) from None
            logger.warning(
                "evidence bundle finalize rejected run=%s code=%s",
                run.run_id,
                exc.code,
            )
            return None
        except Exception as exc:
            raise ApplicationError(
                f"evidence bundle finalize failed ({type(exc).__name__})",
                type=ErrorClass.INFRASTRUCTURE_FAILURE.value,
                non_retryable=False,
            ) from None

    @activity.defn(name="orchestration.execute_shard")
    async def execute_shard(
        self, run_id: str, attempt: int, shard_id: str
    ) -> dict[str, Any]:
        """Start and execute deterministic shard tests via the ledger."""
        run = await self._load_run(run_id)
        shard = await self._deps.store.get_shard(
            self.instance_id, run_id, attempt, shard_id
        )
        if shard is None or shard.sandbox_vm_id is None:
            raise ApplicationError(
                f"shard {shard_id} is not provisioned",
                type=ErrorClass.INFRASTRUCTURE_FAILURE.value,
                non_retryable=True,
            )
        if (
            shard.phase == ShardPhase.COMPLETED
            and shard.classification == ShardStatus.PASSED
        ):
            if self._is_verified_pass_stats(shard.cleanup_stats):
                return shard.model_dump(mode="json")
            raise ApplicationError(
                f"shard {shard_id} has unverified cached pass state",
                type=ErrorClass.INFRASTRUCTURE_FAILURE.value,
                non_retryable=True,
            )
        try:
            self._check_cancelled(run)
        except ApplicationError:
            await self._cleanup_one_shard(run, shard, "run_not_active")
            raise

        activity_attempt = activity.info().attempt if activity.in_activity() else 1
        identity = IdempotencyIdentity(
            instance_id=self.instance_id,
            run_id=run_id,
            attempt=attempt,
            shard_id=shard_id,
            idempotency_key=f"{shard.idempotency_key}:exec",
            request_sha256=run.input_digest,
        )
        try:
            _heartbeat({"phase": "command_start", "shard_id": shard_id})
            cmd_record, cmd_outcome = await self._run_effect(
                run=run,
                kind=SideEffectKind.COMMAND_START,
                identity=identity,
                request_digest=run.input_digest,
                call=lambda: self._deps.provider.start_command(
                    identity=identity,
                    sandbox_vm_id=shard.sandbox_vm_id or "",
                    command="signed-runner-profile",
                    term_grace_seconds=self._deps.instance_config.execution_policy.cancellation.term_grace_seconds,
                ),
                raise_on_failure=False,
                activity_attempt=activity_attempt,
            )
            if cmd_outcome is not None and cmd_outcome.state != "succeeded":
                await self._record_evidence_best_effort(
                    run,
                    attempt,
                    shard,
                    cmd_outcome.provider_handle,
                    shard.command_handle,
                    shard.sandbox_vm_id,
                )
                error = self._outcome_error(cmd_outcome, "command_start_failed")
                await self._classify_shard_failure(
                    run, shard, error, identity, activity_attempt
                )

            cmd_handle = (
                cmd_outcome.provider_handle
                if cmd_outcome is not None
                else cmd_record.provider_handle
            )
            partial_refs = (
                list(cmd_outcome.result.get("partial_evidence_refs", []))
                if cmd_outcome is not None
                else []
            )
            shard = await self._deps.store.upsert_shard(
                shard.model_copy(
                    update={
                        "command_handle": cmd_handle,
                        "evidence_refs": list(
                            dict.fromkeys([*shard.evidence_refs, *partial_refs])
                        ),
                        "updated_at": self._deps.clock.now_iso(),
                    }
                )
            )

            _heartbeat({"phase": "test_execute", "shard_id": shard_id})
            test_identity = identity.model_copy(
                update={"idempotency_key": f"{shard.idempotency_key}:test"}
            )
            test_record, test_outcome = await self._run_effect(
                run=run,
                kind=SideEffectKind.TEST_EXECUTE,
                identity=test_identity,
                request_digest=run.input_digest,
                call=lambda: self._call_with_cancel_watch(
                    run,
                    shard,
                    lambda: self._deps.provider.execute_tests(
                        identity=test_identity,
                        sandbox_vm_id=shard.sandbox_vm_id or "",
                        shard_id=shard_id,
                    ),
                ),
                raise_on_failure=False,
                activity_attempt=activity_attempt,
            )
        except (asyncio.CancelledError, TemporalCancelledError) as exc:
            if _is_worker_shutdown_cancel() and not await self._durable_run_cancelled(
                run.run_id
            ):
                # Worker shutdown/deploy restart: keep remote execution running,
                # keep durable handles and IN_FLIGHT ledger entries intact, and
                # raise a retryable failure so Temporal re-enters and reattaches.
                raise ApplicationError(
                    "worker shutdown during shard execution; reattaching on retry",
                    type=ErrorClass.INFRASTRUCTURE_FAILURE.value,
                    non_retryable=False,
                ) from exc
            await self._cleanup_one_shard(run, shard, "activity_cancelled_term_kill")
            raise
        except ApplicationError as exc:
            if exc.type == ErrorClass.UNKNOWN.value:
                await self._record_evidence_best_effort(
                    run,
                    attempt,
                    shard,
                    shard.command_handle,
                    shard.sandbox_vm_id,
                )
                await self._classify_shard_failure(
                    run,
                    shard,
                    AdapterError(
                        error_class=ErrorClass.UNKNOWN,
                        code="provider_timeout",
                        message=exc.message,
                        retryable=False,
                        outcome_unknown=True,
                    ),
                    identity,
                    activity_attempt,
                )
            raise

        if test_outcome is not None and test_outcome.state != "succeeded":
            await self._record_evidence_best_effort(
                run,
                attempt,
                shard,
                test_outcome.result.get("execution_id")
                if isinstance(test_outcome.result, dict)
                else None,
                test_outcome.provider_handle,
                test_record.provider_handle,
                shard.command_handle,
                shard.sandbox_vm_id,
            )
            error = self._outcome_error(test_outcome, "test_execute_failed")
            await self._classify_shard_failure(
                run, shard, error, identity, activity_attempt
            )

        test_result = (
            test_outcome.result
            if test_outcome is not None
            else (test_record.result or {})
        )
        refs = list(
            dict.fromkeys([*shard.evidence_refs, *test_result.get("evidence_refs", [])])
        )
        shard_with_refs = shard.model_copy(update={"evidence_refs": refs})
        if not self._is_genuine_pass_result(test_result):
            await self._record_evidence_best_effort(
                run,
                attempt,
                shard_with_refs,
                test_result.get("execution_id"),
                test_outcome.provider_handle if test_outcome else None,
                test_record.provider_handle,
                shard.command_handle,
                shard.sandbox_vm_id,
            )
            await self._record_non_passed_test_result(
                run,
                shard_with_refs,
                test_result,
                identity,
                activity_attempt,
            )
        try:
            released = await self._release_completed_shard_resources(
                run, shard_with_refs
            )
        except (asyncio.CancelledError, TemporalCancelledError) as exc:
            if _is_worker_shutdown_cancel() and not await self._durable_run_cancelled(
                run.run_id
            ):
                raise ApplicationError(
                    "worker shutdown during shard cleanup; resuming on retry",
                    type=ErrorClass.INFRASTRUCTURE_FAILURE.value,
                    non_retryable=False,
                ) from exc
            raise
        if not released:
            await self._mark_cleanup_unconfirmed(shard_with_refs)
            retry_decision = self._deps.retry.classify(
                error_class=ErrorClass.INFRASTRUCTURE_FAILURE,
                attempt=activity_attempt,
                effect_dispatched=False,
                identity=identity,
            )
            raise ApplicationError(
                f"shard {shard_id} resource cleanup unconfirmed; not marking passed",
                type=ErrorClass.INFRASTRUCTURE_FAILURE.value,
                non_retryable=not retry_decision.retryable,
            )
        await self._record_pass_evidence_or_fail_closed(
            run,
            attempt,
            shard_with_refs,
            test_result,
            test_outcome,
            test_record,
        )
        completed = shard_with_refs.model_copy(
            update={
                "phase": ShardPhase.COMPLETED,
                "classification": ShardStatus.PASSED,
                "command_handle": None,
                "cleanup_stats": {
                    **shard_with_refs.cleanup_stats,
                    "verified_pass": 1,
                    "exit_code": int(test_result.get("exit_code", 0)),
                    "missing_evidence_count": len(
                        test_result.get("missing_evidence") or []
                    ),
                    "egress_denials": int(test_result.get("egress_denials") or 0),
                    "cleanup_unconfirmed": 0,
                },
                "updated_at": self._deps.clock.now_iso(),
            }
        )
        await self._deps.store.upsert_shard(completed)
        return completed.model_dump(mode="json")

    @staticmethod
    def _is_genuine_pass_result(test_result: dict[str, Any]) -> bool:
        return is_genuine_pass_result(test_result)

    @staticmethod
    def _is_verified_pass_stats(stats: dict[str, int]) -> bool:
        return (
            stats.get("verified_pass") == 1
            and not stats.get("cleanup_unconfirmed")
            and stats.get("exit_code", 0) == 0
            and not stats.get("missing_evidence_count", 0)
            and not stats.get("egress_denials", 0)
        )

    async def _record_non_passed_test_result(
        self,
        run: RunRecord,
        shard: ShardState,
        test_result: dict[str, Any],
        identity: IdempotencyIdentity,
        activity_attempt: int,
    ) -> NoReturn:
        """Map a non-passed test/reconcile classification without promoting it."""
        raw = test_result.get("classification")
        code_value = raw if isinstance(raw, str) else ""
        broker_cls = test_result.get("broker_classification")
        broker_value = broker_cls if isinstance(broker_cls, str) else ""

        if code_value == ShardStatus.CANCELLED.value:
            released = await self._release_completed_shard_resources(run, shard)
            if not released:
                await self._mark_cleanup_unconfirmed(shard)
                raise ApplicationError(
                    f"shard {shard.shard_id} cancelled; resource cleanup unconfirmed",
                    type=ErrorClass.INFRASTRUCTURE_FAILURE.value,
                    non_retryable=True,
                )
            cancelled_shard = shard.model_copy(
                update={
                    "phase": ShardPhase.CANCELLED,
                    "classification": ShardStatus.CANCELLED,
                    "command_handle": None,
                    "cleanup_stats": {
                        **shard.cleanup_stats,
                        "verified_pass": 0,
                        "cleanup_unconfirmed": 0,
                    },
                    "updated_at": self._deps.clock.now_iso(),
                }
            )
            await self._deps.store.upsert_shard(cancelled_shard)
            raise ApplicationError(
                f"shard {shard.shard_id} execution outcome was cancelled",
                type=ErrorClass.INFRASTRUCTURE_FAILURE.value,
                non_retryable=True,
            )

        if code_value in ("test_failed", "test_failure") or broker_value == (
            ErrorClass.TEST_FAILURE.value
        ):
            error_class = ErrorClass.TEST_FAILURE
        elif code_value in ("security_signal", "quarantined"):
            error_class = ErrorClass.SECURITY_SIGNAL
        elif (
            code_value
            in (
                "failed",
                "product_failed",
                "product_failure",
            )
            or broker_value == ErrorClass.PRODUCT_FAILURE.value
        ):
            error_class = ErrorClass.PRODUCT_FAILURE
        elif code_value in ("infrastructure_failed", "infrastructure_failure"):
            error_class = ErrorClass.INFRASTRUCTURE_FAILURE
        else:
            # Unknown, missing, incomplete, or unrecognized classification:
            # fail closed and never mark passed (INV-013).
            error_class = ErrorClass.UNKNOWN

        error = AdapterError(
            error_class=error_class,
            code=f"SHARD_CLASSIFICATION_{code_value.upper() or 'MISSING'}",
            message=(
                f"shard {shard.shard_id} finished with non-passed classification "
                f"{code_value or 'missing'}"
            ),
            retryable=error_class == ErrorClass.INFRASTRUCTURE_FAILURE,
            outcome_unknown=False,
        )
        await self._classify_shard_failure(
            run, shard, error, identity, activity_attempt
        )

    @staticmethod
    def _outcome_error(
        outcome: EffectOutcome | None, fallback_code: str
    ) -> AdapterError:
        if outcome is not None and outcome.error is not None:
            return outcome.error
        return AdapterError(
            error_class=ErrorClass.UNKNOWN,
            code=fallback_code,
            message="provider effect recorded without a successful result",
            retryable=False,
            outcome_unknown=outcome is None or outcome.state == "unknown",
        )

    async def _classify_shard_failure(
        self,
        run: RunRecord,
        shard: ShardState,
        error: AdapterError,
        identity: IdempotencyIdentity,
        activity_attempt: int,
    ) -> NoReturn:
        retry_decision = self._deps.retry.classify(
            error_class=error.error_class,
            attempt=activity_attempt,
            effect_dispatched=error.outcome_unknown,
            identity=identity,
        )
        can_retry = retry_decision.retryable and (
            error.retryable or error.error_class != ErrorClass.INFRASTRUCTURE_FAILURE
        )
        signature = self._deps.signatures.normalize_signature(
            error_class=error.error_class,
            code=error.code,
            detail=error.message,
        )
        if can_retry:
            self._deps.telemetry.record_retry(
                instance_id=self.instance_id,
                run_id=run.run_id,
                attempt=activity_attempt,
                error_class=error.error_class.value,
                retry_reason=retry_decision.reason,
            )
            await self._deps.store.upsert_shard(
                shard.model_copy(
                    update={
                        "failure_signature": signature,
                        "updated_at": self._deps.clock.now_iso(),
                    }
                )
            )
            raise ApplicationError(
                error.message,
                type=error.error_class.value,
                non_retryable=False,
            )

        terminal_phase = (
            ShardPhase.INCOMPLETE
            if error.error_class == ErrorClass.UNKNOWN
            else ShardPhase.COMPLETED
        )
        is_security = error.error_class == ErrorClass.SECURITY_SIGNAL
        failed_shard = shard.model_copy(
            update={
                "phase": terminal_phase,
                "classification": (
                    ShardStatus.FAILED
                    if error.error_class
                    in (ErrorClass.PRODUCT_FAILURE, ErrorClass.TEST_FAILURE)
                    else ShardStatus.QUARANTINED
                    if is_security
                    else ShardStatus.INFRASTRUCTURE_FAILED
                ),
                "failure_signature": signature,
                "command_handle": shard.command_handle if is_security else None,
                "updated_at": self._deps.clock.now_iso(),
            }
        )
        if is_security:
            current = await self._load_run(run.run_id)
            if current.state == RunState.EXECUTING:
                await self._deps.state.transition(
                    instance_id=self.instance_id,
                    run_id=run.run_id,
                    to_state=RunState.QUARANTINED,
                    actor="security_policy",
                    causation_id=f"{run.causation_id}:security_signal:{shard.shard_id}",
                    policy_version=run.policy_version,
                )
            # Persist QUARANTINED before cleanup and preserve it during TERM/KILL,
            # credential revocation, and VM destruction.
            await self._deps.store.upsert_shard(failed_shard)
            await self._cleanup_one_shard(
                current,
                failed_shard,
                "security_signal_quarantine",
                preserve_phase=True,
            )
            after_cleanup = await self._deps.store.get_shard(
                self.instance_id, run.run_id, shard.attempt, shard.shard_id
            )
            if after_cleanup is not None and after_cleanup.cleanup_stats.get(
                "cleanup_unconfirmed"
            ):
                await self._mark_cleanup_unconfirmed(after_cleanup)
        else:
            released = await self._release_completed_shard_resources(run, failed_shard)
            if not released:
                await self._mark_cleanup_unconfirmed(failed_shard)
                raise ApplicationError(
                    error.message,
                    type=error.error_class.value,
                    non_retryable=True,
                )
            await self._deps.store.upsert_shard(failed_shard)
            if error.error_class == ErrorClass.TEST_FAILURE:
                try:
                    await self._deps.signatures.record_and_check(
                        self._deps.store, shard=failed_shard, signature=signature
                    )
                except RepeatedFailureSignatureError as exc:
                    current = await self._load_run(run.run_id)
                    if current.state == RunState.EXECUTING:
                        await self._deps.state.transition(
                            instance_id=self.instance_id,
                            run_id=run.run_id,
                            to_state=RunState.FAILED,
                            actor="temporal",
                            causation_id=f"{run.causation_id}:repeated_signature:{shard.shard_id}",
                            policy_version=run.policy_version,
                        )
                    raise _non_retryable(exc) from exc
        raise ApplicationError(
            error.message,
            type=error.error_class.value,
            non_retryable=True,
        )

    @activity.defn(name="orchestration.mark_executing")
    async def mark_executing(self, run_id: str, attempt: int) -> str:
        """Transition PROVISIONING -> EXECUTING once shards are scheduled."""
        run = await self._load_run(run_id)
        if run.state == RunState.PROVISIONING:
            record = await self._deps.state.transition(
                instance_id=self.instance_id,
                run_id=run_id,
                to_state=RunState.EXECUTING,
                actor="temporal",
                causation_id=f"{run.causation_id}:sandbox_ready:{attempt}",
                policy_version=run.policy_version,
            )
            return record.to_state.value
        return run.state.value

    async def _transition_nonpass_terminal(
        self, *, run_id: str, attempt: int, tag: str, security: bool = False
    ) -> RunRecord:
        current = await self._load_run(run_id)
        if current.state in TERMINAL_STATES:
            return current
        machine = default_state_machine()
        non_security_candidates = (
            (RunState.FAILED, "temporal"),
            (RunState.REJECTED, "acceptance_service"),
            (RunState.REJECTED, "policy_service"),
            (RunState.CANCELLED, "authenticated_caller"),
        )
        candidates = (
            ((RunState.QUARANTINED, "security_policy"), *non_security_candidates)
            if security
            else non_security_candidates
        )
        for to_state, actor in candidates:
            if not machine.evaluate(current.state, to_state, actor).allowed:
                continue
            try:
                await self._deps.state.transition(
                    instance_id=self.instance_id,
                    run_id=run_id,
                    to_state=to_state,
                    actor=actor,
                    causation_id=f"{current.causation_id}:{tag}:{attempt}",
                    policy_version=current.policy_version,
                )
            except (asyncio.CancelledError, TemporalCancelledError):
                raise
            except Exception:
                continue
            return await self._load_run(run_id)
        return await self._load_run(run_id)

    async def _cleanup_nonclosed_shards(
        self,
        run: RunRecord,
        shards: list[ShardState],
        *,
        reason: str,
        only_active: bool = False,
    ) -> list[ShardState]:
        for shard in shards:
            needs = shard.phase in _ACTIVE_SHARD_PHASES or (
                not only_active
                and (
                    shard.phase not in _CLOSED_SHARD_PHASES
                    or bool(shard.cleanup_stats.get("cleanup_unconfirmed"))
                )
            )
            if not needs:
                continue
            try:
                await self._cleanup_one_shard(run, shard, reason)
            except (asyncio.CancelledError, TemporalCancelledError):
                raise
            except Exception as exc:
                logger.warning(
                    "finalize shard cleanup deferred run=%s shard=%s type=%s",
                    run.run_id,
                    shard.shard_id,
                    type(exc).__name__,
                )
        if not shards:
            return []
        attempt = shards[0].attempt
        return [
            s
            for s in await self._deps.store.list_shards(self.instance_id, run.run_id)
            if s.attempt == attempt
        ]

    async def _terminal_finalize_result(
        self,
        run: RunRecord,
        attempt: int,
    ) -> dict[str, Any]:
        recorder = self._deps.evidence_recorder
        if run.state in (RunState.QUARANTINED, RunState.FAILED, RunState.REJECTED):
            await self._cleanup_nonclosed_shards(
                run,
                [
                    s
                    for s in await self._deps.store.list_shards(
                        self.instance_id, run.run_id
                    )
                    if s.attempt == attempt
                ],
                reason=f"terminal_cleanup_{run.state.value}",
            )
        attempt_shards = [
            s
            for s in await self._deps.store.list_shards(self.instance_id, run.run_id)
            if s.attempt == attempt
        ]
        if recorder is None:
            return {"state": run.state.value, "run_id": run.run_id}

        spec = RunSpec.model_validate(run.run_spec)
        exec_ids, fallback_exec = await self._resolve_execution_handles(
            run.run_id, attempt, attempt_shards
        )
        ev_summary = await self._safe_evidence_finalize(
            run=run,
            spec=spec,
            attempt=attempt,
            local_shards=attempt_shards,
            exec_ids=exec_ids,
            fallback_exec=fallback_exec,
            local_all_passed=False,
        )
        result: dict[str, Any] = {
            "state": run.state.value,
            "run_id": run.run_id,
            "evidence_id": (ev_summary.get("evidence_id") if ev_summary else None),
            "all_passed": False,
            "shards": [s.model_dump(mode="json") for s in attempt_shards],
        }
        if ev_summary is not None:
            result["bundle_sha256"] = ev_summary.get("bundle_sha256")
            result["bundle_status"] = ev_summary.get("bundle_status")
        return result

    @activity.defn(name="orchestration.finalize_run")
    async def finalize_run(
        self, run_id: str, attempt: int, force_terminal: bool = False
    ) -> dict[str, Any]:
        """Finalize artifacts via the ledger and evaluate terminal gate state.

        Transient artifact-finalize, transition, and evidence store/S3 failures
        raise retryable ``ApplicationError`` so Temporal's bounded retry policy
        retries before the workflow's ``force_terminal`` fallback. Terminal
        settlement persists a non-pass ``EvidenceBundle`` whenever the evidence
        recorder is active, and ``all_passed`` is True only on ``PROPOSED`` with
        every gate genuinely passed.
        """
        run = await self._load_run(run_id)
        recorder = self._deps.evidence_recorder

        if force_terminal:
            if run.state not in TERMINAL_STATES:
                attempt_shards = [
                    s
                    for s in await self._deps.store.list_shards(
                        self.instance_id, run_id
                    )
                    if s.attempt == attempt
                ]
                await self._cleanup_nonclosed_shards(
                    run,
                    attempt_shards,
                    reason="force_finalize_terminal_cleanup",
                )
                await self._transition_nonpass_terminal(
                    run_id=run_id,
                    attempt=attempt,
                    tag="force_finalize_terminal",
                    security=any(
                        s.classification == ShardStatus.QUARANTINED
                        for s in attempt_shards
                    ),
                )
            final = await self._load_run(run_id)
            if recorder is not None:
                settled = await self._terminal_finalize_result(final, attempt)
                settled["all_passed"] = False
                return settled
            self._deps.halted_run_ids.discard(run_id)
            final_shards = [
                s
                for s in await self._deps.store.list_shards(self.instance_id, run_id)
                if s.attempt == attempt
            ]
            return {
                "state": final.state.value,
                "run_id": run_id,
                "evidence_id": None,
                "all_passed": False,
                "shards": [s.model_dump(mode="json") for s in final_shards],
            }

        if run.state in TERMINAL_STATES:
            return await self._terminal_finalize_result(run, attempt)

        attempt_shards = [
            s
            for s in await self._deps.store.list_shards(self.instance_id, run_id)
            if s.attempt == attempt
        ]
        if any(s.phase in _ACTIVE_SHARD_PHASES for s in attempt_shards):
            attempt_shards = await self._cleanup_nonclosed_shards(
                run,
                attempt_shards,
                reason="finalize_active_shard_reconcile",
                only_active=True,
            )

        run = await self._load_run(run_id)
        if run.state in TERMINAL_STATES:
            return await self._terminal_finalize_result(run, attempt)
        if run.state == RunState.EXECUTING:
            try:
                await self._deps.state.transition(
                    instance_id=self.instance_id,
                    run_id=run_id,
                    to_state=RunState.EVALUATING,
                    actor="temporal",
                    causation_id=f"{run.causation_id}:shards_terminal:{attempt}",
                    policy_version=run.policy_version,
                )
            except (asyncio.CancelledError, TemporalCancelledError):
                raise
            except Exception as exc:
                current_after = await self._load_run(run_id)
                if current_after.state == RunState.EXECUTING:
                    raise ApplicationError(
                        "EXECUTING->EVALUATING transition deferred "
                        f"({type(exc).__name__})",
                        type=ErrorClass.INFRASTRUCTURE_FAILURE.value,
                        non_retryable=False,
                    ) from None

        run = await self._load_run(run_id)
        shards = [
            s
            for s in await self._deps.store.list_shards(self.instance_id, run_id)
            if s.attempt == attempt
        ]
        activity_attempt = activity.info().attempt if activity.in_activity() else 1
        ledger_handle: str | None = None
        artifact_finalize_ok = False
        if run.state in (RunState.EVALUATING, RunState.EXECUTING):
            identity = IdempotencyIdentity(
                instance_id=self.instance_id,
                run_id=run_id,
                attempt=attempt,
                idempotency_key=f"{run.idempotency_key}:finalize:{attempt}",
                request_sha256=run.input_digest,
            )
            try:
                record, outcome = await self._run_effect(
                    run=run,
                    kind=SideEffectKind.ARTIFACT_FINALIZE,
                    identity=identity,
                    request_digest=run.input_digest,
                    call=lambda: self._deps.provider.finalize_artifacts(
                        identity=identity,
                        shards=[s.model_dump(mode="json") for s in shards],
                    ),
                    raise_on_failure=True,
                    activity_attempt=activity_attempt,
                )
                ledger_handle = (
                    outcome.provider_handle
                    if outcome is not None
                    else record.provider_handle
                )
                artifact_finalize_ok = (
                    outcome.result.get("complete") is not False
                    if outcome is not None
                    else (record.result or {}).get("complete") is not False
                )
            except (asyncio.CancelledError, TemporalCancelledError):
                raise
            except ApplicationError as exc:
                if exc.type == "cancelled":
                    raise
                if not exc.non_retryable:
                    raise
                logger.warning(
                    "ARTIFACT_FINALIZE ledger effect raised run=%s type=%s",
                    run_id,
                    exc.type,
                )
                artifact_finalize_ok = False
            except Exception as exc:
                raise ApplicationError(
                    f"ARTIFACT_FINALIZE ledger error ({type(exc).__name__})",
                    type=ErrorClass.INFRASTRUCTURE_FAILURE.value,
                    non_retryable=False,
                ) from None

        local_all_passed = bool(shards) and all(
            s.classification == ShardStatus.PASSED
            and s.phase == ShardPhase.COMPLETED
            and self._is_verified_pass_stats(s.cleanup_stats)
            for s in shards
        )
        current = await self._load_run(run_id)
        run_gate_ok = bool(
            local_all_passed
            and artifact_finalize_ok
            and not current.cancel_requested
            and not current.dormant
            and current.state == RunState.EVALUATING
        )
        ev_summary: dict[str, Any] | None = None
        evidence_gate_ok = True
        if recorder is not None:
            spec = RunSpec.model_validate(run.run_spec)
            exec_ids, fallback_exec = await self._resolve_execution_handles(
                run_id, attempt, shards
            )
            ev_summary = await self._safe_evidence_finalize(
                run=run,
                spec=spec,
                attempt=attempt,
                local_shards=shards,
                exec_ids=exec_ids,
                fallback_exec=fallback_exec,
                local_all_passed=run_gate_ok,
            )
            evidence_gate_ok = bool(
                ev_summary is not None and ev_summary.get("evidence_pass_ok")
            )

        current = await self._load_run(run_id)
        can_propose = bool(
            run_gate_ok
            and evidence_gate_ok
            and not current.cancel_requested
            and not current.dormant
            and current.state == RunState.EVALUATING
        )
        if current.state == RunState.EVALUATING:
            if can_propose:
                await self._deps.state.transition(
                    instance_id=self.instance_id,
                    run_id=run_id,
                    to_state=RunState.PROPOSED,
                    actor="proposal_publisher",
                    causation_id=f"{run.causation_id}:all_gates_passed:{attempt}",
                    policy_version=current.policy_version,
                )
            else:
                await self._deps.state.transition(
                    instance_id=self.instance_id,
                    run_id=run_id,
                    to_state=RunState.REJECTED,
                    actor="acceptance_service",
                    causation_id=f"{run.causation_id}:mandatory_gate_failed:{attempt}",
                    policy_version=current.policy_version,
                )
        final = await self._load_run(run_id)
        if final.state not in TERMINAL_STATES:
            final = await self._transition_nonpass_terminal(
                run_id=run_id,
                attempt=attempt,
                tag="finalize_gate_fallback",
                security=any(
                    s.classification == ShardStatus.QUARANTINED for s in shards
                )
                or (
                    ev_summary is not None
                    and ev_summary.get("bundle_status") == "quarantined"
                ),
            )
        if final.state != RunState.PROPOSED:
            for shard in shards:
                if shard.phase not in _CLOSED_SHARD_PHASES or shard.cleanup_stats.get(
                    "cleanup_unconfirmed"
                ):
                    try:
                        await self._cleanup_one_shard(
                            final, shard, f"gate_cleanup_{final.state.value}"
                        )
                    except (asyncio.CancelledError, TemporalCancelledError):
                        raise
                    except Exception:
                        logger.warning(
                            "gate cleanup deferred run=%s shard=%s",
                            run_id,
                            shard.shard_id,
                        )
            shards = [
                s
                for s in await self._deps.store.list_shards(self.instance_id, run_id)
                if s.attempt == attempt
            ]

        if final.state in TERMINAL_STATES:
            self._deps.halted_run_ids.discard(run_id)
        gate_passed = bool(
            final.state == RunState.PROPOSED
            and can_propose
            and local_all_passed
            and artifact_finalize_ok
            and not current.cancel_requested
            and not current.dormant
        )
        if recorder is None:
            return {
                "state": final.state.value,
                "run_id": run_id,
                "evidence_id": ledger_handle,
                "all_passed": gate_passed,
                "shards": [s.model_dump(mode="json") for s in shards],
            }
        result = {
            "state": final.state.value,
            "run_id": run_id,
            "evidence_id": (ev_summary.get("evidence_id") if ev_summary else None),
            "all_passed": bool(gate_passed and evidence_gate_ok),
            "shards": [s.model_dump(mode="json") for s in shards],
        }
        if ev_summary is not None:
            result["bundle_sha256"] = ev_summary.get("bundle_sha256")
            result["bundle_status"] = ev_summary.get("bundle_status")
        result["ledger_artifact_handle"] = ledger_handle
        return result

    @activity.defn(name="orchestration.cancel_run_work")
    async def cancel_run_work(
        self,
        run_id: str,
        reason: str,
        term_grace_seconds: float,
        total_shards: int | None = None,
        started_shards: int | None = None,
    ) -> dict[str, Any]:
        """Stop queued shards, TERM/KILL active work, revoke creds, keep evidence."""
        if len(self._deps.halted_run_ids) >= 4096:
            for candidate in list(self._deps.halted_run_ids):
                existing = await self._deps.store.get_run(self.instance_id, candidate)
                if existing is None or existing.state in TERMINAL_STATES:
                    self._deps.halted_run_ids.discard(candidate)
        self._deps.halted_run_ids.add(run_id)
        summary = await self._deps.reconciler.cancel_run(
            instance_id=self.instance_id,
            run_id=run_id,
            reason=reason,
            term_grace_seconds=term_grace_seconds,
            total_shards=total_shards,
            started_shards=started_shards,
        )
        await self._deps.store.append_audit(
            instance_id=self.instance_id,
            actor="temporal",
            roles=["temporal_worker"],
            action="run.cancel.cleanup",
            target_id=run_id,
            outcome="succeeded",
            reason=(
                f"queued_stopped={summary.queued_shards_stopped} "
                f"active_terminated={summary.active_shards_terminated} "
                f"term={summary.term_signals} kill={summary.kill_signals} "
                f"vms_destroyed={summary.vms_destroyed} "
                f"creds_revoked={summary.credentials_revoked}"
            ),
            request_digest=canonical_sha256(
                {"run_id": run_id, "reason": reason, "action": "cancel"}
            ),
            occurred_at=self._deps.clock.now_iso(),
        )
        return summary.model_dump(mode="json")

    @activity.defn(name="orchestration.reconcile_orphans")
    async def reconcile_orphans(
        self, instance_id: str, ttl_seconds: int = 300
    ) -> dict[str, Any]:
        """Run one TTL-backed orphan and unknown-outcome reconciliation sweep."""
        if instance_id != self.instance_id:
            raise ApplicationError(
                "cross-instance reconciliation denied",
                type="cross_instance_access_denied",
                non_retryable=True,
            )
        report = await self._deps.reconciler.sweep(
            instance_id=instance_id, ttl_seconds=ttl_seconds
        )
        return report.model_dump(mode="json")

    @activity.defn(name="orchestration.notify_run")
    async def notify_run(self, run_id: str, event: str) -> None:
        """Send an idempotent notification through the ledger."""
        run = await self._load_run(run_id)
        identity = IdempotencyIdentity(
            instance_id=self.instance_id,
            run_id=run_id,
            attempt=1,
            idempotency_key=f"{run.idempotency_key}:notify:{event}",
            request_sha256=run.input_digest,
        )
        await self._run_effect(
            run=run,
            kind=SideEffectKind.NOTIFICATION,
            identity=identity,
            request_digest=run.input_digest,
            call=lambda: self._deps.provider.notify(
                identity=identity, event=event, summary=f"run {run_id} {event}"
            ),
        )

    @activity.defn(name="orchestration.inference")
    async def inference(self, run_id: str) -> None:
        """Fail closed: inference is disabled in M0/M1 (FR-003-10)."""
        try:
            self._deps.ledger.assert_enabled(SideEffectKind.INFERENCE)
        except FailClosedError as exc:
            raise _non_retryable(exc) from exc
        raise ApplicationError(
            "inference disabled",
            type="feature_disabled_fail_closed",
            non_retryable=True,
        )

    @activity.defn(name="orchestration.proposal_write")
    async def proposal_write(self, run_id: str) -> None:
        """Fail closed: proposal writes are disabled in M0/M1 (FR-003-10)."""
        try:
            self._deps.ledger.assert_enabled(SideEffectKind.PROPOSAL_WRITE)
        except FailClosedError as exc:
            raise _non_retryable(exc) from exc
        raise ApplicationError(
            "proposal_write disabled",
            type="feature_disabled_fail_closed",
            non_retryable=True,
        )


__all__ = ["ActivityDeps", "OrchestrationActivities"]
