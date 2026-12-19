"""Deterministic Temporal workflow definitions (FR-003-01..09).

Workflow code contains no wall-clock reads, randomness, UUIDv4 generation, or
I/O. Approval and capacity waits use Temporal durable timers
(``workflow.wait_condition(..., timeout=...)``), holding zero worker threads,
model sessions, or sandbox VMs while suspended. Cancellation is delivered by
signal, immediately halts new shard scheduling, cancels in-flight activities
(``WAIT_CANCELLATION_COMPLETED``), and runs TERM/KILL cleanup via activities.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any, cast

from temporalio import workflow
from temporalio.common import RetryPolicy
from temporalio.exceptions import (
    ActivityError,
    ApplicationError,
    WorkflowAlreadyStartedError,
)

_TERMINAL_STATE_VALUES = frozenset(
    {"PROPOSED", "REJECTED", "FAILED", "CANCELLED", "QUARANTINED"}
)

_NON_RETRYABLE = [
    "cancelled",
    "run_dormant",
    "run_terminal",
    "budget_exceeded",
    "idempotency_conflict",
    "unknown_outcome_reconcile_required",
    "feature_disabled_fail_closed",
    "cross_instance_access_denied",
    "unauthorized_role",
    "invalid_state_transition",
    "repeated_failure_signature",
    "product_failure",
    "test_failure",
    "missing_context",
    "security_signal",
    "unknown",
    "malformed_response",
    "effect_attempt_failed",
    "run_not_found",
    "invalid_shard_ordinal",
]


@dataclass
class RunWorkflowInput:
    """Deterministic input for one durable factory run."""

    instance_id: str
    run_id: str
    causation_id: str
    policy_version: str
    input_digest: str
    attempt: int = 1
    shard_count: int = 1
    max_concurrent_shards: int = 1
    require_approval: bool = False
    approval_timeout_seconds: int = 300
    capacity_timeout_seconds: int = 300
    approval_on_timeout: str = "reject"
    capacity_on_timeout: str = "reject"
    notify_on_complete: bool = True
    term_grace_seconds: float = 10.0
    execution_timeout_seconds: int = 1800


@dataclass
class _ShardPoolState:
    next_ordinal: int = 1
    tasks: list[asyncio.Task[None]] = field(default_factory=list)


@workflow.defn(name="qaas.deterministic-run")
class DeterministicRunWorkflow:
    """Durable 13-state deterministic run workflow owned exclusively by Temporal."""

    def __init__(self) -> None:
        """Initialize replay-safe workflow signal and progress state."""
        self._cancel_requested = False
        self._cancel_reason = "cancel_requested"
        self._term_grace_seconds: float | None = None
        self._halt_shards = False
        self._approval_decision: tuple[str, str] | None = None
        self._capacity_granted = False
        self._stage = "initialized"
        self._started_shards = 0
        self._completed_shards = 0
        self._pool = _ShardPoolState()

    @workflow.signal(name="cancel")
    def cancel(self, reason: str, term_grace_seconds: float | None = None) -> None:
        """Stop scheduling new shards; active activities observe durable cancel."""
        self._cancel_requested = True
        self._cancel_reason = reason
        if term_grace_seconds is not None:
            self._term_grace_seconds = term_grace_seconds

    @workflow.signal(name="approve")
    def approve(self, approver: str) -> None:
        """Record an authenticated approval decision."""
        if self._approval_decision is None:
            self._approval_decision = ("approved", approver)

    @workflow.signal(name="reject")
    def reject(self, approver: str, reason: str) -> None:
        """Record an authenticated rejection decision."""
        if self._approval_decision is None:
            self._approval_decision = ("rejected", f"{approver}:{reason}")

    @workflow.signal(name="capacity_granted")
    def capacity_granted(self) -> None:
        """Release a run waiting for sandbox/shard capacity."""
        self._capacity_granted = True

    @workflow.query(name="snapshot")
    def snapshot(self) -> dict[str, Any]:
        """Return a read-only snapshot of workflow progress."""
        return {
            "stage": self._stage,
            "cancel_requested": self._cancel_requested,
            "approval_decision": self._approval_decision,
            "capacity_granted": self._capacity_granted,
            "started_shards": self._started_shards,
            "completed_shards": self._completed_shards,
        }

    def _is_cancelled(self) -> bool:
        return self._cancel_requested

    def _get_approval_decision(self) -> tuple[str, str] | None:
        return self._approval_decision

    def _transient_retry_policy(self) -> RetryPolicy:
        return RetryPolicy(
            initial_interval=timedelta(seconds=1),
            maximum_interval=timedelta(seconds=10),
            backoff_coefficient=2.0,
            maximum_attempts=3,
            non_retryable_error_types=list(_NON_RETRYABLE),
        )

    async def _cancel_cleanup(self, inp: RunWorkflowInput) -> dict[str, Any]:
        self._stage = "cancelling"
        if self._pool.tasks:
            await asyncio.gather(*self._pool.tasks, return_exceptions=True)
        grace = (
            self._term_grace_seconds
            if self._term_grace_seconds is not None
            else inp.term_grace_seconds
        )
        summary = await workflow.execute_activity(
            "orchestration.cancel_run_work",
            args=[
                inp.run_id,
                self._cancel_reason,
                grace,
                inp.shard_count,
                self._started_shards,
            ],
            start_to_close_timeout=timedelta(seconds=60),
            retry_policy=RetryPolicy(maximum_attempts=3),
        )
        self._stage = "CANCELLED"
        return {"state": "CANCELLED", "run_id": inp.run_id, "cancellation": summary}

    async def _run_shard(self, inp: RunWorkflowInput, ordinal: int) -> None:
        provisioned = await workflow.execute_activity(
            "orchestration.provision_shard",
            args=[inp.run_id, inp.attempt, ordinal, inp.shard_count],
            start_to_close_timeout=timedelta(seconds=420),
            retry_policy=self._transient_retry_policy(),
            cancellation_type=workflow.ActivityCancellationType.WAIT_CANCELLATION_COMPLETED,
        )
        if self._is_cancelled():
            return
        exec_timeout_seconds = max(
            2100, int(inp.execution_timeout_seconds or 1800) + 300
        )
        await workflow.execute_activity(
            "orchestration.execute_shard",
            args=[inp.run_id, inp.attempt, provisioned["shard_id"]],
            start_to_close_timeout=timedelta(seconds=exec_timeout_seconds),
            heartbeat_timeout=timedelta(seconds=60),
            retry_policy=self._transient_retry_policy(),
            cancellation_type=workflow.ActivityCancellationType.WAIT_CANCELLATION_COMPLETED,
        )
        self._completed_shards += 1

    def _is_halting(self) -> bool:
        return self._halt_shards

    async def _shard_worker(self, inp: RunWorkflowInput, worker_index: int = 0) -> None:
        while not self._is_cancelled() and not self._is_halting():
            ordinal = self._pool.next_ordinal
            if ordinal > inp.shard_count:
                return
            self._pool.next_ordinal += 1
            self._started_shards += 1
            try:
                await self._run_shard(inp, ordinal)
            except ActivityError as exc:
                cause = exc.cause
                if (
                    isinstance(cause, ApplicationError)
                    and cause.non_retryable
                    and cause.type != "cancelled"
                ):
                    self._halt_shards = True
                raise
            except ApplicationError as exc:
                if exc.non_retryable and exc.type != "cancelled":
                    self._halt_shards = True
                raise

    async def _finalize_settled(self, inp: RunWorkflowInput) -> dict[str, Any]:
        """Run bounded ``finalize_run`` retries with terminal fallback."""
        try:
            result = cast(
                "dict[str, Any]",
                await workflow.execute_activity(
                    "orchestration.finalize_run",
                    args=[inp.run_id, inp.attempt],
                    start_to_close_timeout=timedelta(seconds=120),
                    retry_policy=RetryPolicy(
                        initial_interval=timedelta(seconds=1),
                        maximum_interval=timedelta(seconds=5),
                        backoff_coefficient=2.0,
                        maximum_attempts=3,
                        non_retryable_error_types=list(_NON_RETRYABLE),
                    ),
                    cancellation_type=workflow.ActivityCancellationType.WAIT_CANCELLATION_COMPLETED,
                ),
            )
            if result.get("state") in _TERMINAL_STATE_VALUES:
                return result
        except Exception:
            if self._is_cancelled():
                raise
            self._stage = "finalize_retry_exhausted"
        return cast(
            "dict[str, Any]",
            await workflow.execute_activity(
                "orchestration.finalize_run",
                args=[inp.run_id, inp.attempt, True],
                start_to_close_timeout=timedelta(seconds=60),
                retry_policy=RetryPolicy(
                    maximum_attempts=2, non_retryable_error_types=["cancelled"]
                ),
                cancellation_type=workflow.ActivityCancellationType.WAIT_CANCELLATION_COMPLETED,
            ),
        )

    async def _execute_shards(self, inp: RunWorkflowInput) -> dict[str, Any] | None:
        self._stage = "executing"
        await workflow.execute_activity(
            "orchestration.mark_executing",
            args=[inp.run_id, inp.attempt],
            start_to_close_timeout=timedelta(seconds=30),
            retry_policy=self._transient_retry_policy(),
        )
        workers = min(max(1, inp.max_concurrent_shards), max(1, inp.shard_count))
        self._pool = _ShardPoolState(
            next_ordinal=1,
            tasks=[
                asyncio.create_task(self._shard_worker(inp, idx))
                for idx in range(workers)
            ],
        )
        await workflow.wait(
            list(self._pool.tasks),
            return_when=asyncio.FIRST_EXCEPTION,
        )
        if self._is_cancelled():
            return await self._cancel_cleanup(inp)
        errors: list[BaseException] = []
        for task in self._pool.tasks:
            if not task.done() or task.cancelled():
                continue
            task_exc = task.exception()
            if task_exc is not None:
                errors.append(task_exc)
        fatal: BaseException | None = errors[0] if errors else None
        if fatal is not None or self._halt_shards:
            self._halt_shards = True
            self._stage = "halting_shards"
            try:
                await workflow.execute_activity(
                    "orchestration.cancel_run_work",
                    args=[
                        inp.run_id,
                        "non_retryable_shard_failure_halt",
                        min(max(0.0, float(inp.term_grace_seconds)), 5.0),
                        inp.shard_count,
                        self._started_shards,
                    ],
                    start_to_close_timeout=timedelta(seconds=90),
                    retry_policy=RetryPolicy(
                        initial_interval=timedelta(seconds=1),
                        maximum_interval=timedelta(seconds=5),
                        maximum_attempts=2,
                        non_retryable_error_types=["cancelled"],
                    ),
                    cancellation_type=workflow.ActivityCancellationType.WAIT_CANCELLATION_COMPLETED,
                )
            except Exception:
                self._stage = "halt_cleanup_deferred_to_finalize"
            await asyncio.gather(*self._pool.tasks, return_exceptions=True)
            if self._is_cancelled():
                return await self._cancel_cleanup(inp)
            run_state = await self._finalize_settled(inp)
            if run_state.get("state") in _TERMINAL_STATE_VALUES:
                return run_state
            if fatal is not None:
                raise fatal
            return run_state
        return None

    async def _wait_for_capacity(self, inp: RunWorkflowInput) -> str:
        if self._is_cancelled():
            return "CANCELLED"
        self._stage = "waiting_capacity"
        try:
            await workflow.wait_condition(
                lambda: self._capacity_granted or self._is_cancelled(),
                timeout=timedelta(seconds=inp.capacity_timeout_seconds),
            )
            resumed = True
        except TimeoutError:
            resumed = False
        if self._is_cancelled():
            return "CANCELLED"
        return cast(
            "str",
            await workflow.execute_activity(
                "orchestration.resolve_wait",
                args=[
                    inp.run_id,
                    "capacity",
                    "granted" if self._capacity_granted else "expired",
                    "caller" if self._capacity_granted else "timer",
                    not resumed,
                ],
                start_to_close_timeout=timedelta(seconds=30),
            ),
        )

    async def _wait_for_approval(self, inp: RunWorkflowInput) -> str:
        if self._is_cancelled():
            return "CANCELLED"
        self._stage = "waiting_approval"
        try:
            await workflow.wait_condition(
                lambda: (
                    self._get_approval_decision() is not None or self._is_cancelled()
                ),
                timeout=timedelta(seconds=inp.approval_timeout_seconds),
            )
            decided = True
        except TimeoutError:
            decided = False
        if self._is_cancelled():
            return "CANCELLED"
        decision, approver = self._get_approval_decision() or ("expired", "timer")
        return cast(
            "str",
            await workflow.execute_activity(
                "orchestration.resolve_wait",
                args=[inp.run_id, "approval", decision, approver, not decided],
                start_to_close_timeout=timedelta(seconds=30),
            ),
        )

    @workflow.run
    async def run(self, inp: RunWorkflowInput) -> dict[str, Any]:
        """Execute policy check, durable waits, bounded shards, and evaluation."""
        self._stage = "policy_check"
        state = await workflow.execute_activity(
            "orchestration.policy_check",
            args=[inp.run_id],
            start_to_close_timeout=timedelta(seconds=30),
            retry_policy=self._transient_retry_policy(),
        )
        if state in _TERMINAL_STATE_VALUES:
            self._stage = state
            return {"state": state, "run_id": inp.run_id}
        if self._is_cancelled():
            return await self._cancel_cleanup(inp)

        if state in ("POLICY_CHECKED", "WAITING_CAPACITY"):
            self._stage = "capacity_check"
            should_wait = state == "WAITING_CAPACITY"
            if state == "POLICY_CHECKED":
                cap_decision = await workflow.execute_activity(
                    "orchestration.check_capacity",
                    args=[inp.run_id, inp.attempt],
                    start_to_close_timeout=timedelta(seconds=30),
                    retry_policy=self._transient_retry_policy(),
                )
                if cap_decision == "failed":
                    self._stage = "FAILED"
                    return {"state": "FAILED", "run_id": inp.run_id}
                if cap_decision == "wait":
                    await workflow.execute_activity(
                        "orchestration.open_wait",
                        args=[
                            inp.run_id,
                            "capacity",
                            inp.capacity_timeout_seconds,
                            inp.capacity_on_timeout,
                            "PROVISIONING",
                        ],
                        start_to_close_timeout=timedelta(seconds=30),
                    )
                    should_wait = True
            if should_wait:
                state = await self._wait_for_capacity(inp)
                if state == "CANCELLED":
                    return await self._cancel_cleanup(inp)
                if state in ("FAILED", "DORMANT"):
                    self._stage = state
                    return {"state": state, "run_id": inp.run_id}

        if inp.require_approval or state == "WAITING_APPROVAL":
            if state != "WAITING_APPROVAL":
                await workflow.execute_activity(
                    "orchestration.open_wait",
                    args=[
                        inp.run_id,
                        "approval",
                        inp.approval_timeout_seconds,
                        inp.approval_on_timeout,
                        "PROVISIONING",
                    ],
                    start_to_close_timeout=timedelta(seconds=30),
                )
            state = await self._wait_for_approval(inp)
            if state == "CANCELLED":
                return await self._cancel_cleanup(inp)
            if state in ("REJECTED", "FAILED", "DORMANT", "PROPOSED"):
                self._stage = state
                return {"state": state, "run_id": inp.run_id}

        shard_result = await self._execute_shards(inp)
        if shard_result is not None:
            self._stage = str(shard_result.get("state", "completed"))
            return shard_result

        self._stage = "finalizing"
        result = await self._finalize_settled(inp)
        if inp.notify_on_complete:
            await workflow.execute_activity(
                "orchestration.notify_run",
                args=[inp.run_id, str(result.get("state", "completed"))],
                start_to_close_timeout=timedelta(seconds=30),
                retry_policy=self._transient_retry_policy(),
            )
        self._stage = str(result.get("state", "completed"))
        return result


@workflow.defn(name="qaas.orphan-reconciler")
class OrphanReconcilerWorkflow:
    """Long-lived TTL backstop workflow running periodic reconciliation sweeps."""

    def __init__(self) -> None:
        """Initialize sweep counter."""
        self._sweeps = 0

    @workflow.query(name="sweeps")
    def sweeps(self) -> int:
        """Return the number of completed reconciliation sweeps."""
        return self._sweeps

    @workflow.run
    async def run(self, instance_id: str, interval_seconds: int = 60) -> None:
        """Run reconciliation sweeps forever until Temporal cancels the workflow."""
        while True:
            await workflow.execute_activity(
                "orchestration.reconcile_orphans",
                args=[instance_id, max(1, interval_seconds * 5)],
                start_to_close_timeout=timedelta(seconds=60),
                retry_policy=RetryPolicy(maximum_attempts=3),
            )
            self._sweeps += 1
            await workflow.sleep(timedelta(seconds=interval_seconds))


async def ensure_workflow_started(
    client: Any,
    *,
    workflow_id: str,
    task_queue: str,
    inp: RunWorkflowInput,
    task_timeout: timedelta = timedelta(seconds=5),
) -> bool:
    """Start ``DeterministicRunWorkflow`` idempotently by deterministic ID.

    Returns:
        ``True`` if a new execution was started, ``False`` if it already exists.
    """
    try:
        await client.start_workflow(
            DeterministicRunWorkflow.run,
            inp,
            id=workflow_id,
            task_queue=task_queue,
            task_timeout=task_timeout,
        )
    except WorkflowAlreadyStartedError:
        return False
    return True


__all__ = [
    "DeterministicRunWorkflow",
    "OrphanReconcilerWorkflow",
    "RunWorkflowInput",
    "ensure_workflow_started",
]
