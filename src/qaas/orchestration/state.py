"""Durable run state machine and idempotent intent submission (FR-003-01/02)."""

from __future__ import annotations

from qaas.contracts.canonical import run_spec_sha256
from qaas.contracts.common import RunState
from qaas.contracts.models import RunSpec
from qaas.contracts.state_machine import RunStateMachine, default_state_machine
from qaas.orchestration.db import OrchestrationStore, assert_instance_owned
from qaas.orchestration.errors import (
    CrossInstanceAccessError,
    IdempotencyConflictError,
    InvalidTransitionError,
)
from qaas.orchestration.models import (
    Clock,
    RunRecord,
    RunSubmissionRecord,
    RunTransitionRecord,
    SystemClock,
    deterministic_id,
)
from qaas.orchestration.telemetry import OrchestrationTelemetry


class RunStateService:
    """Owns durable run transitions and idempotent submission linking."""

    def __init__(
        self,
        store: OrchestrationStore,
        *,
        machine: RunStateMachine | None = None,
        telemetry: OrchestrationTelemetry | None = None,
        clock: Clock | None = None,
    ) -> None:
        """Initialize over a transactional store and the v1 state machine."""
        self._store = store
        self._machine = machine or default_state_machine()
        self._telemetry = telemetry or OrchestrationTelemetry.noop()
        self._clock = clock or SystemClock()

    async def submit_intent(
        self,
        *,
        instance_id: str,
        intent_id: str,
        run_spec: RunSpec,
        submitted_by: str,
        causation_id: str,
        policy_version: str,
        submission_id: str | None = None,
        attempt: int = 1,
        now: str | None = None,
    ) -> tuple[RunRecord, RunSubmissionRecord]:
        """Idempotently register an intent keyed on instance, intent, and key.

        Duplicate submissions with the same canonical RunSpec digest link a new
        ``RunSubmissionRecord`` to the original ``run_id`` without appending any
        state transition. Reusing the key with a different digest fails closed.

        Returns:
            The durable run and this caller's linked submission record.
        """
        if run_spec.instance_id != instance_id:
            msg = "RunSpec instance_id does not match caller instance"
            raise CrossInstanceAccessError(msg)
        if run_spec.intent_id != intent_id:
            msg = "RunSpec intent_id does not match submitted intent_id"
            raise CrossInstanceAccessError(msg)

        timestamp = now or self._clock.now_iso()
        digest = run_spec_sha256(run_spec)
        run = RunRecord(
            instance_id=instance_id,
            run_id=run_spec.run_id,
            intent_id=intent_id,
            event_id=run_spec.event_id,
            idempotency_key=run_spec.idempotency_key,
            state=self._machine.initial_state,
            policy_version=policy_version,
            input_digest=digest,
            run_spec=run_spec.canonical_wire_dict(),
            created_by=submitted_by,
            causation_id=causation_id,
            created_at=timestamp,
            updated_at=timestamp,
            attempt=attempt,
        )
        submission = RunSubmissionRecord(
            submission_id=submission_id
            or deterministic_id(
                "submission",
                instance_id,
                intent_id,
                run_spec.idempotency_key,
                "1",
            ),
            instance_id=instance_id,
            intent_id=intent_id,
            idempotency_key=run_spec.idempotency_key,
            run_id=run.run_id,
            submitted_by=submitted_by,
            request_sha256=digest,
            submitted_at=timestamp,
            is_duplicate=False,
        )
        stored_run, stored_submission, created = await self._store.get_or_create_run(
            run, submission
        )
        if not created:
            self._telemetry.record_duplicate_submission(
                instance_id=instance_id, run_id=stored_run.run_id
            )
        return stored_run, stored_submission

    async def transition(
        self,
        *,
        instance_id: str,
        run_id: str,
        to_state: RunState,
        actor: str,
        causation_id: str,
        policy_version: str,
        input_digest: str | None = None,
        occurred_at: str | None = None,
        extra_updates: dict[str, object] | None = None,
    ) -> RunTransitionRecord:
        """Apply one guarded state transition durably and idempotently.

        Replaying the same ``(to_state, actor, causation_id)`` after a worker
        crash returns the already-persisted transition instead of appending a
        duplicate history entry.

        Returns:
            The persisted transition record.
        """
        run = await assert_instance_owned(self._store, instance_id, run_id)
        if input_digest is not None and input_digest != run.input_digest:
            msg = "transition input digest does not match durable run digest"
            raise IdempotencyConflictError(msg)

        history = await self._store.list_transitions(instance_id, run_id)
        for prior in history:
            if (
                prior.to_state == to_state
                and prior.actor == actor
                and prior.causation_id == causation_id
            ):
                return prior

        decision = self._machine.evaluate(run.state, to_state, actor)
        if not decision.allowed:
            raise InvalidTransitionError(decision.reason)
        guard = decision.reason.split("permitted under guard ", 1)[-1]
        sequence = len(history) + 1
        timestamp = occurred_at or self._clock.now_iso()
        record = RunTransitionRecord(
            transition_id=deterministic_id(
                "transition", instance_id, run_id, str(sequence), causation_id
            ),
            instance_id=instance_id,
            run_id=run_id,
            sequence=sequence,
            from_state=run.state,
            to_state=to_state,
            guard=guard,
            actor=actor,
            causation_id=causation_id,
            policy_version=policy_version,
            input_digest=run.input_digest,
            occurred_at=timestamp,
        )
        updates: dict[str, object] = {
            "state": to_state,
            "updated_at": timestamp,
            **(extra_updates or {}),
        }
        updated = run.model_copy(update=updates)
        try:
            await self._store.save_run(
                updated, expected_version=run.version, transition=record
            )
        except InvalidTransitionError as exc:
            if exc.code != "concurrent_run_update":
                raise
            replayed = await self._store.list_transitions(instance_id, run_id)
            for prior in replayed:
                if (
                    prior.to_state == to_state
                    and prior.actor == actor
                    and prior.causation_id == causation_id
                ):
                    return prior
            raise
        with self._telemetry.span(
            "qaas.orchestration.transition",
            {
                "instance_id": instance_id,
                "run_id": run_id,
                "from_state": run.state.value,
                "to_state": to_state.value,
                "actor": actor,
                "guard": guard,
            },
        ):
            pass
        return record

    async def request_cancel(
        self,
        *,
        instance_id: str,
        run_id: str,
        requested_by: str,
        reason: str,
        causation_id: str,
        policy_version: str,
        term_grace_seconds: float | None = None,
        occurred_at: str | None = None,
    ) -> RunRecord:
        """Persist cancellation atomically and transition the run to CANCELLED.

        Returns:
            The updated durable run record.
        """
        run = await assert_instance_owned(self._store, instance_id, run_id)
        if run.state == RunState.CANCELLED and run.cancel_requested:
            return run
        timestamp = occurred_at or self._clock.now_iso()
        await self.transition(
            instance_id=instance_id,
            run_id=run_id,
            to_state=RunState.CANCELLED,
            actor="authenticated_caller",
            causation_id=causation_id,
            policy_version=policy_version,
            occurred_at=timestamp,
            extra_updates={
                "cancel_requested": True,
                "cancellation_reason": reason,
                "cancelled_by": requested_by,
                "cancel_persisted_at": timestamp,
                "cancel_persisted_monotonic": self._clock.monotonic(),
                "cancel_term_grace_seconds": term_grace_seconds,
                "dormant": False,
            },
        )
        return await assert_instance_owned(self._store, instance_id, run_id)

    async def mark_cancel_observed(self, instance_id: str, run_id: str) -> None:
        """Record the first observation of durable cancellation by active work."""
        run = await self._store.get_run(instance_id, run_id)
        if run is None or run.cancel_observed_monotonic is not None:
            return
        observed = run.model_copy(
            update={
                "cancel_observed_monotonic": self._clock.monotonic(),
                "updated_at": self._clock.now_iso(),
            }
        )
        try:
            await self._store.save_run(observed, expected_version=run.version)
        except InvalidTransitionError as exc:
            if exc.code != "concurrent_run_update":
                raise

    async def mark_dormant(
        self,
        *,
        instance_id: str,
        run_id: str,
        reason: str,
        causation_id: str,
        policy_version: str,
    ) -> RunRecord:
        """Park a wait-expired run in a dormant state holding zero resources."""
        run = await assert_instance_owned(self._store, instance_id, run_id)
        timestamp = self._clock.now_iso()
        updated = run.model_copy(
            update={
                "dormant": True,
                "dormant_reason": reason,
                "updated_at": timestamp,
            }
        )
        saved = await self._store.save_run(updated, expected_version=run.version)
        await self._store.append_audit(
            instance_id=instance_id,
            actor="temporal",
            roles=["temporal_worker"],
            action="run.dormant",
            target_id=run_id,
            outcome="succeeded",
            reason=f"{reason} ({causation_id}, policy {policy_version})",
            request_digest=run.input_digest,
            occurred_at=timestamp,
        )
        return saved

    async def history(self, instance_id: str, run_id: str) -> list[RunTransitionRecord]:
        """Return the immutable transition history for ``run_id``."""
        return await self._store.list_transitions(instance_id, run_id)


__all__ = ["RunStateService"]
