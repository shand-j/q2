"""Transactional side-effect ownership ledger (FR-003-03, FR-003-10, INV-004)."""

from __future__ import annotations

from qaas.contracts.adapter_spi import AdapterError, IdempotencyIdentity
from qaas.contracts.common import ErrorClass, Sha256Digest
from qaas.orchestration.db import OrchestrationStore
from qaas.orchestration.errors import (
    CrossInstanceAccessError,
    FailClosedError,
    IdempotencyConflictError,
    InvalidTransitionError,
    UnknownOutcomeError,
)
from qaas.orchestration.models import (
    Clock,
    EffectOwner,
    EffectPolicy,
    IdempotencyStrategy,
    SideEffectKind,
    SideEffectRecord,
    SideEffectState,
    SystemClock,
    deterministic_id,
    parse_iso,
    shift_iso,
)
from qaas.orchestration.telemetry import OrchestrationTelemetry

EFFECT_POLICIES: dict[SideEffectKind, EffectPolicy] = {
    SideEffectKind.SANDBOX_CREATE: EffectPolicy(
        kind=SideEffectKind.SANDBOX_CREATE,
        activity_name="orchestration.provision_shard",
        strategy=IdempotencyStrategy.QUERY_BEFORE_CREATE,
    ),
    SideEffectKind.COMMAND_START: EffectPolicy(
        kind=SideEffectKind.COMMAND_START,
        activity_name="orchestration.execute_shard",
        strategy=IdempotencyStrategy.PROVIDER_KEY,
    ),
    SideEffectKind.TEST_EXECUTE: EffectPolicy(
        kind=SideEffectKind.TEST_EXECUTE,
        activity_name="orchestration.execute_shard",
        strategy=IdempotencyStrategy.PROVIDER_KEY,
    ),
    SideEffectKind.ARTIFACT_FINALIZE: EffectPolicy(
        kind=SideEffectKind.ARTIFACT_FINALIZE,
        activity_name="orchestration.finalize_run",
        strategy=IdempotencyStrategy.APPEND_ONLY_DIGEST,
    ),
    SideEffectKind.NOTIFICATION: EffectPolicy(
        kind=SideEffectKind.NOTIFICATION,
        activity_name="orchestration.notify_run",
        strategy=IdempotencyStrategy.PROVIDER_KEY,
    ),
    SideEffectKind.CREDENTIAL_ISSUE: EffectPolicy(
        kind=SideEffectKind.CREDENTIAL_ISSUE,
        activity_name="orchestration.provision_shard",
        strategy=IdempotencyStrategy.QUERY_BEFORE_CREATE,
    ),
    SideEffectKind.CREDENTIAL_REVOKE: EffectPolicy(
        kind=SideEffectKind.CREDENTIAL_REVOKE,
        activity_name="orchestration.cancel_run_work",
        strategy=IdempotencyStrategy.PROVIDER_KEY,
    ),
    SideEffectKind.SANDBOX_DESTROY: EffectPolicy(
        kind=SideEffectKind.SANDBOX_DESTROY,
        activity_name="orchestration.cancel_run_work",
        strategy=IdempotencyStrategy.PROVIDER_KEY,
    ),
    SideEffectKind.INFERENCE: EffectPolicy(
        kind=SideEffectKind.INFERENCE,
        activity_name="orchestration.inference",
        strategy=IdempotencyStrategy.DISABLED_FAIL_CLOSED,
        enabled_in_m1=False,
    ),
    SideEffectKind.PROPOSAL_WRITE: EffectPolicy(
        kind=SideEffectKind.PROPOSAL_WRITE,
        activity_name="orchestration.proposal_write",
        strategy=IdempotencyStrategy.DISABLED_FAIL_CLOSED,
        enabled_in_m1=False,
    ),
}

_TERMINAL_REPLAY_STATES = frozenset(
    {
        SideEffectState.SUCCEEDED,
        SideEffectState.RECONCILED,
        SideEffectState.COMPENSATED,
    }
)


class SideEffectLedger:
    """Assigns one durable Temporal owner and idempotency strategy per effect.

    Every external call follows ``begin -> provider call -> succeed/fail``.
    A worker crash after dispatch leaves the entry ``in_flight`` (or
    ``unknown`` on timeout); re-entry after lease expiry reuses the original
    ``IdempotencyIdentity`` and ``effect_id`` rather than minting a new effect.
    Unknown outcomes must be resolved by :mod:`qaas.orchestration.reconcile`
    querying the original identity before any new effect is permitted.
    """

    def __init__(
        self,
        store: OrchestrationStore,
        *,
        agents_enabled: bool = False,
        lease_seconds: float = 60.0,
        telemetry: OrchestrationTelemetry | None = None,
        clock: Clock | None = None,
    ) -> None:
        """Initialize the ledger over a transactional store."""
        self._store = store
        self._agents_enabled = agents_enabled
        self._lease_seconds = lease_seconds
        self._telemetry = telemetry or OrchestrationTelemetry.noop()
        self._clock = clock or SystemClock()

    def policy_for(self, kind: SideEffectKind) -> EffectPolicy:
        """Return the single-owner policy assigned to ``kind``."""
        return EFFECT_POLICIES[kind]

    def assert_enabled(self, kind: SideEffectKind) -> EffectPolicy:
        """Fail closed on disabled M0/M1 effects (inference, proposal write)."""
        policy = EFFECT_POLICIES[kind]
        if not policy.enabled_in_m1 and not self._agents_enabled:
            msg = (
                f"side effect {kind.value} is disabled in M0/M1 "
                "(agent_authoring=false, inference fail_closed)"
            )
            raise FailClosedError(msg)
        if policy.strategy == IdempotencyStrategy.DISABLED_FAIL_CLOSED:
            msg = f"side effect {kind.value} has no enabled idempotency strategy"
            raise FailClosedError(msg)
        return policy

    async def begin(
        self,
        *,
        instance_id: str,
        run_id: str,
        kind: SideEffectKind,
        identity: IdempotencyIdentity,
        request_sha256: Sha256Digest,
        previous_effect_id: str | None = None,
        now: str | None = None,
    ) -> tuple[SideEffectRecord, bool]:
        """Reserve an effect and decide whether the caller must dispatch it.

        Returns:
            ``(record, should_dispatch)``. ``should_dispatch`` is ``False``
            when a prior worker already completed the effect or still holds an
            unexpired in-flight lease.
        """
        policy = self.assert_enabled(kind)
        if identity.instance_id != instance_id or identity.run_id != run_id:
            msg = "side-effect identity crosses instance or run boundary"
            raise CrossInstanceAccessError(msg)
        if (
            identity.request_sha256 is not None
            and identity.request_sha256 != request_sha256
        ):
            msg = "identity.request_sha256 does not match effect request digest"
            raise IdempotencyConflictError(msg)

        timestamp = now or self._clock.now_iso()
        effect_id = deterministic_id(
            "effect",
            instance_id,
            run_id,
            str(identity.attempt),
            identity.shard_id or "",
            kind.value,
            identity.idempotency_key,
        )
        candidate = SideEffectRecord(
            effect_id=effect_id,
            instance_id=instance_id,
            run_id=run_id,
            kind=kind,
            owner=policy.owner,
            activity_name=policy.activity_name,
            strategy=policy.strategy,
            identity=identity,
            request_sha256=request_sha256,
            state=SideEffectState.PENDING,
            attempt=identity.attempt,
            previous_effect_id=previous_effect_id,
            created_at=timestamp,
            updated_at=timestamp,
            history=[SideEffectState.PENDING],
        )
        stored = await self._store.insert_effect(candidate)
        if stored.history and stored.history[0] != SideEffectState.PENDING:
            msg = "corrupt side-effect history"
            raise InvalidTransitionError(msg)
        if stored.state in _TERMINAL_REPLAY_STATES:
            confirmed_not_applied = (
                stored.state == SideEffectState.RECONCILED
                and (stored.result or {}).get("reconcile_applied") is False
            )
            if not confirmed_not_applied:
                return stored, False
        if stored.state == SideEffectState.UNKNOWN:
            raise UnknownOutcomeError(
                "effect outcome unknown; reconcile original identity first",
                identity=identity,
            )
        if stored.state == SideEffectState.IN_FLIGHT:
            # Never blindly re-dispatch an in-flight effect, even after lease
            # expiry: the caller must reconcile by original identity first.
            return stored, False
        if stored.state == SideEffectState.FAILED:
            prior_error = stored.error
            transient_not_applied = (
                prior_error is not None
                and prior_error.retryable
                and not prior_error.outcome_unknown
                and prior_error.error_class
                in (ErrorClass.PROVIDER_THROTTLE, ErrorClass.INFRASTRUCTURE_FAILURE)
            )
            if not transient_not_applied:
                msg = (
                    "effect attempt already failed; create a linked attempt "
                    "only if the retry taxonomy permits"
                )
                raise InvalidTransitionError(msg, code="effect_attempt_failed")

        in_flight = stored.model_copy(
            update={
                "state": SideEffectState.IN_FLIGHT,
                "lease_expires_at": shift_iso(timestamp, seconds=self._lease_seconds),
                "updated_at": timestamp,
                "history": [*stored.history, SideEffectState.IN_FLIGHT],
            }
        )
        saved = await self._store.update_effect(in_flight, expected_state=stored.state)
        with self._telemetry.span(
            "qaas.orchestration.side_effect.begin",
            {
                "instance_id": instance_id,
                "run_id": run_id,
                "attempt": identity.attempt,
                "activity": policy.activity_name,
                "side_effect_owner": policy.owner.value,
                "effect_kind": kind.value,
                "idempotency_strategy": policy.strategy.value,
            },
        ):
            pass
        return saved, True

    async def succeed(
        self,
        *,
        instance_id: str,
        effect_id: str,
        provider_handle: str | None,
        result: dict[str, object] | None = None,
        now: str | None = None,
    ) -> SideEffectRecord:
        """Mark an in-flight effect succeeded with its provider handle."""
        current = await self._require(instance_id, effect_id)
        updated = current.model_copy(
            update={
                "state": SideEffectState.SUCCEEDED,
                "provider_handle": provider_handle,
                "result": result,
                "error": None,
                "lease_expires_at": None,
                "updated_at": now or self._clock.now_iso(),
                "history": [*current.history, SideEffectState.SUCCEEDED],
            }
        )
        return await self._store.update_effect(
            updated, expected_state=SideEffectState.IN_FLIGHT
        )

    async def fail(
        self,
        *,
        instance_id: str,
        effect_id: str,
        error: AdapterError,
        now: str | None = None,
    ) -> SideEffectRecord:
        """Record a classified failure, routing unknown outcomes to ``unknown``."""
        if error.outcome_unknown or error.error_class == ErrorClass.UNKNOWN:
            return await self.mark_unknown(
                instance_id=instance_id, effect_id=effect_id, error=error, now=now
            )
        current = await self._require(instance_id, effect_id)
        updated = current.model_copy(
            update={
                "state": SideEffectState.FAILED,
                "error": error,
                "provider_handle": error.details_ref or current.provider_handle,
                "lease_expires_at": None,
                "updated_at": now or self._clock.now_iso(),
                "history": [*current.history, SideEffectState.FAILED],
            }
        )
        return await self._store.update_effect(updated)

    async def mark_unknown(
        self,
        *,
        instance_id: str,
        effect_id: str,
        error: AdapterError,
        now: str | None = None,
    ) -> SideEffectRecord:
        """Mark an effect outcome unknown so reconciliation must query first."""
        current = await self._require(instance_id, effect_id)
        if current.state in _TERMINAL_REPLAY_STATES:
            return current
        updated = current.model_copy(
            update={
                "state": SideEffectState.UNKNOWN,
                "error": error,
                "lease_expires_at": None,
                "updated_at": now or self._clock.now_iso(),
                "history": [*current.history, SideEffectState.UNKNOWN],
            }
        )
        saved = await self._store.update_effect(updated)
        self._telemetry.record_unknown_outcome(
            instance_id=instance_id,
            run_id=current.run_id,
            owner=current.owner.value,
            kind=current.kind.value,
        )
        return saved

    async def mark_reconciled(
        self,
        *,
        instance_id: str,
        effect_id: str,
        applied: bool,
        provider_handle: str | None = None,
        result: dict[str, object] | None = None,
        now: str | None = None,
    ) -> SideEffectRecord:
        """Resolve an unknown effect by querying the original identity."""
        current = await self._require(instance_id, effect_id)
        if current.state in _TERMINAL_REPLAY_STATES:
            return current
        timestamp = now or self._clock.now_iso()
        merged_result = dict(result or {})
        merged_result["reconcile_applied"] = applied
        updated = current.model_copy(
            update={
                "state": SideEffectState.RECONCILED,
                "provider_handle": provider_handle or current.provider_handle,
                "result": merged_result,
                "error": None,
                "lease_expires_at": None,
                "reconciled_at": timestamp,
                "updated_at": timestamp,
                "reconcile_attempts": current.reconcile_attempts + 1,
                "history": [*current.history, SideEffectState.RECONCILED],
            }
        )
        saved = await self._store.update_effect(updated)
        lag = (parse_iso(timestamp) - parse_iso(current.updated_at)).total_seconds()
        self._telemetry.record_reconciliation_lag(
            instance_id=instance_id, lag_seconds=lag
        )
        return saved

    async def compensate(
        self,
        *,
        instance_id: str,
        effect_id: str,
        reason: str,
        now: str | None = None,
    ) -> SideEffectRecord:
        """Mark a succeeded effect compensated (e.g. VM destroyed on cancel)."""
        current = await self._require(instance_id, effect_id)
        if current.state == SideEffectState.COMPENSATED:
            return current
        if current.state not in (
            SideEffectState.SUCCEEDED,
            SideEffectState.RECONCILED,
        ):
            msg = f"cannot compensate effect in state {current.state}"
            raise InvalidTransitionError(msg)
        result = dict(current.result or {})
        result["compensation_reason"] = reason
        updated = current.model_copy(
            update={
                "state": SideEffectState.COMPENSATED,
                "result": result,
                "updated_at": now or self._clock.now_iso(),
                "history": [*current.history, SideEffectState.COMPENSATED],
            }
        )
        return await self._store.update_effect(updated)

    async def get_effect(
        self, instance_id: str, effect_id: str
    ) -> SideEffectRecord | None:
        """Load a ledger entry by ID."""
        return await self._store.get_effect(instance_id, effect_id)

    async def list_effects(
        self,
        instance_id: str,
        run_id: str | None = None,
        *,
        states: tuple[SideEffectState, ...] = (),
    ) -> list[SideEffectRecord]:
        """List ledger entries for an instance, run, or state filter."""
        return await self._store.list_effects(instance_id, run_id, states=states)

    async def _require(self, instance_id: str, effect_id: str) -> SideEffectRecord:
        record = await self._store.get_effect(instance_id, effect_id)
        if record is None:
            msg = f"unknown side effect {effect_id}"
            raise InvalidTransitionError(msg, code="side_effect_not_found")
        return record


__all__ = ["EFFECT_POLICIES", "EffectOwner", "SideEffectLedger"]
