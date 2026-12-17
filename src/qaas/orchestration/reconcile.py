"""Asynchronous unknown-outcome and TTL orphan reconciliation (FR-003-08/09)."""

from __future__ import annotations

from typing import Any

from qaas.contracts.adapter_spi import IdempotencyIdentity
from qaas.contracts.canonical import canonical_sha256
from qaas.contracts.common import RunState, ShardStatus
from qaas.contracts.models import InstanceConfig, RunSpec
from qaas.orchestration.db import OrchestrationStore
from qaas.orchestration.ledger import SideEffectLedger
from qaas.orchestration.models import (
    CancellationSummary,
    Clock,
    CredentialRecord,
    ReconcileReport,
    ShardPhase,
    SideEffectKind,
    SideEffectRecord,
    SideEffectState,
    SystemClock,
    WaitKind,
    WaitTimeoutAction,
    ephemeral_secret_ref,
    parse_iso,
    shift_iso,
)
from qaas.orchestration.ports import EffectProvider
from qaas.orchestration.state import RunStateService
from qaas.orchestration.telemetry import OrchestrationTelemetry

TERMINAL_STATES = frozenset(
    {
        RunState.PROPOSED,
        RunState.REJECTED,
        RunState.FAILED,
        RunState.CANCELLED,
        RunState.QUARANTINED,
    }
)


async def terminate_and_cleanup_shard(
    *,
    store: OrchestrationStore,
    ledger: SideEffectLedger,
    provider: EffectProvider,
    instance_id: str,
    run_id: str,
    attempt: int,
    shard_id: str,
    reason: str,
    term_grace_seconds: int | float,
    cancelled: bool,
    now: str,
    preserve_phase: bool = False,
) -> tuple[int, int, int, int, int, list[str]]:
    """Terminate active work (TERM then KILL), revoke credentials, destroy VM.

    Preserves partial evidence references and marks the shard incomplete or
    cancelled without ever classifying missing results as passed (INV-013).

    Returns:
        ``(term_signals, kill_signals, vms_destroyed, credentials_revoked,
        stopped, evidence_refs)``.
    """
    shard = await store.get_shard(instance_id, run_id, attempt, shard_id)
    if shard is None:
        return 0, 0, 0, 0, 0, []

    term_signals = 0
    kill_signals = 0
    vms_destroyed = 0
    credentials_revoked = 0
    stopped = 0
    evidence_refs = list(shard.evidence_refs)

    if shard.phase == ShardPhase.QUEUED:
        stopped = 1
    elif shard.command_handle:
        identity = shard_identity(
            instance_id=instance_id,
            run_id=run_id,
            attempt=attempt,
            shard_id=shard_id,
            idempotency_key=shard.idempotency_key,
        )
        term = await provider.terminate_command(
            identity=identity, command_handle=shard.command_handle, signal="TERM"
        )
        term_signals += 1
        if not term.result.get("terminated", False):
            stopped_in_grace = (
                await provider.wait_command_stopped(
                    command_handle=shard.command_handle,
                    timeout_seconds=float(term_grace_seconds),
                )
                if term_grace_seconds > 0
                else False
            )
            if not stopped_in_grace:
                await provider.terminate_command(
                    identity=identity,
                    command_handle=shard.command_handle,
                    signal="KILL",
                )
                kill_signals += 1

    if shard.credential_id:
        creds = await store.list_credentials(instance_id, run_id)
        matching = [c for c in creds if c.credential_id == shard.credential_id]
        for cred in matching:
            if cred.revoked_at is None:
                identity = shard_identity(
                    instance_id=instance_id,
                    run_id=run_id,
                    attempt=attempt,
                    shard_id=shard_id,
                    idempotency_key=f"{shard.idempotency_key}:revoke",
                )
                await ledger_revoke(
                    ledger=ledger,
                    provider=provider,
                    instance_id=instance_id,
                    run_id=run_id,
                    identity=identity,
                    credential_id=cred.credential_id,
                    reason=reason,
                    now=now,
                )
                await store.upsert_credential(
                    cred.model_copy(update={"revoked_at": now})
                )
                credentials_revoked += 1

    if shard.sandbox_vm_id:
        prior_destroys = [
            e
            for e in await ledger.list_effects(
                instance_id,
                run_id,
                states=(SideEffectState.SUCCEEDED, SideEffectState.RECONCILED),
            )
            if e.kind == SideEffectKind.SANDBOX_DESTROY
            and e.provider_handle == shard.sandbox_vm_id
        ]
        identity = shard_identity(
            instance_id=instance_id,
            run_id=run_id,
            attempt=attempt,
            shard_id=shard_id,
            idempotency_key=f"{shard.idempotency_key}:destroy",
        )
        await ledger_destroy(
            ledger=ledger,
            provider=provider,
            instance_id=instance_id,
            run_id=run_id,
            identity=identity,
            sandbox_vm_id=shard.sandbox_vm_id,
            reason=reason,
            now=now,
        )
        if not prior_destroys:
            vms_destroyed += 1

    if not preserve_phase and shard.phase not in (
        ShardPhase.COMPLETED,
        ShardPhase.INCOMPLETE,
        ShardPhase.CANCELLED,
    ):
        classification = ShardStatus.CANCELLED if cancelled else ShardStatus.INCOMPLETE
        updated = shard.model_copy(
            update={
                "phase": (ShardPhase.CANCELLED if cancelled else ShardPhase.INCOMPLETE),
                "classification": classification,
                "command_handle": None,
                "sandbox_vm_id": None,
                "credential_id": None,
                "evidence_refs": evidence_refs,
                "cleanup_stats": {
                    "term_signals": term_signals,
                    "kill_signals": kill_signals,
                    "vms_destroyed": vms_destroyed,
                    "credentials_revoked": credentials_revoked,
                    "queued_stopped": stopped,
                },
                "updated_at": now,
            }
        )
        await store.upsert_shard(updated)

    return (
        term_signals,
        kill_signals,
        vms_destroyed,
        credentials_revoked,
        stopped,
        evidence_refs,
    )


def shard_identity(
    *,
    instance_id: str,
    run_id: str,
    attempt: int,
    shard_id: str,
    idempotency_key: str,
) -> IdempotencyIdentity:
    """Build a shard-scoped ``IdempotencyIdentity``."""
    return IdempotencyIdentity(
        instance_id=instance_id,
        run_id=run_id,
        attempt=attempt,
        shard_id=shard_id,
        idempotency_key=idempotency_key,
    )


async def ledger_revoke(
    *,
    ledger: SideEffectLedger,
    provider: EffectProvider,
    instance_id: str,
    run_id: str,
    identity: IdempotencyIdentity,
    credential_id: str,
    reason: str,
    now: str,
) -> None:
    """Revoke credentials through the side-effect ledger."""
    digest = canonical_sha256({"credential_id": credential_id, "action": "revoke"})
    record, dispatch = await ledger.begin(
        instance_id=instance_id,
        run_id=run_id,
        kind=SideEffectKind.CREDENTIAL_REVOKE,
        identity=identity,
        request_sha256=digest,
        now=now,
    )
    if dispatch:
        outcome = await provider.revoke_credentials(
            identity=identity, credential_id=credential_id, reason=reason
        )
        if outcome.state == "succeeded":
            await ledger.succeed(
                instance_id=instance_id,
                effect_id=record.effect_id,
                provider_handle=outcome.provider_handle,
                result={**outcome.result, "reason": reason},
                now=now,
            )
        elif outcome.error is not None:
            await ledger.fail(
                instance_id=instance_id,
                effect_id=record.effect_id,
                error=outcome.error,
                now=now,
            )


async def ledger_destroy(
    *,
    ledger: SideEffectLedger,
    provider: EffectProvider,
    instance_id: str,
    run_id: str,
    identity: IdempotencyIdentity,
    sandbox_vm_id: str,
    reason: str,
    now: str,
) -> None:
    """Destroy a sandbox VM through the side-effect ledger and compensate create."""
    digest = canonical_sha256({"sandbox_vm_id": sandbox_vm_id, "action": "destroy"})
    record, dispatch = await ledger.begin(
        instance_id=instance_id,
        run_id=run_id,
        kind=SideEffectKind.SANDBOX_DESTROY,
        identity=identity,
        request_sha256=digest,
        now=now,
    )
    if dispatch:
        outcome = await provider.destroy_sandbox(
            identity=identity, sandbox_vm_id=sandbox_vm_id, reason=reason
        )
        if outcome.state == "succeeded":
            await ledger.succeed(
                instance_id=instance_id,
                effect_id=record.effect_id,
                provider_handle=outcome.provider_handle,
                result={**outcome.result, "reason": reason},
                now=now,
            )
            effects = await ledger.list_effects(
                instance_id,
                run_id,
                states=(SideEffectState.SUCCEEDED, SideEffectState.RECONCILED),
            )
            create_effect = next(
                (
                    e
                    for e in effects
                    if e.kind == SideEffectKind.SANDBOX_CREATE
                    and e.provider_handle == sandbox_vm_id
                ),
                None,
            )
            if create_effect is not None:
                await ledger.compensate(
                    instance_id=instance_id,
                    effect_id=create_effect.effect_id,
                    reason=reason,
                    now=now,
                )
        elif outcome.error is not None:
            await ledger.fail(
                instance_id=instance_id,
                effect_id=record.effect_id,
                error=outcome.error,
                now=now,
            )


class OrchestrationReconciler:
    """Resolves unknown outcomes and reclaims orphaned resources under TTL."""

    def __init__(
        self,
        store: OrchestrationStore,
        *,
        ledger: SideEffectLedger,
        provider: EffectProvider,
        state: RunStateService,
        telemetry: OrchestrationTelemetry | None = None,
        clock: Clock | None = None,
        default_ttl_seconds: int = 300,
        instance_config: InstanceConfig | None = None,
    ) -> None:
        """Initialize the reconciler over the durable store and provider."""
        self._store = store
        self._ledger = ledger
        self._provider = provider
        self._state = state
        self._telemetry = telemetry or OrchestrationTelemetry.noop()
        self._clock = clock or SystemClock()
        self._default_ttl_seconds = default_ttl_seconds
        self._instance_config = instance_config

    @staticmethod
    def _shard_lifetime_exceeded(
        *,
        run: Any,
        provisioned_at: str | None,
        now: str,
        instance_config: InstanceConfig | None,
    ) -> bool:
        if provisioned_at is None:
            return False
        spec = RunSpec.model_validate(run.run_spec)
        exec_timeout = (
            instance_config.execution_policy.timeout_seconds
            if instance_config is not None
            else 3600
        )
        run_deadline = spec.resources.deadline or shift_iso(
            run.created_at,
            seconds=spec.resources.deadline_seconds or exec_timeout,
        )
        shard_cap = shift_iso(provisioned_at, seconds=exec_timeout)
        hard_stop = min(run_deadline, shard_cap)
        return parse_iso(now) >= parse_iso(hard_stop)

    async def reconcile_effect(
        self,
        *,
        instance_id: str,
        effect_id: str,
        reason: str = "unknown_outcome_reconciliation",
        force: bool = False,
    ) -> SideEffectRecord:
        """Query the provider by original identity before any retry or create.

        Never invokes a mutating provider method; resolves ``unknown`` to
        ``reconciled`` when the provider confirms whether the original request
        was applied. ``force=True`` is used only when Temporal re-enters the
        owning activity, proving the prior attempt is no longer running.
        """
        effect = await self._ledger.get_effect(instance_id, effect_id)
        if effect is None:
            msg = f"unknown side effect {effect_id}"
            from qaas.orchestration.errors import EffectNotFoundError

            raise EffectNotFoundError(msg)
        if effect.state not in (
            SideEffectState.UNKNOWN,
            SideEffectState.IN_FLIGHT,
        ):
            return effect
        if not force and effect.state == SideEffectState.IN_FLIGHT:
            now = self._clock.now_iso()
            if effect.lease_expires_at and parse_iso(now) < parse_iso(
                effect.lease_expires_at
            ):
                return effect

        outcome = await self._provider.query_by_identity(
            identity=effect.identity,
            kind=effect.kind,
            provider_handle=effect.provider_handle,
        )
        if outcome.state == "unknown":
            return effect
        applied = outcome.state == "succeeded" and bool(
            outcome.result.get("applied", True)
        )
        resolved = await self._ledger.mark_reconciled(
            instance_id=instance_id,
            effect_id=effect_id,
            applied=applied,
            provider_handle=outcome.provider_handle or effect.provider_handle,
            result={**outcome.result, "reconcile_reason": reason},
        )
        if applied and effect.identity.shard_id:
            shard = await self._store.get_shard(
                instance_id,
                effect.run_id,
                effect.attempt,
                effect.identity.shard_id,
            )
            if shard is not None:
                now = self._clock.now_iso()
                updates: dict[str, Any] = {}
                if (
                    effect.kind == SideEffectKind.SANDBOX_CREATE
                    and not shard.sandbox_vm_id
                ):
                    updates["sandbox_vm_id"] = (
                        outcome.result.get("sandbox_vm_id") or outcome.provider_handle
                    )
                elif (
                    effect.kind == SideEffectKind.COMMAND_START
                    and not shard.command_handle
                ):
                    updates["command_handle"] = (
                        outcome.result.get("command_handle") or outcome.provider_handle
                    )
                elif (
                    effect.kind == SideEffectKind.CREDENTIAL_ISSUE
                    and not shard.credential_id
                ):
                    cred_id = (
                        outcome.result.get("credential_id") or outcome.provider_handle
                    )
                    updates["credential_id"] = cred_id
                    if cred_id:
                        await self._store.upsert_credential(
                            CredentialRecord(
                                credential_id=cred_id,
                                instance_id=instance_id,
                                run_id=effect.run_id,
                                shard_id=effect.identity.shard_id,
                                audience=str(
                                    outcome.result.get("audience", "artifact-upload")
                                ),
                                secret_ref=str(
                                    outcome.result.get(
                                        "secret_ref",
                                        ephemeral_secret_ref(cred_id),
                                    )
                                ),
                                issued_at=now,
                                expires_at=shift_iso(now, seconds=900),
                            )
                        )
                if effect.kind == SideEffectKind.TEST_EXECUTE and outcome.result.get(
                    "classification"
                ):
                    classification = ShardStatus(str(outcome.result["classification"]))
                    updates["classification"] = classification
                    updates["phase"] = ShardPhase.COMPLETED
                    updates["evidence_refs"] = list(
                        dict.fromkeys(
                            [
                                *shard.evidence_refs,
                                *outcome.result.get("evidence_refs", []),
                            ]
                        )
                    )
                    await terminate_and_cleanup_shard(
                        store=self._store,
                        ledger=self._ledger,
                        provider=self._provider,
                        instance_id=instance_id,
                        run_id=effect.run_id,
                        attempt=effect.attempt,
                        shard_id=shard.shard_id,
                        reason="reconciled_test_execute_cleanup",
                        term_grace_seconds=0,
                        cancelled=False,
                        now=now,
                        preserve_phase=True,
                    )
                    run = await self._store.get_run(instance_id, effect.run_id)
                    if run is not None and run.state == RunState.EXECUTING:
                        await self._state.transition(
                            instance_id=instance_id,
                            run_id=run.run_id,
                            to_state=RunState.EVALUATING,
                            actor="temporal",
                            causation_id=f"{run.causation_id}:reconciled_shards:{effect.attempt}",
                            policy_version=run.policy_version,
                        )
                        await self._state.transition(
                            instance_id=instance_id,
                            run_id=run.run_id,
                            to_state=(
                                RunState.PROPOSED
                                if classification == ShardStatus.PASSED
                                else RunState.REJECTED
                            ),
                            actor=(
                                "proposal_publisher"
                                if classification == ShardStatus.PASSED
                                else "acceptance_service"
                            ),
                            causation_id=f"{run.causation_id}:reconciled_gate:{effect.attempt}",
                            policy_version=run.policy_version,
                        )
                if updates:
                    updates["updated_at"] = now
                    await self._store.upsert_shard(shard.model_copy(update=updates))
        return resolved

    async def reconcile_run(
        self, *, instance_id: str, run_id: str
    ) -> list[SideEffectRecord]:
        """Reconcile all unknown or lease-expired in-flight effects of a run."""
        candidates = await self._store.list_effects(
            instance_id,
            run_id,
            states=(SideEffectState.UNKNOWN, SideEffectState.IN_FLIGHT),
        )
        resolved: list[SideEffectRecord] = []
        for effect in candidates:
            resolved.append(
                await self.reconcile_effect(
                    instance_id=instance_id, effect_id=effect.effect_id
                )
            )
        return resolved

    async def cancel_run(
        self,
        *,
        instance_id: str,
        run_id: str,
        reason: str,
        term_grace_seconds: int | float,
        total_shards: int | None = None,
        started_shards: int | None = None,
    ) -> CancellationSummary:
        """Terminate all shards of a cancelled run and compute propagation lag."""
        run = await self._store.get_run(instance_id, run_id)
        if run is None:
            msg = f"unknown run {run_id}"
            from qaas.orchestration.errors import RunNotFoundError

            raise RunNotFoundError(msg)
        started_mono = self._clock.monotonic()
        persisted_mono = run.cancel_persisted_monotonic
        observed_mono = run.cancel_observed_monotonic
        now = self._clock.now_iso()

        shards = await self._store.list_shards(instance_id, run_id)
        queued_stopped = 0
        active_terminated = 0
        term_signals = 0
        kill_signals = 0
        vms_destroyed = 0
        credentials_revoked = 0
        partial_refs: list[str] = []
        incomplete: list[str] = []

        for shard in shards:
            if shard.phase in (
                ShardPhase.COMPLETED,
                ShardPhase.CANCELLED,
                ShardPhase.INCOMPLETE,
            ):
                partial_refs.extend(shard.evidence_refs)
                stats = shard.cleanup_stats
                if stats:
                    term_signals += stats.get("term_signals", 0)
                    kill_signals += stats.get("kill_signals", 0)
                    vms_destroyed += stats.get("vms_destroyed", 0)
                    credentials_revoked += stats.get("credentials_revoked", 0)
                    queued_stopped += stats.get("queued_stopped", 0)
                    if stats.get("vms_destroyed", 0) or stats.get("term_signals", 0):
                        active_terminated += 1
                if shard.phase in (ShardPhase.INCOMPLETE, ShardPhase.CANCELLED):
                    incomplete.append(shard.shard_id)
                continue
            was_active = shard.phase != ShardPhase.QUEUED
            (
                term,
                kill,
                vms,
                creds,
                stopped,
                refs,
            ) = await terminate_and_cleanup_shard(
                store=self._store,
                ledger=self._ledger,
                provider=self._provider,
                instance_id=instance_id,
                run_id=run_id,
                attempt=shard.attempt,
                shard_id=shard.shard_id,
                reason=reason,
                term_grace_seconds=term_grace_seconds,
                cancelled=True,
                now=now,
            )
            term_signals += term
            kill_signals += kill
            vms_destroyed += vms
            credentials_revoked += creds
            queued_stopped += stopped
            if was_active:
                active_terminated += 1
            partial_refs.extend(refs)
            incomplete.append(shard.shard_id)

        if total_shards is not None and started_shards is not None:
            unscheduled = max(0, total_shards - started_shards)
            queued_stopped += unscheduled
            for ordinal in range(started_shards, total_shards):
                incomplete.append(f"unscheduled-ordinal-{ordinal + 1}")

        # Revoke any remaining active credentials for the run (INV-009).
        for cred in await self._store.list_credentials(
            instance_id, run_id, active_only=True
        ):
            identity = shard_identity(
                instance_id=instance_id,
                run_id=run_id,
                attempt=1,
                shard_id=cred.shard_id,
                idempotency_key=f"revoke:{cred.credential_id}",
            )
            await ledger_revoke(
                ledger=self._ledger,
                provider=self._provider,
                instance_id=instance_id,
                run_id=run_id,
                identity=identity,
                credential_id=cred.credential_id,
                reason=reason,
                now=now,
            )
            await self._store.upsert_credential(
                cred.model_copy(update={"revoked_at": now})
            )
            credentials_revoked += 1

        stopped_mono = observed_mono if observed_mono is not None else started_mono
        elapsed_ms = (
            max(0.0, (stopped_mono - persisted_mono) * 1000.0)
            if persisted_mono is not None
            else 0.0
        )
        self._telemetry.record_cancellation_propagation(
            instance_id=instance_id,
            run_id=run_id,
            propagation_ms=elapsed_ms,
        )
        return CancellationSummary(
            instance_id=instance_id,
            run_id=run_id,
            cancelled_at=now,
            propagation_ms=round(elapsed_ms, 3),
            queued_shards_stopped=queued_stopped,
            active_shards_terminated=active_terminated,
            term_signals=term_signals,
            kill_signals=kill_signals,
            vms_destroyed=vms_destroyed,
            credentials_revoked=credentials_revoked,
            partial_evidence_refs=sorted(set(partial_refs)),
            incomplete_shards=sorted(set(incomplete)),
        )

    async def sweep(
        self, *, instance_id: str, ttl_seconds: int | None = None
    ) -> ReconcileReport:
        """Run one full unknown-outcome, stuck-wait, and TTL orphan sweep."""
        started_at = self._clock.now_iso()
        start_mono = self._clock.monotonic()
        details: list[str] = []

        unknown = await self._store.list_effects(
            instance_id, states=(SideEffectState.UNKNOWN,)
        )
        resolved_count = 0
        pending_count = 0
        for effect in unknown:
            result = await self.reconcile_effect(
                instance_id=instance_id, effect_id=effect.effect_id
            )
            if result.state == SideEffectState.RECONCILED:
                resolved_count += 1
                details.append(f"reconciled:{effect.effect_id}")
            else:
                pending_count += 1

        stuck_waits = 0
        for wait in await self._store.list_waits(instance_id):
            if wait.resolved_at is not None:
                continue
            if parse_iso(started_at) < parse_iso(wait.deadline_at):
                continue
            run = await self._store.get_run(instance_id, wait.run_id)
            if run is None or run.state in TERMINAL_STATES or run.dormant:
                continue
            if (
                wait.kind == WaitKind.APPROVAL
                and run.state == RunState.WAITING_APPROVAL
            ):
                if wait.on_timeout == WaitTimeoutAction.REJECT:
                    await self._state.transition(
                        instance_id=instance_id,
                        run_id=run.run_id,
                        to_state=RunState.REJECTED,
                        actor="authenticated_approver",
                        causation_id=f"reconcile-wait-expired:{wait.wait_id}",
                        policy_version=run.policy_version,
                    )
                else:
                    await self._state.mark_dormant(
                        instance_id=instance_id,
                        run_id=run.run_id,
                        reason="approval_deadline_exceeded",
                        causation_id=f"reconcile-wait-expired:{wait.wait_id}",
                        policy_version=run.policy_version,
                    )
            elif (
                wait.kind == WaitKind.CAPACITY
                and run.state == RunState.WAITING_CAPACITY
            ):
                if wait.on_timeout == WaitTimeoutAction.REJECT:
                    await self._state.transition(
                        instance_id=instance_id,
                        run_id=run.run_id,
                        to_state=RunState.FAILED,
                        actor="temporal",
                        causation_id=f"reconcile-capacity-expired:{wait.wait_id}",
                        policy_version=run.policy_version,
                    )
                else:
                    await self._state.mark_dormant(
                        instance_id=instance_id,
                        run_id=run.run_id,
                        reason="capacity_deadline_exceeded",
                        causation_id=f"reconcile-capacity-expired:{wait.wait_id}",
                        policy_version=run.policy_version,
                    )
            await self._store.upsert_wait(
                wait.model_copy(
                    update={
                        "resolved_at": started_at,
                        "resolution": f"expired_{wait.on_timeout.value}",
                        "decided_by": "reconciler",
                    }
                )
            )
            self._telemetry.record_stuck_wait(
                instance_id=instance_id,
                run_id=run.run_id,
                wait_kind=wait.kind.value,
            )
            stuck_waits += 1

        active = await self._provider.list_active_resources(instance_id=instance_id)
        runs = {r.run_id: r for r in await self._store.list_runs(instance_id)}
        shards = await self._store.list_shards(instance_id)
        creds = {
            c.credential_id: c
            for c in await self._store.list_credentials(instance_id, active_only=True)
        }

        orphan_vms = 0
        orphan_shards = 0
        orphan_creds = 0
        orphan_ids: set[str] = set()
        instance_config = self._instance_config

        for shard in shards:
            run = runs.get(shard.run_id)
            if run is None:
                continue
            run_terminal = run.state in TERMINAL_STATES or run.dormant
            cred = creds.get(shard.credential_id or "")
            expired = cred is not None and parse_iso(cred.expires_at) <= parse_iso(
                started_at
            )
            lifetime_exceeded = self._shard_lifetime_exceeded(
                run=run,
                provisioned_at=shard.provisioned_at,
                now=started_at,
                instance_config=instance_config,
            )
            if (run_terminal or expired or lifetime_exceeded) and shard.phase not in (
                ShardPhase.COMPLETED,
                ShardPhase.CANCELLED,
                ShardPhase.INCOMPLETE,
            ):
                (
                    _term,
                    _kill,
                    vms,
                    rcreds,
                    _stopped,
                    _refs,
                ) = await terminate_and_cleanup_shard(
                    store=self._store,
                    ledger=self._ledger,
                    provider=self._provider,
                    instance_id=instance_id,
                    run_id=run.run_id,
                    attempt=shard.attempt,
                    shard_id=shard.shard_id,
                    reason="ttl_orphan_reconciliation",
                    term_grace_seconds=0,
                    cancelled=run.state == RunState.CANCELLED,
                    now=started_at,
                )
                orphan_vms += vms
                orphan_creds += rcreds
                orphan_shards += 1
                if shard.sandbox_vm_id:
                    orphan_ids.add(shard.sandbox_vm_id)
                if shard.command_handle:
                    orphan_ids.add(shard.command_handle)
                if shard.credential_id:
                    orphan_ids.add(shard.credential_id)
                details.append(f"orphan_shard:{shard.shard_id}")

        # Catch provider-side resources whose owning run is missing or terminal.
        owners = await self._provider.list_resource_owners(instance_id=instance_id)
        for resource_id, owner_run_id in sorted(owners.items()):
            owner = runs.get(owner_run_id)
            if (
                owner is not None
                and owner.state not in TERMINAL_STATES
                and not owner.dormant
            ):
                continue
            orphan_ids.add(resource_id)
            ident = IdempotencyIdentity(
                instance_id=instance_id,
                run_id=owner_run_id,
                attempt=1,
                idempotency_key=f"orphan-cleanup:{resource_id}",
            )
            if resource_id in active.sandbox_vm_ids:
                await ledger_destroy(
                    ledger=self._ledger,
                    provider=self._provider,
                    instance_id=instance_id,
                    run_id=owner_run_id,
                    identity=ident,
                    sandbox_vm_id=resource_id,
                    reason="ttl_orphan_backstop",
                    now=started_at,
                )
                orphan_vms += 1
            elif resource_id in active.command_handles:
                term = await self._provider.terminate_command(
                    identity=ident, command_handle=resource_id, signal="TERM"
                )
                if not term.result.get("terminated", False):
                    await self._provider.terminate_command(
                        identity=ident, command_handle=resource_id, signal="KILL"
                    )
                details.append(f"orphan_command:{resource_id}")
            elif resource_id in active.credential_ids:
                await ledger_revoke(
                    ledger=self._ledger,
                    provider=self._provider,
                    instance_id=instance_id,
                    run_id=owner_run_id,
                    identity=ident,
                    credential_id=resource_id,
                    reason="ttl_orphan_backstop",
                    now=started_at,
                )
                if resource_id in creds:
                    await self._store.upsert_credential(
                        creds[resource_id].model_copy(update={"revoked_at": started_at})
                    )
                orphan_creds += 1

        after = await self._provider.list_active_resources(instance_id=instance_id)
        remaining = sum(
            1
            for rid in (
                *after.sandbox_vm_ids,
                *after.command_handles,
                *after.credential_ids,
            )
            if rid in orphan_ids
        )
        self._telemetry.record_orphans(
            instance_id=instance_id, resource_kind="sandbox", count=orphan_vms
        )
        self._telemetry.record_orphans(
            instance_id=instance_id, resource_kind="shard", count=orphan_shards
        )
        self._telemetry.record_orphans(
            instance_id=instance_id, resource_kind="credential", count=orphan_creds
        )

        finished_at = self._clock.now_iso()
        return ReconcileReport(
            instance_id=instance_id,
            started_at=started_at,
            finished_at=finished_at,
            unknown_resolved=resolved_count,
            unknown_still_pending=pending_count,
            stuck_runs_recovered=stuck_waits,
            orphan_sandboxes_destroyed=orphan_vms,
            orphan_shards_closed=orphan_shards,
            orphan_credentials_revoked=orphan_creds,
            orphans_remaining=remaining,
            max_reconciliation_lag_seconds=round(
                max(0.0, self._clock.monotonic() - start_mono), 6
            ),
            details=details,
        )


def run_spec_from_record(run_spec: dict[str, Any]) -> RunSpec:
    """Re-validate a persisted canonical RunSpec mapping."""
    return RunSpec.model_validate(run_spec)


__all__ = [
    "TERMINAL_STATES",
    "OrchestrationReconciler",
    "run_spec_from_record",
    "shard_identity",
    "terminate_and_cleanup_shard",
]
