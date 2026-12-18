"""Asynchronous unknown-outcome and TTL orphan reconciliation (FR-003-08/09)."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Mapping
from typing import Any, Literal, cast

from qaas.contracts.adapter_spi import AdapterError, IdempotencyIdentity
from qaas.contracts.canonical import canonical_sha256
from qaas.contracts.common import ErrorClass, RunState, ShardStatus
from qaas.contracts.models import InstanceConfig, RunSpec
from qaas.contracts.state_machine import default_state_machine
from qaas.orchestration.db import OrchestrationStore
from qaas.orchestration.errors import (
    CleanupUnconfirmedError,
    InvalidTransitionError,
    UnknownOutcomeError,
)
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
from qaas.orchestration.ports import EffectOutcome, EffectProvider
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


def is_genuine_pass_result(result: Mapping[str, Any]) -> bool:
    """Return True only for a verified pass (classification, exit 0, evidence).

    Shared by direct ``execute_shard``, lease/sweep ``reconcile_effect``, cached
    pass fast paths, and ``finalize_run`` so contradictory results (e.g.
    ``classification='passed'`` with non-zero exit or missing evidence) can
    never be promoted to ``PASSED``/``PROPOSED`` (INV-013).
    """
    exit_code = result.get("exit_code", 0)
    missing = result.get("missing_evidence") or []
    egress = result.get("egress_denials", 0) or 0
    return (
        result.get("classification") == ShardStatus.PASSED.value
        and type(exit_code) is int
        and exit_code == 0
        and not missing
        and type(egress) is int
        and egress == 0
    )


def _coerce_shard_status(
    raw: Any, result: Mapping[str, Any] | None = None
) -> ShardStatus:
    """Map provider classification strings strictly to a non-fabricated status."""
    if isinstance(raw, ShardStatus):
        return raw
    text = str(raw) if raw is not None else ""
    if result is not None and (result.get("egress_denials") or 0) > 0:
        return ShardStatus.QUARANTINED
    if text == ShardStatus.PASSED.value:
        return (
            ShardStatus.PASSED
            if is_genuine_pass_result(result or {})
            else ShardStatus.INCOMPLETE
        )
    try:
        status = ShardStatus(text)
        return status if status != ShardStatus.PASSED else ShardStatus.INCOMPLETE
    except ValueError:
        return {
            "product_failed": ShardStatus.FAILED,
            "product_failure": ShardStatus.FAILED,
            "test_failed": ShardStatus.FAILED,
            "test_failure": ShardStatus.FAILED,
            "security_signal": ShardStatus.QUARANTINED,
            "infrastructure_failure": ShardStatus.INFRASTRUCTURE_FAILED,
        }.get(text, ShardStatus.INCOMPLETE)


async def _safe_wait_stopped(
    provider: EffectProvider, handle: str, timeout_seconds: float
) -> bool:
    try:
        return bool(
            await provider.wait_command_stopped(
                command_handle=handle, timeout_seconds=timeout_seconds
            )
        )
    except Exception:
        return False


async def _safe_terminate(
    provider: EffectProvider,
    identity: IdempotencyIdentity,
    handle: str,
    signal: str,
) -> EffectOutcome | None:
    try:
        return await provider.terminate_command(
            identity=identity,
            command_handle=handle,
            signal=cast("Literal['TERM', 'KILL']", signal),
        )
    except Exception:
        return None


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
    reconciler: OrchestrationReconciler | None = None,
) -> tuple[int, int, int, int, int, list[str]]:
    """Terminate active work (TERM then KILL), revoke credentials, destroy VM.

    Increments signal/revoke/destroy counters only for confirmed outcomes,
    marks the shard CANCELLED/INCOMPLETE only when every required cleanup step
    is confirmed, and otherwise preserves unconfirmed resource handles in
    ``TERMINATING`` phase for reconciliation (INV-013, fail-closed cleanup).

    Returns:
        ``(term_signals, kill_signals, vms_destroyed, credentials_revoked,
        stopped, evidence_refs)`` counting confirmed actions only.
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
    command_confirmed = True
    credential_confirmed = True
    vm_confirmed = True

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
        term = await _safe_terminate(provider, identity, shard.command_handle, "TERM")
        if term is not None and term.state == "succeeded":
            term_signals += 1
            if term.result.get("terminated", False):
                command_confirmed = True
            else:
                stopped_in_grace = (
                    await _safe_wait_stopped(
                        provider,
                        shard.command_handle,
                        float(term_grace_seconds),
                    )
                    if term_grace_seconds > 0
                    else await _safe_wait_stopped(provider, shard.command_handle, 0.0)
                )
                if stopped_in_grace:
                    command_confirmed = True
                else:
                    kill = await _safe_terminate(
                        provider, identity, shard.command_handle, "KILL"
                    )
                    if kill is not None and kill.state == "succeeded":
                        kill_signals += 1
                        command_confirmed = bool(
                            kill.result.get("terminated", False)
                        ) or await _safe_wait_stopped(
                            provider,
                            shard.command_handle,
                            max(0.25, min(2.0, float(term_grace_seconds))),
                        )
                    else:
                        command_confirmed = False
        else:
            command_confirmed = False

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
                revoked_ok = await ledger_revoke(
                    ledger=ledger,
                    provider=provider,
                    instance_id=instance_id,
                    run_id=run_id,
                    identity=identity,
                    credential_id=cred.credential_id,
                    reason=reason,
                    now=now,
                    reconciler=reconciler,
                )
                if revoked_ok:
                    await store.upsert_credential(
                        cred.model_copy(update={"revoked_at": now})
                    )
                    credentials_revoked += 1
                else:
                    credential_confirmed = False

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
        destroyed_ok = await ledger_destroy(
            ledger=ledger,
            provider=provider,
            instance_id=instance_id,
            run_id=run_id,
            identity=identity,
            sandbox_vm_id=shard.sandbox_vm_id,
            reason=reason,
            now=now,
            reconciler=reconciler,
        )
        if destroyed_ok:
            if not prior_destroys:
                vms_destroyed += 1
        else:
            vm_confirmed = False

    cleanup_ok = command_confirmed and credential_confirmed and vm_confirmed
    stats = {
        "term_signals": term_signals,
        "kill_signals": kill_signals,
        "vms_destroyed": vms_destroyed,
        "credentials_revoked": credentials_revoked,
        "queued_stopped": stopped,
        "cleanup_unconfirmed": 0 if cleanup_ok else 1,
    }
    if preserve_phase:
        await store.upsert_shard(
            shard.model_copy(
                update={
                    "evidence_refs": evidence_refs,
                    "cleanup_stats": {**shard.cleanup_stats, **stats},
                    "updated_at": now,
                }
            )
        )
    elif shard.phase not in (
        ShardPhase.COMPLETED,
        ShardPhase.INCOMPLETE,
        ShardPhase.CANCELLED,
    ):
        next_command = (
            None
            if command_confirmed and shard.command_handle is not None
            else shard.command_handle
        )
        next_credential = (
            None
            if credential_confirmed and shard.credential_id is not None
            else shard.credential_id
        )
        next_vm = (
            None
            if vm_confirmed and shard.sandbox_vm_id is not None
            else shard.sandbox_vm_id
        )
        if cleanup_ok:
            updates: dict[str, Any] = {
                "phase": (ShardPhase.CANCELLED if cancelled else ShardPhase.INCOMPLETE),
                "classification": (
                    ShardStatus.CANCELLED if cancelled else ShardStatus.INCOMPLETE
                ),
                "command_handle": next_command,
                "sandbox_vm_id": next_vm,
                "credential_id": next_credential,
                "evidence_refs": evidence_refs,
                "cleanup_stats": stats,
                "updated_at": now,
            }
        else:
            updates = {
                "phase": ShardPhase.TERMINATING,
                "command_handle": next_command,
                "sandbox_vm_id": next_vm,
                "credential_id": next_credential,
                "evidence_refs": evidence_refs,
                "cleanup_stats": stats,
                "updated_at": now,
            }
        await store.upsert_shard(shard.model_copy(update=updates))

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


async def _reconcile_unknown_cleanup(
    *,
    ledger: SideEffectLedger,
    provider: EffectProvider,
    kind: SideEffectKind,
    identity: IdempotencyIdentity,
    now: str,
) -> bool | None:
    """Resolve an UNKNOWN cleanup row by read-only identity query.

    Returns True when confirmed applied, False when confirmed not applied (safe
    to re-dispatch), or None when still unknown/unconfirmed.
    """
    outcome = await provider.query_by_identity(
        identity=identity, kind=kind, provider_handle=None
    )
    if outcome.state != "succeeded":
        return None
    unknown_rows = await ledger.list_effects(
        identity.instance_id, identity.run_id, states=(SideEffectState.UNKNOWN,)
    )
    prior = next(
        (e for e in unknown_rows if e.identity == identity and e.kind == kind),
        None,
    )
    if prior is None:
        return None
    applied = bool(outcome.result.get("applied", True))
    await ledger.mark_reconciled(
        instance_id=identity.instance_id,
        effect_id=prior.effect_id,
        applied=applied,
        provider_handle=outcome.provider_handle or prior.provider_handle,
        result={**outcome.result, "reconcile_reason": "cleanup_pre_dispatch_query"},
        now=now,
    )
    return applied


async def _compensate_sandbox_create(
    *,
    ledger: SideEffectLedger,
    instance_id: str,
    run_id: str,
    sandbox_vm_id: str,
    reason: str,
    now: str,
) -> None:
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


async def _run_ledger_cleanup(
    *,
    ledger: SideEffectLedger,
    provider: EffectProvider,
    instance_id: str,
    run_id: str,
    kind: SideEffectKind,
    identity: IdempotencyIdentity,
    digest: str,
    reason: str,
    now: str,
    confirm_key: str,
    call: Callable[[IdempotencyIdentity], Awaitable[EffectOutcome]],
    reconciler: OrchestrationReconciler | None = None,
) -> bool:
    """Dispatch a ledger-owned cleanup effect and report confirmed success only.

    Stranded ``IN_FLIGHT`` rows (e.g. from graceful worker shutdown mid-call)
    are reconciled read-only by original identity before returning unconfirmed.
    """
    base_key = identity.idempotency_key
    current_identity = identity
    for retry_index in range(12):
        try:
            record, dispatch = await ledger.begin(
                instance_id=instance_id,
                run_id=run_id,
                kind=kind,
                identity=current_identity,
                request_sha256=digest,
                now=now,
            )
        except UnknownOutcomeError:
            reconciled = await _reconcile_unknown_cleanup(
                ledger=ledger,
                provider=provider,
                kind=kind,
                identity=current_identity,
                now=now,
            )
            if reconciled is True:
                return True
            if reconciled is False:
                continue
            return False
        except InvalidTransitionError as exc:
            if exc.code != "effect_attempt_failed":
                return False
            current_identity = current_identity.model_copy(
                update={"idempotency_key": f"{base_key}:r{retry_index + 1}"[:256]}
            )
            continue

        if not dispatch:
            if record.state in (
                SideEffectState.SUCCEEDED,
                SideEffectState.COMPENSATED,
            ):
                return True
            if record.state == SideEffectState.RECONCILED:
                return (record.result or {}).get("reconcile_applied") is not False
            if record.state == SideEffectState.IN_FLIGHT and reconciler is not None:
                resolved = await reconciler.reconcile_effect(
                    instance_id=instance_id,
                    effect_id=record.effect_id,
                    reason="cleanup_in_flight_reattach",
                    force=True,
                )
                if resolved.state == SideEffectState.RECONCILED:
                    return (resolved.result or {}).get("reconcile_applied") is not False
                if resolved.state == SideEffectState.FAILED:
                    return False
            return False

        try:
            outcome = await call(current_identity)
        except asyncio.CancelledError:
            # Keep the IN_FLIGHT row for read-only reconcile-reattach on retry.
            raise
        except Exception as exc:
            await ledger.fail(
                instance_id=instance_id,
                effect_id=record.effect_id,
                error=AdapterError(
                    error_class=ErrorClass.INFRASTRUCTURE_FAILURE,
                    code="cleanup_call_exception",
                    message=f"cleanup call raised {type(exc).__name__}",
                    retryable=True,
                    outcome_unknown=False,
                ),
                now=now,
            )
            return False
        if outcome.state == "succeeded":
            if outcome.result.get(confirm_key, True) is False:
                return False
            await ledger.succeed(
                instance_id=instance_id,
                effect_id=record.effect_id,
                provider_handle=outcome.provider_handle,
                result={**outcome.result, "reason": reason},
                now=now,
            )
            return True
        if outcome.state == "unknown":
            error = outcome.error or AdapterError(
                error_class=ErrorClass.UNKNOWN,
                code="cleanup_outcome_unknown",
                message="cleanup outcome unknown; reconcile before retry",
                retryable=False,
                outcome_unknown=True,
            )
            await ledger.mark_unknown(
                instance_id=instance_id,
                effect_id=record.effect_id,
                error=error,
                now=now,
            )
            return False
        if outcome.error is not None:
            await ledger.fail(
                instance_id=instance_id,
                effect_id=record.effect_id,
                error=outcome.error,
                now=now,
            )
        return False
    return False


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
    reconciler: OrchestrationReconciler | None = None,
) -> bool:
    """Revoke credentials through the ledger; return True only when confirmed."""
    digest = canonical_sha256({"credential_id": credential_id, "action": "revoke"})
    return await _run_ledger_cleanup(
        ledger=ledger,
        provider=provider,
        instance_id=instance_id,
        run_id=run_id,
        kind=SideEffectKind.CREDENTIAL_REVOKE,
        identity=identity,
        digest=digest,
        reason=reason,
        now=now,
        confirm_key="revoked",
        call=lambda ident: provider.revoke_credentials(
            identity=ident, credential_id=credential_id, reason=reason
        ),
        reconciler=reconciler,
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
    reconciler: OrchestrationReconciler | None = None,
) -> bool:
    """Destroy a sandbox via the ledger; return True only when confirmed."""
    digest = canonical_sha256({"sandbox_vm_id": sandbox_vm_id, "action": "destroy"})

    confirmed = await _run_ledger_cleanup(
        ledger=ledger,
        provider=provider,
        instance_id=instance_id,
        run_id=run_id,
        kind=SideEffectKind.SANDBOX_DESTROY,
        identity=identity,
        digest=digest,
        reason=reason,
        now=now,
        confirm_key="destroyed",
        call=lambda ident: provider.destroy_sandbox(
            identity=ident, sandbox_vm_id=sandbox_vm_id, reason=reason
        ),
        reconciler=reconciler,
    )
    if confirmed:
        await _compensate_sandbox_create(
            ledger=ledger,
            instance_id=instance_id,
            run_id=run_id,
            sandbox_vm_id=sandbox_vm_id,
            reason=reason,
            now=now,
        )
    return confirmed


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
        ttl_override: int | None = None,
    ) -> bool:
        if provisioned_at is None:
            return False
        spec = RunSpec.model_validate(run.run_spec)
        config_timeout = (
            instance_config.execution_policy.timeout_seconds
            if instance_config is not None
            else 3600
        )
        # ttl_override may only extend the backstop floor, never shorten a
        # healthy shard's configured execution timeout.
        exec_timeout = max(config_timeout, ttl_override or 0)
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
        if outcome.state == "failed":
            error = outcome.error or AdapterError(
                error_class=ErrorClass.INFRASTRUCTURE_FAILURE,
                code="reconcile_query_failed",
                message="provider identity query returned an unclassified failure",
                retryable=False,
                outcome_unknown=False,
            )
            failed_record = await self._ledger.fail(
                instance_id=instance_id,
                effect_id=effect_id,
                error=error,
                now=self._clock.now_iso(),
            )
            if error.error_class == ErrorClass.SECURITY_SIGNAL:
                run = await self._store.get_run(instance_id, effect.run_id)
                if (
                    run is not None
                    and RunState.QUARANTINED
                    in default_state_machine().allowed_targets(run.state)
                ):
                    await self._state.transition(
                        instance_id=instance_id,
                        run_id=run.run_id,
                        to_state=RunState.QUARANTINED,
                        actor="security_policy",
                        causation_id=f"{run.causation_id}:reconcile_security:{effect_id}",
                        policy_version=run.policy_version,
                    )
            return failed_record
        applied = bool(outcome.result.get("applied", True))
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
                if effect.kind == SideEffectKind.TEST_EXECUTE:
                    genuine_pass = is_genuine_pass_result(outcome.result)
                    classification = _coerce_shard_status(
                        outcome.result.get("classification"), outcome.result
                    )
                    updates["classification"] = classification
                    updates["phase"] = (
                        ShardPhase.COMPLETED
                        if genuine_pass and classification == ShardStatus.PASSED
                        else (
                            ShardPhase.CANCELLED
                            if classification == ShardStatus.CANCELLED
                            else ShardPhase.INCOMPLETE
                        )
                    )
                    updates["cleanup_stats"] = {
                        **shard.cleanup_stats,
                        "verified_pass": 1 if genuine_pass else 0,
                        "exit_code": int(outcome.result.get("exit_code") or 0),
                        "missing_evidence_count": len(
                            outcome.result.get("missing_evidence") or []
                        ),
                        "egress_denials": int(
                            outcome.result.get("egress_denials") or 0
                        ),
                    }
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
                        reconciler=self,
                    )
                if updates:
                    fresh = await self._store.get_shard(
                        instance_id,
                        effect.run_id,
                        effect.attempt,
                        shard.shard_id,
                    )
                    base = fresh or shard
                    if base.cleanup_stats.get("cleanup_unconfirmed"):
                        # Never close phase or mark PASSED over unconfirmed cleanup.
                        updates["phase"] = ShardPhase.TERMINATING
                        updates.pop("cleanup_stats", None)
                        if updates.get("classification") == ShardStatus.PASSED:
                            updates["classification"] = ShardStatus.INCOMPLETE
                    if "evidence_refs" in updates or outcome.result.get(
                        "evidence_refs"
                    ):
                        updates["evidence_refs"] = list(
                            dict.fromkeys(
                                [
                                    *base.evidence_refs,
                                    *outcome.result.get("evidence_refs", []),
                                ]
                            )
                        )
                    updates["updated_at"] = now
                    await self._store.upsert_shard(base.model_copy(update=updates))
        # Run-level gate evaluation (EXECUTING -> EVALUATING -> PROPOSED/REJECTED)
        # and ARTIFACT_FINALIZE belong exclusively to the owning workflow's
        # finalize_run join, which verifies all shards of the attempt.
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
        """Terminate shards of a cancelled run; raise if cleanup is unconfirmed."""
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
        unconfirmed_shards: set[str] = set()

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
                    if stats.get("cleanup_unconfirmed"):
                        unconfirmed_shards.add(shard.shard_id)
                    elif stats.get("vms_destroyed", 0) or stats.get("term_signals", 0):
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
                reconciler=self,
            )
            term_signals += term
            kill_signals += kill
            vms_destroyed += vms
            credentials_revoked += creds
            queued_stopped += stopped
            after = await self._store.get_shard(
                instance_id, run_id, shard.attempt, shard.shard_id
            )
            if after is not None and (
                after.phase == ShardPhase.TERMINATING
                or after.cleanup_stats.get("cleanup_unconfirmed", 0) != 0
            ):
                unconfirmed_shards.add(shard.shard_id)
            elif was_active:
                active_terminated += 1
            partial_refs.extend(refs)
            incomplete.append(shard.shard_id)

        if total_shards is not None and started_shards is not None:
            unscheduled = max(0, total_shards - started_shards)
            queued_stopped += unscheduled
            for ordinal in range(started_shards, total_shards):
                incomplete.append(f"unscheduled-ordinal-{ordinal + 1}")

        # Revoke any remaining active credentials for the run (INV-009).
        cred_unconfirmed = False
        attempt_by_shard = {s.shard_id: s.attempt for s in shards}
        for cred in await self._store.list_credentials(
            instance_id, run_id, active_only=True
        ):
            identity = shard_identity(
                instance_id=instance_id,
                run_id=run_id,
                attempt=attempt_by_shard.get(cred.shard_id, run.attempt),
                shard_id=cred.shard_id,
                idempotency_key=f"revoke:{cred.credential_id}",
            )
            revoked_ok = await ledger_revoke(
                ledger=self._ledger,
                provider=self._provider,
                instance_id=instance_id,
                run_id=run_id,
                identity=identity,
                credential_id=cred.credential_id,
                reason=reason,
                now=now,
                reconciler=self,
            )
            if revoked_ok:
                await self._store.upsert_credential(
                    cred.model_copy(update={"revoked_at": now})
                )
                credentials_revoked += 1
            else:
                cred_unconfirmed = True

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
        if unconfirmed_shards or cred_unconfirmed:
            raise CleanupUnconfirmedError(
                f"cleanup unconfirmed for run {run_id}; resource handles "
                f"preserved for reconciliation "
                f"(unconfirmed_shards={len(unconfirmed_shards)}, "
                f"credential_unconfirmed={cred_unconfirmed})"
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
        inflight = await self._store.list_effects(
            instance_id, states=(SideEffectState.IN_FLIGHT,)
        )
        expired_inflight = [
            effect
            for effect in inflight
            if not effect.lease_expires_at
            or parse_iso(started_at) >= parse_iso(effect.lease_expires_at)
        ]
        resolved_count = 0
        pending_count = 0
        for effect in (*unknown, *expired_inflight):
            result = await self.reconcile_effect(
                instance_id=instance_id, effect_id=effect.effect_id
            )
            if result.state == SideEffectState.RECONCILED:
                resolved_count += 1
                details.append(f"reconciled:{effect.effect_id}")
            elif result.state in (SideEffectState.UNKNOWN, SideEffectState.IN_FLIGHT):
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
                ttl_override=ttl_seconds,
            )
            unconfirmed_cleanup = bool(shard.cleanup_stats.get("cleanup_unconfirmed"))
            closed_clean = (
                shard.phase
                in (
                    ShardPhase.COMPLETED,
                    ShardPhase.CANCELLED,
                    ShardPhase.INCOMPLETE,
                )
                and not unconfirmed_cleanup
            )
            if (
                run_terminal or expired or lifetime_exceeded or unconfirmed_cleanup
            ) and not closed_clean:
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
                    reconciler=self,
                )
                orphan_vms += vms
                orphan_creds += rcreds
                closed_shard = await self._store.get_shard(
                    instance_id, shard.run_id, shard.attempt, shard.shard_id
                )
                if closed_shard is not None and closed_shard.phase in (
                    ShardPhase.COMPLETED,
                    ShardPhase.CANCELLED,
                    ShardPhase.INCOMPLETE,
                ):
                    orphan_shards += 1
                if shard.sandbox_vm_id:
                    orphan_ids.add(shard.sandbox_vm_id)
                if shard.command_handle:
                    orphan_ids.add(shard.command_handle)
                if shard.credential_id:
                    orphan_ids.add(shard.credential_id)
                details.append(f"orphan_shard:{shard.shard_id}")

        # Catch provider-side resources whose owning run is missing or terminal.
        attempt_by_resource: dict[str, int] = {}
        for item in shards:
            for handle in (item.sandbox_vm_id, item.command_handle, item.credential_id):
                if handle:
                    attempt_by_resource[handle] = item.attempt
        resolve_attempt = getattr(self._provider, "resolve_resource_attempt", None)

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
            attempt = attempt_by_resource.get(resource_id)
            if attempt is None and callable(resolve_attempt):
                attempt = await resolve_attempt(resource_id)
            if attempt is None:
                attempt = owner.attempt if owner is not None else 1
            ident = IdempotencyIdentity(
                instance_id=instance_id,
                run_id=owner_run_id,
                attempt=attempt,
                idempotency_key=f"orphan-cleanup:{resource_id}",
            )
            if resource_id in active.sandbox_vm_ids:
                destroyed_ok = await ledger_destroy(
                    ledger=self._ledger,
                    provider=self._provider,
                    instance_id=instance_id,
                    run_id=owner_run_id,
                    identity=ident,
                    sandbox_vm_id=resource_id,
                    reason="ttl_orphan_backstop",
                    now=started_at,
                    reconciler=self,
                )
                if destroyed_ok:
                    orphan_vms += 1
            elif resource_id in active.command_handles:
                term = await _safe_terminate(self._provider, ident, resource_id, "TERM")
                if (
                    term is not None
                    and term.state == "succeeded"
                    and not term.result.get("terminated", False)
                    and not (await _safe_wait_stopped(self._provider, resource_id, 1.0))
                ):
                    await _safe_terminate(self._provider, ident, resource_id, "KILL")
                details.append(f"orphan_command:{resource_id}")
            elif resource_id in active.credential_ids:
                revoked_ok = await ledger_revoke(
                    ledger=self._ledger,
                    provider=self._provider,
                    instance_id=instance_id,
                    run_id=owner_run_id,
                    identity=ident,
                    credential_id=resource_id,
                    reason="ttl_orphan_backstop",
                    now=started_at,
                    reconciler=self,
                )
                if revoked_ok:
                    if resource_id in creds:
                        await self._store.upsert_credential(
                            creds[resource_id].model_copy(
                                update={"revoked_at": started_at}
                            )
                        )
                    orphan_creds += 1

        after = await self._provider.list_active_resources(instance_id=instance_id)
        remaining = len(
            {
                rid
                for rid in (
                    *after.sandbox_vm_ids,
                    *after.command_handles,
                    *after.credential_ids,
                )
                if rid in orphan_ids
            }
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
