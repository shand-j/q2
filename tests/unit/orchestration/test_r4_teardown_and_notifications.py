"""Round-4 surgical regression tests for QA R3 findings (R3-B1/B2/B3/NB1)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from temporalio.exceptions import ApplicationError

from qaas.contracts.adapter_spi import AdapterError, IdempotencyIdentity, StartRequest
from qaas.contracts.canonical import run_spec_sha256
from qaas.contracts.common import ErrorClass, RunState
from qaas.contracts.models import RunSpec
from qaas.orchestration.models import ShardPhase, SideEffectKind, SideEffectState
from qaas.orchestration.notifications import AuditLogNotifier
from qaas.orchestration.sharding import shard_identity_parts

from ._r2_broker_double import R2StrictBroker
from .conftest import make_start_payload
from .test_r3_broker_cleanup_and_reconcile import (
    _persist_fault,
    _provider,
    _provisioned,
    _service,
    _spec,
    _store,
)


@pytest.mark.at("AT-003-05")
async def test_r4_destroy_sandbox_actively_reconciles_terminal_undestroyed_vm(
    base_run_spec: dict[str, Any],
) -> None:
    """provenance.destroyed flips ONLY in response to bridge /execution/reconcile."""
    spec = _spec(base_run_spec)
    broker = R2StrictBroker(spec["instance_id"], spec=spec)
    broker.destroy_available = False
    provider = _provider(broker)
    parsed = RunSpec.model_validate(spec)
    _, idem, sid = shard_identity_parts(parsed, attempt=1, ordinal=1, total=1)
    ident = IdempotencyIdentity(
        instance_id=spec["instance_id"],
        run_id=spec["run_id"],
        attempt=1,
        shard_id=sid,
        idempotency_key=idem,
        request_sha256=run_spec_sha256(parsed),
    )
    try:
        prov = await provider.provision_sandbox(
            identity=ident, run_spec=spec, shard_id=sid
        )
        exec_id = str(prov.provider_handle)
        broker.set_shard_outcome(exec_id, 1, "passed", classification="passed")
        broker.executions[exec_id]["shards"][0]["attempts"][-1]["provenance"] = {
            "destroyed": False
        }

        failed = await provider.destroy_sandbox(
            identity=ident, sandbox_vm_id=exec_id, reason="cleanup"
        )
        assert failed.state == "failed" and failed.error is not None
        assert failed.error.code == "sandbox_destroy_unconfirmed"
        assert (
            broker.executions[exec_id]["shards"][0]["attempts"][-1]["provenance"][
                "destroyed"
            ]
            is False
        )

        # Recover destroy(); only an active bridge reconcile/teardown call flips it.
        broker.destroy_available = True
        recovered = await provider.destroy_sandbox(
            identity=ident, sandbox_vm_id=exec_id, reason="retry"
        )
        assert (
            recovered.state == "succeeded" and recovered.result["destroyed"] is True
        ), recovered
        assert (
            broker.executions[exec_id]["shards"][0]["attempts"][-1]["provenance"][
                "destroyed"
            ]
            is True
        )
        assert broker.teardown_retry_calls or broker.v1_reconcile_calls, (
            "bridge must actively invoke /execution/reconcile or /v1/reconcile"
        )
    finally:
        await provider.aclose()


@pytest.mark.at("AT-003-05")
async def test_r4_sweep_converges_after_transient_destroy_failure_recovers(
    tmp_path: Path, base_run_spec: dict[str, Any], instance_config: Any
) -> None:
    spec = _spec(base_run_spec)
    store, engine = await _store(tmp_path)
    broker = R2StrictBroker(spec["instance_id"], spec=spec)
    broker.destroy_available = False
    provider = _provider(broker, store)
    service = _service(instance_config, store, provider)
    iid, rid = spec["instance_id"], spec["run_id"]
    try:
        shs = await _provisioned(service, spec)
        sh = shs[0]
        exec_id = next(iter(broker.executions))
        broker.set_shard_outcome(exec_id, 1, "passed", classification="passed")
        broker.executions[exec_id]["shards"][0]["attempts"][-1]["provenance"] = {
            "destroyed": False
        }
        srow = await store.get_shard(iid, rid, 1, sh["shard_id"])
        assert srow is not None
        await store.upsert_shard(
            srow.model_copy(
                update={
                    "phase": ShardPhase.TERMINATING,
                    "command_handle": exec_id,
                    "cleanup_stats": {"cleanup_unconfirmed": 1},
                }
            )
        )
        run = await store.get_run(iid, rid)
        assert run is not None
        await store.save_run(
            run.model_copy(
                update={"state": RunState.CANCELLED, "cancel_requested": True}
            ),
            expected_version=run.version,
        )

        rep1 = await service.reconciler.sweep(instance_id=iid, ttl_seconds=0)
        mid = await store.get_shard(iid, rid, 1, sh["shard_id"])
        assert (
            rep1.orphans_remaining == 1
            and mid is not None
            and mid.sandbox_vm_id == exec_id
        )

        broker.destroy_available = True
        rep2 = await service.reconciler.sweep(instance_id=iid, ttl_seconds=0)
        after = await store.get_shard(iid, rid, 1, sh["shard_id"])
        assert (
            broker.executions[exec_id]["shards"][0]["attempts"][-1]["provenance"][
                "destroyed"
            ]
            is True
        )
        assert after is not None and after.sandbox_vm_id is None
        assert rep2.orphans_remaining == 0, rep2
    finally:
        await provider.aclose()
        await engine.dispose()


@pytest.mark.at("AT-003-01")
@pytest.mark.at("AT-003-03")
async def test_r4_profile_digest_lookup_failure_fails_closed_without_shard_or_dispatch(
    tmp_path: Path, base_run_spec: dict[str, Any], instance_config: Any
) -> None:
    spec = _spec(base_run_spec)
    spec["execution_profile"].pop("sha256", None)
    store, engine = await _store(tmp_path)
    broker = R2StrictBroker(spec["instance_id"], spec=spec)
    broker.profile_digests["unit-python"] = base_run_spec["execution_profile"]["sha256"]
    _persist_fault(
        broker,
        "/v1/profiles",
        broker.error_response(
            503, "STATE_UNAVAILABLE", "infrastructure_failure", "profiles down"
        ),
    )
    provider = _provider(broker, store)
    service = _service(instance_config, store, provider)
    try:
        await service.start(StartRequest.model_validate(make_start_payload(spec)))
        await service.activities.policy_check(spec["run_id"])
        await service.activities.check_capacity(spec["run_id"], 1)
        await service.activities.mark_executing(spec["run_id"], 1)

        with pytest.raises(ApplicationError) as exc_info:
            await service.activities.provision_shard(spec["run_id"], 1, 1, 1)
        assert exc_info.value.type == ErrorClass.INFRASTRUCTURE_FAILURE.value
        assert broker.start_requests == []
        shards = await store.list_shards(spec["instance_id"], spec["run_id"])
        assert all(s.sandbox_vm_id is None for s in shards)
        assert all(
            s.idempotency_key.startswith("idem:") and "1/1" not in s.idempotency_key
            for s in shards
        )
    finally:
        await provider.aclose()
        await engine.dispose()


@pytest.mark.at("AT-003-01")
async def test_r4_profile_digest_missing_profile_fails_closed(
    base_run_spec: dict[str, Any],
) -> None:
    spec = _spec(base_run_spec)
    spec["execution_profile"].pop("sha256", None)
    broker = R2StrictBroker(spec["instance_id"], spec=spec)
    provider = _provider(broker)
    parsed = RunSpec.model_validate(spec)
    _, idem, sid = shard_identity_parts(parsed, attempt=1, ordinal=1, total=1)
    ident = IdempotencyIdentity(
        instance_id=spec["instance_id"],
        run_id=spec["run_id"],
        attempt=1,
        shard_id=sid,
        idempotency_key=idem,
        request_sha256=run_spec_sha256(parsed),
    )
    try:
        out = await provider.provision_sandbox(
            identity=ident, run_spec=spec, shard_id=sid
        )
        assert out.state == "failed" and out.error is not None
        assert out.error.error_class in (
            ErrorClass.MISSING_CONTEXT,
            ErrorClass.INFRASTRUCTURE_FAILURE,
        )
        assert broker.start_requests == []
    finally:
        await provider.aclose()


@pytest.mark.at("AT-003-02")
@pytest.mark.at("AT-003-05")
async def test_r4_notification_reconcile_does_not_match_other_event_same_run_digest(
    tmp_path: Path, base_run_spec: dict[str, Any], instance_config: Any
) -> None:
    spec = _spec(base_run_spec)
    store, engine = await _store(tmp_path)
    broker = R2StrictBroker(spec["instance_id"], spec=spec)
    provider = _provider(broker, store)
    service = _service(instance_config, store, provider)
    iid, rid = spec["instance_id"], spec["run_id"]
    try:
        await service.start(StartRequest.model_validate(make_start_payload(spec)))
        run = await store.get_run(iid, rid)
        assert run is not None

        prop_key = f"{run.idempotency_key}:notify:PROPOSED"
        await provider.notify(
            identity=IdempotencyIdentity(
                instance_id=iid,
                run_id=rid,
                attempt=1,
                idempotency_key=prop_key,
                request_sha256=run.input_digest,
            ),
            event="PROPOSED",
            summary="done",
        )
        cancel_key = f"{run.idempotency_key}:notify:CANCELLED"
        cancel_ident = IdempotencyIdentity(
            instance_id=iid,
            run_id=rid,
            attempt=1,
            idempotency_key=cancel_key,
            request_sha256=run.input_digest,
        )
        rec, dispatch = await service.ledger.begin(
            instance_id=iid,
            run_id=rid,
            kind=SideEffectKind.NOTIFICATION,
            identity=cancel_ident,
            request_sha256=run.input_digest,
        )
        assert dispatch
        await service.ledger.mark_unknown(
            instance_id=iid,
            effect_id=rec.effect_id,
            error=AdapterError(
                error_class=ErrorClass.UNKNOWN,
                code="provider_timeout",
                message="timeout",
                retryable=False,
                outcome_unknown=True,
            ),
        )
        resolved = await service.reconciler.reconcile_effect(
            instance_id=iid, effect_id=rec.effect_id, force=True
        )
        assert (
            resolved.state != SideEffectState.RECONCILED
            or (resolved.result or {}).get("reconcile_applied") is False
        ), resolved

        # Once CANCELLED is actually recorded, reconciliation confirms it.
        await provider.notify(
            identity=cancel_ident, event="CANCELLED", summary="cancelled"
        )
        resolved2 = await service.reconciler.reconcile_effect(
            instance_id=iid, effect_id=rec.effect_id, force=True
        )
        assert resolved2.state == SideEffectState.RECONCILED
        assert (resolved2.result or {}).get("reconcile_applied") is True
    finally:
        await provider.aclose()
        await engine.dispose()


@pytest.mark.at("AT-003-05")
async def test_r4_notify_dedup_exact_key_not_prefix_substring(
    tmp_path: Path, base_run_spec: dict[str, Any], instance_config: Any
) -> None:
    spec = _spec(base_run_spec)
    store, engine = await _store(tmp_path)
    notifier = AuditLogNotifier(store)
    service = _service(instance_config, store, notifier)
    try:
        await service.start(StartRequest.model_validate(make_start_payload(spec)))
        run = await store.get_run(spec["instance_id"], spec["run_id"])
        assert run is not None

        async def _notify(key: str, event: str) -> Any:
            return await notifier(
                IdempotencyIdentity(
                    instance_id=spec["instance_id"],
                    run_id=spec["run_id"],
                    attempt=1,
                    idempotency_key=key,
                    request_sha256=run.input_digest,
                ),
                event,
                f"run {spec['run_id']} {event}",
            )

        k_prop = f"{run.idempotency_key}:notify:PROPOSED"
        k_prop_v2 = f"{run.idempotency_key}:notify:PROPOSED_V2"
        k_cancel = f"{run.idempotency_key}:notify:CANCELLED"

        second = await _notify(k_prop_v2, "PROPOSED_V2")
        assert second.result.get("duplicate") is not True
        first = await _notify(k_prop, "PROPOSED")
        retry = await _notify(k_prop, "PROPOSED")
        assert first.result.get("duplicate") is not True, first.result
        assert retry.result.get("duplicate") is True
        third = await _notify(k_cancel, "CANCELLED")
        assert third.result.get("duplicate") is not True

        rows = [
            a
            for a in await store.list_audits(spec["instance_id"], spec["run_id"])
            if a.action == "run.notify"
        ]
        assert len(rows) == 3, [r.reason for r in rows]
        # Event-specific request digests, never bare shared run.input_digest.
        assert all(r.request_digest != run.input_digest for r in rows)
        assert len({r.request_digest for r in rows}) == 3
    finally:
        await engine.dispose()
