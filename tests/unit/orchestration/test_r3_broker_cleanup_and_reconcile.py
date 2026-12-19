"""Round-3 regression tests for PR #45 review findings (L45-1, B1-B6, NB-R2)."""

from __future__ import annotations

import asyncio
import copy
import uuid
from pathlib import Path
from typing import Any

import httpx
import pytest
from temporalio.exceptions import ApplicationError

from qaas.contracts.adapter_spi import AdapterError, IdempotencyIdentity
from qaas.contracts.canonical import run_spec_sha256
from qaas.contracts.common import ErrorClass, RunState, ShardStatus
from qaas.contracts.models import RunSpec
from qaas.deployment.migrations import run_alembic_upgrade
from qaas.orchestration.broker_provider import (
    BrokerProviderConfig,
    HttpBrokerEffectProvider,
)
from qaas.orchestration.db import (
    SqlAlchemyOrchestrationStore,
    build_async_engine,
    build_session_factory,
)
from qaas.orchestration.errors import CleanupUnconfirmedError
from qaas.orchestration.models import (
    CredentialRecord,
    ShardPhase,
    ShardState,
    SideEffectKind,
    SideEffectState,
    shift_iso,
)
from qaas.orchestration.notifications import AuditLogNotifier
from qaas.orchestration.ports import (
    DeterministicFakeProvider,
    EffectOutcome,
    failed_outcome,
)
from qaas.orchestration.service import (
    LocalWorkflowStarter,
    TemporalClientWorkflowStarter,
    TemporalOrchestrationService,
    workflow_id_for,
)
from qaas.orchestration.sharding import shard_identity_parts
from qaas.orchestration.telemetry import OrchestrationTelemetry

from ._r2_broker_double import R2StrictBroker
from .conftest import make_start_payload
from .test_r2_reconcile_and_restart import _temporal_worker


def _spec(base: dict[str, Any], shards: int = 1) -> dict[str, Any]:
    spec = {
        **copy.deepcopy(base),
        "run_id": str(uuid.uuid4()),
        "intent_id": str(uuid.uuid4()),
        "resources": {**base["resources"], "max_concurrent_shards": shards},
    }
    spec["idempotency_key"] = f"{spec['instance_id']}:{spec['intent_id']}:unit-v1"
    return spec


async def _store(tmp_path: Path) -> tuple[SqlAlchemyOrchestrationStore, Any]:
    url = f"sqlite+aiosqlite:///{tmp_path / f'{uuid.uuid4().hex[:8]}.sqlite'}"
    await asyncio.to_thread(run_alembic_upgrade, url)
    engine = build_async_engine(url)
    return SqlAlchemyOrchestrationStore(build_session_factory(engine)), engine


def _provider(
    broker: R2StrictBroker,
    store: SqlAlchemyOrchestrationStore | None = None,
    *,
    notifier: Any = None,
) -> HttpBrokerEffectProvider:
    async def _load(_iid: str, rid: str) -> dict[str, Any] | None:
        if store is None:
            return None
        run = await store.get_run(broker.instance_id, rid)
        return run.run_spec if run is not None else None

    return HttpBrokerEffectProvider(
        BrokerProviderConfig(
            base_url="http://broker.internal:8080",
            instance_id=broker.instance_id,
            poll_interval_seconds=0.005,
            execution_timeout_seconds=2.0,
            term_grace_seconds=0,
        ),
        client=httpx.AsyncClient(transport=broker.transport()),
        env={"BROKER_SERVICE_TOKEN": broker.token},
        run_spec_loader=_load if store is not None else None,
        notifier=notifier if notifier is not None else AuditLogNotifier(store),
        store=store,
    )


def _service(
    ic: Any,
    store: SqlAlchemyOrchestrationStore,
    provider: Any,
    *,
    client: Any = None,
    queue: str = "qaas-r3-test",
) -> TemporalOrchestrationService:
    starter = (
        TemporalClientWorkflowStarter(
            client, task_queue=queue, task_timeout_seconds=1.0
        )
        if client is not None
        else LocalWorkflowStarter()
    )
    return TemporalOrchestrationService(
        instance_config=ic,
        store=store,
        provider=provider,
        telemetry=OrchestrationTelemetry.noop(),
        workflow_starter=starter,
    )


async def _provisioned(
    service: TemporalOrchestrationService, spec: dict[str, Any], shards: int = 1
) -> list[dict[str, Any]]:
    await service.start(
        __import__(
            "qaas.contracts.adapter_spi", fromlist=["StartRequest"]
        ).StartRequest.model_validate(make_start_payload(spec))
    )
    await service.activities.policy_check(spec["run_id"])
    await service.activities.check_capacity(spec["run_id"], 1)
    await service.activities.mark_executing(spec["run_id"], 1)
    return [
        await service.activities.provision_shard(spec["run_id"], 1, i, shards)
        for i in range(1, shards + 1)
    ]


def _persist_fault(broker: R2StrictBroker, path: str, response: httpx.Response) -> None:
    def _fault(_req: httpx.Request) -> httpx.Response:
        broker.push_fault(path, _fault)
        return response

    broker.push_fault(path, _fault)


# ---------------------------------------------------------------------------
# L45-1 / B3: ground-truth VM destruction and credential revocation
# ---------------------------------------------------------------------------


@pytest.mark.at("AT-003-05")
@pytest.mark.parametrize("outcome", ["passed", "failed", "cancelled"])
async def test_r3_destroy_sandbox_requires_provenance_destroyed(
    base_run_spec: dict[str, Any], outcome: str
) -> None:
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
        broker.set_shard_outcome(
            exec_id,
            1,
            outcome,
            classification="passed" if outcome == "passed" else "product_failure",
        )
        broker.executions[exec_id]["shards"][0]["attempts"][-1]["provenance"] = {
            "destroyed": False
        }

        out = await provider.destroy_sandbox(
            identity=ident, sandbox_vm_id=exec_id, reason="cleanup"
        )
        assert not (out.state == "succeeded" and out.result.get("destroyed") is True), (
            out
        )

        queried = await provider.query_by_identity(
            identity=ident, kind=SideEffectKind.SANDBOX_DESTROY
        )
        assert not (
            queried.state == "succeeded" and queried.result.get("applied") is True
        ), queried

        broker.destroy_available = True
        broker.executions[exec_id]["shards"][0]["attempts"][-1]["provenance"] = {
            "destroyed": True
        }
        confirmed = await provider.destroy_sandbox(
            identity=ident, sandbox_vm_id=exec_id, reason="cleanup"
        )
        assert confirmed.state == "succeeded" and confirmed.result["destroyed"] is True
        q_ok = await provider.query_by_identity(
            identity=ident, kind=SideEffectKind.SANDBOX_DESTROY
        )
        assert q_ok.state == "succeeded" and q_ok.result["applied"] is True
    finally:
        await provider.aclose()


@pytest.mark.at("AT-003-05")
async def test_r3_destroy_sandbox_bounded_poll_confirms_late_teardown(
    base_run_spec: dict[str, Any],
) -> None:
    spec = _spec(base_run_spec)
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
        prov = await provider.provision_sandbox(
            identity=ident, run_spec=spec, shard_id=sid
        )
        exec_id = str(prov.provider_handle)
        broker.set_shard_outcome(exec_id, 1, "passed", classification="passed")
        broker.executions[exec_id]["shards"][0]["attempts"][-1]["provenance"] = {
            "destroyed": False
        }

        async def _late_destroy() -> None:
            await asyncio.sleep(0.05)
            broker.executions[exec_id]["shards"][0]["attempts"][-1]["provenance"] = {
                "destroyed": True
            }

        task = asyncio.create_task(_late_destroy())
        out = await provider.destroy_sandbox(
            identity=ident, sandbox_vm_id=exec_id, reason="cleanup"
        )
        await task
        assert out.state == "succeeded" and out.result["destroyed"] is True
    finally:
        await provider.aclose()


@pytest.mark.at("AT-003-05")
async def test_r3_revoke_not_confirmed_by_cancellation_requested_alone(
    base_run_spec: dict[str, Any],
) -> None:
    spec = _spec(base_run_spec)
    broker = R2StrictBroker(spec["instance_id"], spec=spec)
    broker.cancel_mode = "async"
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
        broker.set_running(exec_id, 1)
        broker.executions[exec_id]["cancellation_requested"] = True

        out = await provider.revoke_credentials(
            identity=ident, credential_id="cred-1", reason="cleanup"
        )
        assert not (out.state == "succeeded" and out.result.get("revoked") is True), out
        term = await provider.terminate_command(
            identity=ident, command_handle=exec_id, signal="TERM"
        )
        assert term.result.get("terminated") is not True
        q_rev = await provider.query_by_identity(
            identity=ident, kind=SideEffectKind.CREDENTIAL_REVOKE
        )
        assert not (
            q_rev.state == "succeeded" and q_rev.result.get("applied") is True
        ), q_rev

        broker.complete_cancellation(exec_id)
        confirmed = await provider.revoke_credentials(
            identity=ident, credential_id="cred-1", reason="cleanup"
        )
        assert confirmed.state == "succeeded" and confirmed.result["revoked"] is True
    finally:
        await provider.aclose()


@pytest.mark.at("AT-003-05")
async def test_r3_cleanup_preserves_vm_handle_until_provenance_destroyed(
    tmp_path: Path, base_run_spec: dict[str, Any], instance_config: Any
) -> None:
    spec = _spec(base_run_spec)
    store, engine = await _store(tmp_path)
    broker = R2StrictBroker(spec["instance_id"], spec=spec)
    broker.destroy_available = False
    provider = _provider(broker, store)
    service = _service(instance_config, store, provider)
    try:
        shs = await _provisioned(service, spec)
        exec_id = next(iter(broker.executions))
        broker.set_shard_outcome(exec_id, 1, "passed", classification="passed")
        broker.executions[exec_id]["shards"][0]["attempts"][-1]["provenance"] = {
            "destroyed": False
        }
        srow = await store.get_shard(
            spec["instance_id"], spec["run_id"], 1, shs[0]["shard_id"]
        )
        assert srow is not None
        srow = await store.upsert_shard(
            srow.model_copy(update={"command_handle": exec_id})
        )

        from qaas.orchestration.reconcile import terminate_and_cleanup_shard

        stats = await terminate_and_cleanup_shard(
            store=store,
            ledger=service.ledger,
            provider=provider,
            instance_id=spec["instance_id"],
            run_id=spec["run_id"],
            attempt=1,
            shard_id=srow.shard_id,
            reason="test_unconfirmed_destroy",
            term_grace_seconds=0,
            cancelled=False,
            now=broker.now,
        )
        assert stats[2] == 0, (
            "vms_destroyed incremented while provenance.destroyed=False"
        )
        after = await store.get_shard(
            spec["instance_id"], spec["run_id"], 1, srow.shard_id
        )
        assert after is not None and after.sandbox_vm_id == exec_id
        assert after.phase == ShardPhase.TERMINATING
        assert after.cleanup_stats.get("cleanup_unconfirmed") == 1
    finally:
        await provider.aclose()
        await engine.dispose()


# ---------------------------------------------------------------------------
# B1: strict classification on reconcile / sweep / cached pass / finalize
# ---------------------------------------------------------------------------


class _QueryResultProvider(DeterministicFakeProvider):
    def __init__(self, result: dict[str, Any]) -> None:
        super().__init__()
        self._result = result

    async def query_by_identity(
        self,
        *,
        identity: IdempotencyIdentity,
        kind: SideEffectKind,
        provider_handle: str | None = None,
    ) -> EffectOutcome:
        if kind == SideEffectKind.TEST_EXECUTE:
            return EffectOutcome(
                state="succeeded",
                provider_handle=provider_handle or "exec_q",
                result={"found": True, "applied": True, **self._result},
            )
        if kind == SideEffectKind.COMMAND_START:
            return EffectOutcome(
                state="succeeded",
                provider_handle=provider_handle or "exec_q",
                result={
                    "found": True,
                    "applied": True,
                    "command_handle": provider_handle or "exec_q",
                },
            )
        return await super().query_by_identity(
            identity=identity, kind=kind, provider_handle=provider_handle
        )


@pytest.mark.at("AT-003-02")
@pytest.mark.parametrize(
    "bad_result",
    [
        {"classification": "passed", "exit_code": 1},
        {
            "classification": "passed",
            "exit_code": 7,
            "missing_evidence": ["mandatory.xml"],
        },
        {"classification": "passed", "exit_code": 0, "missing_evidence": ["junit.xml"]},
        {"classification": "passed", "exit_code": 0, "egress_denials": 1},
    ],
)
async def test_r3_reconcile_and_sweep_never_promote_inconsistent_pass(
    tmp_path: Path,
    base_run_spec: dict[str, Any],
    instance_config: Any,
    bad_result: dict[str, Any],
) -> None:
    spec = _spec(base_run_spec)
    store, engine = await _store(tmp_path)
    provider = _QueryResultProvider(bad_result)
    service = _service(instance_config, store, provider)
    iid, rid = spec["instance_id"], spec["run_id"]
    try:
        shs = await _provisioned(service, spec)
        sh = shs[0]
        run = await store.get_run(iid, rid)
        assert run is not None
        t_id = IdempotencyIdentity(
            instance_id=iid,
            run_id=rid,
            attempt=1,
            shard_id=sh["shard_id"],
            idempotency_key=f"{sh['idempotency_key']}:test",
            request_sha256=run.input_digest,
        )
        rec, disp = await service.ledger.begin(
            instance_id=iid,
            run_id=rid,
            kind=SideEffectKind.TEST_EXECUTE,
            identity=t_id,
            request_sha256=run.input_digest,
        )
        assert disp
        await service.ledger.mark_unknown(
            instance_id=iid,
            effect_id=rec.effect_id,
            error=AdapterError(
                error_class=ErrorClass.UNKNOWN,
                code="t",
                message="t",
                retryable=False,
                outcome_unknown=True,
            ),
        )
        await service.reconciler.sweep(instance_id=iid)
        stored = await store.get_shard(iid, rid, 1, sh["shard_id"])
        assert stored is not None and stored.classification != ShardStatus.PASSED, (
            stored
        )

        ex_res = None
        with pytest.raises(ApplicationError):
            ex_res = await service.activities.execute_shard(rid, 1, sh["shard_id"])
        assert ex_res is None or ex_res.get("classification") != "passed"
        fin = await service.activities.finalize_run(rid, 1)
        durable = await store.get_run(iid, rid)
        assert durable is not None and durable.state != RunState.PROPOSED
        assert not (fin.get("all_passed") and fin.get("state") == "PROPOSED")
    finally:
        await engine.dispose()


@pytest.mark.at("AT-003-02")
async def test_r3_cached_completed_pass_requires_verified_cleanup(
    tmp_path: Path, base_run_spec: dict[str, Any], instance_config: Any
) -> None:
    spec = _spec(base_run_spec)
    store, engine = await _store(tmp_path)
    provider = DeterministicFakeProvider()
    service = _service(instance_config, store, provider)
    iid, rid = spec["instance_id"], spec["run_id"]
    try:
        shs = await _provisioned(service, spec)
        srow = await store.get_shard(iid, rid, 1, shs[0]["shard_id"])
        assert srow is not None
        # Unverified legacy row: PASSED+COMPLETED with unconfirmed cleanup
        # and a non-zero recorded exit code.
        await store.upsert_shard(
            srow.model_copy(
                update={
                    "phase": ShardPhase.COMPLETED,
                    "classification": ShardStatus.PASSED,
                    "cleanup_stats": {"cleanup_unconfirmed": 1, "exit_code": 1},
                }
            )
        )
        with pytest.raises(ApplicationError):
            await service.activities.execute_shard(rid, 1, srow.shard_id)
        fin = await service.activities.finalize_run(rid, 1)
        durable = await store.get_run(iid, rid)
        assert durable is not None and durable.state != RunState.PROPOSED
        assert fin.get("all_passed") is not True
    finally:
        await engine.dispose()


# ---------------------------------------------------------------------------
# B2: unconfirmed non-passed / reconciled cleanup must stay open (TERMINATING)
# ---------------------------------------------------------------------------


@pytest.mark.at("AT-003-05")
@pytest.mark.parametrize("fault_status", [422, 500])
async def test_r3_nonpassed_cancelled_unconfirmed_release_stays_terminating(
    tmp_path: Path,
    base_run_spec: dict[str, Any],
    instance_config: Any,
    fault_status: int,
) -> None:
    spec = _spec(base_run_spec)
    store, engine = await _store(tmp_path)
    broker = R2StrictBroker(spec["instance_id"], spec=spec)
    provider = _provider(broker, store)
    service = _service(instance_config, store, provider)
    iid, rid = spec["instance_id"], spec["run_id"]
    try:
        shs = await _provisioned(service, spec)
        sh = shs[0]
        exec_id = next(iter(broker.executions))
        broker.set_running(exec_id, 1)
        srow = await store.get_shard(iid, rid, 1, sh["shard_id"])
        assert srow is not None
        srow = await store.upsert_shard(
            srow.model_copy(update={"command_handle": exec_id})
        )
        run = await store.get_run(iid, rid)
        assert run is not None

        crec, _ = await service.ledger.begin(
            instance_id=iid,
            run_id=rid,
            kind=SideEffectKind.COMMAND_START,
            identity=IdempotencyIdentity(
                instance_id=iid,
                run_id=rid,
                attempt=1,
                shard_id=srow.shard_id,
                idempotency_key=f"{srow.idempotency_key}:exec",
                request_sha256=run.input_digest,
            ),
            request_sha256=run.input_digest,
        )
        await service.ledger.succeed(
            instance_id=iid,
            effect_id=crec.effect_id,
            provider_handle=exec_id,
            result={"command_handle": exec_id},
        )
        trec, _ = await service.ledger.begin(
            instance_id=iid,
            run_id=rid,
            kind=SideEffectKind.TEST_EXECUTE,
            identity=IdempotencyIdentity(
                instance_id=iid,
                run_id=rid,
                attempt=1,
                shard_id=srow.shard_id,
                idempotency_key=f"{srow.idempotency_key}:test",
                request_sha256=run.input_digest,
            ),
            request_sha256=run.input_digest,
        )
        await service.ledger.mark_reconciled(
            instance_id=iid,
            effect_id=trec.effect_id,
            applied=True,
            provider_handle=exec_id,
            result={
                "found": True,
                "applied": True,
                "classification": "cancelled",
                "evidence_refs": [],
            },
        )
        cls = "product_failure" if fault_status == 422 else "infrastructure_failure"
        _persist_fault(
            broker,
            "/execution/cancel",
            broker.error_response(fault_status, "ERR", cls, "cancel blocked"),
        )

        with pytest.raises(ApplicationError):
            await service.activities.execute_shard(rid, 1, srow.shard_id)
        after = await store.get_shard(iid, rid, 1, srow.shard_id)
        assert after is not None
        assert after.phase == ShardPhase.TERMINATING, after
        assert after.cleanup_stats.get("cleanup_unconfirmed") == 1
        assert after.command_handle == exec_id and after.sandbox_vm_id == exec_id

        broker.faults.clear()
        await service.reconciler.sweep(instance_id=iid)
        assert broker.executions[exec_id]["cancellation_requested"] is True
    finally:
        await provider.aclose()
        await engine.dispose()


@pytest.mark.at("AT-003-02")
async def test_r3_reconcile_preserve_phase_unconfirmed_cleanup_stays_open(
    tmp_path: Path, base_run_spec: dict[str, Any], instance_config: Any
) -> None:
    class _FailCleanup(_QueryResultProvider):
        async def terminate_command(self, **kwargs: Any) -> EffectOutcome:
            return failed_outcome(
                ErrorClass.INFRASTRUCTURE_FAILURE, "term", "unconfirmed", retryable=True
            )

        async def revoke_credentials(self, **kwargs: Any) -> EffectOutcome:
            return failed_outcome(
                ErrorClass.INFRASTRUCTURE_FAILURE, "rev", "unconfirmed", retryable=True
            )

        async def destroy_sandbox(self, **kwargs: Any) -> EffectOutcome:
            return failed_outcome(
                ErrorClass.INFRASTRUCTURE_FAILURE, "des", "unconfirmed", retryable=True
            )

    spec = _spec(base_run_spec)
    store, engine = await _store(tmp_path)
    provider = _FailCleanup({"classification": "infrastructure_failed"})
    service = _service(instance_config, store, provider)
    iid, rid = spec["instance_id"], spec["run_id"]
    try:
        shs = await _provisioned(service, spec)
        sh = shs[0]
        srow = await store.get_shard(iid, rid, 1, sh["shard_id"])
        assert srow is not None
        await store.upsert_shard(
            srow.model_copy(
                update={
                    "sandbox_vm_id": "exec_live",
                    "command_handle": "exec_live",
                    "phase": ShardPhase.RUNNING,
                }
            )
        )
        run = await store.get_run(iid, rid)
        assert run is not None
        rec, _ = await service.ledger.begin(
            instance_id=iid,
            run_id=rid,
            kind=SideEffectKind.TEST_EXECUTE,
            identity=IdempotencyIdentity(
                instance_id=iid,
                run_id=rid,
                attempt=1,
                shard_id=sh["shard_id"],
                idempotency_key=f"{sh['idempotency_key']}:test",
                request_sha256=run.input_digest,
            ),
            request_sha256=run.input_digest,
        )
        await service.reconciler.reconcile_effect(
            instance_id=iid, effect_id=rec.effect_id, force=True
        )
        after = await store.get_shard(iid, rid, 1, sh["shard_id"])
        assert after is not None
        assert after.phase not in (
            ShardPhase.COMPLETED,
            ShardPhase.CANCELLED,
            ShardPhase.INCOMPLETE,
        ), after
        assert after.cleanup_stats.get("cleanup_unconfirmed") == 1
        assert (
            after.command_handle == "exec_live" and after.sandbox_vm_id == "exec_live"
        )
    finally:
        await engine.dispose()


@pytest.mark.at("AT-003-05")
@pytest.mark.parametrize(
    "phase", [ShardPhase.COMPLETED, ShardPhase.INCOMPLETE, ShardPhase.CANCELLED]
)
async def test_r3_cancel_run_rejects_unconfirmed_closed_phase(
    tmp_path: Path,
    base_run_spec: dict[str, Any],
    instance_config: Any,
    phase: ShardPhase,
) -> None:
    spec = _spec(base_run_spec)
    store, engine = await _store(tmp_path)
    broker = R2StrictBroker(spec["instance_id"], spec=spec)
    provider = _provider(broker, store)
    service = _service(instance_config, store, provider)
    iid, rid = spec["instance_id"], spec["run_id"]
    try:
        shs = await _provisioned(service, spec)
        sh = shs[0]
        exec_id = next(iter(broker.executions))
        broker.set_running(exec_id, 1)
        await store.upsert_credential(
            CredentialRecord(
                credential_id=sh["credential_id"],
                instance_id=iid,
                run_id=rid,
                shard_id=sh["shard_id"],
                audience="artifact-upload",
                secret_ref="env-ref://SYNTHETIC",
                issued_at=broker.now,
                expires_at=shift_iso(broker.now, seconds=600),
                revoked_at=broker.now,
            )
        )
        srow = await store.get_shard(iid, rid, 1, sh["shard_id"])
        assert srow is not None
        await store.upsert_shard(
            srow.model_copy(
                update={
                    "phase": phase,
                    "classification": ShardStatus.FAILED,
                    "command_handle": None,
                    "sandbox_vm_id": exec_id,
                    "credential_id": sh["credential_id"],
                    "cleanup_stats": {
                        "cleanup_unconfirmed": 1,
                        "vms_destroyed": 0,
                        "term_signals": 0,
                    },
                }
            )
        )
        with pytest.raises(CleanupUnconfirmedError):
            await service.reconciler.cancel_run(
                instance_id=iid, run_id=rid, reason="user_cancel", term_grace_seconds=0
            )
    finally:
        await provider.aclose()
        await engine.dispose()


# ---------------------------------------------------------------------------
# B4: stranded IN_FLIGHT cleanup rows reconcile and converge
# ---------------------------------------------------------------------------


@pytest.mark.at("AT-003-01")
@pytest.mark.at("AT-003-05")
async def test_r3_graceful_worker_shutdown_mid_cleanup_converges(
    tmp_path: Path,
    temporal_env: Any,
    base_run_spec: dict[str, Any],
    instance_config: Any,
) -> None:
    spec = _spec(base_run_spec)
    store, engine = await _store(tmp_path)
    broker = R2StrictBroker(spec["instance_id"], spec=spec)
    queue = f"qaas-r3-b4-{uuid.uuid4().hex[:8]}"
    provider1 = _provider(broker, store)
    service1 = _service(
        instance_config, store, provider1, client=temporal_env.client, queue=queue
    )
    entered = asyncio.Event()
    orig_revoke = provider1.revoke_credentials
    delay = {"on": True}

    async def _slow_revoke(*, identity: Any, credential_id: str, reason: str) -> Any:
        if delay["on"] and reason == "shard_completed":
            delay["on"] = False
            entered.set()
            await asyncio.sleep(15.0)
        return await orig_revoke(
            identity=identity, credential_id=credential_id, reason=reason
        )

    provider1.revoke_credentials = _slow_revoke  # type: ignore[method-assign]
    worker1 = _temporal_worker(temporal_env.client, service1, queue)
    w1_closed = False
    worker2 = None
    provider2 = None
    try:
        async with worker1:
            await service1.start(
                __import__(
                    "qaas.contracts.adapter_spi", fromlist=["StartRequest"]
                ).StartRequest.model_validate(make_start_payload(spec))
            )
            for _ in range(500):
                shards = await store.list_shards(spec["instance_id"], spec["run_id"])
                if shards and all(
                    s.phase == ShardPhase.RUNNING and s.command_handle for s in shards
                ):
                    break
                await asyncio.sleep(0.01)
            exec_id = next(iter(broker.executions))
            broker.set_shard_outcome(exec_id, 1, "passed", classification="passed")
            await asyncio.wait_for(entered.wait(), timeout=10.0)
            await worker1.shutdown()
            w1_closed = True
            delay["on"] = False

            provider2 = _provider(broker, store)
            service2 = _service(
                instance_config,
                store,
                provider2,
                client=temporal_env.client,
                queue=queue,
            )
            worker2 = _temporal_worker(temporal_env.client, service2, queue)
            async with worker2:
                handle = temporal_env.client.get_workflow_handle(
                    workflow_id_for(spec["instance_id"], spec["run_id"])
                )
                result = await asyncio.wait_for(handle.result(), timeout=30.0)
                assert result["state"] == "PROPOSED", result
                assert broker.executions_started_total == 1
    finally:
        if not w1_closed:
            await worker1.shutdown()
        await provider1.aclose()
        if provider2 is not None:
            await provider2.aclose()
        await engine.dispose()


@pytest.mark.at("AT-003-05")
async def test_r3_sweep_reconciles_lease_expired_inflight_effects(
    tmp_path: Path, base_run_spec: dict[str, Any], instance_config: Any
) -> None:
    spec = _spec(base_run_spec)
    store, engine = await _store(tmp_path)
    provider = DeterministicFakeProvider()
    service = _service(instance_config, store, provider)
    iid, rid = spec["instance_id"], spec["run_id"]
    try:
        shs = await _provisioned(service, spec)
        sh = shs[0]
        run = await store.get_run(iid, rid)
        assert run is not None
        ident = IdempotencyIdentity(
            instance_id=iid,
            run_id=rid,
            attempt=1,
            shard_id=sh["shard_id"],
            idempotency_key=f"{sh['idempotency_key']}:revoke",
            request_sha256=run.input_digest,
        )
        rec, disp = await service.ledger.begin(
            instance_id=iid,
            run_id=rid,
            kind=SideEffectKind.CREDENTIAL_REVOKE,
            identity=ident,
            request_sha256=run.input_digest,
        )
        assert disp
        # Expire the lease so background sweep reconciles the stranded row.
        expired = rec.model_copy(update={"lease_expires_at": "2020-01-01T00:00:00Z"})
        await store.update_effect(expired, expected_state=SideEffectState.IN_FLIGHT)
        await service.reconciler.sweep(instance_id=iid)
        after = await service.ledger.get_effect(iid, rec.effect_id)
        assert after is not None and after.state != SideEffectState.IN_FLIGHT
    finally:
        await engine.dispose()


# ---------------------------------------------------------------------------
# B5: NOTIFICATION never reconciles from broker state; retries persist audit row
# ---------------------------------------------------------------------------


@pytest.mark.at("AT-003-01")
async def test_r3_query_by_identity_notification_never_uses_broker_state(
    base_run_spec: dict[str, Any],
) -> None:
    spec = _spec(base_run_spec)
    broker = R2StrictBroker(spec["instance_id"], spec=spec)
    broker.auto_outcome = "passed"
    provider = _provider(broker)
    parsed = RunSpec.model_validate(spec)
    ident = IdempotencyIdentity(
        instance_id=spec["instance_id"],
        run_id=spec["run_id"],
        attempt=1,
        idempotency_key=f"{spec['idempotency_key']}:notify:PROPOSED",
        request_sha256=run_spec_sha256(parsed),
    )
    try:
        await provider.provision_sandbox(
            identity=ident.model_copy(
                update={"idempotency_key": spec["idempotency_key"]}
            ),
            run_spec=spec,
            shard_id="shard-001-x",
        )
        out = await provider.query_by_identity(
            identity=ident, kind=SideEffectKind.NOTIFICATION
        )
        assert not (out.state == "succeeded" and out.result.get("applied") is True), out
        assert "broker_state" not in out.result
    finally:
        await provider.aclose()


@pytest.mark.at("AT-003-01")
async def test_r3_notification_transient_audit_failure_retries_and_persists_once(
    tmp_path: Path,
    temporal_env: Any,
    base_run_spec: dict[str, Any],
    instance_config: Any,
) -> None:
    spec = _spec(base_run_spec)
    store, engine = await _store(tmp_path)
    broker = R2StrictBroker(spec["instance_id"], spec=spec)
    queue = f"qaas-r3-b5-{uuid.uuid4().hex[:8]}"
    calls = {"append": 0}

    class _FlakyStore:
        def __getattr__(self, name: str) -> Any:
            return getattr(store, name)

        async def append_audit(self, **kwargs: Any) -> Any:
            calls["append"] += 1
            if calls["append"] == 1:
                raise RuntimeError("injected transient audit DB failure")
            return await store.append_audit(**kwargs)

    provider = _provider(broker, store, notifier=AuditLogNotifier(_FlakyStore()))
    service = _service(
        instance_config, store, provider, client=temporal_env.client, queue=queue
    )
    worker = _temporal_worker(temporal_env.client, service, queue)
    try:
        async with worker:
            await service.start(
                __import__(
                    "qaas.contracts.adapter_spi", fromlist=["StartRequest"]
                ).StartRequest.model_validate(make_start_payload(spec))
            )
            exec_id = None
            for _ in range(500):
                execs = list(broker.executions)
                shards = await store.list_shards(spec["instance_id"], spec["run_id"])
                if (
                    execs
                    and shards
                    and all(s.phase == ShardPhase.RUNNING for s in shards)
                ):
                    exec_id = execs[0]
                    break
                await asyncio.sleep(0.01)
            assert exec_id is not None
            broker.set_shard_outcome(exec_id, 1, "passed", classification="passed")
            handle = temporal_env.client.get_workflow_handle(
                workflow_id_for(spec["instance_id"], spec["run_id"])
            )
            res = await asyncio.wait_for(handle.result(), timeout=25.0)
            assert res["state"] == "PROPOSED"
            rows = [
                a
                for a in await store.list_audits(spec["instance_id"])
                if a.action == "run.notify"
            ]
            assert len(rows) == 1, (
                f"expected 1 run.notify audit row, got {len(rows)} "
                f"(attempts={calls['append']})"
            )
            assert calls["append"] >= 2
            notif = [
                e
                for e in await service.ledger.list_effects(
                    spec["instance_id"], spec["run_id"]
                )
                if e.kind == SideEffectKind.NOTIFICATION
            ]
            assert len(notif) == 1 and notif[0].state == SideEffectState.SUCCEEDED
            assert "broker_state" not in (notif[0].result or {})
    finally:
        await provider.aclose()
        await engine.dispose()


# ---------------------------------------------------------------------------
# B6: orphan owner backstop uses actual attempt lineage
# ---------------------------------------------------------------------------


@pytest.mark.at("AT-003-05")
@pytest.mark.parametrize("strict_9541", [True, False])
async def test_r3_orphan_backstop_uses_actual_attempt(
    tmp_path: Path,
    base_run_spec: dict[str, Any],
    instance_config: Any,
    strict_9541: bool,
) -> None:
    spec = _spec(base_run_spec)
    store, engine = await _store(tmp_path)
    broker = R2StrictBroker(
        spec["instance_id"], spec=spec, strict_9541_handle_binding=strict_9541
    )
    provider = _provider(broker, store)
    service = _service(instance_config, store, provider)
    iid, rid = spec["instance_id"], spec["run_id"]
    try:
        await service.start(
            __import__(
                "qaas.contracts.adapter_spi", fromlist=["StartRequest"]
            ).StartRequest.model_validate(make_start_payload(spec))
        )
        parsed = RunSpec.model_validate(spec)
        _, idem, sid = shard_identity_parts(parsed, attempt=2, ordinal=1, total=1)
        ident2 = IdempotencyIdentity(
            instance_id=iid,
            run_id=rid,
            attempt=2,
            shard_id=sid,
            idempotency_key=idem,
            request_sha256=run_spec_sha256(parsed),
        )
        prov = await provider.provision_sandbox(
            identity=ident2, run_spec=spec, shard_id=sid
        )
        exec_id = str(prov.provider_handle)
        broker.set_running(exec_id, 1)
        await store.upsert_shard(
            ShardState(
                shard_id=sid,
                instance_id=iid,
                run_id=rid,
                attempt=2,
                ordinal=1,
                total=1,
                idempotency_key=idem,
                phase=ShardPhase.COMPLETED,
                classification=ShardStatus.INFRASTRUCTURE_FAILED,
                sandbox_vm_id=exec_id,
                cleanup_stats={"cleanup_unconfirmed": 1},
                updated_at=broker.now,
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
        for _ in range(3):
            await service.reconciler.sweep(instance_id=iid)
        assert broker.executions[exec_id]["cancellation_requested"] is True
    finally:
        await provider.aclose()
        await engine.dispose()


# ---------------------------------------------------------------------------
# NB-R2-1, NB-R2-2, NB-R2-4, NB-R2-6, NB-R2-7 hardening
# ---------------------------------------------------------------------------


@pytest.mark.at("AT-003-03")
async def test_r3_nb1_response_missing_digest_rejected_when_expected_set(
    base_run_spec: dict[str, Any],
) -> None:
    spec = _spec(base_run_spec)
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

    def _strip(_req: httpx.Request, resp: httpx.Response) -> httpx.Response | None:
        if resp.status_code == 200:
            body = resp.json()
            body["identity"].pop("request_sha256", None)
            return httpx.Response(200, json=body)
        return None

    broker.hooks.append(_strip)
    try:
        out = await provider.provision_sandbox(
            identity=ident, run_spec=spec, shard_id=sid
        )
        assert out.state != "succeeded", out
        assert (
            out.error is not None
            and out.error.error_class == ErrorClass.SECURITY_SIGNAL
        )
    finally:
        await provider.aclose()


@pytest.mark.at("AT-003-03")
async def test_r3_nb1_runspec_key_with_idem_prefix_still_verifies_response_key(
    base_run_spec: dict[str, Any],
) -> None:
    spec = _spec(base_run_spec)
    spec["idempotency_key"] = "idem:" + ("7" * 64)
    broker = R2StrictBroker(spec["instance_id"], spec=spec)
    provider = _provider(broker)
    parsed = RunSpec.model_validate(spec)
    ident = IdempotencyIdentity(
        instance_id=spec["instance_id"],
        run_id=spec["run_id"],
        attempt=1,
        idempotency_key=spec["idempotency_key"],
        request_sha256=run_spec_sha256(parsed),
    )
    try:
        prov = await provider.provision_sandbox(
            identity=ident, run_spec=spec, shard_id="shard-001-x"
        )
        exec_id = str(prov.provider_handle)
        broker.set_running(exec_id, 1)

        def _spoof(req: httpx.Request, resp: httpx.Response) -> httpx.Response | None:
            if req.url.path == "/execution/status" and resp.status_code == 200:
                body = resp.json()
                body["identity"]["idempotency_key"] = "idem:" + ("3" * 64)
                return httpx.Response(200, json=body)
            return None

        broker.hooks.append(_spoof)
        out = await provider.terminate_command(
            identity=ident, command_handle=exec_id, signal="TERM"
        )
        assert out.state == "failed" and out.error is not None
        assert out.error.error_class == ErrorClass.SECURITY_SIGNAL
    finally:
        await provider.aclose()


@pytest.mark.at("AT-003-03")
@pytest.mark.parametrize("bad_key_kind", ["arbitrary_idem", "arbitrary_suffix"])
async def test_r3_nb2_pre_dispatch_rejects_unbound_idem_and_suffix_keys(
    base_run_spec: dict[str, Any], bad_key_kind: str
) -> None:
    spec = _spec(base_run_spec, 2)
    broker = R2StrictBroker(spec["instance_id"], spec=spec)
    provider = _provider(broker)
    parsed = RunSpec.model_validate(spec)
    key = (
        "idem:" + ("9" * 64)
        if bad_key_kind == "arbitrary_idem"
        else f"{spec['idempotency_key']}:arbitrary_suffix"
    )
    ident = IdempotencyIdentity(
        instance_id=spec["instance_id"],
        run_id=spec["run_id"],
        attempt=1,
        shard_id="shard-001-abcdef123456",
        idempotency_key=key,
        request_sha256=run_spec_sha256(parsed),
    )
    try:
        out = await provider.provision_sandbox(
            identity=ident, run_spec=spec, shard_id="shard-001-abcdef123456"
        )
        assert out.state == "failed" and out.error is not None
        assert out.error.error_class == ErrorClass.SECURITY_SIGNAL
        assert broker.start_requests == []
    finally:
        await provider.aclose()


@pytest.mark.at("AT-003-01")
async def test_r3_nb4_omitted_profile_sha_lists_matching_credential_handles(
    tmp_path: Path, base_run_spec: dict[str, Any], instance_config: Any
) -> None:
    spec = _spec(base_run_spec, 2)
    spec["execution_profile"].pop("sha256", None)
    broker = R2StrictBroker(spec["instance_id"], spec=spec)
    broker.profile_digests["unit-python"] = base_run_spec["execution_profile"]["sha256"]
    store, engine = await _store(tmp_path)
    provider = _provider(broker, store)
    service = _service(instance_config, store, provider)
    try:
        await _provisioned(service, spec, 2)
        active = await provider.list_active_resources(instance_id=spec["instance_id"])
        db_creds = {
            c.credential_id
            for c in await store.list_credentials(spec["instance_id"], spec["run_id"])
        }
        assert set(active.credential_ids) == db_creds, (active.credential_ids, db_creds)
    finally:
        await provider.aclose()
        await engine.dispose()


@pytest.mark.at("AT-003-02")
async def test_r3_nb6_cold_unresolved_synthetic_key_not_false_already_absent(
    base_run_spec: dict[str, Any],
) -> None:
    spec = _spec(base_run_spec)
    broker = R2StrictBroker(spec["instance_id"], spec=spec)
    warm = _provider(broker)
    parsed = RunSpec.model_validate(spec)
    _, idem, sid = shard_identity_parts(parsed, attempt=1, ordinal=1, total=1)
    warm_ident = IdempotencyIdentity(
        instance_id=spec["instance_id"],
        run_id=spec["run_id"],
        attempt=1,
        shard_id=sid,
        idempotency_key=idem,
        request_sha256=run_spec_sha256(parsed),
    )
    prov = await warm.provision_sandbox(
        identity=warm_ident, run_spec=spec, shard_id=sid
    )
    exec_id = str(prov.provider_handle)
    broker.set_running(exec_id, 1)
    await warm.aclose()

    cold = _provider(broker, None)
    bare = IdempotencyIdentity(
        instance_id=spec["instance_id"],
        run_id=spec["run_id"],
        attempt=1,
        shard_id=sid,
        idempotency_key=f"{idem}:revoke",
        request_sha256=None,
    )
    try:
        out = await cold.revoke_credentials(
            identity=bare, credential_id="cred-cold", reason="cleanup"
        )
        assert not (
            out.state == "succeeded" and out.result.get("already_absent") is True
        ), out
        assert broker.executions[exec_id]["state"] == "running"
    finally:
        await cold.aclose()


@pytest.mark.at("AT-003-01")
async def test_r3_nb7_sweep_remaining_deduplicates_execution_handles(
    tmp_path: Path, base_run_spec: dict[str, Any], instance_config: Any
) -> None:
    class _StickyProvider(DeterministicFakeProvider):
        async def destroy_sandbox(self, **kwargs: Any) -> EffectOutcome:
            return failed_outcome(
                ErrorClass.INFRASTRUCTURE_FAILURE,
                "sticky",
                "still live",
                retryable=True,
            )

        async def terminate_command(self, **kwargs: Any) -> EffectOutcome:
            return EffectOutcome(
                state="succeeded",
                provider_handle=kwargs["command_handle"],
                result={"terminated": False},
            )

        async def wait_command_stopped(self, **kwargs: Any) -> bool:
            return False

    spec = _spec(base_run_spec)
    store, engine = await _store(tmp_path)
    provider = _StickyProvider()
    service = _service(instance_config, store, provider)
    iid, rid = spec["instance_id"], spec["run_id"]
    try:
        shs = await _provisioned(service, spec)
        exec_handle = "exec_sticky_1"
        srow = await store.get_shard(iid, rid, 1, shs[0]["shard_id"])
        assert srow is not None
        await store.upsert_shard(
            srow.model_copy(
                update={
                    "phase": ShardPhase.RUNNING,
                    "sandbox_vm_id": exec_handle,
                    "command_handle": exec_handle,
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
        # Replace the provisioned VM with a single sticky handle listed as both
        # a VM and an active command so sweep must count it once.
        provider.sandboxes.clear()
        provider.sandboxes[exec_handle] = {
            "instance_id": iid,
            "run_id": rid,
            "shard_id": srow.shard_id,
            "destroyed": False,
        }
        provider.commands[exec_handle] = {
            "instance_id": iid,
            "run_id": rid,
            "shard_id": srow.shard_id,
            "terminated": False,
        }
        report = await service.reconciler.sweep(instance_id=iid)
        assert report.orphans_remaining == 1, report
    finally:
        await engine.dispose()
