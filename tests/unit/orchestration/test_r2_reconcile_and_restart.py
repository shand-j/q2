"""Round-2 regression tests for cleanup confirmation, classification, and restart."""

from __future__ import annotations

import asyncio
import copy
import os
import subprocess
import sys
import uuid
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from temporalio.exceptions import ApplicationError
from temporalio.worker import Worker

import qaas.orchestration.temporal_activities as ta
from qaas.api.config import load_broker_provider, load_runtime_settings
from qaas.contracts.adapter_spi import (
    CancelRequest,
    IdempotencyIdentity,
    StartRequest,
)
from qaas.contracts.common import CONTRACT_VERSION, ErrorClass, RunState, ShardStatus
from qaas.deployment.errors import (
    ConfigValidationError,
    MissingScopedTokenError,
)
from qaas.deployment.migrations import run_alembic_upgrade, run_db_migrations
from qaas.orchestration.broker_provider import (
    BrokerProviderConfig,
    HttpBrokerEffectProvider,
)
from qaas.orchestration.db import (
    InMemoryOrchestrationStore,
    SqlAlchemyOrchestrationStore,
    build_async_engine,
    build_session_factory,
)
from qaas.orchestration.errors import OrchestrationError
from qaas.orchestration.models import (
    ShardPhase,
    SideEffectKind,
    SideEffectState,
)
from qaas.orchestration.ports import (
    DeterministicFakeProvider,
    EffectOutcome,
    failed_outcome,
)
from qaas.orchestration.reconcile import terminate_and_cleanup_shard
from qaas.orchestration.service import (
    LocalWorkflowStarter,
    TemporalClientWorkflowStarter,
    TemporalOrchestrationService,
    build_workflow_input,
    workflow_id_for,
)
from qaas.orchestration.telemetry import OrchestrationTelemetry
from qaas.orchestration.temporal_workflows import (
    DeterministicRunWorkflow,
    OrphanReconcilerWorkflow,
)
from qaas.workflows import worker as worker_module

from ._r2_broker_double import REPO_ROOT, R2StrictBroker, load_golden_spec
from .conftest import make_start_payload
from .test_entrypoint_shims import _base_env


def _make_spec(base: dict[str, Any], shards: int = 1) -> dict[str, Any]:
    spec = copy.deepcopy(base)
    spec["run_id"] = str(uuid.uuid4())
    spec["intent_id"] = str(uuid.uuid4())
    spec["idempotency_key"] = f"{spec['instance_id']}:{spec['run_id']}:unit-v1"
    spec["resources"] = {
        "deadline_seconds": 600,
        "max_concurrent_shards": shards,
        "max_repair_iterations": 0,
        "model_budget_usd": 0,
    }
    return spec


async def _sqlite_store(tmp_path: Path, name: str) -> tuple[Any, Any]:
    url = f"sqlite+aiosqlite:///{tmp_path / name}"
    await asyncio.to_thread(run_alembic_upgrade, url)
    engine = build_async_engine(url)
    store = SqlAlchemyOrchestrationStore(build_session_factory(engine))
    return store, engine


def _provider_for_broker(
    broker: R2StrictBroker,
    *,
    store: Any | None = None,
    execution_timeout_seconds: float = 15.0,
    notifier: Any = None,
) -> HttpBrokerEffectProvider:
    async def _load(iid: str, rid: str) -> dict[str, Any] | None:
        if store is None:
            return None
        run = await store.get_run(iid, rid)
        return run.run_spec if run is not None else None

    async def _notify(_identity: Any, _event: str, _summary: str) -> EffectOutcome:
        return EffectOutcome(
            state="succeeded",
            provider_handle="ntf-r2",
            result={"delivered": True},
        )

    return HttpBrokerEffectProvider(
        BrokerProviderConfig(
            base_url="http://broker.internal:8080",
            instance_id=broker.instance_id,
            poll_interval_seconds=0.005,
            execution_timeout_seconds=execution_timeout_seconds,
            term_grace_seconds=1,
        ),
        client=httpx.AsyncClient(transport=broker.transport()),
        env={"BROKER_SERVICE_TOKEN": broker.token},
        run_spec_loader=_load if store is not None else None,
        notifier=notifier or _notify,
    )


def _service(
    instance_config: Any,
    store: Any,
    provider: Any,
    *,
    temporal_client: Any | None = None,
    task_queue: str | None = None,
) -> TemporalOrchestrationService:
    starter: Any = LocalWorkflowStarter()
    if temporal_client is not None and task_queue is not None:
        starter = TemporalClientWorkflowStarter(
            temporal_client, task_queue=task_queue, task_timeout_seconds=1.0
        )
    return TemporalOrchestrationService(
        instance_config=instance_config,
        store=store,
        provider=provider,
        telemetry=OrchestrationTelemetry.noop(),
        workflow_starter=starter,
    )


async def _start_and_provision(
    service: TemporalOrchestrationService,
    spec: dict[str, Any],
    shards: int,
) -> list[dict[str, Any]]:
    await service.start(StartRequest.model_validate(make_start_payload(spec)))
    assert await service.activities.policy_check(spec["run_id"]) == "POLICY_CHECKED"
    await service.activities.check_capacity(spec["run_id"], 1)
    await service.activities.mark_executing(spec["run_id"], 1)
    return [
        await service.activities.provision_shard(spec["run_id"], 1, ordinal, shards)
        for ordinal in range(1, shards + 1)
    ]


# ---------------------------------------------------------------------------
# F1: terminate_and_cleanup_shard / cancel_run fail closed and preserve handles
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("fault_kind", ["503", "422", "timeout"])
async def test_cancel_run_unconfirmed_broker_cancel_preserves_handles_and_retries(
    tmp_path: Path,
    base_run_spec: dict[str, Any],
    instance_config: Any,
    fault_kind: str,
) -> None:
    spec = _make_spec(base_run_spec, 1)
    store, engine = await _sqlite_store(tmp_path, f"cancel_{fault_kind}.sqlite")
    broker = R2StrictBroker(spec["instance_id"], spec=spec)
    provider = _provider_for_broker(broker, store=store)
    service = _service(instance_config, store, provider)
    try:
        shards = await _start_and_provision(service, spec, 1)
        shard_id = shards[0]["shard_id"]
        exec_id = next(iter(broker.executions))
        broker.set_running(exec_id, 1)
        await provider.start_command(
            identity=IdempotencyIdentity(
                instance_id=spec["instance_id"],
                run_id=spec["run_id"],
                attempt=1,
                shard_id=shard_id,
                idempotency_key=f"{shards[0]['idempotency_key']}:exec",
            ),
            sandbox_vm_id=exec_id,
            command="signed-runner-profile",
            term_grace_seconds=1,
        )
        stored = await store.get_shard(spec["instance_id"], spec["run_id"], 1, shard_id)
        assert stored is not None and stored.credential_id is not None
        cred_id = stored.credential_id
        await store.upsert_shard(stored.model_copy(update={"command_handle": exec_id}))

        for _ in range(60):
            if fault_kind == "503":
                fault: Any = broker.error_response(
                    503,
                    "STATE_UNAVAILABLE",
                    "infrastructure_failure",
                    "cancel unavailable",
                )
            elif fault_kind == "422":
                fault = broker.error_response(
                    422, "VALIDATION_FAILED", "product_failure", "schema rejected"
                )
            else:
                fault = httpx.ReadTimeout("cancel timed out after dispatch")
            broker.push_fault("/execution/cancel", fault)

        with pytest.raises(OrchestrationError):
            await service.reconciler.cancel_run(
                instance_id=spec["instance_id"],
                run_id=spec["run_id"],
                reason="user_cancel",
                term_grace_seconds=0,
            )

        after = await store.get_shard(spec["instance_id"], spec["run_id"], 1, shard_id)
        assert after is not None
        assert after.phase != ShardPhase.CANCELLED
        assert after.sandbox_vm_id == exec_id
        assert after.credential_id == cred_id
        assert after.command_handle == exec_id
        stats = after.cleanup_stats
        assert stats.get("term_signals", 0) == 0, stats
        assert stats.get("kill_signals", 0) == 0, stats
        assert stats.get("vms_destroyed", 0) == 0, stats
        assert stats.get("credentials_revoked", 0) == 0, stats
        assert broker.cancel_calls == []
        assert broker.executions[exec_id]["cancellation_requested"] is False
        creds = await store.list_credentials(spec["instance_id"], spec["run_id"])
        assert all(c.revoked_at is None for c in creds if c.credential_id == cred_id)

        # Once the broker recovers, retrying cancellation completes for real.
        broker.faults.clear()
        summary = await service.reconciler.cancel_run(
            instance_id=spec["instance_id"],
            run_id=spec["run_id"],
            reason="user_cancel_retry",
            term_grace_seconds=0,
        )
        after2 = await store.get_shard(spec["instance_id"], spec["run_id"], 1, shard_id)
        assert after2 is not None and after2.phase == ShardPhase.CANCELLED
        assert after2.sandbox_vm_id is None
        assert after2.command_handle is None
        assert after2.credential_id is None
        assert broker.cancel_calls, "broker must receive confirmed cancel"
        assert broker.executions[exec_id]["cancellation_requested"] is True
        assert broker.executions[exec_id]["state"] == "terminal"
        assert summary.term_signals >= 1
        assert summary.vms_destroyed == 1
        assert summary.credentials_revoked >= 1
        creds2 = await store.list_credentials(spec["instance_id"], spec["run_id"])
        assert all(
            c.revoked_at is not None for c in creds2 if c.credential_id == cred_id
        )
        effects = await service.ledger.list_effects(spec["instance_id"], spec["run_id"])
        revoke_effects = [
            e for e in effects if e.kind == SideEffectKind.CREDENTIAL_REVOKE
        ]
        destroy_effects = [
            e for e in effects if e.kind == SideEffectKind.SANDBOX_DESTROY
        ]
        assert any(
            e.state in (SideEffectState.SUCCEEDED, SideEffectState.RECONCILED)
            for e in revoke_effects
        )
        assert any(
            e.state in (SideEffectState.SUCCEEDED, SideEffectState.RECONCILED)
            for e in destroy_effects
        )
    finally:
        await provider.aclose()
        await engine.dispose()


@pytest.mark.parametrize("fail_step", ["revoke", "destroy"])
async def test_partial_cleanup_failure_preserves_failed_resource_handle_only(
    rig: Any,
    fail_step: str,
) -> None:
    class _PartialFailProvider(DeterministicFakeProvider):
        async def revoke_credentials(self, **kw: Any) -> EffectOutcome:
            if fail_step == "revoke":
                return failed_outcome(
                    ErrorClass.PRODUCT_FAILURE,
                    "revoke_rejected",
                    "revoke rejected by provider",
                    retryable=False,
                )
            return await super().revoke_credentials(**kw)

        async def destroy_sandbox(self, **kw: Any) -> EffectOutcome:
            if fail_step == "destroy":
                return failed_outcome(
                    ErrorClass.INFRASTRUCTURE_FAILURE,
                    "destroy_rejected",
                    "destroy failed",
                    retryable=False,
                )
            return await super().destroy_sandbox(**kw)

    provider = _PartialFailProvider()
    service = _service(rig.instance_config, rig.store, provider)
    spec = rig.spec(run_id=str(uuid.uuid4()), shard_limit=1)
    shards = await _start_and_provision(service, spec, 1)
    shard_id = shards[0]["shard_id"]
    stored0 = await rig.store.get_shard(
        spec["instance_id"], spec["run_id"], 1, shard_id
    )
    assert stored0 is not None and stored0.sandbox_vm_id is not None
    cmd = await provider.start_command(
        identity=IdempotencyIdentity(
            instance_id=spec["instance_id"],
            run_id=spec["run_id"],
            attempt=1,
            shard_id=shard_id,
            idempotency_key=f"{stored0.idempotency_key}:exec",
        ),
        sandbox_vm_id=stored0.sandbox_vm_id,
        command="signed-runner-profile",
        term_grace_seconds=1,
    )
    assert cmd.provider_handle is not None
    await rig.store.upsert_shard(
        stored0.model_copy(update={"command_handle": cmd.provider_handle})
    )
    run_id = spec["run_id"]
    iid = spec["instance_id"]

    term_res = await terminate_and_cleanup_shard(
        store=rig.store,
        ledger=service.ledger,
        provider=provider,
        instance_id=iid,
        run_id=run_id,
        attempt=1,
        shard_id=shard_id,
        reason="test_partial_cleanup",
        term_grace_seconds=0,
        cancelled=True,
        now=service.clock.now_iso(),
    )
    term, kill, vms, creds, _stopped, _refs = term_res
    after = await rig.store.get_shard(iid, run_id, 1, shard_id)
    assert after is not None
    assert after.phase != ShardPhase.CANCELLED
    if fail_step == "revoke":
        assert term == 1 and kill == 0
        assert creds == 0 and vms == 1
        assert after.credential_id is not None
        assert after.sandbox_vm_id is None
        stored_creds = await rig.store.list_credentials(iid, run_id)
        assert all(c.revoked_at is None for c in stored_creds)
    else:
        assert vms == 0
        assert creds == 1
        assert after.sandbox_vm_id is not None
        assert after.credential_id is None


@pytest.mark.parametrize("fail_step", ["revoke", "destroy"])
async def test_completed_shard_cleanup_failure_never_marks_passed_or_revoked(
    rig: Any, fail_step: str
) -> None:
    class _ReleaseFailProvider(DeterministicFakeProvider):
        async def revoke_credentials(self, **kw: Any) -> EffectOutcome:
            if fail_step == "revoke":
                return failed_outcome(
                    ErrorClass.PRODUCT_FAILURE,
                    "revoke_rejected",
                    "revoke rejected",
                    retryable=False,
                )
            return await super().revoke_credentials(**kw)

        async def destroy_sandbox(self, **kw: Any) -> EffectOutcome:
            if fail_step == "destroy":
                return failed_outcome(
                    ErrorClass.INFRASTRUCTURE_FAILURE,
                    "destroy_rejected",
                    "destroy failed",
                    retryable=False,
                )
            return await super().destroy_sandbox(**kw)

    provider = _ReleaseFailProvider()
    service = _service(rig.instance_config, rig.store, provider)
    spec = rig.spec(run_id=str(uuid.uuid4()), shard_limit=1)
    shards = await _start_and_provision(service, spec, 1)
    shard_id = shards[0]["shard_id"]
    with pytest.raises(ApplicationError):
        await service.activities.execute_shard(spec["run_id"], 1, shard_id)

    stored = await rig.store.get_shard(spec["instance_id"], spec["run_id"], 1, shard_id)
    assert stored is not None
    assert stored.classification != ShardStatus.PASSED
    if fail_step == "revoke":
        assert stored.phase != ShardPhase.COMPLETED
        creds = await rig.store.list_credentials(spec["instance_id"], spec["run_id"])
        assert all(c.revoked_at is None for c in creds)


# ---------------------------------------------------------------------------
# F2: strict classification on reconciled and query_by_identity outcomes
# ---------------------------------------------------------------------------


def _patch_activity_attempt(monkeypatch: pytest.MonkeyPatch, attempt: int) -> None:
    monkeypatch.setattr(ta.activity, "in_activity", lambda: True)
    monkeypatch.setattr(ta.activity, "info", lambda: SimpleNamespace(attempt=attempt))
    monkeypatch.setattr(ta.activity, "heartbeat", lambda *_a, **_k: None)
    monkeypatch.setattr(ta.activity, "cancellation_details", lambda: None)


@pytest.mark.parametrize(
    ("classification", "extra_result", "expected_error_class", "expected_status"),
    [
        (
            "infrastructure_failed",
            {},
            ErrorClass.INFRASTRUCTURE_FAILURE.value,
            ShardStatus.INFRASTRUCTURE_FAILED,
        ),
        (
            "failed",
            {},
            ErrorClass.PRODUCT_FAILURE.value,
            ShardStatus.FAILED,
        ),
        (
            "failed",
            {"broker_classification": "test_failure"},
            ErrorClass.TEST_FAILURE.value,
            ShardStatus.FAILED,
        ),
        (
            "security_signal",
            {},
            ErrorClass.SECURITY_SIGNAL.value,
            ShardStatus.QUARANTINED,
        ),
        (
            "quarantined",
            {},
            ErrorClass.SECURITY_SIGNAL.value,
            ShardStatus.QUARANTINED,
        ),
    ],
)
async def test_execute_shard_reconciled_non_passed_classification_mapped_strictly(
    rig: Any,
    monkeypatch: pytest.MonkeyPatch,
    classification: str,
    extra_result: dict[str, Any],
    expected_error_class: str,
    expected_status: ShardStatus,
) -> None:
    class _ReconciledProvider(DeterministicFakeProvider):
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
                    provider_handle="exec_reconciled_1",
                    result={
                        "found": True,
                        "applied": True,
                        "classification": classification,
                        "evidence_refs": ["broker://evidence/shard"],
                        "recovered_from": "unknown",
                        **extra_result,
                    },
                )
            if kind == SideEffectKind.COMMAND_START:
                return EffectOutcome(
                    state="succeeded",
                    provider_handle="exec_reconciled_1",
                    result={
                        "found": True,
                        "applied": True,
                        "command_handle": "exec_reconciled_1",
                    },
                )
            return await super().query_by_identity(
                identity=identity, kind=kind, provider_handle=provider_handle
            )

    provider = _ReconciledProvider()
    service = _service(rig.instance_config, rig.store, provider)
    spec = rig.spec(run_id=str(uuid.uuid4()), shard_limit=1)
    shards = await _start_and_provision(service, spec, 1)
    shard_id = shards[0]["shard_id"]
    run_id = spec["run_id"]
    iid = spec["instance_id"]
    run = await rig.store.get_run(iid, run_id)
    assert run is not None

    for kind, suffix in (
        (SideEffectKind.COMMAND_START, ":exec"),
        (SideEffectKind.TEST_EXECUTE, ":test"),
    ):
        await service.ledger.begin(
            instance_id=iid,
            run_id=run_id,
            kind=kind,
            identity=IdempotencyIdentity(
                instance_id=iid,
                run_id=run_id,
                attempt=1,
                shard_id=shard_id,
                idempotency_key=f"{shards[0]['idempotency_key']}{suffix}",
                request_sha256=run.input_digest,
            ),
            request_sha256=run.input_digest,
        )

    max_attempts = (
        3 if expected_error_class == ErrorClass.INFRASTRUCTURE_FAILURE.value else 1
    )
    for attempt in range(1, max_attempts + 1):
        _patch_activity_attempt(monkeypatch, attempt)
        with pytest.raises(ApplicationError) as exc_info:
            await service.activities.execute_shard(run_id, 1, shard_id)
        if attempt < max_attempts:
            assert exc_info.value.non_retryable is False
            mid = await rig.store.get_shard(iid, run_id, 1, shard_id)
            assert mid is not None and mid.classification != ShardStatus.PASSED

    assert exc_info.value.non_retryable is True
    assert exc_info.value.type == expected_error_class
    stored = await rig.store.get_shard(iid, run_id, 1, shard_id)
    assert stored is not None
    assert stored.classification == expected_status
    assert stored.classification != ShardStatus.PASSED

    final = await service.activities.finalize_run(run_id, 1)
    assert final["state"] != "PROPOSED"
    assert final.get("all_passed") is not True
    durable = await rig.store.get_run(iid, run_id)
    assert durable is not None and durable.state != RunState.PROPOSED
    if expected_status == ShardStatus.QUARANTINED:
        assert final["state"] == "QUARANTINED"
        assert durable.state == RunState.QUARANTINED
    else:
        assert final["state"] == "REJECTED"


@pytest.mark.parametrize(
    "raw_classification", ["cancelled", "incomplete", "unknown", "bogus", None]
)
async def test_execute_shard_other_non_passed_classifications_fail_closed(
    rig: Any,
    monkeypatch: pytest.MonkeyPatch,
    raw_classification: str | None,
) -> None:
    class _ReconciledProvider(DeterministicFakeProvider):
        async def query_by_identity(
            self,
            *,
            identity: IdempotencyIdentity,
            kind: SideEffectKind,
            provider_handle: str | None = None,
        ) -> EffectOutcome:
            if kind == SideEffectKind.TEST_EXECUTE:
                result: dict[str, Any] = {
                    "found": True,
                    "applied": True,
                    "evidence_refs": [],
                }
                if raw_classification is not None:
                    result["classification"] = raw_classification
                return EffectOutcome(
                    state="succeeded",
                    provider_handle="exec_rec_2",
                    result=result,
                )
            return await super().query_by_identity(
                identity=identity, kind=kind, provider_handle=provider_handle
            )

    provider = _ReconciledProvider()
    service = _service(rig.instance_config, rig.store, provider)
    spec = rig.spec(run_id=str(uuid.uuid4()), shard_limit=1)
    shards = await _start_and_provision(service, spec, 1)
    shard_id = shards[0]["shard_id"]
    run_id = spec["run_id"]
    iid = spec["instance_id"]
    run = await rig.store.get_run(iid, run_id)
    assert run is not None
    await service.ledger.begin(
        instance_id=iid,
        run_id=run_id,
        kind=SideEffectKind.TEST_EXECUTE,
        identity=IdempotencyIdentity(
            instance_id=iid,
            run_id=run_id,
            attempt=1,
            shard_id=shard_id,
            idempotency_key=f"{shards[0]['idempotency_key']}:test",
            request_sha256=run.input_digest,
        ),
        request_sha256=run.input_digest,
    )

    _patch_activity_attempt(monkeypatch, 1)
    with pytest.raises(ApplicationError) as exc_info:
        await service.activities.execute_shard(run_id, 1, shard_id)
    assert exc_info.value.non_retryable is True
    stored = await rig.store.get_shard(iid, run_id, 1, shard_id)
    assert stored is not None and stored.classification != ShardStatus.PASSED
    if raw_classification == "cancelled":
        assert stored.classification == ShardStatus.CANCELLED
    final = await service.activities.finalize_run(run_id, 1)
    assert final["state"] != "PROPOSED"
    assert final.get("all_passed") is not True


async def test_execute_shard_genuine_reconciled_pass_still_passes(rig: Any) -> None:
    class _PassedReconcileProvider(DeterministicFakeProvider):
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
                    provider_handle="exec_ok",
                    result={
                        "found": True,
                        "applied": True,
                        "classification": "passed",
                        "exit_code": 0,
                        "evidence_refs": ["broker://ok"],
                    },
                )
            return await super().query_by_identity(
                identity=identity, kind=kind, provider_handle=provider_handle
            )

    provider = _PassedReconcileProvider()
    service = _service(rig.instance_config, rig.store, provider)
    spec = rig.spec(run_id=str(uuid.uuid4()), shard_limit=1)
    shards = await _start_and_provision(service, spec, 1)
    shard_id = shards[0]["shard_id"]
    run = await rig.store.get_run(spec["instance_id"], spec["run_id"])
    assert run is not None
    await service.ledger.begin(
        instance_id=spec["instance_id"],
        run_id=spec["run_id"],
        kind=SideEffectKind.TEST_EXECUTE,
        identity=IdempotencyIdentity(
            instance_id=spec["instance_id"],
            run_id=spec["run_id"],
            attempt=1,
            shard_id=shard_id,
            idempotency_key=f"{shards[0]['idempotency_key']}:test",
            request_sha256=run.input_digest,
        ),
        request_sha256=run.input_digest,
    )
    completed = await service.activities.execute_shard(spec["run_id"], 1, shard_id)
    assert completed["classification"] == "passed"
    final = await service.activities.finalize_run(spec["run_id"], 1)
    assert final["state"] == "PROPOSED" and final["all_passed"] is True


async def test_query_by_identity_missing_evidence_not_passed(
    *,
    _unused: None = None,
) -> None:
    spec = load_golden_spec()
    broker = R2StrictBroker(spec["instance_id"], spec=spec)
    provider = _provider_for_broker(broker, execution_timeout_seconds=0.2)
    try:
        s1 = IdempotencyIdentity(
            instance_id=spec["instance_id"],
            run_id=spec["run_id"],
            attempt=1,
            shard_id="shard-001-key",
            idempotency_key=spec["idempotency_key"],
            request_sha256=None,
        )
        prov = await provider.provision_sandbox(
            identity=s1, run_spec=spec, shard_id=s1.shard_id or ""
        )
        assert prov.state == "succeeded", prov.error
        exec_id = str(prov.provider_handle)
        broker.set_shard_outcome(exec_id, 1, "passed", missing_evidence=["junit_xml"])
        outcome = await provider.query_by_identity(
            identity=s1, kind=SideEffectKind.TEST_EXECUTE
        )
        assert outcome.state == "succeeded"
        assert outcome.result["classification"] != "passed"
        assert outcome.result["classification"] in (
            "incomplete",
            "infrastructure_failed",
        )
    finally:
        await provider.aclose()


# ---------------------------------------------------------------------------
# F3: worker-shutdown cancellation vs explicit run cancellation
# ---------------------------------------------------------------------------


def _temporal_worker(
    client: Any, service: TemporalOrchestrationService, task_queue: str
) -> Worker:
    acts = service.activities
    return Worker(
        client,
        task_queue=task_queue,
        workflows=[DeterministicRunWorkflow, OrphanReconcilerWorkflow],
        activities=[
            acts.policy_check,
            acts.check_capacity,
            acts.open_wait,
            acts.resolve_wait,
            acts.provision_shard,
            acts.execute_shard,
            acts.mark_executing,
            acts.finalize_run,
            acts.cancel_run_work,
            acts.reconcile_orphans,
            acts.notify_run,
            acts.inference,
            acts.proposal_write,
        ],
        max_cached_workflows=0,
    )


@pytest.mark.at("AT-003-02")
@pytest.mark.at("AT-003-05")
async def test_graceful_worker_shutdown_preserves_handles_and_recovers(
    tmp_path: Path,
    temporal_env: Any,
    instance_config: Any,
    base_run_spec: dict[str, Any],
) -> None:
    store, engine = await _sqlite_store(tmp_path, "graceful_restart_r2.sqlite")
    spec = _make_spec(base_run_spec, 2)
    broker = R2StrictBroker(spec["instance_id"], spec=spec)
    task_queue = f"qaas-r2-grace-{uuid.uuid4().hex[:8]}"

    provider1 = _provider_for_broker(broker, store=store)
    service1 = _service(
        instance_config,
        store,
        provider1,
        temporal_client=temporal_env.client,
        task_queue=task_queue,
    )
    worker1 = _temporal_worker(temporal_env.client, service1, task_queue)
    await worker1.__aenter__()
    worker1_shutdown = False
    provider2: HttpBrokerEffectProvider | None = None
    worker2: Worker | None = None
    try:
        await service1.start(StartRequest.model_validate(make_start_payload(spec)))
        handle = temporal_env.client.get_workflow_handle(
            workflow_id_for(spec["instance_id"], spec["run_id"])
        )
        deadline = asyncio.get_running_loop().time() + 10.0
        while asyncio.get_running_loop().time() < deadline:
            shards = await store.list_shards(spec["instance_id"], spec["run_id"])
            if len(shards) == 2 and all(
                s.phase == ShardPhase.RUNNING and s.command_handle for s in shards
            ):
                break
            await asyncio.sleep(0.02)
        else:
            raise AssertionError("shards did not reach RUNNING before shutdown")

        assert broker.executions_started_total == 1
        exec_id = next(iter(broker.executions))
        starts_before = len(broker.start_requests)
        await worker1.shutdown()
        worker1_shutdown = True
        await asyncio.sleep(0.3)

        assert broker.cancel_calls == [], "worker shutdown must not cancel broker work"
        assert broker.executions[exec_id]["state"] == "running"
        mid_shards = await store.list_shards(spec["instance_id"], spec["run_id"])
        assert len(mid_shards) == 2
        for s in mid_shards:
            assert s.sandbox_vm_id == exec_id, (
                "worker shutdown wiped durable sandbox handle"
            )
            assert s.phase != ShardPhase.CANCELLED
            assert s.cleanup_stats.get("term_signals", 0) == 0

        provider2 = _provider_for_broker(broker, store=store)
        service2 = _service(
            instance_config,
            store,
            provider2,
            temporal_client=temporal_env.client,
            task_queue=task_queue,
        )
        worker2 = _temporal_worker(temporal_env.client, service2, task_queue)
        await worker2.__aenter__()
        try:
            await asyncio.sleep(0.3)
            for ordinal in (1, 2):
                broker.set_shard_outcome(exec_id, ordinal, "passed")
            result = await asyncio.wait_for(handle.result(), timeout=45.0)
            assert result["state"] == "PROPOSED", result
            assert broker.executions_started_total == 1
            assert len(broker.start_requests) == starts_before
            final_shards = await store.list_shards(spec["instance_id"], spec["run_id"])
            assert all(s.classification == ShardStatus.PASSED for s in final_shards)
        finally:
            await worker2.__aexit__(None, None, None)
            worker2 = None
    finally:
        if worker2 is not None:
            await worker2.__aexit__(None, None, None)
        if not worker1_shutdown:
            await worker1.__aexit__(None, None, None)
        await provider1.aclose()
        if provider2 is not None:
            await provider2.aclose()
        await engine.dispose()


@pytest.mark.at("AT-003-05")
async def test_explicit_run_cancellation_cancels_broker_and_converges(
    tmp_path: Path,
    temporal_env: Any,
    instance_config: Any,
    base_run_spec: dict[str, Any],
) -> None:
    store, engine = await _sqlite_store(tmp_path, "explicit_cancel_r2.sqlite")
    spec = _make_spec(base_run_spec, 2)
    broker = R2StrictBroker(spec["instance_id"], spec=spec)
    task_queue = f"qaas-r2-explicit-{uuid.uuid4().hex[:8]}"

    provider = _provider_for_broker(broker, store=store)
    service = _service(
        instance_config,
        store,
        provider,
        temporal_client=temporal_env.client,
        task_queue=task_queue,
    )
    worker = _temporal_worker(temporal_env.client, service, task_queue)
    await worker.__aenter__()
    try:
        await service.start(StartRequest.model_validate(make_start_payload(spec)))
        handle = temporal_env.client.get_workflow_handle(
            workflow_id_for(spec["instance_id"], spec["run_id"])
        )
        deadline = asyncio.get_running_loop().time() + 10.0
        while asyncio.get_running_loop().time() < deadline:
            shards = await store.list_shards(spec["instance_id"], spec["run_id"])
            if len(shards) == 2 and all(s.command_handle for s in shards):
                break
            await asyncio.sleep(0.02)

        await service.cancel(
            CancelRequest(
                contract_version=CONTRACT_VERSION,
                identity=IdempotencyIdentity(
                    instance_id=spec["instance_id"],
                    run_id=spec["run_id"],
                    attempt=1,
                    idempotency_key=spec["idempotency_key"],
                ),
                reason="consultant_cancel",
                term_grace_seconds=1,
            )
        )
        result = await asyncio.wait_for(handle.result(), timeout=30.0)
        assert result["state"] == "CANCELLED", result
        assert broker.cancel_calls, "explicit run cancel must cancel broker execution"
        exec_id = next(iter(broker.executions))
        assert broker.executions[exec_id]["cancellation_requested"] is True
        assert broker.executions[exec_id]["state"] == "terminal"
        durable = await store.get_run(spec["instance_id"], spec["run_id"])
        assert durable is not None and durable.state == RunState.CANCELLED
    finally:
        await worker.__aexit__(None, None, None)
        await provider.aclose()
        await engine.dispose()


async def test_worker_shutdown_cancel_during_execute_and_provision_reattaches(
    tmp_path: Path,
    base_run_spec: dict[str, Any],
    instance_config: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from temporalio.activity import ActivityCancellationDetails

    store, engine = await _sqlite_store(tmp_path, "unit_shutdown_cancel.sqlite")
    spec = _make_spec(base_run_spec, 1)
    broker = R2StrictBroker(spec["instance_id"], spec=spec)
    provider = _provider_for_broker(broker, store=store)
    service = _service(instance_config, store, provider)
    try:
        shards = await _start_and_provision(service, spec, 1)
        shard_id = shards[0]["shard_id"]
        exec_id = next(iter(broker.executions))
        broker.set_running(exec_id, 1)

        monkeypatch.setattr(ta.activity, "in_activity", lambda: True)
        monkeypatch.setattr(
            ta.activity,
            "info",
            lambda: SimpleNamespace(attempt=1),
        )
        monkeypatch.setattr(ta.activity, "heartbeat", lambda *_a: None)
        monkeypatch.setattr(
            ta.activity,
            "cancellation_details",
            lambda: ActivityCancellationDetails(worker_shutdown=True),
        )
        monkeypatch.setattr(ta.activity, "is_worker_shutdown", lambda: True)

        original_execute = provider.execute_tests
        calls = {"execute": 0}

        async def _cancel_once(**kw: Any) -> EffectOutcome:
            calls["execute"] += 1
            raise asyncio.CancelledError("worker shutdown")

        monkeypatch.setattr(provider, "execute_tests", _cancel_once)
        with pytest.raises(ApplicationError) as exc_info:
            await service.activities.execute_shard(spec["run_id"], 1, shard_id)
        assert exc_info.value.non_retryable is False
        monkeypatch.setattr(provider, "execute_tests", original_execute)

        mid = await store.get_shard(spec["instance_id"], spec["run_id"], 1, shard_id)
        assert mid is not None and mid.sandbox_vm_id == exec_id
        assert mid.phase != ShardPhase.CANCELLED
        assert broker.cancel_calls == []

        broker.set_shard_outcome(exec_id, 1, "passed")
        completed = await service.activities.execute_shard(spec["run_id"], 1, shard_id)
        assert completed["classification"] == "passed"
        assert broker.executions_started_total == 1

        # Also exercise provision cancellation mid-flight (after start dispatch).
        spec2 = _make_spec(base_run_spec, 1)
        await service.start(StartRequest.model_validate(make_start_payload(spec2)))
        await service.activities.policy_check(spec2["run_id"])
        await service.activities.check_capacity(spec2["run_id"], 1)
        original_provision = provider.provision_sandbox
        dispatched = {"done": False}

        async def _provision_cancel_once(**kw: Any) -> EffectOutcome:
            if not dispatched["done"]:
                dispatched["done"] = True
                await original_provision(**kw)
                raise asyncio.CancelledError("worker shutdown after start")
            return await original_provision(**kw)

        monkeypatch.setattr(provider, "provision_sandbox", _provision_cancel_once)
        with pytest.raises(ApplicationError) as prov_exc:
            await service.activities.provision_shard(spec2["run_id"], 1, 1, 1)
        assert prov_exc.value.non_retryable is False
        monkeypatch.setattr(provider, "provision_sandbox", original_provision)

        recovered = await service.activities.provision_shard(spec2["run_id"], 1, 1, 1)
        assert recovered["sandbox_vm_id"] is not None
        assert broker.executions_started_total == 2
    finally:
        await provider.aclose()
        await engine.dispose()


# ---------------------------------------------------------------------------
# F7 / NB-1 / NB-4: startup config order, notifier seam, stale docs, options
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "mode", ["empty_token", "plaintext_token", "bad_ref", "bad_url"]
)
async def test_f7_worker_validates_broker_config_before_temporal_connect(
    tmp_path: Path, mode: str
) -> None:
    env = _base_env(tmp_path, test_mode=True)
    env["BROKER_BASE_URL"] = "http://broker.internal:8080"
    if mode == "empty_token":
        env["BROKER_SERVICE_TOKEN"] = ""
    elif mode == "plaintext_token":
        env["BROKER_TOKEN"] = "x" * 40
    elif mode == "bad_ref":
        env["BROKER_TOKEN_REF"] = "literal-token-value-1234567890"
    else:
        env["BROKER_BASE_URL"] = "ftp://broker.internal"

    calls: list[str] = []

    async def _spy_connect(**kwargs: Any) -> Any:
        calls.append("connect")
        return object()

    with pytest.raises((ConfigValidationError, MissingScopedTokenError)):
        await worker_module.build_worker_runtime(
            env, temporal_client_factory=_spy_connect
        )
    assert calls == []


def test_f7_worker_main_maps_missing_scoped_token_to_exit_2(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, caplog: Any
) -> None:
    env = _base_env(tmp_path, test_mode=True)
    for key, value in env.items():
        monkeypatch.setenv(key, value)

    async def _raise_missing(*_a: Any, **_k: Any) -> None:
        raise MissingScopedTokenError("broker service token is not configured")

    monkeypatch.setattr(worker_module, "run_worker", _raise_missing)
    with caplog.at_level("ERROR", logger="qaas.workflows.worker"):
        code = worker_module.main([])
    assert code == 2
    assert "worker_startup_refused" in caplog.text
    assert "worker_failed" not in caplog.text


def test_f7_worker_subprocess_refuses_missing_token_before_temporal(
    tmp_path: Path,
) -> None:
    base = _base_env(tmp_path, test_mode=True)
    db_file = tmp_path / "worker_refuse.sqlite"
    run_db_migrations(database_url=f"sqlite:///{db_file}")
    proc = subprocess.run(
        [sys.executable, "-m", "qaas.workflows.worker"],
        cwd=REPO_ROOT,
        env={
            **os.environ,
            **base,
            "TEMPORAL_ADDRESS": "127.0.0.1:1",
            "BROKER_BASE_URL": "http://broker.internal:8080",
            "BROKER_SERVICE_TOKEN": "",
        },
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 2, proc.stderr
    assert "worker_startup_refused" in proc.stderr
    assert "worker_failed" not in proc.stderr
    assert base["QAAS_INVENTORY_HMAC_KEY"] not in proc.stderr


async def test_nb1_workflow_notify_after_proposed_uses_wired_notifier(
    tmp_path: Path, base_run_spec: dict[str, Any], instance_config: Any
) -> None:
    store = InMemoryOrchestrationStore()
    spec = _make_spec(base_run_spec, 1)
    broker = R2StrictBroker(spec["instance_id"], spec=spec)
    broker.auto_outcome = "passed"

    env = _base_env(tmp_path, test_mode=True)
    env["BROKER_BASE_URL"] = "http://broker.internal:8080"
    env["BROKER_SERVICE_TOKEN"] = broker.token
    settings = load_runtime_settings(env)

    provider = load_broker_provider(settings, env, store=store)
    assert isinstance(provider, HttpBrokerEffectProvider)
    # Route provider HTTP through in-memory broker transport for offline test.
    await provider._client.aclose()
    provider._client = httpx.AsyncClient(transport=broker.transport())
    provider._owns_client = True

    service = _service(instance_config, store, provider)
    try:
        await _start_and_provision(service, spec, 1)
        # Complete command and tests through ledger-backed activity with broker
        # shards auto-passed at start.
        shard_rows = await store.list_shards(spec["instance_id"], spec["run_id"])
        exec_id = str(shard_rows[0].sandbox_vm_id)
        for ordinal in (1,):
            broker.set_shard_outcome(exec_id, ordinal, "passed")
        await service.activities.execute_shard(
            spec["run_id"], 1, shard_rows[0].shard_id
        )
        final = await service.activities.finalize_run(spec["run_id"], 1)
        assert final["state"] == "PROPOSED", final
        await service.activities.notify_run(spec["run_id"], "PROPOSED")
        durable = await store.get_run(spec["instance_id"], spec["run_id"])
        assert durable is not None and durable.state == RunState.PROPOSED
        audits = await store.list_audits(spec["instance_id"], spec["run_id"])
        assert any(a.action == "run.notify" for a in audits)
    finally:
        await provider.aclose()


def test_notify_on_complete_option_and_providers_docstring() -> None:
    from qaas.contracts.models import RunSpec
    from qaas.orchestration.models import RunExecutionOptions, RunRecord

    raw = load_golden_spec()
    run = RunRecord(
        instance_id=raw["instance_id"],
        run_id=raw["run_id"],
        intent_id=raw["intent_id"],
        idempotency_key=raw["idempotency_key"],
        state=RunState.REQUESTED,
        policy_version="1.1.0",
        input_digest="sha256:" + "a" * 64,
        run_spec=raw,
        created_by="tester",
        causation_id="cause-1",
        created_at="2026-12-18T00:00:00Z",
        updated_at="2026-12-18T00:00:00Z",
    )
    inp = build_workflow_input(
        run,
        RunSpec.model_validate(raw),
        RunExecutionOptions(notify_on_complete=False),
    )
    assert inp.notify_on_complete is False

    import qaas.api.providers as providers_module

    doc = providers_module.__doc__ or ""
    assert "until the PRD-004 broker client lands" not in doc
    assert "pending PRD-004 integration" not in providers_module._MESSAGE
    assert "BROKER_BASE_URL" in doc or "HttpBrokerEffectProvider" in doc


async def test_reconcile_effect_security_failure_blocks_redispatch(
    instance_config: Any, base_run_spec: dict[str, Any]
) -> None:
    class _AuthFailQueryProvider(DeterministicFakeProvider):
        async def query_by_identity(self, **kw: Any) -> EffectOutcome:
            return failed_outcome(
                ErrorClass.SECURITY_SIGNAL,
                "unauthenticated",
                "broker rejected token with 401",
                retryable=False,
            )

    store = InMemoryOrchestrationStore()
    provider = _AuthFailQueryProvider()
    service = _service(instance_config, store, provider)
    spec = _make_spec(base_run_spec, 1)
    await service.start(StartRequest.model_validate(make_start_payload(spec)))
    run = await store.get_run(spec["instance_id"], spec["run_id"])
    assert run is not None
    identity = IdempotencyIdentity(
        instance_id=spec["instance_id"],
        run_id=spec["run_id"],
        attempt=1,
        idempotency_key=spec["idempotency_key"],
        request_sha256=run.input_digest,
    )
    record, dispatch = await service.ledger.begin(
        instance_id=spec["instance_id"],
        run_id=spec["run_id"],
        kind=SideEffectKind.SANDBOX_CREATE,
        identity=identity,
        request_sha256=run.input_digest,
    )
    assert dispatch
    await service.ledger.mark_unknown(
        instance_id=spec["instance_id"],
        effect_id=record.effect_id,
        error=identity_error_unknown(),
    )
    resolved = await service.reconciler.reconcile_effect(
        instance_id=spec["instance_id"], effect_id=record.effect_id
    )
    assert not (
        resolved.state == SideEffectState.RECONCILED
        and (resolved.result or {}).get("reconcile_applied") is False
    ), "security_signal during reconcile must never be marked applied=False"
    assert resolved.state != SideEffectState.SUCCEEDED

    should_dispatch = False
    try:
        _rec, should_dispatch = await service.ledger.begin(
            instance_id=spec["instance_id"],
            run_id=spec["run_id"],
            kind=SideEffectKind.SANDBOX_CREATE,
            identity=identity,
            request_sha256=run.input_digest,
        )
    except OrchestrationError:
        should_dispatch = False
    assert should_dispatch is False
    assert provider.sandbox_create_calls == 0


def identity_error_unknown() -> Any:
    from qaas.contracts.adapter_spi import AdapterError

    return AdapterError(
        error_class=ErrorClass.UNKNOWN,
        code="provider_timeout",
        message="timeout",
        retryable=False,
        outcome_unknown=True,
    )
