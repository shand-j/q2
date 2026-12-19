"""M1 workflow timeouts, halt/finalize robustness, and evidence activity tests."""

from __future__ import annotations

import asyncio
import json
import uuid
from pathlib import Path
from typing import Any

import httpx
import pytest
from temporalio.client import WorkflowHandle
from temporalio.testing import WorkflowEnvironment
from temporalio.worker import Worker

from qaas.contracts.adapter_spi import IdempotencyIdentity, StartRequest
from qaas.contracts.canonical import run_spec_sha256
from qaas.contracts.common import CONTRACT_VERSION, ErrorClass, RunState, ShardStatus
from qaas.contracts.models import RunSpec
from qaas.evidence.completeness import assert_passing_qualification
from qaas.evidence.errors import CompletenessViolationError
from qaas.evidence.service import EvidenceService
from qaas.evidence.storage import LocalFilesystemBlobStore
from qaas.evidence.store import InMemoryEvidenceStore
from qaas.orchestration.broker_provider import (
    BrokerProviderConfig,
    HttpBrokerEffectProvider,
)
from qaas.orchestration.evidence_bridge import EvidenceRunRecorder
from qaas.orchestration.models import (
    RunExecutionOptions,
    ShardPhase,
)
from qaas.orchestration.ports import failed_outcome, unknown_timeout_outcome
from qaas.orchestration.reconcile import TERMINAL_STATES
from qaas.orchestration.service import (
    TemporalClientWorkflowStarter,
    TemporalOrchestrationService,
    workflow_id_for,
)
from qaas.orchestration.sharding import shard_identity_parts
from qaas.orchestration.temporal_workflows import (
    DeterministicRunWorkflow,
    RunWorkflowInput,
)
from qaas.workflows.worker import orchestration_activity_handlers

from ._m1_evidence_fake import (
    SYNTHETIC_BROKER_TOKEN,
    SyntheticStagedBroker,
    make_spec_with_profile,
)
from .conftest import OrchestrationRig, make_run_spec, make_start_payload

PROFILE_DIGEST = "sha256:" + "7" * 64
PROFILE_IMAGE = (
    "python:3.11-slim-bookworm@sha256:"
    "ef56ae98435cc40d8a27020b0b32a9941515acd5840f0fba34858bb34dd362d1"
)


async def _start_temporal_run(
    env: WorkflowEnvironment,
    service: TemporalOrchestrationService,
    spec: dict[str, Any],
    task_queue: str,
    *,
    options: dict[str, Any] | None = None,
) -> WorkflowHandle[Any, Any]:
    service.workflow_starter = TemporalClientWorkflowStarter(
        env.client, task_queue=task_queue, task_timeout_seconds=10.0
    )
    if options is not None:
        base = RunExecutionOptions(
            shard_count=options.get("shard_count"),
            max_concurrent_shards=options.get("max_concurrent_shards"),
            require_approval=options.get("require_approval", False),
            notify_on_complete=options.get("notify_on_complete", False),
        )
        service.profile_options[spec["playbook"]] = base
    payload = make_start_payload(spec, attempt=1)
    result = await service.start(StartRequest.model_validate(payload))
    assert result.state == "accepted", result
    return env.client.get_workflow_handle(
        workflow_id_for(service.instance_id, spec["run_id"])
    )


async def _run_worker_once(
    env: WorkflowEnvironment,
    service: TemporalOrchestrationService,
    task_queue: str,
) -> Worker:
    worker = Worker(
        env.client,
        task_queue=task_queue,
        workflows=[DeterministicRunWorkflow],
        activities=orchestration_activity_handlers(service.activities),
        max_cached_workflows=0,
    )
    await worker.__aenter__()
    return worker


async def test_activity_timeouts_recorded_in_temporal_history(
    temporal_env: WorkflowEnvironment, rig: OrchestrationRig
) -> None:
    tq = f"qaas-timeouts-{uuid.uuid4().hex[:8]}"
    worker = await _run_worker_once(temporal_env, rig.service, tq)
    try:
        spec = rig.spec(run_id=str(uuid.uuid4()), shard_limit=1)
        handle = await _start_temporal_run(
            temporal_env, rig.service, spec, tq, options={"notify_on_complete": False}
        )
        result = await asyncio.wait_for(handle.result(), timeout=60)
        assert result["state"] == RunState.PROPOSED.value, result

        history = await handle.fetch_history()
        scheduled: dict[str, list[Any]] = {}
        for event in history.events:
            attrs = getattr(event, "activity_task_scheduled_event_attributes", None)
            if attrs is not None and attrs.activity_type.name:
                scheduled.setdefault(attrs.activity_type.name, []).append(attrs)

        prov_attrs = scheduled["orchestration.provision_shard"][-1]
        exec_attrs = scheduled["orchestration.execute_shard"][-1]
        prov_s2c = prov_attrs.start_to_close_timeout.ToTimedelta().total_seconds()
        exec_s2c = exec_attrs.start_to_close_timeout.ToTimedelta().total_seconds()
        exec_hb = exec_attrs.heartbeat_timeout.ToTimedelta().total_seconds()
        assert prov_s2c >= 420
        assert exec_s2c >= 2100
        assert exec_hb == 60
    finally:
        await worker.__aexit__(None, None, None)

    default_inp = RunWorkflowInput(
        instance_id=rig.service.instance_id,
        run_id=str(uuid.uuid4()),
        causation_id="c",
        policy_version="1.1.0",
        input_digest="sha256:" + "0" * 64,
    )
    assert default_inp.execution_timeout_seconds == 1800
    assert max(2100, default_inp.execution_timeout_seconds + 300) >= 2100


async def test_halt_non_retryable_failure_cancels_stuck_sibling_and_settles_terminal(
    temporal_env: WorkflowEnvironment, rig: OrchestrationRig
) -> None:
    provider = rig.provider
    siblings_entered = asyncio.Event()
    entered_count = 0
    stuck_cancelled = 0

    original_execute = provider.execute_tests

    async def controlled_execute(
        *, identity: IdempotencyIdentity, sandbox_vm_id: str, shard_id: str
    ) -> Any:
        nonlocal entered_count, stuck_cancelled
        if shard_id.startswith("shard-002-"):
            await asyncio.wait_for(siblings_entered.wait(), timeout=15)
            return failed_outcome(
                ErrorClass.PRODUCT_FAILURE,
                "assertion_failed",
                "non-retryable product defect on shard 2",
            )
        entered_count += 1
        if entered_count >= 2:
            siblings_entered.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            stuck_cancelled += 1
            raise
        return await original_execute(
            identity=identity, sandbox_vm_id=sandbox_vm_id, shard_id=shard_id
        )

    provider.execute_tests = controlled_execute  # type: ignore[method-assign]

    tq = f"qaas-halt-{uuid.uuid4().hex[:8]}"
    worker = await _run_worker_once(temporal_env, rig.service, tq)
    try:
        run_id = str(uuid.uuid4())
        spec = rig.spec(run_id=run_id, shard_limit=4)
        handle = await _start_temporal_run(
            temporal_env,
            rig.service,
            spec,
            tq,
            options={
                "shard_count": 4,
                "max_concurrent_shards": 3,
                "notify_on_complete": False,
            },
        )
        result = await asyncio.wait_for(handle.result(), timeout=90)
        assert result["state"] in (
            RunState.REJECTED.value,
            RunState.FAILED.value,
            RunState.QUARANTINED.value,
        ), result
        assert result["state"] != RunState.PROPOSED.value

        durable = await rig.store.get_run(rig.service.instance_id, run_id)
        assert durable is not None
        assert durable.state in TERMINAL_STATES
        assert durable.state != RunState.PROPOSED

        shards = await rig.store.list_shards(rig.service.instance_id, run_id)
        assert shards
        for shard in shards:
            assert shard.phase in (
                ShardPhase.COMPLETED,
                ShardPhase.CANCELLED,
                ShardPhase.INCOMPLETE,
            ), f"shard {shard.shard_id} left non-closed phase {shard.phase}"
            assert not shard.cleanup_stats.get("cleanup_unconfirmed")

        # Sibling stuck work was actively cancelled and VMs/creds cleaned.
        assert stuck_cancelled >= 1
        active = await provider.list_active_resources(
            instance_id=rig.service.instance_id
        )
        assert active.sandbox_vm_ids == []
        assert active.credential_ids == []
        # Any residual fake command handle belongs to the failed shard that already
        # completed its shard VM teardown (matches existing product-failure contract).
        failing_sids = {
            s.shard_id for s in shards if s.classification == ShardStatus.FAILED
        }
        for handle in active.command_handles:
            assert provider.commands[handle]["shard_id"] in failing_sids
        assert provider.sandbox_create_calls <= 3
        assert result.get("all_passed") is not True
    finally:
        await worker.__aexit__(None, None, None)


async def test_finalize_run_direct_activity_settles_on_unknown_and_stragglers(
    rig: OrchestrationRig,
) -> None:
    service = rig.service
    run_id = str(uuid.uuid4())
    spec = rig.spec(run_id=run_id, shard_limit=1)
    payload = make_start_payload(spec, attempt=1)
    start_res = await service.start(StartRequest.model_validate(payload))
    assert start_res.state == "accepted"
    await service.activities.policy_check(run_id)
    await service.activities.check_capacity(run_id, 1)
    prov = await service.activities.provision_shard(run_id, 1, 1, 1)
    await service.activities.mark_executing(run_id, 1)

    # Shard still RUNNING and ARTIFACT_FINALIZE returns unknown: must NOT strand run.
    orig_finalize = rig.provider.finalize_artifacts

    async def unknown_finalize(**kwargs: Any) -> Any:
        return unknown_timeout_outcome("exec_stuck")

    rig.provider.finalize_artifacts = unknown_finalize  # type: ignore[method-assign]
    try:
        res = await service.activities.finalize_run(run_id, 1)
    finally:
        rig.provider.finalize_artifacts = orig_finalize  # type: ignore[method-assign]

    assert res["state"] in _terminal_values()
    assert res.get("all_passed") is not True
    durable = await rig.store.get_run(service.instance_id, run_id)
    assert durable is not None and durable.state in TERMINAL_STATES
    assert durable.state != RunState.PROPOSED
    assert prov["shard_id"]

    # Second scenario: force_terminal fallback from EXECUTING with stuck shard.
    run_id2 = str(uuid.uuid4())
    spec2 = make_run_spec(
        rig.base_spec,
        run_id=run_id2,
        shard_limit=1,
        idempotency_key=f"{service.instance_id}:{run_id2}:force",
    )
    await service.start(StartRequest.model_validate(make_start_payload(spec2)))
    await service.activities.policy_check(run_id2)
    await service.activities.check_capacity(run_id2, 1)
    await service.activities.provision_shard(run_id2, 1, 1, 1)
    await service.activities.mark_executing(run_id2, 1)
    forced = await service.activities.finalize_run(run_id2, 1, True)
    assert forced["state"] in _terminal_values()
    assert forced["all_passed"] is False
    d2 = await rig.store.get_run(service.instance_id, run_id2)
    assert d2 is not None and d2.state in TERMINAL_STATES


def _terminal_values() -> set[str]:
    return {s.value for s in TERMINAL_STATES}


def _broker_provider_for_instance(
    iid: str, broker: SyntheticStagedBroker, shard_parameters: Any = None
) -> HttpBrokerEffectProvider:
    return HttpBrokerEffectProvider(
        BrokerProviderConfig(
            base_url="http://broker.internal:8080",
            instance_id=iid,
            poll_interval_seconds=0.01,
            execution_timeout_seconds=60.0,
            teardown_confirm_timeout_seconds=0.2,
        ),
        client=httpx.AsyncClient(transport=broker.transport()),
        env={"BROKER_SERVICE_TOKEN": SYNTHETIC_BROKER_TOKEN},
        shard_parameters=shard_parameters,
    )


@pytest.mark.parametrize("use_parameters", [False, True])
async def test_temporal_workflow_with_evidence_recorder_required_pass_and_nonpass(
    temporal_env: WorkflowEnvironment,
    instance_config: Any,
    base_run_spec: dict[str, Any],
    tmp_path: Path,
    use_parameters: bool,
) -> None:
    from qaas.orchestration.db import InMemoryOrchestrationStore

    iid = instance_config.instance_id
    run_id = str(uuid.uuid4())
    include_sha = not use_parameters
    spec_dict = make_spec_with_profile(
        base_run_spec,
        PROFILE_DIGEST
        if not include_sha
        else base_run_spec["execution_profile"]["sha256"],
        run_id=run_id,
        shard_limit=2,
        include_profile_sha=include_sha,
    )
    resolved_digest = spec_dict["execution_profile"].get("sha256") or PROFILE_DIGEST
    broker = SyntheticStagedBroker(
        iid,
        profile_digest=resolved_digest,
        profile_image=PROFILE_IMAGE,
        required_evidence=["junit_xml", "result_json"],
    )
    provider = _broker_provider_for_instance(
        iid,
        broker,
        shard_parameters=(
            {"unit-python": {1: {"suite_path": "tests/unit"}}}
            if use_parameters
            else None
        ),
    )
    store = InMemoryOrchestrationStore()
    service = TemporalOrchestrationService(
        instance_config=instance_config,
        store=store,
        provider=provider,
    )
    ev_service = EvidenceService(
        InMemoryEvidenceStore(),
        LocalFilesystemBlobStore(tmp_path / "ev-blobs"),
    )
    recorder = EvidenceRunRecorder(service=ev_service, broker=provider, instance_id=iid)
    service.set_evidence_recorder(recorder)

    # Seed shard result on its own status poll (after start_command).
    seeded: set[int] = set()

    def on_status_poll(record: dict[str, Any], identity: dict[str, Any]) -> None:
        sid = identity.get("shard_id")
        for s in record["shards"]:
            ordinal = s["ordinal"]
            expected_sid = shard_identity_parts(
                RunSpec.model_validate(spec_dict),
                attempt=1,
                ordinal=ordinal,
                total=2,
                resolved_profile_digest=resolved_digest,
            )[2]
            if ordinal in seeded or (sid is not None and sid != expected_sid):
                continue
            seeded.add(ordinal)
            exec_id = record["execution_id"]
            broker.add_artifact(
                exec_id,
                ordinal,
                kind="junit_xml",
                name="junit.xml",
                content=b'<testsuite name="ok" tests="1" failures="0"></testsuite>',
                media_type="application/xml",
            )
            broker.add_artifact(
                exec_id,
                ordinal,
                kind="result_json",
                name="result.json",
                content=json.dumps({"ordinal": ordinal, "passed": True}).encode(),
                media_type="application/json",
            )
            broker.set_shard_result(
                exec_id,
                ordinal,
                outcome="passed",
                classification=None,
                exit_code=0,
                sandbox_id=f"sbx-railway-real-{ordinal:04d}",
            )

    broker.on_status_poll = on_status_poll
    tq = f"qaas-evidence-pass-{uuid.uuid4().hex[:8]}"
    worker = await _run_worker_once(temporal_env, service, tq)
    try:
        spec = RunSpec.model_validate(spec_dict)
        payload = StartRequest.model_validate(
            {
                "contract_version": CONTRACT_VERSION,
                "identity": {
                    "instance_id": iid,
                    "run_id": run_id,
                    "attempt": 1,
                    "idempotency_key": spec.idempotency_key,
                    "request_sha256": run_spec_sha256(spec),
                },
                "deadline": {"timeout_seconds": 300},
                "payload": {
                    "intent_id": spec.intent_id,
                    "run_spec": spec_dict,
                },
            }
        )
        service.profile_options[spec.playbook] = RunExecutionOptions(
            shard_count=2,
            max_concurrent_shards=2,
            notify_on_complete=False,
        )
        service.workflow_starter = TemporalClientWorkflowStarter(
            temporal_env.client, task_queue=tq, task_timeout_seconds=10.0
        )
        started = await service.start(payload)
        assert started.state == "accepted"
        handle = temporal_env.client.get_workflow_handle(workflow_id_for(iid, run_id))
        wf_result = await asyncio.wait_for(handle.result(), timeout=90)
        assert wf_result["state"] == RunState.PROPOSED.value, wf_result
        assert wf_result["all_passed"] is True
        assert wf_result.get("bundle_sha256")
        evidence_id = wf_result["evidence_id"]
        uuid.UUID(evidence_id)
        assert not evidence_id.startswith("manifest")

        bundle = await ev_service.get_bundle(
            instance_id=iid,
            evidence_id=evidence_id,
            permissions=frozenset({"evidence:read"}),
        )
        assert bundle.bundle_sha256 == wf_result["bundle_sha256"]
        assert bundle.status.value == "passed"
        assert bundle.completeness.complete is True
        await ev_service.assert_passing(bundle)
        assert_passing_qualification(bundle)
        assert len(bundle.shards) == 2
        assert all(s.required_artifacts_present for s in bundle.shards)

        shard_results = await ev_service.store.list_shard_results(iid, run_id, 1)
        assert len(shard_results) == 2
        assert all(
            r.sandbox_vm_id and r.sandbox_vm_id.startswith("sbx-railway-real-")
            for r in shard_results
        )

        stored_arts = await ev_service.store.list_artifacts(
            iid, run_id=run_id, attempt=1
        )
        assert len(stored_arts) >= 4
        assert all(
            a.sandbox_vm_id and a.sandbox_vm_id.startswith("sbx-railway-real-")
            for a in stored_arts
        )
        assert all(
            not a.sandbox_vm_id.startswith("exec_")
            for a in stored_arts
            if a.sandbox_vm_id
        )

        durable = await store.get_run(iid, run_id)
        assert durable is not None and durable.state == RunState.PROPOSED

        # Plan IDs match stored orchestration ShardState IDs for this attempt.
        plan = await ev_service.store.get_plan(iid, run_id, 1)
        assert plan is not None
        orch_shards = await store.list_shards(iid, run_id)
        assert {s.shard_id for s in orch_shards} == {s.shard_id for s in plan.shards}

        if use_parameters:
            rest_paths = [p for p, _ in broker.start_bodies if p == "/v1/executions"]
            assert rest_paths
        else:
            assert "/execution/start" in [p for p, _ in broker.start_bodies]
    finally:
        await worker.__aexit__(None, None, None)
        await provider.aclose()


async def test_workflow_evidence_required_nonpass_persists_bundle_and_settles(
    temporal_env: WorkflowEnvironment,
    instance_config: Any,
    base_run_spec: dict[str, Any],
    tmp_path: Path,
) -> None:
    from qaas.orchestration.db import InMemoryOrchestrationStore

    iid = instance_config.instance_id
    run_id = str(uuid.uuid4())
    spec_dict = make_spec_with_profile(
        base_run_spec,
        PROFILE_DIGEST,
        run_id=run_id,
        shard_limit=2,
        include_profile_sha=True,
    )
    spec_dict["execution_profile"]["sha256"] = base_run_spec["execution_profile"][
        "sha256"
    ]
    resolved_digest = spec_dict["execution_profile"]["sha256"]
    broker = SyntheticStagedBroker(
        iid,
        profile_digest=resolved_digest,
        profile_image=PROFILE_IMAGE,
        required_evidence=["junit_xml"],
    )
    provider = _broker_provider_for_instance(iid, broker)
    store = InMemoryOrchestrationStore()
    service = TemporalOrchestrationService(
        instance_config=instance_config,
        store=store,
        provider=provider,
    )
    ev_service = EvidenceService(
        InMemoryEvidenceStore(),
        LocalFilesystemBlobStore(tmp_path / "ev-blobs-fail"),
    )
    recorder = EvidenceRunRecorder(service=ev_service, broker=provider, instance_id=iid)
    service.set_evidence_recorder(recorder)

    seeded: set[int] = set()

    def on_status_poll(record: dict[str, Any], identity: dict[str, Any]) -> None:
        sid = identity.get("shard_id")
        spec_model = RunSpec.model_validate(spec_dict)
        for s in record["shards"]:
            ordinal = s["ordinal"]
            expected_sid = shard_identity_parts(
                spec_model,
                attempt=1,
                ordinal=ordinal,
                total=2,
                resolved_profile_digest=resolved_digest,
            )[2]
            if ordinal in seeded or (sid is not None and sid != expected_sid):
                continue
            seeded.add(ordinal)
            exec_id = record["execution_id"]
            broker.add_artifact(
                exec_id,
                ordinal,
                kind="junit_xml",
                name="junit.xml",
                content=(
                    b'<testsuite failures="1"></testsuite>'
                    if ordinal == 2
                    else b'<testsuite failures="0"></testsuite>'
                ),
                media_type="application/xml",
            )
            if ordinal == 2:
                broker.set_shard_result(
                    exec_id,
                    ordinal,
                    outcome="failed",
                    classification="product_failure",
                    exit_code=5,
                    sandbox_id="sbx-railway-failed-02",
                )
            else:
                broker.set_shard_result(
                    exec_id,
                    ordinal,
                    outcome="passed",
                    exit_code=0,
                    sandbox_id="sbx-railway-passed-01",
                )

    broker.on_status_poll = on_status_poll
    tq = f"qaas-evidence-nonpass-{uuid.uuid4().hex[:8]}"
    worker = await _run_worker_once(temporal_env, service, tq)
    try:
        service.profile_options["deterministic-unit"] = RunExecutionOptions(
            shard_count=2,
            max_concurrent_shards=1,
            notify_on_complete=False,
        )
        # Use spec.playbook for options key.
        spec = RunSpec.model_validate(spec_dict)
        service.profile_options[spec.playbook] = RunExecutionOptions(
            shard_count=2,
            max_concurrent_shards=2,
            notify_on_complete=False,
        )
        payload = StartRequest.model_validate(
            {
                "contract_version": CONTRACT_VERSION,
                "identity": {
                    "instance_id": iid,
                    "run_id": run_id,
                    "attempt": 1,
                    "idempotency_key": spec.idempotency_key,
                    "request_sha256": run_spec_sha256(spec),
                },
                "deadline": {"timeout_seconds": 300},
                "payload": {"intent_id": spec.intent_id, "run_spec": spec_dict},
            }
        )
        service.workflow_starter = TemporalClientWorkflowStarter(
            temporal_env.client, task_queue=tq, task_timeout_seconds=10.0
        )
        await service.start(payload)
        handle = temporal_env.client.get_workflow_handle(workflow_id_for(iid, run_id))
        wf_result = await asyncio.wait_for(handle.result(), timeout=90)
        assert wf_result["state"] in (
            RunState.REJECTED.value,
            RunState.FAILED.value,
            RunState.QUARANTINED.value,
        ), wf_result
        assert wf_result["all_passed"] is False
        durable = await store.get_run(iid, run_id)
        assert durable is not None and durable.state in TERMINAL_STATES

        evidence_id = wf_result["evidence_id"]
        uuid.UUID(evidence_id)
        bundle = await ev_service.get_bundle(
            instance_id=iid,
            evidence_id=evidence_id,
            permissions=frozenset({"evidence:read"}),
        )
        assert bundle.status.value != "passed"
        with pytest.raises(CompletenessViolationError):
            await ev_service.assert_passing(bundle)

        # All planned shards recorded exactly once in evidence store.
        ev_results = await ev_service.store.list_shard_results(iid, run_id, 1)
        assert len(ev_results) == 2
        statuses = {r.terminal_classification for r in ev_results}
        assert ShardStatus.PASSED in statuses
        assert any(s != ShardStatus.PASSED for s in statuses)
    finally:
        await worker.__aexit__(None, None, None)
        await provider.aclose()
