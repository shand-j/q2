"""PR #52 R2 regression tests for peer review blockers and Lead egress gate.

Offline only: synthetic fixtures, ``httpx.MockTransport``, local fake-mode
TypeScript broker on loopback, and local embedded time-skipping Temporal.
No ``@pytest.mark.at`` markers are added here.
"""

from __future__ import annotations

import asyncio
import copy
import json
import os
import shutil
import socket
import subprocess
import traceback
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest
from temporalio.client import WorkflowHandle
from temporalio.testing import WorkflowEnvironment
from temporalio.worker import Worker

from qaas.contracts.adapter_spi import AdapterError, IdempotencyIdentity, StartRequest
from qaas.contracts.canonical import run_spec_sha256
from qaas.contracts.common import ErrorClass, RunState, ShardStatus
from qaas.contracts.models import RunSpec
from qaas.evidence.errors import CompletenessViolationError
from qaas.evidence.service import EvidenceService
from qaas.evidence.storage import LocalFilesystemBlobStore
from qaas.evidence.store import InMemoryEvidenceStore
from qaas.orchestration.broker_provider import (
    BrokerProviderConfig,
    BrokerProviderError,
    HttpBrokerEffectProvider,
)
from qaas.orchestration.db import InMemoryOrchestrationStore
from qaas.orchestration.evidence_bridge import (
    EvidencePlanConfigError,
    EvidenceRunRecorder,
    EvidenceRuntime,
)
from qaas.orchestration.models import RunExecutionOptions, SideEffectKind
from qaas.orchestration.ports import EffectOutcome, failed_outcome
from qaas.orchestration.service import (
    LocalWorkflowStarter,
    TemporalClientWorkflowStarter,
    TemporalOrchestrationService,
    workflow_id_for,
)
from qaas.orchestration.sharding import shard_identity_parts
from qaas.orchestration.temporal_workflows import DeterministicRunWorkflow
from qaas.workflows.worker import orchestration_activity_handlers

from ._m1_evidence_fake import (
    SYNTHETIC_BROKER_TOKEN,
    SyntheticStagedBroker,
    make_spec_with_profile,
)
from .conftest import OrchestrationRig, make_start_payload
from .test_m1_evidence_bridge import (
    _base_spec_dict,
    _BridgeRig,
    _make_bridge_rig,
    _seed_shard_on_broker,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
BROKER_DIR = REPO_ROOT / "services" / "sandbox-broker"
BROKER_ENTRY = BROKER_DIR / "dist" / "src" / "index.js"
PROFILE_FIXTURES = BROKER_DIR / "test" / "fixtures" / "profiles"
REAL_UNIT_PROFILE_DIGEST = (
    "sha256:588625cb2c717261a54b5c90eb85c889cab48790ae9f43b18acbcba0d0eabac5"
)
REAL_UNIT_TAGGED_IMAGE = (
    "python:3.11-slim-bookworm@sha256:"
    "ef56ae98435cc40d8a27020b0b32a9941515acd5840f0fba34858bb34dd362d1"
)
CANARY_TOKEN = "m1-r2-canary-broker-token-9f8e7d6c5b4a3210"


def _provider_for(
    broker: SyntheticStagedBroker,
    *,
    shard_parameters: dict[str, Any] | None = None,
    execution_timeout_seconds: float = 5.0,
) -> HttpBrokerEffectProvider:
    return HttpBrokerEffectProvider(
        BrokerProviderConfig(
            base_url="http://broker.internal:8080",
            instance_id=broker.instance_id,
            poll_interval_seconds=0.005,
            execution_timeout_seconds=execution_timeout_seconds,
            teardown_confirm_timeout_seconds=0.1,
        ),
        client=httpx.AsyncClient(transport=broker.transport()),
        env={"BROKER_SERVICE_TOKEN": SYNTHETIC_BROKER_TOKEN},
        shard_parameters=shard_parameters,
    )


def _identity(
    spec: dict[str, Any], *, attempt: int = 1, ordinal: int = 1, total: int = 1
) -> IdempotencyIdentity:
    model = RunSpec.model_validate(spec)
    _key, idem, sid = shard_identity_parts(
        model,
        attempt=attempt,
        ordinal=ordinal,
        total=total,
        resolved_profile_digest=model.execution_profile.sha256,
    )
    return IdempotencyIdentity(
        instance_id=model.instance_id,
        run_id=model.run_id,
        attempt=attempt,
        shard_id=sid,
        idempotency_key=idem,
        request_sha256=run_spec_sha256(model),
    )


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.fixture(scope="module")
def compiled_broker() -> Path:
    node = shutil.which("node")
    npm = shutil.which("npm")
    if node is None or npm is None:
        raise RuntimeError("Node.js and npm are required for broker interop tests")
    sources = [*(BROKER_DIR / "src").rglob("*.ts"), BROKER_DIR / "tsconfig.json"]
    newest_src = max(p.stat().st_mtime for p in sources)
    if not BROKER_ENTRY.exists() or BROKER_ENTRY.stat().st_mtime < newest_src:
        subprocess.run(
            [npm, "run", "build", "--workspace", "services/sandbox-broker"],
            cwd=REPO_ROOT,
            check=True,
            capture_output=True,
            text=True,
            timeout=90,
        )
    return BROKER_ENTRY


@asynccontextmanager
async def _real_fake_broker(
    compiled_broker: Path,
    tmp_path: Path,
    *,
    instance_id: str,
    scenarios: list[dict[str, Any]],
) -> AsyncIterator[str]:
    port = _free_port()
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("BROKER_", "RAILWAY_")) and k != "NODE_ENV"
    }
    env.update(
        {
            "BROKER_INSTANCE_ID": instance_id,
            "BROKER_SERVICE_TOKEN": SYNTHETIC_BROKER_TOKEN,
            "BROKER_HOST": "127.0.0.1",
            "BROKER_PORT": str(port),
            "BROKER_RAILWAY_MODE": "fake",
            "BROKER_STATE_PATH": str(tmp_path / "broker-state.json"),
            "BROKER_MAX_SOURCE_CONCURRENCY": "2",
            "BROKER_MAX_INSTANCE_CONCURRENCY": "3",
            "BROKER_APPROVED_TARGETS_JSON": "[]",
            "BROKER_KILL_GRACE_MS": "50",
            "BROKER_FAKE_SCENARIOS_JSON": json.dumps(scenarios),
        }
    )
    proc = subprocess.Popen(
        [shutil.which("node") or "node", str(compiled_broker)],
        cwd=str(BROKER_DIR),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    base_url = f"http://127.0.0.1:{port}"
    try:
        async with httpx.AsyncClient() as probe:
            for _ in range(100):
                if proc.poll() is not None:
                    out, err = proc.communicate()
                    raise AssertionError(
                        f"broker exited early ({proc.returncode}): "
                        f"{err.decode()} {out.decode()}"
                    )
                try:
                    resp = await probe.get(f"{base_url}/healthz", timeout=0.3)
                    if resp.status_code == 200:
                        break
                except httpx.TransportError:
                    pass
                await asyncio.sleep(0.03)
            else:
                raise AssertionError("broker did not become healthy within 3s")
        yield base_url
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)


# --- B1: REST attempt + accurate 422 mapping -------------------------------


async def test_b1_real_broker_rest_parameterized_attempt_1_and_attempt_2(
    compiled_broker: Path, tmp_path: Path
) -> None:
    iid = "11111111-1111-4111-8111-111111111111"
    raw_spec = make_spec_with_profile(
        _base_spec_dict(),
        REAL_UNIT_PROFILE_DIGEST,
        run_id=str(uuid.uuid4()),
        shard_limit=1,
    )
    async with _real_fake_broker(
        compiled_broker,
        tmp_path,
        instance_id=iid,
        scenarios=[{"kind": "bootstrap_failure"}, {"kind": "pass"}],
    ) as base_url:
        provider = HttpBrokerEffectProvider(
            BrokerProviderConfig(
                base_url=base_url,
                instance_id=iid,
                poll_interval_seconds=0.02,
                execution_timeout_seconds=15.0,
            ),
            env={"BROKER_SERVICE_TOKEN": SYNTHETIC_BROKER_TOKEN},
            shard_parameters={"unit-python": {"suite_path": "tests/unit"}},
        )
        try:
            id1 = IdempotencyIdentity(
                instance_id=iid,
                run_id=raw_spec["run_id"],
                attempt=1,
                idempotency_key=raw_spec["idempotency_key"],
                request_sha256=run_spec_sha256(raw_spec),
            )
            prov1 = await provider.provision_sandbox(
                identity=id1, run_spec=raw_spec, shard_id=""
            )
            assert prov1.state == "succeeded", prov1.error
            assert prov1.provider_handle is not None
            fin1 = await provider.execute_tests(
                identity=id1.model_copy(
                    update={"idempotency_key": f"{raw_spec['idempotency_key']}:test"}
                ),
                sandbox_vm_id=prov1.provider_handle,
                shard_id="",
            )
            assert fin1.state == "failed"
            assert fin1.error is not None
            assert fin1.error.error_class == ErrorClass.INFRASTRUCTURE_FAILURE

            id2 = id1.model_copy(update={"attempt": 2})
            prov2 = await provider.provision_sandbox(
                identity=id2, run_spec=raw_spec, shard_id=""
            )
            assert prov2.state == "succeeded", prov2.error
            assert prov2.provider_handle is not None
            assert prov2.provider_handle != prov1.provider_handle
            fin2 = await provider.execute_tests(
                identity=id2.model_copy(
                    update={"idempotency_key": f"{raw_spec['idempotency_key']}:test"}
                ),
                sandbox_vm_id=prov2.provider_handle,
                shard_id="",
            )
            assert fin2.state == "succeeded", fin2.error
        finally:
            await provider.aclose()


@pytest.mark.parametrize(
    ("message", "expected_class"),
    [
        (
            "identity.attempt must match the request attempt",
            ErrorClass.MALFORMED_RESPONSE,
        ),
        (
            "StartExecutionRequest.identity failed schema validation",
            ErrorClass.MALFORMED_RESPONSE,
        ),
        (
            "A prior attempt is required when starting attempt > 1",
            ErrorClass.MISSING_CONTEXT,
        ),
    ],
)
async def test_b1_rest_422_validation_errors_not_product_failure(
    message: str, expected_class: ErrorClass
) -> None:
    iid = "11111111-1111-4111-8111-111111111111"
    raw_spec = make_spec_with_profile(
        _base_spec_dict(),
        REAL_UNIT_PROFILE_DIGEST,
        run_id=str(uuid.uuid4()),
        shard_limit=1,
    )

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/profiles":
            return httpx.Response(
                200,
                json={
                    "profiles": [
                        {
                            "profile_id": "unit-python",
                            "version": "1.0.0",
                            "digest": REAL_UNIT_PROFILE_DIGEST,
                            "image": REAL_UNIT_TAGGED_IMAGE,
                            "required_evidence": ["junit_xml"],
                        }
                    ]
                },
            )
        return httpx.Response(
            422,
            json={
                "error": {
                    "code": "VALIDATION_FAILED",
                    "message": message,
                    "classification": "product_failure",
                    "error_class": "product_failure",
                    "retryable": False,
                    "outcome_unknown": False,
                }
            },
        )

    provider = HttpBrokerEffectProvider(
        BrokerProviderConfig(
            base_url="http://broker.internal:8080",
            instance_id=iid,
            poll_interval_seconds=0.005,
        ),
        client=httpx.AsyncClient(transport=httpx.MockTransport(_handler)),
        env={"BROKER_SERVICE_TOKEN": SYNTHETIC_BROKER_TOKEN},
        shard_parameters={"unit-python": {"suite_path": "tests/unit"}},
    )
    try:
        outcome = await provider.provision_sandbox(
            identity=_identity(raw_spec, attempt=2),
            run_spec=raw_spec,
            shard_id="",
        )
        assert outcome.state == "failed"
        assert outcome.error is not None
        assert outcome.error.error_class == expected_class
        assert outcome.error.error_class != ErrorClass.PRODUCT_FAILURE
        assert outcome.error.retryable is False
    finally:
        await provider.aclose()


# --- B6: traceback canary + from_outcome -----------------------------------


async def test_b6_transport_cause_traceback_never_leaks_bearer_canary() -> None:
    iid = "11111111-1111-4111-8111-111111111111"
    bare = "a" * 64

    def _handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.RemoteProtocolError(
            f"upstream proxy echoed Authorization: Bearer {CANARY_TOKEN}"
        )

    provider = HttpBrokerEffectProvider(
        BrokerProviderConfig(
            base_url="http://broker.internal:8080",
            instance_id=iid,
        ),
        client=httpx.AsyncClient(transport=httpx.MockTransport(_handler)),
        env={"BROKER_SERVICE_TOKEN": CANARY_TOKEN},
    )
    try:
        with pytest.raises(BrokerProviderError) as exc_info:
            await provider.fetch_staged_artifact(
                f"/v1/executions/exec_{uuid.uuid4()}/artifacts/{bare}",
                expected_size_bytes=4,
                staged_sha256=f"sha256:{bare}",
            )
        exc = exc_info.value
        formatted = "".join(traceback.format_exception(exc))
        assert CANARY_TOKEN not in str(exc)
        assert CANARY_TOKEN not in repr(exc)
        assert CANARY_TOKEN not in formatted
    finally:
        await provider.aclose()


def test_b6_from_outcome_redacts_secrets_and_preserves_retryable_flag() -> None:
    outcome = EffectOutcome(
        state="failed",
        error=AdapterError(
            error_class=ErrorClass.INFRASTRUCTURE_FAILURE,
            code="upstream_failure",
            message=f"upstream rejected token {CANARY_TOKEN}",
            retryable=False,
            outcome_unknown=False,
        ),
    )
    exc = BrokerProviderError.from_outcome(outcome, secrets=(CANARY_TOKEN,))
    assert CANARY_TOKEN not in str(exc)
    assert CANARY_TOKEN not in "".join(traceback.format_exception(exc))
    assert exc.retryable is False


# --- B3: real sandbox_vm_id provenance -------------------------------------


@pytest.mark.parametrize(
    ("attempt_sbx", "prov_sbx"),
    [
        (None, None),
        ("", None),
        ("   ", None),
        ("exec_fake_vm", None),
        (None, "exec_fake_vm"),
        ("sbx-real-one", "sbx-real-two"),
    ],
)
async def test_b3_record_shard_requires_real_consistent_sandbox_vm_id(
    tmp_path: Path, attempt_sbx: str | None, prov_sbx: str | None
) -> None:
    rig = await _make_bridge_rig(tmp_path, shard_limit=1)
    try:
        plan = await rig.recorder.ensure_plan(rig.run, rig.spec, attempt=1, total=1)
        req = plan.shards[0]
        exec_id = _seed_shard_on_broker(
            rig,
            ordinal=1,
            shard_id=req.shard_id,
            sandbox_vm_id="sbx-placeholder",
        )
        att = rig.broker.executions[exec_id]["shards"][0]["attempts"][-1]
        att["sandbox_id"] = attempt_sbx
        att["provenance"]["sandbox_id"] = prov_sbx

        summary = await rig.recorder.record_shard(
            run=rig.run,
            spec=rig.spec,
            attempt=1,
            shard_id=req.shard_id,
            execution_id=exec_id,
        )
        assert summary["complete"] is False, summary
        results = await rig.evidence.store.list_shard_results(
            rig.spec.instance_id, rig.spec.run_id, 1
        )
        assert len(results) == 1
        assert results[0].terminal_classification != ShardStatus.PASSED
        assert results[0].exit_code != 0

        fin = await rig.recorder.finalize(
            run=rig.run,
            spec=rig.spec,
            attempt=1,
            total=1,
            local_shards=[],
            local_all_passed=True,
            fallback_execution_id=exec_id,
        )
        assert fin["all_passed"] is False
        assert fin["bundle_status"] != "passed"
        bundle = await rig.evidence.get_bundle(
            instance_id=rig.spec.instance_id,
            evidence_id=fin["evidence_id"],
            permissions=frozenset({"evidence:read"}),
        )
        with pytest.raises(CompletenessViolationError):
            await rig.evidence.assert_passing(bundle)
    finally:
        await rig.provider.aclose()


# --- Lead egress_denials gate ----------------------------------------------


async def test_lead_egress_denials_8_on_rest_shards_blocks_passing_bundle(
    tmp_path: Path,
) -> None:
    rig = await _make_bridge_rig(tmp_path, shard_limit=1)
    try:
        plan = await rig.recorder.ensure_plan(rig.run, rig.spec, attempt=1, total=1)
        req = plan.shards[0]
        exec_id = _seed_shard_on_broker(
            rig,
            ordinal=1,
            shard_id=req.shard_id,
            sandbox_vm_id="sbx-real-egress-vm",
            egress_denials=8,
        )
        # Simulate GET /v1/executions/{id} omitting/under-reporting denials while
        # authoritative GET /v1/executions/{id}/shards still reports 8.
        original_get = rig.provider.get_execution_record

        async def _stale_exec(*args: Any, **kwargs: Any) -> dict[str, Any]:
            rec = copy.deepcopy(await original_get(*args, **kwargs))
            rec["complete"] = True
            rec["shards"][0]["attempts"][-1]["egress_denials"] = 0
            return rec

        rig.provider.get_execution_record = _stale_exec  # type: ignore[method-assign]
        summary = await rig.recorder.record_shard(
            run=rig.run,
            spec=rig.spec,
            attempt=1,
            shard_id=req.shard_id,
            execution_id=exec_id,
        )
        assert summary["complete"] is False
        assert summary["classification"] == ShardStatus.QUARANTINED.value
        assert summary["egress_denials"] == 8

        fin = await rig.recorder.finalize(
            run=rig.run,
            spec=rig.spec,
            attempt=1,
            total=1,
            local_shards=[],
            local_all_passed=True,
            fallback_execution_id=exec_id,
        )
        assert fin["all_passed"] is False
        assert fin["bundle_status"] == "quarantined"
        bundle = await rig.evidence.get_bundle(
            instance_id=rig.spec.instance_id,
            evidence_id=fin["evidence_id"],
            permissions=frozenset({"evidence:read"}),
        )
        with pytest.raises(CompletenessViolationError):
            await rig.evidence.assert_passing(bundle)
    finally:
        await rig.provider.aclose()


async def test_lead_egress_denials_8_passed_attempt_never_reaches_proposed(
    temporal_env: WorkflowEnvironment,
    instance_config: Any,
    base_run_spec: dict[str, Any],
    tmp_path: Path,
) -> None:
    iid = instance_config.instance_id
    run_id = str(uuid.uuid4())
    spec_dict = make_spec_with_profile(
        base_run_spec,
        REAL_UNIT_PROFILE_DIGEST,
        run_id=run_id,
        shard_limit=1,
    )
    broker = SyntheticStagedBroker(
        iid,
        profile_digest=REAL_UNIT_PROFILE_DIGEST,
        profile_image=REAL_UNIT_TAGGED_IMAGE,
        required_evidence=["junit_xml"],
    )
    provider = _provider_for(broker)
    store = InMemoryOrchestrationStore()
    service = TemporalOrchestrationService(
        instance_config=instance_config,
        store=store,
        provider=provider,
    )
    ev_service = EvidenceService(
        InMemoryEvidenceStore(),
        LocalFilesystemBlobStore(tmp_path / "egress-blobs"),
    )
    service.set_evidence_recorder(
        EvidenceRunRecorder(service=ev_service, broker=provider, instance_id=iid)
    )

    def on_status_poll(record: dict[str, Any], _identity: dict[str, Any]) -> None:
        exec_id = record["execution_id"]
        if record["shards"][0]["state"] == "passed":
            return
        broker.add_artifact(
            exec_id,
            1,
            kind="junit_xml",
            name="junit.xml",
            content=b'<testsuite tests="1" failures="0"></testsuite>',
            media_type="application/xml",
        )
        broker.set_shard_result(
            exec_id,
            1,
            outcome="passed",
            exit_code=0,
            sandbox_id="sbx-real-egress-8",
            egress_denials=8,
        )

    broker.on_status_poll = on_status_poll
    tq = f"qaas-r2-egress-{uuid.uuid4().hex[:8]}"
    worker = Worker(
        temporal_env.client,
        task_queue=tq,
        workflows=[DeterministicRunWorkflow],
        activities=orchestration_activity_handlers(service.activities),
        max_cached_workflows=0,
    )
    await worker.__aenter__()
    try:
        service.profile_options["deterministic-unit"] = RunExecutionOptions(
            shard_count=1,
            max_concurrent_shards=1,
            notify_on_complete=False,
        )
        service.workflow_starter = TemporalClientWorkflowStarter(
            temporal_env.client, task_queue=tq, task_timeout_seconds=10.0
        )
        started = await service.start(
            StartRequest.model_validate(make_start_payload(spec_dict))
        )
        assert started.state == "accepted"
        handle = temporal_env.client.get_workflow_handle(workflow_id_for(iid, run_id))
        result = await asyncio.wait_for(handle.result(), timeout=60)
        assert result["state"] != RunState.PROPOSED.value, result
        assert result["all_passed"] is False
        durable = await store.get_run(iid, run_id)
        assert durable is not None and durable.state != RunState.PROPOSED
        assert result.get("evidence_id")
        bundle = await ev_service.get_bundle(
            instance_id=iid,
            evidence_id=result["evidence_id"],
            permissions=frozenset({"evidence:read"}),
        )
        assert bundle.status.value != "passed"
        with pytest.raises(CompletenessViolationError):
            await ev_service.assert_passing(bundle)
    finally:
        await worker.__aexit__(None, None, None)
        await provider.aclose()


# --- B4: tagged-digest broker profile image + dependencies=[] --------------


@pytest.mark.parametrize(
    ("profile_id", "expected_image"),
    [
        (
            "unit-python",
            "docker.io/library/python@sha256:"
            "ef56ae98435cc40d8a27020b0b32a9941515acd5840f0fba34858bb34dd362d1",
        ),
        (
            "private-integration",
            "docker.io/library/python@sha256:"
            "ef56ae98435cc40d8a27020b0b32a9941515acd5840f0fba34858bb34dd362d1",
        ),
        (
            "playwright",
            "mcr.microsoft.com/playwright/python@sha256:" + "1" * 64,
        ),
        ("k6", "docker.io/grafana/k6@sha256:" + "4" * 64),
    ],
)
async def test_b4_tagged_broker_profile_image_and_empty_dependencies(
    tmp_path: Path, profile_id: str, expected_image: str
) -> None:
    profile = json.loads((PROFILE_FIXTURES / f"{profile_id}.json").read_text())
    rig = await _make_bridge_rig(tmp_path, shard_limit=1)
    try:
        raw_spec = make_spec_with_profile(
            _base_spec_dict(),
            profile["signature"]["digest"],
            run_id=str(uuid.uuid4()),
            shard_limit=1,
        )
        raw_spec["execution_profile"] = {
            "profile_id": profile_id,
            "version": profile["version"],
            "sha256": profile["signature"]["digest"],
        }
        raw_spec["runner_image_digest"] = profile["image"].split("@")[1]
        raw_spec["environment"]["dependencies"] = []
        raw_spec["environment"]["egress_policy_ref"] = profile["network_policy_ref"]
        spec = RunSpec.model_validate(raw_spec)
        run, _ = await rig.orch.state.submit_intent(
            instance_id=spec.instance_id,
            intent_id=spec.intent_id,
            run_spec=spec,
            submitted_by="r2-test",
            causation_id="r2-b4",
            policy_version="1.1.0",
        )
        rig.broker.profile_id = profile_id
        rig.broker.profile_version = profile["version"]
        rig.broker.profile_digest = profile["signature"]["digest"]
        rig.broker.profile_image = profile["image"]
        rig.provider._profile_items.clear()
        rig.provider._profile_digests.clear()

        plan = await rig.recorder.ensure_plan(run, spec, attempt=1, total=1)
        assert plan.environment.image_digest == expected_image
        assert plan.environment.images[0] == expected_image
        assert plan.environment.dependencies == []
        assert all(":latest" not in img for img in plan.environment.images)
        assert all("@" in img for img in plan.environment.images)
    finally:
        await rig.provider.aclose()


async def test_b4_runner_image_is_primary_over_dependency_sidecar(
    tmp_path: Path,
) -> None:
    rig = await _make_bridge_rig(tmp_path, shard_limit=1)
    try:
        rig.broker.profile_image = REAL_UNIT_TAGGED_IMAGE
        rig.provider._profile_items.clear()
        rig.provider._profile_digests.clear()
        expected_runner = (
            "docker.io/library/python@sha256:"
            "ef56ae98435cc40d8a27020b0b32a9941515acd5840f0fba34858bb34dd362d1"
        )
        spec = rig.spec
        plan = await rig.recorder.ensure_plan(rig.run, spec, attempt=1, total=1)
        assert plan.environment.image_digest == expected_runner
        assert plan.environment.images[0] == expected_runner
        assert (
            "docker.io/library/postgres@sha256:" + "c" * 64
            in plan.environment.images[1:]
        )

        mismatched = spec.model_copy(
            update={"runner_image_digest": "sha256:" + "9" * 64}
        )
        with pytest.raises(EvidencePlanConfigError):
            rig.recorder._build_environment(
                mismatched, {"image": REAL_UNIT_TAGGED_IMAGE}
            )
    finally:
        await rig.provider.aclose()


# --- B2: finalize_run retries, bundle persistence, all_passed --------------


async def _run_temporal_workflow(
    env: WorkflowEnvironment,
    service: TemporalOrchestrationService,
    spec: dict[str, Any],
    task_queue: str,
) -> tuple[dict[str, Any], WorkflowHandle[Any, Any]]:
    worker = Worker(
        env.client,
        task_queue=task_queue,
        workflows=[DeterministicRunWorkflow],
        activities=orchestration_activity_handlers(service.activities),
        max_cached_workflows=0,
    )
    await worker.__aenter__()
    try:
        service.workflow_starter = TemporalClientWorkflowStarter(
            env.client, task_queue=task_queue, task_timeout_seconds=10.0
        )
        started = await service.start(
            StartRequest.model_validate(make_start_payload(spec))
        )
        assert started.state == "accepted"
        handle = env.client.get_workflow_handle(
            workflow_id_for(service.instance_id, spec["run_id"])
        )
        result = await asyncio.wait_for(handle.result(), timeout=60)
        return result, handle
    finally:
        await worker.__aexit__(None, None, None)


async def test_b2_temporal_retries_transient_artifact_finalize(
    temporal_env: WorkflowEnvironment, rig: OrchestrationRig
) -> None:
    run_id = str(uuid.uuid4())
    spec = rig.spec(run_id=run_id, shard_limit=1)
    rig.provider.infra_fail_remaining[SideEffectKind.ARTIFACT_FINALIZE] = 1
    tq = f"qaas-r2-fin-retry-{uuid.uuid4().hex[:8]}"
    result, handle = await _run_temporal_workflow(temporal_env, rig.service, spec, tq)
    assert result["state"] == RunState.PROPOSED.value, result
    assert result["all_passed"] is True
    history = await handle.fetch_history()
    fin_scheduled_ids = {
        e.event_id
        for e in history.events
        if e.HasField("activity_task_scheduled_event_attributes")
        and e.activity_task_scheduled_event_attributes.activity_type.name
        == "orchestration.finalize_run"
    }
    assert len(fin_scheduled_ids) == 1
    started_attempts = [
        e
        for e in history.events
        if e.HasField("activity_task_started_event_attributes")
        and e.activity_task_started_event_attributes.scheduled_event_id
        in fin_scheduled_ids
    ]
    assert len(started_attempts) == 1
    assert started_attempts[0].activity_task_started_event_attributes.attempt == 2


async def test_b2_temporal_retries_transient_evidence_finalize(
    temporal_env: WorkflowEnvironment,
    instance_config: Any,
    base_run_spec: dict[str, Any],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    iid = instance_config.instance_id
    run_id = str(uuid.uuid4())
    spec_dict = make_spec_with_profile(
        base_run_spec,
        REAL_UNIT_PROFILE_DIGEST,
        run_id=run_id,
        shard_limit=1,
    )
    broker = SyntheticStagedBroker(
        iid,
        profile_digest=REAL_UNIT_PROFILE_DIGEST,
        profile_image=REAL_UNIT_TAGGED_IMAGE,
        required_evidence=["junit_xml"],
    )
    provider = _provider_for(broker)
    store = InMemoryOrchestrationStore()
    service = TemporalOrchestrationService(
        instance_config=instance_config,
        store=store,
        provider=provider,
    )
    service.profile_options["deterministic-unit"] = RunExecutionOptions(
        shard_count=1,
        max_concurrent_shards=1,
        notify_on_complete=False,
    )
    ev_service = EvidenceService(
        InMemoryEvidenceStore(),
        LocalFilesystemBlobStore(tmp_path / "retry-blobs"),
    )
    service.set_evidence_recorder(
        EvidenceRunRecorder(service=ev_service, broker=provider, instance_id=iid)
    )

    def on_status_poll(record: dict[str, Any], _identity: dict[str, Any]) -> None:
        if record["shards"][0]["state"] == "passed":
            return
        exec_id = record["execution_id"]
        broker.add_artifact(
            exec_id,
            1,
            kind="junit_xml",
            name="junit.xml",
            content=b'<testsuite tests="1" failures="0"></testsuite>',
            media_type="application/xml",
        )
        broker.set_shard_result(
            exec_id, 1, outcome="passed", exit_code=0, sandbox_id="sbx-real-retry-1"
        )

    broker.on_status_poll = on_status_poll
    real_finalize = ev_service.finalize_run
    calls = 0

    async def _flaky_finalize(**kwargs: Any) -> Any:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("transient evidence store outage")
        return await real_finalize(**kwargs)

    monkeypatch.setattr(ev_service, "finalize_run", _flaky_finalize)
    tq = f"qaas-r2-ev-retry-{uuid.uuid4().hex[:8]}"
    try:
        result, _handle = await _run_temporal_workflow(
            temporal_env, service, spec_dict, tq
        )
        assert result["state"] == RunState.PROPOSED.value, result
        assert result["all_passed"] is True
        assert calls == 2
        uuid.UUID(result["evidence_id"])
        rec = await ev_service.store.get_bundle_for_attempt(iid, run_id, 1)
        assert rec is not None and rec.evidence_id == result["evidence_id"]
    finally:
        await provider.aclose()


async def test_b2_force_terminal_persists_nonpass_evidence_bundle(
    tmp_path: Path,
) -> None:
    rig: _BridgeRig = await _make_bridge_rig(tmp_path, shard_limit=1)
    try:
        rig.orch.set_evidence_recorder(rig.recorder)
        rid = rig.spec.run_id
        await rig.orch.activities.policy_check(rid)
        await rig.orch.activities.check_capacity(rid, 1)
        await rig.orch.activities.provision_shard(rid, 1, 1, 1)
        await rig.orch.activities.mark_executing(rid, 1)

        forced = await rig.orch.activities.finalize_run(rid, 1, True)
        assert forced["state"] in {
            RunState.REJECTED.value,
            RunState.FAILED.value,
        }
        assert forced["all_passed"] is False
        assert forced.get("evidence_id"), forced
        uuid.UUID(forced["evidence_id"])
        assert forced.get("bundle_sha256")
        bundle = await rig.evidence.get_bundle(
            instance_id=rig.spec.instance_id,
            evidence_id=forced["evidence_id"],
            permissions=frozenset({"evidence:read"}),
        )
        assert bundle.bundle_sha256 == forced["bundle_sha256"]
        assert bundle.status.value != "passed"
        with pytest.raises(CompletenessViolationError):
            await rig.evidence.assert_passing(bundle)
    finally:
        await rig.provider.aclose()


async def test_b2_recorder_disabled_rejected_never_reports_all_passed(
    rig: OrchestrationRig,
) -> None:
    service = rig.service
    run_id = str(uuid.uuid4())
    spec = rig.spec(run_id=run_id, shard_limit=1)
    await service.start(StartRequest.model_validate(make_start_payload(spec)))
    await service.activities.policy_check(run_id)
    await service.activities.check_capacity(run_id, 1)
    prov = await service.activities.provision_shard(run_id, 1, 1, 1)
    await service.activities.mark_executing(run_id, 1)
    await service.activities.execute_shard(run_id, 1, prov["shard_id"])

    async def _denied_finalize(**_kwargs: Any) -> EffectOutcome:
        return failed_outcome(
            ErrorClass.SECURITY_SIGNAL,
            "finalize_denied",
            "manifest finalization denied",
            retryable=False,
        )

    rig.provider.finalize_artifacts = _denied_finalize  # type: ignore[method-assign]
    result = await service.activities.finalize_run(run_id, 1)
    assert result["state"] == RunState.REJECTED.value
    assert result["all_passed"] is False


# --- N1: staged artifact path/input strictness -----------------------------


@pytest.mark.parametrize(
    "bad_path",
    [
        "/v1/executions/exec_abc/artifacts/" + "a" * 64 + "\n",
        "/v1/executions/exec_abc/artifacts/" + "a" * 64 + "\r\n",
        "/v1/executions/exec_abc/artifacts/" + "a" * 64 + "\x00",
        "/v1/executions/./artifacts/" + "a" * 64,
        "/v1/executions/%2e%2e/artifacts/" + "a" * 64,
        "/v1/executions/%252e%252e/artifacts/" + "a" * 64,
        "/v1/executions/..%2f..%2fadmin/artifacts/" + "a" * 64,
        "/v1/executions/exec%20abc/artifacts/" + "a" * 64,
        "/v1/executions/exec_abc/artifacts/" + "a" * 64 + " ",
        "/v1/executions/" + "x" * 2_000_000 + "/artifacts/" + "a" * 64,
        f"/v1/executions/{CANARY_TOKEN}/artifacts/" + "a" * 64,
    ],
)
async def test_n1_fetch_staged_artifact_strict_path_rejection(bad_path: str) -> None:
    requests: list[httpx.Request] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, content=b"data")

    provider = HttpBrokerEffectProvider(
        BrokerProviderConfig(
            base_url="http://broker.internal:8080",
            instance_id="11111111-1111-4111-8111-111111111111",
        ),
        client=httpx.AsyncClient(transport=httpx.MockTransport(_handler)),
        env={"BROKER_SERVICE_TOKEN": CANARY_TOKEN},
    )
    try:
        with pytest.raises(BrokerProviderError) as exc_info:
            await provider.fetch_staged_artifact(
                bad_path,
                expected_size_bytes=4,
                staged_sha256=f"sha256:{'a' * 64}",
            )
        assert CANARY_TOKEN not in str(exc_info.value)
        assert requests == []
    finally:
        await provider.aclose()


@pytest.mark.parametrize(
    ("kwargs", "expected_code"),
    [
        ({"staged_sha256": None}, "invalid_staged_digest"),
        ({"staged_sha256": 123}, "invalid_staged_digest"),
        ({"timeout_seconds": float("nan")}, "invalid_download_timeout"),
        ({"timeout_seconds": float("inf")}, "invalid_download_timeout"),
        ({"timeout_seconds": 0}, "invalid_download_timeout"),
    ],
)
async def test_n1_fetch_staged_artifact_typed_input_errors(
    kwargs: dict[str, Any], expected_code: str
) -> None:
    requests: list[httpx.Request] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, content=b"data")

    provider = HttpBrokerEffectProvider(
        BrokerProviderConfig(
            base_url="http://broker.internal:8080",
            instance_id="11111111-1111-4111-8111-111111111111",
        ),
        client=httpx.AsyncClient(transport=httpx.MockTransport(_handler)),
        env={"BROKER_SERVICE_TOKEN": CANARY_TOKEN},
    )
    params: dict[str, Any] = {
        "expected_size_bytes": 4,
        "staged_sha256": f"sha256:{'a' * 64}",
        **kwargs,
    }
    try:
        with pytest.raises(BrokerProviderError) as exc_info:
            await provider.fetch_staged_artifact(
                "/v1/executions/exec_abc/artifacts/" + "a" * 64,
                **params,
            )
        assert exc_info.value.code == expected_code
        assert exc_info.value.retryable is False
        assert requests == []
    finally:
        await provider.aclose()


# --- N3: finalize_artifacts shard-set integrity ----------------------------


async def test_n3_finalize_artifacts_detects_duplicate_and_missing_shards() -> None:
    iid = "11111111-1111-4111-8111-111111111111"
    raw_spec = make_spec_with_profile(
        _base_spec_dict(),
        REAL_UNIT_PROFILE_DIGEST,
        run_id=str(uuid.uuid4()),
        shard_limit=3,
    )
    broker = SyntheticStagedBroker(
        iid,
        profile_digest=REAL_UNIT_PROFILE_DIGEST,
        profile_image=REAL_UNIT_TAGGED_IMAGE,
    )
    provider = _provider_for(broker)
    try:
        id1 = _identity(raw_spec, ordinal=1, total=3)
        prov = await provider.provision_sandbox(
            identity=id1, run_spec=raw_spec, shard_id=id1.shard_id or ""
        )
        exec_id = str(prov.provider_handle)
        for ordinal in (1, 2, 3):
            broker.set_shard_result(
                exec_id,
                ordinal,
                outcome="passed",
                exit_code=0,
                sandbox_id=f"sbx-{ordinal}",
            )
        shards = broker.executions[exec_id]["shards"]
        broker.executions[exec_id]["shards"] = [shards[2], shards[2], shards[1]]
        broker.executions[exec_id]["complete"] = True
        fin = await provider.finalize_artifacts(
            identity=IdempotencyIdentity(
                instance_id=iid,
                run_id=raw_spec["run_id"],
                attempt=1,
                idempotency_key=f"{raw_spec['idempotency_key']}:finalize:1",
                request_sha256=run_spec_sha256(raw_spec),
            ),
            shards=[{"shard_id": "s1"}, {"shard_id": "s2"}, {"shard_id": "s3"}],
        )
        assert fin.state == "succeeded"
        assert fin.result["complete"] is False
        assert "broker_shard_set_mismatch" in fin.result["missing_required"]
    finally:
        await provider.aclose()


# --- N5 / N6 / N7 / N10 -----------------------------------------------------


def test_n10_workflow_input_uses_configured_provider_execution_timeout(
    instance_config: Any, base_run_spec: dict[str, Any]
) -> None:
    from qaas.contracts.models import InstanceConfig

    broker = SyntheticStagedBroker(
        instance_config.instance_id,
        profile_digest=REAL_UNIT_PROFILE_DIGEST,
        profile_image=REAL_UNIT_TAGGED_IMAGE,
    )
    provider = _provider_for(broker, execution_timeout_seconds=3600.0)
    starter = LocalWorkflowStarter()
    service = TemporalOrchestrationService(
        instance_config=InstanceConfig.model_validate(instance_config.model_dump()),
        store=InMemoryOrchestrationStore(),
        provider=provider,
        workflow_starter=starter,
    )
    raw_spec = make_spec_with_profile(
        base_run_spec,
        REAL_UNIT_PROFILE_DIGEST,
        run_id=str(uuid.uuid4()),
        shard_limit=1,
    )
    asyncio.run(
        service.start(StartRequest.model_validate(make_start_payload(raw_spec)))
    )
    inp = next(iter(starter.started.values()))
    assert inp.execution_timeout_seconds == 3600
    assert max(2100, inp.execution_timeout_seconds + 300) >= 3900


async def test_n5_halted_run_ids_cleaned_up_after_terminal_finalize(
    rig: OrchestrationRig,
) -> None:
    service = rig.service
    run_id = str(uuid.uuid4())
    spec = rig.spec(run_id=run_id, shard_limit=1)
    await service.start(StartRequest.model_validate(make_start_payload(spec)))
    await service.activities.policy_check(run_id)
    await service.activities.check_capacity(run_id, 1)
    prov = await service.activities.provision_shard(run_id, 1, 1, 1)
    await service.activities.mark_executing(run_id, 1)
    await service.activities.execute_shard(run_id, 1, prov["shard_id"])
    await service.activities.cancel_run_work(run_id, "test_halt", 0)
    assert run_id in service.activities._deps.halted_run_ids
    await service.activities.finalize_run(run_id, 1)
    assert run_id not in service.activities._deps.halted_run_ids


async def test_n6_force_terminal_from_requested_not_tagged_security_signal(
    rig: OrchestrationRig,
) -> None:
    service = rig.service
    run_id = str(uuid.uuid4())
    spec = rig.spec(run_id=run_id, shard_limit=1)
    await service.start(StartRequest.model_validate(make_start_payload(spec)))
    result = await service.activities.finalize_run(run_id, 1, True)
    assert result["state"] == RunState.REJECTED.value
    transitions = await rig.store.list_transitions(service.instance_id, run_id)
    assert transitions
    assert transitions[-1].to_state == RunState.REJECTED
    assert transitions[-1].actor == "policy_service"
    assert transitions[-1].guard == "policy_denied_or_invalid"


async def test_n7_evidence_runtime_aclose_is_idempotent(
    instance_config: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sqlalchemy.engine import make_url
    from sqlalchemy.ext.asyncio import AsyncEngine

    from qaas.orchestration.db import build_async_engine

    engine = build_async_engine(make_url("sqlite+aiosqlite:///:memory:"))
    dispose_calls = 0
    original_dispose = AsyncEngine.dispose

    async def _counting_dispose(self: AsyncEngine) -> None:
        nonlocal dispose_calls
        dispose_calls += 1
        await original_dispose(self)

    monkeypatch.setattr(AsyncEngine, "dispose", _counting_dispose)
    rt = EvidenceRuntime(
        service=None,  # type: ignore[arg-type]
        recorder=None,  # type: ignore[arg-type]
        instance_id=instance_config.instance_id,
        export_root=None,
        engine=engine,
        owns_engine=True,
    )
    await rt.aclose()
    await rt.aclose()
    assert dispose_calls == 1
