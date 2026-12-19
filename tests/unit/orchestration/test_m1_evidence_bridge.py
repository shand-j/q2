"""M1 evidence runtime factory and EvidenceRunRecorder tests (offline)."""

from __future__ import annotations

import hashlib
import json
import re
import socket
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy import event
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import (
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import StaticPool

from qaas.api.config import load_runtime_settings
from qaas.contracts.canonical import run_spec_sha256
from qaas.contracts.common import (
    IDENTIFIER_PATTERN,
    DataClassification,
    RunStatus,
    ShardStatus,
)
from qaas.contracts.models import InstanceConfig, RunSpec
from qaas.contracts.validation import validate_contract
from qaas.deployment.errors import ConfigValidationError
from qaas.evidence.errors import CompletenessViolationError
from qaas.evidence.models import ArtifactStatus, EvidenceBase
from qaas.evidence.registry import bundle_to_wire
from qaas.evidence.safety import SafetyPolicy
from qaas.evidence.service import EvidenceService
from qaas.evidence.specs import ShardExecutionResult
from qaas.evidence.storage import LocalFilesystemBlobStore, S3BlobStore
from qaas.evidence.store import (
    EvidenceStore,
    InMemoryEvidenceStore,
    SqlAlchemyEvidenceStore,
)
from qaas.orchestration.broker_provider import HttpBrokerEffectProvider
from qaas.orchestration.db import InMemoryOrchestrationStore
from qaas.orchestration.evidence_bridge import (
    EVIDENCE_MODE_ENV,
    REQUIRED_ARTIFACT_MEDIA_TYPES,
    EvidencePlanConfigError,
    EvidenceRunRecorder,
    build_evidence_runtime,
)
from qaas.orchestration.service import TemporalOrchestrationService
from qaas.orchestration.sharding import shard_identity_parts

from ._m1_evidence_fake import (
    SYNTHETIC_BROKER_TOKEN,
    SyntheticStagedBroker,
    make_spec_with_profile,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
PROFILE_IMAGE = (
    "python:3.11-slim-bookworm@sha256:"
    "ef56ae98435cc40d8a27020b0b32a9941515acd5840f0fba34858bb34dd362d1"
)
PEM_SECRET_TEXT = (
    b"-----BEGIN PRIVATE KEY-----\nABCDEF0123456789ABCDEF\n-----END PRIVATE KEY-----\n"
)


def _instance_dict() -> dict[str, Any]:
    return json.loads(
        (REPO_ROOT / "tests/fixtures/contracts/valid/instance-config.json").read_text(
            encoding="utf-8"
        )
    )


def _base_spec_dict() -> dict[str, Any]:
    return json.loads(
        (REPO_ROOT / "tests/fixtures/contracts/valid/run-spec.json").read_text(
            encoding="utf-8"
        )
    )


def _env_with_config(
    tmp_path: Path, extra: dict[str, str] | None = None
) -> dict[str, str]:
    env = {
        "QAAS_ENV": "test",
        "QAAS_INSTANCE_ID": _instance_dict()["instance_id"],
        "QAAS_INSTANCE_CONFIG_JSON": json.dumps(_instance_dict()),
        "QAAS_DATABASE_URL": f"sqlite+aiosqlite:///{tmp_path / 'app.sqlite'}",
        "QAAS_INVENTORY_HMAC_KEY": "ab" * 32,
        "AGENT_AUTHORING": "false",
        "EVENT_ACTIVATION": "false",
        "INGESTION": "false",
        "INFERENCE_ENABLED": "false",
        "QAAS_INFERENCE_FALLBACK_POLICY": "fail_closed",
        "QAAS_DETERMINISTIC_EXECUTION": "true",
    }
    if extra:
        env.update(extra)
    return env


def _fake_s3_env() -> dict[str, str]:
    return {
        "RAILWAY_BUCKET_NAME": "synthetic-qaas-artifacts",
        "RAILWAY_BUCKET_ENDPOINT": "https://bucket.storage.example.test",
        "RAILWAY_BUCKET_REGION": "auto",
        "RAILWAY_BUCKET_ACCESS_KEY_ID": "synthetic-access-key-id",
        "RAILWAY_BUCKET_SECRET_ACCESS_KEY": "synthetic-secret-key-value",
    }


@asynccontextmanager
async def _sql_evidence_store() -> AsyncIterator[EvidenceStore]:
    engine = create_async_engine(
        "sqlite+aiosqlite:///:memory:",
        poolclass=StaticPool,
        connect_args={"check_same_thread": False},
    )

    @event.listens_for(engine.sync_engine, "connect")
    def _attach(dbapi_conn: Any, _record: Any) -> None:
        cur = dbapi_conn.cursor()
        cur.execute("ATTACH DATABASE ':memory:' AS evidence")
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    try:
        async with engine.begin() as conn:
            await conn.run_sync(EvidenceBase.metadata.create_all)
        yield SqlAlchemyEvidenceStore(
            async_sessionmaker(engine, expire_on_commit=False)
        )
    finally:
        await engine.dispose()


def test_load_runtime_settings_evidence_mode_and_s3_validation(
    tmp_path: Path,
) -> None:
    assert load_runtime_settings(_env_with_config(tmp_path)).evidence_mode == (
        "disabled"
    )
    assert (
        load_runtime_settings(
            _env_with_config(tmp_path, {EVIDENCE_MODE_ENV: "   "})
        ).evidence_mode
        == "disabled"
    )
    assert (
        load_runtime_settings(
            _env_with_config(tmp_path, {EVIDENCE_MODE_ENV: "DISABLED"})
        ).evidence_mode
        == "disabled"
    )
    req_settings = load_runtime_settings(
        _env_with_config(
            tmp_path,
            {EVIDENCE_MODE_ENV: "  ReQuIrEd  ", **_fake_s3_env()},
        )
    )
    assert req_settings.evidence_mode == "required"

    with pytest.raises(ConfigValidationError):
        load_runtime_settings(_env_with_config(tmp_path, {EVIDENCE_MODE_ENV: "bogus"}))

    # Missing individual required S3 fields fails closed with ConfigValidationError.
    for key in (
        "RAILWAY_BUCKET_NAME",
        "RAILWAY_BUCKET_ENDPOINT",
        "RAILWAY_BUCKET_ACCESS_KEY_ID",
        "RAILWAY_BUCKET_SECRET_ACCESS_KEY",
    ):
        s3 = _fake_s3_env()
        s3.pop(key)
        with pytest.raises(ConfigValidationError):
            load_runtime_settings(
                _env_with_config(tmp_path, {EVIDENCE_MODE_ENV: "required", **s3})
            )

    with pytest.raises(ConfigValidationError):
        load_runtime_settings(
            _env_with_config(
                tmp_path,
                {
                    EVIDENCE_MODE_ENV: "required",
                    **_fake_s3_env(),
                    "RAILWAY_BUCKET_ENDPOINT": "http://169.254.169.254",
                },
            )
        )


async def test_build_evidence_runtime_zero_socket_calls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _forbid_network(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("network socket forbidden during runtime construction")

    monkeypatch.setattr(socket.socket, "connect", _forbid_network)
    monkeypatch.setattr(socket.socket, "connect_ex", _forbid_network)
    monkeypatch.setattr(socket, "create_connection", _forbid_network)

    export_dir = tmp_path / "nested" / "export-root"
    env = {
        "QAAS_EVIDENCE_MODE": "required",
        "QAAS_EXPORT_ROOT": str(export_dir),
        **_fake_s3_env(),
    }
    runtime = build_evidence_runtime(
        instance_id=_instance_dict()["instance_id"],
        database_url=make_url(
            "postgresql+asyncpg://qaas:synthetic-pw@127.0.0.1:5432/qaas_app"
        ),
        env=env,
    )
    try:
        assert isinstance(runtime.service.blobs, S3BlobStore)
        assert isinstance(runtime.service.store, SqlAlchemyEvidenceStore)
        assert runtime.owns_engine is True
        assert runtime.export_root == export_dir
        assert export_dir.is_dir()
        assert runtime.recorder is not None
    finally:
        await runtime.aclose()

    # Unset export root stays None (HTTP export/restore fail closed 403).
    runtime_no_root = build_evidence_runtime(
        instance_id=_instance_dict()["instance_id"],
        database_url=make_url(
            "postgresql+asyncpg://qaas:synthetic-pw@127.0.0.1:5432/qaas_app"
        ),
        env={"QAAS_EVIDENCE_MODE": "required", **_fake_s3_env()},
    )
    try:
        assert runtime_no_root.export_root is None
    finally:
        await runtime_no_root.aclose()

    with pytest.raises(ConfigValidationError):
        build_evidence_runtime(
            instance_id=_instance_dict()["instance_id"],
            database_url=make_url(
                "postgresql+asyncpg://qaas:pw@127.0.0.1:5432/qaas_app"
            ),
            env={
                "QAAS_EVIDENCE_MODE": "required",
                "QAAS_INSTANCE_ID": str(uuid.uuid4()),
                **_fake_s3_env(),
            },
        )


class _BridgeRig:
    def __init__(
        self,
        *,
        run: Any,
        spec: RunSpec,
        spec_dict: dict[str, Any],
        orch: TemporalOrchestrationService,
        provider: HttpBrokerEffectProvider,
        broker: SyntheticStagedBroker,
        evidence: EvidenceService,
        recorder: EvidenceRunRecorder,
    ) -> None:
        self.run = run
        self.spec = spec
        self.spec_dict = spec_dict
        self.orch = orch
        self.provider = provider
        self.broker = broker
        self.evidence = evidence
        self.recorder = recorder


async def _make_bridge_rig(
    tmp_path: Path,
    *,
    store: EvidenceStore | None = None,
    required_kinds: list[str] | None = None,
    include_profile_sha: bool = True,
    shard_limit: int = 2,
    safety_policy: SafetyPolicy | None = None,
) -> _BridgeRig:
    iid = _instance_dict()["instance_id"]
    raw_spec = make_spec_with_profile(
        _base_spec_dict(),
        "sha256:" + "7" * 64,
        run_id=str(uuid.uuid4()),
        shard_limit=shard_limit,
        include_profile_sha=include_profile_sha,
    )
    spec_model = RunSpec.model_validate(raw_spec)
    resolved_digest = spec_model.execution_profile.sha256 or ("sha256:" + "7" * 64)
    broker = SyntheticStagedBroker(
        iid,
        profile_digest=resolved_digest,
        profile_image=PROFILE_IMAGE,
        required_evidence=(
            list(required_kinds)
            if required_kinds is not None
            else ["junit_xml", "result_json"]
        ),
    )
    provider = HttpBrokerEffectProvider(
        config=_broker_config(iid),
        client=httpx.AsyncClient(transport=broker.transport()),
        env={"BROKER_SERVICE_TOKEN": SYNTHETIC_BROKER_TOKEN},
    )
    provider.register_shard_plan(
        run_id=spec_model.run_id, attempt=1, shard_count=shard_limit
    )

    instance_config = InstanceConfig.model_validate(_instance_dict())
    orch = TemporalOrchestrationService(
        instance_config=instance_config,
        store=InMemoryOrchestrationStore(),
        provider=provider,
    )
    run, _sub = await orch.state.submit_intent(
        instance_id=iid,
        intent_id=spec_model.intent_id,
        run_spec=spec_model,
        submitted_by="unit-test",
        causation_id="unit-cause",
        policy_version="1.1.0",
    )
    ev_store = store or InMemoryEvidenceStore()
    evidence = EvidenceService(
        ev_store,
        LocalFilesystemBlobStore(tmp_path / f"blobs-{uuid.uuid4().hex[:8]}"),
        safety_policy=safety_policy,
    )
    recorder = EvidenceRunRecorder(
        service=evidence,
        broker=provider,
        instance_id=iid,
    )
    return _BridgeRig(
        run=run,
        spec=spec_model,
        spec_dict=raw_spec,
        orch=orch,
        provider=provider,
        broker=broker,
        evidence=evidence,
        recorder=recorder,
    )


def _broker_config(iid: str) -> Any:
    from qaas.orchestration.broker_provider import BrokerProviderConfig

    return BrokerProviderConfig(
        base_url="http://broker.internal:8080",
        instance_id=iid,
        poll_interval_seconds=0.005,
        execution_timeout_seconds=5.0,
        teardown_confirm_timeout_seconds=0.2,
    )


def _seed_shard_on_broker(
    rig: _BridgeRig,
    *,
    ordinal: int,
    shard_id: str,
    sandbox_vm_id: str,
    exit_code: int = 0,
    outcome: str = "passed",
    classification: str | None = None,
    egress_denials: int = 0,
    include_download_path: bool = True,
    corrupt_staged: bool = False,
    with_secret: bool = False,
    truncated_required: bool = False,
) -> str:
    # Find or create execution on broker for this run/attempt.
    exec_ids = [
        eid
        for eid, rec in rig.broker.executions.items()
        if rec["run_id"] == rig.spec.run_id and rec["attempt"] == 1
    ]
    if exec_ids:
        exec_id = exec_ids[0]
    else:
        exec_id = f"exec_{uuid.uuid4()}"
        from qaas.contracts.canonical import compute_shard_key
        from qaas.orchestration.sharding import compute_suite_digest

        total = rig.spec.resources.resolved_shard_limit
        resolved = rig.spec.execution_profile.sha256 or rig.broker.profile_digest
        suite_digest = compute_suite_digest(rig.spec, resolved)
        now = "2026-12-19T00:00:00Z"
        rig.broker.executions[exec_id] = {
            "execution_id": exec_id,
            "instance_id": rig.spec.instance_id,
            "run_id": rig.spec.run_id,
            "intent_id": rig.spec.intent_id,
            "idempotency_key": rig.spec.idempotency_key,
            "run_spec_sha256": run_spec_sha256(rig.spec),
            "attempt": 1,
            "previous_execution_id": None,
            "source_key": "synthetic",
            "source_revision": rig.spec.source.revision,
            "dependencies": [],
            "workload": "unit",
            "profile_id": rig.spec.execution_profile.profile_id,
            "profile_version": rig.spec.execution_profile.version,
            "profile_digest": resolved,
            "state": "running",
            "outcome": None,
            "complete": False,
            "missing_required": [],
            "cancellation_requested": False,
            "cancellation_reason": None,
            "created_at": now,
            "updated_at": now,
            "shards": [
                {
                    "shard_key": compute_shard_key(
                        rig.spec.run_id, resolved, suite_digest, o, total
                    ),
                    "ordinal": o,
                    "total": total,
                    "suite_digest": suite_digest,
                    "current_attempt": 1,
                    "state": "queued",
                    "outcome": None,
                    "parameters": {},
                    "attempts": [
                        {
                            "attempt": 1,
                            "shard_key": compute_shard_key(
                                rig.spec.run_id, resolved, suite_digest, o, total
                            ),
                            "idempotency_key": "idem:" + "0" * 64,
                            "state": "queued",
                            "outcome": None,
                            "classification": None,
                            "sandbox_id": None,
                            "exit_code": None,
                            "timed_out": False,
                            "truncated": False,
                            "artifacts": [],
                            "missing_evidence": [],
                            "egress_denials": 0,
                            "provenance": None,
                            "started_at": now,
                            "ended_at": None,
                        }
                    ],
                }
                for o in range(1, total + 1)
            ],
        }
    # Bind provider's internal execution mapping so handle lookups work.
    rig.provider._executions[(rig.spec.instance_id, rig.spec.run_id, 1)] = exec_id

    kinds = rig.broker.required_evidence
    for kind in kinds:
        if kind == "junit_xml":
            content = b'<testsuite name="s" tests="1" failures="0"></testsuite>'
            media = "application/xml"
            fname = "junit.xml"
        else:
            content = json.dumps({"kind": kind, "passed": 1}).encode()
            media = "application/json"
            fname = f"{kind}.json"
        if with_secret and kind == kinds[0]:
            content = PEM_SECRET_TEXT
            media = "text/plain"
            fname = "stdout.log"
        staged = content[:-4] if (truncated_required and kind == kinds[0]) else None
        rig.broker.add_artifact(
            exec_id,
            ordinal,
            kind=kind,
            name=fname,
            content=content,
            media_type=media,
            staged_bytes=staged,
            truncated=staged is not None,
            include_download_path=include_download_path,
        )
        if corrupt_staged and kind == kinds[0]:
            entry = rig.broker.executions[exec_id]["shards"][ordinal - 1]["attempts"][
                -1
            ]["artifacts"][-1]
            bare = entry["sha256"].removeprefix("sha256:")
            rig.broker.staged_blobs[(exec_id, bare)] = b"tampered-staged-bytes!"

    rig.broker.set_shard_result(
        exec_id,
        ordinal,
        outcome=outcome,
        classification=classification,
        exit_code=exit_code,
        sandbox_id=sandbox_vm_id,
        egress_denials=egress_denials,
        missing_evidence=[],
    )
    del shard_id
    return exec_id


async def _assert_plan_matches_shard_identity(
    rig: _BridgeRig, plan: Any, total: int
) -> None:
    profile_digest = rig.spec.execution_profile.sha256 or rig.broker.profile_digest
    assert (
        plan.run_spec_sha256 == run_spec_sha256(plan.run_spec) == rig.run.input_digest
    )
    assert len(plan.shards) == total
    for idx, req in enumerate(plan.shards, start=1):
        _sk, _ik, expected_id = shard_identity_parts(
            rig.spec,
            attempt=plan.attempt,
            ordinal=idx,
            total=total,
            resolved_profile_digest=profile_digest,
        )
        assert req.ordinal == idx
        assert req.shard_id == expected_id
        for req_art in req.required_artifacts:
            assert req_art.media_types == REQUIRED_ARTIFACT_MEDIA_TYPES
            assert req_art.min_count == 1
            assert req_art.max_size_bytes <= 64 * 1024 * 1024
            assert req_art.required is True


@pytest.mark.parametrize("include_profile_sha", [True, False])
async def test_ensure_plan_matches_provision_shard_ids(
    tmp_path: Path, include_profile_sha: bool
) -> None:
    rig = await _make_bridge_rig(
        tmp_path, include_profile_sha=include_profile_sha, shard_limit=3
    )
    try:
        rig.orch.set_evidence_recorder(rig.recorder)
        provisioned = []
        for ordinal in range(1, 4):
            row = await rig.orch.activities.provision_shard(
                rig.spec.run_id, 1, ordinal, 3
            )
            provisioned.append(row)
        plan = await rig.evidence.store.get_plan(
            rig.spec.instance_id, rig.spec.run_id, 1
        )
        assert plan is not None
        await _assert_plan_matches_shard_identity(rig, plan, 3)
        assert [r["shard_id"] for r in provisioned] == [s.shard_id for s in plan.shards]
        # ShardState.sandbox_vm_id keeps backward-compatible exec_ handle.
        assert all(str(r["sandbox_vm_id"]).startswith("exec_") for r in provisioned)
        # Idempotent ensure_plan with explicit shard_ids passes.
        again = await rig.recorder.ensure_plan(
            rig.run,
            rig.spec,
            attempt=1,
            total=3,
            shard_ids=[r["shard_id"] for r in provisioned],
        )
        assert again.run_spec_sha256 == plan.run_spec_sha256
    finally:
        await rig.provider.aclose()


async def test_ensure_plan_fail_closed_on_digest_or_required_evidence(
    tmp_path: Path,
) -> None:
    rig = await _make_bridge_rig(tmp_path)
    try:
        bad_run = rig.run.model_copy(update={"input_digest": "sha256:" + "0" * 64})
        with pytest.raises(EvidencePlanConfigError):
            await rig.recorder.ensure_plan(bad_run, rig.spec, attempt=1, total=2)
        assert (
            await rig.evidence.store.get_plan(rig.spec.instance_id, rig.spec.run_id, 1)
            is None
        )

        for bad_kinds in ([], None):
            rig.broker.required_evidence = bad_kinds  # type: ignore[assignment]
            # Fresh attempt/plan key so prior cache doesn't mask: use new run_id spec.
            new_spec_dict = make_spec_with_profile(
                _base_spec_dict(),
                "sha256:" + "7" * 64,
                run_id=str(uuid.uuid4()),
                shard_limit=2,
            )
            new_spec = RunSpec.model_validate(new_spec_dict)
            run2, _ = await rig.orch.state.submit_intent(
                instance_id=rig.spec.instance_id,
                intent_id=new_spec.intent_id,
                run_spec=new_spec,
                submitted_by="unit-test",
                causation_id="unit-cause-2",
                policy_version="1.1.0",
            )
            with pytest.raises(EvidencePlanConfigError) as exc_info:
                await rig.recorder.ensure_plan(run2, new_spec, attempt=1, total=2)
            assert exc_info.value.code == "required_evidence_missing"
            assert exc_info.value.retryable is False
    finally:
        await rig.provider.aclose()


@pytest.mark.parametrize("backend", ["memory", "sql"])
async def test_record_shard_and_finalize_pass_end_to_end(
    tmp_path: Path, backend: str
) -> None:
    store_ctx = _sql_evidence_store() if backend == "sql" else None
    store = await store_ctx.__aenter__() if store_ctx else InMemoryEvidenceStore()
    rig = await _make_bridge_rig(tmp_path, store=store, shard_limit=2)
    try:
        plan = await rig.recorder.ensure_plan(rig.run, rig.spec, attempt=1, total=2)
        await _assert_plan_matches_shard_identity(rig, plan, 2)

        summaries = []
        exec_id = ""
        for idx, req in enumerate(plan.shards, start=1):
            exec_id = _seed_shard_on_broker(
                rig,
                ordinal=idx,
                shard_id=req.shard_id,
                sandbox_vm_id=f"sbx-railway-vm-{idx:03d}",
            )
            # Also add a non-required log artifact on shard 1.
            if idx == 1:
                rig.broker.add_artifact(
                    exec_id,
                    idx,
                    kind="stdout_log",
                    name="stdout.log",
                    content=b"all tests passed\n",
                    media_type="text/plain",
                )
            # Add a truncated artifact to test staged_sha256 prefix usage.
            prefix_content = b"<full-junit-output-very-long>"
            rig.broker.add_artifact(
                exec_id,
                idx,
                kind="extra_trace",
                name="trace.txt",
                content=prefix_content,
                staged_bytes=prefix_content[:10],
                media_type="text/plain",
                truncated=True,
            )
            summary = await rig.recorder.record_shard(
                run=rig.run,
                spec=rig.spec,
                attempt=1,
                shard_id=req.shard_id,
                ordinal=req.ordinal,
                total=2,
                execution_id=exec_id,
            )
            summaries.append(summary)
        assert all(s["complete"] is True for s in summaries), summaries

        # Verify stored artifacts and metadata semantics.
        stored = await store.list_artifacts(
            rig.spec.instance_id, run_id=rig.spec.run_id, attempt=1
        )
        assert stored
        assert all(a.status == ArtifactStatus.VERIFIED for a in stored)
        assert all(
            a.sandbox_vm_id == "sbx-railway-vm-001"
            or a.sandbox_vm_id == "sbx-railway-vm-002"
            for a in stored
        )
        assert all(
            a.sandbox_vm_id and not a.sandbox_vm_id.startswith("exec_") for a in stored
        )
        assert all(a.runner_identity == "uid:10001" for a in stored)
        assert all(a.classification == DataClassification.INTERNAL for a in stored)
        for a in stored:
            assert re.match(IDENTIFIER_PATTERN, a.artifact_id)

        # Truncated non-required artifact uploaded staged prefix with staged_sha256.
        trace_arts = [a for a in stored if a.artifact_type == "extra_trace"]
        assert trace_arts
        assert all(a.size_bytes == 10 for a in trace_arts)
        expected_prefix_digest = (
            "sha256:" + hashlib.sha256(prefix_content[:10]).hexdigest()
        )
        assert trace_arts[0].digest == expected_prefix_digest

        results = await store.list_shard_results(
            rig.spec.instance_id, rig.spec.run_id, 1
        )
        assert len(results) == 2
        assert all(r.terminal_classification == ShardStatus.PASSED for r in results)
        assert all(r.exit_code == 0 for r in results)
        assert {r.sandbox_vm_id for r in results} == {
            "sbx-railway-vm-001",
            "sbx-railway-vm-002",
        }

        # Retries converge without new artifacts or new shard results.
        again = await rig.recorder.record_shard(
            run=rig.run,
            spec=rig.spec,
            attempt=1,
            shard_id=plan.shards[0].shard_id,
            ordinal=1,
            total=2,
            execution_id=exec_id,
        )
        assert again["already_recorded"] is True
        assert len(
            await store.list_artifacts(
                rig.spec.instance_id, run_id=rig.spec.run_id, attempt=1
            )
        ) == len(stored)

        fin = await rig.recorder.finalize(
            run=rig.run,
            spec=rig.spec,
            attempt=1,
            total=2,
            local_shards=[],
            local_all_passed=True,
            execution_ids={plan.shards[0].shard_id: exec_id},
            fallback_execution_id=exec_id,
        )
        assert fin["all_passed"] is True
        assert fin["bundle_status"] == "passed"
        assert fin["complete"] is True
        uuid.UUID(fin["evidence_id"])
        assert not str(fin["evidence_id"]).startswith("manifest")
        assert re.match(r"^sha256:[0-9a-f]{64}$", fin["bundle_sha256"])

        bundle = await rig.evidence.get_bundle(
            instance_id=rig.spec.instance_id,
            evidence_id=fin["evidence_id"],
            permissions=frozenset({"evidence:read"}),
        )
        await rig.evidence.assert_passing(bundle)
        validation = validate_contract("EvidenceBundle", bundle_to_wire(bundle))
        assert validation.valid, validation.errors

        # Idempotent re-finalize returns identical bundle & id.
        fin2 = await rig.recorder.finalize(
            run=rig.run,
            spec=rig.spec,
            attempt=1,
            total=2,
            local_shards=[],
            local_all_passed=True,
            fallback_execution_id=exec_id,
        )
        assert fin2["evidence_id"] == fin["evidence_id"]
        assert fin2["bundle_sha256"] == fin["bundle_sha256"]
    finally:
        if store_ctx:
            await store_ctx.__aexit__(None, None, None)
        await rig.provider.aclose()


async def test_finalize_fills_unrecorded_planned_shards_non_pass(
    tmp_path: Path,
) -> None:
    rig = await _make_bridge_rig(tmp_path, shard_limit=3)
    try:
        plan = await rig.recorder.ensure_plan(rig.run, rig.spec, attempt=1, total=3)
        # Shard 1 recorded pass via recorder; shards 2 & 3 never provisioned.
        exec_id = _seed_shard_on_broker(
            rig,
            ordinal=1,
            shard_id=plan.shards[0].shard_id,
            sandbox_vm_id="sbx-real-only-one",
        )
        one = await rig.recorder.record_shard(
            run=rig.run,
            spec=rig.spec,
            attempt=1,
            shard_id=plan.shards[0].shard_id,
            execution_id=exec_id,
        )
        assert one["complete"] is True

        fin = await rig.recorder.finalize(
            run=rig.run,
            spec=rig.spec,
            attempt=1,
            total=3,
            local_shards=[
                {
                    "shard_id": plan.shards[0].shard_id,
                    "ordinal": 1,
                    "classification": "passed",
                    "cleanup_stats": {"exit_code": 0, "verified_pass": 1},
                }
            ],
            local_all_passed=False,
            fallback_execution_id=exec_id,
        )
        assert fin["all_passed"] is False
        assert fin["bundle_status"] != RunStatus.PASSED.value
        bundle = await rig.evidence.get_bundle(
            instance_id=rig.spec.instance_id,
            evidence_id=fin["evidence_id"],
            permissions=frozenset({"evidence:read"}),
        )
        assert bundle.status != RunStatus.PASSED
        with pytest.raises(CompletenessViolationError):
            await rig.evidence.assert_passing(bundle)
        # Every planned shard got a ShardExecutionResult (at most once each).
        results = await rig.evidence.store.list_shard_results(
            rig.spec.instance_id, rig.spec.run_id, 1
        )
        assert {r.shard_id for r in results} == {s.shard_id for s in plan.shards}
        assert len(results) == len(plan.shards)

        # Post-finalize calls never raise immutable errors.
        fin_again = await rig.recorder.finalize(
            run=rig.run,
            spec=rig.spec,
            attempt=1,
            total=3,
            local_shards=[],
            local_all_passed=False,
        )
        assert fin_again["evidence_id"] == fin["evidence_id"]
        post = await rig.recorder.record_shard(
            run=rig.run,
            spec=rig.spec,
            attempt=1,
            shard_id=plan.shards[1].shard_id,
            execution_id=exec_id,
        )
        assert post["already_finalized"] is True
    finally:
        await rig.provider.aclose()


@pytest.mark.parametrize(
    ("case", "expected_cls"),
    [
        ("missing_download_path", ShardStatus.INCOMPLETE),
        ("corrupt_staged_digest", ShardStatus.INCOMPLETE),
        ("egress_denials", ShardStatus.QUARANTINED),
        ("nonzero_exit_contradiction", ShardStatus.INCOMPLETE),
        ("truncated_required", ShardStatus.INCOMPLETE),
        ("quarantined_secret", ShardStatus.QUARANTINED),
    ],
)
async def test_record_shard_never_passes_unverified_evidence(
    tmp_path: Path, case: str, expected_cls: ShardStatus
) -> None:
    safety = (
        SafetyPolicy(secret_action="quarantine")
        if case == "quarantined_secret"
        else None
    )
    rig = await _make_bridge_rig(tmp_path, safety_policy=safety)
    try:
        plan = await rig.recorder.ensure_plan(rig.run, rig.spec, attempt=1, total=2)
        req = plan.shards[0]
        exec_id = _seed_shard_on_broker(
            rig,
            ordinal=1,
            shard_id=req.shard_id,
            sandbox_vm_id="sbx-real-vm-sec",
            exit_code=1 if case == "nonzero_exit_contradiction" else 0,
            egress_denials=3 if case == "egress_denials" else 0,
            include_download_path=case != "missing_download_path",
            corrupt_staged=case == "corrupt_staged_digest",
            with_secret=case == "quarantined_secret",
            truncated_required=case == "truncated_required",
        )
        summary = await rig.recorder.record_shard(
            run=rig.run,
            spec=rig.spec,
            attempt=1,
            shard_id=req.shard_id,
            execution_id=exec_id,
        )
        assert summary["complete"] is False
        results = await rig.evidence.store.list_shard_results(
            rig.spec.instance_id, rig.spec.run_id, 1
        )
        assert len(results) == 1
        res: ShardExecutionResult = results[0]
        assert res.terminal_classification == expected_cls
        assert res.terminal_classification != ShardStatus.PASSED
        assert res.exit_code is not None and res.exit_code != 0

        if case == "quarantined_secret":
            arts = await rig.evidence.store.list_artifacts(
                rig.spec.instance_id, run_id=rig.spec.run_id, attempt=1
            )
            assert any(a.status == ArtifactStatus.QUARANTINED for a in arts)

        # finalize with local_all_passed=True still never produces a passing bundle.
        fin = await rig.recorder.finalize(
            run=rig.run,
            spec=rig.spec,
            attempt=1,
            total=2,
            local_shards=[],
            local_all_passed=True,
            fallback_execution_id=exec_id,
        )
        assert fin["all_passed"] is False
        assert fin["bundle_status"] != "passed"
    finally:
        await rig.provider.aclose()


async def test_record_shard_handles_zero_byte_staged_artifact(
    tmp_path: Path,
) -> None:
    rig = await _make_bridge_rig(
        tmp_path,
        required_kinds=["stdout_log"],
        shard_limit=1,
    )
    try:
        plan = await rig.recorder.ensure_plan(rig.run, rig.spec, attempt=1, total=1)
        req = plan.shards[0]
        exec_id = f"exec_{uuid.uuid4()}"
        # Reuse seed helper then replace artifacts with zero-byte stdout_log.
        exec_id = _seed_shard_on_broker(
            rig,
            ordinal=1,
            shard_id=req.shard_id,
            sandbox_vm_id="sbx-real-zero-byte",
        )
        att = rig.broker.executions[exec_id]["shards"][0]["attempts"][-1]
        att["artifacts"] = []
        rig.broker.staged_blobs.clear()
        rig.broker.add_artifact(
            exec_id,
            1,
            kind="stdout_log",
            name="empty.log",
            content=b"",
            media_type="text/plain",
        )
        summary = await rig.recorder.record_shard(
            run=rig.run,
            spec=rig.spec,
            attempt=1,
            shard_id=req.shard_id,
            execution_id=exec_id,
        )
        assert summary["complete"] is True, summary
        arts = await rig.evidence.store.list_artifacts(
            rig.spec.instance_id, run_id=rig.spec.run_id, attempt=1
        )
        assert len(arts) == 1
        assert arts[0].size_bytes == 0
        assert arts[0].status == ArtifactStatus.VERIFIED
    finally:
        await rig.provider.aclose()


def test_artifact_upload_spec_model_matches_service_payload() -> None:
    # Guard against drift in evidence upload schema assumptions.
    from qaas.evidence.specs import ArtifactUploadSpec

    spec = ArtifactUploadSpec(
        artifact_id=str(uuid.uuid4()),
        shard_id="shard-001-abc",
        artifact_type="junit_xml",
        filename="junit.xml",
        media_type="application/xml",
        size_bytes=4,
        digest="sha256:" + "a" * 64,
        classification=DataClassification.INTERNAL,
    )
    assert "artifact" not in spec.model_dump(mode="json")
