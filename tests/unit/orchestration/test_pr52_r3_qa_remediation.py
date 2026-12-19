"""PR #52 R3 regression tests for QA-B1 (non-PROPOSED runs never pass bundles).

Offline only: real embedded time-skipping Temporal with ``SandboxedWorkflowRunner``
and ``Replayer``, dual FK-enforcing SQLite (orchestration + ``evidence`` schema),
and ``httpx.MockTransport`` broker doubles. No ``@pytest.mark.at`` markers.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy import event, text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool
from temporalio.client import WorkflowHandle
from temporalio.testing import WorkflowEnvironment
from temporalio.worker import Replayer, Worker
from temporalio.worker.workflow_sandbox import SandboxedWorkflowRunner

from qaas.contracts.adapter_spi import StartRequest
from qaas.contracts.common import ErrorClass, RunState, RunStatus
from qaas.contracts.models import InstanceConfig
from qaas.evidence.completeness import assert_passing_qualification
from qaas.evidence.errors import CompletenessViolationError
from qaas.evidence.models import EvidenceBase
from qaas.evidence.service import (
    EXPORT_PERMISSION,
    RESTORE_PERMISSION,
    EvidenceService,
)
from qaas.evidence.storage import LocalFilesystemBlobStore
from qaas.evidence.store import SqlAlchemyEvidenceStore
from qaas.orchestration.broker_provider import (
    BrokerProviderConfig,
    HttpBrokerEffectProvider,
)
from qaas.orchestration.db import Base as OrchestrationBase
from qaas.orchestration.db import SqlAlchemyOrchestrationStore
from qaas.orchestration.evidence_bridge import EvidenceRunRecorder
from qaas.orchestration.models import RunExecutionOptions
from qaas.orchestration.ports import EffectOutcome, failed_outcome
from qaas.orchestration.service import (
    TemporalClientWorkflowStarter,
    TemporalOrchestrationService,
    workflow_id_for,
)
from qaas.orchestration.temporal_workflows import DeterministicRunWorkflow
from qaas.workflows.worker import orchestration_activity_handlers

from ._m1_evidence_fake import SYNTHETIC_BROKER_TOKEN, SyntheticStagedBroker
from .conftest import make_start_payload
from .test_pr52_r2_remediation import (
    REAL_UNIT_PROFILE_DIGEST,
    REAL_UNIT_TAGGED_IMAGE,
    _base_spec_dict,
    make_spec_with_profile,
)

ALL_INTERNAL_PERMS = frozenset(
    {
        "evidence:read",
        "evidence:write",
        "evidence:finalize",
        "artifact:read",
        "artifact:write",
        "artifact:finalize",
    }
)


@asynccontextmanager
async def _dual_fk_engine(tmp_path: Path, label: str) -> AsyncIterator[AsyncEngine]:
    """File-backed SQLite with ``evidence`` attached and FK enforcement verified."""
    root = tmp_path / label
    root.mkdir(parents=True, exist_ok=True)
    main_db = (root / "orch.sqlite").as_posix()
    ev_db = (root / "evidence.sqlite").as_posix()
    engine = create_async_engine(
        f"sqlite+aiosqlite:///{main_db}",
        poolclass=NullPool,
        connect_args={"check_same_thread": False, "timeout": 20},
    )

    @event.listens_for(engine.sync_engine, "connect")
    def _attach(dbapi_conn: Any, _record: Any) -> None:
        cur = dbapi_conn.cursor()
        cur.execute(f"ATTACH DATABASE '{ev_db}' AS evidence")
        cur.execute("PRAGMA foreign_keys=ON")
        cur.execute("PRAGMA busy_timeout=20000")
        cur.close()

    try:
        async with engine.begin() as conn:
            await conn.run_sync(OrchestrationBase.metadata.create_all)
            await conn.run_sync(EvidenceBase.metadata.create_all)
        async with engine.connect() as conn:
            fk = int((await conn.execute(text("PRAGMA foreign_keys"))).scalar_one())
            assert fk == 1, f"foreign_keys must be enforced, got {fk}"
        yield engine
    finally:
        await engine.dispose()


def _make_dual_service(
    engine: AsyncEngine,
    instance_config: InstanceConfig,
    provider: Any,
    *,
    recorder: EvidenceRunRecorder | None,
) -> TemporalOrchestrationService:
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    return TemporalOrchestrationService(
        instance_config=instance_config,
        store=SqlAlchemyOrchestrationStore(session_factory),
        provider=provider,
        evidence_recorder=recorder,
    )


def _seed_pass_on_poll(broker: SyntheticStagedBroker, record: dict[str, Any]) -> None:
    if record["shards"][0]["state"] == "passed":
        return
    exec_id = record["execution_id"]
    for kind, content, media, name in (
        (
            "junit_xml",
            b'<testsuite tests="1" failures="0"></testsuite>',
            "application/xml",
            "junit.xml",
        ),
        ("result_json", b'{"passed": 1}', "application/json", "result.json"),
    ):
        broker.add_artifact(
            exec_id, 1, kind=kind, name=name, content=content, media_type=media
        )
    broker.set_shard_result(
        exec_id,
        1,
        outcome="passed",
        exit_code=0,
        sandbox_id="sbx-r3-real-vm-0001",
        egress_denials=0,
    )


async def _export_restore_bundle(
    tmp_path: Path,
    *,
    source_evidence: EvidenceService,
    instance_id: str,
    evidence_id: str,
    label: str,
) -> tuple[str, Any]:
    src_root = tmp_path / f"{label}-src-exports"
    src_root.mkdir(parents=True, exist_ok=True)
    source_evidence.export_root = src_root
    manifest = await source_evidence.export_bundles(
        instance_id=instance_id,
        evidence_ids=[evidence_id],
        destination=Path("bundle-export"),
        permissions=frozenset({EXPORT_PERMISSION}),
    )
    assert len(manifest.bundles) == 1
    exported_status = manifest.bundles[0].status

    async with _dual_fk_engine(tmp_path, f"{label}-restore-db") as dst_engine:
        dst_evidence = EvidenceService(
            SqlAlchemyEvidenceStore(
                async_sessionmaker(dst_engine, expire_on_commit=False)
            ),
            LocalFilesystemBlobStore(tmp_path / f"{label}-dst-blobs"),
            export_root=src_root,
        )
        report = await dst_evidence.restore_export(
            source=Path("bundle-export"),
            permissions=frozenset({RESTORE_PERMISSION}),
            instance_id=instance_id,
            target_instance_id=instance_id,
        )
        assert report.bundles_restored == 1
        restored = await dst_evidence.get_bundle(
            instance_id=instance_id,
            evidence_id=evidence_id,
            permissions=frozenset({"evidence:read"}),
        )
        return exported_status, restored


@pytest.mark.parametrize(
    "blocked_gate", ["finalize_exhaustion", "cancel_requested", "dormant"]
)
async def test_qa_b1_rejected_run_never_persists_passing_bundle(
    temporal_env: WorkflowEnvironment,
    instance_config: InstanceConfig,
    tmp_path: Path,
    blocked_gate: str,
) -> None:
    iid = instance_config.instance_id
    run_id = str(uuid.uuid4())
    spec_dict = make_spec_with_profile(
        _base_spec_dict(),
        REAL_UNIT_PROFILE_DIGEST,
        run_id=run_id,
        shard_limit=1,
    )
    broker = SyntheticStagedBroker(
        iid,
        profile_digest=REAL_UNIT_PROFILE_DIGEST,
        profile_image=REAL_UNIT_TAGGED_IMAGE,
        required_evidence=["junit_xml", "result_json"],
    )
    provider = HttpBrokerEffectProvider(
        BrokerProviderConfig(
            base_url="http://broker.internal:8080",
            instance_id=iid,
            poll_interval_seconds=0.005,
            execution_timeout_seconds=5.0,
            teardown_confirm_timeout_seconds=0.1,
        ),
        client=httpx.AsyncClient(transport=broker.transport()),
        env={"BROKER_SERVICE_TOKEN": SYNTHETIC_BROKER_TOKEN},
    )

    def on_poll(record: dict[str, Any], _identity: dict[str, Any]) -> None:
        _seed_pass_on_poll(broker, record)

    broker.on_status_poll = on_poll
    finalize_calls = 0

    async with _dual_fk_engine(tmp_path, f"qa-b1-{blocked_gate}") as engine:
        evidence = EvidenceService(
            SqlAlchemyEvidenceStore(async_sessionmaker(engine, expire_on_commit=False)),
            LocalFilesystemBlobStore(tmp_path / f"blobs-{blocked_gate}"),
        )
        recorder = EvidenceRunRecorder(
            service=evidence, broker=provider, instance_id=iid
        )
        service = _make_dual_service(
            engine, instance_config, provider, recorder=recorder
        )
        service.profile_options["deterministic-unit"] = RunExecutionOptions(
            shard_count=1,
            max_concurrent_shards=1,
            require_approval=False,
            notify_on_complete=False,
        )

        if blocked_gate == "finalize_exhaustion":

            async def _always_fail_finalize(**_kwargs: Any) -> EffectOutcome:
                nonlocal finalize_calls
                finalize_calls += 1
                return failed_outcome(
                    ErrorClass.INFRASTRUCTURE_FAILURE,
                    "PERSISTENT_FINALIZE_OUTAGE",
                    "persistent broker artifact finalize outage",
                    retryable=True,
                )

            provider.finalize_artifacts = _always_fail_finalize  # type: ignore[method-assign]
        else:
            real_finalize = provider.finalize_artifacts

            async def _finalize_then_block(**kwargs: Any) -> EffectOutcome:
                nonlocal finalize_calls
                finalize_calls += 1
                outcome = await real_finalize(**kwargs)
                durable = await service.store.get_run(iid, run_id)
                assert durable is not None
                await service.store.save_run(
                    durable.model_copy(update={blocked_gate: True}),
                    expected_version=durable.version,
                )
                return outcome

            provider.finalize_artifacts = _finalize_then_block  # type: ignore[method-assign]

        tq = f"qaas-r3-qab1-{blocked_gate[:8]}-{uuid.uuid4().hex[:6]}"
        worker = Worker(
            temporal_env.client,
            task_queue=tq,
            workflows=[DeterministicRunWorkflow],
            activities=orchestration_activity_handlers(service.activities),
            workflow_runner=SandboxedWorkflowRunner(),
            max_cached_workflows=0,
        )
        try:
            async with worker:
                service.workflow_starter = TemporalClientWorkflowStarter(
                    temporal_env.client, task_queue=tq, task_timeout_seconds=10.0
                )
                started = await service.start(
                    StartRequest.model_validate(make_start_payload(spec_dict))
                )
                assert started.state == "accepted"
                handle: WorkflowHandle[Any, Any] = (
                    temporal_env.client.get_workflow_handle(
                        workflow_id_for(iid, run_id)
                    )
                )
                result = await asyncio.wait_for(handle.result(), timeout=90)
                history = await handle.fetch_history()

            assert result["state"] == RunState.REJECTED.value, result
            assert result["all_passed"] is False
            durable = await service.store.get_run(iid, run_id)
            assert durable is not None and durable.state == RunState.REJECTED
            if blocked_gate == "finalize_exhaustion":
                assert finalize_calls == 3

            # QA-B1: REJECTED run must NEVER persist a passing EvidenceBundle.
            assert result.get("evidence_id"), result
            uuid.UUID(result["evidence_id"])
            assert result.get("bundle_status") != "passed", result
            bundle = await evidence.get_bundle(
                instance_id=iid,
                evidence_id=result["evidence_id"],
                permissions=ALL_INTERNAL_PERMS,
            )
            assert bundle.bundle_sha256 == result["bundle_sha256"]
            assert bundle.status != RunStatus.PASSED
            assert bundle.status == RunStatus.FAILED
            with pytest.raises(CompletenessViolationError):
                await evidence.assert_passing(bundle)
            with pytest.raises(CompletenessViolationError):
                assert_passing_qualification(bundle)

            exported_status, restored = await _export_restore_bundle(
                tmp_path,
                source_evidence=evidence,
                instance_id=iid,
                evidence_id=bundle.evidence_id,
                label=f"qa-b1-{blocked_gate}",
            )
            assert exported_status != "passed"
            assert restored.status != RunStatus.PASSED
            with pytest.raises(CompletenessViolationError):
                assert_passing_qualification(restored)

            replayer = Replayer(
                workflows=[DeterministicRunWorkflow],
                workflow_runner=SandboxedWorkflowRunner(),
            )
            await replayer.replay_workflow(history)
        finally:
            await provider.aclose()


async def test_qa_b1_happy_path_dual_fk_sqlite_still_proposes_passing_bundle(
    temporal_env: WorkflowEnvironment,
    instance_config: InstanceConfig,
    tmp_path: Path,
) -> None:
    iid = instance_config.instance_id
    run_id = str(uuid.uuid4())
    spec_dict = make_spec_with_profile(
        _base_spec_dict(),
        REAL_UNIT_PROFILE_DIGEST,
        run_id=run_id,
        shard_limit=1,
    )
    broker = SyntheticStagedBroker(
        iid,
        profile_digest=REAL_UNIT_PROFILE_DIGEST,
        profile_image=REAL_UNIT_TAGGED_IMAGE,
        required_evidence=["junit_xml", "result_json"],
    )

    def on_poll(record: dict[str, Any], _identity: dict[str, Any]) -> None:
        _seed_pass_on_poll(broker, record)

    broker.on_status_poll = on_poll
    provider = HttpBrokerEffectProvider(
        BrokerProviderConfig(
            base_url="http://broker.internal:8080",
            instance_id=iid,
            poll_interval_seconds=0.005,
            execution_timeout_seconds=5.0,
            teardown_confirm_timeout_seconds=0.1,
        ),
        client=httpx.AsyncClient(transport=broker.transport()),
        env={"BROKER_SERVICE_TOKEN": SYNTHETIC_BROKER_TOKEN},
    )

    async with _dual_fk_engine(tmp_path, "happy-dual") as engine:
        evidence = EvidenceService(
            SqlAlchemyEvidenceStore(async_sessionmaker(engine, expire_on_commit=False)),
            LocalFilesystemBlobStore(tmp_path / "blobs-happy"),
        )
        recorder = EvidenceRunRecorder(
            service=evidence, broker=provider, instance_id=iid
        )
        service = _make_dual_service(
            engine, instance_config, provider, recorder=recorder
        )
        service.profile_options["deterministic-unit"] = RunExecutionOptions(
            shard_count=1,
            max_concurrent_shards=1,
            require_approval=False,
            notify_on_complete=False,
        )
        tq = f"qaas-r3-happy-{uuid.uuid4().hex[:8]}"
        worker = Worker(
            temporal_env.client,
            task_queue=tq,
            workflows=[DeterministicRunWorkflow],
            activities=orchestration_activity_handlers(service.activities),
            workflow_runner=SandboxedWorkflowRunner(),
            max_cached_workflows=0,
        )
        try:
            async with worker:
                service.workflow_starter = TemporalClientWorkflowStarter(
                    temporal_env.client, task_queue=tq, task_timeout_seconds=10.0
                )
                await service.start(
                    StartRequest.model_validate(make_start_payload(spec_dict))
                )
                handle = temporal_env.client.get_workflow_handle(
                    workflow_id_for(iid, run_id)
                )
                result = await asyncio.wait_for(handle.result(), timeout=90)
            assert result["state"] == RunState.PROPOSED.value, result
            assert result["all_passed"] is True
            assert result["bundle_status"] == "passed"
            bundle = await evidence.get_bundle(
                instance_id=iid,
                evidence_id=result["evidence_id"],
                permissions=ALL_INTERNAL_PERMS,
            )
            assert bundle.status == RunStatus.PASSED
            await evidence.assert_passing(bundle)
            exported_status, restored = await _export_restore_bundle(
                tmp_path,
                source_evidence=evidence,
                instance_id=iid,
                evidence_id=bundle.evidence_id,
                label="happy",
            )
            assert exported_status == "passed"
            assert restored.status == RunStatus.PASSED
            assert_passing_qualification(restored)
        finally:
            await provider.aclose()


async def test_nb_qa_3_incomplete_artifact_finalize_summary_blocks_proposal(
    temporal_env: WorkflowEnvironment,
    instance_config: InstanceConfig,
    tmp_path: Path,
) -> None:
    iid = instance_config.instance_id
    run_id = str(uuid.uuid4())
    spec_dict = make_spec_with_profile(
        _base_spec_dict(),
        REAL_UNIT_PROFILE_DIGEST,
        run_id=run_id,
        shard_limit=1,
    )
    broker = SyntheticStagedBroker(
        iid,
        profile_digest=REAL_UNIT_PROFILE_DIGEST,
        profile_image=REAL_UNIT_TAGGED_IMAGE,
        required_evidence=["junit_xml", "result_json"],
    )

    def on_poll(record: dict[str, Any], _identity: dict[str, Any]) -> None:
        _seed_pass_on_poll(broker, record)

    broker.on_status_poll = on_poll
    provider = HttpBrokerEffectProvider(
        BrokerProviderConfig(
            base_url="http://broker.internal:8080",
            instance_id=iid,
            poll_interval_seconds=0.005,
            execution_timeout_seconds=5.0,
            teardown_confirm_timeout_seconds=0.1,
        ),
        client=httpx.AsyncClient(transport=broker.transport()),
        env={"BROKER_SERVICE_TOKEN": SYNTHETIC_BROKER_TOKEN},
    )
    real_finalize = provider.finalize_artifacts

    async def _incomplete_summary(**kwargs: Any) -> EffectOutcome:
        outcome = await real_finalize(**kwargs)
        return outcome.model_copy(
            update={"result": {**outcome.result, "complete": False}}
        )

    provider.finalize_artifacts = _incomplete_summary  # type: ignore[method-assign]

    async with _dual_fk_engine(tmp_path, "nb-qa-3") as engine:
        evidence = EvidenceService(
            SqlAlchemyEvidenceStore(async_sessionmaker(engine, expire_on_commit=False)),
            LocalFilesystemBlobStore(tmp_path / "blobs-nb-qa-3"),
        )
        recorder = EvidenceRunRecorder(
            service=evidence, broker=provider, instance_id=iid
        )
        service = _make_dual_service(
            engine, instance_config, provider, recorder=recorder
        )
        service.profile_options["deterministic-unit"] = RunExecutionOptions(
            shard_count=1,
            max_concurrent_shards=1,
            require_approval=False,
            notify_on_complete=False,
        )
        tq = f"qaas-r3-nbqa3-{uuid.uuid4().hex[:8]}"
        worker = Worker(
            temporal_env.client,
            task_queue=tq,
            workflows=[DeterministicRunWorkflow],
            activities=orchestration_activity_handlers(service.activities),
            workflow_runner=SandboxedWorkflowRunner(),
            max_cached_workflows=0,
        )
        try:
            async with worker:
                service.workflow_starter = TemporalClientWorkflowStarter(
                    temporal_env.client, task_queue=tq, task_timeout_seconds=10.0
                )
                await service.start(
                    StartRequest.model_validate(make_start_payload(spec_dict))
                )
                handle = temporal_env.client.get_workflow_handle(
                    workflow_id_for(iid, run_id)
                )
                result = await asyncio.wait_for(handle.result(), timeout=90)
            assert result["state"] == RunState.REJECTED.value, result
            assert result["all_passed"] is False
            assert result.get("bundle_status") != "passed"
            bundle = await evidence.get_bundle(
                instance_id=iid,
                evidence_id=result["evidence_id"],
                permissions=ALL_INTERNAL_PERMS,
            )
            assert bundle.status != RunStatus.PASSED
            with pytest.raises(CompletenessViolationError):
                await evidence.assert_passing(bundle)
        finally:
            await provider.aclose()
