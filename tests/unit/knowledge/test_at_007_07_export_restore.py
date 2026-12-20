"""AT-007-07: Portable, confined knowledge and native-evidence export/restore."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from qaas.contracts.adapter_spi import Deadline, IdempotencyIdentity, StartRequest
from qaas.contracts.canonical import canonical_json, sha256_digest
from qaas.contracts.common import DataClassification
from qaas.contracts.models import EvidenceBundle
from qaas.evidence.completeness import assert_passing_qualification
from qaas.evidence.service import EvidenceService
from qaas.evidence.specs import (
    ArtifactRequirement,
    ArtifactUploadSpec,
    RunEvidencePlan,
    ShardExecutionResult,
    ShardRequirement,
)
from qaas.evidence.storage import LocalFilesystemBlobStore
from qaas.evidence.store import SqlAlchemyEvidenceStore
from qaas.knowledge.context import ContextAssemblyRequest
from qaas.knowledge.db import (
    build_knowledge_async_engine,
    build_knowledge_session_factory,
)
from qaas.knowledge.errors import (
    CrossInstanceKnowledgeError,
    ExportRootNotConfiguredError,
    KnowledgeExportError,
)
from qaas.knowledge.export import KnowledgeExporter, KnowledgeRestorer
from qaas.knowledge.models import RelationshipType
from qaas.knowledge.store import (
    KnowledgeCheckpoint,
    KnowledgeRef,
    KnowledgeStore,
    ObservationCreate,
    RecordContent,
)

from .conftest import (
    EVIDENCE_FIXTURES,
    FOREIGN_INSTANCE_ID,
    INSTANCE_ID,
    REVISION_V1,
    TASK_ID,
    VALID_FIXTURES,
    FakeClock,
    KnowledgeRig,
    make_record,
)

K_RULE = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
K_LINKED = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
K_FOREIGN = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"

ALL_EVIDENCE_PERMISSIONS = frozenset(
    {
        "evidence:read",
        "evidence:write",
        "evidence:finalize",
        "evidence:export",
        "evidence:restore",
        "artifact:read",
        "artifact:write",
        "artifact:finalize",
        "artifact:retention",
    }
)


async def _upload_one(
    service: EvidenceService,
    artifact_id: str,
    artifact_type: str,
    filename: str,
    media_type: str,
    payload: bytes,
) -> None:
    spec = ArtifactUploadSpec(
        artifact_id=artifact_id,
        shard_id="shard-unit",
        artifact_type=artifact_type,
        filename=filename,
        media_type=media_type,
        size_bytes=len(payload),
        digest=sha256_digest(payload),
        classification=DataClassification.SYNTHETIC,
        retention="90d",
        runner_identity="runner-unit-python@sha256:" + "a" * 64,
        sandbox_vm_id="sbx-synthetic-0001",
    )
    req = StartRequest(
        contract_version="1.1.0",
        identity=IdempotencyIdentity(
            instance_id=INSTANCE_ID,
            run_id="55555555-5555-4555-8555-555555555555",
            attempt=1,
            shard_id="shard-unit",
            idempotency_key=f"idem-{artifact_id}-1",
            request_sha256=sha256_digest(f"{artifact_id}:{spec.digest}:{len(payload)}"),
        ),
        deadline=Deadline(timeout_seconds=120),
        payload=spec.model_dump(mode="json"),
    )
    started = await service.uploads.start(req)
    assert started.provider_handle is not None
    upload_id = started.provider_handle.removeprefix("upl_")
    progress = await service.uploads.write_chunk(upload_id, offset=0, data=payload)
    assert progress.next_offset == len(payload)
    await service.uploads.finalize(upload_id)


async def _seed_native_evidence(service: EvidenceService) -> str:
    run_spec = json.loads(
        (VALID_FIXTURES / "run-spec.json").read_text(encoding="utf-8")
    )
    raw_plan = json.loads(
        (EVIDENCE_FIXTURES / "multi-shard-plan.json").read_text(encoding="utf-8")
    )
    environment = {
        "images": [
            "ghcr.io/synthetic/qe-playwright-runner@sha256:" + "a" * 64,
            "docker.io/library/postgres@sha256:" + "c" * 64,
        ],
        "image_digest": "ghcr.io/synthetic/qe-playwright-runner@sha256:" + "a" * 64,
        "dependencies": ["postgres@sha256:" + "c" * 64],
        "runtime": {
            "language": "python",
            "version": "3.11.18",
            "browser": "chromium-131.0.6778",
        },
        "network_policy": "netpol-unit-python-v1",
        "network_mode": "ISOLATED",
        "data_snapshot": "sha256:" + "0" * 64,
        "sandbox_vm_id": "sbx-synthetic-0001",
        "region": "us-west1",
        "resource_size": "small",
    }
    unit_shard = next(s for s in raw_plan["shards"] if s["shard_id"] == "shard-unit")
    plan = RunEvidencePlan.from_run_spec(
        run_spec,
        attempt=1,
        shards=[
            ShardRequirement(
                shard_id="shard-unit",
                ordinal=0,
                required_artifacts=[
                    ArtifactRequirement.model_validate(a)
                    for a in unit_shard["required_artifacts"]
                ],
            )
        ],
        environment=environment,
        started_at=raw_plan["started_at"],
        retention=raw_plan["retention"],
    )
    await service.create_plan(
        plan, instance_id=INSTANCE_ID, permissions=ALL_EVIDENCE_PERMISSIONS
    )
    for artifact_id, artifact_type, filename, media_type, payload in (
        (
            "cccccccc-0001-4000-8000-000000000001",
            "junit_xml",
            "junit.xml",
            "application/xml",
            (EVIDENCE_FIXTURES / "junit-unit.xml").read_bytes(),
        ),
        (
            "cccccccc-0002-4000-8000-000000000002",
            "log",
            "unit.log",
            "text/plain",
            b"2 passed in 0.50s\n",
        ),
    ):
        await _upload_one(
            service, artifact_id, artifact_type, filename, media_type, payload
        )
    await service.record_shard_result(
        instance_id=INSTANCE_ID,
        run_id=plan.run_id,
        attempt=1,
        result=ShardExecutionResult(
            shard_id="shard-unit",
            attempt=1,
            terminal_classification="passed",
            sandbox_vm_id="sbx-shard-unit-1",
            exit_code=0,
            runner_identity="runner@sha256:" + "b" * 64,
        ),
        permissions=ALL_EVIDENCE_PERMISSIONS,
    )
    bundle = await service.finalize_run(
        instance_id=INSTANCE_ID,
        run_id=plan.run_id,
        attempt=1,
        ended_at="2026-12-16T09:15:00Z",
        requested_status="passed",
        permissions=ALL_EVIDENCE_PERMISSIONS,
    )
    assert_passing_qualification(bundle)
    return bundle.evidence_id


@pytest.mark.at("AT-007-07")
async def test_export_restore_preserves_graph_provenance_and_native_evidence(
    rig: KnowledgeRig,
    evidence_service: EvidenceService,
    blob_store: LocalFilesystemBlobStore,
    export_root: Path,
    tmp_path: Path,
) -> None:
    evidence_id = await _seed_native_evidence(evidence_service)
    await rig.store.write_record(
        rig.client_owner,
        make_record(knowledge_id=K_RULE, evidence_ref=evidence_id),
        content=RecordContent(content_text="original HALF_UP rounding oracle"),
    )
    await rig.store.write_record(
        rig.client_owner,
        make_record(knowledge_id=K_RULE, version=2, evidence_ref=evidence_id),
        content=RecordContent(content_text="corrected HALF_EVEN rounding oracle"),
    )
    await rig.store.write_record(
        rig.client_owner,
        make_record(
            knowledge_id=K_LINKED,
            links=[{"relationship": "supports", "knowledge_id": K_RULE}],
            evidence_ref=evidence_id,
        ),
        content=RecordContent(content_text="supporting runbook for rounding oracle"),
    )
    await rig.store.write_record(
        rig.foreign_steward,
        make_record(knowledge_id=K_FOREIGN, instance_id=FOREIGN_INSTANCE_ID),
        content=RecordContent(content_text="foreign engagement secret rule"),
    )
    await rig.store.write_observation(
        rig.worker,
        ObservationCreate(
            run_id="55555555-5555-4555-8555-555555555555",
            evidence_id=evidence_id,
            knowledge_id=K_RULE,
            source="synthetic-org/ledger-service",
            source_version="run-200",
            connector_version="1.0.0",
            summary="Observed HALF_EVEN rounding in run 200",
            payload={"pass_count": 12, "fail_count": 0},
        ),
    )
    await rig.store.save_checkpoint(
        KnowledgeCheckpoint(
            instance_id=INSTANCE_ID,
            connector_id="conn-repo",
            connector_kind="repository",
            connector_version="1.0.0",
            cursor="42",
            high_watermark=REVISION_V1,
            last_success_at="2026-12-20T09:59:00Z",
            last_committed_at="2026-12-20T09:59:00Z",
        ),
        expected_version=None,
    )
    historical = await rig.assembler.assemble(
        rig.viewer,
        ContextAssemblyRequest(
            instance_id=INSTANCE_ID,
            task_id=TASK_ID,
            query="rounding oracle",
            source_revisions=[
                {"repository": "synthetic-org/ledger-service", "revision": REVISION_V1}
            ],
            token_budget=2000,
            as_of="2026-12-20T10:00:00Z",
        ),
    )

    source_snapshot = await rig.store.export_snapshot(rig.steward, INSTANCE_ID)
    assert K_FOREIGN not in {r.record.knowledge_id for r in source_snapshot.records}

    exporter = KnowledgeExporter(
        rig.store,
        export_root=export_root,
        evidence_store=evidence_service.store,
        blob_store=blob_store,
        clock=rig.clock,
        telemetry=rig.telemetry,
    )
    manifest = await exporter.export_directory(
        rig.steward, INSTANCE_ID, "engagement-export"
    )
    assert manifest.format == "q2-knowledge-export/1"
    assert manifest.instance_id == INSTANCE_ID
    assert manifest.referenced_evidence_ids == (evidence_id,)
    assert manifest.counts["records"] == 3
    assert (export_root / "engagement-export" / "evidence" / "manifest.json").is_file()

    rehearsal_dir = tmp_path / "rehearsal"
    rehearsal_dir.mkdir()
    rehearsal_db = rehearsal_dir / "qaas_app.sqlite"
    from qaas.deployment.migrations import run_db_migrations

    assert run_db_migrations(database_url=f"sqlite:///{rehearsal_db}") == []
    rehearsal_engine = build_knowledge_async_engine(f"sqlite:///{rehearsal_db}")
    rehearsal_blobs = LocalFilesystemBlobStore(rehearsal_dir / "blobs")
    rehearsal_clock = FakeClock("2026-12-20T11:00:00Z")
    try:
        rehearsal_sessions = build_knowledge_session_factory(rehearsal_engine)
        rehearsal_store = KnowledgeStore(rehearsal_sessions, clock=rehearsal_clock)
        rehearsal_evidence = EvidenceService(
            SqlAlchemyEvidenceStore(rehearsal_sessions),
            rehearsal_blobs,
            export_root=export_root,
        )
        restorer = KnowledgeRestorer(
            rehearsal_store,
            export_root=export_root,
            evidence_store=rehearsal_evidence.store,
            blob_store=rehearsal_blobs,
        )
        report = await restorer.restore_directory(rig.steward, "engagement-export")
        assert report.status == "verified"
        assert report.inserted["records"] == 3
        assert report.evidence_restored == 1

        restored_snapshot = await rehearsal_store.export_snapshot(
            rig.steward, INSTANCE_ID
        )
        assert restored_snapshot.audit[-1].action == "restore_knowledge"
        restored_without_audit = restored_snapshot.model_copy(
            update={"audit": restored_snapshot.audit[:-1]}
        )
        assert canonical_json(restored_without_audit.model_dump(mode="json")) == (
            canonical_json(source_snapshot.model_dump(mode="json"))
        )
        assert K_FOREIGN not in {
            r.record.knowledge_id for r in restored_snapshot.records
        }

        restored_evidence = await rehearsal_evidence.store.get_bundle(
            INSTANCE_ID, evidence_id
        )
        assert restored_evidence is not None
        ev_bundle = EvidenceBundle.model_validate(restored_evidence.bundle)
        assert_passing_qualification(ev_bundle)
        artifacts = await rehearsal_evidence.store.list_artifacts(
            INSTANCE_ID, evidence_id=evidence_id
        )
        assert len(artifacts) == 2
        junit_artifact = next(a for a in artifacts if a.filename == "junit.xml")
        restored_bytes = await rehearsal_blobs.read_bytes(junit_artifact.storage_key)
        assert restored_bytes == (EVIDENCE_FIXTURES / "junit-unit.xml").read_bytes()
        download = await rehearsal_evidence.read_artifact(
            instance_id=INSTANCE_ID,
            artifact_id=junit_artifact.artifact_id,
            permissions=ALL_EVIDENCE_PERMISSIONS,
        )
        assert download.content == restored_bytes

        from qaas.knowledge.context import ContextAssembler
        from qaas.knowledge.retrieval import KnowledgeRetriever

        rehearsal_assembler = ContextAssembler(
            rehearsal_store,
            KnowledgeRetriever(rehearsal_store, clock=rehearsal_clock),
            clock=rehearsal_clock,
        )
        explanation = await rehearsal_assembler.explain_historical_bundle(
            rig.viewer, INSTANCE_ID, historical.bundle.context_id
        )
        assert explanation.bundle.bundle_sha256 == historical.bundle.bundle_sha256

        repeat = await restorer.restore_directory(rig.steward, "engagement-export")
        assert repeat.inserted["records"] == 0
        assert repeat.inserted["links"] == 0
    finally:
        await rehearsal_engine.dispose()


@pytest.mark.at("AT-007-07")
async def test_export_restore_fail_closed_on_unset_root_traversal_tamper_and_foreign(
    rig: KnowledgeRig,
    export_root: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("QAAS_EXPORT_ROOT", raising=False)
    await rig.store.write_record(
        rig.steward,
        make_record(knowledge_id=K_RULE),
        content=RecordContent(content_text="rounding rule"),
    )
    unconfigured = KnowledgeExporter(rig.store, export_root=None)
    with pytest.raises(ExportRootNotConfiguredError):
        await unconfigured.export_directory(rig.steward, INSTANCE_ID, "x")

    exporter = KnowledgeExporter(rig.store, export_root=export_root, clock=rig.clock)
    with pytest.raises(KnowledgeExportError):
        await exporter.export_directory(rig.steward, INSTANCE_ID, "../escape")
    with pytest.raises(CrossInstanceKnowledgeError):
        await exporter.export_directory(rig.foreign_steward, INSTANCE_ID, "nope")

    manifest = await exporter.export_directory(rig.steward, INSTANCE_ID, "clean")
    assert manifest.counts["records"] == 1

    records_file = export_root / "clean" / "records.json"
    original = records_file.read_bytes()
    records_file.write_bytes(original.replace(b"rounding rule", b"tampered rule"))
    restorer = KnowledgeRestorer(rig.store, export_root=export_root)
    with pytest.raises(KnowledgeExportError):
        await restorer.restore_directory(rig.steward, "clean")
    records_file.write_bytes(original)

    with pytest.raises(CrossInstanceKnowledgeError):
        await restorer.restore_directory(
            rig.foreign_steward,
            "clean",
            target_instance_id=FOREIGN_INSTANCE_ID,
        )

    links_file = export_root / "clean" / "links.json"
    links_file.write_text("[]\n", encoding="utf-8")
    manifest_path = export_root / "clean" / "manifest.json"
    manifest_doc = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest_doc["instance_id"] = FOREIGN_INSTANCE_ID
    from qaas.contracts.canonical import canonical_sha256

    unsigned = {k: v for k, v in manifest_doc.items() if k != "manifest_sha256"}
    manifest_doc["manifest_sha256"] = canonical_sha256(unsigned)
    manifest_path.write_text(json.dumps(manifest_doc), encoding="utf-8")
    with pytest.raises(CrossInstanceKnowledgeError):
        await restorer.restore_directory(rig.steward, "clean")


def test_relationship_enum_and_ref_helpers() -> None:
    ref = KnowledgeRef(knowledge_id=K_RULE, version=1)
    assert ref.version == 1
    assert RelationshipType.SUPPORTS.value == "supports"
