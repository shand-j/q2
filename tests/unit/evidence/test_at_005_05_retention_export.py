"""AT-005-05: Retention/holds protection, portable export/restore, and Allure views."""

from __future__ import annotations

import io
import json
import tarfile
from datetime import timedelta
from pathlib import Path

import pytest
from helpers import (
    ALL_PERMISSIONS,
    ARTIFACT_IDS,
    INSTANCE_ID,
    PROPOSAL_ID,
    RUN_ID,
    build_plan,
    make_spec,
    register_complete_run,
    upload_artifact,
)

from qaas.contracts.common import RunStatus
from qaas.contracts.models import Proposal
from qaas.evidence.errors import (
    ExportIntegrityError,
    RetentionProtectedError,
)
from qaas.evidence.export_restore import EvidenceRestorer
from qaas.evidence.models import (
    ArtifactStatus,
    DefectType,
    HoldScope,
    HoldType,
    RetentionAction,
)
from qaas.evidence.service import EvidenceService
from qaas.evidence.specs import RunEvidencePlan, utc_now
from qaas.evidence.storage import LocalFilesystemBlobStore
from qaas.evidence.store import InMemoryEvidenceStore


def _accepted_proposal(evidence_ids: list[str]) -> Proposal:
    fixture = (
        Path(__file__).resolve().parents[2]
        / "fixtures/contracts/valid/proposal-accepted.json"
    )
    raw = json.loads(fixture.read_text(encoding="utf-8"))
    raw["proposal_id"] = PROPOSAL_ID
    raw["evidence_ids"] = evidence_ids
    return Proposal.model_validate(raw)


@pytest.mark.at("AT-005-05")
async def test_retention_deletes_only_eligible_and_protects_proposals_and_holds(
    service: EvidenceService,
    store: InMemoryEvidenceStore,
    blob_store: LocalFilesystemBlobStore,
    sample_plan: RunEvidencePlan,
    run_spec_dict: dict,
    evidence_fixtures: Path,
) -> None:
    now = utc_now()
    old = now - timedelta(days=120)

    bundle1 = await register_complete_run(service, sample_plan, evidence_fixtures)
    await service.registry.link_proposal(_accepted_proposal([bundle1.evidence_id]))

    plan2 = build_plan(run_spec_dict, evidence_fixtures, attempt=2)
    await service.create_plan(
        plan2, instance_id=plan2.instance_id, permissions=ALL_PERMISSIONS
    )
    routine = await upload_artifact(
        service,
        make_spec(
            b"routine old log",
            artifact_id=ARTIFACT_IDS["extra"],
            retention="30d",
        ),
        b"routine old log",
        attempt=2,
    )
    rejected = await upload_artifact(
        service,
        make_spec(
            b"rejected proposal log",
            artifact_id="cccccccc-0007-4000-8000-000000000007",
            retention="30d",
        ),
        b"rejected proposal log",
        attempt=2,
    )
    quarantined = await upload_artifact(
        service,
        make_spec(
            b"quarantined old log",
            artifact_id="cccccccc-0008-4000-8000-000000000008",
            retention="30d",
        ),
        b"quarantined old log",
        attempt=2,
    )
    legal_held = await upload_artifact(
        service,
        make_spec(
            b"legal held old log",
            artifact_id="cccccccc-0009-4000-8000-000000000009",
            retention="30d",
        ),
        b"legal held old log",
        attempt=2,
    )
    recent = await upload_artifact(
        service,
        make_spec(
            b"recent log",
            artifact_id="cccccccc-000a-4000-8000-00000000000a",
            retention="30d",
        ),
        b"recent log",
        attempt=2,
    )
    bundle2 = await service.finalize_run(
        instance_id=INSTANCE_ID,
        run_id=RUN_ID,
        attempt=2,
        ended_at="2026-12-16T10:00:00Z",
        requested_status=RunStatus.INCOMPLETE,
        permissions=ALL_PERMISSIONS,
    )
    await service.registry.place_hold(
        instance_id=INSTANCE_ID,
        scope=HoldScope.ARTIFACT,
        target_id=quarantined.artifact_id,
        hold_type=HoldType.QUARANTINE,
        reason="under security investigation",
        created_by="security",
    )
    await service.registry.place_hold(
        instance_id=INSTANCE_ID,
        scope=HoldScope.BUNDLE,
        target_id=bundle2.evidence_id,
        hold_type=HoldType.LEGAL,
        reason="client litigation hold",
        created_by="legal-counsel",
    )
    # Remove the bundle-wide legal hold and re-place it on legal_held only.
    holds = await store.list_holds(INSTANCE_ID)
    legal_hold = next(h for h in holds if h.hold_type == HoldType.LEGAL)
    await service.registry.release_hold(
        instance_id=INSTANCE_ID, hold_id=legal_hold.hold_id, released_by="legal-counsel"
    )
    await service.registry.place_hold(
        instance_id=INSTANCE_ID,
        scope=HoldScope.ARTIFACT,
        target_id=legal_held.artifact_id,
        hold_type=HoldType.LEGAL,
        reason="client litigation hold",
        created_by="legal-counsel",
    )

    rejected_proposal = _accepted_proposal([bundle2.evidence_id]).model_copy(
        update={
            "proposal_id": "99999999-9999-4999-8999-999999999998",
            "status": "rejected",
        }
    )
    await service.registry.link_proposal(rejected_proposal)

    for artifact_id, created in (
        (routine.artifact_id, old),
        (rejected.artifact_id, old),
        (quarantined.artifact_id, old),
        (legal_held.artifact_id, old),
        (ARTIFACT_IDS["unit_log"], old),
        (recent.artifact_id, now - timedelta(days=2)),
    ):
        existing = await store.get_artifact(INSTANCE_ID, artifact_id)
        assert existing is not None
        store._artifacts[artifact_id] = existing.model_copy(
            update={"created_at": created}
        )

    with pytest.raises(RetentionProtectedError):
        await service.retention.delete_artifact(
            instance_id=INSTANCE_ID,
            artifact_id=ARTIFACT_IDS["unit_log"],
            permissions=ALL_PERMISSIONS,
        )

    report = await service.run_retention(
        instance_id=INSTANCE_ID, permissions=ALL_PERMISSIONS
    )
    by_id = {decision.artifact_id: decision for decision in report.decisions}

    assert by_id[routine.artifact_id].action == RetentionAction.DELETED
    assert not await blob_store.exists(routine.storage_key)
    assert (
        await store.get_artifact(INSTANCE_ID, routine.artifact_id)
    ).status == ArtifactStatus.DELETED

    assert by_id[rejected.artifact_id].action == RetentionAction.DELETED
    assert not await blob_store.exists(rejected.storage_key)

    assert by_id[ARTIFACT_IDS["unit_log"]].action == RetentionAction.PROTECTED_PROPOSAL
    assert await blob_store.exists(
        (await store.get_artifact(INSTANCE_ID, ARTIFACT_IDS["unit_log"])).storage_key
    )

    assert by_id[quarantined.artifact_id].action == RetentionAction.PROTECTED_HOLD
    assert await blob_store.exists(quarantined.storage_key)
    assert by_id[legal_held.artifact_id].action == RetentionAction.PROTECTED_HOLD
    assert await blob_store.exists(legal_held.storage_key)

    assert by_id[recent.artifact_id].action == RetentionAction.RETAINED
    assert await blob_store.exists(recent.storage_key)

    audited = await store.list_retention_decisions(INSTANCE_ID)
    # +1 for the explicit delete attempt blocked by the accepted proposal.
    assert len(audited) == len(report.decisions) + 1


@pytest.mark.at("AT-005-05")
async def test_export_and_restore_into_fresh_store_preserves_digests_without_reporting(
    service: EvidenceService,
    store: InMemoryEvidenceStore,
    run_spec_dict: dict,
    evidence_fixtures: Path,
    export_root: Path,
    tmp_path: Path,
) -> None:
    plan = build_plan(run_spec_dict, evidence_fixtures)
    await service.create_plan(
        plan, instance_id=plan.instance_id, permissions=ALL_PERMISSIONS
    )
    key_payload = b"-----BEGIN PRIVATE KEY-----\nsynthetic\n-----END PRIVATE KEY-----\n"
    quarantined = await upload_artifact(
        service,
        make_spec(
            key_payload,
            artifact_id="cccccccc-0010-4000-8000-000000000010",
            artifact_type="binary",
            filename="key.bin",
            media_type="application/octet-stream",
        ),
        key_payload,
        idempotency_key="idem-quarantined-key-1",
    )
    assert quarantined.status == ArtifactStatus.QUARANTINED

    from helpers import register_shard_results_only

    await register_shard_results_only(service, plan)
    bundle = await service.finalize_run(
        instance_id=INSTANCE_ID,
        run_id=plan.run_id,
        attempt=1,
        ended_at="2026-12-16T09:15:00Z",
        requested_status=RunStatus.PASSED,
        permissions=ALL_PERMISSIONS,
    )
    await service.registry.place_hold(
        instance_id=INSTANCE_ID,
        scope=HoldScope.BUNDLE,
        target_id=bundle.evidence_id,
        hold_type=HoldType.LEGAL,
        reason="handover hold",
        created_by="legal",
    )
    await service.registry.link_proposal(_accepted_proposal([bundle.evidence_id]))
    await service.project_allure(
        instance_id=INSTANCE_ID,
        evidence_id=bundle.evidence_id,
        permissions=ALL_PERMISSIONS,
    )

    export_dir = export_root / "export-dir"
    export_tar = export_root / "export.tar"
    manifest = await service.export_bundles(
        instance_id=INSTANCE_ID,
        evidence_ids=[bundle.evidence_id],
        destination=export_dir,
        permissions=ALL_PERMISSIONS,
        include_quarantined=True,
    )
    tar_manifest = await service.export_bundles(
        instance_id=INSTANCE_ID,
        evidence_ids=[bundle.evidence_id],
        destination=export_tar,
        permissions=ALL_PERMISSIONS,
        include_quarantined=True,
    )
    assert manifest.format == "q2-evidence-export/1"
    assert manifest.reporting_backend_independent is True
    assert manifest.counts["bundles"] == 1
    assert manifest.counts["quarantined"] == 1
    assert (export_dir / "manifest.json").is_file()
    assert tar_manifest.counts == manifest.counts

    # Restore into a completely fresh store + blob root with zero Allure projections.
    fresh_store = InMemoryEvidenceStore()
    fresh_blobs = LocalFilesystemBlobStore(tmp_path / "restored-blobs")
    restorer = EvidenceRestorer(fresh_store, fresh_blobs, export_root=export_root)
    report = await restorer.restore_directory(export_dir)
    assert report.status == "verified"
    assert report.bundles_restored == 1
    assert report.artifacts_restored == manifest.counts["artifacts"]
    assert report.objects_verified == report.artifacts_restored

    tar_report = await restorer.restore_tar(export_tar, target_instance_id=INSTANCE_ID)
    assert tar_report.status == "verified"

    fresh_service = EvidenceService(fresh_store, fresh_blobs)
    restored_bundle = await fresh_service.get_bundle(
        instance_id=INSTANCE_ID,
        evidence_id=bundle.evidence_id,
        permissions=ALL_PERMISSIONS,
    )
    assert restored_bundle.bundle_sha256 == bundle.bundle_sha256
    assert restored_bundle.run_spec_sha256 == bundle.run_spec_sha256
    assert restored_bundle == bundle
    assert (
        await fresh_store.get_projection(INSTANCE_ID, bundle.evidence_id, "allure")
        is None
    )

    for artifact in await store.list_artifacts(INSTANCE_ID):
        if artifact.status in (ArtifactStatus.VERIFIED, ArtifactStatus.QUARANTINED):
            assert await fresh_service.registry.verify_artifact_digest(
                instance_id=INSTANCE_ID, artifact_id=artifact.artifact_id
            )
    restored_defects = await fresh_store.list_defects(INSTANCE_ID)
    assert any(d.defect_type == DefectType.SECRET_DETECTED for d in restored_defects)
    assert len(await fresh_store.list_holds(INSTANCE_ID)) == 1
    assert len(await fresh_store.list_proposal_refs(INSTANCE_ID)) == 1


@pytest.mark.at("AT-005-05")
async def test_tampered_or_traversing_export_is_rejected_on_restore(
    service: EvidenceService,
    sample_plan: RunEvidencePlan,
    evidence_fixtures: Path,
    export_root: Path,
    tmp_path: Path,
) -> None:
    bundle = await register_complete_run(service, sample_plan, evidence_fixtures)
    export_tar = export_root / "clean.tar"
    await service.export_bundles(
        instance_id=INSTANCE_ID,
        evidence_ids=[bundle.evidence_id],
        destination=export_tar,
        permissions=ALL_PERMISSIONS,
    )

    tampered_tar = tmp_path / "tampered.tar"
    with tarfile.open(export_tar, "r") as src, tarfile.open(tampered_tar, "w") as dst:
        for member in src:
            data = src.extractfile(member).read()
            if member.name.startswith("objects/sha256/"):
                data = data[:-1] + bytes([data[-1] ^ 0xFF])
            info = tarfile.TarInfo(member.name)
            info.size = len(data)
            dst.addfile(info, io.BytesIO(data))
    with pytest.raises(ExportIntegrityError):
        await EvidenceRestorer(
            InMemoryEvidenceStore(),
            LocalFilesystemBlobStore(tmp_path / "r1"),
            export_root=tmp_path,
        ).restore_tar(tampered_tar)

    evil_tar = tmp_path / "evil.tar"
    with tarfile.open(evil_tar, "w") as archive:
        info = tarfile.TarInfo("../escape.json")
        info.size = 2
        archive.addfile(info, io.BytesIO(b"{}"))
    with pytest.raises(ExportIntegrityError):
        await EvidenceRestorer(
            InMemoryEvidenceStore(),
            LocalFilesystemBlobStore(tmp_path / "r2"),
            export_root=tmp_path,
        ).restore_tar(evil_tar)

    forged_dir = export_root / "forged"
    await service.export_bundles(
        instance_id=INSTANCE_ID,
        evidence_ids=[bundle.evidence_id],
        destination=forged_dir,
        permissions=ALL_PERMISSIONS,
    )
    manifest_path = forged_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["counts"]["artifacts"] = 999
    manifest_path.write_text(json.dumps(manifest))
    with pytest.raises(ExportIntegrityError):
        await EvidenceRestorer(
            InMemoryEvidenceStore(),
            LocalFilesystemBlobStore(tmp_path / "r3"),
            export_root=export_root,
        ).restore_directory(forged_dir)


@pytest.mark.at("AT-005-05")
async def test_allure_projection_links_immutable_artifacts_and_never_passes_incomplete(
    service: EvidenceService,
    store: InMemoryEvidenceStore,
    blob_store: LocalFilesystemBlobStore,
    run_spec_dict: dict,
    evidence_fixtures: Path,
) -> None:
    from qaas.contracts.adapter_spi import Deadline, IdempotencyIdentity, StartRequest

    plan = build_plan(run_spec_dict, evidence_fixtures)
    bundle = await register_complete_run(service, plan, evidence_fixtures)
    first = await service.project_allure(
        instance_id=INSTANCE_ID,
        evidence_id=bundle.evidence_id,
        permissions=ALL_PERMISSIONS,
    )
    second = await service.project_allure(
        instance_id=INSTANCE_ID,
        evidence_id=bundle.evidence_id,
        permissions=ALL_PERMISSIONS,
    )
    assert first.state == "succeeded"
    assert first.provider_handle == second.provider_handle
    projection = await store.get_projection(INSTANCE_ID, bundle.evidence_id, "allure")
    assert projection is not None and projection.uri is not None

    index_key = f"projections/{bundle.evidence_id}/allure/index.html"
    index_html = (await blob_store.read_bytes(index_key)).decode("utf-8")
    assert "<script" not in index_html
    assert bundle.bundle_sha256 in index_html
    for artifact in bundle.artifacts:
        assert artifact.artifact_id in index_html

    result_files = list(
        (
            blob_store.root
            / "projections"
            / bundle.evidence_id
            / "allure"
            / "allure-results"
        ).glob("*-result.json")
    )
    assert len(result_files) == 4  # 2 unit + 2 browser testcases from JUnit XML
    for path in result_files:
        result = json.loads(path.read_text())
        assert result["status"] == "passed"
        assert result["links"][0]["url"].startswith("https://artifacts.instance.local/")

    # Incomplete bundle projects as broken, never passed.
    incomplete_plan = build_plan(run_spec_dict, evidence_fixtures, attempt=2)
    await service.create_plan(
        incomplete_plan,
        instance_id=incomplete_plan.instance_id,
        permissions=ALL_PERMISSIONS,
    )
    from helpers import shard_result

    await service.record_shard_result(
        instance_id=INSTANCE_ID,
        run_id=RUN_ID,
        attempt=2,
        result=shard_result("shard-unit", attempt=2),
        permissions=ALL_PERMISSIONS,
    )
    incomplete = await service.finalize_run(
        instance_id=INSTANCE_ID,
        run_id=RUN_ID,
        attempt=2,
        ended_at="2026-12-16T10:00:00Z",
        requested_status=RunStatus.PASSED,
        permissions=ALL_PERMISSIONS,
    )
    rp = await service.reporting.start(
        StartRequest(
            contract_version="1.1.0",
            identity=IdempotencyIdentity(
                instance_id=INSTANCE_ID,
                run_id=RUN_ID,
                attempt=2,
                idempotency_key=f"{incomplete.evidence_id}:allure",
            ),
            deadline=Deadline(timeout_seconds=30),
            payload={
                "evidence_id": incomplete.evidence_id,
                "projection_kind": "allure",
            },
        )
    )
    assert rp.state == "succeeded"
    broken_results = list(
        (
            blob_store.root
            / "projections"
            / incomplete.evidence_id
            / "allure"
            / "allure-results"
        ).glob("*-result.json")
    )
    assert broken_results
    assert {json.loads(path.read_text())["status"] for path in broken_results} == {
        "broken"
    }

    disabled = await service.reporting.start(
        StartRequest(
            contract_version="1.1.0",
            identity=IdempotencyIdentity(
                instance_id=INSTANCE_ID,
                run_id=RUN_ID,
                attempt=1,
                idempotency_key=f"{bundle.evidence_id}:reportportal",
            ),
            deadline=Deadline(timeout_seconds=30),
            payload={
                "evidence_id": bundle.evidence_id,
                "projection_kind": "reportportal",
            },
        )
    )
    assert disabled.state == "failed"
    assert disabled.error is not None
    assert disabled.error.code == "reportportal_not_configured"
