"""Round-5 regressions: run-lock snapshot guard, restore races, quarantine export."""

from __future__ import annotations

import asyncio
import shutil
from pathlib import Path
from typing import Any

import pytest
from helpers import (
    ALL_PERMISSIONS,
    ARTIFACT_IDS,
    INSTANCE_ID,
    RUN_ID,
    build_plan,
    make_spec,
    open_backend_store,
    open_file_sql_store,
    png_bytes,
    register_complete_run,
    register_shard_results_only,
    start_request,
    upload_artifact,
    zip_bytes,
)
from sqlalchemy import text

from qaas.contracts.common import RunStatus
from qaas.evidence.errors import (
    CompletenessViolationError,
    ExportIntegrityError,
    UploadConflictError,
)
from qaas.evidence.export_restore import EvidenceRestorer
from qaas.evidence.models import ArtifactStatus, HoldScope, HoldType
from qaas.evidence.service import EvidenceService
from qaas.evidence.specs import RunEvidencePlan
from qaas.evidence.storage import LocalFilesystemBlobStore


async def _stage_required(
    svc: EvidenceService,
    plan: RunEvidencePlan,
    evidence_fixtures: Path,
    *,
    omit: frozenset[str] = frozenset(),
) -> None:
    payloads = {
        "unit_junit": (
            "shard-unit",
            "junit_xml",
            "junit.xml",
            "application/xml",
            (evidence_fixtures / "junit-unit.xml").read_bytes(),
        ),
        "unit_log": (
            "shard-unit",
            "log",
            "unit.log",
            "text/plain",
            b"2 passed in 0.50s\n",
        ),
        "browser_junit": (
            "shard-browser",
            "junit_xml",
            "junit.xml",
            "application/xml",
            (evidence_fixtures / "junit-browser.xml").read_bytes(),
        ),
        "browser_shot": (
            "shard-browser",
            "screenshot",
            "final.png",
            "image/png",
            png_bytes(),
        ),
        "browser_trace": (
            "shard-browser",
            "trace",
            "trace.zip",
            "application/zip",
            zip_bytes({"trace.json": b'{"events": []}'}),
        ),
    }
    for key, (shard_id, atype, fname, mtype, data) in payloads.items():
        if key in omit:
            continue
        await upload_artifact(
            svc,
            make_spec(
                data,
                artifact_id=ARTIFACT_IDS[key],
                shard_id=shard_id,
                artifact_type=atype,
                filename=fname,
                media_type=mtype,
            ),
            data,
        )
    await register_shard_results_only(svc, plan)


@pytest.mark.at("AT-005-02")
@pytest.mark.parametrize("backend", ["memory", "sql"])
@pytest.mark.parametrize("late_kind", ["optional", "required"])
async def test_r4_b1_finalize_snapshot_vs_put_lock_order(
    backend: str,
    late_kind: str,
    tmp_path: Path,
    run_spec_dict: dict[str, Any],
    evidence_fixtures: Path,
) -> None:
    async with open_backend_store(backend) as store:
        blobs = LocalFilesystemBlobStore(tmp_path / f"blobs-{backend}-{late_kind}")
        svc = EvidenceService(store, blobs, export_root=tmp_path / f"exp-{backend}")
        plan = build_plan(run_spec_dict, evidence_fixtures)
        await svc.create_plan(
            plan, instance_id=INSTANCE_ID, permissions=ALL_PERMISSIONS
        )

        omit = frozenset({"browser_shot"}) if late_kind == "required" else frozenset()
        await _stage_required(svc, plan, evidence_fixtures, omit=omit)

        if late_kind == "optional":
            late_data = b"optional late artifact\n"
            late_spec = make_spec(
                late_data,
                artifact_id=ARTIFACT_IDS["extra"],
                shard_id="shard-unit",
                artifact_type="other",
                filename="extra.log",
                media_type="text/plain",
            )
            late_id = ARTIFACT_IDS["extra"]
        else:
            late_data = png_bytes()
            late_spec = make_spec(
                late_data,
                artifact_id=ARTIFACT_IDS["browser_shot"],
                shard_id="shard-browser",
                artifact_type="screenshot",
                filename="final.png",
                media_type="image/png",
            )
            late_id = ARTIFACT_IDS["browser_shot"]

        started = await svc.uploads.start(
            start_request(late_spec, idempotency_key=f"idem-r5-late-{late_kind}-01")
        )
        assert started.provider_handle is not None
        uid = started.provider_handle.removeprefix("upl_")
        await svc.uploads.write_chunk(uid, offset=0, data=late_data)

        orig_list = store.list_artifacts
        orig_put = store.put_artifact
        snapshot_done = asyncio.Event()
        put_committed = asyncio.Event()

        async def wrapped_list(*args: Any, **kwargs: Any) -> Any:
            res = await orig_list(*args, **kwargs)
            if kwargs.get("run_id") == RUN_ID and not snapshot_done.is_set():
                snapshot_done.set()
                await asyncio.wait_for(put_committed.wait(), timeout=5)
            return res

        async def wrapped_put(artifact: Any, **kwargs: Any) -> Any:
            res = await orig_put(artifact, **kwargs)
            if artifact.artifact_id == late_id:
                put_committed.set()
            return res

        store.list_artifacts = wrapped_list  # type: ignore[method-assign]
        store.put_artifact = wrapped_put  # type: ignore[method-assign]
        try:
            bundle_res, upload_res = await asyncio.gather(
                svc.finalize_run(
                    instance_id=INSTANCE_ID,
                    run_id=RUN_ID,
                    attempt=1,
                    ended_at="2026-12-16T09:15:00Z",
                    requested_status=RunStatus.PASSED,
                    permissions=ALL_PERMISSIONS,
                ),
                svc.uploads.finalize(uid),
                return_exceptions=True,
            )
        finally:
            store.list_artifacts = orig_list  # type: ignore[method-assign]
            store.put_artifact = orig_put  # type: ignore[method-assign]

        assert not isinstance(bundle_res, BaseException), (
            f"finalize_run failed: {type(bundle_res).__name__}: {bundle_res}"
        )
        assert not isinstance(upload_res, BaseException), (
            f"uploads.finalize failed: {type(upload_res).__name__}: {upload_res}"
        )
        bundle = bundle_res
        late_row = await store.get_artifact(INSTANCE_ID, late_id)
        assert late_row is not None and late_row.status == ArtifactStatus.VERIFIED
        assert late_row.evidence_id == bundle.evidence_id, (
            f"late {late_kind} artifact left unbound: "
            f"evidence_id={late_row.evidence_id}"
        )
        assert late_id in {item.artifact_id for item in bundle.artifacts}
        attempt_artifacts = await store.list_artifacts(
            INSTANCE_ID, run_id=RUN_ID, attempt=1
        )
        unbound = [item for item in attempt_artifacts if item.evidence_id is None]
        assert unbound == []
        assert bundle.status == RunStatus.PASSED
        assert bundle.completeness.complete is True
        await svc.assert_passing(bundle)


@pytest.mark.at("AT-005-02")
@pytest.mark.parametrize("backend", ["memory", "sql"])
async def test_r4_b1_save_bundle_rejects_stale_verified_snapshot_under_lock(
    backend: str,
    tmp_path: Path,
    sample_plan: RunEvidencePlan,
    run_spec_dict: dict[str, Any],
    evidence_fixtures: Path,
) -> None:
    from qaas.contracts.models import EvidenceBundle
    from qaas.evidence.registry import bundle_to_wire, compute_bundle_sha256
    from qaas.evidence.specs import BundleRecord, utc_now

    async with open_backend_store(backend) as store:
        blobs = LocalFilesystemBlobStore(tmp_path / f"stale-blobs-{backend}")
        svc = EvidenceService(store, blobs, export_root=tmp_path)
        await svc.create_plan(sample_plan, permissions=ALL_PERMISSIONS)
        await _stage_required(svc, sample_plan, evidence_fixtures)
        artifacts = await store.list_artifacts(INSTANCE_ID, run_id=RUN_ID, attempt=1)
        stale_ids = [a.artifact_id for a in artifacts[:-1]]

        unsigned: dict[str, Any] = {
            "schema_version": "1.1.0",
            "evidence_id": "88888888-8888-4888-8888-888888888888",
            "instance_id": INSTANCE_ID,
            "run_id": RUN_ID,
            "attempt": 1,
            "run_spec_sha256": sample_plan.run_spec_sha256,
            "status": "passed",
            "shards": [
                {
                    "shard_id": "shard-unit",
                    "attempt": 1,
                    "terminal_classification": "passed",
                    "required_artifacts_present": True,
                    "previous_attempt_id": None,
                },
                {
                    "shard_id": "shard-browser",
                    "attempt": 1,
                    "terminal_classification": "passed",
                    "required_artifacts_present": True,
                    "previous_attempt_id": None,
                },
            ],
            "artifacts": [
                a.to_manifest().model_dump(mode="json") for a in artifacts[:-1]
            ],
            "environment": sample_plan.environment.model_dump(mode="json"),
            "started_at": sample_plan.started_at,
            "ended_at": "2026-12-16T09:15:00Z",
            "completeness": {"complete": True, "missing_required": [], "reasons": []},
        }
        candidate = EvidenceBundle.model_validate(
            {**unsigned, "bundle_sha256": "sha256:" + "0" * 64}
        )
        doc = bundle_to_wire(
            candidate.model_copy(
                update={"bundle_sha256": compute_bundle_sha256(candidate)}
            )
        )
        record = BundleRecord(
            evidence_id=doc["evidence_id"],
            instance_id=INSTANCE_ID,
            run_id=RUN_ID,
            attempt=1,
            bundle=doc,
            finalized_at=utc_now(),
        )
        with pytest.raises(UploadConflictError) as exc_info:
            await store.save_bundle(record, [], artifact_ids=stale_ids)
        assert exc_info.value.code == "bundle_artifacts_changed"
        assert await store.get_bundle_for_attempt(INSTANCE_ID, RUN_ID, 1) is None

        saved = await store.save_bundle(
            record, [], artifact_ids=stale_ids, check_verified_snapshot=False
        )
        assert saved.evidence_id == record.evidence_id


@pytest.mark.at("AT-005-05")
async def test_r4_medium1_concurrent_identical_nullpool_restores_all_converge(
    tmp_path: Path,
    run_spec_dict: dict[str, Any],
    evidence_fixtures: Path,
) -> None:
    src_exp = tmp_path / "src-exp"
    src_exp.mkdir()
    from qaas.evidence.store import InMemoryEvidenceStore

    src_svc = EvidenceService(
        InMemoryEvidenceStore(),
        LocalFilesystemBlobStore(tmp_path / "src-blobs"),
        export_root=src_exp,
    )
    bundle = await register_complete_run(
        src_svc, build_plan(run_spec_dict, evidence_fixtures), evidence_fixtures
    )
    await src_svc.export_bundles(
        instance_id=INSTANCE_ID,
        evidence_ids=[bundle.evidence_id],
        destination=Path("s.tar"),
        permissions=ALL_PERMISSIONS,
    )
    dst_exp = tmp_path / "dst-exp"
    dst_exp.mkdir()
    shutil.copy(src_exp / "s.tar", dst_exp / "s.tar")
    dst_blobs = tmp_path / "dst-blobs"

    async with (
        open_file_sql_store(tmp_path / "db", label="c") as (s1, fk1),
        open_file_sql_store(tmp_path / "db", label="c") as (s2, fk2),
    ):
        v1 = EvidenceService(
            s1, LocalFilesystemBlobStore(dst_blobs), export_root=dst_exp
        )
        v2 = EvidenceService(
            s2, LocalFilesystemBlobStore(dst_blobs), export_root=dst_exp
        )
        results = await asyncio.gather(
            *[
                (v1 if i % 2 == 0 else v2).restore_export(
                    source=Path("s.tar"),
                    permissions=ALL_PERMISSIONS,
                    instance_id=INSTANCE_ID,
                )
                for i in range(4)
            ],
            return_exceptions=True,
        )
        errors = [r for r in results if isinstance(r, BaseException)]
        assert errors == [], f"concurrent restores failed: {errors}"
        assert all(r.status == "verified" for r in results)
        assert fk1 and fk2 and set(fk1) == {1} and set(fk2) == {1}

        artifacts = await s1.list_artifacts(INSTANCE_ID)
        assert len(artifacts) == 5
        blob_files = [p for p in dst_blobs.rglob("*") if p.is_file()]
        assert len(blob_files) == 5, f"expected 5 blobs, found {len(blob_files)}"
        for art in artifacts:
            assert art.evidence_id == bundle.evidence_id
            assert await s1_blobs_ok(v1, art.artifact_id)
            dl = await v1.read_artifact(
                instance_id=INSTANCE_ID,
                artifact_id=art.artifact_id,
                permissions=ALL_PERMISSIONS,
            )
            src_art = await src_svc.store.get_artifact(INSTANCE_ID, art.artifact_id)
            assert src_art is not None
            src_bytes = await src_svc.blobs.read_bytes(src_art.storage_key)
            assert dl.content == src_bytes

        async with s1._sessions() as session:
            fk_check = (await session.execute(text("PRAGMA foreign_key_check"))).all()
            assert fk_check == []


async def s1_blobs_ok(svc: EvidenceService, artifact_id: str) -> bool:
    return await svc.registry.verify_artifact_digest(
        instance_id=INSTANCE_ID, artifact_id=artifact_id
    )


@pytest.mark.at("AT-005-05")
async def test_r4_medium1_failed_racer_never_deletes_winner_owned_blobs(
    tmp_path: Path,
    run_spec_dict: dict[str, Any],
    evidence_fixtures: Path,
) -> None:
    src_exp = tmp_path / "src-exp"
    src_exp.mkdir()
    from qaas.evidence.store import InMemoryEvidenceStore

    src_svc = EvidenceService(
        InMemoryEvidenceStore(),
        LocalFilesystemBlobStore(tmp_path / "src-blobs"),
        export_root=src_exp,
    )
    bundle = await register_complete_run(
        src_svc, build_plan(run_spec_dict, evidence_fixtures), evidence_fixtures
    )
    await src_svc.export_bundles(
        instance_id=INSTANCE_ID,
        evidence_ids=[bundle.evidence_id],
        destination=Path("race-dir"),
        permissions=ALL_PERMISSIONS,
    )
    dst_exp = tmp_path / "dst-exp"
    dst_exp.mkdir()
    shutil.copytree(src_exp / "race-dir", dst_exp / "race-dir")
    shared_blobs = LocalFilesystemBlobStore(tmp_path / "shared-blobs")

    async with (
        open_file_sql_store(tmp_path / "db2", label="w") as (winner_store, _),
        open_file_sql_store(tmp_path / "db2", label="w") as (loser_store, _),
    ):
        winner = EvidenceService(winner_store, shared_blobs, export_root=dst_exp)
        loser = EvidenceService(loser_store, shared_blobs, export_root=dst_exp)
        loser.restorer._in_process_serialization = False
        orig_loser_put = loser_store.put_artifact
        winner_done = asyncio.Event()
        calls = 0

        async def gated_loser_put(artifact: Any, **kwargs: Any) -> Any:
            nonlocal calls
            calls += 1
            if calls == 1:
                await winner_done.wait()
                raise UploadConflictError("concurrent conflicting artifact insert")
            return await orig_loser_put(artifact, **kwargs)

        loser_store.put_artifact = gated_loser_put  # type: ignore[method-assign]
        loser_task = asyncio.create_task(
            loser.restore_export(
                source=Path("race-dir"),
                permissions=ALL_PERMISSIONS,
                instance_id=INSTANCE_ID,
            )
        )
        await asyncio.sleep(0.05)
        win_report = await winner.restore_export(
            source=Path("race-dir"),
            permissions=ALL_PERMISSIONS,
            instance_id=INSTANCE_ID,
        )
        winner_done.set()
        loser_res = await loser_task
        assert win_report.status == "verified"
        if isinstance(loser_res, BaseException):
            pytest.fail(f"loser failed instead of converging: {loser_res}")
        assert loser_res.status == "verified"

        for art in await winner_store.list_artifacts(INSTANCE_ID):
            dl = await winner.read_artifact(
                instance_id=INSTANCE_ID,
                artifact_id=art.artifact_id,
                permissions=ALL_PERMISSIONS,
            )
            assert len(dl.content) == art.size_bytes


@pytest.mark.at("AT-005-05")
@pytest.mark.parametrize("backend", ["memory", "sql"])
@pytest.mark.parametrize("fmt", ["tar", "dir"])
async def test_r4_medium2_default_export_post_finalize_quarantined_roundtrips(
    backend: str,
    fmt: str,
    tmp_path: Path,
    run_spec_dict: dict[str, Any],
    evidence_fixtures: Path,
) -> None:
    async with open_backend_store(backend) as src_store:
        src_exp = tmp_path / f"src-exp-{backend}-{fmt}"
        src_exp.mkdir()
        src_blobs = LocalFilesystemBlobStore(tmp_path / f"src-blobs-{backend}-{fmt}")
        src_svc = EvidenceService(src_store, src_blobs, export_root=src_exp)
        plan1 = build_plan(run_spec_dict, evidence_fixtures, attempt=1)
        await src_svc.create_plan(plan1, permissions=ALL_PERMISSIONS)
        pem = b"-----BEGIN PRIVATE KEY-----\nsynthetic\n-----END PRIVATE KEY-----\n"
        standalone_q = await upload_artifact(
            src_svc,
            make_spec(
                pem,
                artifact_id="cccccccc-0012-4000-8000-000000000012",
                media_type="application/octet-stream",
                filename="standalone-key.bin",
            ),
            pem,
            attempt=1,
        )
        assert standalone_q.status == ArtifactStatus.QUARANTINED
        bundle = await register_complete_run(src_svc, plan1, evidence_fixtures)

        await src_svc.registry.place_hold(
            instance_id=INSTANCE_ID,
            scope=HoldScope.ARTIFACT,
            target_id=ARTIFACT_IDS["browser_shot"],
            hold_type=HoldType.QUARANTINE,
            reason="post-finalization security review",
            created_by="sec",
        )

        dest = Path("default.tar" if fmt == "tar" else "default-dir")
        manifest = await src_svc.export_bundles(
            instance_id=INSTANCE_ID,
            evidence_ids=[bundle.evidence_id],
            destination=dest,
            permissions=ALL_PERMISSIONS,
        )
        assert manifest.counts["quarantined"] == 1
        assert manifest.counts["quarantined_bundle_referenced"] == 1
        assert manifest.counts["quarantined_excluded"] == 1
        exported_ids = {entry.artifact_id for entry in manifest.artifacts}
        assert ARTIFACT_IDS["browser_shot"] in exported_ids
        assert standalone_q.artifact_id not in exported_ids

        async with open_backend_store(backend) as dst_store:
            dst_blobs = LocalFilesystemBlobStore(
                tmp_path / f"dst-blobs-{backend}-{fmt}"
            )
            restorer = EvidenceRestorer(dst_store, dst_blobs, export_root=src_exp)
            if fmt == "tar":
                report = await restorer.restore_tar(
                    dest, caller_instance_id=INSTANCE_ID
                )
            else:
                report = await restorer.restore_directory(
                    dest, caller_instance_id=INSTANCE_ID
                )
            assert report.status == "verified"
            assert report.bundles_restored == 1
            assert report.artifacts_restored == 5

            dst_svc = EvidenceService(dst_store, dst_blobs, export_root=src_exp)
            restored_bundle = await dst_svc.get_bundle(
                instance_id=INSTANCE_ID,
                evidence_id=bundle.evidence_id,
                permissions=ALL_PERMISSIONS,
            )
            assert restored_bundle.bundle_sha256 == bundle.bundle_sha256
            shot = await dst_store.get_artifact(
                INSTANCE_ID, ARTIFACT_IDS["browser_shot"]
            )
            assert shot is not None
            assert shot.status == ArtifactStatus.QUARANTINED
            assert shot.evidence_id == bundle.evidence_id
            assert await dst_blobs.exists(shot.storage_key)
            assert await dst_svc.registry.verify_artifact_digest(
                instance_id=INSTANCE_ID, artifact_id=shot.artifact_id
            )
            with pytest.raises(CompletenessViolationError):
                await dst_svc.assert_passing(restored_bundle)

            holds = await dst_store.list_holds(INSTANCE_ID, active_only=True)
            assert len(holds) == 1 and holds[0].hold_type == HoldType.QUARANTINE
            await dst_svc.registry.release_hold(
                instance_id=INSTANCE_ID,
                hold_id=holds[0].hold_id,
                released_by="sec",
            )
            released_shot = await dst_store.get_artifact(
                INSTANCE_ID, ARTIFACT_IDS["browser_shot"]
            )
            assert released_shot is not None
            assert released_shot.status == ArtifactStatus.VERIFIED
            await dst_svc.assert_passing(restored_bundle)

        full_dest = Path("full.tar" if fmt == "tar" else "full-dir")
        full_manifest = await src_svc.export_bundles(
            instance_id=INSTANCE_ID,
            evidence_ids=[bundle.evidence_id],
            destination=full_dest,
            permissions=ALL_PERMISSIONS,
            include_quarantined=True,
        )
        assert full_manifest.counts["quarantined"] == 2
        assert full_manifest.counts["quarantined_excluded"] == 0
        full_ids = {entry.artifact_id for entry in full_manifest.artifacts}
        assert standalone_q.artifact_id in full_ids
        async with open_backend_store(backend) as full_store:
            full_blobs = LocalFilesystemBlobStore(
                tmp_path / f"full-blobs-{backend}-{fmt}"
            )
            full_restorer = EvidenceRestorer(
                full_store, full_blobs, export_root=src_exp
            )
            if fmt == "tar":
                full_report = await full_restorer.restore_tar(
                    full_dest, caller_instance_id=INSTANCE_ID
                )
            else:
                full_report = await full_restorer.restore_directory(
                    full_dest, caller_instance_id=INSTANCE_ID
                )
            assert full_report.status == "verified"
            assert full_report.artifacts_restored == 6


@pytest.mark.at("AT-005-05")
async def test_r4_medium1_cross_process_audit_insert_race_converges(
    tmp_path: Path,
    sample_plan: RunEvidencePlan,
    evidence_fixtures: Path,
) -> None:
    from unittest.mock import AsyncMock, MagicMock

    from qaas.evidence.specs import EvidenceDefect, utc_now
    from qaas.evidence.store import (
        _ACTIVE_RESTORE_JOURNAL,
        InMemoryEvidenceStore,
    )

    src_exp = tmp_path / "audit-race-exp"
    src_exp.mkdir()
    src_blobs = LocalFilesystemBlobStore(tmp_path / "audit-race-src-blobs")
    src_svc = EvidenceService(InMemoryEvidenceStore(), src_blobs, export_root=src_exp)
    bundle = await register_complete_run(src_svc, sample_plan, evidence_fixtures)
    await src_svc.registry.place_hold(
        instance_id=INSTANCE_ID,
        scope=HoldScope.BUNDLE,
        target_id=bundle.evidence_id,
        hold_type=HoldType.LEGAL,
        reason="audit race legal hold",
        created_by="legal",
    )
    await src_svc.store.add_defect(
        EvidenceDefect(
            instance_id=INSTANCE_ID,
            run_id=RUN_ID,
            attempt=1,
            evidence_id=bundle.evidence_id,
            defect_type="mime_mismatch",
            severity="warning",
            action="recorded_missing",
            detail={"reason": "synthetic audit race defect"},
            created_at=utc_now(),
        )
    )
    await src_svc.export_bundles(
        instance_id=INSTANCE_ID,
        evidence_ids=[bundle.evidence_id],
        destination=Path("audit-race-dir"),
        permissions=ALL_PERMISSIONS,
    )

    async with open_backend_store("sql") as store:
        dst_blobs = LocalFilesystemBlobStore(tmp_path / "audit-race-dst-blobs")
        restorer = EvidenceRestorer(store, dst_blobs, export_root=src_exp)
        orig_add_defect = store.add_defect
        calls = 0

        async def cross_process_add_defect(defect: EvidenceDefect) -> None:
            nonlocal calls
            calls += 1
            if calls == 1:
                token = _ACTIVE_RESTORE_JOURNAL.set(None)
                try:
                    await orig_add_defect(defect)
                finally:
                    _ACTIVE_RESTORE_JOURNAL.reset(token)
                raise UploadConflictError("concurrent conflicting defect insert")
            await orig_add_defect(defect)

        store.add_defect = cross_process_add_defect  # type: ignore[method-assign]
        report = await restorer.restore_directory(Path("audit-race-dir"))
        assert report.status == "verified"
        assert calls >= 2
        assert len(await store.list_defects(INSTANCE_ID)) >= 1
        assert len(await store.list_holds(INSTANCE_ID)) == 1
        for art in await store.list_artifacts(INSTANCE_ID):
            assert await store.storage_keys_in_use([art.storage_key]) == {
                art.storage_key
            }
            assert await dst_blobs.exists(art.storage_key)

    session = AsyncMock()
    session.get = AsyncMock(return_value=None)
    session.scalar = AsyncMock(return_value=None)
    session.add = MagicMock()
    session.flush = AsyncMock(
        side_effect=__import__(
            "sqlalchemy.exc", fromlist=["IntegrityError"]
        ).IntegrityError("INSERT", {}, Exception("UNIQUE constraint failed"))
    )

    class _Ctx:
        async def __aenter__(self) -> Any:
            return session

        async def __aexit__(self, *args: Any) -> None:
            return None

    factory = MagicMock(return_value=_Ctx())
    factory.begin = MagicMock(return_value=_Ctx())
    factory.kw = {}
    from qaas.evidence.specs import RetentionDecision
    from qaas.evidence.store import SqlAlchemyEvidenceStore

    sql_db = SqlAlchemyEvidenceStore(factory)
    now = utc_now()
    with pytest.raises(UploadConflictError, match="concurrent conflicting"):
        await sql_db.add_defect(
            EvidenceDefect(
                instance_id=INSTANCE_ID,
                run_id=RUN_ID,
                attempt=1,
                defect_type="mime_mismatch",
                severity="critical",
                action="rejected",
                detail={},
                created_at=now,
            )
        )
    with pytest.raises(UploadConflictError, match="concurrent conflicting"):
        await sql_db.add_retention_decision(
            RetentionDecision(
                artifact_id=ARTIFACT_IDS["extra"],
                instance_id=INSTANCE_ID,
                action="retained",
                reason="r",
                policy="90d",
                evaluated_at=now,
            )
        )

    from sqlalchemy.exc import IntegrityError

    from qaas.evidence.models import HoldScope as _HoldScope
    from qaas.evidence.models import HoldType as _HoldType
    from qaas.evidence.specs import EvidenceHold

    commit_exc = IntegrityError("INSERT", {}, Exception("UNIQUE constraint failed"))

    class _CommitFailCtx:
        async def __aenter__(self) -> Any:
            session.flush = AsyncMock()
            return session

        async def __aexit__(self, exc_type: Any, *args: Any) -> None:
            if exc_type is None:
                raise commit_exc

    commit_factory = MagicMock(return_value=_CommitFailCtx())
    commit_factory.begin = MagicMock(return_value=_CommitFailCtx())
    commit_factory.kw = {}
    commit_db = SqlAlchemyEvidenceStore(commit_factory)
    with pytest.raises(UploadConflictError, match="concurrent conflicting"):
        await commit_db.put_hold(
            EvidenceHold(
                instance_id=INSTANCE_ID,
                scope=_HoldScope.BUNDLE,
                target_id=bundle.evidence_id,
                hold_type=_HoldType.LEGAL,
                reason="legal",
                created_by="legal",
                created_at=now,
            )
        )


__all__ = ["ExportIntegrityError"]
