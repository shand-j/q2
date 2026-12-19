"""Round-6 regressions: zero-mock cross-process restore binding & plan insert races."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from helpers import (
    ALL_PERMISSIONS,
    ARTIFACT_IDS,
    INSTANCE_ID,
    OTHER_INSTANCE_ID,
    RUN_ID,
    build_plan,
    make_spec,
    open_backend_store,
    open_file_sql_store,
    register_complete_run,
)
from sqlalchemy.exc import IntegrityError

from qaas.contracts.canonical import sha256_digest
from qaas.evidence.errors import (
    CrossInstanceAccessError,
    EvidenceImmutableError,
    ExportIntegrityError,
    UploadConflictError,
)
from qaas.evidence.export_restore import _is_concurrent_restore_race
from qaas.evidence.service import EvidenceService
from qaas.evidence.specs import RunEvidencePlan, StoredArtifact, utc_now
from qaas.evidence.storage import LocalFilesystemBlobStore
from qaas.evidence.store import (
    _ACTIVE_RESTORE_JOURNAL,
    InMemoryEvidenceStore,
    SqlAlchemyEvidenceStore,
)


@pytest.mark.at("AT-005-05")
async def test_r5_b1_zero_mock_nullpool_cross_process_restore_converges(
    tmp_path: Path,
    run_spec_dict: dict[str, Any],
    evidence_fixtures: Path,
) -> None:
    src_exp = tmp_path / "src-exp"
    src_exp.mkdir()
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
        open_file_sql_store(tmp_path / "db", label="w") as (winner_st, _),
        open_file_sql_store(tmp_path / "db", label="w") as (loser_st, _),
    ):
        winner = EvidenceService(
            winner_st, LocalFilesystemBlobStore(dst_blobs), export_root=dst_exp
        )
        loser = EvidenceService(
            loser_st, LocalFilesystemBlobStore(dst_blobs), export_root=dst_exp
        )
        winner.restorer._in_process_serialization = False
        loser.restorer._in_process_serialization = False

        real_put = loser_st.put_artifact
        gated = False

        async def scheduling_gate(artifact: StoredArtifact) -> StoredArtifact:
            nonlocal gated
            if not gated:
                gated = True
                rep = await winner.restore_export(
                    source=Path("s.tar"),
                    permissions=ALL_PERMISSIONS,
                    instance_id=INSTANCE_ID,
                )
                assert rep.status == "verified"
            return await real_put(artifact)

        loser_st.put_artifact = scheduling_gate  # type: ignore[method-assign]
        report = await loser.restore_export(
            source=Path("s.tar"),
            permissions=ALL_PERMISSIONS,
            instance_id=INSTANCE_ID,
        )
        assert report.status == "verified"
        assert report.bundles_restored == 1
        assert report.artifacts_restored == 5

        artifacts = await winner_st.list_artifacts(INSTANCE_ID)
        assert len(artifacts) == 5
        assert all(a.evidence_id == bundle.evidence_id for a in artifacts)
        assert len([p for p in dst_blobs.rglob("*") if p.is_file()]) == 5
        for art in artifacts:
            dl = await loser.read_artifact(
                instance_id=INSTANCE_ID,
                artifact_id=art.artifact_id,
                permissions=ALL_PERMISSIONS,
            )
            assert sha256_digest(dl.content) == art.digest
        async with winner_st._sessions() as session:
            from sqlalchemy import text

            assert (await session.execute(text("PRAGMA foreign_key_check"))).all() == []


@pytest.mark.at("AT-005-05")
async def test_r5_b1_zero_mock_memory_cross_process_restore_converges(
    tmp_path: Path,
    run_spec_dict: dict[str, Any],
    evidence_fixtures: Path,
) -> None:
    store = InMemoryEvidenceStore()
    src_exp = tmp_path / "mem-exp"
    src_exp.mkdir()
    shared_blobs = LocalFilesystemBlobStore(tmp_path / "mem-blobs")
    src_svc = EvidenceService(
        InMemoryEvidenceStore(), shared_blobs, export_root=src_exp
    )
    winner = EvidenceService(store, shared_blobs, export_root=src_exp)
    loser = EvidenceService(store, shared_blobs, export_root=src_exp)
    winner.restorer._in_process_serialization = False
    loser.restorer._in_process_serialization = False

    bundle = await register_complete_run(
        src_svc, build_plan(run_spec_dict, evidence_fixtures), evidence_fixtures
    )
    await src_svc.export_bundles(
        instance_id=INSTANCE_ID,
        evidence_ids=[bundle.evidence_id],
        destination=Path("s.tar"),
        permissions=ALL_PERMISSIONS,
    )

    real_put = store.put_artifact
    gated = False

    async def scheduling_gate(artifact: StoredArtifact) -> StoredArtifact:
        nonlocal gated
        if not gated:
            gated = True
            rep = await winner.restore_export(
                source=Path("s.tar"),
                permissions=ALL_PERMISSIONS,
                instance_id=INSTANCE_ID,
            )
            assert rep.status == "verified"
        return await real_put(artifact)

    store.put_artifact = scheduling_gate  # type: ignore[method-assign]
    report = await loser.restore_export(
        source=Path("s.tar"),
        permissions=ALL_PERMISSIONS,
        instance_id=INSTANCE_ID,
    )
    assert report.status == "verified"
    artifacts = await store.list_artifacts(INSTANCE_ID)
    assert len(artifacts) == 5
    assert all(a.evidence_id == bundle.evidence_id for a in artifacts)


@pytest.mark.at("AT-005-02")
@pytest.mark.parametrize("backend", ["memory", "sql"])
async def test_r5_b1_put_artifact_adopts_identical_binding_and_rejects_conflicts(
    backend: str,
    tmp_path: Path,
) -> None:
    async with open_backend_store(backend) as store:
        now = utc_now()
        bound = StoredArtifact(
            artifact_id=ARTIFACT_IDS["extra"],
            instance_id=INSTANCE_ID,
            run_id=RUN_ID,
            attempt=1,
            evidence_id="88888888-8888-4888-8888-888888888888",
            shard_id="shard-unit",
            artifact_type="log",
            uri="file:///bound",
            storage_key="originals/bound.log",
            filename="bound.log",
            media_type="text/plain",
            size_bytes=4,
            digest=sha256_digest(b"same"),
            declared_digest=sha256_digest(b"same"),
            classification="synthetic",
            retention="90d",
            status="verified",
            created_at=now,
            updated_at=now,
        )
        await store.put_artifact(bound.model_copy(update={"evidence_id": None}))
        from qaas.evidence.specs import BundleRecord

        await store.save_bundle(
            BundleRecord(
                evidence_id=bound.evidence_id,
                instance_id=INSTANCE_ID,
                run_id=RUN_ID,
                attempt=1,
                bundle={
                    "schema_version": "1.1.0",
                    "evidence_id": bound.evidence_id,
                    "instance_id": INSTANCE_ID,
                    "run_id": RUN_ID,
                    "attempt": 1,
                    "run_spec_sha256": "sha256:" + "a" * 64,
                    "status": "incomplete",
                    "shards": [],
                    "artifacts": [],
                    "environment": {
                        "images": ["ghcr.io/x/y@sha256:" + "a" * 64],
                        "dependencies": [],
                        "runtime": {"language": "python", "version": "3.11"},
                        "network_policy": "netpol",
                        "data_snapshot": None,
                    },
                    "started_at": "2026-12-16T09:00:00Z",
                    "ended_at": "2026-12-16T09:15:00Z",
                    "completeness": {
                        "complete": False,
                        "missing_required": ["shard:x:terminal_result"],
                        "reasons": ["x"],
                    },
                    "bundle_sha256": "sha256:" + "8" * 64,
                },
                finalized_at=now,
            ),
            [],
            artifact_ids=[bound.artifact_id],
            check_verified_snapshot=False,
        )

        adopted = await store.put_artifact(
            bound.model_copy(update={"evidence_id": None})
        )
        assert adopted.evidence_id == bound.evidence_id
        reloaded = await store.get_artifact(INSTANCE_ID, bound.artifact_id)
        assert reloaded is not None and reloaded.evidence_id == bound.evidence_id

        with pytest.raises(EvidenceImmutableError):
            await store.put_artifact(
                bound.model_copy(
                    update={"evidence_id": "99999999-9999-4999-8999-999999999999"}
                )
            )
        with pytest.raises(UploadConflictError):
            await store.put_artifact(
                bound.model_copy(
                    update={"evidence_id": None, "digest": sha256_digest(b"other")}
                )
            )
        with pytest.raises(CrossInstanceAccessError):
            await store.put_artifact(
                bound.model_copy(
                    update={"evidence_id": None, "instance_id": OTHER_INSTANCE_ID}
                )
            )


@pytest.mark.at("AT-005-05")
async def test_r5_b1_conflicting_rebind_during_restore_fails_closed(
    tmp_path: Path,
    run_spec_dict: dict[str, Any],
    evidence_fixtures: Path,
) -> None:
    src_exp = tmp_path / "conflict-exp"
    src_exp.mkdir()
    src_blobs = LocalFilesystemBlobStore(tmp_path / "conflict-src-blobs")
    src_svc = EvidenceService(InMemoryEvidenceStore(), src_blobs, export_root=src_exp)
    bundle = await register_complete_run(
        src_svc, build_plan(run_spec_dict, evidence_fixtures), evidence_fixtures
    )
    await src_svc.export_bundles(
        instance_id=INSTANCE_ID,
        evidence_ids=[bundle.evidence_id],
        destination=Path("c.tar"),
        permissions=ALL_PERMISSIONS,
    )
    dst_exp = tmp_path / "conflict-dst-exp"
    dst_exp.mkdir()
    shutil.copy(src_exp / "c.tar", dst_exp / "c.tar")

    async with open_backend_store("sql") as store:
        dst_blobs = LocalFilesystemBlobStore(tmp_path / "conflict-dst-blobs")
        svc = EvidenceService(store, dst_blobs, export_root=dst_exp)
        svc.restorer._in_process_serialization = False
        real_put = store.put_artifact
        done = False

        async def rebind_to_other_bundle(artifact: StoredArtifact) -> StoredArtifact:
            nonlocal done
            if not done and artifact.artifact_id == ARTIFACT_IDS["unit_junit"]:
                done = True
                other_bundle_id = "99999999-9999-4999-8999-999999999999"
                doc = {
                    "schema_version": "1.1.0",
                    "evidence_id": other_bundle_id,
                    "instance_id": INSTANCE_ID,
                    "run_id": RUN_ID,
                    "attempt": 1,
                    "run_spec_sha256": bundle.run_spec_sha256,
                    "status": "incomplete",
                    "shards": [],
                    "artifacts": [],
                    "environment": bundle.environment.model_dump(mode="json"),
                    "started_at": bundle.started_at,
                    "ended_at": bundle.ended_at,
                    "completeness": {
                        "complete": False,
                        "missing_required": ["shard:x:terminal_result"],
                        "reasons": ["x"],
                    },
                    "bundle_sha256": "sha256:" + "7" * 64,
                }
                from qaas.evidence.specs import BundleRecord

                token = _ACTIVE_RESTORE_JOURNAL.set(None)
                try:
                    await store.save_bundle(
                        BundleRecord(
                            evidence_id=other_bundle_id,
                            instance_id=INSTANCE_ID,
                            run_id=RUN_ID,
                            attempt=1,
                            bundle=doc,
                            finalized_at=utc_now(),
                        ),
                        [],
                        artifact_ids=[],
                        check_verified_snapshot=False,
                    )
                    await store.put_artifact(
                        artifact.model_copy(update={"evidence_id": other_bundle_id})
                    )
                finally:
                    _ACTIVE_RESTORE_JOURNAL.reset(token)
            return await real_put(artifact)

        store.put_artifact = rebind_to_other_bundle  # type: ignore[method-assign]
        with pytest.raises(ExportIntegrityError):
            await svc.restore_export(
                source=Path("c.tar"),
                permissions=ALL_PERMISSIONS,
                instance_id=INSTANCE_ID,
            )
        kept = await store.get_artifact(INSTANCE_ID, ARTIFACT_IDS["unit_junit"])
        assert kept is not None
        assert kept.evidence_id == "99999999-9999-4999-8999-999999999999"
        assert await dst_blobs.exists(kept.storage_key)
        assert await store.get_bundle_for_attempt(INSTANCE_ID, RUN_ID, 1) is not None


@pytest.mark.at("AT-005-05")
async def test_r5_b1_upsert_plan_commit_integrity_error_maps_to_conflict(
    sample_plan: RunEvidencePlan,
) -> None:
    session = AsyncMock()
    session.get = AsyncMock(return_value=None)
    session.scalar = AsyncMock(return_value=None)
    session.add = MagicMock()
    session.flush = AsyncMock()

    commit_exc = IntegrityError(
        "INSERT INTO evidence.evidence_runs",
        {},
        Exception('duplicate key value violates unique constraint "pk_evidence_runs"'),
    )

    class _CommitFailCtx:
        async def __aenter__(self) -> Any:
            return session

        async def __aexit__(self, exc_type: Any, *args: Any) -> None:
            if exc_type is None:
                raise commit_exc

    factory = MagicMock(return_value=_CommitFailCtx())
    factory.begin = MagicMock(return_value=_CommitFailCtx())
    factory.kw = {}
    db = SqlAlchemyEvidenceStore(factory)
    with pytest.raises(
        UploadConflictError, match="concurrent conflicting plan insert"
    ) as exc_info:
        await db.upsert_plan(sample_plan)
    assert _is_concurrent_restore_race(exc_info.value) is True


@pytest.mark.at("AT-005-05")
async def test_r5_b1_cross_process_plan_insert_race_converges(
    tmp_path: Path,
    sample_plan: RunEvidencePlan,
    evidence_fixtures: Path,
) -> None:
    src_exp = tmp_path / "plan-race-exp"
    src_exp.mkdir()
    src_svc = EvidenceService(
        InMemoryEvidenceStore(),
        LocalFilesystemBlobStore(tmp_path / "plan-race-src-blobs"),
        export_root=src_exp,
    )
    bundle = await register_complete_run(src_svc, sample_plan, evidence_fixtures)
    await src_svc.export_bundles(
        instance_id=INSTANCE_ID,
        evidence_ids=[bundle.evidence_id],
        destination=Path("p.tar"),
        permissions=ALL_PERMISSIONS,
    )
    dst_exp = tmp_path / "plan-race-dst-exp"
    dst_exp.mkdir()
    shutil.copy(src_exp / "p.tar", dst_exp / "p.tar")

    async with open_backend_store("sql") as store:
        dst_blobs = LocalFilesystemBlobStore(tmp_path / "plan-race-dst-blobs")
        svc = EvidenceService(store, dst_blobs, export_root=dst_exp)
        svc.restorer._in_process_serialization = False
        orig_upsert = store.upsert_plan
        calls = 0

        async def racing_upsert(plan: RunEvidencePlan) -> None:
            nonlocal calls
            calls += 1
            if calls == 1:
                token = _ACTIVE_RESTORE_JOURNAL.set(None)
                try:
                    await orig_upsert(plan)
                finally:
                    _ACTIVE_RESTORE_JOURNAL.reset(token)
                raise UploadConflictError("concurrent conflicting plan insert")
            await orig_upsert(plan)

        store.upsert_plan = racing_upsert  # type: ignore[method-assign]
        report = await svc.restore_export(
            source=Path("p.tar"),
            permissions=ALL_PERMISSIONS,
            instance_id=INSTANCE_ID,
        )
        assert report.status == "verified"
        assert calls >= 2
        assert await store.get_plan(INSTANCE_ID, RUN_ID, 1) is not None
        assert len(await store.list_artifacts(INSTANCE_ID)) == 5
        assert make_spec(b"x") is not None
