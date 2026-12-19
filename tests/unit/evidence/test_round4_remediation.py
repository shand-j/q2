"""Round-4 regression tests for persistence, concurrency, and restore blockers."""

from __future__ import annotations

import asyncio
import copy
import inspect
import io
import json
import tarfile
from datetime import timedelta
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import NAMESPACE_URL, uuid4, uuid5

import pytest
from fastapi import FastAPI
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
    open_sql_store,
    png_bytes,
    register_complete_run,
    register_shard_results_only,
    shard_result,
    start_request,
    zip_bytes,
)
from sqlalchemy import text
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import IntegrityError

from qaas.contracts.adapter_spi import ReconcileRequest
from qaas.contracts.canonical import canonical_sha256, sha256_digest
from qaas.evidence.completeness import assert_passing_qualification
from qaas.evidence.errors import (
    CompletenessViolationError,
    CrossInstanceAccessError,
    ExportIntegrityError,
    UploadConflictError,
)
from qaas.evidence.export_restore import EvidenceExporter, EvidenceRestorer
from qaas.evidence.models import (
    ArtifactStatus,
    DefectAction,
    DefectSeverity,
    DefectType,
    EvidenceBundleRow,
    EvidenceRunRow,
    HoldScope,
    HoldType,
    RetentionAction,
)
from qaas.evidence.registry import EvidenceRegistry
from qaas.evidence.router import Principal, build_evidence_router
from qaas.evidence.service import EvidenceService
from qaas.evidence.specs import (
    BundleRecord,
    EvidenceDefect,
    ProposalEvidenceRef,
    RetentionDecision,
    RunEvidencePlan,
    StoredArtifact,
    new_id,
    utc_now,
)
from qaas.evidence.storage import LocalFilesystemBlobStore
from qaas.evidence.store import (
    InMemoryEvidenceStore,
    SqlAlchemyEvidenceStore,
)


def _minimal_bundle(
    *,
    run_id: str,
    attempt: int = 1,
    instance_id: str = INSTANCE_ID,
    evidence_id: str | None = None,
    digest_char: str = "3",
    with_unit_shard: bool = False,
) -> BundleRecord:
    now = utc_now()
    stamp = now.isoformat().replace("+00:00", "Z")
    eid = evidence_id or new_id()
    shards = (
        [
            {
                "shard_id": "shard-unit",
                "attempt": attempt,
                "terminal_classification": "passed",
                "required_artifacts_present": True,
                "previous_attempt_id": None,
            }
        ]
        if with_unit_shard
        else []
    )
    doc: dict[str, Any] = {
        "schema_version": "1.1.0",
        "evidence_id": eid,
        "instance_id": instance_id,
        "run_id": run_id,
        "attempt": attempt,
        "run_spec_sha256": "sha256:" + "a" * 64,
        "status": "incomplete",
        "shards": shards,
        "artifacts": [],
        "environment": {},
        "started_at": stamp,
        "ended_at": stamp,
        "completeness": {"complete": False, "missing_required": [], "reasons": []},
        "bundle_sha256": "sha256:" + digest_char * 64,
    }
    return BundleRecord(
        evidence_id=eid,
        instance_id=instance_id,
        run_id=run_id,
        attempt=attempt,
        bundle=doc,
        finalized_at=now,
    )


def _stored_artifact(
    *,
    artifact_id: str,
    instance_id: str = INSTANCE_ID,
    run_id: str = RUN_ID,
    attempt: int = 1,
    payload: bytes = b"plain log\n",
    storage_key: str | None = None,
) -> StoredArtifact:
    now = utc_now()
    digest = sha256_digest(payload)
    return StoredArtifact(
        artifact_id=artifact_id,
        instance_id=instance_id,
        run_id=run_id,
        attempt=attempt,
        shard_id="shard-unit",
        artifact_type="log",
        uri=f"file:///synthetic/{artifact_id}",
        storage_key=storage_key or f"originals/synthetic/{artifact_id}",
        filename="output.log",
        media_type="text/plain",
        size_bytes=len(payload),
        digest=digest,
        declared_digest=digest,
        classification="synthetic",
        retention="90d",
        status=ArtifactStatus.VERIFIED,
        created_at=now,
        updated_at=now,
    )


@pytest.mark.at("AT-005-02")
async def test_rb1_shared_sql_helpers_enforce_foreign_keys(
    sql_store: SqlAlchemyEvidenceStore,
) -> None:
    async with sql_store._sessions() as session:
        assert (await session.execute(text("PRAGMA foreign_keys"))).scalar() == 1

    async with open_sql_store() as helper_store, helper_store._sessions() as session:
        assert (await session.execute(text("PRAGMA foreign_keys"))).scalar() == 1
        with pytest.raises(IntegrityError):
            await session.execute(
                text(
                    "INSERT INTO evidence.evidence_artifacts "
                    "(artifact_id, instance_id, run_id, attempt, evidence_id, "
                    "shard_id, artifact_type, uri, storage_key, filename, media_type, "
                    "size_bytes, digest, declared_digest, classification, retention, "
                    "status, created_at, updated_at) VALUES "
                    "('fk-probe', :inst, :run, 1, 'missing-bundle', 'shard-unit', "
                    "'log', 'file:///x', 'originals/fk-probe', 'x.log', 'text/plain', "
                    "1, :digest, :digest, 'synthetic', '90d', 'verified', "
                    "'2026-01-01', '2026-01-01')"
                ),
                {
                    "inst": INSTANCE_ID,
                    "run": RUN_ID,
                    "digest": sha256_digest(b"x"),
                },
            )


@pytest.mark.at("AT-005-02")
async def test_rb1_finalize_and_bound_save_on_file_sql_multiple_fk_connections(
    tmp_path: Path,
    run_spec_dict: dict[str, Any],
    evidence_fixtures: Path,
) -> None:
    async with open_file_sql_store(tmp_path / "file-sql", label="rb1") as (
        store,
        fk_values,
    ):
        blobs = LocalFilesystemBlobStore(tmp_path / "blobs")
        svc = EvidenceService(store, blobs, export_root=tmp_path / "exports")
        plan = build_plan(run_spec_dict, evidence_fixtures)

        bundle = await register_complete_run(svc, plan, evidence_fixtures)
        assert bundle.status.value == "passed"
        assert len(bundle.artifacts) > 0
        for manifest in bundle.artifacts:
            art = await store.get_artifact(INSTANCE_ID, manifest.artifact_id)
            assert art is not None and art.evidence_id == bundle.evidence_id

        assert len(fk_values) >= 5, "expected multiple physical SQLite connections"
        assert set(fk_values) == {1}

        async def check_connection() -> int:
            async with store._sessions() as session:
                fk = (await session.execute(text("PRAGMA foreign_keys"))).scalar()
                await session.execute(text("SELECT 1 FROM evidence.evidence_bundles"))
                return int(fk)

        assert set(await asyncio.gather(*(check_connection() for _ in range(8)))) == {1}
        assert set(fk_values) == {1} and len(fk_values) >= 20
        async with store._sessions() as session:
            violations = (await session.execute(text("PRAGMA foreign_key_check"))).all()
            assert violations == []


@pytest.mark.at("AT-005-02")
@pytest.mark.parametrize("backend", ["memory", "sql"])
async def test_rb2_bind_unbound_positive_and_idempotent(
    backend: str, tmp_path: Path
) -> None:
    async with open_backend_store(backend) as store:
        b1 = _minimal_bundle(run_id=RUN_ID, digest_char="4")
        a1 = _stored_artifact(
            artifact_id=new_id(), storage_key=f"originals/t/{new_id()}"
        )
        a2 = _stored_artifact(
            artifact_id=new_id(), storage_key=f"originals/t/{new_id()}"
        )
        await store.put_artifact(a1)
        await store.put_artifact(a2)
        await store.save_bundle(
            b1,
            [shard_result("shard-unit")],
            artifact_ids=[],
            check_verified_snapshot=False,
        )

        ids = [a1.artifact_id, a2.artifact_id]
        await store.bind_artifacts_to_bundle(b1.evidence_id, ids)
        for aid in ids:
            loaded = await store.get_artifact(INSTANCE_ID, aid)
            assert loaded is not None and loaded.evidence_id == b1.evidence_id
        await store.bind_artifacts_to_bundle(b1.evidence_id, ids)
        assert await store.list_artifacts(INSTANCE_ID, evidence_id=b1.evidence_id)


@pytest.mark.at("AT-005-02")
@pytest.mark.parametrize("backend", ["memory", "sql"])
async def test_rb2_multi_id_bind_failure_atomic_and_specific(
    backend: str, tmp_path: Path
) -> None:
    async with open_backend_store(backend) as store:
        b1 = _minimal_bundle(run_id=RUN_ID, digest_char="5")
        a1 = _stored_artifact(
            artifact_id=new_id(), storage_key=f"originals/u/{new_id()}"
        )
        foreign = _stored_artifact(
            artifact_id=new_id(),
            instance_id=OTHER_INSTANCE_ID,
            storage_key=f"originals/u/{new_id()}",
        )
        await store.put_artifact(a1)
        await store.put_artifact(foreign)
        await store.save_bundle(b1, [], artifact_ids=[], check_verified_snapshot=False)

        for bad_id, exc_type in (
            (foreign.artifact_id, CrossInstanceAccessError),
            (new_id(), CrossInstanceAccessError),
        ):
            with pytest.raises(exc_type, match="foreign"):
                await store.bind_artifacts_to_bundle(
                    b1.evidence_id, [a1.artifact_id, bad_id]
                )
            untouched = await store.get_artifact(INSTANCE_ID, a1.artifact_id)
            assert untouched is not None and untouched.evidence_id is None

        await store.bind_artifacts_to_bundle(b1.evidence_id, [a1.artifact_id])
        bound = await store.get_artifact(INSTANCE_ID, a1.artifact_id)
        assert bound is not None and bound.evidence_id == b1.evidence_id


@pytest.mark.at("AT-005-02")
@pytest.mark.parametrize("backend", ["memory", "sql"])
@pytest.mark.parametrize("payload_kind", ["json", "html", "log"])
async def test_rb3_transformed_artifact_double_finalize_reconcile_restart(
    backend: str, payload_kind: str, tmp_path: Path
) -> None:
    payloads = {
        "json": (
            b'{"password": 123456789, "ok": true}',
            "data.json",
            "application/json",
            b"123456789",
        ),
        "html": (
            b'<html><body><script>alert(1)</script><p onclick="x()">Hi</p></body></html>',  # noqa: E501
            "report.html",
            "text/html",
            b"alert(1)",
        ),
        "log": (
            b"token = ghp_abcdefghijklmnopqrstuvwxyz1234567890\n",
            "run.log",
            "text/plain",
            b"ghp_",
        ),
    }
    data, filename, media_type, forbidden = payloads[payload_kind]
    async with open_backend_store(backend) as store:
        blobs = LocalFilesystemBlobStore(tmp_path / f"blobs-{backend}-{payload_kind}")
        svc = EvidenceService(store, blobs, export_root=tmp_path)
        spec = make_spec(
            data,
            artifact_id=new_id(),
            filename=filename,
            media_type=media_type,
            artifact_type="log",
        )
        req1 = start_request(spec, idempotency_key=f"idem-rb3-first-{uuid4().hex[:12]}")
        started = await svc.uploads.start(req1)
        assert started.provider_handle is not None
        uid = started.provider_handle.removeprefix("upl_")
        await svc.uploads.write_chunk(uid, offset=0, data=data)
        art1 = await svc.uploads.finalize(uid)
        assert art1.status == ArtifactStatus.VERIFIED
        assert art1.digest != spec.digest
        assert art1.declared_digest == spec.digest
        assert art1.size_bytes != spec.size_bytes

        art_again = await svc.uploads.finalize(uid)
        assert art_again.artifact_id == art1.artifact_id
        assert art_again.digest == art1.digest
        assert art_again.storage_key == art1.storage_key

        rec = await svc.storage_adapter.reconcile(
            ReconcileRequest(
                contract_version="1.1.0",
                identity=req1.identity,
                provider_handle=f"upl_{uid}",
                reason="post-SUCCEEDED reconcile",
            )
        )
        assert rec.state == "succeeded", rec.state

        req2 = start_request(
            spec, idempotency_key=f"idem-rb3-restart-{uuid4().hex[:12]}"
        )
        started2 = await svc.uploads.start(req2)
        assert started2.provider_handle is not None
        uid2 = started2.provider_handle.removeprefix("upl_")
        assert uid2 != uid
        await svc.uploads.write_chunk(uid2, offset=0, data=data)
        art_from_second = await svc.uploads.finalize(uid2)
        assert art_from_second.artifact_id == art1.artifact_id
        assert art_from_second.digest == art1.digest

        rows = [
            a
            for a in await store.list_artifacts(INSTANCE_ID)
            if a.artifact_id == spec.artifact_id
        ]
        assert len(rows) == 1
        download = await svc.read_artifact(
            instance_id=INSTANCE_ID,
            artifact_id=art1.artifact_id,
            permissions=ALL_PERMISSIONS,
        )
        assert sha256_digest(download.content) == art1.digest
        assert forbidden not in download.content

        other_data = data + b" different-tail"
        other_spec = make_spec(
            other_data,
            artifact_id=spec.artifact_id,
            filename=filename,
            media_type=media_type,
            artifact_type="log",
        )
        with pytest.raises(UploadConflictError):
            await svc.uploads.start(
                start_request(
                    other_spec,
                    idempotency_key=f"idem-rb3-conflict-{uuid4().hex[:12]}",
                )
            )


@pytest.mark.at("AT-005-02")
@pytest.mark.parametrize("backend", ["memory", "sql"])
async def test_rb4_deterministic_interleaving_preserves_winner_blob(
    backend: str, tmp_path: Path
) -> None:
    async with open_backend_store(backend) as store:
        blobs = LocalFilesystemBlobStore(tmp_path / f"det-blobs-{backend}")
        svc = EvidenceService(store, blobs, export_root=tmp_path)
        data = b'{"password": 123456789, "ok": true}'
        spec_a = make_spec(
            data,
            artifact_id=new_id(),
            filename="data.json",
            media_type="application/json",
            artifact_type="log",
        )
        spec_b = make_spec(
            data,
            artifact_id=spec_a.artifact_id,
            filename="data.json",
            media_type="application/octet-stream",
            artifact_type="log",
        )
        sa = await svc.uploads.start(
            start_request(spec_a, idempotency_key="idem-r4-det-a-000001")
        )
        sb = await svc.uploads.start(
            start_request(spec_b, idempotency_key="idem-r4-det-b-000001")
        )
        uid_a = sa.provider_handle.removeprefix("upl_")
        uid_b = sb.provider_handle.removeprefix("upl_")
        await svc.uploads.write_chunk(uid_a, offset=0, data=data)
        await svc.uploads.write_chunk(uid_b, offset=0, data=data)

        orig_inspect = svc.uploads.inspector.inspect_stream
        orig_put = store.put_artifact
        b_in_inspect = asyncio.Event()
        a_claimed = asyncio.Event()

        async def wrapped_inspect(
            chunks: Any, *, spec: Any, declared_digest: Any = None
        ) -> Any:
            if spec.media_type == "application/octet-stream":
                b_in_inspect.set()
                await a_claimed.wait()
            return await orig_inspect(
                chunks, spec=spec, declared_digest=declared_digest
            )

        async def wrapped_put(artifact: StoredArtifact) -> StoredArtifact:
            stored = await orig_put(artifact)
            if artifact.media_type == "application/json":
                a_claimed.set()
            return stored

        with (
            patch.object(
                svc.uploads.inspector, "inspect_stream", side_effect=wrapped_inspect
            ),
            patch.object(store, "put_artifact", side_effect=wrapped_put),
        ):
            task_b = asyncio.create_task(svc.uploads.finalize(uid_b))
            await asyncio.wait_for(b_in_inspect.wait(), timeout=10)
            task_a = asyncio.create_task(svc.uploads.finalize(uid_a))
            res_a = await asyncio.wait_for(task_a, timeout=10)
            res_b = (await asyncio.gather(task_b, return_exceptions=True))[0]

        assert isinstance(res_b, UploadConflictError), repr(res_b)
        row = await store.get_artifact(INSTANCE_ID, spec_a.artifact_id)
        assert row is not None and row.media_type == "application/json"
        blob = await blobs.read_bytes(row.storage_key)
        assert sha256_digest(blob) == row.digest and len(blob) == row.size_bytes
        assert b"123456789" not in blob
        assert res_a.digest == row.digest
        download = await svc.read_artifact(
            instance_id=INSTANCE_ID,
            artifact_id=row.artifact_id,
            permissions=ALL_PERMISSIONS,
        )
        assert download.content == blob


@pytest.mark.at("AT-005-02")
@pytest.mark.parametrize("backend", ["memory", "sql"])
@pytest.mark.parametrize("scenario", ["mixed_media", "same_media", "conflict_bytes"])
async def test_rb4_50_plain_gather_concurrent_finalize_trials(
    backend: str, scenario: str, tmp_path: Path
) -> None:
    trials = 50
    base_dir = tmp_path / f"{backend}-{scenario}"

    async def run_suite(store: Any, blobs: LocalFilesystemBlobStore) -> None:
        svc = EvidenceService(store, blobs, export_root=base_dir / "exports")
        all_upload_ids: list[str] = []
        for index in range(trials):
            aid = new_id()
            if scenario == "mixed_media":
                payload_a = b'{"password": 123456789, "ok": true}'
                payload_b = payload_a
                spec_a = make_spec(
                    payload_a,
                    artifact_id=aid,
                    filename="data.json",
                    media_type="application/json",
                    artifact_type="log",
                )
                spec_b = make_spec(
                    payload_b,
                    artifact_id=aid,
                    filename="data.json",
                    media_type="application/octet-stream",
                    artifact_type="log",
                )
            elif scenario == "same_media":
                payload_a = b'{"password": 123456789, "ok": true}'
                payload_b = payload_a
                spec_a = make_spec(
                    payload_a,
                    artifact_id=aid,
                    filename="data.json",
                    media_type="application/json",
                    artifact_type="log",
                )
                spec_b = spec_a
            else:
                payload_a = f"plain payload variant A {index}\n".encode()
                payload_b = (
                    f"plain payload variant B {index} with different length\n".encode()
                )
                spec_a = make_spec(payload_a, artifact_id=aid, filename="out.log")
                spec_b = make_spec(payload_b, artifact_id=aid, filename="out.log")

            sa = await svc.uploads.start(
                start_request(
                    spec_a, idempotency_key=f"idem-r4-{scenario}-a-{index:04d}"
                )
            )
            sb = await svc.uploads.start(
                start_request(
                    spec_b, idempotency_key=f"idem-r4-{scenario}-b-{index:04d}"
                )
            )
            ua = sa.provider_handle.removeprefix("upl_")
            ub = sb.provider_handle.removeprefix("upl_")
            all_upload_ids.extend([ua, ub])
            await svc.uploads.write_chunk(ua, offset=0, data=payload_a)
            await svc.uploads.write_chunk(ub, offset=0, data=payload_b)

            results = await asyncio.gather(
                svc.uploads.finalize(ua),
                svc.uploads.finalize(ub),
                return_exceptions=True,
            )
            committed = await store.get_artifact(INSTANCE_ID, aid)
            assert committed is not None, f"trial {index}: no committed artifact row"
            blob = await blobs.read_bytes(committed.storage_key)
            assert len(blob) == committed.size_bytes
            assert sha256_digest(blob) == committed.digest

            if scenario == "same_media":
                assert all(isinstance(r, StoredArtifact) for r in results), results
            else:
                successes = [r for r in results if isinstance(r, StoredArtifact)]
                conflicts = [r for r in results if isinstance(r, UploadConflictError)]
                assert len(successes) == 1 and len(conflicts) == 1, results
                assert successes[0].artifact_id == aid
                if (
                    scenario == "mixed_media"
                    and committed.media_type == "application/json"
                ):
                    assert b"123456789" not in blob
                if scenario == "conflict_bytes":
                    winner_bytes = (
                        payload_a
                        if sha256_digest(payload_a) == committed.declared_digest
                        else payload_b
                    )
                    assert blob == winner_bytes

            rows_for_aid = [
                a
                for a in await store.list_artifacts(INSTANCE_ID)
                if a.artifact_id == aid
            ]
            assert len(rows_for_aid) == 1

        referenced_keys = {
            a.storage_key for a in await store.list_artifacts(INSTANCE_ID)
        }
        for upload_id in all_upload_ids:
            referenced_keys.update(
                p.storage_key for p in await store.list_upload_parts(upload_id)
            )
        disk_files = {
            path.relative_to(blobs.root).as_posix()
            for path in blobs.root.rglob("*")
            if path.is_file()
        }
        assert disk_files == referenced_keys, (
            f"unreferenced or missing blobs: extra={disk_files - referenced_keys}, "
            f"missing={referenced_keys - disk_files}"
        )
        assert not any("sanitized-" in key for key in disk_files)

    if backend == "memory":
        blobs = LocalFilesystemBlobStore(base_dir / "blobs")
        await run_suite(InMemoryEvidenceStore(), blobs)
    else:
        async with open_file_sql_store(base_dir / "sql", label="rb4") as (
            store,
            fk_values,
        ):
            await run_suite(store, LocalFilesystemBlobStore(base_dir / "blobs"))
            assert fk_values and set(fk_values) == {1}
            async with store._sessions() as session:
                assert (
                    await session.execute(text("PRAGMA foreign_keys"))
                ).scalar() == 1


class _RecordingSession:
    def __init__(
        self,
        run_row: EvidenceRunRow | None,
        artifact_row: StoredArtifact,
        *,
        return_artifact_on_get: bool = False,
    ) -> None:
        self.run_row = run_row
        self.artifact_row = artifact_row
        self.return_artifact_on_get = return_artifact_on_get
        self.statements: list[Any] = []
        self.added: list[str] = []
        self.flushes = 0

    async def scalar(self, stmt: Any) -> Any:
        self.statements.append(stmt)
        entity = stmt.column_descriptions[0]["entity"]
        if entity is EvidenceRunRow:
            return self.run_row
        return None

    async def scalars(self, stmt: Any) -> Any:
        self.statements.append(stmt)
        ids = [self.artifact_row.artifact_id] if self.return_artifact_on_get else []
        return MagicMock(
            __iter__=MagicMock(return_value=iter(ids)),
            all=MagicMock(return_value=ids),
        )

    async def get(self, model: Any, key: Any, **kwargs: Any) -> Any:
        self.statements.append(("get", model.__tablename__))
        if (
            self.return_artifact_on_get
            and model.__tablename__ == "evidence_artifacts"
            and key == self.artifact_row.artifact_id
        ):
            from qaas.evidence.models import EvidenceArtifactRow

            row = EvidenceArtifactRow(
                artifact_id=self.artifact_row.artifact_id,
                instance_id=self.artifact_row.instance_id,
                run_id=self.artifact_row.run_id,
                attempt=self.artifact_row.attempt,
                evidence_id=None,
                shard_id=self.artifact_row.shard_id,
                artifact_type=self.artifact_row.artifact_type,
                uri=self.artifact_row.uri,
                storage_key=self.artifact_row.storage_key,
                filename=self.artifact_row.filename,
                media_type=self.artifact_row.media_type,
                size_bytes=self.artifact_row.size_bytes,
                digest=self.artifact_row.digest,
                declared_digest=self.artifact_row.declared_digest,
                classification=self.artifact_row.classification.value,
                retention=self.artifact_row.retention,
                status=self.artifact_row.status.value,
                created_at=self.artifact_row.created_at,
                updated_at=self.artifact_row.updated_at,
            )
            return row
        return None

    async def execute(self, stmt: Any) -> Any:
        self.statements.append(stmt)
        return MagicMock(rowcount=1)

    def add(self, row: Any) -> None:
        self.added.append(type(row).__name__)

    async def flush(self) -> None:
        self.flushes += 1


class _RecordingFactory:
    def __init__(self, session: _RecordingSession) -> None:
        self.session = session
        self.kw: dict[str, Any] = {}

    def begin(self) -> Any:
        session = self.session

        class _Ctx:
            async def __aenter__(self) -> _RecordingSession:
                return session

            async def __aexit__(self, *args: Any) -> None:
                return None

        return _Ctx()

    def __call__(self) -> Any:
        return self.begin()


def _is_run_lock_select(item: Any) -> bool:
    if not isinstance(item, object) or isinstance(item, tuple):
        return False
    try:
        sql = str(item.compile(dialect=postgresql.dialect()))
    except Exception:
        return False
    return "evidence.evidence_runs" in sql and sql.rstrip().endswith("FOR UPDATE")


@pytest.mark.at("AT-005-02")
async def test_rb5_pg_run_row_for_update_emitted_before_bundle_check() -> None:
    run_row = EvidenceRunRow(
        run_id=RUN_ID,
        instance_id=INSTANCE_ID,
        attempt=1,
        run_spec_sha256="sha256:" + "a" * 64,
        status="running",
        plan={},
        started_at=utc_now(),
        created_at=utc_now(),
        updated_at=utc_now(),
    )
    art = _stored_artifact(artifact_id=new_id())

    put_session = _RecordingSession(run_row, art)
    put_db = SqlAlchemyEvidenceStore(_RecordingFactory(put_session))  # type: ignore[arg-type]
    await put_db.put_artifact(art)
    put_lock_indices = [
        i for i, item in enumerate(put_session.statements) if _is_run_lock_select(item)
    ]
    assert put_lock_indices, (
        "put_artifact never issued SELECT ... FOR UPDATE on run row"
    )
    assert _is_run_lock_select(put_session.statements[0]), (
        "run row FOR UPDATE lock must be acquired before other statements"
    )

    bundle_session = _RecordingSession(run_row, art, return_artifact_on_get=True)
    bundle_db = SqlAlchemyEvidenceStore(_RecordingFactory(bundle_session))  # type: ignore[arg-type]
    record = _minimal_bundle(run_id=RUN_ID, digest_char="6")
    await bundle_db.save_bundle(record, [], artifact_ids=[art.artifact_id])
    assert bundle_session.statements, "save_bundle issued no queries"
    assert _is_run_lock_select(bundle_session.statements[0]), (
        "save_bundle must lock EvidenceRunRow FOR UPDATE before checking bundle"
    )
    bundle_select_indices = [
        i
        for i, stmt in enumerate(bundle_session.statements)
        if not isinstance(stmt, tuple)
        and getattr(stmt, "column_descriptions", [{}])[0].get("entity")
        is EvidenceBundleRow
    ]
    assert bundle_select_indices and bundle_select_indices[0] > 0

    bind_session = _RecordingSession(run_row, art, return_artifact_on_get=True)
    bind_db = SqlAlchemyEvidenceStore(_RecordingFactory(bind_session))  # type: ignore[arg-type]
    orig_get = bind_session.get

    async def bind_get(model: Any, key: Any, **kwargs: Any) -> Any:
        if model is EvidenceBundleRow:
            return EvidenceBundleRow(
                evidence_id=record.evidence_id,
                instance_id=record.instance_id,
                run_id=record.run_id,
                attempt=record.attempt,
                run_spec_sha256="sha256:" + "a" * 64,
                status="incomplete",
                bundle_sha256=record.bundle["bundle_sha256"],
                document=record.bundle,
                completeness=record.bundle["completeness"],
                started_at=utc_now(),
                ended_at=utc_now(),
                finalized_at=utc_now(),
            )
        return await orig_get(model, key, **kwargs)

    bind_session.get = bind_get  # type: ignore[method-assign]
    await bind_db.bind_artifacts_to_bundle(record.evidence_id, [art.artifact_id])
    assert any(_is_run_lock_select(item) for item in bind_session.statements), (
        "bind_artifacts_to_bundle must lock the shared run row"
    )

    from qaas.evidence.store import SqlAlchemyEvidenceStore as _StoreCls

    for method_name in ("put_artifact", "save_bundle", "bind_artifacts_to_bundle"):
        source = inspect.getsource(getattr(_StoreCls, method_name))
        assert "with_for_update" in source and "EvidenceRunRow" in source


async def _upload_for_plan(
    svc: EvidenceService, plan: RunEvidencePlan, spec: Any, data: bytes
) -> StoredArtifact:
    req = start_request(
        spec,
        idempotency_key=f"idem-{spec.artifact_id}-{uuid4().hex[:8]}",
        instance_id=plan.instance_id,
        run_id=plan.run_id,
        attempt=plan.attempt,
    )
    started = await svc.uploads.start(req)
    assert started.provider_handle is not None
    uid = started.provider_handle.removeprefix("upl_")
    await svc.uploads.write_chunk(uid, offset=0, data=data)
    return await svc.uploads.finalize(uid)


async def _register_fresh_run(
    svc: EvidenceService, plan: RunEvidencePlan, evidence_fixtures: Path
) -> Any:
    await svc.create_plan(
        plan, instance_id=plan.instance_id, permissions=ALL_PERMISSIONS
    )
    items = (
        (
            "junit.xml",
            "application/xml",
            "junit_xml",
            "shard-unit",
            (evidence_fixtures / "junit-unit.xml").read_bytes(),
        ),
        ("unit.log", "text/plain", "log", "shard-unit", b"2 passed in 0.50s\n"),
        (
            "junit.xml",
            "application/xml",
            "junit_xml",
            "shard-browser",
            (evidence_fixtures / "junit-browser.xml").read_bytes(),
        ),
        ("final.png", "image/png", "screenshot", "shard-browser", png_bytes()),
        (
            "trace.zip",
            "application/zip",
            "trace",
            "shard-browser",
            zip_bytes({"trace.json": b'{"events": []}'}),
        ),
    )
    for filename, media_type, artifact_type, shard_id, payload in items:
        spec = make_spec(
            payload,
            artifact_id=str(
                uuid5(
                    NAMESPACE_URL,
                    f"{plan.run_id}:{shard_id}:{filename}:{artifact_type}",
                )
            ),
            shard_id=shard_id,
            artifact_type=artifact_type,
            filename=filename,
            media_type=media_type,
        )
        await _upload_for_plan(svc, plan, spec, payload)
    await register_shard_results_only(svc, plan)
    return await svc.finalize_run(
        instance_id=plan.instance_id,
        run_id=plan.run_id,
        attempt=plan.attempt,
        ended_at="2026-12-16T09:15:00Z",
        requested_status="passed",
        permissions=ALL_PERMISSIONS,
    )


async def _build_restore_exports(
    base: Path,
    run_spec_dict: dict[str, Any],
    evidence_fixtures: Path,
) -> dict[str, Any]:
    export_root = base / "exports"
    export_root.mkdir(parents=True, exist_ok=True)
    src_blobs = LocalFilesystemBlobStore(base / "src-blobs")
    src_store = InMemoryEvidenceStore()
    src_svc = EvidenceService(src_store, src_blobs, export_root=export_root)
    plan1 = build_plan(run_spec_dict, evidence_fixtures)
    b1 = await register_complete_run(src_svc, plan1, evidence_fixtures)

    d1_id = new_id()
    await src_store.add_defect(
        EvidenceDefect(
            defect_id=d1_id,
            instance_id=INSTANCE_ID,
            run_id=plan1.run_id,
            attempt=1,
            evidence_id=b1.evidence_id,
            defect_type=DefectType.MISSING_ARTIFACT,
            severity=DefectSeverity.WARNING,
            action=DefectAction.RECORDED_MISSING,
            detail={"reason": "synthetic pre-existing export defect"},
            created_at=utc_now(),
        )
    )
    shared_pid = new_id()
    await src_store.link_proposal(
        ProposalEvidenceRef(
            proposal_id=shared_pid,
            evidence_id=b1.evidence_id,
            instance_id=INSTANCE_ID,
            proposal_status="draft",
            updated_at=utc_now(),
        )
    )
    r1_id = new_id()
    await src_store.add_retention_decision(
        RetentionDecision(
            decision_id=r1_id,
            artifact_id=ARTIFACT_IDS["unit_log"],
            instance_id=INSTANCE_ID,
            action=RetentionAction.RETAINED,
            reason="synthetic export retention one",
            policy="90d",
            evaluated_at=utc_now(),
        )
    )
    h1 = await src_svc.registry.place_hold(
        instance_id=INSTANCE_ID,
        scope="bundle",
        target_id=b1.evidence_id,
        hold_type="legal",
        reason="synthetic legal hold",
        created_by="r4-test",
    )
    exporter = EvidenceExporter(src_store, src_blobs, export_root=export_root)
    e1_dir = export_root / "e1"
    await exporter.export_directory(
        instance_id=INSTANCE_ID,
        evidence_ids=[b1.evidence_id],
        destination=e1_dir,
    )

    rs2 = copy.deepcopy(run_spec_dict)
    rs2["run_id"] = str(uuid4())
    plan2 = build_plan(rs2, evidence_fixtures)
    b2 = await _register_fresh_run(src_svc, plan2, evidence_fixtures)

    d2_id = new_id()
    await src_store.add_defect(
        EvidenceDefect(
            defect_id=d2_id,
            instance_id=INSTANCE_ID,
            run_id=plan2.run_id,
            attempt=1,
            evidence_id=b2.evidence_id,
            defect_type=DefectType.MISSING_ARTIFACT,
            severity=DefectSeverity.WARNING,
            action=DefectAction.RECORDED_MISSING,
            detail={"reason": "synthetic new export defect"},
            created_at=utc_now(),
        )
    )
    await src_store.link_proposal(
        ProposalEvidenceRef(
            proposal_id=shared_pid,
            evidence_id=b2.evidence_id,
            instance_id=INSTANCE_ID,
            proposal_status="draft",
            updated_at=utc_now(),
        )
    )
    new_only_pid = new_id()
    await src_store.link_proposal(
        ProposalEvidenceRef(
            proposal_id=new_only_pid,
            evidence_id=b2.evidence_id,
            instance_id=INSTANCE_ID,
            proposal_status="draft",
            updated_at=utc_now(),
        )
    )
    r2_id = new_id()
    await src_store.add_retention_decision(
        RetentionDecision(
            decision_id=r2_id,
            artifact_id=b2.artifacts[0].artifact_id,
            instance_id=INSTANCE_ID,
            action=RetentionAction.RETAINED,
            reason="synthetic new export retention",
            policy="90d",
            evaluated_at=utc_now(),
        )
    )
    h2 = await src_svc.registry.place_hold(
        instance_id=INSTANCE_ID,
        scope="bundle",
        target_id=b2.evidence_id,
        hold_type="legal",
        reason="synthetic second legal hold",
        created_by="r4-test",
    )
    e2_dir = export_root / "e2"
    manifest2 = await exporter.export_directory(
        instance_id=INSTANCE_ID,
        evidence_ids=[b1.evidence_id, b2.evidence_id],
        destination=e2_dir,
    )
    return {
        "export_root": export_root,
        "src_store": src_store,
        "e1_dir": e1_dir,
        "e2_dir": e2_dir,
        "plan1": plan1,
        "plan2": plan2,
        "b1": b1,
        "b2": b2,
        "d1_id": d1_id,
        "d2_id": d2_id,
        "r1_id": r1_id,
        "r2_id": r2_id,
        "h1_id": h1.hold_id,
        "h2_id": h2.hold_id,
        "shared_pid": shared_pid,
        "new_only_pid": new_only_pid,
        "manifest2": manifest2,
    }


def _sorted_dumps(items: list[Any], key: str) -> list[dict[str, Any]]:
    return [
        item.model_dump(mode="json")
        for item in sorted(items, key=lambda m: getattr(m, key))
    ]


async def _full_snapshot(store: Any, run1: str, run2: str) -> dict[str, Any]:
    plans = {}
    for run_id in (run1, run2):
        plan = await store.get_plan(INSTANCE_ID, run_id, 1)
        plans[run_id] = plan.model_dump(mode="json") if plan is not None else None
    bundles = {}
    for run_id in (run1, run2):
        bundle = await store.get_bundle_for_attempt(INSTANCE_ID, run_id, 1)
        bundles[run_id] = bundle.model_dump(mode="json") if bundle is not None else None
    proposals = sorted(
        (
            p.model_dump(mode="json")
            for p in await store.list_proposal_refs(INSTANCE_ID)
        ),
        key=lambda d: (d["proposal_id"], d["evidence_id"]),
    )
    return {
        "artifacts": _sorted_dumps(
            await store.list_artifacts(INSTANCE_ID), "artifact_id"
        ),
        "defects": _sorted_dumps(await store.list_defects(INSTANCE_ID), "defect_id"),
        "holds": _sorted_dumps(
            await store.list_holds(INSTANCE_ID, active_only=False), "hold_id"
        ),
        "proposals": proposals,
        "retention": sorted(
            (
                r.model_dump(mode="json")
                for r in await store.list_retention_decisions(INSTANCE_ID)
            ),
            key=lambda d: d["decision_id"],
        ),
        "plans": plans,
        "bundles": bundles,
    }


def _blob_snapshot(blobs: LocalFilesystemBlobStore) -> dict[str, bytes]:
    return {
        p.relative_to(blobs.root).as_posix(): p.read_bytes()
        for p in blobs.root.rglob("*")
        if p.is_file()
    }


@pytest.mark.at("AT-005-05")
@pytest.mark.parametrize("backend", ["memory", "sql"])
async def test_rb6_exact_same_store_repeat_restore_unchanged(
    backend: str, tmp_path: Path, run_spec_dict: dict[str, Any], evidence_fixtures: Path
) -> None:
    fixture = await _build_restore_exports(
        tmp_path / "src", run_spec_dict, evidence_fixtures
    )
    async with open_backend_store(backend) as store:
        blobs = LocalFilesystemBlobStore(tmp_path / f"target-blobs-{backend}")
        restorer = EvidenceRestorer(store, blobs, export_root=fixture["export_root"])
        r1 = await restorer.restore_directory(fixture["e1_dir"])
        assert r1.status == "verified"
        snap1 = await _full_snapshot(store, RUN_ID, fixture["plan2"].run_id)
        blobs1 = _blob_snapshot(blobs)

        r2 = await restorer.restore_directory(fixture["e1_dir"])
        assert r2.status == "verified"
        snap2 = await _full_snapshot(store, RUN_ID, fixture["plan2"].run_id)
        blobs2 = _blob_snapshot(blobs)
        assert snap2 == snap1, (
            "second identical restore mutated or duplicated table rows"
        )
        assert blobs2 == blobs1, "second identical restore changed target blob set"


@pytest.mark.at("AT-005-05")
@pytest.mark.parametrize("backend", ["memory", "sql"])
@pytest.mark.parametrize(
    "stage", ["plan_upsert", "save_bundle", "defect", "proposal", "retention"]
)
async def test_rb6_late_failure_on_non_fresh_target_preserves_preexisting(
    backend: str,
    stage: str,
    tmp_path: Path,
    run_spec_dict: dict[str, Any],
    evidence_fixtures: Path,
) -> None:
    fixture = await _build_restore_exports(
        tmp_path / f"src-{backend}-{stage}", run_spec_dict, evidence_fixtures
    )
    async with open_backend_store(backend) as store:
        blobs = LocalFilesystemBlobStore(tmp_path / f"blobs-{backend}-{stage}")
        restorer = EvidenceRestorer(store, blobs, export_root=fixture["export_root"])
        first = await restorer.restore_directory(fixture["e1_dir"])
        assert first.status == "verified"

        other_run = str(uuid4())
        other_bundle = _minimal_bundle(
            run_id=other_run, digest_char="7", evidence_id=new_id()
        )
        await store.save_bundle(other_bundle, [], artifact_ids=[])

        accepted_at = utc_now()
        await store.link_proposal(
            ProposalEvidenceRef(
                proposal_id=fixture["shared_pid"],
                evidence_id=fixture["b1"].evidence_id,
                instance_id=INSTANCE_ID,
                proposal_status="accepted",
                updated_at=accepted_at,
            )
        )
        await store.link_proposal(
            ProposalEvidenceRef(
                proposal_id=fixture["shared_pid"],
                evidence_id=other_bundle.evidence_id,
                instance_id=INSTANCE_ID,
                proposal_status="accepted",
                updated_at=accepted_at,
            )
        )
        target_only_defect_id = new_id()
        await store.add_defect(
            EvidenceDefect(
                defect_id=target_only_defect_id,
                instance_id=INSTANCE_ID,
                run_id=RUN_ID,
                attempt=1,
                defect_type=DefectType.MISSING_ARTIFACT,
                severity=DefectSeverity.WARNING,
                action=DefectAction.RECORDED_MISSING,
                detail={"reason": "target-only audit row must survive"},
                created_at=utc_now(),
            )
        )
        target_only_ret_id = new_id()
        await store.add_retention_decision(
            RetentionDecision(
                decision_id=target_only_ret_id,
                artifact_id=ARTIFACT_IDS["unit_log"],
                instance_id=INSTANCE_ID,
                action=RetentionAction.RETAINED,
                reason="target-only retention row must survive",
                policy="90d",
                evaluated_at=utc_now(),
            )
        )

        before = await _full_snapshot(store, RUN_ID, fixture["plan2"].run_id)
        blobs_before = _blob_snapshot(blobs)
        fired = {"hit": False}

        orig_upsert = store.upsert_plan
        orig_save = store.save_bundle
        orig_defect = store.add_defect
        orig_link = store.link_proposal
        orig_ret = store.add_retention_decision

        async def fail_upsert(plan: RunEvidencePlan) -> None:
            await orig_upsert(plan)
            if plan.run_id == fixture["plan2"].run_id:
                fired["hit"] = True
                raise RuntimeError("injected after plan upsert committed")

        save_calls = {"count": 0}
        bundle_total = len(fixture["manifest2"].bundles)

        async def fail_save(
            record: BundleRecord, shards: Any, **kwargs: Any
        ) -> BundleRecord:
            saved = await orig_save(record, shards, **kwargs)
            save_calls["count"] += 1
            if save_calls["count"] == bundle_total:
                fired["hit"] = True
                raise RuntimeError("injected after all save_bundle calls committed")
            return saved

        async def fail_defect(defect: EvidenceDefect) -> None:
            await orig_defect(defect)
            if defect.defect_id == fixture["d2_id"]:
                fired["hit"] = True
                raise RuntimeError("injected after new defect committed")

        async def fail_link(ref: ProposalEvidenceRef) -> None:
            await orig_link(ref)
            if ref.proposal_id == fixture["new_only_pid"]:
                fired["hit"] = True
                raise RuntimeError("injected after new proposal link committed")

        async def fail_ret(decision: RetentionDecision) -> None:
            await orig_ret(decision)
            if decision.decision_id == fixture["r2_id"]:
                fired["hit"] = True
                raise RuntimeError("injected after new retention decision committed")

        wrappers = {
            "plan_upsert": ("upsert_plan", fail_upsert),
            "save_bundle": ("save_bundle", fail_save),
            "defect": ("add_defect", fail_defect),
            "proposal": ("link_proposal", fail_link),
            "retention": ("add_retention_decision", fail_ret),
        }
        attr, side_effect = wrappers[stage]
        with (
            patch.object(store, attr, side_effect=side_effect),
            pytest.raises(ExportIntegrityError),
        ):
            await restorer.restore_directory(fixture["e2_dir"])

        assert fired["hit"], f"failure hook at {stage} never fired"
        after = await _full_snapshot(store, RUN_ID, fixture["plan2"].run_id)
        assert after == before, (
            f"rollback altered pre-existing or left new rows at {stage}"
        )
        assert _blob_snapshot(blobs) == blobs_before, (
            f"rollback left new blobs or deleted pre-existing blobs at {stage}"
        )


@pytest.mark.at("AT-005-05")
@pytest.mark.parametrize("backend", ["memory", "sql"])
@pytest.mark.parametrize("conflict_kind", ["plan", "defect", "retention"])
async def test_rb6_conflicting_preexisting_rows_rejected_before_any_write(
    conflict_kind: str,
    backend: str,
    tmp_path: Path,
    run_spec_dict: dict[str, Any],
    evidence_fixtures: Path,
) -> None:
    fixture = await _build_restore_exports(
        tmp_path / f"src-{backend}-conflict-{conflict_kind}",
        run_spec_dict,
        evidence_fixtures,
    )
    async with open_backend_store(backend) as store:
        blobs = LocalFilesystemBlobStore(tmp_path / f"blobs-{backend}-{conflict_kind}")
        if conflict_kind == "plan":
            divergent = fixture["plan1"].model_copy(update={"retention": "45d"})
            await store.upsert_plan(divergent)
        elif conflict_kind == "defect":
            src_defect = next(
                d
                for d in await fixture["src_store"].list_defects(INSTANCE_ID)
                if d.defect_id == fixture["d1_id"]
            )
            await store.add_defect(
                src_defect.model_copy(
                    update={"evidence_id": None, "detail": {"reason": "conflict"}}
                )
            )
        else:
            src_dec = next(
                r
                for r in await fixture["src_store"].list_retention_decisions(
                    INSTANCE_ID
                )
                if r.decision_id == fixture["r1_id"]
            )
            await store.add_retention_decision(
                src_dec.model_copy(update={"reason": "conflicting retention reason"})
            )

        before = await _full_snapshot(store, RUN_ID, fixture["plan2"].run_id)
        write_calls = {"blobs": 0, "db": 0}
        orig_write_stream = blobs.write_stream

        async def counting_write(*args: Any, **kwargs: Any) -> Any:
            write_calls["blobs"] += 1
            return await orig_write_stream(*args, **kwargs)

        async def counting_db(*args: Any, **kwargs: Any) -> Any:
            write_calls["db"] += 1
            raise AssertionError(
                "DB write method called before pre-validation completed"
            )

        restorer = EvidenceRestorer(store, blobs, export_root=fixture["export_root"])
        with (
            patch.object(blobs, "write_stream", side_effect=counting_write),
            patch.object(store, "save_bundle", side_effect=counting_db),
            patch.object(store, "put_artifact", side_effect=counting_db),
            patch.object(store, "upsert_plan", side_effect=counting_db),
            patch.object(store, "add_defect", side_effect=counting_db),
            patch.object(store, "add_retention_decision", side_effect=counting_db),
            patch.object(store, "link_proposal", side_effect=counting_db),
            patch.object(store, "put_hold", side_effect=counting_db),
            pytest.raises(ExportIntegrityError),
        ):
            await restorer.restore_directory(fixture["e1_dir"])

        assert write_calls == {"blobs": 0, "db": 0}, write_calls
        assert _blob_snapshot(blobs) == {}
        assert await _full_snapshot(store, RUN_ID, fixture["plan2"].run_id) == before


@pytest.mark.at("AT-005-05")
@pytest.mark.parametrize("backend", ["memory", "sql"])
async def test_rb6_rollback_and_blob_cleanup_failures_not_suppressed(
    backend: str, tmp_path: Path, run_spec_dict: dict[str, Any], evidence_fixtures: Path
) -> None:
    fixture = await _build_restore_exports(
        tmp_path / f"src-{backend}-comp", run_spec_dict, evidence_fixtures
    )
    for failure_mode in ("rollback_store", "blob_cleanup"):
        async with open_backend_store(backend) as store:
            blobs = LocalFilesystemBlobStore(
                tmp_path / f"blobs-{backend}-{failure_mode}"
            )
            restorer = EvidenceRestorer(
                store, blobs, export_root=fixture["export_root"]
            )
            orig_save = store.save_bundle

            async def save_then_fail(
                record: BundleRecord,
                shards: Any,
                _orig: Any = orig_save,
                **kwargs: Any,
            ) -> BundleRecord:
                await _orig(record, shards, **kwargs)
                raise RuntimeError("original injected restore failure")

            if failure_mode == "rollback_store":
                rollback_mock = AsyncMock(
                    side_effect=RuntimeError(
                        "rollback failed at /tmp/internal/server.sqlite"
                    )
                )
                with (
                    patch.object(store, "save_bundle", side_effect=save_then_fail),
                    patch.object(store, "rollback_restore", rollback_mock),
                    pytest.raises(ExportIntegrityError) as exc_info,
                ):
                    await restorer.restore_directory(fixture["e1_dir"])
                msg = str(exc_info.value)
                assert "rollback" in msg.lower() and "RuntimeError" in msg
                assert "/tmp/" not in msg and "server.sqlite" not in msg
                assert rollback_mock.await_count == 1
                assert getattr(exc_info.value, "original_error", None) is not None
                assert getattr(exc_info.value, "compensation_errors", [])

            else:
                rollback_spy = AsyncMock(wraps=store.rollback_restore)

                async def failing_delete(key: str) -> bool:
                    raise OSError("disk failure at /tmp/internal/blob-path")

                with (
                    patch.object(store, "save_bundle", side_effect=save_then_fail),
                    patch.object(store, "rollback_restore", rollback_spy),
                    patch.object(blobs, "delete", side_effect=failing_delete),
                    pytest.raises(ExportIntegrityError) as exc_info,
                ):
                    await restorer.restore_directory(fixture["e1_dir"])
                msg = str(exc_info.value)
                assert "blob" in msg.lower() and "OSError" in msg
                assert "/tmp/" not in msg and "blob-path" not in msg
                assert rollback_spy.await_count == 1
                assert (
                    await store.get_bundle_for_attempt(INSTANCE_ID, RUN_ID, 1) is None
                ), "row rollback did not run or complete when blob cleanup failed"


@pytest.mark.at("AT-005-03")
@pytest.mark.parametrize("backend", ["memory", "sql"])
async def test_nr1_live_assert_passing_and_idempotent_release(
    backend: str,
    tmp_path: Path,
    run_spec_dict: dict[str, Any],
    evidence_fixtures: Path,
) -> None:
    async with open_backend_store(backend) as store:
        blobs = LocalFilesystemBlobStore(tmp_path / f"nr1-blobs-{backend}")
        svc = EvidenceService(store, blobs, export_root=tmp_path / f"nr1-exp-{backend}")
        plan = build_plan(run_spec_dict, evidence_fixtures)
        bundle = await register_complete_run(svc, plan, evidence_fixtures)
        await svc.assert_passing(bundle)

        target = bundle.artifacts[0].artifact_id
        hold = await svc.registry.place_hold(
            instance_id=INSTANCE_ID,
            scope=HoldScope.ARTIFACT,
            target_id=target,
            hold_type=HoldType.QUARANTINE,
            reason="live qualification revocation test",
            created_by="r4-author",
        )
        live = await store.get_artifact(INSTANCE_ID, target)
        assert live is not None and live.status == ArtifactStatus.QUARANTINED
        still_bundle = await svc.get_bundle(
            instance_id=INSTANCE_ID,
            evidence_id=bundle.evidence_id,
            permissions=ALL_PERMISSIONS,
        )
        assert still_bundle.bundle_sha256 == bundle.bundle_sha256
        assert_passing_qualification(bundle)
        with pytest.raises(CompletenessViolationError):
            await svc.assert_passing(bundle)
        with pytest.raises(CompletenessViolationError):
            await svc.finalize_run(
                instance_id=INSTANCE_ID,
                run_id=bundle.run_id,
                attempt=bundle.attempt,
                ended_at="2026-12-16T09:16:00Z",
                requested_status="passed",
                permissions=ALL_PERMISSIONS,
            )
        assert await svc.registry.verify_artifact_digest(
            instance_id=INSTANCE_ID, artifact_id=target
        )

        released = await svc.registry.release_hold(
            instance_id=INSTANCE_ID, hold_id=hold.hold_id, released_by="reviewer-1"
        )
        repeat = await store.release_hold(
            INSTANCE_ID,
            hold.hold_id,
            released_by="reviewer-2",
            released_at=utc_now() + timedelta(seconds=60),
        )
        assert repeat.active is False
        assert repeat.released_by == released.released_by == "reviewer-1"
        assert repeat.released_at == released.released_at
        restored = await store.get_artifact(INSTANCE_ID, target)
        assert restored is not None and restored.status == ArtifactStatus.VERIFIED
        await svc.assert_passing(bundle)

        bundle_hold = await svc.registry.place_hold(
            instance_id=INSTANCE_ID,
            scope=HoldScope.BUNDLE,
            target_id=bundle.evidence_id,
            hold_type=HoldType.QUARANTINE,
            reason="bundle-scoped quarantine",
            created_by="r4-author",
        )
        with pytest.raises(CompletenessViolationError):
            await svc.assert_passing(bundle)
        await svc.registry.release_hold(
            instance_id=INSTANCE_ID,
            hold_id=bundle_hold.hold_id,
            released_by="reviewer-1",
        )
        await svc.assert_passing(bundle)


@pytest.mark.at("AT-005-02")
async def test_nr2_chunked_body_without_content_length_capped_streaming(
    tmp_path: Path,
) -> None:
    store = InMemoryEvidenceStore()
    blobs = LocalFilesystemBlobStore(tmp_path / "nr2-blobs")
    svc = EvidenceService(store, blobs, export_root=tmp_path / "nr2-exports")
    spec = make_spec(b"unused", artifact_id=new_id()).model_copy(
        update={"size_bytes": 32 * 1024 * 1024}
    )
    started = await svc.uploads.start(
        start_request(spec, idempotency_key="idem-nr2-chunked-0001")
    )
    assert started.provider_handle is not None
    uid = started.provider_handle.removeprefix("upl_")

    async def auth(_request: Any) -> Principal:
        return Principal(
            subject="u", instance_id=INSTANCE_ID, permissions=ALL_PERMISSIONS
        )

    app = FastAPI()
    app.include_router(build_evidence_router(svc, authenticate=auth))

    async def call_asgi(chunks: list[bytes]) -> tuple[int, int]:
        state = {"received": 0}
        sent: list[dict[str, Any]] = []
        chunk_size = len(chunks[0]) if chunks else 1

        async def receive() -> dict[str, Any]:
            index = state["received"]
            if index < len(chunks):
                state["received"] += 1
                return {
                    "type": "http.request",
                    "body": chunks[index],
                    "more_body": index < len(chunks) - 1,
                }
            return {"type": "http.disconnect"}

        async def send(message: dict[str, Any]) -> None:
            sent.append(message)

        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "PUT",
            "scheme": "http",
            "path": f"/v1/evidence/uploads/{uid}/chunks",
            "raw_path": f"/v1/evidence/uploads/{uid}/chunks".encode(),
            "query_string": b"offset=0",
            "headers": [
                (b"transfer-encoding", b"chunked"),
                (b"content-type", b"application/octet-stream"),
            ],
            "client": ("127.0.0.1", 12345),
            "server": ("testserver", 80),
            "root_path": "",
        }
        assert chunk_size > 0
        await app(scope, receive, send)
        start = next(m for m in sent if m["type"] == "http.response.start")
        return int(start["status"]), state["received"]

    status_code, reads = await call_asgi([b"x" * (4 * 1024 * 1024)] * 6)
    assert status_code == 413
    assert reads == 3, f"body reader did not abort at byte cap (read {reads} chunks)"
    assert await store.list_upload_parts(uid) == []

    small_status, small_reads = await call_asgi([b"abc", b"def"])
    assert small_status == 200 and small_reads == 2
    parts = await store.list_upload_parts(uid)
    assert len(parts) == 1 and parts[0].size_bytes == 6


@pytest.mark.at("AT-005-01")
async def test_nr3_create_plan_instance_binding_guard_disposition(
    service: EvidenceService, sample_plan: RunEvidencePlan
) -> None:
    for method in (EvidenceService.create_plan, EvidenceRegistry.create_plan):
        param = inspect.signature(method).parameters["instance_id"]
        assert param.default is None

    await service.create_plan(sample_plan, permissions=ALL_PERMISSIONS)
    with pytest.raises(CrossInstanceAccessError):
        await service.create_plan(
            sample_plan, instance_id=OTHER_INSTANCE_ID, permissions=ALL_PERMISSIONS
        )
    with pytest.raises(CrossInstanceAccessError):
        await service.registry.create_plan(sample_plan, instance_id=OTHER_INSTANCE_ID)
    created = await service.create_plan(
        sample_plan, instance_id=INSTANCE_ID, permissions=ALL_PERMISSIONS
    )
    assert created.instance_id == INSTANCE_ID


@pytest.mark.at("AT-005-05")
async def test_nr4_tar_bundle_member_prefix_strict(
    tmp_path: Path,
    run_spec_dict: dict[str, Any],
    evidence_fixtures: Path,
) -> None:
    root = tmp_path / "exports"
    root.mkdir()
    src_store = InMemoryEvidenceStore()
    src_blobs = LocalFilesystemBlobStore(tmp_path / "src-blobs")
    src_svc = EvidenceService(src_store, src_blobs, export_root=root)
    plan = build_plan(run_spec_dict, evidence_fixtures)
    await register_complete_run(src_svc, plan, evidence_fixtures)
    bundle = await src_store.get_bundle_for_attempt(INSTANCE_ID, RUN_ID, 1)
    assert bundle is not None
    exporter = EvidenceExporter(src_store, src_blobs, export_root=root)
    tar_path = root / "valid.tar"
    await exporter.export_tar(
        instance_id=INSTANCE_ID,
        evidence_ids=[bundle.evidence_id],
        destination=tar_path,
    )

    forged_tar = root / "forged-prefix.tar"
    with (
        tarfile.open(tar_path, "r:") as src,
        tarfile.open(forged_tar, "w", format=tarfile.PAX_FORMAT) as dst,
    ):
        for member in src:
            extracted = src.extractfile(member)
            assert extracted is not None
            data = extracted.read()
            if member.name == "manifest.json":
                raw_manifest = json.loads(data)
                raw_manifest["bundles"][0]["path"] = "audit/plans.json"
                unsigned = {
                    k: v for k, v in raw_manifest.items() if k != "manifest_sha256"
                }
                raw_manifest["manifest_sha256"] = canonical_sha256(unsigned)
                data = json.dumps(raw_manifest).encode()
            info = tarfile.TarInfo(member.name)
            info.size = len(data)
            dst.addfile(info, io.BytesIO(data))

    target_store = InMemoryEvidenceStore()
    target_blobs = LocalFilesystemBlobStore(tmp_path / "target-blobs")
    restorer = EvidenceRestorer(target_store, target_blobs, export_root=root)
    with pytest.raises(ExportIntegrityError, match="unexpected path prefix"):
        await restorer.restore_tar(forged_tar)
    assert await target_store.list_artifacts(INSTANCE_ID) == []
    assert await target_store.get_bundle_for_attempt(INSTANCE_ID, RUN_ID, 1) is None
    assert [p for p in target_blobs.root.rglob("*") if p.is_file()] == []
