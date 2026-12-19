"""Regression tests for PR #28 QA findings (HIGH-1/2, MEDIUM-1/2, LOW-1/2)."""

from __future__ import annotations

import base64
import gzip
import io
import json
import tarfile
import zipfile
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
from botocore.stub import Stubber
from helpers import (
    ALL_PERMISSIONS,
    ARTIFACT_IDS,
    INSTANCE_ID,
    OTHER_INSTANCE_ID,
    RUN_ID,
    make_spec,
    png_bytes,
    register_complete_run,
    shard_result,
    start_request,
    tar_bytes,
    upload_artifact,
    zip_bytes,
)
from sqlalchemy import CreateTable, String, Update
from sqlalchemy.dialects import postgresql

from qaas.contracts.canonical import sha256_digest
from qaas.evidence.errors import CrossInstanceAccessError, HostileArtifactError
from qaas.evidence.models import (
    ID_MAX_LENGTH,
    ArtifactStatus,
    DefectAction,
    DefectType,
    EvidenceBase,
    EvidenceRunRow,
    EvidenceUploadPartRow,
    EvidenceUploadRow,
)
from qaas.evidence.safety import SafetyPolicy, gzip_bytes
from qaas.evidence.service import EvidenceService
from qaas.evidence.specs import ArtifactUploadSpec, RunEvidencePlan, new_id
from qaas.evidence.storage import LocalFilesystemBlobStore, S3BlobStore, S3StorageConfig
from qaas.evidence.store import InMemoryEvidenceStore, SqlAlchemyEvidenceStore


def test_high1_postgres_ddl_identifier_columns_fit_36_char_uuids() -> None:
    assert len(new_id()) == 36
    dialect = postgresql.dialect()
    tables = list(EvidenceBase.metadata.sorted_tables)
    assert len(tables) == 11
    qaas_id_columns = {
        "run_id",
        "instance_id",
        "evidence_id",
        "artifact_id",
        "upload_id",
        "defect_id",
        "hold_id",
        "proposal_id",
        "event_id",
        "projection_id",
    }
    checked = 0
    for table in tables:
        ddl = str(CreateTable(table).compile(dialect=dialect))
        assert "VARCHAR(26)" not in ddl, f"{table.name} still uses VARCHAR(26)"
        for column in table.columns:
            if column.name == "id" or column.name.endswith("_id"):
                if column.primary_key and column.name.endswith("_row_id"):
                    continue
                assert isinstance(column.type, String), f"{table.name}.{column.name}"
                assert column.type.length is not None
                assert column.type.length >= 36, f"{table.name}.{column.name}"
                if column.name in qaas_id_columns:
                    assert column.type.length == ID_MAX_LENGTH
                checked += 1
    assert checked >= 30


@pytest.mark.at("AT-005-01")
async def test_high1_uuid_identifiers_persist_across_full_bundle_lifecycle(
    service: EvidenceService, sample_plan: RunEvidencePlan, evidence_fixtures: Path
) -> None:
    assert len(sample_plan.run_id) == 36
    bundle = await register_complete_run(service, sample_plan, evidence_fixtures)
    assert len(bundle.evidence_id) == 36
    assert all(len(item.artifact_id) == 36 for item in bundle.artifacts)
    loaded = await service.get_bundle(
        instance_id=INSTANCE_ID,
        evidence_id=bundle.evidence_id,
        permissions=ALL_PERMISSIONS,
    )
    assert loaded == bundle


def _zip_member_names_and_bytes(data: bytes) -> dict[str, bytes]:
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        return {
            info.filename: archive.read(info)
            for info in archive.infolist()
            if not info.is_dir()
        }


@pytest.mark.at("AT-005-04")
async def test_high2_zip_embedded_secret_log_is_redacted_and_repacked(
    service: EvidenceService,
    blob_store: LocalFilesystemBlobStore,
    evidence_fixtures: Path,
) -> None:
    secret_log = (evidence_fixtures / "secret-log.txt").read_bytes()
    token = b"ghp_abcdefghijklmnopqrstuvwxyz1234567890"
    assert token in secret_log
    payload = zip_bytes(
        {
            "logs/secret-log.txt": secret_log,
            "trace.har": json.dumps(
                {
                    "log": {
                        "entries": [
                            {
                                "authorization": (
                                    "ghp_abcdefghijklmnopqrstuvwxyz1234567890"
                                )
                            }
                        ]
                    }
                }
            ).encode(),
            "screenshots/final.png": png_bytes(),
        }
    )
    spec = make_spec(
        payload,
        artifact_id=ARTIFACT_IDS["browser_trace"],
        shard_id="shard-browser",
        artifact_type="trace",
        filename="trace.zip",
        media_type="application/zip",
    )
    artifact = await upload_artifact(service, spec, payload)
    assert artifact.status == ArtifactStatus.VERIFIED
    assert artifact.declared_digest == spec.digest
    assert artifact.digest != spec.digest

    stored = await blob_store.read_bytes(artifact.storage_key)
    assert token not in stored
    members = _zip_member_names_and_bytes(stored)
    assert token not in members["logs/secret-log.txt"]
    assert b"[REDACTED]" in members["logs/secret-log.txt"]
    assert token not in members["trace.har"]
    assert members["screenshots/final.png"] == png_bytes()
    assert sha256_digest(stored) == artifact.digest

    defects = await service.store.list_defects(INSTANCE_ID)
    secret_defects = [d for d in defects if d.defect_type == DefectType.SECRET_DETECTED]
    assert len(secret_defects) == 2
    assert {d.detail["member"] for d in secret_defects} == {
        "logs/secret-log.txt",
        "trace.har",
    }
    assert all(d.action == DefectAction.REDACTED for d in secret_defects)
    assert all(token.decode() not in d.model_dump_json() for d in secret_defects)


@pytest.mark.at("AT-005-04")
async def test_high2_tar_and_gzip_embedded_secrets_redacted_and_quarantine_policy(
    tmp_path: Path, evidence_fixtures: Path
) -> None:
    secret_log = (evidence_fixtures / "secret-log.txt").read_bytes()
    token = b"ghp_abcdefghijklmnopqrstuvwxyz1234567890"

    redact_service = EvidenceService(
        InMemoryEvidenceStore(), LocalFilesystemBlobStore(tmp_path / "redact")
    )
    tar_payload = tar_bytes({"logs/run.log": secret_log, "logs/ok.log": b"clean\n"})
    tar_art = await upload_artifact(
        redact_service,
        make_spec(
            tar_payload,
            artifact_id=ARTIFACT_IDS["extra"],
            filename="logs.tar",
            media_type="application/x-tar",
        ),
        tar_payload,
    )
    assert tar_art.status == ArtifactStatus.VERIFIED
    tar_stored = await redact_service.blobs.read_bytes(tar_art.storage_key)
    with tarfile.open(fileobj=io.BytesIO(tar_stored), mode="r:") as archive:
        run_log = archive.extractfile("logs/run.log")
        assert run_log is not None
        assert token not in run_log.read()

    gz_payload = gzip_bytes(secret_log)
    gz_art = await upload_artifact(
        redact_service,
        make_spec(
            gz_payload,
            artifact_id="cccccccc-0007-4000-8000-000000000007",
            filename="secret.log.gz",
            media_type="application/gzip",
        ),
        gz_payload,
    )
    assert gz_art.status == ArtifactStatus.VERIFIED
    gz_stored = await redact_service.blobs.read_bytes(gz_art.storage_key)
    assert token not in gzip.decompress(gz_stored)

    tar_gz = gzip_bytes(tar_bytes({"nested/secret.log": secret_log}))
    targz_art = await upload_artifact(
        redact_service,
        make_spec(
            tar_gz,
            artifact_id="cccccccc-0008-4000-8000-000000000008",
            filename="logs.tar.gz",
            media_type="application/gzip",
        ),
        tar_gz,
    )
    assert targz_art.status == ArtifactStatus.VERIFIED
    assert token not in await redact_service.blobs.read_bytes(targz_art.storage_key)

    quarantine_service = EvidenceService(
        InMemoryEvidenceStore(),
        LocalFilesystemBlobStore(tmp_path / "quarantine"),
        safety_policy=SafetyPolicy(secret_action="quarantine"),
    )
    zip_payload = zip_bytes({"secret-log.txt": secret_log})
    q_art = await upload_artifact(
        quarantine_service,
        make_spec(
            zip_payload,
            artifact_id=ARTIFACT_IDS["browser_trace"],
            filename="trace.zip",
            media_type="application/zip",
        ),
        zip_payload,
    )
    assert q_art.status == ArtifactStatus.QUARANTINED
    assert q_art.quarantine_reason == "secret_detected"
    q_defects = await quarantine_service.store.list_defects(INSTANCE_ID)
    assert any(
        d.defect_type == DefectType.SECRET_DETECTED
        and d.action == DefectAction.QUARANTINED
        for d in q_defects
    )


@pytest.mark.at("AT-005-04")
async def test_high2_unscannable_oversized_member_and_nested_executable(
    service: EvidenceService, tmp_path: Path
) -> None:
    bounded = EvidenceService(
        InMemoryEvidenceStore(),
        LocalFilesystemBlobStore(tmp_path / "bounded"),
        safety_policy=SafetyPolicy(max_scan_member_bytes=64),
    )
    payload = zip_bytes({"big.log": b"x" * 128})
    artifact = await upload_artifact(
        bounded,
        make_spec(
            payload,
            artifact_id=ARTIFACT_IDS["browser_trace"],
            filename="big.zip",
            media_type="application/zip",
        ),
        payload,
    )
    assert artifact.status == ArtifactStatus.QUARANTINED
    assert artifact.quarantine_reason == "unscanned_archive_member"
    defects = await bounded.store.list_defects(INSTANCE_ID)
    assert any(d.defect_type == DefectType.UNSCANNED_ARCHIVE_MEMBER for d in defects)

    exe_zip = zip_bytes(
        {"nested/payload.bin": b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 64}
    )
    with pytest.raises(HostileArtifactError) as exc_info:
        await upload_artifact(
            service,
            make_spec(
                exe_zip,
                artifact_id="cccccccc-0009-4000-8000-000000000009",
                filename="exe.zip",
                media_type="application/zip",
            ),
            exe_zip,
        )
    assert exc_info.value.code == "disguised_executable"


class _StatefulSession:
    """In-memory AsyncSession double enforcing rowcount on optimistic UPDATEs."""

    def __init__(self) -> None:
        self.runs: dict[tuple[str, int], EvidenceRunRow] = {}
        self.bundles: dict[str, Any] = {}
        self.uploads: dict[str, EvidenceUploadRow] = {}
        self.parts: list[EvidenceUploadPartRow] = []
        self.tx_lock = __import__("asyncio").Lock()

    def add(self, row: Any) -> None:
        if isinstance(row, EvidenceRunRow):
            self.runs[(row.run_id, row.attempt)] = row
        elif isinstance(row, EvidenceUploadRow):
            self.uploads[row.upload_id] = row
        elif isinstance(row, EvidenceUploadPartRow):
            self.parts.append(row)

    async def flush(self) -> None:
        return None

    async def get(
        self, model: type[Any], key: Any, *, with_for_update: bool = False
    ) -> Any:
        if model is EvidenceRunRow:
            return self.runs.get(key)
        if model is EvidenceUploadRow:
            return self.uploads.get(key)
        return None

    async def scalar(self, stmt: Any) -> Any:
        entity = stmt.column_descriptions[0]["entity"]
        if entity is EvidenceRunRow:
            return None
        if entity is EvidenceUploadPartRow:
            from sqlalchemy.sql.elements import BooleanClauseList

            clause = stmt.whereclause
            conditions = (
                list(clause.get_children())
                if isinstance(clause, BooleanClauseList)
                else [clause]
            )
            matching = list(self.parts)
            for cond in conditions:
                col = cond.left.name
                val = cond.right.value
                matching = [p for p in matching if getattr(p, col) == val]
            if isinstance(clause, BooleanClauseList):
                return matching[0] if matching else None
            matching.sort(key=lambda p: p.part_number, reverse=True)
            return matching[0] if matching else None
        return None

    async def scalars(self, stmt: Any) -> list[Any]:
        clause = stmt.whereclause
        upload_id = clause.right.value
        matching = [p for p in self.parts if p.upload_id == upload_id]
        matching.sort(key=lambda p: p.part_number)
        return matching

    async def execute(self, stmt: Update) -> Any:
        from sqlalchemy.sql.elements import BooleanClauseList

        if stmt.table.name == EvidenceUploadRow.__tablename__:
            clause = stmt.whereclause
            conditions = (
                list(clause.get_children())
                if isinstance(clause, BooleanClauseList)
                else [clause]
            )
            upload_id = next(
                cond.right.value for cond in conditions if cond.left.name == "upload_id"
            )
            row = self.uploads.get(upload_id)
            if row is None:
                return MagicMock(rowcount=0)
            for cond in conditions:
                if getattr(row, cond.left.name) != cond.right.value:
                    return MagicMock(rowcount=0)
            for key, value in stmt._values.items():
                name = key if isinstance(key, str) else key.key
                raw = getattr(value, "value", value)
                setattr(row, name, raw)
            return MagicMock(rowcount=1)
        return MagicMock(rowcount=0)


class _SessionCtx:
    def __init__(self, session: _StatefulSession, *, locked: bool = False) -> None:
        self.session = session
        self.locked = locked

    async def __aenter__(self) -> _StatefulSession:
        if self.locked:
            await self.session.tx_lock.acquire()
        return self.session

    async def __aexit__(self, *args: Any) -> None:
        if self.locked:
            self.session.tx_lock.release()


def _sql_store(session: _StatefulSession) -> SqlAlchemyEvidenceStore:
    factory = MagicMock(return_value=_SessionCtx(session))
    factory.begin = MagicMock(return_value=_SessionCtx(session, locked=True))
    return SqlAlchemyEvidenceStore(factory)


@pytest.mark.at("AT-005-01")
async def test_medium1_sql_upsert_preserves_staged_shards_and_rejects_cross_instance(
    sample_plan: RunEvidencePlan,
) -> None:
    session = _StatefulSession()
    db = _sql_store(session)
    await db.upsert_plan(sample_plan)
    await db.record_shard_result(INSTANCE_ID, RUN_ID, 1, shard_result("shard-unit"))
    assert len(await db.list_shard_results(INSTANCE_ID, RUN_ID, 1)) == 1

    updated_plan = sample_plan.model_copy(update={"retention": "60d"})
    await db.upsert_plan(updated_plan)
    staged = await db.list_shard_results(INSTANCE_ID, RUN_ID, 1)
    assert len(staged) == 1
    assert staged[0].shard_id == "shard-unit"
    reloaded = await db.get_plan(INSTANCE_ID, RUN_ID, 1)
    assert reloaded is not None and reloaded.retention == "60d"

    foreign_plan = sample_plan.model_copy(update={"instance_id": OTHER_INSTANCE_ID})
    with pytest.raises(CrossInstanceAccessError):
        await db.upsert_plan(foreign_plan)


@pytest.mark.at("AT-005-02")
async def test_medium2_sql_write_chunk_atomic_progress_and_retry_count(
    tmp_path: Path,
) -> None:
    from qaas.evidence.safety import ArtifactSafetyInspector
    from qaas.evidence.uploads import ResumableUploadManager

    session = _StatefulSession()
    db = _sql_store(session)
    manager = ResumableUploadManager(
        db, LocalFilesystemBlobStore(tmp_path / "sql-blobs"), ArtifactSafetyInspector()
    )
    payload = b"chunk-one|chunk-two|"
    spec: ArtifactUploadSpec = make_spec(
        payload, artifact_id=ARTIFACT_IDS["unit_log"], filename="trace.log"
    )
    started = await manager.start(
        start_request(spec, idempotency_key="idem-sql-atomic-0001")
    )
    assert started.provider_handle is not None
    upload_id = started.provider_handle.removeprefix("upl_")

    first = b"chunk-one|"
    second = b"chunk-two|"
    p1 = await manager.write_chunk(upload_id, offset=0, data=first)
    assert p1.next_offset == len(first) and p1.part_count == 1
    p2 = await manager.write_chunk(upload_id, offset=len(first), data=second)
    assert p2.next_offset == len(payload) and p2.part_count == 2

    retry1 = await manager.write_chunk(upload_id, offset=len(first), data=second)
    assert retry1.retry_count == 1
    retry2 = await manager.write_chunk(upload_id, offset=len(first), data=second)
    assert retry2.retry_count == 2

    await __import__("asyncio").gather(
        manager.write_chunk(upload_id, offset=len(first), data=second),
        manager.write_chunk(upload_id, offset=len(first), data=second),
    )
    final_progress = await manager.write_chunk(
        upload_id, offset=len(first), data=second
    )
    assert final_progress.retry_count == 5
    assert final_progress.part_count == 2
    assert len(session.parts) == 2
    assert session.uploads[upload_id].bytes_received == len(payload)

    artifact = await manager.finalize(upload_id)
    assert artifact.status == ArtifactStatus.VERIFIED
    assert artifact.digest == sha256_digest(payload)


@pytest.mark.at("AT-005-05")
async def test_low1_allure_container_children_are_scoped_per_shard(
    service: EvidenceService,
    blob_store: LocalFilesystemBlobStore,
    sample_plan: RunEvidencePlan,
    evidence_fixtures: Path,
) -> None:
    bundle = await register_complete_run(service, sample_plan, evidence_fixtures)
    await service.project_allure(
        instance_id=INSTANCE_ID,
        evidence_id=bundle.evidence_id,
        permissions=ALL_PERMISSIONS,
    )
    results_dir = (
        blob_store.root
        / "projections"
        / bundle.evidence_id
        / "allure"
        / "allure-results"
    )
    containers = list(results_dir.glob("*-container.json"))
    assert len(containers) == 2
    seen_children: set[str] = set()
    for path in containers:
        container = json.loads(path.read_text())
        shard_id = container["name"].removeprefix("shard:")
        children = container["children"]
        assert len(children) == 2
        assert container["uuid"] not in children
        for child in children:
            assert child not in seen_children
            seen_children.add(child)
            result = json.loads((results_dir / f"{child}-result.json").read_text())
            suites = [
                label["value"] for label in result["labels"] if label["name"] == "suite"
            ]
            assert suites == [shard_id]


@pytest.mark.at("AT-005-02")
async def test_low2_s3_head_never_labels_composite_checksum_as_object_sha256() -> None:
    s3 = S3BlobStore(
        S3StorageConfig(
            bucket="railway-evidence", access_key_id="k", secret_access_key="s"
        )
    )
    composite = base64.b64encode(b"\x11" * 32).decode("ascii")
    full = base64.b64encode(b"\x22" * 32).decode("ascii")
    with Stubber(s3.client) as stubber:
        stubber.add_response(
            "head_object",
            {
                "ContentLength": 2048,
                "ChecksumSHA256": composite,
                "ChecksumType": "COMPOSITE",
                "Metadata": {},
            },
            {"Bucket": "railway-evidence", "Key": "evidence/mp.bin"},
        )
        composite_head = await s3.head("mp.bin")
        assert composite_head is not None
        assert composite_head.digest == ""

        stubber.add_response(
            "head_object",
            {
                "ContentLength": 2048,
                "ChecksumSHA256": full,
                "ChecksumType": "FULL_OBJECT",
                "Metadata": {},
            },
            {"Bucket": "railway-evidence", "Key": "evidence/full.bin"},
        )
        full_head = await s3.head("full.bin")
        assert full_head is not None
        assert full_head.digest == "sha256:" + "22" * 32

        stubber.add_response(
            "head_object",
            {
                "ContentLength": 2048,
                "ChecksumSHA256": composite,
                "ChecksumType": "COMPOSITE",
                "Metadata": {"sha256": "22" * 32},
            },
            {"Bucket": "railway-evidence", "Key": "evidence/meta.bin"},
        )
        meta_head = await s3.head("meta.bin")
        assert meta_head is not None
        assert meta_head.digest == "sha256:" + "22" * 32
        stubber.assert_no_pending_responses()
