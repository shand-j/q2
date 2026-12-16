"""Unit tests for local/S3 blob backends, hostile edge cases, and SQLAlchemy models."""

from __future__ import annotations

import hashlib
import io
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from botocore.stub import ANY, Stubber
from helpers import ARTIFACT_IDS, INSTANCE_ID, RUN_ID, make_spec, png_bytes, zip_bytes
from sqlalchemy import CreateTable, func, select
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.exc import IntegrityError

from qaas.contracts.canonical import sha256_digest
from qaas.evidence.errors import (
    ArtifactTooLargeError,
    DigestMismatchError,
    EvidenceNotFoundError,
)
from qaas.evidence.models import (
    ArtifactStatus,
    EvidenceArtifactRow,
    EvidenceBase,
    EvidenceBundleRow,
    EvidenceRunRow,
)
from qaas.evidence.safety import sanitize_filename
from qaas.evidence.specs import BundleRecord, utc_now
from qaas.evidence.storage import (
    LocalFilesystemBlobStore,
    S3BlobStore,
    S3StorageConfig,
    normalize_storage_key,
)
from qaas.evidence.store import SqlAlchemyEvidenceStore


@pytest.mark.parametrize(
    "bad_key",
    ["../x", "/abs", "a\\b", "a/./b", "a//b", "a\x00b", "a b", "", "a/../b"],
)
def test_storage_key_rejects_traversal_and_unsafe_segments(bad_key: str) -> None:
    with pytest.raises(ValueError):
        normalize_storage_key(bad_key)


def test_sanitize_filename_handles_spaces_traversal_and_crlf() -> None:
    assert sanitize_filename("../../etc/pass wd\r\n.html") == "pass_wd_.html"
    assert sanitize_filename("...") == "artifact"
    assert sanitize_filename("my report (1).html") == "my_report_1_.html"


async def test_local_fs_atomic_cleanup_bounds_and_symlink_rejection(
    tmp_path: Path,
) -> None:
    blobs = LocalFilesystemBlobStore(tmp_path / "root")
    assert await blobs.health() is True

    with pytest.raises(ArtifactTooLargeError):
        await blobs.write_stream("a/big.bin", _aiter(b"x" * 2048), max_bytes=1024)
    with pytest.raises(DigestMismatchError):
        await blobs.write_stream(
            "a/bad.bin",
            _aiter(b"payload"),
            max_bytes=1024,
            expected_digest=sha256_digest(b"other"),
        )
    assert [p for p in blobs.root.rglob("*") if p.is_file()] == []

    info = await blobs.put_bytes("a/good.bin", b"hello world", media_type="text/plain")
    assert info.digest == sha256_digest(b"hello world")
    assert blobs.key_for_uri(info.uri) == "a/good.bin"
    assert await blobs.read_bytes("a/good.bin", max_bytes=11) == b"hello world"
    with pytest.raises(ArtifactTooLargeError):
        await blobs.read_bytes("a/good.bin", max_bytes=5)

    outside = tmp_path / "outside"
    outside.mkdir()
    (blobs.root / "a" / "link").symlink_to(outside, target_is_directory=True)
    with pytest.raises(ValueError):
        await blobs.put_bytes("a/link/escape.txt", b"nope")
    with pytest.raises(ValueError):
        blobs.uri_for("../outside")

    copied = await blobs.copy("a/good.bin", "b/copy.bin")
    assert copied.digest == info.digest
    assert await blobs.delete("b/copy.bin") is True
    assert await blobs.delete("b/copy.bin") is False
    with pytest.raises(EvidenceNotFoundError):
        await blobs.read_bytes("b/copy.bin")


async def test_s3_config_from_env_and_stubbed_object_operations() -> None:
    with pytest.raises(ValueError):
        S3StorageConfig.from_env({})
    config = S3StorageConfig.from_env(
        {
            "RAILWAY_BUCKET_NAME": "engagement-bucket",
            "RAILWAY_BUCKET_ENDPOINT": "https://s3.railway.internal",
            "RAILWAY_BUCKET_ACCESS_KEY_ID": "key-id",
            "RAILWAY_BUCKET_SECRET_ACCESS_KEY": "super-secret",
            "RAILWAY_BUCKET_REGION": "us-west1",
        }
    )
    assert config.bucket == "engagement-bucket"
    assert config.path_style is True
    assert "super-secret" not in repr(config)
    assert "super-secret" not in config.model_dump_json()

    s3 = S3BlobStore(config)
    payload = b"s3-payload"
    digest_hex = hashlib.sha256(payload).hexdigest()
    with Stubber(s3.client) as stubber:
        stubber.add_response(
            "put_object",
            {},
            {
                "Bucket": "engagement-bucket",
                "Key": "evidence/originals/a.txt",
                "Body": payload,
                "ChecksumSHA256": ANY,
                "Metadata": {"sha256": digest_hex},
                "ContentType": "text/plain",
            },
        )
        await s3.write_stream(
            "originals/a.txt",
            _aiter(payload),
            max_bytes=100,
            expected_digest=sha256_digest(payload),
            media_type="text/plain",
        )
        stubber.add_response(
            "head_object",
            {
                "ContentLength": len(payload),
                "ContentType": "text/plain",
                "Metadata": {"sha256": digest_hex},
            },
            {"Bucket": "engagement-bucket", "Key": "evidence/originals/a.txt"},
        )
        head = await s3.head("originals/a.txt")
        assert head is not None and head.digest == sha256_digest(payload)

        stubber.add_response(
            "get_object",
            {"Body": _StreamingBody(payload)},
            {"Bucket": "engagement-bucket", "Key": "evidence/originals/a.txt"},
        )
        chunks = [chunk async for chunk in s3.iter_bytes("originals/a.txt")]
        assert b"".join(chunks) == payload

        stubber.add_response(
            "head_object",
            {
                "ContentLength": len(payload),
                "ContentType": "text/plain",
                "Metadata": {"sha256": digest_hex},
            },
            {"Bucket": "engagement-bucket", "Key": "evidence/originals/a.txt"},
        )
        stubber.add_response(
            "copy_object",
            {},
            {
                "Bucket": "engagement-bucket",
                "Key": "evidence/originals/b.txt",
                "CopySource": "/engagement-bucket/evidence/originals/a.txt",
                "MetadataDirective": "COPY",
            },
        )
        stubber.add_response(
            "head_object",
            {"ContentLength": len(payload), "Metadata": {"sha256": digest_hex}},
            {"Bucket": "engagement-bucket", "Key": "evidence/originals/b.txt"},
        )
        copied = await s3.copy("originals/a.txt", "originals/b.txt")
        assert copied.digest == sha256_digest(payload)

        stubber.add_response(
            "head_object",
            {"ContentLength": len(payload), "Metadata": {"sha256": digest_hex}},
            {"Bucket": "engagement-bucket", "Key": "evidence/originals/a.txt"},
        )
        stubber.add_response(
            "delete_object",
            {},
            {"Bucket": "engagement-bucket", "Key": "evidence/originals/a.txt"},
        )
        assert await s3.delete("originals/a.txt") is True

        stubber.add_client_error(
            "head_object",
            service_error_code="NotFound",
            http_status_code=404,
            expected_params={
                "Bucket": "engagement-bucket",
                "Key": "evidence/missing",
            },
        )
        assert await s3.head("missing") is None

        stubber.add_response("head_bucket", {}, {"Bucket": "engagement-bucket"})
        assert await s3.health() is True
        stubber.add_client_error(
            "head_bucket",
            service_error_code="Forbidden",
            http_status_code=403,
            expected_params={"Bucket": "engagement-bucket"},
        )
        assert await s3.health() is False
        stubber.assert_no_pending_responses()


async def test_s3_multipart_digest_mismatch_aborts_upload() -> None:
    s3 = S3BlobStore(
        S3StorageConfig(
            bucket="b",
            multipart_threshold_bytes=1024,
            access_key_id="k",
            secret_access_key="s",
        )
    )
    with Stubber(s3.client) as stubber:
        stubber.add_response(
            "create_multipart_upload",
            {"UploadId": "u1"},
            {"Bucket": "b", "Key": "evidence/x.bin", "ChecksumAlgorithm": "SHA256"},
        )
        stubber.add_response(
            "upload_part",
            {"ETag": '"e1"'},
            {
                "Bucket": "b",
                "Key": "evidence/x.bin",
                "UploadId": "u1",
                "PartNumber": 1,
                "Body": ANY,
                "ChecksumSHA256": ANY,
            },
        )
        stubber.add_response(
            "upload_part",
            {"ETag": '"e2"'},
            {
                "Bucket": "b",
                "Key": "evidence/x.bin",
                "UploadId": "u1",
                "PartNumber": 2,
                "Body": ANY,
                "ChecksumSHA256": ANY,
            },
        )
        stubber.add_response(
            "abort_multipart_upload",
            {},
            {"Bucket": "b", "Key": "evidence/x.bin", "UploadId": "u1"},
        )
        with pytest.raises(DigestMismatchError):
            await s3.write_stream(
                "x.bin",
                _aiter(b"z" * 2048),
                max_bytes=4096,
                expected_digest=sha256_digest(b"different"),
            )
        stubber.assert_no_pending_responses()


def test_evidence_metadata_compiles_for_postgres_and_executes_on_sqlite() -> None:
    from sqlalchemy import create_engine

    tables = EvidenceBase.metadata.tables
    assert len(tables) == 11
    for table in tables.values():
        assert table.name.startswith("evidence_")
        assert table.schema == "evidence"

    pg_ddl = str(
        CreateTable(tables["evidence.evidence_bundles"]).compile(
            dialect=postgresql.dialect()
        )
    )
    assert "JSONB" in pg_ddl
    assert "evidence.evidence_bundles" in pg_ddl
    sqlite_ddl = str(
        CreateTable(tables["evidence.evidence_artifacts"]).compile(
            dialect=sqlite.dialect()
        )
    )
    assert "evidence_artifacts" in sqlite_ddl

    engine = create_engine("sqlite:///:memory:")
    with engine.begin() as conn:
        conn.exec_driver_sql("ATTACH DATABASE ':memory:' AS evidence")
        EvidenceBase.metadata.create_all(conn)
        now = datetime.now(UTC)
        conn.execute(
            EvidenceRunRow.__table__.insert().values(
                run_id=RUN_ID,
                instance_id=INSTANCE_ID,
                attempt=1,
                run_spec_sha256="sha256:" + "a" * 64,
                status="running",
                plan={},
                started_at=now,
                created_at=now,
                updated_at=now,
            )
        )
        count = conn.execute(
            select(func.count()).select_from(EvidenceRunRow)
        ).scalar_one()
        assert count == 1
        conn.execute(
            EvidenceArtifactRow.__table__.insert().values(
                artifact_id=ARTIFACT_IDS["unit_log"],
                instance_id=INSTANCE_ID,
                run_id=RUN_ID,
                attempt=1,
                shard_id="shard-unit",
                artifact_type="log",
                uri="file:///tmp/x",
                storage_key="originals/x",
                filename="x.log",
                media_type="text/plain",
                size_bytes=1,
                digest="sha256:" + "b" * 64,
                declared_digest="sha256:" + "b" * 64,
                classification="synthetic",
                retention="90d",
                status="verified",
                created_at=now,
                updated_at=now,
            )
        )
        with pytest.raises(IntegrityError):
            conn.execute(
                EvidenceArtifactRow.__table__.insert().values(
                    artifact_id=ARTIFACT_IDS["unit_log"],
                    instance_id=INSTANCE_ID,
                    run_id=RUN_ID,
                    attempt=1,
                    shard_id="shard-unit",
                    artifact_type="log",
                    uri="file:///tmp/x",
                    storage_key="originals/x",
                    filename="x.log",
                    media_type="text/plain",
                    size_bytes=1,
                    digest="sha256:" + "b" * 64,
                    declared_digest="sha256:" + "b" * 64,
                    classification="synthetic",
                    retention="90d",
                    status="verified",
                    created_at=now,
                    updated_at=now,
                )
            )
    engine.dispose()


async def test_sqlalchemy_store_maps_plans_uploads_artifacts_and_bundles() -> None:
    from helpers import shard_result

    session = AsyncMock()
    session.add = MagicMock()
    session.get = AsyncMock(return_value=None)
    session.scalar = AsyncMock(return_value=None)
    session.scalars = AsyncMock(return_value=[])
    session.execute = AsyncMock(return_value=MagicMock(rowcount=1))
    session.flush = AsyncMock()

    class _Ctx:
        async def __aenter__(self) -> AsyncMock:
            return session

        async def __aexit__(self, *args: Any) -> None:
            return None

    factory = MagicMock(return_value=_Ctx())
    factory.begin = MagicMock(return_value=_Ctx())
    db = SqlAlchemyEvidenceStore(factory)

    assert await db.get_plan(INSTANCE_ID, RUN_ID, 1) is None
    assert await db.get_upload_by_handle("missing") is None
    assert await db.get_artifact(INSTANCE_ID, ARTIFACT_IDS["unit_log"]) is None
    assert (
        await db.get_bundle(INSTANCE_ID, "88888888-8888-4888-8888-888888888888") is None
    )
    assert await db.list_artifacts(INSTANCE_ID) == []
    assert await db.list_defects(INSTANCE_ID) == []
    assert await db.list_holds(INSTANCE_ID) == []
    assert await db.list_proposal_refs(INSTANCE_ID) == []
    assert await db.list_retention_decisions(INSTANCE_ID) == []
    assert await db.get_projection(INSTANCE_ID, "e", "allure") is None

    now = utc_now()
    spec = make_spec(b"hello", artifact_id=ARTIFACT_IDS["unit_log"])
    from qaas.evidence.models import UploadState
    from qaas.evidence.specs import StoredArtifact, UploadSession

    upload = UploadSession(
        upload_id="upl-1",
        instance_id=INSTANCE_ID,
        run_id=RUN_ID,
        attempt=1,
        shard_id="shard-unit",
        idempotency_key="idem-sql-0001",
        request_sha256=sha256_digest(b"req"),
        spec=spec,
        state=UploadState.ACCEPTED,
        provider_handle="upl_upl-1",
        created_at=now,
        updated_at=now,
    )
    created_session, created = await db.create_upload(upload)
    assert created is True
    assert created_session.upload_id == "upl-1"
    session.flush.assert_awaited()

    artifact = StoredArtifact(
        artifact_id=ARTIFACT_IDS["unit_log"],
        instance_id=INSTANCE_ID,
        run_id=RUN_ID,
        attempt=1,
        shard_id="shard-unit",
        artifact_type="log",
        uri="file:///tmp/x",
        storage_key="originals/x",
        filename="x.log",
        media_type="text/plain",
        size_bytes=5,
        digest=sha256_digest(b"hello"),
        declared_digest=sha256_digest(b"hello"),
        classification=spec.classification,
        retention="90d",
        status=ArtifactStatus.VERIFIED,
        created_at=now,
        updated_at=now,
    )
    stored = await db.put_artifact(artifact)
    assert stored.artifact_id == artifact.artifact_id

    doc = {
        "schema_version": "1.1.0",
        "evidence_id": "88888888-8888-4888-8888-888888888888",
        "instance_id": INSTANCE_ID,
        "run_id": RUN_ID,
        "attempt": 1,
        "run_spec_sha256": "sha256:" + "a" * 64,
        "status": "passed",
        "shards": [
            {
                "shard_id": "shard-unit",
                "attempt": 1,
                "terminal_classification": "passed",
                "required_artifacts_present": True,
                "previous_attempt_id": None,
            }
        ],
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
        "completeness": {"complete": True, "missing_required": [], "reasons": []},
        "bundle_sha256": "sha256:" + "c" * 64,
    }
    record = BundleRecord(
        evidence_id=doc["evidence_id"],
        instance_id=INSTANCE_ID,
        run_id=RUN_ID,
        attempt=1,
        bundle=doc,
        finalized_at=now,
    )
    saved = await db.save_bundle(record, [shard_result("shard-unit")])
    assert saved.evidence_id == record.evidence_id
    assert session.add.called


def test_png_and_zip_builders_produce_expected_signatures() -> None:
    assert png_bytes().startswith(b"\x89PNG\r\n\x1a\n")
    assert zip_bytes({"a.txt": b"hello"}).startswith(b"PK\x03\x04")


async def _aiter(data: bytes) -> Any:
    yield data


class _StreamingBody(io.BytesIO):
    def iter_chunks(self, chunk_size: int = 65536) -> Any:
        while chunk := self.read(chunk_size):
            yield chunk


__all__ = ["EvidenceBundleRow"]
