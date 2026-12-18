"""AT-005-02: Resumable uploads, idempotent finalization, and digest checks."""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from botocore.stub import ANY, Stubber
from helpers import (
    ALL_PERMISSIONS,
    ARTIFACT_IDS,
    INSTANCE_ID,
    RUN_ID,
    make_spec,
    start_request,
    zip_bytes,
)

from qaas.contracts.adapter_spi import CancelRequest, ReconcileRequest, StatusRequest
from qaas.contracts.canonical import sha256_digest
from qaas.evidence.errors import (
    ArtifactTooLargeError,
    DigestMismatchError,
    UnsupportedMediaTypeError,
    UploadConflictError,
    UploadStateError,
)
from qaas.evidence.models import ArtifactStatus, DefectType, UploadState
from qaas.evidence.service import EvidenceService
from qaas.evidence.specs import RunEvidencePlan, ShardExecutionResult
from qaas.evidence.storage import S3BlobStore, S3StorageConfig
from qaas.evidence.store import InMemoryEvidenceStore


@pytest.mark.at("AT-005-02")
async def test_large_trace_interrupted_twice_resumes_to_single_artifact(
    service: EvidenceService,
    store: InMemoryEvidenceStore,
    sample_plan: RunEvidencePlan,
    tmp_path: Path,
) -> None:
    await service.create_plan(
        sample_plan, instance_id=sample_plan.instance_id, permissions=ALL_PERMISSIONS
    )
    import random

    rng = random.Random(42)
    payload = zip_bytes(
        {f"trace/chunk-{index:03d}.bin": rng.randbytes(4096) for index in range(300)}
    )
    assert len(payload) > 1024 * 1024
    spec = make_spec(
        payload,
        artifact_id=ARTIFACT_IDS["browser_trace"],
        shard_id="shard-browser",
        artifact_type="trace",
        filename="large-trace.zip",
        media_type="application/zip",
    )
    request = start_request(spec, idempotency_key="idem-large-trace-0001")

    first = await service.uploads.start(request)
    assert first.provider_handle is not None
    upload_id = first.provider_handle.removeprefix("upl_")

    chunk = 256 * 1024
    progress = await service.uploads.write_chunk(
        upload_id, offset=0, data=payload[:chunk]
    )
    assert progress.next_offset == chunk
    assert progress.state == UploadState.RUNNING

    resumed_start_1 = await service.uploads.start(request)
    assert resumed_start_1.provider_handle == first.provider_handle
    status_1 = await service.uploads.status(
        StatusRequest(contract_version="1.1.0", identity=request.identity)
    )
    assert status_1.provider_handle == first.provider_handle

    # Retry the exact same first chunk after a lost acknowledgement (no duplicate part).
    retry_progress = await service.uploads.write_chunk(
        upload_id, offset=0, data=payload[:chunk]
    )
    assert retry_progress.next_offset == chunk
    assert retry_progress.part_count == 1
    assert retry_progress.retry_count == 1

    second_end = 2 * chunk
    await service.uploads.write_chunk(
        upload_id, offset=chunk, data=payload[chunk:second_end]
    )
    # Second interruption before finalize; duplicate start still returns one session.
    resumed_start_2 = await service.uploads.start(request)
    assert resumed_start_2.provider_handle == first.provider_handle
    parts = await store.list_upload_parts(upload_id)
    assert len(parts) == 2
    assert sum(part.size_bytes for part in parts) == second_end

    offset = second_end
    while offset < len(payload):
        end = min(offset + chunk, len(payload))
        await service.uploads.write_chunk(
            upload_id, offset=offset, data=payload[offset:end]
        )
        offset = end

    finalized_1 = await service.uploads.finalize(upload_id, identity=request.identity)
    finalized_2 = await service.uploads.finalize(upload_id, identity=request.identity)
    assert finalized_1.artifact_id == finalized_2.artifact_id == spec.artifact_id
    assert finalized_1.digest == sha256_digest(payload)
    assert finalized_1.status == ArtifactStatus.VERIFIED

    artifacts = await store.list_artifacts(INSTANCE_ID, run_id=RUN_ID, attempt=1)
    assert len(artifacts) == 1
    assert await store.list_upload_parts(upload_id) == []

    stored_keys = [
        path.relative_to(tmp_path / "blobs").as_posix()
        for path in (tmp_path / "blobs").rglob("*")
        if path.is_file()
    ]
    assert stored_keys == [
        f"originals/{INSTANCE_ID}/{RUN_ID}/1/{spec.artifact_id}/large-trace.zip"
    ]

    await service.record_shard_result(
        instance_id=INSTANCE_ID,
        run_id=RUN_ID,
        attempt=1,
        result=_shard("shard-unit", required=False),
        permissions=ALL_PERMISSIONS,
    )
    await service.record_shard_result(
        instance_id=INSTANCE_ID,
        run_id=RUN_ID,
        attempt=1,
        result=_shard("shard-browser", required=True),
        permissions=ALL_PERMISSIONS,
    )
    bundle = await service.finalize_run(
        instance_id=INSTANCE_ID,
        run_id=RUN_ID,
        attempt=1,
        ended_at="2026-12-16T09:15:00Z",
        requested_status="failed",
        permissions=ALL_PERMISSIONS,
    )
    manifest_entries = [
        item for item in bundle.artifacts if item.artifact_id == spec.artifact_id
    ]
    assert len(manifest_entries) == 1


@pytest.mark.at("AT-005-02")
async def test_digest_mismatch_is_rejected_and_audited_without_artifact(
    service: EvidenceService,
    store: InMemoryEvidenceStore,
    tmp_path: Path,
) -> None:
    payload = b"actual trace payload bytes"
    spec = make_spec(
        payload,
        declared_digest=sha256_digest(b"expected different bytes"),
        filename="trace.log",
    )
    started = await service.uploads.start(start_request(spec))
    assert started.provider_handle is not None
    upload_id = started.provider_handle.removeprefix("upl_")
    await service.uploads.write_chunk(upload_id, offset=0, data=payload)

    with pytest.raises(DigestMismatchError):
        await service.uploads.finalize(upload_id)

    session = await store.get_upload_by_handle(upload_id)
    assert session is not None
    assert session.state == UploadState.FAILED
    assert session.error is not None
    assert session.error["code"] == "digest_mismatch"
    assert await store.list_artifacts(INSTANCE_ID) == []
    assert await store.list_upload_parts(upload_id) == []
    assert list((tmp_path / "blobs").rglob("part-*")) == []

    defects = await store.list_defects(INSTANCE_ID)
    assert len(defects) == 1
    assert defects[0].defect_type == DefectType.DIGEST_MISMATCH
    assert payload.decode() not in str(defects[0].detail)


@pytest.mark.at("AT-005-02")
async def test_upload_conflicts_size_type_limits_cancel_and_reconcile(
    service: EvidenceService,
    store: InMemoryEvidenceStore,
) -> None:
    payload = b"x" * 1024
    spec = make_spec(payload)
    request = start_request(spec, idempotency_key="idem-conflict-0001")
    started = await service.uploads.start(request)
    assert started.provider_handle is not None

    conflicting = start_request(
        make_spec(b"y" * 1024),
        idempotency_key="idem-conflict-0001",
    )
    with pytest.raises(UploadConflictError):
        await service.uploads.start(conflicting)

    with pytest.raises(ArtifactTooLargeError):
        await service.uploads.start(
            start_request(
                make_spec(b""),
            ).model_copy(
                update={
                    "payload": {
                        **spec.model_dump(mode="json"),
                        "artifact_type": "screenshot",
                        "size_bytes": 50 * 1024 * 1024,
                    }
                }
            )
        )
    with pytest.raises(UnsupportedMediaTypeError):
        await service.uploads.start(
            start_request(make_spec(payload, media_type="application/x-msdownload"))
        )

    cancelled = await service.uploads.cancel(
        CancelRequest(
            contract_version="1.1.0",
            identity=request.identity,
            reason="client aborted",
            term_grace_seconds=0,
        )
    )
    assert cancelled.state == "cancelled"
    again = await service.uploads.cancel(
        CancelRequest(
            contract_version="1.1.0",
            identity=request.identity,
            reason="duplicate cancel",
            term_grace_seconds=0,
        )
    )
    assert again.state == "cancelled"
    with pytest.raises(UploadStateError):
        await service.uploads.write_chunk(
            started.provider_handle.removeprefix("upl_"), offset=0, data=payload
        )

    timed_out_spec = make_spec(b"reconcile-me", artifact_id=ARTIFACT_IDS["unit_log"])
    timed_out_req = start_request(timed_out_spec, idempotency_key="idem-reconcile-0001")
    timed_out = await service.uploads.start(timed_out_req)
    assert timed_out.provider_handle is not None
    upload_id = timed_out.provider_handle.removeprefix("upl_")
    await service.uploads.write_chunk(upload_id, offset=0, data=b"reconcile-me")
    session = await store.get_upload_by_handle(upload_id)
    assert session is not None
    await store.update_upload(session.model_copy(update={"state": UploadState.UNKNOWN}))
    reconciled = await service.uploads.reconcile(
        ReconcileRequest(
            contract_version="1.1.0",
            identity=timed_out_req.identity,
            reason="worker restarted after timeout",
        )
    )
    assert reconciled.state == "succeeded"
    health = await service.storage_adapter.health()
    assert health.healthy is True
    assert "resumable_upload" in health.capabilities


@pytest.mark.at("AT-005-02")
async def test_s3_backend_multipart_path_style_and_presigned_download() -> None:
    from qaas.evidence.storage import BlobInfo

    config = S3StorageConfig(
        bucket="railway-evidence-synthetic",
        endpoint_url="https://bucket.railway.internal",
        access_key_id="synthetic-access",
        secret_access_key="synthetic-secret",
        path_style=True,
        prefix="instance-1",
        multipart_threshold_bytes=1024,
    )
    store = S3BlobStore(config)
    client = store.client
    assert client.meta.config.s3["addressing_style"] == "path"
    assert "synthetic-secret" not in repr(config)

    payload = b"z" * 2500
    with Stubber(client) as stubber:
        stubber.add_response(
            "create_multipart_upload",
            {"UploadId": "mpu-1"},
            {
                "Bucket": config.bucket,
                "Key": "instance-1/large.bin",
                "ChecksumAlgorithm": "SHA256",
                "ContentType": "application/octet-stream",
            },
        )
        for part_number in (1, 2, 3):
            stubber.add_response(
                "upload_part",
                {"ETag": f'"etag-{part_number}"'},
                {
                    "Bucket": config.bucket,
                    "Key": "instance-1/large.bin",
                    "UploadId": "mpu-1",
                    "PartNumber": part_number,
                    "Body": ANY,
                    "ChecksumSHA256": ANY,
                },
            )
        stubber.add_response(
            "complete_multipart_upload",
            {},
            {
                "Bucket": config.bucket,
                "Key": "instance-1/large.bin",
                "UploadId": "mpu-1",
                "MultipartUpload": {
                    "Parts": [
                        {"PartNumber": 1, "ETag": '"etag-1"'},
                        {"PartNumber": 2, "ETag": '"etag-2"'},
                        {"PartNumber": 3, "ETag": '"etag-3"'},
                    ]
                },
            },
        )
        info = await store.write_stream(
            "large.bin",
            _chunks(payload, 1000),
            max_bytes=10_000,
            expected_digest=sha256_digest(payload),
            media_type="application/octet-stream",
        )
        assert isinstance(info, BlobInfo)
        assert info.size_bytes == 2500
        assert info.digest == sha256_digest(payload)
        assert info.uri == "s3://railway-evidence-synthetic/instance-1/large.bin"
        stubber.assert_no_pending_responses()

    url = store.download_url(
        "large.bin",
        filename="large.bin",
        media_type="application/octet-stream",
        disposition="attachment",
    )
    assert "X-Amz-Signature=" in url
    assert "response-content-disposition=attachment" in url.lower()
    assert store.key_for_uri(info.uri) == "large.bin"


def _shard(shard_id: str, *, required: bool) -> ShardExecutionResult:
    from helpers import shard_result

    _ = required
    return shard_result(shard_id)


async def _chunks(data: bytes, size: int) -> AsyncIterator[bytes]:
    for index in range(0, len(data), size):
        yield data[index : index + size]
