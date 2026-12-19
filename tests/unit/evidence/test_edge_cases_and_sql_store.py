"""Targeted edge-case coverage for safety, reporting, uploads, and SQLAlchemy store."""

from __future__ import annotations

import io
import json
import tarfile
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from helpers import (
    ARTIFACT_IDS,
    INSTANCE_ID,
    RUN_ID,
    make_spec,
    register_complete_run,
    shard_result,
    start_request,
    tar_bytes,
    zip_bytes,
)

from qaas.contracts.adapter_spi import (
    CancelRequest,
    Deadline,
    IdempotencyIdentity,
    ReconcileRequest,
    StartRequest,
    StatusRequest,
)
from qaas.contracts.canonical import sha256_digest
from qaas.evidence.errors import (
    ArtifactTooLargeError,
    DigestMismatchError,
    EvidenceImmutableError,
    EvidenceNotFoundError,
    HostileArtifactError,
    UploadConflictError,
    UploadStateError,
)
from qaas.evidence.models import (
    ArtifactStatus,
    DefectAction,
    DefectSeverity,
    DefectType,
    EvidenceArtifactRow,
    EvidenceDefectRow,
    EvidenceHoldRow,
    EvidenceProjectionRow,
    EvidenceProposalRefRow,
    EvidenceRetentionEventRow,
    EvidenceRunRow,
    EvidenceUploadPartRow,
    EvidenceUploadRow,
    HoldScope,
    HoldType,
    RetentionAction,
    UploadState,
)
from qaas.evidence.safety import (
    ArtifactSafetyInspector,
    SafetyPolicy,
    _html_attribute_filter,
    gzip_bytes,
    redact_secrets,
    sanitize_html,
)
from qaas.evidence.service import EvidenceService
from qaas.evidence.specs import (
    EvidenceDefect,
    EvidenceHold,
    ProjectionRecord,
    ProposalEvidenceRef,
    RetentionDecision,
    StoredArtifact,
    UploadPartRecord,
    UploadSession,
    utc_now,
)
from qaas.evidence.storage import LocalFilesystemBlobStore
from qaas.evidence.store import InMemoryEvidenceStore, SqlAlchemyEvidenceStore


def test_json_and_ndjson_secret_redaction_preserves_refs_and_structure() -> None:
    doc = {
        "password": "literal-password-123",
        "nested": {
            "apiKey": "sk-synthetic-abcdef1234567890",
            "secret_ref": "secret://vault/db",
            "token_budget": 500,
            "note": "Bearer abcdefghijklmnop1234",
            "empty_password": "",
        },
        "items": [{"auth_token": "tok_123456789abcdef"}],
    }
    cleaned, hits = redact_secrets(json.dumps(doc), media_type="application/json")
    parsed = json.loads(cleaned)
    assert parsed["password"] == "[REDACTED]"
    assert parsed["nested"]["apiKey"] == "[REDACTED]"
    assert parsed["nested"]["secret_ref"] == "secret://vault/db"
    assert parsed["nested"]["token_budget"] == 500
    assert parsed["nested"]["empty_password"] == ""
    assert "abcdefghijklmnop1234" not in cleaned
    assert "sensitive_json_field" in hits

    ndjson = '{"token": "abcdef123456789"}\nnot-json password=hunter2secret\n\n'
    cleaned_nd, _ = redact_secrets(ndjson, media_type="application/x-ndjson")
    assert "abcdef123456789" not in cleaned_nd
    assert "hunter2secret" not in cleaned_nd
    assert cleaned_nd.endswith("\n\n")

    basic_jwt = redact_secrets(
        "Authorization: Basic dXNlcjpwYXNzMTIzNDU2\n"
        "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456ghi789\n",
        media_type="text/plain",
    )
    assert "dXNlcjpwYXNzMTIzNDU2" not in basic_jwt[0]
    assert "abc123def456ghi789" not in basic_jwt[0]
    assert set(basic_jwt[1]) == {"basic_auth", "jwt"}


def test_html_attribute_filter_and_sanitizer_edge_cases() -> None:
    assert _html_attribute_filter("a", "href", "#section-1") == "#section-1"
    assert _html_attribute_filter("a", "href", "/runs/123") == "/runs/123"
    assert _html_attribute_filter("a", "href", "//evil.example") is None
    assert _html_attribute_filter("a", "href", "data:text/html,x") is None
    assert _html_attribute_filter("a", "href", "javascript:alert(1)") is None
    assert _html_attribute_filter("a", "onclick", "alert(1)") is None
    assert _html_attribute_filter("div", "style", "color:red") is None
    assert _html_attribute_filter("blockquote", "cite", "https://example.invalid") == (
        "https://example.invalid"
    )
    assert _html_attribute_filter("blockquote", "cite", "file:///etc/passwd") is None
    cleaned, changed = sanitize_html("<p>plain</p><!-- secret comment -->")
    assert "secret comment" not in cleaned
    assert changed


def test_gzip_tar_and_zip_inspection_edge_cases() -> None:
    inspector = ArtifactSafetyInspector()
    tar_payload = tar_bytes({"logs/run.log": b"ok"})
    gz_tar = gzip_bytes(tar_payload)
    assert inspector.inspect(
        gz_tar,
        spec=make_spec(gz_tar, filename="logs.tar.gz", media_type="application/gzip"),
    ).stored_digest == sha256_digest(gz_tar)

    with pytest.raises(HostileArtifactError) as truncated:
        inspector.inspect(
            gz_tar[:10],
            spec=make_spec(
                gz_tar[:10], filename="trunc.gz", media_type="application/gzip"
            ),
        )
    assert truncated.value.code == "mime_mismatch"

    trailing = gz_tar + b"garbage"
    with pytest.raises(HostileArtifactError):
        inspector.inspect(
            trailing,
            spec=make_spec(
                trailing, filename="trail.gz", media_type="application/gzip"
            ),
        )

    fifo_buf = io.BytesIO()
    with tarfile.open(fileobj=fifo_buf, mode="w") as archive:
        member = tarfile.TarInfo("pipe")
        member.type = tarfile.FIFOTYPE
        archive.addfile(member)
    fifo_tar = fifo_buf.getvalue()
    with pytest.raises(HostileArtifactError) as fifo_exc:
        inspector.inspect(
            fifo_tar,
            spec=make_spec(
                fifo_tar, filename="fifo.tar", media_type="application/x-tar"
            ),
        )
    assert fifo_exc.value.code == "archive_traversal"

    strict_entries = ArtifactSafetyInspector(SafetyPolicy(max_archive_entries=1))
    two_tar = tar_bytes({"a": b"1", "b": b"2"})
    with pytest.raises(HostileArtifactError) as entry_exc:
        strict_entries.inspect(
            two_tar,
            spec=make_spec(two_tar, filename="two.tar", media_type="application/x-tar"),
        )
    assert entry_exc.value.code == "archive_bomb"

    encrypted = bytearray(zip_bytes({"a.txt": b"hello"}))
    # Set general-purpose bit 0 (encrypted) in local + central headers.
    encrypted[6] |= 0x1
    central = encrypted.find(b"PK\x01\x02")
    encrypted[central + 8] |= 0x1
    with pytest.raises(HostileArtifactError) as enc_exc:
        inspector.inspect(
            bytes(encrypted),
            spec=make_spec(
                bytes(encrypted), filename="enc.zip", media_type="application/zip"
            ),
        )
    assert enc_exc.value.code == "archive_bomb"

    devzip = io.BytesIO()
    with zipfile.ZipFile(devzip, "w") as archive:
        info = zipfile.ZipInfo("fifo")
        info.create_system = 3
        info.external_attr = (0o010600) << 16
        archive.writestr(info, b"x")
    with pytest.raises(HostileArtifactError) as zip_special:
        inspector.inspect(
            devzip.getvalue(),
            spec=make_spec(
                devzip.getvalue(), filename="s.zip", media_type="application/zip"
            ),
        )
    assert zip_special.value.code == "archive_traversal"


async def test_inspect_stream_enforces_size_and_digest() -> None:
    inspector = ArtifactSafetyInspector(SafetyPolicy(max_artifact_bytes=8))
    spec = make_spec(b"hello")
    with pytest.raises(ArtifactTooLargeError):
        await inspector.inspect_stream(_aiter(b"0123456789"), spec=spec)
    with pytest.raises(DigestMismatchError):
        await inspector.inspect_stream(
            _aiter(b"hello!"),
            spec=make_spec(b"hello!", declared_digest=sha256_digest(b"other!")),
        )


async def test_upload_late_retries_identity_guards_and_post_bundle_immutability(
    service: EvidenceService,
    sample_plan: Any,
    evidence_fixtures: Path,
) -> None:
    spec = make_spec(b"abc", artifact_id=ARTIFACT_IDS["extra"])
    req = start_request(spec, idempotency_key="idem-late-retry-0001")
    started = await service.uploads.start(req)
    assert started.provider_handle is not None
    upload_id = started.provider_handle.removeprefix("upl_")
    await service.uploads.write_chunk(upload_id, offset=0, data=b"abc")
    await service.uploads.finalize(upload_id)

    late = await service.uploads.write_chunk(upload_id, offset=0, data=b"abc")
    assert late.state == UploadState.SUCCEEDED
    with pytest.raises(UploadStateError) as already:
        await service.uploads.write_chunk(upload_id, offset=3, data=b"def")
    assert already.value.code == "already_finalized"

    foreign_status = StatusRequest(
        contract_version="1.1.0",
        identity=req.identity.model_copy(
            update={"instance_id": "22222222-2222-4222-8222-222222222222"}
        ),
        provider_handle=started.provider_handle,
    )
    with pytest.raises(UploadConflictError):
        await service.uploads.status(foreign_status)

    unknown_cancel = await service.uploads.cancel(
        CancelRequest(
            contract_version="1.1.0",
            identity=req.identity.model_copy(
                update={"idempotency_key": "idem-nope-000000"}
            ),
            reason="none",
            term_grace_seconds=0,
        )
    )
    assert unknown_cancel.state == "unknown"

    with pytest.raises(UploadConflictError):
        await service.uploads.finalize(
            upload_id,
            identity=req.identity.model_copy(update={"attempt": 9}),
        )

    await register_complete_run(service, sample_plan, evidence_fixtures)
    # Existing artifact finalization remains idempotent after bundle finalization.
    again = await service.uploads.finalize(upload_id)
    assert again.artifact_id == spec.artifact_id

    new_spec = make_spec(b"late", artifact_id="cccccccc-9999-4000-8000-000000000001")
    late_start = await service.uploads.start(
        start_request(new_spec, idempotency_key="idem-post-bundle-0001")
    )
    assert late_start.provider_handle is not None
    late_id = late_start.provider_handle.removeprefix("upl_")
    await service.uploads.write_chunk(late_id, offset=0, data=b"late")
    with pytest.raises(EvidenceImmutableError):
        await service.uploads.finalize(late_id)

    class _UnhealthyBlobs(LocalFilesystemBlobStore):
        async def health(self) -> bool:
            return False

    unhealthy = EvidenceService(InMemoryEvidenceStore(), _UnhealthyBlobs("/tmp"))
    health = await unhealthy.uploads.health()
    assert health.healthy is False
    assert health.error is not None


async def test_reporting_status_cancel_reconcile_and_junit_variants(
    service: EvidenceService,
    store: InMemoryEvidenceStore,
    blob_store: LocalFilesystemBlobStore,
    sample_plan: Any,
    evidence_fixtures: Path,
) -> None:
    bundle = await register_complete_run(service, sample_plan, evidence_fixtures)
    identity = IdempotencyIdentity(
        instance_id=INSTANCE_ID,
        run_id=RUN_ID,
        attempt=1,
        idempotency_key=f"{bundle.evidence_id}:allure",
    )
    unknown = await service.reporting.status(
        StatusRequest(contract_version="1.1.0", identity=identity)
    )
    assert unknown.state == "unknown"
    assert unknown.error is not None
    assert unknown.error.code == "projection_not_found"

    started = await service.reporting.start(
        StartRequest(
            contract_version="1.1.0",
            identity=identity,
            deadline=Deadline(timeout_seconds=30),
            payload={"evidence_id": bundle.evidence_id, "projection_kind": "allure"},
        )
    )
    assert started.state == "succeeded"
    status = await service.reporting.status(
        StatusRequest(contract_version="1.1.0", identity=identity)
    )
    assert status.state == "succeeded"

    reconciled = await service.reporting.reconcile(
        ReconcileRequest(contract_version="1.1.0", identity=identity, reason="check")
    )
    assert reconciled.state == "succeeded"
    cancelled = await service.reporting.cancel(
        CancelRequest(
            contract_version="1.1.0",
            identity=identity,
            reason="rebuild",
            term_grace_seconds=0,
        )
    )
    assert cancelled.state == "cancelled"
    assert (
        await service.reporting.cancel(
            CancelRequest(
                contract_version="1.1.0",
                identity=identity,
                reason="again",
                term_grace_seconds=0,
            )
        )
    ).state == "cancelled"
    rebuilt = await service.reporting.reconcile(
        ReconcileRequest(contract_version="1.1.0", identity=identity, reason="rebuild")
    )
    assert rebuilt.state == "succeeded"
    assert (await service.reporting.health()).healthy is True

    with pytest.raises(EvidenceNotFoundError):
        await service.reporting.cancel(
            CancelRequest(
                contract_version="1.1.0",
                identity=identity.model_copy(
                    update={"idempotency_key": "missing:allure"}
                ),
                reason="none",
                term_grace_seconds=0,
            )
        )

    # Exercise JUnit failure, error, skipped, DTD, and malformed XML branches.

    for xml_text, expected in (
        (
            '<testsuite><testcase name="a">'
            '<failure message="bad">trace</failure></testcase></testsuite>',
            "failed",
        ),
        (
            '<testsuite><testcase name="b">'
            '<error message="boom"/></testcase></testsuite>',
            "broken",
        ),
        (
            '<testsuite><testcase name="c">'
            '<skipped message="later"/></testcase></testsuite>',
            "skipped",
        ),
        ("<!DOCTYPE foo><testsuite/>", "failed"),
        ("<not-closed>", "failed"),
        ("<testsuite/>", "broken"),
    ):
        key = f"projections/{bundle.evidence_id}/junit-test.xml"
        await blob_store.put_bytes(key, xml_text.encode())

        artifact = StoredArtifact(
            artifact_id=ARTIFACT_IDS["browser_junit"],
            instance_id=INSTANCE_ID,
            run_id=RUN_ID,
            attempt=1,
            shard_id="shard-browser",
            artifact_type="junit_xml",
            uri=blob_store.uri_for(key),
            storage_key=key,
            filename="junit.xml",
            media_type="application/xml",
            size_bytes=len(xml_text),
            digest=sha256_digest(xml_text.encode()),
            declared_digest=sha256_digest(xml_text.encode()),
            classification="synthetic",
            retention="90d",
            status=ArtifactStatus.VERIFIED,
            created_at=utc_now(),
            updated_at=utc_now(),
        )
        cases = await service.reporting.generator._parse_junit_cases(
            artifact, bundle, "shard-browser", {}
        )
        assert cases[0]["status"] == expected, xml_text


async def test_retention_deletion_backlog_on_backend_error(
    store: InMemoryEvidenceStore, tmp_path: Path
) -> None:
    from qaas.evidence.retention import RetentionEngine

    class _FlakyBlobs(LocalFilesystemBlobStore):
        async def delete(self, key: str) -> bool:
            raise OSError("simulated disk error")

    blobs = _FlakyBlobs(tmp_path / "flaky")
    engine = RetentionEngine(store, blobs)
    artifact = StoredArtifact(
        artifact_id=ARTIFACT_IDS["extra"],
        instance_id=INSTANCE_ID,
        run_id=RUN_ID,
        attempt=1,
        shard_id="shard-unit",
        artifact_type="log",
        uri="file:///x",
        storage_key="originals/x",
        filename="x.log",
        media_type="text/plain",
        size_bytes=1,
        digest=sha256_digest(b"x"),
        declared_digest=sha256_digest(b"x"),
        classification="synthetic",
        retention="1d",
        status=ArtifactStatus.VERIFIED,
        created_at=datetime(2026, 1, 1, tzinfo=UTC),
        updated_at=datetime(2026, 1, 1, tzinfo=UTC),
    )
    await store.put_artifact(artifact)
    report = await engine.apply_retention(
        INSTANCE_ID, now=datetime(2026, 3, 1, tzinfo=UTC)
    )
    assert report.decisions[0].action == RetentionAction.PENDING_DELETION
    assert "OSError" in report.decisions[0].reason


async def test_sqlalchemy_store_full_crud_mappings() -> None:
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
    now = utc_now()

    from qaas.contracts.models import EvidenceEnvironment
    from qaas.evidence.specs import (
        ArtifactRequirement,
        RunEvidencePlan,
        ShardRequirement,
    )

    plan = RunEvidencePlan(
        instance_id=INSTANCE_ID,
        run_id=RUN_ID,
        attempt=1,
        run_spec={"instance_id": INSTANCE_ID, "run_id": RUN_ID},
        run_spec_sha256="sha256:" + "a" * 64,
        acceptance_profile_id="gate",
        acceptance_profile_version="1.0.0",
        shards=[
            ShardRequirement(
                shard_id="shard-unit",
                required_artifacts=[
                    ArtifactRequirement(artifact_type="log", media_types=["text/plain"])
                ],
            )
        ],
        environment=EvidenceEnvironment(
            images=["ghcr.io/x/y@sha256:" + "a" * 64],
            dependencies=[],
            runtime={"language": "python", "version": "3.11"},
            network_policy="netpol",
            data_snapshot=None,
        ),
        started_at="2026-12-16T09:00:00Z",
    )
    session.get.return_value = None
    await db.upsert_plan(plan)
    assert session.add.called

    run_row = EvidenceRunRow(
        run_id=RUN_ID,
        instance_id=INSTANCE_ID,
        attempt=1,
        run_spec_sha256=plan.run_spec_sha256,
        status="running",
        plan=plan.model_dump(mode="json"),
        started_at=now,
        created_at=now,
        updated_at=now,
    )
    session.get.return_value = run_row
    loaded = await db.get_plan(INSTANCE_ID, RUN_ID, 1)
    assert loaded is not None and loaded.run_id == RUN_ID
    assert await db.get_plan("22222222-2222-4222-8222-222222222222", RUN_ID, 1) is None

    await db.record_shard_result(INSTANCE_ID, RUN_ID, 1, shard_result("shard-unit"))
    assert "shard_results" in run_row.plan
    assert len(await db.list_shard_results(INSTANCE_ID, RUN_ID, 1)) == 1

    spec = make_spec(b"hello")
    upload = UploadSession(
        upload_id="upl-sql-1",
        instance_id=INSTANCE_ID,
        run_id=RUN_ID,
        attempt=1,
        shard_id="shard-unit",
        idempotency_key="idem-sql-crud-0001",
        request_sha256=sha256_digest(b"req"),
        spec=spec,
        state=UploadState.ACCEPTED,
        provider_handle="upl_upl-sql-1",
        created_at=now,
        updated_at=now,
    )
    upload_row = EvidenceUploadRow(
        upload_id=upload.upload_id,
        instance_id=upload.instance_id,
        run_id=upload.run_id,
        attempt=1,
        shard_id=upload.shard_id,
        idempotency_key=upload.idempotency_key,
        request_sha256=upload.request_sha256,
        artifact_id=spec.artifact_id,
        artifact_type=spec.artifact_type,
        filename=spec.filename,
        media_type=spec.media_type,
        expected_size_bytes=spec.size_bytes,
        expected_digest=spec.digest,
        classification=spec.classification.value,
        retention=spec.retention,
        bytes_received=0,
        part_count=0,
        retry_count=0,
        state="accepted",
        provider_handle=upload.provider_handle,
        created_at=now,
        updated_at=now,
    )
    session.scalar.return_value = upload_row
    existing, created = await db.create_upload(upload)
    assert created is False and existing.upload_id == upload.upload_id

    session.get.return_value = upload_row
    session.scalar.return_value = None
    part = UploadPartRecord(
        part_number=1,
        byte_offset=0,
        size_bytes=5,
        digest=sha256_digest(b"hello"),
        storage_key="staging/upl-sql-1/part-000001",
        created_at=now,
    )
    added, _ = await db.add_upload_part(upload.upload_id, part)
    assert added is True and upload_row.bytes_received == 5

    dup_row = EvidenceUploadPartRow(
        upload_id=upload.upload_id,
        part_number=1,
        byte_offset=0,
        size_bytes=5,
        digest=part.digest,
        storage_key=part.storage_key,
        created_at=now,
    )
    session.scalar.side_effect = [dup_row, dup_row]
    added_again, retry = await db.add_upload_part(upload.upload_id, part)
    assert added_again is False and retry == 1
    session.scalar.side_effect = [dup_row, None]
    with pytest.raises(UploadConflictError):
        await db.add_upload_part(
            upload.upload_id,
            part.model_copy(update={"digest": sha256_digest(b"other")}),
        )
    session.scalar.side_effect = [dup_row]
    with pytest.raises(UploadConflictError):
        await db.add_upload_part(
            upload.upload_id,
            part.model_copy(update={"part_number": 3, "byte_offset": 10}),
        )
    session.scalar.side_effect = None
    session.scalar.return_value = None

    session.scalars.return_value = [dup_row]
    assert len(await db.list_upload_parts(upload.upload_id)) == 1
    assert await db.delete_upload_parts(upload.upload_id) == [part.storage_key]
    await db.update_upload(upload)

    art_row = EvidenceArtifactRow(
        artifact_id=spec.artifact_id,
        instance_id=INSTANCE_ID,
        run_id=RUN_ID,
        attempt=1,
        evidence_id=None,
        shard_id="shard-unit",
        artifact_type="log",
        uri="file:///x",
        storage_key="originals/x",
        filename="output.log",
        media_type="text/plain",
        size_bytes=5,
        digest=spec.digest,
        declared_digest=spec.digest,
        classification="synthetic",
        retention="90d",
        status="verified",
        created_at=now,
        updated_at=now,
    )
    session.get.return_value = art_row
    assert (await db.get_artifact(INSTANCE_ID, spec.artifact_id)) is not None
    session.scalars.return_value = [art_row]
    assert len(await db.list_artifacts(INSTANCE_ID, run_id=RUN_ID, attempt=1)) == 1
    await db.update_artifact_status(
        INSTANCE_ID, spec.artifact_id, ArtifactStatus.DELETED
    )
    await db.bind_artifacts_to_bundle(
        "88888888-8888-4888-8888-888888888888", [spec.artifact_id]
    )

    defect = EvidenceDefect(
        instance_id=INSTANCE_ID,
        run_id=RUN_ID,
        attempt=1,
        defect_type=DefectType.SECRET_DETECTED,
        severity=DefectSeverity.CRITICAL,
        action=DefectAction.REDACTED,
        detail={"patterns": ["jwt"]},
        created_at=now,
    )
    await db.add_defect(defect)
    defect_row = EvidenceDefectRow(
        defect_id=defect.defect_id,
        instance_id=INSTANCE_ID,
        run_id=RUN_ID,
        attempt=1,
        defect_type="secret_detected",
        severity="critical",
        action="redacted",
        detail={"patterns": ["jwt"]},
        created_at=now,
    )
    session.scalars.return_value = [defect_row]
    assert len(await db.list_defects(INSTANCE_ID, run_id=RUN_ID)) == 1

    hold = EvidenceHold(
        instance_id=INSTANCE_ID,
        scope=HoldScope.ARTIFACT,
        target_id=spec.artifact_id,
        hold_type=HoldType.LEGAL,
        reason="legal",
        created_by="counsel",
        created_at=now,
    )
    session.get.return_value = None
    await db.put_hold(hold)
    hold_row = EvidenceHoldRow(
        hold_id=hold.hold_id,
        instance_id=INSTANCE_ID,
        scope="artifact",
        target_id=spec.artifact_id,
        hold_type="legal",
        reason="legal",
        active=True,
        created_by="counsel",
        created_at=now,
    )
    session.get.return_value = hold_row
    await db.put_hold(hold)
    released = await db.release_hold(
        INSTANCE_ID, hold.hold_id, released_by="counsel", released_at=now
    )
    assert released.active is False
    session.scalars.return_value = [hold_row]
    assert len(await db.list_holds(INSTANCE_ID)) == 1

    ref = ProposalEvidenceRef(
        proposal_id="99999999-9999-4999-8999-999999999999",
        evidence_id="88888888-8888-4888-8888-888888888888",
        instance_id=INSTANCE_ID,
        proposal_status="accepted",
        updated_at=now,
    )
    session.get.return_value = None
    await db.link_proposal(ref)
    ref_row = EvidenceProposalRefRow(
        proposal_id=ref.proposal_id,
        evidence_id=ref.evidence_id,
        instance_id=INSTANCE_ID,
        proposal_status="accepted",
        updated_at=now,
    )
    session.get.return_value = ref_row
    await db.link_proposal(ref)
    session.scalars.return_value = [ref_row]
    assert len(await db.list_proposal_refs(INSTANCE_ID)) == 1

    decision = RetentionDecision(
        artifact_id=spec.artifact_id,
        instance_id=INSTANCE_ID,
        action=RetentionAction.RETAINED,
        reason="within window",
        policy="90d",
        evaluated_at=now,
    )
    await db.add_retention_decision(decision)
    ret_row = EvidenceRetentionEventRow(
        event_id=decision.decision_id,
        instance_id=INSTANCE_ID,
        artifact_id=spec.artifact_id,
        action="retained",
        reason="within window",
        policy="90d",
        created_at=now,
    )
    session.scalars.return_value = [ret_row]
    assert len(await db.list_retention_decisions(INSTANCE_ID)) == 1

    projection = ProjectionRecord(
        evidence_id=ref.evidence_id,
        instance_id=INSTANCE_ID,
        projection_kind="allure",
        state="succeeded",
        uri="file:///index.html",
        created_at=now,
        updated_at=now,
    )
    session.scalar.return_value = None
    await db.save_projection(projection)
    proj_row = EvidenceProjectionRow(
        projection_id=projection.projection_id,
        evidence_id=ref.evidence_id,
        instance_id=INSTANCE_ID,
        projection_kind="allure",
        state="succeeded",
        uri="file:///index.html",
        created_at=now,
        updated_at=now,
    )
    session.scalar.return_value = proj_row
    await db.save_projection(projection)
    assert (await db.get_projection(INSTANCE_ID, ref.evidence_id, "allure")) is not None


async def _aiter(data: bytes) -> Any:
    yield data


__all__ = ["zipfile"]
