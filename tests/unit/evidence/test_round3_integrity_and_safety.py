"""Round-3 regressions: bundle lineage, SQL atomicity, safety, and retention."""

from __future__ import annotations

import io
import json
import struct
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from botocore.stub import ANY, Stubber
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from helpers import (
    ALL_PERMISSIONS,
    ARTIFACT_IDS,
    INSTANCE_ID,
    OTHER_INSTANCE_ID,
    RUN_ID,
    build_plan,
    make_spec,
    open_backend_store,
    pe_bytes,
    png_bytes,
    register_complete_run,
    shard_result,
    start_request,
    tar_bytes,
    upload_artifact,
    zip_bytes,
)
from pydantic import ValidationError
from sqlalchemy import CreateTable
from sqlalchemy.dialects import postgresql

from qaas.contracts.canonical import sha256_digest
from qaas.contracts.common import RunStatus, ShardStatus
from qaas.contracts.validation import validate_contract
from qaas.evidence.completeness import CompletenessEvaluator
from qaas.evidence.errors import (
    ArtifactTooLargeError,
    CrossInstanceAccessError,
    EvidenceError,
    EvidenceImmutableError,
    EvidenceNotFoundError,
    HostileArtifactError,
    QuarantinedArtifactError,
    UploadConflictError,
)
from qaas.evidence.export_restore import EvidenceRestorer
from qaas.evidence.models import (
    ArtifactStatus,
    DefectAction,
    EvidenceArtifactRow,
    EvidenceBundleRow,
    EvidenceHoldRow,
    EvidenceRunRow,
    EvidenceUploadRow,
    HoldScope,
    HoldType,
    RetentionAction,
    UploadState,
)
from qaas.evidence.registry import bundle_to_wire
from qaas.evidence.router import Principal, build_evidence_router
from qaas.evidence.safety import ArtifactSafetyInspector, SafetyPolicy, gzip_bytes
from qaas.evidence.service import EvidenceService
from qaas.evidence.specs import (
    BundleRecord,
    RunEvidencePlan,
    ShardExecutionResult,
    StoredArtifact,
    utc_now,
)
from qaas.evidence.storage import (
    BlobInfo,
    LocalFilesystemBlobStore,
    S3BlobStore,
    S3StorageConfig,
)
from qaas.evidence.store import InMemoryEvidenceStore, _upload_from_row
from qaas.evidence.uploads import ResumableUploadManager, UploadPolicy

GH_TOKEN = "ghp_abcdefghijklmnopqrstuvwxyz1234567890"


@pytest.mark.at("AT-005-01")
async def test_b2_finalize_bundle_with_null_data_snapshot_preserves_required_key(
    service: EvidenceService,
    sample_plan: RunEvidencePlan,
    run_spec_dict: dict[str, Any],
    evidence_fixtures: Path,
) -> None:
    env = sample_plan.environment.model_copy(
        update={"data_snapshot": None, "region": None, "sandbox_vm_id": None}
    )
    plan = RunEvidencePlan.from_run_spec(
        run_spec_dict,
        shards=sample_plan.shards,
        environment=env,
        started_at=sample_plan.started_at,
    )
    bundle = await register_complete_run(service, plan, evidence_fixtures)
    assert bundle.status == RunStatus.PASSED
    assert bundle.environment.data_snapshot is None
    wire = bundle_to_wire(bundle)
    assert "data_snapshot" in wire["environment"]
    assert wire["environment"]["data_snapshot"] is None
    assert "region" not in wire["environment"]
    assert "sandbox_vm_id" not in wire["environment"]
    validation = validate_contract("EvidenceBundle", wire)
    assert validation.valid, validation.errors
    reloaded = await service.get_bundle(
        instance_id=INSTANCE_ID,
        evidence_id=bundle.evidence_id,
        permissions=ALL_PERMISSIONS,
    )
    assert reloaded.bundle_sha256 == bundle.bundle_sha256


@pytest.mark.at("AT-005-02")
async def test_b3_sql_upload_provenance_survives_reload(
    sql_store: Any,
    tmp_path: Path,
) -> None:
    ddl = str(
        CreateTable(EvidenceUploadRow.__table__).compile(dialect=postgresql.dialect())
    )
    assert "runner_identity" in ddl
    assert "sandbox_vm_id" in ddl

    payload = b"hello world\n"
    spec = make_spec(payload, artifact_id=ARTIFACT_IDS["unit_log"])
    assert spec.runner_identity is not None and spec.sandbox_vm_id is not None
    now = utc_now()
    row = EvidenceUploadRow(
        upload_id="upl-provenance-1",
        instance_id=INSTANCE_ID,
        run_id=RUN_ID,
        attempt=1,
        shard_id=spec.shard_id,
        idempotency_key="idem-provenance-1",
        request_sha256=sha256_digest("req"),
        artifact_id=spec.artifact_id,
        artifact_type=spec.artifact_type,
        filename=spec.filename,
        media_type=spec.media_type,
        expected_size_bytes=spec.size_bytes,
        expected_digest=spec.digest,
        classification=spec.classification.value,
        retention=spec.retention,
        runner_identity=spec.runner_identity,
        sandbox_vm_id=spec.sandbox_vm_id,
        bytes_received=0,
        part_count=0,
        retry_count=0,
        state="accepted",
        provider_handle="upl_upl-provenance-1",
        error=None,
        created_at=now,
        updated_at=now,
    )
    restored = _upload_from_row(row)
    assert restored.spec.runner_identity == spec.runner_identity
    assert restored.spec.sandbox_vm_id == spec.sandbox_vm_id

    blobs = LocalFilesystemBlobStore(tmp_path / "sql-prov-blobs")
    manager = ResumableUploadManager(sql_store, blobs, ArtifactSafetyInspector())
    started = await manager.start(
        start_request(spec, idempotency_key="idem-sql-prov-e2e-1")
    )
    assert started.provider_handle is not None
    upload_id = started.provider_handle.removeprefix("upl_")
    await manager.write_chunk(upload_id, offset=0, data=payload)
    artifact = await manager.finalize(upload_id)
    assert artifact.runner_identity == spec.runner_identity
    assert artifact.sandbox_vm_id == spec.sandbox_vm_id

    reloaded_session = await sql_store.get_upload_by_handle(upload_id)
    assert reloaded_session is not None
    assert reloaded_session.spec.runner_identity == spec.runner_identity
    assert reloaded_session.spec.sandbox_vm_id == spec.sandbox_vm_id
    reloaded_art = await sql_store.get_artifact(INSTANCE_ID, spec.artifact_id)
    assert reloaded_art is not None
    assert reloaded_art.runner_identity == spec.runner_identity
    assert reloaded_art.sandbox_vm_id == spec.sandbox_vm_id


@pytest.mark.at("AT-005-02")
@pytest.mark.parametrize("backend", ["memory", "sql"])
async def test_b4_low3_artifact_id_collisions_rejected_without_orphans_or_clobber(
    backend: str,
    sample_plan: RunEvidencePlan,
    tmp_path: Path,
) -> None:
    async with open_backend_store(backend) as store:
        blobs = LocalFilesystemBlobStore(tmp_path / f"blobs-{backend}")
        svc = EvidenceService(store, blobs, export_root=tmp_path)
        await svc.create_plan(
            sample_plan,
            instance_id=sample_plan.instance_id,
            permissions=ALL_PERMISSIONS,
        )

        original = b"original verified bytes\n"
        art1 = await upload_artifact(
            svc, make_spec(original, artifact_id=ARTIFACT_IDS["extra"]), original
        )

        run2 = "66666666-6666-4666-8666-666666666666"
        with pytest.raises((UploadConflictError, EvidenceImmutableError)):
            started = await svc.uploads.start(
                start_request(
                    make_spec(original, artifact_id=ARTIFACT_IDS["extra"]),
                    idempotency_key="idem-cross-run-0001",
                    run_id=run2,
                )
            )
            uid = started.provider_handle.removeprefix("upl_")
            await svc.uploads.write_chunk(uid, offset=0, data=original)
            await svc.uploads.finalize(uid)
        assert await store.list_artifacts(INSTANCE_ID, run_id=run2) == []
        assert not (blobs.root / "originals" / INSTANCE_ID / run2).exists()

        with pytest.raises(
            (UploadConflictError, CrossInstanceAccessError, EvidenceImmutableError)
        ):
            await svc.uploads.start(
                start_request(
                    make_spec(original, artifact_id=ARTIFACT_IDS["extra"]),
                    idempotency_key="idem-cross-inst-0001",
                    instance_id=OTHER_INSTANCE_ID,
                )
            )

        with pytest.raises((UploadConflictError, EvidenceImmutableError)):
            await upload_artifact(
                svc,
                make_spec(
                    original,
                    artifact_id=ARTIFACT_IDS["extra"],
                    shard_id="shard-browser",
                ),
                original,
                idempotency_key="idem-cross-shard-0001",
            )

        with pytest.raises((UploadConflictError, EvidenceImmutableError)):
            await upload_artifact(
                svc,
                make_spec(
                    original,
                    artifact_id=ARTIFACT_IDS["extra"],
                    media_type="text/markdown",
                    filename="other.md",
                ),
                original,
                idempotency_key="idem-retyped-0001",
            )

        tampered = b"tampered bytes with same artifact and filename\n"
        with pytest.raises((UploadConflictError, EvidenceImmutableError)):
            await upload_artifact(
                svc,
                make_spec(tampered, artifact_id=ARTIFACT_IDS["extra"]),
                tampered,
                idempotency_key="idem-same-key-diff-bytes-0001",
            )
        stored = await svc.read_artifact(
            instance_id=INSTANCE_ID,
            artifact_id=ARTIFACT_IDS["extra"],
            permissions=ALL_PERMISSIONS,
        )
        assert stored.content == original
        assert sha256_digest(stored.content) == art1.digest


@pytest.mark.at("AT-005-02")
async def test_b4_bundle_save_and_artifact_binding_are_atomic_in_sql(
    sql_store: Any,
    sample_plan: RunEvidencePlan,
) -> None:
    await sql_store.upsert_plan(sample_plan)
    now = utc_now()
    foreign_art = StoredArtifact(
        artifact_id=ARTIFACT_IDS["extra"],
        instance_id=OTHER_INSTANCE_ID,
        run_id=RUN_ID,
        attempt=1,
        shard_id="shard-unit",
        artifact_type="log",
        uri="file:///foreign",
        storage_key="originals/foreign",
        filename="foreign.log",
        media_type="text/plain",
        size_bytes=3,
        digest=sha256_digest(b"abc"),
        declared_digest=sha256_digest(b"abc"),
        classification="synthetic",
        retention="90d",
        status=ArtifactStatus.VERIFIED,
        created_at=now,
        updated_at=now,
    )
    await sql_store.put_artifact(foreign_art)

    doc: dict[str, Any] = {
        "schema_version": "1.1.0",
        "evidence_id": "88888888-8888-4888-8888-888888888888",
        "instance_id": INSTANCE_ID,
        "run_id": RUN_ID,
        "attempt": 1,
        "run_spec_sha256": sample_plan.run_spec_sha256,
        "status": "incomplete",
        "shards": [
            {
                "shard_id": "shard-unit",
                "attempt": 1,
                "terminal_classification": "passed",
                "required_artifacts_present": False,
                "previous_attempt_id": None,
            }
        ],
        "artifacts": [],
        "environment": sample_plan.environment.model_dump(mode="json"),
        "started_at": sample_plan.started_at,
        "ended_at": "2026-12-16T09:15:00Z",
        "completeness": {
            "complete": False,
            "missing_required": ["artifact:shard-unit:log"],
            "reasons": ["missing"],
        },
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
    with pytest.raises(
        CrossInstanceAccessError,
        match="bundle binding references a foreign or missing artifact",
    ):
        await sql_store.save_bundle(
            record,
            [shard_result("shard-unit")],
            artifact_ids=[foreign_art.artifact_id],
            check_verified_snapshot=False,
        )
    assert await sql_store.get_bundle_for_attempt(INSTANCE_ID, RUN_ID, 1) is None
    assert await sql_store.get_bundle(INSTANCE_ID, record.evidence_id) is None
    untouched = await sql_store.get_artifact(OTHER_INSTANCE_ID, foreign_art.artifact_id)
    assert untouched is not None and untouched.evidence_id is None


@pytest.mark.at("AT-005-02")
@pytest.mark.parametrize("backend", ["memory", "sql"])
async def test_b4_finalize_upload_racing_bundle_finalization_never_leaves_unbound(
    backend: str,
    sample_plan: RunEvidencePlan,
    evidence_fixtures: Path,
    tmp_path: Path,
) -> None:
    async with open_backend_store(backend) as store:
        blobs = LocalFilesystemBlobStore(tmp_path / f"race-blobs-{backend}")
        svc = EvidenceService(store, blobs, export_root=tmp_path)
        await svc.create_plan(
            sample_plan,
            instance_id=sample_plan.instance_id,
            permissions=ALL_PERMISSIONS,
        )
        late_spec = make_spec(b"late bytes\n", artifact_id=ARTIFACT_IDS["extra"])
        started = await svc.uploads.start(
            start_request(late_spec, idempotency_key="idem-race-late-0001")
        )
        uid = started.provider_handle.removeprefix("upl_")
        await svc.uploads.write_chunk(uid, offset=0, data=b"late bytes\n")

        await register_complete_run(svc, sample_plan, evidence_fixtures)
        with pytest.raises(EvidenceImmutableError):
            await svc.uploads.finalize(uid)

        unbound = [
            art
            for art in await store.list_artifacts(INSTANCE_ID, run_id=RUN_ID, attempt=1)
            if art.evidence_id is None
        ]
        assert unbound == []
        late_blob_dir = (
            blobs.root
            / "originals"
            / INSTANCE_ID
            / RUN_ID
            / "1"
            / late_spec.artifact_id
        )
        assert not late_blob_dir.exists()


@pytest.mark.at("AT-005-03")
async def test_low2_shard_attempt_exit_code_and_unplanned_shard_guards(
    service: EvidenceService,
    store: InMemoryEvidenceStore,
    sample_plan: RunEvidencePlan,
    evidence_fixtures: Path,
) -> None:
    await service.create_plan(
        sample_plan, instance_id=sample_plan.instance_id, permissions=ALL_PERMISSIONS
    )
    with pytest.raises(EvidenceError) as attempt_exc:
        await service.record_shard_result(
            instance_id=INSTANCE_ID,
            run_id=RUN_ID,
            attempt=1,
            result=shard_result("shard-unit", attempt=99),
            permissions=ALL_PERMISSIONS,
        )
    assert attempt_exc.value.code == "attempt_mismatch"

    with pytest.raises(EvidenceError):
        await service.record_shard_result(
            instance_id=INSTANCE_ID,
            run_id=RUN_ID,
            attempt=1,
            result=ShardExecutionResult(
                shard_id="shard-unit",
                attempt=1,
                terminal_classification=ShardStatus.PASSED,
                exit_code=1,
            ),
            permissions=ALL_PERMISSIONS,
        )

    with pytest.raises(EvidenceError):
        await service.record_shard_result(
            instance_id=INSTANCE_ID,
            run_id=RUN_ID,
            attempt=1,
            result=shard_result("shard-rogue"),
            permissions=ALL_PERMISSIONS,
        )

    # Even if an unplanned or inconsistent shard bypasses the facade, evaluation
    # must never mark the run passed or crash with an unhandled ValidationError.
    await store.record_shard_result(INSTANCE_ID, RUN_ID, 1, shard_result("shard-rogue"))
    await store.record_shard_result(
        INSTANCE_ID,
        RUN_ID,
        1,
        ShardExecutionResult(
            shard_id="shard-unit",
            attempt=1,
            terminal_classification=ShardStatus.PASSED,
            exit_code=1,
        ),
    )
    evaluator = CompletenessEvaluator()
    results = {
        item.shard_id: item
        for item in await store.list_shard_results(INSTANCE_ID, RUN_ID, 1)
    }
    evaluation = evaluator.evaluate(sample_plan, results, [])
    assert evaluation.complete is False
    assert any("shard-rogue" in key for key in evaluation.missing_required)


@pytest.mark.at("AT-005-03")
@pytest.mark.parametrize("corruption", ["rogue_shard", "nonzero_exit"])
async def test_low2_finalize_never_emits_passed_for_nonzero_exit_or_unplanned_shard(
    store: InMemoryEvidenceStore,
    blob_store: LocalFilesystemBlobStore,
    sample_plan: RunEvidencePlan,
    evidence_fixtures: Path,
    tmp_path: Path,
    corruption: str,
) -> None:
    from helpers import register_shard_results_only

    service = EvidenceService(store, blob_store, export_root=tmp_path)
    await service.create_plan(
        sample_plan, instance_id=sample_plan.instance_id, permissions=ALL_PERMISSIONS
    )
    for key, shard_id, atype, fname, mtype, payload in (
        (
            "unit_junit",
            "shard-unit",
            "junit_xml",
            "junit.xml",
            "application/xml",
            (evidence_fixtures / "junit-unit.xml").read_bytes(),
        ),
        ("unit_log", "shard-unit", "log", "unit.log", "text/plain", b"2 passed\n"),
        (
            "browser_junit",
            "shard-browser",
            "junit_xml",
            "junit.xml",
            "application/xml",
            (evidence_fixtures / "junit-browser.xml").read_bytes(),
        ),
        (
            "browser_shot",
            "shard-browser",
            "screenshot",
            "final.png",
            "image/png",
            png_bytes(),
        ),
        (
            "browser_trace",
            "shard-browser",
            "trace",
            "trace.zip",
            "application/zip",
            zip_bytes({"trace.json": b"[]"}),
        ),
    ):
        await upload_artifact(
            service,
            make_spec(
                payload,
                artifact_id=ARTIFACT_IDS[key],
                shard_id=shard_id,
                artifact_type=atype,
                filename=fname,
                media_type=mtype,
            ),
            payload,
        )
    await register_shard_results_only(service, sample_plan)
    if corruption == "rogue_shard":
        await store.record_shard_result(
            INSTANCE_ID, RUN_ID, 1, shard_result("shard-rogue")
        )
    else:
        await store.record_shard_result(
            INSTANCE_ID,
            RUN_ID,
            1,
            ShardExecutionResult(
                shard_id="shard-unit",
                attempt=1,
                terminal_classification=ShardStatus.PASSED,
                exit_code=1,
            ),
        )
    try:
        bundle = await service.finalize_run(
            instance_id=INSTANCE_ID,
            run_id=RUN_ID,
            attempt=1,
            ended_at="2026-12-16T09:15:00Z",
            requested_status=RunStatus.PASSED,
            permissions=ALL_PERMISSIONS,
        )
    except ValidationError as exc:
        pytest.fail(f"unhandled pydantic ValidationError escaped finalize: {exc}")
    assert bundle.status != RunStatus.PASSED
    assert bundle.completeness.complete is False


@pytest.mark.at("AT-005-04")
@pytest.mark.parametrize(
    ("data", "media_type", "filename"),
    [
        (b"MZ" + b"\x90" * 62 + b"\x00" * 400, "application/octet-stream", "dos.exe"),
        (
            b"MZ" + b"\x00" * 58 + struct.pack("<I", 0xFFFFFFF0) + b"\x00" * 400,
            "application/octet-stream",
            "corrupt.exe",
        ),
        (pe_bytes(), "application/octet-stream", "pe.exe"),
        (b"MZ" + b"\x90" * 62 + b"\x00" * 400, "image/png", "fake.png"),
        (
            b"\x89PNG\r\n\x1a\n<html><script>alert(1)</script>",
            "image/png",
            "fake.png",
        ),
    ],
)
def test_medium2_dos_mz_and_fake_png_sniffing_rejected(
    data: bytes, media_type: str, filename: str
) -> None:
    inspector = ArtifactSafetyInspector()
    with pytest.raises(HostileArtifactError):
        inspector.inspect(
            data, spec=make_spec(data, filename=filename, media_type=media_type)
        )

    valid_png = png_bytes()
    ok = inspector.inspect(
        valid_png, spec=make_spec(valid_png, filename="ok.png", media_type="image/png")
    )
    assert ok.quarantined is False and ok.media_type == "image/png"

    broken_crc = bytearray(valid_png)
    broken_crc[29] ^= 0xFF
    with pytest.raises(HostileArtifactError):
        inspector.inspect(
            bytes(broken_crc),
            spec=make_spec(
                bytes(broken_crc), filename="bad.png", media_type="image/png"
            ),
        )


@pytest.mark.at("AT-005-04")
def test_medium3_multimember_gzip_enforces_max_archive_entries() -> None:
    twenty = b"".join(gzip_bytes(b"x") for _ in range(20))
    with pytest.raises(HostileArtifactError) as limited:
        ArtifactSafetyInspector(SafetyPolicy(max_archive_entries=10)).inspect(
            twenty,
            spec=make_spec(twenty, filename="many.gz", media_type="application/gzip"),
        )
    assert limited.value.code == "archive_bomb"

    five_thousand = b"".join(gzip_bytes(b"x") for _ in range(5000))
    with pytest.raises(HostileArtifactError) as default_limit:
        ArtifactSafetyInspector().inspect(
            five_thousand,
            spec=make_spec(
                five_thousand, filename="many5k.gz", media_type="application/gzip"
            ),
        )
    assert default_limit.value.code == "archive_bomb"

    mixed = gzip_bytes(f"auth={GH_TOKEN}\n".encode()) + gzip_bytes(b"clean\n")
    result = ArtifactSafetyInspector().inspect(
        mixed, spec=make_spec(mixed, filename="two.gz", media_type="application/gzip")
    )
    assert GH_TOKEN.encode() not in result.content
    assert result.findings


@pytest.mark.at("AT-005-04")
@pytest.mark.parametrize("container", ["png", "zip", "tar"])
def test_medium4_tokens_appended_to_raster_never_verified(container: str) -> None:
    png_with_token = png_bytes() + b"\n" + GH_TOKEN.encode() + b"\n"
    if container == "png":
        data, media, fname = png_with_token, "image/png", "shot.png"
    elif container == "zip":
        data = zip_bytes({"screenshot.png": png_with_token})
        media, fname = "application/zip", "shots.zip"
    else:
        data = tar_bytes({"screenshot.png": png_with_token})
        media, fname = "application/x-tar", "shots.tar"
    try:
        result = ArtifactSafetyInspector().inspect(
            data, spec=make_spec(data, filename=fname, media_type=media)
        )
    except HostileArtifactError:
        return
    assert result.quarantined is True
    assert result.quarantine_reason == "secret_detected"
    assert GH_TOKEN.encode() not in result.content


@pytest.mark.at("AT-005-04")
def test_medium4_utf16_bom_prefixed_binary_still_scans_raw_ascii_tokens() -> None:
    payload = zip_bytes({"blob.bin": b"\xff\xfe\x00\x01" + GH_TOKEN.encode()})
    result = ArtifactSafetyInspector().inspect(
        payload,
        spec=make_spec(payload, filename="blob.zip", media_type="application/zip"),
    )
    assert result.quarantined is True
    assert result.quarantine_reason == "secret_detected"


@pytest.mark.at("AT-005-04")
@pytest.mark.parametrize("encoding", ["utf-16-le", "utf-16", "utf-16-be"])
def test_medium4_utf16_logs_inside_zip_redacted_or_quarantined(encoding: str) -> None:
    payload = zip_bytes({"win.log": ("auth=" + GH_TOKEN + "\r\n").encode(encoding)})
    spec = make_spec(payload, filename="win.zip", media_type="application/zip")
    result = ArtifactSafetyInspector().inspect(payload, spec=spec)
    assert result.quarantined is False
    assert result.findings
    with zipfile.ZipFile(io.BytesIO(result.content)) as zf:
        member = zf.read("win.log")
    assert GH_TOKEN.encode(encoding) not in member
    assert GH_TOKEN.encode() not in member
    assert b"[REDACTED]" in member

    quarantined = ArtifactSafetyInspector(
        SafetyPolicy(secret_action="quarantine")
    ).inspect(payload, spec=spec)
    assert quarantined.quarantined is True


@pytest.mark.at("AT-005-04")
def test_medium4_numeric_json_credentials_redacted_and_refs_preserved() -> None:
    raw = json.dumps(
        {
            "password": 12345678,
            "api_key": 987654321012,
            "client_secret": 42.5,
            "note": "ok",
            "secret_ref": "secret://vault/db",
            "token_budget": 500,
            "empty_password": "",
        }
    ).encode()
    result = ArtifactSafetyInspector().inspect(
        raw, spec=make_spec(raw, filename="creds.json", media_type="application/json")
    )
    parsed = json.loads(result.content)
    assert parsed["password"] == "[REDACTED]"
    assert parsed["api_key"] == "[REDACTED]"
    assert parsed["client_secret"] == "[REDACTED]"
    assert parsed["note"] == "ok"
    assert parsed["secret_ref"] == "secret://vault/db"
    assert parsed["token_budget"] == 500
    assert parsed["empty_password"] == ""
    assert b"12345678" not in result.content
    assert b"987654321012" not in result.content
    assert result.findings


@pytest.mark.at("AT-005-04")
async def test_medium4_rejection_audit_and_router_errors_never_persist_raw_secrets(
    service: EvidenceService,
    store: InMemoryEvidenceStore,
    sample_plan: RunEvidencePlan,
) -> None:
    await service.create_plan(
        sample_plan, instance_id=sample_plan.instance_id, permissions=ALL_PERMISSIONS
    )
    evil_zip = zip_bytes({f"../../{GH_TOKEN}.log": b"hello"})
    spec = make_spec(evil_zip, filename="evilname.zip", media_type="application/zip")
    with pytest.raises(HostileArtifactError) as exc_info:
        await upload_artifact(service, spec, evil_zip)
    assert GH_TOKEN not in str(exc_info.value)

    defects = await store.list_defects(INSTANCE_ID)
    assert defects
    assert GH_TOKEN not in json.dumps([d.model_dump(mode="json") for d in defects])
    session = await store.get_upload_by_identity(
        INSTANCE_ID, RUN_ID, 1, "shard-unit", f"idem-{spec.artifact_id}-attempt-1"
    )
    assert session is not None and session.state == UploadState.FAILED
    assert GH_TOKEN not in json.dumps(session.error)

    app = FastAPI()

    async def _auth(request: Request) -> Principal:
        return Principal(
            subject="qa", instance_id=INSTANCE_ID, permissions=ALL_PERMISSIONS
        )

    app.include_router(build_evidence_router(service, authenticate=_auth))
    client = TestClient(app)
    started = client.post(
        "/v1/evidence/uploads/start",
        json={
            "identity": {
                "instance_id": INSTANCE_ID,
                "run_id": RUN_ID,
                "attempt": 1,
                "shard_id": "shard-unit",
                "idempotency_key": "idem-router-secret-audit-1",
            },
            "payload": spec.model_dump(mode="json"),
        },
    )
    assert started.status_code == 202, started.text
    uid = started.json()["provider_handle"].removeprefix("upl_")
    assert (
        client.put(
            f"/v1/evidence/uploads/{uid}/chunks",
            params={"offset": 0},
            content=evil_zip,
            headers={"Content-Type": "application/octet-stream"},
        ).status_code
        == 200
    )
    rejected = client.post(f"/v1/evidence/uploads/{uid}/finalize")
    assert rejected.status_code == 403
    assert GH_TOKEN not in rejected.text


@pytest.mark.at("AT-005-05")
async def test_low4_failed_physical_delete_persists_pending_deletion_status(
    store: InMemoryEvidenceStore,
    sample_plan: RunEvidencePlan,
    evidence_fixtures: Path,
    tmp_path: Path,
) -> None:
    class _FailingBlobs(LocalFilesystemBlobStore):
        fail = False

        async def delete(self, key: str) -> bool:
            if self.fail:
                raise OSError("synthetic backend outage")
            return await super().delete(key)

    blobs = _FailingBlobs(tmp_path / "flaky-blobs")
    svc = EvidenceService(store, blobs, export_root=tmp_path)
    await register_complete_run(svc, sample_plan, evidence_fixtures)
    blobs.fail = True
    past = datetime(2027, 7, 1, tzinfo=UTC)
    report = await svc.retention.apply_retention(INSTANCE_ID, now=past)
    pending = [
        d for d in report.decisions if d.action == RetentionAction.PENDING_DELETION
    ]
    assert len(pending) == 5
    for decision in pending:
        art = await store.get_artifact(INSTANCE_ID, decision.artifact_id)
        assert art is not None and art.status == ArtifactStatus.PENDING_DELETION
        with pytest.raises(EvidenceNotFoundError):
            await svc.read_artifact(
                instance_id=INSTANCE_ID,
                artifact_id=art.artifact_id,
                permissions=ALL_PERMISSIONS,
            )

    target = pending[0].artifact_id
    await svc.registry.place_hold(
        instance_id=INSTANCE_ID,
        scope=HoldScope.ARTIFACT,
        target_id=target,
        hold_type=HoldType.LEGAL,
        reason="hold placed while pending_deletion",
        created_by="legal",
    )
    blobs.fail = False
    retry = await svc.retention.apply_retention(INSTANCE_ID, now=past)
    retry_target = next(d for d in retry.decisions if d.artifact_id == target)
    assert retry_target.action == RetentionAction.PROTECTED_HOLD
    held_art = await store.get_artifact(INSTANCE_ID, target)
    assert held_art is not None and held_art.status == ArtifactStatus.PENDING_DELETION


@pytest.mark.at("AT-005-02")
async def test_low3_s3_download_url_sanitizes_filename() -> None:
    s3 = S3BlobStore(
        S3StorageConfig(bucket="synthetic-bucket", prefix="evidence"), client=object()
    )
    s3._client = __import__("boto3").client(
        "s3",
        region_name="us-east-1",
        aws_access_key_id="AKIAIOSFODNN7EXAMPLE",
        aws_secret_access_key="synthetic",
    )
    url = s3.download_url(
        "originals/a/b/1/c/f.txt",
        filename="report.txt\"; filename*=UTF-8''evil.html\r\nX-Injected: 1",
        media_type="text/plain",
    )
    disposition = parse_qs(urlsplit(url).query)["response-content-disposition"][0]
    assert "\r" not in disposition and "\n" not in disposition
    assert disposition.startswith('attachment; filename="report.txt_')
    inner = disposition.split('filename="', 1)[1].removesuffix('"')
    assert '"' not in inner


@pytest.mark.at("AT-005-02")
async def test_n3_s3_multipart_upload_uses_configured_sse() -> None:
    s3 = S3BlobStore(
        S3StorageConfig(
            bucket="b",
            multipart_threshold_bytes=1024,
            server_side_encryption="AES256",
            access_key_id="k",
            secret_access_key="s",
        )
    )
    payload = b"z" * 2048
    with Stubber(s3.client) as stubber:
        stubber.add_response(
            "create_multipart_upload",
            {"UploadId": "u1"},
            {
                "Bucket": "b",
                "Key": "evidence/big.bin",
                "ChecksumAlgorithm": "SHA256",
                "ContentType": "application/octet-stream",
                "ServerSideEncryption": "AES256",
            },
        )
        for part in (1, 2):
            stubber.add_response(
                "upload_part",
                {"ETag": f'"e{part}"'},
                {
                    "Bucket": "b",
                    "Key": "evidence/big.bin",
                    "UploadId": "u1",
                    "PartNumber": part,
                    "Body": ANY,
                    "ChecksumSHA256": ANY,
                },
            )
        stubber.add_response(
            "complete_multipart_upload",
            {},
            {
                "Bucket": "b",
                "Key": "evidence/big.bin",
                "UploadId": "u1",
                "MultipartUpload": {
                    "Parts": [
                        {"PartNumber": 1, "ETag": '"e1"'},
                        {"PartNumber": 2, "ETag": '"e2"'},
                    ]
                },
            },
        )
        info = await s3.write_stream(
            "big.bin",
            _aiter(payload),
            max_bytes=4096,
            expected_digest=sha256_digest(payload),
            media_type="application/octet-stream",
        )
        assert info.digest == sha256_digest(payload)
        stubber.assert_no_pending_responses()


@pytest.mark.at("AT-005-05")
async def test_n1_post_finalize_quarantine_hold_revocation_and_release(
    service: EvidenceService,
    store: InMemoryEvidenceStore,
    sample_plan: RunEvidencePlan,
    evidence_fixtures: Path,
) -> None:
    bundle = await register_complete_run(service, sample_plan, evidence_fixtures)
    target = ARTIFACT_IDS["browser_shot"]
    hold = await service.registry.place_hold(
        instance_id=INSTANCE_ID,
        scope=HoldScope.ARTIFACT,
        target_id=target,
        hold_type=HoldType.QUARANTINE,
        reason="post-finalize quarantine",
        created_by="reviewer",
    )
    art = await store.get_artifact(INSTANCE_ID, target)
    assert art is not None and art.status == ArtifactStatus.QUARANTINED
    with pytest.raises(QuarantinedArtifactError):
        await service.read_artifact(
            instance_id=INSTANCE_ID,
            artifact_id=target,
            permissions=frozenset({"artifact:read"}),
        )
    defects = await store.list_defects(INSTANCE_ID, evidence_id=bundle.evidence_id)
    assert any(
        d.action == DefectAction.QUARANTINED
        and d.detail.get("hold_id") == hold.hold_id
        and d.detail.get("qualification_revoked") is True
        for d in defects
    )

    await service.registry.release_hold(
        instance_id=INSTANCE_ID, hold_id=hold.hold_id, released_by="reviewer"
    )
    restored = await store.get_artifact(INSTANCE_ID, target)
    assert restored is not None and restored.status == ArtifactStatus.VERIFIED

    plan2 = build_plan(sample_plan.run_spec, evidence_fixtures, attempt=2)
    await service.create_plan(
        plan2, instance_id=plan2.instance_id, permissions=ALL_PERMISSIONS
    )
    pem = b"-----BEGIN PRIVATE KEY-----\nsynthetic\n-----END PRIVATE KEY-----\n"
    q_art = await upload_artifact(
        service,
        make_spec(
            pem,
            artifact_id="cccccccc-0011-4000-8000-000000000011",
            media_type="application/octet-stream",
            filename="key.bin",
        ),
        pem,
        attempt=2,
    )
    assert q_art.status == ArtifactStatus.QUARANTINED
    q_hold = await service.registry.place_hold(
        instance_id=INSTANCE_ID,
        scope=HoldScope.ARTIFACT,
        target_id=q_art.artifact_id,
        hold_type=HoldType.QUARANTINE,
        reason="extra hold",
        created_by="reviewer",
    )
    await service.registry.release_hold(
        instance_id=INSTANCE_ID, hold_id=q_hold.hold_id, released_by="reviewer"
    )
    still_q = await store.get_artifact(INSTANCE_ID, q_art.artifact_id)
    assert still_q is not None and still_q.status == ArtifactStatus.QUARANTINED


@pytest.mark.at("AT-005-02")
async def test_n2_chunk_size_limit_enforced_in_manager_and_router(
    store: InMemoryEvidenceStore,
    blob_store: LocalFilesystemBlobStore,
    sample_plan: RunEvidencePlan,
    tmp_path: Path,
) -> None:
    policy = UploadPolicy(max_chunk_bytes=64)
    svc = EvidenceService(store, blob_store, upload_policy=policy, export_root=tmp_path)
    await svc.create_plan(
        sample_plan, instance_id=sample_plan.instance_id, permissions=ALL_PERMISSIONS
    )
    spec = make_spec(b"x" * 256, artifact_id=ARTIFACT_IDS["extra"])
    started = await svc.uploads.start(
        start_request(spec, idempotency_key="idem-chunk-limit-0001")
    )
    uid = started.provider_handle.removeprefix("upl_")
    with pytest.raises(ArtifactTooLargeError):
        await svc.uploads.write_chunk(uid, offset=0, data=b"x" * 65)
    assert await store.list_upload_parts(uid) == []

    app = FastAPI()

    async def _auth(request: Request) -> Principal:
        return Principal(
            subject="qa", instance_id=INSTANCE_ID, permissions=ALL_PERMISSIONS
        )

    app.include_router(build_evidence_router(svc, authenticate=_auth))
    client = TestClient(app)
    resp = client.put(
        f"/v1/evidence/uploads/{uid}/chunks",
        params={"offset": 0},
        content=b"x" * 65,
        headers={"Content-Type": "application/octet-stream"},
    )
    assert resp.status_code == 413, resp.text
    assert resp.json()["error"]["code"] == "size_limit_exceeded"


@pytest.mark.at("AT-005-01")
async def test_n5_create_plan_enforces_explicit_instance_binding(
    service: EvidenceService,
    sample_plan: RunEvidencePlan,
) -> None:
    with pytest.raises(CrossInstanceAccessError):
        await service.create_plan(
            sample_plan,
            instance_id=OTHER_INSTANCE_ID,
            permissions=ALL_PERMISSIONS,
        )
    created = await service.create_plan(
        sample_plan,
        instance_id=INSTANCE_ID,
        permissions=ALL_PERMISSIONS,
    )
    assert created.instance_id == INSTANCE_ID


@pytest.mark.at("AT-005-05")
async def test_n4_restore_cleans_up_partial_rows_on_mid_restore_failure(
    service: EvidenceService,
    sample_plan: RunEvidencePlan,
    evidence_fixtures: Path,
    export_root: Path,
    tmp_path: Path,
) -> None:
    bundle = await register_complete_run(service, sample_plan, evidence_fixtures)
    await service.export_bundles(
        instance_id=INSTANCE_ID,
        evidence_ids=[bundle.evidence_id],
        destination=Path("two-artifacts-dir"),
        permissions=ALL_PERMISSIONS,
    )

    class _FailSecondBlobStore(LocalFilesystemBlobStore):
        writes = 0

        async def write_stream(self, key: str, chunks: Any, **kwargs: Any) -> BlobInfo:
            if key.startswith(("originals/", "quarantine/")):
                self.writes += 1
                if self.writes >= 2:
                    raise OSError("synthetic disk failure on second artifact")
            return await super().write_stream(key, chunks, **kwargs)

    flaky = _FailSecondBlobStore(tmp_path / "partial-blobs")
    fresh_store = InMemoryEvidenceStore()
    restorer = EvidenceRestorer(fresh_store, flaky, export_root=export_root)
    with pytest.raises(EvidenceError):
        await restorer.restore_directory(Path("two-artifacts-dir"))
    assert await fresh_store.get_bundle(INSTANCE_ID, bundle.evidence_id) is None
    assert await fresh_store.list_artifacts(INSTANCE_ID) == []
    assert [p for p in flaky.root.rglob("*") if p.is_file()] == []


async def _aiter(data: bytes) -> Any:
    yield data


__all__ = [
    "EvidenceArtifactRow",
    "EvidenceBundleRow",
    "EvidenceHoldRow",
    "EvidenceRunRow",
    "ResumableUploadManager",
    "tar_bytes",
]
