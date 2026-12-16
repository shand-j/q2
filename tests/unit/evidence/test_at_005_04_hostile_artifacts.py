"""AT-005-04: Hostile HTML, archive bombs, executables, and secret redaction."""

from __future__ import annotations

from pathlib import Path

import pytest
from helpers import (
    ALL_PERMISSIONS,
    ARTIFACT_IDS,
    INSTANCE_ID,
    elf_bytes,
    make_spec,
    pe_bytes,
    tar_bytes,
    upload_artifact,
    zip_bytes,
)

from qaas.contracts.common import DataClassification
from qaas.evidence.errors import (
    HostileArtifactError,
    QuarantinedArtifactError,
)
from qaas.evidence.models import ArtifactStatus, DefectAction, DefectType
from qaas.evidence.safety import (
    SafetyPolicy,
    build_safe_download_headers,
    gzip_bytes,
    sanitize_html,
)
from qaas.evidence.service import EvidenceService
from qaas.evidence.storage import LocalFilesystemBlobStore
from qaas.evidence.store import InMemoryEvidenceStore


@pytest.mark.at("AT-005-04")
async def test_crafted_html_is_sanitized_and_served_with_separate_origin_headers(
    service: EvidenceService,
    store: InMemoryEvidenceStore,
    blob_store: LocalFilesystemBlobStore,
    evidence_fixtures: Path,
) -> None:
    hostile_html = (evidence_fixtures / "hostile-report.html").read_bytes()
    spec = make_spec(
        hostile_html,
        artifact_id=ARTIFACT_IDS["extra"],
        artifact_type="report",
        filename="report.html",
        media_type="text/html",
    )
    artifact = await upload_artifact(service, spec, hostile_html)
    assert artifact.status == ArtifactStatus.VERIFIED
    assert artifact.digest != spec.digest
    assert artifact.declared_digest == spec.digest

    stored = await blob_store.read_bytes(artifact.storage_key)
    text = stored.decode("utf-8")
    for forbidden in (
        "<script",
        "<iframe",
        "<object",
        "<embed",
        "<svg",
        "<form",
        "<input",
        "<button",
        "<base",
        "<link",
        "<style",
        "onload=",
        "onerror=",
        "onclick=",
        "javascript:",
        "srcdoc=",
        "formaction=",
        "https://evil.example",
    ):
        assert forbidden not in text.lower(), f"unsanitized HTML retained {forbidden}"
    assert "checkout_flow" in text
    assert 'rel="noopener noreferrer nofollow"' in text
    assert 'href="https://docs.example.invalid/report"' in text

    defects = await store.list_defects(INSTANCE_ID)
    assert any(
        defect.defect_type == DefectType.ACTIVE_CONTENT_SANITIZED
        and defect.action == DefectAction.SANITIZED
        for defect in defects
    )

    # Control-plane reads force attachment; artifact origin uses sandbox CSP.
    control_download = await service.read_artifact(
        instance_id=INSTANCE_ID,
        artifact_id=artifact.artifact_id,
        permissions=ALL_PERMISSIONS,
        inline=True,
    )
    assert control_download.headers["Content-Disposition"].startswith("attachment;")
    assert control_download.headers["X-Content-Type-Options"] == "nosniff"
    assert (
        "sandbox; default-src 'none'"
        in control_download.headers["Content-Security-Policy"]
    )
    assert control_download.url.startswith("https://artifacts.instance.local/")

    origin_download = await service.registry.read_artifact(
        instance_id=INSTANCE_ID,
        artifact_id=artifact.artifact_id,
        permissions=ALL_PERMISSIONS,
        inline=True,
        on_artifact_origin=True,
    )
    assert origin_download.headers["Content-Disposition"].startswith("inline;")
    assert origin_download.url.startswith("https://artifacts.instance.local/")
    inline_headers = build_safe_download_headers(
        filename="report.html",
        media_type="text/html",
        disposition="inline",
        on_artifact_origin=True,
    )
    assert inline_headers["Content-Disposition"].startswith("inline;")
    assert "frame-ancestors 'none'" in inline_headers["Content-Security-Policy"]


@pytest.mark.at("AT-005-04")
async def test_archive_bombs_entry_limits_and_traversal_are_rejected_and_audited(
    service: EvidenceService,
    store: InMemoryEvidenceStore,
    blob_store: LocalFilesystemBlobStore,
) -> None:
    bomb_zip = zip_bytes({"zeros.bin": b"\x00" * (4 * 1024 * 1024)})
    assert len(bomb_zip) < 16 * 1024
    cases = [
        (
            bomb_zip,
            "application/zip",
            "bomb.zip",
            "archive_bomb",
            DefectType.ARCHIVE_BOMB,
        ),
        (
            gzip_bytes(b"\x00" * (4 * 1024 * 1024)),
            "application/gzip",
            "bomb.gz",
            "archive_bomb",
            DefectType.ARCHIVE_BOMB,
        ),
        (
            tar_bytes({"../escape.txt": b"evil"}),
            "application/x-tar",
            "traversal.tar",
            "archive_traversal",
            DefectType.ARCHIVE_TRAVERSAL,
        ),
        (
            tar_bytes({"safe.txt": b"ok"}, symlink="link.txt"),
            "application/x-tar",
            "symlink.tar",
            "archive_traversal",
            DefectType.ARCHIVE_TRAVERSAL,
        ),
        (
            zip_bytes({"../evil.txt": b"evil"}),
            "application/zip",
            "zip-slip.zip",
            "archive_traversal",
            DefectType.ARCHIVE_TRAVERSAL,
        ),
        (
            zip_bytes(
                {
                    "middle.zip": zip_bytes(
                        {
                            "inner.zip": zip_bytes(
                                {"deep.zip": zip_bytes({"leaf.txt": b"x"})}
                            )
                        }
                    )
                }
            ),
            "application/zip",
            "nested.zip",
            "archive_bomb",
            DefectType.ARCHIVE_BOMB,
        ),
    ]
    for index, (payload, media_type, filename, expected_code, _defect) in enumerate(
        cases
    ):
        artifact_id = f"cccccccc-100{index}-4000-8000-00000000000{index}"
        spec = make_spec(
            payload,
            artifact_id=artifact_id,
            artifact_type="trace",
            filename=filename,
            media_type=media_type,
        )
        with pytest.raises(HostileArtifactError) as exc_info:
            await upload_artifact(service, spec, payload)
        assert exc_info.value.code == expected_code

    defects = await store.list_defects(INSTANCE_ID)
    recorded_types = {defect.defect_type for defect in defects}
    assert DefectType.ARCHIVE_BOMB in recorded_types
    assert DefectType.ARCHIVE_TRAVERSAL in recorded_types
    assert all(defect.action == DefectAction.REJECTED for defect in defects)
    assert list((blob_store.root).rglob("originals/**")) == []

    # Valid bounded trace archive is accepted as attachment-only.
    valid_zip = zip_bytes({"trace/events.json": b'{"ok": true}'})
    valid = await upload_artifact(
        service,
        make_spec(
            valid_zip,
            artifact_id=ARTIFACT_IDS["browser_trace"],
            shard_id="shard-browser",
            artifact_type="trace",
            filename="trace.zip",
            media_type="application/zip",
        ),
        valid_zip,
    )
    assert valid.status == ArtifactStatus.VERIFIED
    download = await service.read_artifact(
        instance_id=INSTANCE_ID,
        artifact_id=valid.artifact_id,
        permissions=ALL_PERMISSIONS,
        inline=True,
    )
    assert download.headers["Content-Disposition"].startswith("attachment;")


@pytest.mark.at("AT-005-04")
async def test_archive_entry_count_bound_is_enforced(
    store: InMemoryEvidenceStore,
    blob_store: LocalFilesystemBlobStore,
    evidence_fixtures: Path,
) -> None:
    strict = EvidenceService(
        store,
        blob_store,
        safety_policy=SafetyPolicy(max_archive_entries=3),
    )
    many_entries = zip_bytes({f"file-{i}.txt": b"x" for i in range(5)})
    with pytest.raises(HostileArtifactError) as exc_info:
        await upload_artifact(
            strict,
            make_spec(many_entries, filename="many.zip", media_type="application/zip"),
            many_entries,
        )
    assert exc_info.value.code == "archive_bomb"


@pytest.mark.at("AT-005-04")
async def test_disguised_executables_and_mime_mismatches_are_rejected(
    service: EvidenceService,
    store: InMemoryEvidenceStore,
) -> None:
    cases = [
        (elf_bytes(), "image/png", "fake.png", "disguised_executable"),
        (
            elf_bytes(),
            "application/octet-stream",
            "payload.bin",
            "disguised_executable",
        ),
        (pe_bytes(), "text/plain", "notes.txt", "disguised_executable"),
        (
            b"#!/bin/sh\nrm -rf /tmp/x\n",
            "text/plain",
            "run.txt",
            "disguised_executable",
        ),
        (
            b"<html><script>alert(1)</script></html>",
            "image/png",
            "polyglot.png",
            "mime_mismatch",
        ),
        (
            b"\x89PNG\r\n\x1a\n" + b"\x00" * 32,
            "text/plain",
            "fake.txt",
            "mime_mismatch",
        ),
        (b"not a zip at all", "application/zip", "broken.zip", "mime_mismatch"),
    ]
    for index, (payload, media_type, filename, expected_code) in enumerate(cases):
        artifact_id = f"cccccccc-200{index}-4000-8000-00000000000{index}"
        with pytest.raises(HostileArtifactError) as exc_info:
            await upload_artifact(
                service,
                make_spec(
                    payload,
                    artifact_id=artifact_id,
                    filename=filename,
                    media_type=media_type,
                ),
                payload,
            )
        assert exc_info.value.code == expected_code, filename

    defects = await store.list_defects(INSTANCE_ID)
    assert {d.defect_type for d in defects} >= {
        DefectType.DISGUISED_EXECUTABLE,
        DefectType.MIME_MISMATCH,
    }


@pytest.mark.at("AT-005-04")
async def test_synthetic_credentials_are_redacted_with_safe_audit_defect(
    service: EvidenceService,
    store: InMemoryEvidenceStore,
    blob_store: LocalFilesystemBlobStore,
    evidence_fixtures: Path,
) -> None:
    raw_log = (evidence_fixtures / "secret-log.txt").read_bytes()
    spec = make_spec(
        raw_log,
        artifact_id=ARTIFACT_IDS["unit_log"],
        artifact_type="log",
        filename="run.log",
        media_type="text/plain",
    )
    artifact = await upload_artifact(service, spec, raw_log)
    assert artifact.status == ArtifactStatus.VERIFIED
    sanitized = (await blob_store.read_bytes(artifact.storage_key)).decode("utf-8")

    for secret in (
        "ghp_abcdefghijklmnopqrstuvwxyz1234567890",
        "sk-synthetic-abcdefghijklmnop123456",
        "AKIAIOSFODNN7EXAMPLE",
        "Sup3rSecretPassword!",
        "DbPassw0rd99",
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
    ):
        assert secret not in sanitized
        assert secret not in artifact.model_dump_json()

    assert "[REDACTED]" in sanitized
    assert "secret://railway/qaas/db-password" in sanitized
    assert "token_budget=1200" in sanitized
    assert "max_tokens=4096" in sanitized
    assert "all shards finished exit_code=0" in sanitized

    defects = await store.list_defects(INSTANCE_ID)
    secret_defects = [d for d in defects if d.defect_type == DefectType.SECRET_DETECTED]
    assert len(secret_defects) == 1
    defect = secret_defects[0]
    assert defect.action == DefectAction.REDACTED
    assert defect.detail["original_digest"] == spec.digest
    for secret in ("ghp_abcdefghijkl", "Sup3rSecretPassword", "DbPassw0rd99"):
        assert secret not in defect.model_dump_json()


@pytest.mark.at("AT-005-04")
async def test_secret_quarantine_policy_and_forbidden_classification(
    tmp_path: Path, evidence_fixtures: Path
) -> None:
    from qaas.evidence.service import EvidenceService

    store = InMemoryEvidenceStore()
    blobs = LocalFilesystemBlobStore(tmp_path / "quarantine-blobs")
    service = EvidenceService(
        store, blobs, safety_policy=SafetyPolicy(secret_action="quarantine")
    )
    raw_log = (evidence_fixtures / "secret-log.txt").read_bytes()
    quarantined = await upload_artifact(
        service,
        make_spec(raw_log, artifact_id=ARTIFACT_IDS["unit_log"], filename="run.log"),
        raw_log,
    )
    assert quarantined.status == ArtifactStatus.QUARANTINED
    assert quarantined.quarantine_reason == "secret_detected"

    with pytest.raises(QuarantinedArtifactError):
        await service.read_artifact(
            instance_id=INSTANCE_ID,
            artifact_id=quarantined.artifact_id,
            permissions=frozenset({"artifact:read"}),
        )
    privileged = await service.read_artifact(
        instance_id=INSTANCE_ID,
        artifact_id=quarantined.artifact_id,
        permissions=frozenset({"artifact:read", "artifact:quarantine_read"}),
    )
    assert privileged.headers["Content-Disposition"].startswith("attachment;")

    restricted = await upload_artifact(
        service,
        make_spec(
            b"restricted payload",
            artifact_id=ARTIFACT_IDS["extra"],
            classification=DataClassification.RESTRICTED,
        ),
        b"restricted payload",
    )
    assert restricted.status == ArtifactStatus.QUARANTINED
    assert restricted.quarantine_reason == "forbidden_classification"
    defects = await store.list_defects(INSTANCE_ID)
    assert {d.defect_type for d in defects} >= {
        DefectType.SECRET_DETECTED,
        DefectType.FORBIDDEN_CLASSIFICATION,
    }


def test_sanitize_html_strips_mxss_and_external_active_content() -> None:
    payload = (
        "<math><mtext><table><mglyph><style><!--</style>"
        '<img title="--><img src=1 onerror=alert(1)>">'
        '<noscript><p title="</noscript><img src=x onerror=alert(2)>">'
    )
    cleaned, changed = sanitize_html(payload)
    assert changed
    assert "onerror" not in cleaned
    assert "<script" not in cleaned
    assert "<style" not in cleaned
    assert "src=" not in cleaned
