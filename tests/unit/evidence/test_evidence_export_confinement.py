"""Regression tests for security finding F4 (#37): export/restore root confinement."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from helpers import ALL_PERMISSIONS, INSTANCE_ID, RUN_ID, register_complete_run

from qaas.evidence.errors import (
    CrossInstanceAccessError,
    EvidenceNotFoundError,
    ExportIntegrityError,
    ExportRootNotConfiguredError,
)
from qaas.evidence.export_restore import EvidenceExporter, resolve_confined_export_path
from qaas.evidence.router import Principal, build_evidence_router
from qaas.evidence.service import EvidenceService
from qaas.evidence.specs import RunEvidencePlan
from qaas.evidence.storage import LocalFilesystemBlobStore
from qaas.evidence.store import InMemoryEvidenceStore


def _make_client(
    service: EvidenceService, *, export_root: Path | None = None
) -> TestClient:
    app = FastAPI()

    async def _authenticate(request: Request) -> Principal:
        role = request.headers.get("x-synthetic-role", "admin")
        permissions = ALL_PERMISSIONS
        if role == "no-export":
            permissions = ALL_PERMISSIONS - {"evidence:export"}
        elif role == "no-restore":
            permissions = ALL_PERMISSIONS - {"evidence:restore"}
        return Principal(subject=role, instance_id=INSTANCE_ID, permissions=permissions)

    app.include_router(
        build_evidence_router(
            service, authenticate=_authenticate, export_root=export_root
        )
    )
    return TestClient(app)


@pytest.mark.at("AT-005-05")
async def test_f4_valid_relative_paths_inside_export_root_succeed(
    store: InMemoryEvidenceStore,
    blob_store: LocalFilesystemBlobStore,
    sample_plan: RunEvidencePlan,
    evidence_fixtures: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    export_root = tmp_path / "exports"
    export_root.mkdir()
    monkeypatch.setenv("QAAS_EXPORT_ROOT", str(export_root))
    monkeypatch.chdir(tmp_path)

    service = EvidenceService(store, blob_store)
    bundle = await register_complete_run(service, sample_plan, evidence_fixtures)
    client = _make_client(service)

    exported_dir = client.post(
        "/v1/evidence/exports",
        json={"evidence_ids": [bundle.evidence_id], "destination": "handover/run-1"},
    )
    assert exported_dir.status_code == 201, exported_dir.text
    assert (export_root / "handover/run-1/manifest.json").is_file()

    exported_tar = client.post(
        "/v1/evidence/exports",
        json={
            "evidence_ids": [bundle.evidence_id],
            "destination": "handover/run-1.tar",
        },
    )
    assert exported_tar.status_code == 201, exported_tar.text
    assert (export_root / "handover/run-1.tar").is_file()

    exported_abs = client.post(
        "/v1/evidence/exports",
        json={
            "evidence_ids": [bundle.evidence_id],
            "destination": str(export_root / "handover/absolute.tar"),
        },
    )
    assert exported_abs.status_code == 201, exported_abs.text
    assert (export_root / "handover/absolute.tar").is_file()

    for source in (
        "handover/run-1",
        "handover/run-1.tar",
        str(export_root / "handover/absolute.tar"),
    ):
        restored = client.post("/v1/evidence/restores", json={"source": source})
        assert restored.status_code == 200, restored.text
        assert restored.json()["status"] == "verified"
        assert restored.json()["bundles_restored"] == 1


@pytest.mark.at("AT-005-05")
async def test_f4_programmatic_callers_and_router_can_pass_explicit_root(
    store: InMemoryEvidenceStore,
    blob_store: LocalFilesystemBlobStore,
    sample_plan: RunEvidencePlan,
    evidence_fixtures: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("QAAS_EXPORT_ROOT", raising=False)
    export_root = tmp_path / "explicit-exports"
    export_root.mkdir()
    monkeypatch.chdir(tmp_path)

    service = EvidenceService(store, blob_store)
    bundle = await register_complete_run(service, sample_plan, evidence_fixtures)

    manifest = await service.export_bundles(
        instance_id=INSTANCE_ID,
        evidence_ids=[bundle.evidence_id],
        destination=Path("prog/run.tar"),
        export_root=export_root,
        permissions=ALL_PERMISSIONS,
    )
    assert manifest.counts["bundles"] == 1
    assert (export_root / "prog/run.tar").is_file()

    report = await service.restore_export(
        source=Path("prog/run.tar"),
        export_root=export_root,
        permissions=ALL_PERMISSIONS,
    )
    assert report.status == "verified"

    client = _make_client(service, export_root=export_root)
    router_export = client.post(
        "/v1/evidence/exports",
        json={"evidence_ids": [bundle.evidence_id], "destination": "router/run.tar"},
    )
    assert router_export.status_code == 201, router_export.text
    assert (export_root / "router/run.tar").is_file()
    router_restore = client.post(
        "/v1/evidence/restores", json={"source": "router/run.tar"}
    )
    assert router_restore.status_code == 200, router_restore.text


@pytest.mark.at("AT-005-05")
@pytest.mark.parametrize(
    "escape",
    ["../escape", "nested/../../escape", "..", "sub/../../../outside.tar"],
)
async def test_f4_dotdot_traversal_is_rejected(
    store: InMemoryEvidenceStore,
    blob_store: LocalFilesystemBlobStore,
    sample_plan: RunEvidencePlan,
    evidence_fixtures: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    escape: str,
) -> None:
    export_root = tmp_path / "exports"
    export_root.mkdir()
    monkeypatch.setenv("QAAS_EXPORT_ROOT", str(export_root))
    monkeypatch.chdir(tmp_path)
    service = EvidenceService(store, blob_store)
    bundle = await register_complete_run(service, sample_plan, evidence_fixtures)
    client = _make_client(service)

    exported = client.post(
        "/v1/evidence/exports",
        json={"evidence_ids": [bundle.evidence_id], "destination": escape},
    )
    assert exported.status_code == 403, exported.text
    assert exported.json()["error"]["code"] == "export_integrity_failure"
    assert not (tmp_path / "escape").exists()
    assert not (tmp_path / "outside.tar").exists()

    outside = tmp_path / "outside"
    await EvidenceExporter(store, blob_store, export_root=tmp_path).export_directory(
        instance_id=INSTANCE_ID,
        evidence_ids=[bundle.evidence_id],
        destination=outside,
    )
    fresh_store = InMemoryEvidenceStore()
    fresh_service = EvidenceService(
        fresh_store,
        LocalFilesystemBlobStore(tmp_path / "fresh-blobs"),
        export_root=export_root,
    )
    fresh_client = _make_client(fresh_service)
    restored = fresh_client.post("/v1/evidence/restores", json={"source": escape})
    assert restored.status_code == 403, restored.text
    assert restored.json()["error"]["code"] == "export_integrity_failure"
    assert await fresh_store.get_bundle_for_attempt(INSTANCE_ID, RUN_ID, 1) is None


@pytest.mark.at("AT-005-05")
async def test_f4_absolute_paths_outside_export_root_are_rejected(
    store: InMemoryEvidenceStore,
    blob_store: LocalFilesystemBlobStore,
    sample_plan: RunEvidencePlan,
    evidence_fixtures: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    export_root = tmp_path / "exports"
    export_root.mkdir()
    monkeypatch.setenv("QAAS_EXPORT_ROOT", str(export_root))
    monkeypatch.chdir(tmp_path)
    service = EvidenceService(store, blob_store)
    bundle = await register_complete_run(service, sample_plan, evidence_fixtures)
    client = _make_client(service)

    outside_dir = tmp_path / "outside" / "export-dir"
    outside_tar = tmp_path / "outside" / "export.tar"
    for destination in (outside_dir, outside_tar):
        exported = client.post(
            "/v1/evidence/exports",
            json={
                "evidence_ids": [bundle.evidence_id],
                "destination": str(destination),
            },
        )
        assert exported.status_code == 403, exported.text
        assert exported.json()["error"]["code"] == "export_integrity_failure"
        assert not destination.exists()

    await EvidenceExporter(store, blob_store, export_root=tmp_path).export_directory(
        instance_id=INSTANCE_ID,
        evidence_ids=[bundle.evidence_id],
        destination=outside_dir,
    )
    await EvidenceExporter(store, blob_store, export_root=tmp_path).export_tar(
        instance_id=INSTANCE_ID,
        evidence_ids=[bundle.evidence_id],
        destination=outside_tar,
    )
    fresh_store = InMemoryEvidenceStore()
    fresh_client = _make_client(
        EvidenceService(
            fresh_store,
            LocalFilesystemBlobStore(tmp_path / "fresh-blobs"),
            export_root=export_root,
        )
    )
    for source in (outside_dir, outside_tar):
        restored = fresh_client.post(
            "/v1/evidence/restores", json={"source": str(source)}
        )
        assert restored.status_code == 403, restored.text
        assert restored.json()["error"]["code"] == "export_integrity_failure"
    assert await fresh_store.get_bundle_for_attempt(INSTANCE_ID, RUN_ID, 1) is None


@pytest.mark.at("AT-005-05")
async def test_f4_symlink_and_dangling_link_escapes_are_rejected(
    store: InMemoryEvidenceStore,
    blob_store: LocalFilesystemBlobStore,
    sample_plan: RunEvidencePlan,
    evidence_fixtures: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    export_root = tmp_path / "exports"
    export_root.mkdir()
    monkeypatch.setenv("QAAS_EXPORT_ROOT", str(export_root))
    monkeypatch.chdir(tmp_path)
    service = EvidenceService(store, blob_store)
    bundle = await register_complete_run(service, sample_plan, evidence_fixtures)
    client = _make_client(service)

    outside = tmp_path / "outside"
    outside_dir = outside / "valid-export"
    outside_tar = outside / "valid.tar"
    await EvidenceExporter(store, blob_store, export_root=tmp_path).export_directory(
        instance_id=INSTANCE_ID,
        evidence_ids=[bundle.evidence_id],
        destination=outside_dir,
    )
    await EvidenceExporter(store, blob_store, export_root=tmp_path).export_tar(
        instance_id=INSTANCE_ID,
        evidence_ids=[bundle.evidence_id],
        destination=outside_tar,
    )
    original_tar = outside_tar.read_bytes()

    (export_root / "real-inside").mkdir()
    (export_root / "dir-link").symlink_to(outside, target_is_directory=True)
    (export_root / "tar-link").symlink_to(outside_tar)
    (export_root / "dangling").symlink_to(tmp_path / "missing-outside")
    (export_root / "loop").symlink_to(export_root / "loop")
    (outside / "link-back").symlink_to(
        export_root / "real-inside", target_is_directory=True
    )

    for destination in (
        "dir-link/evil-dir",
        "dir-link/evil.tar",
        "tar-link",
        "dangling/evil",
        "loop/evil",
        str(outside / "link-back"),
    ):
        exported = client.post(
            "/v1/evidence/exports",
            json={"evidence_ids": [bundle.evidence_id], "destination": destination},
        )
        assert exported.status_code == 403, exported.text
        assert exported.json()["error"]["code"] == "export_integrity_failure"
    assert not (outside / "evil-dir").exists()
    assert not (outside / "evil.tar").exists()
    assert outside_tar.read_bytes() == original_tar

    fresh_store = InMemoryEvidenceStore()
    fresh_service = EvidenceService(
        fresh_store,
        LocalFilesystemBlobStore(tmp_path / "fresh-blobs"),
        export_root=export_root,
    )
    fresh_client = _make_client(fresh_service)
    for source in (
        "dir-link/valid-export",
        "dir-link/valid.tar",
        "tar-link",
        "dangling/evil",
        "loop",
        str(outside / "link-back"),
    ):
        restored = fresh_client.post("/v1/evidence/restores", json={"source": source})
        assert restored.status_code == 403, restored.text
        assert restored.json()["error"]["code"] == "export_integrity_failure"
    assert await fresh_store.get_bundle_for_attempt(INSTANCE_ID, RUN_ID, 1) is None

    with pytest.raises(ExportIntegrityError):
        await service.export_bundles(
            instance_id=INSTANCE_ID,
            evidence_ids=[bundle.evidence_id],
            destination=Path("dir-link/evil-dir"),
            permissions=ALL_PERMISSIONS,
        )
    with pytest.raises(ExportIntegrityError):
        await service.restore_export(
            source=Path("tar-link"),
            permissions=ALL_PERMISSIONS,
        )


@pytest.mark.at("AT-005-05")
async def test_f4_router_and_service_fail_closed_without_configured_root(
    store: InMemoryEvidenceStore,
    blob_store: LocalFilesystemBlobStore,
    sample_plan: RunEvidencePlan,
    evidence_fixtures: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("QAAS_EXPORT_ROOT", raising=False)
    monkeypatch.chdir(tmp_path)
    service = EvidenceService(store, blob_store)
    bundle = await register_complete_run(service, sample_plan, evidence_fixtures)
    real_export = tmp_path / "real-export"
    await EvidenceExporter(store, blob_store, export_root=tmp_path).export_directory(
        instance_id=INSTANCE_ID,
        evidence_ids=[bundle.evidence_id],
        destination=real_export,
    )
    client = _make_client(service)

    for destination in ("unrooted-export", str(tmp_path / "unrooted-abs")):
        exported = client.post(
            "/v1/evidence/exports",
            json={"evidence_ids": [bundle.evidence_id], "destination": destination},
        )
        assert exported.status_code == 403, exported.text
        assert exported.json()["error"]["code"] == "export_root_not_configured"
    assert not (tmp_path / "unrooted-abs").exists()

    restored = client.post("/v1/evidence/restores", json={"source": str(real_export)})
    assert restored.status_code == 403, restored.text
    assert restored.json()["error"]["code"] == "export_root_not_configured"

    with pytest.raises(ExportRootNotConfiguredError):
        await service.export_bundles(
            instance_id=INSTANCE_ID,
            evidence_ids=[bundle.evidence_id],
            destination=tmp_path / "direct-export",
            permissions=ALL_PERMISSIONS,
        )
    with pytest.raises(ExportRootNotConfiguredError):
        await service.restore_export(
            source=real_export,
            permissions=ALL_PERMISSIONS,
        )

    regular_file = tmp_path / "not-a-dir"
    regular_file.write_text("synthetic")
    for bad_root in (tmp_path / "missing-root", regular_file):
        monkeypatch.setenv("QAAS_EXPORT_ROOT", str(bad_root))
        bad_service = EvidenceService(store, blob_store)
        bad_client = _make_client(bad_service)
        resp = bad_client.post(
            "/v1/evidence/exports",
            json={"evidence_ids": [bundle.evidence_id], "destination": "child"},
        )
        assert resp.status_code == 403, resp.text
        assert resp.json()["error"]["code"] == "export_root_not_configured"


@pytest.mark.at("AT-005-05")
async def test_f4_symlinked_export_root_resolves_canonically(
    store: InMemoryEvidenceStore,
    blob_store: LocalFilesystemBlobStore,
    sample_plan: RunEvidencePlan,
    evidence_fixtures: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("QAAS_EXPORT_ROOT", raising=False)
    real_root = tmp_path / "real-root"
    real_root.mkdir()
    link_root = tmp_path / "link-root"
    link_root.symlink_to(real_root, target_is_directory=True)

    service = EvidenceService(store, blob_store, export_root=link_root)
    bundle = await register_complete_run(service, sample_plan, evidence_fixtures)

    await service.export_bundles(
        instance_id=INSTANCE_ID,
        evidence_ids=[bundle.evidence_id],
        destination=Path("sub/run.tar"),
        permissions=ALL_PERMISSIONS,
    )
    await service.export_bundles(
        instance_id=INSTANCE_ID,
        evidence_ids=[bundle.evidence_id],
        destination=link_root / "sub/absolute.tar",
        permissions=ALL_PERMISSIONS,
    )
    assert (real_root / "sub/run.tar").is_file()
    assert (real_root / "sub/absolute.tar").is_file()

    report = await service.restore_export(
        source=link_root / "sub/run.tar",
        permissions=ALL_PERMISSIONS,
    )
    assert report.status == "verified"


@pytest.mark.at("AT-005-05")
async def test_f4_missing_restore_source_fails_closed_inside_root(
    tmp_path: Path,
) -> None:
    export_root = tmp_path / "exports"
    export_root.mkdir()
    with pytest.raises(EvidenceNotFoundError):
        resolve_confined_export_path(
            "missing.tar", export_root=export_root, must_exist=True
        )


@pytest.mark.at("AT-005-05")
@pytest.mark.parametrize("configured", [True, False])
async def test_f4_permission_checks_still_enforced_before_path_or_root_checks(
    store: InMemoryEvidenceStore,
    blob_store: LocalFilesystemBlobStore,
    sample_plan: RunEvidencePlan,
    evidence_fixtures: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    configured: bool,
) -> None:
    export_root = tmp_path / "exports"
    export_root.mkdir()
    if configured:
        monkeypatch.setenv("QAAS_EXPORT_ROOT", str(export_root))
    else:
        monkeypatch.delenv("QAAS_EXPORT_ROOT", raising=False)
    monkeypatch.chdir(tmp_path)

    service = EvidenceService(store, blob_store)
    bundle = await register_complete_run(service, sample_plan, evidence_fixtures)
    client = _make_client(service)

    export_resp = client.post(
        "/v1/evidence/exports",
        json={"evidence_ids": [bundle.evidence_id], "destination": "../escape"},
        headers={"x-synthetic-role": "no-export"},
    )
    assert export_resp.status_code == 403
    assert export_resp.json()["error"]["code"] == "cross_instance_access"

    restore_resp = client.post(
        "/v1/evidence/restores",
        json={"source": "../escape"},
        headers={"x-synthetic-role": "no-restore"},
    )
    assert restore_resp.status_code == 403
    assert restore_resp.json()["error"]["code"] == "cross_instance_access"

    with pytest.raises(CrossInstanceAccessError):
        await service.export_bundles(
            instance_id=INSTANCE_ID,
            evidence_ids=[bundle.evidence_id],
            destination=export_root / "denied",
            permissions=frozenset({"evidence:read"}),
        )
    with pytest.raises(CrossInstanceAccessError):
        await service.restore_export(
            source=export_root / "denied",
            permissions=frozenset({"evidence:read"}),
        )
    assert not (export_root / "denied").exists()
