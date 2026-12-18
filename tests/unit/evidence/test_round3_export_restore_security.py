"""Round-3 security regressions: restore confinement, TOCTOU, holds, and tenancy."""

from __future__ import annotations

import io
import json
import os
import shutil
import tarfile
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from helpers import (
    ALL_PERMISSIONS,
    INSTANCE_ID,
    OTHER_INSTANCE_ID,
    open_backend_store,
    register_complete_run,
)

from qaas.contracts.canonical import canonical_sha256, sha256_digest
from qaas.evidence.errors import (
    CrossInstanceAccessError,
    EvidenceImmutableError,
    ExportIntegrityError,
    ExportRootNotConfiguredError,
)
from qaas.evidence.export_restore import EvidenceExporter, EvidenceRestorer
from qaas.evidence.models import HoldScope, HoldType, RetentionAction
from qaas.evidence.registry import bundle_to_wire
from qaas.evidence.router import Principal, build_evidence_router
from qaas.evidence.service import EvidenceService
from qaas.evidence.specs import RunEvidencePlan, utc_now
from qaas.evidence.storage import BlobInfo, LocalFilesystemBlobStore
from qaas.evidence.store import InMemoryEvidenceStore


def _client_for(
    service: EvidenceService, principal: Principal, *, export_root: Path | None = None
) -> TestClient:
    app = FastAPI()

    async def _authenticate(request: Request) -> Principal:
        return principal

    app.include_router(
        build_evidence_router(
            service, authenticate=_authenticate, export_root=export_root
        )
    )
    return TestClient(app)


def _rewrite_manifest(export_dir: Path, mutate: Any) -> None:
    manifest_path = export_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    mutate(manifest)
    unsigned = {k: v for k, v in manifest.items() if k != "manifest_sha256"}
    manifest["manifest_sha256"] = canonical_sha256(unsigned)
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")


async def _export_sample(
    service: EvidenceService,
    plan: RunEvidencePlan,
    evidence_fixtures: Path,
    destination: str,
) -> Any:
    bundle = await register_complete_run(service, plan, evidence_fixtures)
    await service.export_bundles(
        instance_id=INSTANCE_ID,
        evidence_ids=[bundle.evidence_id],
        destination=Path(destination),
        permissions=ALL_PERMISSIONS,
    )
    return bundle


@pytest.mark.at("AT-005-05")
@pytest.mark.parametrize(
    ("target_kind", "bad_path"),
    [
        ("bundle", "../../outside/foreign-bundle.json"),
        ("bundle", "bundles/../../outside/foreign-bundle.json"),
        ("bundle", "ABSOLUTE"),
        ("bundle", "elsewhere/foreign-bundle.json"),
        ("bundle", "./bundles/foreign-bundle.json"),
        ("bundle", "bundles\\foreign-bundle.json"),
        ("artifact", "../../outside/secret.bin"),
        ("artifact", "objects/sha256/../../outside/secret.bin"),
        ("artifact", "ABSOLUTE"),
        ("artifact", "objects/other/secret.bin"),
    ],
)
async def test_b1_high1_directory_manifest_paths_cannot_escape_export_root(
    service: EvidenceService,
    sample_plan: RunEvidencePlan,
    evidence_fixtures: Path,
    export_root: Path,
    tmp_path: Path,
    target_kind: str,
    bad_path: str,
) -> None:
    bundle = await _export_sample(
        service, sample_plan, evidence_fixtures, "real-export"
    )
    outside = tmp_path / "outside"
    outside.mkdir()
    bundle_bytes = (json.dumps(bundle_to_wire(bundle)) + "\n").encode()
    (outside / "foreign-bundle.json").write_bytes(bundle_bytes)
    secret = b"SYNTHETIC-OUTSIDE-ROOT-CANARY-7f3a9c\n"
    (outside / "secret.bin").write_bytes(secret)

    evil = export_root / f"evil-{target_kind}-{abs(hash(bad_path))}"
    shutil.copytree(export_root / "real-export", evil)

    def _mutate(manifest: dict[str, Any]) -> None:
        ref = str(outside / Path(bad_path).name) if bad_path == "ABSOLUTE" else bad_path
        if target_kind == "bundle":
            manifest["bundles"][0]["path"] = ref
            if "foreign-bundle.json" in ref:
                manifest["bundles"][0]["size_bytes"] = len(bundle_bytes)
                manifest["bundles"][0]["digest"] = sha256_digest(bundle_bytes)
        else:
            manifest["artifacts"][0]["object_path"] = ref
            manifest["artifacts"][0]["size_bytes"] = len(secret)
            manifest["artifacts"][0]["digest"] = sha256_digest(secret)

    _rewrite_manifest(evil, _mutate)
    fresh_store = InMemoryEvidenceStore()
    fresh_blobs = LocalFilesystemBlobStore(tmp_path / f"blobs-{evil.name}")
    fresh_svc = EvidenceService(fresh_store, fresh_blobs, export_root=export_root)
    client = _client_for(
        fresh_svc,
        Principal(subject="qa", instance_id=INSTANCE_ID, permissions=ALL_PERMISSIONS),
    )
    resp = client.post("/v1/evidence/restores", json={"source": evil.name})
    assert resp.status_code == 403, resp.text
    assert resp.json()["error"]["code"] == "export_integrity_failure"
    assert str(tmp_path) not in resp.text
    assert await fresh_store.get_bundle(INSTANCE_ID, bundle.evidence_id) is None
    assert await fresh_store.list_artifacts(INSTANCE_ID) == []
    assert list(fresh_blobs.root.rglob("*")) == []


@pytest.mark.at("AT-005-05")
@pytest.mark.parametrize("mode", ["parent_symlink", "audit_symlink", "hardlink"])
async def test_b1_high1_directory_restore_rejects_parent_symlinks_and_hardlinks(
    service: EvidenceService,
    sample_plan: RunEvidencePlan,
    evidence_fixtures: Path,
    export_root: Path,
    tmp_path: Path,
    mode: str,
) -> None:
    bundle = await _export_sample(
        service, sample_plan, evidence_fixtures, "real-export"
    )
    outside = tmp_path / "outside"
    outside.mkdir()
    evil = export_root / f"evil-{mode}"
    shutil.copytree(export_root / "real-export", evil)

    if mode == "parent_symlink":
        shutil.move(str(evil / "bundles"), str(outside / "bundles"))
        (evil / "bundles").symlink_to(outside / "bundles", target_is_directory=True)
    elif mode == "audit_symlink":
        shutil.copy(evil / "audit" / "plans.json", outside / "plans.json")
        (evil / "audit" / "plans.json").unlink()
        (evil / "audit" / "plans.json").symlink_to(outside / "plans.json")
    else:
        target = evil / "bundles" / f"{bundle.evidence_id}.json"
        external = outside / "hardlink-source.json"
        shutil.copy(target, external)
        target.unlink()
        os.link(external, target)
        assert target.stat().st_nlink > 1

    fresh_store = InMemoryEvidenceStore()
    fresh_svc = EvidenceService(
        fresh_store,
        LocalFilesystemBlobStore(tmp_path / f"blobs-{mode}"),
        export_root=export_root,
    )
    with pytest.raises(ExportIntegrityError) as exc_info:
        await fresh_svc.restore_export(
            source=Path(evil.name), permissions=ALL_PERMISSIONS
        )
    assert str(tmp_path) not in str(exc_info.value)
    assert await fresh_store.get_bundle(INSTANCE_ID, bundle.evidence_id) is None


@pytest.mark.at("AT-005-05")
async def test_b1_direct_exporter_and_restorer_fail_closed_without_root(
    store: InMemoryEvidenceStore,
    blob_store: LocalFilesystemBlobStore,
    sample_plan: RunEvidencePlan,
    evidence_fixtures: Path,
    export_root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("QAAS_EXPORT_ROOT", raising=False)
    bundle = await register_complete_run(
        service := EvidenceService(store, blob_store, export_root=export_root),
        sample_plan,
        evidence_fixtures,
    )

    direct_exporter = EvidenceExporter(store, blob_store)
    with pytest.raises(ExportRootNotConfiguredError):
        await direct_exporter.export_tar(
            instance_id=INSTANCE_ID,
            evidence_ids=[bundle.evidence_id],
            destination=tmp_path / "escape.tar",
        )
    with pytest.raises(ExportRootNotConfiguredError):
        await direct_exporter.export_directory(
            instance_id=INSTANCE_ID,
            evidence_ids=[bundle.evidence_id],
            destination=tmp_path / "escape-dir",
        )
    assert not (tmp_path / "escape.tar").exists()
    assert not (tmp_path / "escape-dir").exists()

    await service.export_bundles(
        instance_id=INSTANCE_ID,
        evidence_ids=[bundle.evidence_id],
        destination=Path("inside.tar"),
        permissions=ALL_PERMISSIONS,
    )
    direct_restorer = EvidenceRestorer(InMemoryEvidenceStore(), blob_store)
    with pytest.raises(ExportRootNotConfiguredError):
        await direct_restorer.restore_tar(export_root / "inside.tar")
    with pytest.raises(ExportRootNotConfiguredError):
        await direct_restorer.restore_directory(export_root)

    monkeypatch.setenv("QAAS_EXPORT_ROOT", str(export_root))
    env_exporter = EvidenceExporter(store, blob_store)
    with pytest.raises(ExportIntegrityError):
        await env_exporter.export_tar(
            instance_id=INSTANCE_ID,
            evidence_ids=[bundle.evidence_id],
            destination=Path("../escape.tar"),
        )
    env_restorer = EvidenceRestorer(InMemoryEvidenceStore(), blob_store)
    with pytest.raises(ExportIntegrityError):
        await env_restorer.restore_tar(Path("../inside.tar"))
    assert (await env_restorer.restore_tar(Path("inside.tar"))).status == "verified"


@pytest.mark.at("AT-005-05")
@pytest.mark.parametrize("mode", ["tar", "directory"])
async def test_medium1_export_write_anchored_against_symlink_swap_toctou(
    store: InMemoryEvidenceStore,
    blob_store: LocalFilesystemBlobStore,
    sample_plan: RunEvidencePlan,
    evidence_fixtures: Path,
    tmp_path: Path,
    mode: str,
) -> None:
    root = tmp_path / "toctou-exports"
    root.mkdir()
    (root / "sub").mkdir()
    victim_dir = tmp_path / f"victim-{mode}"
    victim_dir.mkdir()
    victim_file = victim_dir / ("out.tar" if mode == "tar" else "manifest.json")
    victim_file.write_bytes(b"ORIGINAL-VICTIM-DATA")

    svc = EvidenceService(store, blob_store, export_root=root)
    bundle = await register_complete_run(svc, sample_plan, evidence_fixtures)
    original_build = svc.exporter.build_payload

    async def _swapping_build(*args: Any, **kwargs: Any) -> Any:
        payload = await original_build(*args, **kwargs)
        (root / "sub").rmdir()
        (root / "sub").symlink_to(victim_dir, target_is_directory=True)
        return payload

    svc.exporter.build_payload = _swapping_build  # type: ignore[method-assign]
    with pytest.raises(ExportIntegrityError):
        await svc.export_bundles(
            instance_id=INSTANCE_ID,
            evidence_ids=[bundle.evidence_id],
            destination=Path("sub/out.tar" if mode == "tar" else "sub"),
            permissions=ALL_PERMISSIONS,
        )
    assert victim_file.read_bytes() == b"ORIGINAL-VICTIM-DATA"
    assert list(victim_dir.iterdir()) == [victim_file]


@pytest.mark.at("AT-005-05")
async def test_low1_fifo_restore_source_rejected_without_blocking_or_path_leak(
    service: EvidenceService,
    export_root: Path,
    tmp_path: Path,
) -> None:
    fifo_path = export_root / "pipe.tar"
    os.mkfifo(fifo_path)

    def _unblock_if_vulnerable() -> None:
        time.sleep(1.0)
        try:
            with fifo_path.open("wb") as handle:
                handle.write(b"not-a-tar")
        except OSError:
            pass

    threading.Thread(target=_unblock_if_vulnerable, daemon=True).start()
    started = time.monotonic()
    with pytest.raises(ExportIntegrityError) as exc_info:
        await service.restore_export(
            source=Path("pipe.tar"), permissions=ALL_PERMISSIONS
        )
    assert time.monotonic() - started < 0.5
    assert str(tmp_path) not in str(exc_info.value)
    assert str(fifo_path) not in str(exc_info.value)

    missing_dir = export_root / "missing-file-export"
    missing_dir.mkdir()
    (missing_dir / "manifest.json").write_text(
        json.dumps(
            {
                "format": "q2-evidence-export/1",
                "schema_version": "1.1.0",
                "export_id": "exp-1",
                "instance_id": INSTANCE_ID,
                "created_at": "2026-12-18T00:00:00Z",
                "reporting_backend_independent": True,
                "bundles": [
                    {
                        "evidence_id": "88888888-8888-4888-8888-888888888888",
                        "run_id": "55555555-5555-4555-8555-555555555555",
                        "attempt": 1,
                        "run_spec_sha256": "sha256:" + "a" * 64,
                        "bundle_sha256": "sha256:" + "b" * 64,
                        "status": "passed",
                        "complete": True,
                        "path": "bundles/missing.json",
                        "size_bytes": 2,
                        "digest": sha256_digest(b"{}"),
                    }
                ],
                "artifacts": [],
                "counts": {
                    "bundles": 1,
                    "artifacts": 0,
                    "quarantined": 0,
                    "defects": 0,
                    "holds": 0,
                    "proposals": 0,
                },
            }
        )
    )
    _rewrite_manifest(missing_dir, lambda m: None)
    with pytest.raises(ExportIntegrityError) as missing_exc:
        await service.restore_export(
            source=Path("missing-file-export"), permissions=ALL_PERMISSIONS
        )
    assert str(tmp_path) not in str(missing_exc.value)
    assert "missing.json" not in str(missing_exc.value)


@pytest.mark.at("AT-005-05")
async def test_high3_router_restore_binds_caller_instance(
    service: EvidenceService,
    sample_plan: RunEvidencePlan,
    evidence_fixtures: Path,
) -> None:
    tenant_a_bundle = await _export_sample(
        service, sample_plan, evidence_fixtures, "tenant-a.tar"
    )
    tenant_b = Principal(
        subject="tenant-b",
        instance_id=OTHER_INSTANCE_ID,
        permissions=frozenset({"evidence:restore", "evidence:read", "artifact:read"}),
    )
    client_b = _client_for(service, tenant_b)

    for target in (None, INSTANCE_ID):
        resp = client_b.post(
            "/v1/evidence/restores",
            json={"source": "tenant-a.tar", "target_instance_id": target},
        )
        assert resp.status_code == 403, resp.text
        assert resp.json()["error"]["code"] == "cross_instance_access"

    with pytest.raises(CrossInstanceAccessError):
        await service.restore_export(
            source=Path("tenant-a.tar"),
            permissions=tenant_b.permissions,
            instance_id=OTHER_INSTANCE_ID,
            target_instance_id=INSTANCE_ID,
        )
    with pytest.raises(CrossInstanceAccessError):
        await service.restore_export(
            source=Path("tenant-a.tar"),
            permissions=tenant_b.permissions,
            instance_id=OTHER_INSTANCE_ID,
        )

    fresh_store = InMemoryEvidenceStore()
    fresh_svc = EvidenceService(
        fresh_store, LocalFilesystemBlobStore(service.blobs.root.parent / "b2")
    )
    remap_client = _client_for(fresh_svc, tenant_b, export_root=service.export_root)
    into_b = remap_client.post(
        "/v1/evidence/restores",
        json={"source": "tenant-a.tar", "target_instance_id": OTHER_INSTANCE_ID},
    )
    assert into_b.status_code == 200, into_b.text
    assert (
        await fresh_store.get_bundle(INSTANCE_ID, tenant_a_bundle.evidence_id) is None
    )
    assert (
        await fresh_store.get_bundle(OTHER_INSTANCE_ID, tenant_a_bundle.evidence_id)
        is not None
    )

    own_client = _client_for(
        service,
        Principal(
            subject="tenant-a", instance_id=INSTANCE_ID, permissions=ALL_PERMISSIONS
        ),
    )
    own_restore = own_client.post(
        "/v1/evidence/restores", json={"source": "tenant-a.tar"}
    )
    assert own_restore.status_code == 200, own_restore.text


@pytest.mark.at("AT-005-05")
@pytest.mark.parametrize("backend", ["memory", "sql"])
async def test_high2_restore_cannot_release_or_overwrite_active_legal_hold(
    backend: str,
    sample_plan: RunEvidencePlan,
    evidence_fixtures: Path,
    export_root: Path,
    tmp_path: Path,
) -> None:
    async with open_backend_store(backend) as store:
        blobs = LocalFilesystemBlobStore(tmp_path / f"hold-blobs-{backend}")
        svc = EvidenceService(store, blobs, export_root=export_root)
        bundle = await register_complete_run(svc, sample_plan, evidence_fixtures)
        hold = await svc.registry.place_hold(
            instance_id=INSTANCE_ID,
            scope=HoldScope.BUNDLE,
            target_id=bundle.evidence_id,
            hold_type=HoldType.LEGAL,
            reason="synthetic litigation hold",
            created_by="legal-officer",
        )
        await svc.export_bundles(
            instance_id=INSTANCE_ID,
            evidence_ids=[bundle.evidence_id],
            destination=Path("held.tar"),
            permissions=ALL_PERMISSIONS,
        )

        forged_tar = export_root / "forged-unhold.tar"
        with (
            tarfile.open(export_root / "held.tar", "r:") as src,
            tarfile.open(forged_tar, "w") as dst,
        ):
            for member in src:
                extracted = src.extractfile(member)
                assert extracted is not None
                data = extracted.read()
                if member.name == "audit/holds.json":
                    holds_list = json.loads(data)
                    holds_list[0]["active"] = False
                    holds_list[0]["released_by"] = "attacker"
                    data = json.dumps(holds_list).encode()
                info = tarfile.TarInfo(member.name)
                info.size = len(data)
                dst.addfile(info, io.BytesIO(data))

        attacker = Principal(
            subject="restore-only",
            instance_id=INSTANCE_ID,
            permissions=frozenset({"evidence:restore"}),
        )
        client = _client_for(svc, attacker)
        assert (
            client.post(
                "/v1/evidence/holds",
                json={
                    "scope": "bundle",
                    "target_id": bundle.evidence_id,
                    "hold_type": "legal",
                    "reason": "x",
                },
            ).status_code
            == 403
        )
        resp = client.post(
            "/v1/evidence/restores", json={"source": "forged-unhold.tar"}
        )
        assert resp.status_code in (403, 409), resp.text
        active_holds = await store.list_holds(INSTANCE_ID, active_only=True)
        assert [h.hold_id for h in active_holds] == [hold.hold_id]

        future = utc_now().replace(year=2027, month=7, day=1)
        report = await svc.retention.apply_retention(INSTANCE_ID, now=future)
        assert all(d.action == RetentionAction.PROTECTED_HOLD for d in report.decisions)
        for artifact in await store.list_artifacts(INSTANCE_ID):
            assert await blobs.exists(artifact.storage_key)

        with pytest.raises(EvidenceImmutableError):
            await store.put_hold(
                hold.model_copy(update={"active": False, "released_by": "x"})
            )
        with pytest.raises(EvidenceImmutableError):
            await store.put_hold(hold.model_copy(update={"reason": "tampered"}))


@pytest.mark.at("AT-005-05")
async def test_n4_restore_reverifies_stored_artifact_digests_and_rolls_back(
    service: EvidenceService,
    sample_plan: RunEvidencePlan,
    evidence_fixtures: Path,
    export_root: Path,
    tmp_path: Path,
) -> None:
    bundle = await _export_sample(service, sample_plan, evidence_fixtures, "clean-dir")

    class _CorruptingBlobStore(LocalFilesystemBlobStore):
        async def write_stream(self, key: str, chunks: Any, **kwargs: Any) -> BlobInfo:
            info = await super().write_stream(key, chunks, **kwargs)
            if key.startswith(("originals/", "quarantine/")):
                path = self._resolve(key)
                path.write_bytes(b"corrupted-after-write")
            return info

    corrupt_blobs = _CorruptingBlobStore(tmp_path / "corrupt-blobs")
    fresh_store = InMemoryEvidenceStore()
    restorer = EvidenceRestorer(fresh_store, corrupt_blobs, export_root=export_root)
    with pytest.raises(ExportIntegrityError):
        await restorer.restore_directory(Path("clean-dir"))
    assert await fresh_store.get_bundle(INSTANCE_ID, bundle.evidence_id) is None
    assert await fresh_store.list_artifacts(INSTANCE_ID) == []
    assert [p for p in corrupt_blobs.root.rglob("*") if p.is_file()] == []
