"""Round-4 regressions for QA r2 blockers (NEW-HIGH/MEDIUM) and LOW items."""

from __future__ import annotations

import copy
import io
import json
import tarfile
import zipfile
from datetime import timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch
from uuid import NAMESPACE_URL, uuid4, uuid5

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from helpers import (
    ALL_PERMISSIONS,
    ARTIFACT_IDS,
    INSTANCE_ID,
    OTHER_INSTANCE_ID,
    PROPOSAL_ID,
    RUN_ID,
    build_plan,
    make_spec,
    open_backend_store,
    png_bytes,
    register_complete_run,
    shard_result,
    start_request,
    tar_bytes,
    upload_artifact,
    zip_bytes,
)
from pydantic import ValidationError

from qaas.contracts.canonical import canonical_sha256, sha256_digest
from qaas.contracts.common import RunStatus
from qaas.contracts.models import EvidenceBundle
from qaas.evidence.errors import EvidenceError
from qaas.evidence.models import (
    ArtifactStatus,
    DefectAction,
    DefectSeverity,
    DefectType,
    HoldScope,
    HoldType,
    RetentionAction,
)
from qaas.evidence.registry import bundle_to_wire, compute_bundle_sha256
from qaas.evidence.router import Principal, build_evidence_router
from qaas.evidence.safety import SafetyPolicy
from qaas.evidence.service import EvidenceService
from qaas.evidence.specs import (
    EvidenceDefect,
    ProposalEvidenceRef,
    RetentionDecision,
    RunEvidencePlan,
    new_id,
    utc_now,
)
from qaas.evidence.storage import LocalFilesystemBlobStore
from qaas.evidence.store import InMemoryEvidenceStore

GH_TOKEN = "ghp_abcdefghijklmnopqrstuvwxyz1234567890"
JWT_TOKEN = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart12345"
)


def _client(service: EvidenceService, permissions: frozenset[str]) -> TestClient:
    app = FastAPI()

    async def _auth(request: Request) -> Principal:
        return Principal(
            subject="qa-r4-test", instance_id=INSTANCE_ID, permissions=permissions
        )

    app.include_router(build_evidence_router(service, authenticate=_auth))
    return TestClient(app, raise_server_exceptions=False)


def _custom_tar(dest: Path, manifest: dict[str, Any], files: dict[str, bytes]) -> None:
    unsigned = {k: v for k, v in manifest.items() if k != "manifest_sha256"}
    signed = {**unsigned, "manifest_sha256": canonical_sha256(unsigned)}
    members = {"manifest.json": json.dumps(signed).encode(), **files}
    with tarfile.open(dest, "w", format=tarfile.PAX_FORMAT) as archive:
        for name, data in sorted(members.items()):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))


def _empty_manifest(instance_id: str = INSTANCE_ID) -> dict[str, Any]:
    return {
        "format": "q2-evidence-export/1",
        "schema_version": "1.1.0",
        "export_id": "99999999-9999-4999-8999-999999999999",
        "instance_id": instance_id,
        "created_at": "2026-12-18T00:00:00Z",
        "reporting_backend_independent": True,
        "bundles": [],
        "artifacts": [],
        "counts": {
            "bundles": 0,
            "artifacts": 0,
            "quarantined": 0,
            "defects": 0,
            "holds": 0,
            "proposals": 0,
        },
    }


def _audit_files() -> dict[str, bytes]:
    return {
        f"audit/{name}.json": b"[]"
        for name in ("plans", "artifacts", "defects", "holds", "proposals", "retention")
    }


async def _second_bundle(
    svc: EvidenceService,
    run_spec_dict: dict[str, Any],
    evidence_fixtures: Path,
    seed: str,
) -> Any:
    rs2 = copy.deepcopy(run_spec_dict)
    rs2["run_id"] = str(uuid5(NAMESPACE_URL, f"qa-r4-run:{seed}"))
    plan2 = build_plan(rs2, evidence_fixtures)
    await svc.create_plan(
        plan2, instance_id=plan2.instance_id, permissions=ALL_PERMISSIONS
    )
    items = (
        (
            "unit_junit",
            "junit.xml",
            "application/xml",
            "junit_xml",
            "shard-unit",
            (evidence_fixtures / "junit-unit.xml").read_bytes(),
        ),
        (
            "unit_log",
            "unit.log",
            "text/plain",
            "log",
            "shard-unit",
            b"2 passed in 0.50s\n",
        ),
        (
            "browser_junit",
            "junit.xml",
            "application/xml",
            "junit_xml",
            "shard-browser",
            (evidence_fixtures / "junit-browser.xml").read_bytes(),
        ),
        (
            "browser_shot",
            "final.png",
            "image/png",
            "screenshot",
            "shard-browser",
            png_bytes(),
        ),
        (
            "browser_trace",
            "trace.zip",
            "application/zip",
            "trace",
            "shard-browser",
            zip_bytes({"trace.json": b"[]"}),
        ),
    )
    for key, filename, media_type, artifact_type, shard_id, payload in items:
        aid = str(uuid5(NAMESPACE_URL, f"{plan2.run_id}:{key}"))
        spec = make_spec(
            payload,
            artifact_id=aid,
            shard_id=shard_id,
            artifact_type=artifact_type,
            filename=filename,
            media_type=media_type,
        )
        await _upload_on_run(svc, plan2, spec, payload)
    for sid in ("shard-unit", "shard-browser"):
        await svc.record_shard_result(
            instance_id=plan2.instance_id,
            run_id=plan2.run_id,
            attempt=plan2.attempt,
            result=shard_result(sid),
            permissions=ALL_PERMISSIONS,
        )
    return await svc.finalize_run(
        instance_id=plan2.instance_id,
        run_id=plan2.run_id,
        attempt=plan2.attempt,
        ended_at="2026-12-16T09:15:00Z",
        requested_status="passed",
        permissions=ALL_PERMISSIONS,
    )


async def _upload_on_run(
    svc: EvidenceService, plan: RunEvidencePlan, spec: Any, payload: bytes
) -> Any:
    req = start_request(
        spec,
        idempotency_key=f"idem-{spec.artifact_id}-qa4",
        instance_id=plan.instance_id,
        run_id=plan.run_id,
        attempt=plan.attempt,
    )
    started = await svc.uploads.start(req)
    assert started.provider_handle is not None
    uid = started.provider_handle.removeprefix("upl_")
    await svc.uploads.write_chunk(uid, offset=0, data=payload)
    return await svc.uploads.finalize(uid)


@pytest.mark.at("AT-005-05")
@pytest.mark.parametrize("backend", ["memory", "sql"])
async def test_qa_high2_restore_cannot_downgrade_or_forge_proposal_status(
    backend: str,
    tmp_path: Path,
    run_spec_dict: dict[str, Any],
    evidence_fixtures: Path,
) -> None:
    async with open_backend_store(backend) as store:
        exp_root = tmp_path / f"exp-{backend}"
        exp_root.mkdir(parents=True)
        svc = EvidenceService(
            store,
            LocalFilesystemBlobStore(tmp_path / f"blobs-{backend}"),
            export_root=exp_root,
        )
        bundle = await register_complete_run(
            svc,
            build_plan(run_spec_dict, evidence_fixtures),
            evidence_fixtures,
        )
        await store.link_proposal(
            ProposalEvidenceRef(
                proposal_id=PROPOSAL_ID,
                evidence_id=bundle.evidence_id,
                instance_id=INSTANCE_ID,
                proposal_status="accepted",
                updated_at=utc_now(),
            )
        )
        past = utc_now() + timedelta(days=200)
        baseline = await svc.retention.apply_retention(INSTANCE_ID, now=past)
        assert (
            sum(
                1
                for d in baseline.decisions
                if d.action == RetentionAction.PROTECTED_PROPOSAL
            )
            == 5
        )

        manifest = _empty_manifest()
        files = _audit_files()
        files["audit/proposals.json"] = json.dumps(
            [
                {
                    "proposal_id": PROPOSAL_ID,
                    "evidence_id": bundle.evidence_id,
                    "instance_id": INSTANCE_ID,
                    "proposal_status": "rejected",
                    "updated_at": utc_now().isoformat(),
                }
            ]
        ).encode()
        _custom_tar(exp_root / "downgrade.tar", manifest, files)
        resp = _client(svc, frozenset({"evidence:restore"})).post(
            "/v1/evidence/restores", json={"source": "downgrade.tar"}
        )
        assert resp.status_code in (403, 409), (resp.status_code, resp.text)
        assert str(tmp_path) not in resp.text

        refs = await store.list_proposal_refs(INSTANCE_ID)
        assert [r.proposal_status for r in refs] == ["accepted"]
        after = await svc.retention.apply_retention(INSTANCE_ID, now=past)
        assert not any(d.action == RetentionAction.DELETED for d in after.decisions)
        for manifest_artifact in bundle.artifacts:
            art_row = await store.get_artifact(
                INSTANCE_ID, manifest_artifact.artifact_id
            )
            assert art_row is not None
            assert art_row.status == ArtifactStatus.VERIFIED

        bad_status_files = _audit_files()
        bad_status_files["audit/proposals.json"] = json.dumps(
            [
                {
                    "proposal_id": PROPOSAL_ID,
                    "evidence_id": bundle.evidence_id,
                    "instance_id": INSTANCE_ID,
                    "proposal_status": "invented-unlisted-status",
                    "updated_at": utc_now().isoformat(),
                }
            ]
        ).encode()
        _custom_tar(exp_root / "bad-status.tar", _empty_manifest(), bad_status_files)
        bad_resp = _client(svc, frozenset({"evidence:restore"})).post(
            "/v1/evidence/restores", json={"source": "bad-status.tar"}
        )
        assert 400 <= bad_resp.status_code < 500, bad_resp.status_code
        assert str(tmp_path) not in bad_resp.text

    with pytest.raises(ValidationError):
        ProposalEvidenceRef(
            proposal_id=PROPOSAL_ID,
            evidence_id=new_id(),
            instance_id=INSTANCE_ID,
            proposal_status="not-a-proposal-status",
            updated_at=utc_now(),
        )


@pytest.mark.at("AT-005-03")
@pytest.mark.parametrize("backend", ["memory", "sql"])
async def test_qa_high3_restore_rejects_plan_overwrite_and_poisoned_digest(
    backend: str,
    tmp_path: Path,
    run_spec_dict: dict[str, Any],
    evidence_fixtures: Path,
) -> None:
    async with open_backend_store(backend) as store:
        exp_root = tmp_path / f"plan-exp-{backend}"
        exp_root.mkdir(parents=True)
        svc = EvidenceService(
            store,
            LocalFilesystemBlobStore(tmp_path / f"plan-blobs-{backend}"),
            export_root=exp_root,
        )
        plan = build_plan(run_spec_dict, evidence_fixtures)
        await svc.create_plan(
            plan, instance_id=plan.instance_id, permissions=ALL_PERMISSIONS
        )
        for sid in ("shard-unit", "shard-browser"):
            await svc.record_shard_result(
                instance_id=INSTANCE_ID,
                run_id=plan.run_id,
                attempt=1,
                result=shard_result(sid),
                permissions=ALL_PERMISSIONS,
            )
        weakened = plan.model_copy(
            update={
                "shards": [
                    s.model_copy(update={"required_artifacts": []}) for s in plan.shards
                ]
            }
        )
        manifest = _empty_manifest()
        files = _audit_files()
        files["audit/plans.json"] = json.dumps(
            [weakened.model_dump(mode="json")]
        ).encode()
        _custom_tar(exp_root / "weaken.tar", manifest, files)
        attacker = _client(svc, frozenset({"evidence:restore"}))
        direct = attacker.post(
            "/v1/evidence/plans", json=weakened.model_dump(mode="json")
        )
        assert direct.status_code == 403
        resp = attacker.post("/v1/evidence/restores", json={"source": "weaken.tar"})
        assert resp.status_code in (403, 409), resp.text
        still_plan = await store.get_plan(INSTANCE_ID, plan.run_id, 1)
        assert still_plan is not None
        assert sum(len(s.required_artifacts) for s in still_plan.shards) == 5
        fin = await svc.finalize_run(
            instance_id=INSTANCE_ID,
            run_id=plan.run_id,
            attempt=1,
            ended_at="2026-12-16T09:15:00Z",
            requested_status=RunStatus.PASSED,
            permissions=ALL_PERMISSIONS,
        )
        assert fin.status != RunStatus.PASSED and not fin.completeness.complete

    for poison_kind in ("digest", "run_id", "schema"):
        async with open_backend_store(backend) as store:
            exp_root = tmp_path / f"poison-{backend}-{poison_kind}"
            exp_root.mkdir(parents=True)
            svc = EvidenceService(
                store,
                LocalFilesystemBlobStore(tmp_path / f"poison-blobs-{poison_kind}"),
                export_root=exp_root,
            )
            plan = build_plan(run_spec_dict, evidence_fixtures)
            poisoned = plan
            if poison_kind == "digest":
                poisoned = plan.model_copy(
                    update={"run_spec_sha256": "sha256:" + "f" * 64}
                )
            elif poison_kind == "run_id":
                poisoned = plan.model_copy(update={"run_id": str(uuid4())})
            else:
                poisoned = plan.model_copy(update={"run_spec": {"not": "a run spec"}})
            manifest = _empty_manifest()
            files = _audit_files()
            files["audit/plans.json"] = json.dumps(
                [poisoned.model_dump(mode="json")]
            ).encode()
            _custom_tar(exp_root / "poison.tar", manifest, files)
            resp = _client(svc, frozenset({"evidence:restore"})).post(
                "/v1/evidence/restores", json={"source": "poison.tar"}
            )
            assert 400 <= resp.status_code < 500, (poison_kind, resp.text)
            assert str(tmp_path) not in resp.text
            assert await store.get_plan(INSTANCE_ID, poisoned.run_id, 1) is None
            if poison_kind == "digest":
                assert await store.get_plan(INSTANCE_ID, plan.run_id, 1) is None


@pytest.mark.at("AT-005-03")
@pytest.mark.parametrize("backend", ["memory", "sql"])
async def test_qa_high4_restore_rejects_forged_passing_and_unlisted_artifacts(
    backend: str,
    tmp_path: Path,
    run_spec_dict: dict[str, Any],
    evidence_fixtures: Path,
) -> None:
    src_store = InMemoryEvidenceStore()
    src_root = tmp_path / f"src-{backend}"
    src_root.mkdir()
    src_blobs = LocalFilesystemBlobStore(tmp_path / f"src-blobs-{backend}")
    src_svc = EvidenceService(src_store, src_blobs, export_root=src_root)
    b = await register_complete_run(
        src_svc, build_plan(run_spec_dict, evidence_fixtures), evidence_fixtures
    )
    await src_svc.export_bundles(
        instance_id=INSTANCE_ID,
        evidence_ids=[b.evidence_id],
        destination=Path("legit.tar"),
        permissions=ALL_PERMISSIONS,
    )
    import tarfile as _tf

    with _tf.open(src_root / "legit.tar", "r:") as archive:
        raw_files = {
            m.name: archive.extractfile(m).read()
            for m in archive
            if m.isfile() and archive.extractfile(m) is not None
        }

    def forge_doc(mutate: Any) -> tuple[dict[str, Any], dict[str, bytes]]:
        import copy as _copy

        doc = _copy.deepcopy(json.loads(raw_files[f"bundles/{b.evidence_id}.json"]))
        audit_artifacts = json.loads(raw_files["audit/artifacts.json"])
        manifest = _copy.deepcopy(json.loads(raw_files["manifest.json"]))
        orig_objects = {k: v for k, v in raw_files.items() if k.startswith("objects/")}
        files = {
            k: v for k, v in raw_files.items() if k.startswith(("bundles/", "audit/"))
        }
        mutate(doc, audit_artifacts, manifest, files)
        model = _bundle_model(doc)
        doc = bundle_to_wire(
            model.model_copy(update={"bundle_sha256": compute_bundle_sha256(model)})
        )
        bundle_bytes = (
            json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
        ).encode()
        manifest["bundles"][0]["bundle_sha256"] = doc["bundle_sha256"]
        manifest["bundles"][0]["size_bytes"] = len(bundle_bytes)
        manifest["bundles"][0]["digest"] = sha256_digest(bundle_bytes)
        manifest["bundles"][0]["complete"] = doc["completeness"]["complete"]
        manifest["bundles"][0]["status"] = doc["status"]
        files[f"bundles/{b.evidence_id}.json"] = bundle_bytes
        files["audit/artifacts.json"] = json.dumps(audit_artifacts).encode()
        for art_entry in manifest["artifacts"]:
            files[art_entry["object_path"]] = orig_objects[art_entry["object_path"]]
        return manifest, files

    def make_zero_artifact(
        doc: dict[str, Any],
        audit: list[Any],
        manifest: dict[str, Any],
        files: dict[str, bytes],
    ) -> None:
        doc["artifacts"] = []
        doc["status"] = "passed"
        doc["completeness"] = {"complete": True, "missing_required": [], "reasons": []}
        for s in doc["shards"]:
            s["terminal_classification"] = "passed"
            s["required_artifacts_present"] = True
        audit.clear()
        manifest["artifacts"] = []
        manifest["counts"]["artifacts"] = 0

    def make_extra_unlisted(
        doc: dict[str, Any],
        audit: list[Any],
        manifest: dict[str, Any],
        files: dict[str, bytes],
    ) -> None:
        extra = _copy_artifact_for(audit[0], new_id(), b.evidence_id)
        audit.append(extra)
        manifest["artifacts"].append(
            {
                "artifact_id": extra["artifact_id"],
                "evidence_id": b.evidence_id,
                "run_id": extra["run_id"],
                "attempt": extra["attempt"],
                "shard_id": extra["shard_id"],
                "artifact_type": extra["artifact_type"],
                "media_type": extra["media_type"],
                "size_bytes": extra["size_bytes"],
                "digest": extra["digest"],
                "declared_digest": extra["declared_digest"],
                "classification": extra["classification"],
                "retention": extra["retention"],
                "status": extra["status"],
                "object_path": "objects/sha256/"
                + extra["digest"].removeprefix("sha256:"),
                "original_uri": extra["uri"],
            }
        )
        # Object path already exists for identical payload; set of files unchanged.
        manifest["counts"]["artifacts"] = len(manifest["artifacts"])

    def make_missing_object_for_bound(
        doc: dict[str, Any],
        audit: list[Any],
        manifest: dict[str, Any],
        files: dict[str, bytes],
    ) -> None:
        victim = doc["artifacts"][0]["artifact_id"]
        manifest["artifacts"] = [
            e for e in manifest["artifacts"] if e["artifact_id"] != victim
        ]
        audit[:] = [a for a in audit if a["artifact_id"] != victim]
        manifest["counts"]["artifacts"] = len(manifest["artifacts"])

    for label, mutator in (
        ("zero_artifact_passed", make_zero_artifact),
        ("extra_unlisted_bound_artifact", make_extra_unlisted),
        ("bound_doc_artifact_missing_from_audit", make_missing_object_for_bound),
    ):
        m, f = forge_doc(mutator)
        async with open_backend_store(backend) as store:
            exp_root = tmp_path / f"forge-{label}-{backend}"
            exp_root.mkdir()
            blobs = LocalFilesystemBlobStore(
                tmp_path / f"forge-blobs-{label}-{backend}"
            )
            svc = EvidenceService(store, blobs, export_root=exp_root)
            _custom_tar(exp_root / "forged.tar", m, f)
            resp = _client(svc, frozenset({"evidence:restore", "evidence:read"})).post(
                "/v1/evidence/restores", json={"source": "forged.tar"}
            )
            assert 400 <= resp.status_code < 500, (label, resp.text)
            assert str(tmp_path) not in resp.text
            assert await store.get_bundle(INSTANCE_ID, b.evidence_id) is None
            assert await store.list_artifacts(INSTANCE_ID) == []
            assert [p for p in blobs.root.rglob("*") if p.is_file()] == []


def _bundle_model(doc: dict[str, Any]) -> EvidenceBundle:
    return EvidenceBundle.model_validate(doc)


def _copy_artifact_for(
    entry: dict[str, Any], aid: str, evidence_id: str
) -> dict[str, Any]:
    data = dict(entry)
    data["artifact_id"] = aid
    data["evidence_id"] = evidence_id
    return data


@pytest.mark.at("AT-005-04")
@pytest.mark.parametrize("backend", ["memory", "sql"])
@pytest.mark.parametrize(
    "vector",
    [
        "top_cjk",
        "top_accent",
        "top_bom_fffe",
        "top_jpeg_eoi",
        "zip_bin_ff",
        "zip_jwt_ffd9",
        "zip_bom_fffe",
        "zip_trailing_token",
        "tar_trailing_token",
    ],
)
async def test_qa_medium2_secret_boundary_and_trailing_vectors_never_leak_verified(
    backend: str, vector: str, tmp_path: Path
) -> None:
    gh = GH_TOKEN.encode()
    jwt = JWT_TOKEN.encode()
    token = jwt if vector == "zip_jwt_ffd9" else gh
    vectors = {
        "top_cjk": ("令牌".encode() + gh, "text/plain", "t.log"),
        "top_accent": ("café".encode() + gh, "text/plain", "t.log"),
        "top_bom_fffe": (b"\xff\xfe" + gh, "application/octet-stream", "b.bin"),
        "top_jpeg_eoi": (
            b"\xff\xd8\xff\xe0" + b"\x00" * 32 + b"\xff\xd9" + gh,
            "image/jpeg",
            "s.jpg",
        ),
        "zip_bin_ff": (
            zip_bytes({"blob.bin": b"\xff" + gh}),
            "application/zip",
            "b.zip",
        ),
        "zip_jwt_ffd9": (
            zip_bytes({"blob.bin": b"\xff\xd9" + jwt}),
            "application/zip",
            "j.zip",
        ),
        "zip_bom_fffe": (
            zip_bytes({"log.txt": b"\xff\xfe" + gh}),
            "application/zip",
            "bom.zip",
        ),
        "zip_trailing_token": (
            zip_bytes({"clean.txt": b"clean"}) + b"\n--TAIL-- " + gh + b"\n",
            "application/zip",
            "trail.zip",
        ),
        "tar_trailing_token": (
            tar_bytes({"clean.txt": b"clean"}) + b"\n--TAIL-- " + gh + b"\n",
            "application/x-tar",
            "trail.tar",
        ),
    }
    data, media_type, filename = vectors[vector]
    async with open_backend_store(backend) as store:
        blobs = LocalFilesystemBlobStore(tmp_path / f"blobs-{backend}-{vector}")
        svc = EvidenceService(store, blobs, export_root=tmp_path)
        spec = make_spec(
            data, artifact_id=new_id(), filename=filename, media_type=media_type
        )
        try:
            art = await upload_artifact(
                svc,
                spec,
                data,
                idempotency_key=f"idem-qamed2-{vector}-{backend}-01",
            )
        except EvidenceError:
            art = None
        if art is not None and art.status == ArtifactStatus.VERIFIED:
            dl = await svc.read_artifact(
                instance_id=INSTANCE_ID,
                artifact_id=art.artifact_id,
                permissions=frozenset({"artifact:read"}),
            )
            if media_type == "application/zip":
                with zipfile.ZipFile(io.BytesIO(dl.content)) as zf:
                    member_bytes = b"".join(
                        zf.read(n) for n in zf.namelist() if not n.endswith("/")
                    )
                assert token not in member_bytes, (
                    f"{vector}: raw token in verified zip member"
                )
                assert token not in dl.content, (
                    f"{vector}: raw token in verified zip bytes"
                )
            elif media_type == "application/x-tar":
                with tarfile.open(fileobj=io.BytesIO(dl.content), mode="r:") as tf:
                    member_bytes = b"".join(
                        tf.extractfile(m).read()
                        for m in tf.getmembers()
                        if m.isfile() and tf.extractfile(m) is not None
                    )
                assert token not in member_bytes, (
                    f"{vector}: raw token in verified tar member"
                )
                assert token not in dl.content, (
                    f"{vector}: raw token in verified tar bytes"
                )
            else:
                assert token not in dl.content, f"{vector}: raw token in verified bytes"


@pytest.mark.at("AT-005-04")
async def test_qa_medium2_quarantine_policy_catches_nonascii_and_bom_tokens(
    tmp_path: Path,
) -> None:
    gh = GH_TOKEN.encode()
    store = InMemoryEvidenceStore()
    svc = EvidenceService(
        store,
        LocalFilesystemBlobStore(tmp_path / "q-blobs"),
        safety_policy=SafetyPolicy(secret_action="quarantine"),
        export_root=tmp_path,
    )
    for idx, data in enumerate(
        ("令牌".encode() + gh, "café".encode() + gh, b"\xff\xfe" + gh)
    ):
        media = "application/octet-stream" if idx == 2 else "text/plain"
        spec = make_spec(
            data,
            artifact_id=new_id(),
            filename="x.bin" if idx == 2 else "x.log",
            media_type=media,
        )
        try:
            art = await upload_artifact(
                svc, spec, data, idempotency_key=f"idem-q-pol-{idx:05d}"
            )
        except EvidenceError:
            continue
        assert art.status != ArtifactStatus.VERIFIED, f"case {idx} stored VERIFIED"


@pytest.mark.at("AT-005-05")
@pytest.mark.parametrize("backend", ["memory", "sql"])
async def test_qa_medium3_export_audit_scoped_and_partial_remap_safe(
    backend: str,
    tmp_path: Path,
    run_spec_dict: dict[str, Any],
    evidence_fixtures: Path,
) -> None:
    async with open_backend_store(backend) as src_store:
        src_root = tmp_path / f"src-{backend}"
        src_root.mkdir()
        src_blobs = LocalFilesystemBlobStore(tmp_path / f"src-blobs-{backend}")
        src_svc = EvidenceService(src_store, src_blobs, export_root=src_root)
        plan1 = build_plan(run_spec_dict, evidence_fixtures)
        b1 = await register_complete_run(src_svc, plan1, evidence_fixtures)
        b2 = await _second_bundle(
            src_svc, run_spec_dict, evidence_fixtures, f"scope-{backend}"
        )

        h1 = await src_svc.registry.place_hold(
            instance_id=INSTANCE_ID,
            scope=HoldScope.BUNDLE,
            target_id=b1.evidence_id,
            hold_type=HoldType.LEGAL,
            reason="B1 hold",
            created_by="legal-b1",
        )
        h2 = await src_svc.registry.place_hold(
            instance_id=INSTANCE_ID,
            scope=HoldScope.BUNDLE,
            target_id=b2.evidence_id,
            hold_type=HoldType.LEGAL,
            reason="B2 only hold",
            created_by="legal-b2",
        )
        await src_store.link_proposal(
            ProposalEvidenceRef(
                proposal_id=PROPOSAL_ID,
                evidence_id=b1.evidence_id,
                instance_id=INSTANCE_ID,
                proposal_status="accepted",
                updated_at=utc_now(),
            )
        )
        b2_pid = new_id()
        await src_store.link_proposal(
            ProposalEvidenceRef(
                proposal_id=b2_pid,
                evidence_id=b2.evidence_id,
                instance_id=INSTANCE_ID,
                proposal_status="accepted",
                updated_at=utc_now(),
            )
        )
        await src_store.add_defect(
            EvidenceDefect(
                defect_id=new_id(),
                instance_id=INSTANCE_ID,
                run_id=b2.run_id,
                attempt=1,
                evidence_id=b2.evidence_id,
                defect_type=DefectType.MISSING_ARTIFACT,
                severity=DefectSeverity.WARNING,
                action=DefectAction.RECORDED_MISSING,
                detail={"reason": "B2 only defect"},
                created_at=utc_now(),
            )
        )
        await src_svc.retention.apply_retention(INSTANCE_ID, now=utc_now())
        await src_svc.export_bundles(
            instance_id=INSTANCE_ID,
            evidence_ids=[b1.evidence_id],
            destination=Path("only-b1.tar"),
            permissions=ALL_PERMISSIONS,
        )
        with tarfile.open(src_root / "only-b1.tar", "r:") as tf:
            ex = {
                m.name: tf.extractfile(m).read()
                for m in tf
                if m.isfile() and tf.extractfile(m) is not None
            }
        holds = json.loads(ex["audit/holds.json"])
        props = json.loads(ex["audit/proposals.json"])
        defects = json.loads(ex["audit/defects.json"])
        rets = json.loads(ex["audit/retention.json"])
        manifest = json.loads(ex["manifest.json"])
        assert h1.hold_id in {h["hold_id"] for h in holds}
        assert h2.hold_id not in {h["hold_id"] for h in holds}
        assert PROPOSAL_ID in {p["proposal_id"] for p in props}
        assert b2_pid not in {p["proposal_id"] for p in props}
        assert all(d["evidence_id"] != b2.evidence_id for d in defects)
        b2_artifact_ids = {
            a.artifact_id
            for a in await src_store.list_artifacts(INSTANCE_ID, run_id=b2.run_id)
        }
        assert not any(r["artifact_id"] in b2_artifact_ids for r in rets)
        assert manifest["counts"]["holds"] == len(holds)
        assert manifest["counts"]["proposals"] == len(props)
        assert manifest["counts"]["defects"] == len(defects)

        # Partial remap into fresh instance B on both memory and FK-enabled SQL.
        if backend == "sql":
            async with open_backend_store("sql") as dst_store:
                dst_root = tmp_path / f"dst-sql-{backend}"
                dst_root.mkdir()
                import shutil

                shutil.copy(src_root / "only-b1.tar", dst_root / "only-b1.tar")
                dst_svc = EvidenceService(
                    dst_store,
                    LocalFilesystemBlobStore(tmp_path / f"dst-blobs-sql-{backend}"),
                    export_root=dst_root,
                )
                app = FastAPI()

                async def _auth(_req: Request) -> Principal:
                    return Principal(
                        subject="tenant-b",
                        instance_id=OTHER_INSTANCE_ID,
                        permissions=frozenset({"evidence:restore"}),
                    )

                app.include_router(build_evidence_router(dst_svc, authenticate=_auth))
                client = TestClient(app, raise_server_exceptions=False)
                resp = client.post(
                    "/v1/evidence/restores",
                    json={
                        "source": "only-b1.tar",
                        "target_instance_id": OTHER_INSTANCE_ID,
                    },
                )
                assert resp.status_code == 200, resp.text
                assert {
                    h.hold_id
                    for h in await dst_store.list_holds(
                        OTHER_INSTANCE_ID, active_only=True
                    )
                } == {h1.hold_id}
                b_props = await dst_store.list_proposal_refs(OTHER_INSTANCE_ID)
                assert b_props and all(p.evidence_id == b1.evidence_id for p in b_props)
        else:
            dst_store = InMemoryEvidenceStore()
            dst_root = tmp_path / f"dst-mem-{backend}"
            dst_root.mkdir()
            import shutil

            shutil.copy(src_root / "only-b1.tar", dst_root / "only-b1.tar")
            dst_svc = EvidenceService(
                dst_store,
                LocalFilesystemBlobStore(tmp_path / f"dst-blobs-mem-{backend}"),
                export_root=dst_root,
            )
            app = FastAPI()

            async def _auth(_req: Request) -> Principal:
                return Principal(
                    subject="tenant-b",
                    instance_id=OTHER_INSTANCE_ID,
                    permissions=frozenset({"evidence:restore"}),
                )

            app.include_router(build_evidence_router(dst_svc, authenticate=_auth))
            resp = TestClient(app, raise_server_exceptions=False).post(
                "/v1/evidence/restores",
                json={
                    "source": "only-b1.tar",
                    "target_instance_id": OTHER_INSTANCE_ID,
                },
            )
            assert resp.status_code == 200, resp.text
            assert {
                h.hold_id
                for h in await dst_store.list_holds(OTHER_INSTANCE_ID, active_only=True)
            } == {h1.hold_id}
            b_props = await dst_store.list_proposal_refs(OTHER_INSTANCE_ID)
            assert b_props and all(p.evidence_id == b1.evidence_id for p in b_props)


@pytest.mark.at("AT-005-05")
async def test_qa_medium3_restore_rejects_unscoped_audit_targets_before_writes(
    tmp_path: Path,
) -> None:
    store = InMemoryEvidenceStore()
    exp_root = tmp_path / "exp"
    exp_root.mkdir()
    blobs = LocalFilesystemBlobStore(tmp_path / "blobs")
    svc = EvidenceService(store, blobs, export_root=exp_root)

    files_h = _audit_files()
    files_h["audit/holds.json"] = json.dumps(
        [
            {
                "hold_id": new_id(),
                "instance_id": INSTANCE_ID,
                "scope": "bundle",
                "target_id": str(uuid4()),
                "hold_type": "legal",
                "reason": "forged hold on nonexistent target",
                "active": True,
                "created_by": "attacker",
                "created_at": utc_now().isoformat(),
                "released_at": None,
                "released_by": None,
            }
        ]
    ).encode()
    _custom_tar(exp_root / "bad-hold.tar", _empty_manifest(), files_h)
    r1 = _client(svc, frozenset({"evidence:restore"})).post(
        "/v1/evidence/restores", json={"source": "bad-hold.tar"}
    )
    assert r1.status_code in (403, 409), r1.text
    assert await store.list_holds(INSTANCE_ID, active_only=False) == []

    files_r = _audit_files()
    files_r["audit/retention.json"] = json.dumps(
        [
            RetentionDecision(
                decision_id=new_id(),
                artifact_id=new_id(),
                instance_id=INSTANCE_ID,
                action=RetentionAction.RETAINED,
                reason="forged decision for missing artifact",
                policy="90d",
                evaluated_at=utc_now(),
            ).model_dump(mode="json")
        ]
    ).encode()
    _custom_tar(exp_root / "bad-ret.tar", _empty_manifest(), files_r)
    r2 = _client(svc, frozenset({"evidence:restore"})).post(
        "/v1/evidence/restores", json={"source": "bad-ret.tar"}
    )
    assert r2.status_code in (403, 409), r2.text
    assert await store.list_retention_decisions(INSTANCE_ID) == []


@pytest.mark.at("AT-005-05")
@pytest.mark.parametrize("kind", ["manifest_negative", "manifest_extra", "audit_model"])
async def test_qa_low_malformed_export_models_return_typed_4xx_not_500(
    kind: str, tmp_path: Path
) -> None:
    store = InMemoryEvidenceStore()
    exp_root = tmp_path / f"exp-{kind}"
    exp_root.mkdir()
    svc = EvidenceService(
        store,
        LocalFilesystemBlobStore(tmp_path / f"blobs-{kind}"),
        export_root=exp_root,
    )
    manifest = _empty_manifest()
    files = _audit_files()
    if kind == "manifest_negative":
        manifest["bundles"].append(
            {
                "evidence_id": "88888888-8888-4888-8888-888888888888",
                "run_id": RUN_ID,
                "attempt": 1,
                "run_spec_sha256": "sha256:" + "0" * 64,
                "bundle_sha256": "sha256:" + "0" * 64,
                "status": "passed",
                "complete": True,
                "path": "bundles/88888888-8888-4888-8888-888888888888.json",
                "size_bytes": -1,
                "digest": "sha256:" + "0" * 64,
            }
        )
        files["bundles/88888888-8888-4888-8888-888888888888.json"] = b"{}"
    elif kind == "manifest_extra":
        manifest["unexpected"] = 1
    else:
        files["audit/artifacts.json"] = json.dumps(
            [{"artifact_id": "not-enough-fields"}]
        ).encode()

    _custom_tar(exp_root / "bad.tar", manifest, files)
    resp = _client(svc, frozenset({"evidence:restore"})).post(
        "/v1/evidence/restores", json={"source": "bad.tar"}
    )
    assert 400 <= resp.status_code < 500, (resp.status_code, resp.text)
    assert str(tmp_path) not in resp.text
    assert resp.headers["content-type"].startswith("application/json")


@pytest.mark.at("AT-005-03")
@pytest.mark.parametrize("backend", ["memory", "sql"])
async def test_qa_low_missing_defects_not_written_when_bundle_save_fails(
    backend: str,
    tmp_path: Path,
    run_spec_dict: dict[str, Any],
    evidence_fixtures: Path,
) -> None:
    async with open_backend_store(backend) as store:
        svc = EvidenceService(
            store,
            LocalFilesystemBlobStore(tmp_path / f"blobs-{backend}"),
            export_root=tmp_path,
        )
        plan = build_plan(run_spec_dict, evidence_fixtures)
        await svc.create_plan(
            plan, instance_id=plan.instance_id, permissions=ALL_PERMISSIONS
        )

        async def failing_save(*args: Any, **kwargs: Any) -> Any:
            raise RuntimeError("injected bundle persistence outage")

        with (
            patch.object(store, "save_bundle", side_effect=failing_save),
            pytest.raises(RuntimeError),
        ):
            await svc.finalize_run(
                instance_id=INSTANCE_ID,
                run_id=plan.run_id,
                attempt=1,
                ended_at="2026-12-16T09:15:00Z",
                requested_status=RunStatus.INCOMPLETE,
                permissions=ALL_PERMISSIONS,
            )
        assert await store.list_defects(INSTANCE_ID) == []


@pytest.mark.at("AT-005-03")
async def test_qa_low_registry_assert_passing_rejects_unpersisted_bundle_edits(
    service: EvidenceService,
    sample_plan: RunEvidencePlan,
    evidence_fixtures: Path,
) -> None:
    bundle = await register_complete_run(service, sample_plan, evidence_fixtures)
    forged = bundle.model_copy(update={"ended_at": "2026-12-16T10:00:00Z"})
    with pytest.raises(EvidenceError):
        await service.assert_passing(forged)
    unpersisted = bundle.model_copy(update={"evidence_id": new_id()})
    with pytest.raises(EvidenceError):
        await service.assert_passing(unpersisted)


@pytest.mark.at("AT-005-05")
async def test_qa_medium1_intra_export_duplicate_ids_rejected_before_write(
    tmp_path: Path,
) -> None:
    store = InMemoryEvidenceStore()
    exp_root = tmp_path / "dup-exp"
    exp_root.mkdir()
    blobs = LocalFilesystemBlobStore(tmp_path / "dup-blobs")
    svc = EvidenceService(store, blobs, export_root=exp_root)
    dup_id = new_id()
    rd1 = RetentionDecision(
        decision_id=dup_id,
        artifact_id=ARTIFACT_IDS["unit_log"],
        instance_id=INSTANCE_ID,
        action=RetentionAction.RETAINED,
        reason="first",
        policy="90d",
        evaluated_at=utc_now(),
    )
    rd2 = rd1.model_copy(update={"reason": "second-conflicting"})
    files = _audit_files()
    files["audit/retention.json"] = json.dumps(
        [rd1.model_dump(mode="json"), rd2.model_dump(mode="json")]
    ).encode()
    _custom_tar(exp_root / "dup.tar", _empty_manifest(), files)
    resp = _client(svc, frozenset({"evidence:restore"})).post(
        "/v1/evidence/restores", json={"source": "dup.tar"}
    )
    assert 400 <= resp.status_code < 500, resp.text
    assert await store.list_retention_decisions(INSTANCE_ID) == []


def test_qa_high1_fk_integrity_error_classified_separately_from_conflicts() -> None:
    from sqlalchemy.exc import IntegrityError

    from qaas.evidence.errors import EvidenceImmutableError
    from qaas.evidence.store import _bundle_integrity_error

    fk_exc = IntegrityError("UPDATE", {}, Exception("FOREIGN KEY constraint failed"))
    mapped_fk = _bundle_integrity_error(fk_exc)
    assert not isinstance(mapped_fk, EvidenceImmutableError)
    assert mapped_fk.code == "bundle_foreign_key_violation"

    class _PgFkError(Exception):
        sqlstate = "23503"

    pg_fk = _bundle_integrity_error(IntegrityError("UPDATE", {}, _PgFkError("fk")))
    assert pg_fk.code == "bundle_foreign_key_violation"

    unique_exc = IntegrityError("INSERT", {}, Exception("UNIQUE constraint failed"))
    mapped_uq = _bundle_integrity_error(unique_exc)
    assert isinstance(mapped_uq, EvidenceImmutableError)
