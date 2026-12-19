"""End-to-end FastAPI router tests for the mountable PRD-005 evidence API."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from helpers import (
    ALL_PERMISSIONS,
    ARTIFACT_IDS,
    INSTANCE_ID,
    OTHER_INSTANCE_ID,
    make_spec,
)

from qaas.contracts.canonical import sha256_digest
from qaas.evidence.router import Principal, build_evidence_router
from qaas.evidence.service import EvidenceService
from qaas.evidence.specs import RunEvidencePlan


@pytest.fixture
def client(service: EvidenceService) -> TestClient:
    app = FastAPI()

    async def _authenticate(request: Request) -> Principal:
        token = request.headers.get("x-synthetic-role", "admin")
        if token == "reader":
            return Principal(
                subject="reader",
                instance_id=INSTANCE_ID,
                permissions=frozenset({"evidence:read", "artifact:read"}),
            )
        if token == "other-instance":
            return Principal(
                subject="foreign",
                instance_id=OTHER_INSTANCE_ID,
                permissions=ALL_PERMISSIONS,
            )
        return Principal(
            subject="evidence-worker",
            instance_id=INSTANCE_ID,
            permissions=ALL_PERMISSIONS,
        )

    app.include_router(build_evidence_router(service, authenticate=_authenticate))
    return TestClient(app)


def test_router_end_to_end_upload_finalize_read_export_and_permissions(
    client: TestClient,
    sample_plan: RunEvidencePlan,
    export_root: Path,
) -> None:
    plan_payload = sample_plan.model_dump(mode="json")
    forbidden = client.post(
        "/v1/evidence/plans", json=plan_payload, headers={"x-synthetic-role": "reader"}
    )
    assert forbidden.status_code == 403
    assert forbidden.json()["error"]["code"] == "cross_instance_access"

    foreign = client.post(
        "/v1/evidence/plans",
        json=plan_payload,
        headers={"x-synthetic-role": "other-instance"},
    )
    assert foreign.status_code == 403

    created = client.post("/v1/evidence/plans", json=plan_payload)
    assert created.status_code == 201, created.text

    for shard_id in ("shard-unit", "shard-browser"):
        shard_resp = client.post(
            f"/v1/evidence/plans/{sample_plan.run_id}/1/shards",
            json={
                "shard_id": shard_id,
                "attempt": 1,
                "terminal_classification": "passed",
                "sandbox_vm_id": f"sbx-{shard_id}",
                "exit_code": 0,
                "runner_identity": "runner@sha256:" + "a" * 64,
            },
        )
        assert shard_resp.status_code == 204, shard_resp.text

    log_bytes = b"router log line 1\nrouter log line 2\n"
    spec = make_spec(
        log_bytes,
        artifact_id=ARTIFACT_IDS["unit_log"],
        artifact_type="log",
        filename="router log.txt",
        media_type="text/plain",
    )
    start_body = {
        "instance_id": INSTANCE_ID,
        "run_id": sample_plan.run_id,
        "attempt": 1,
        "shard_id": "shard-unit",
        "idempotency_key": "idem-router-log-0001",
    }
    started = client.post(
        "/v1/evidence/uploads/start",
        json={"identity": start_body, "payload": spec.model_dump(mode="json")},
    )
    assert started.status_code == 202, started.text
    upload_id = started.json()["provider_handle"].removeprefix("upl_")

    mid = len(log_bytes) // 2
    first_chunk = client.put(
        f"/v1/evidence/uploads/{upload_id}/chunks",
        params={"offset": 0},
        content=log_bytes[:mid],
        headers={"Content-Type": "application/octet-stream"},
    )
    assert first_chunk.status_code == 200, first_chunk.text
    second_chunk = client.put(
        f"/v1/evidence/uploads/{upload_id}/chunks",
        params={"offset": mid},
        content=log_bytes[mid:],
        headers={"Content-Type": "application/octet-stream"},
    )
    assert second_chunk.status_code == 200
    assert second_chunk.json()["next_offset"] == len(log_bytes)

    reader_finalize = client.post(
        f"/v1/evidence/uploads/{upload_id}/finalize",
        headers={"x-synthetic-role": "reader"},
    )
    assert reader_finalize.status_code == 403

    finalized = client.post(f"/v1/evidence/uploads/{upload_id}/finalize")
    assert finalized.status_code == 200, finalized.text
    assert finalized.json()["digest"] == sha256_digest(log_bytes)

    download = client.get(f"/v1/evidence/artifacts/{spec.artifact_id}")
    assert download.status_code == 200
    assert download.content == log_bytes
    assert download.headers["content-disposition"].startswith("attachment;")
    assert "_" in download.headers["content-disposition"]
    assert (
        " "
        not in download.headers["content-disposition"]
        .split("filename=")[1]
        .split(";")[0]
    )

    missing = client.get("/v1/evidence/artifacts/ffffffff-ffff-4fff-8fff-ffffffffffff")
    assert missing.status_code == 404

    # Incomplete bundle is finalized as incomplete, never passed.
    finalized_run = client.post(
        f"/v1/evidence/plans/{sample_plan.run_id}/1/finalize",
        json={"ended_at": "2026-12-16T09:15:00Z", "requested_status": "passed"},
    )
    assert finalized_run.status_code == 200, finalized_run.text
    bundle = finalized_run.json()
    assert bundle["status"] == "incomplete"
    assert bundle["completeness"]["complete"] is False

    fetched = client.get(f"/v1/evidence/bundles/{bundle['evidence_id']}")
    assert fetched.status_code == 200
    assert fetched.json()["bundle_sha256"] == bundle["bundle_sha256"]

    allure = client.post(f"/v1/evidence/bundles/{bundle['evidence_id']}/allure")
    assert allure.status_code == 200
    assert allure.json()["state"] == "succeeded"

    export_dir = export_root / "router-export"
    exported = client.post(
        "/v1/evidence/exports",
        json={"evidence_ids": [bundle["evidence_id"]], "destination": "router-export"},
    )
    assert exported.status_code == 201, exported.text
    assert exported.json()["counts"]["bundles"] == 1
    assert (export_dir / "manifest.json").is_file()

    restored = client.post(
        "/v1/evidence/restores",
        json={"source": "router-export"},
    )
    assert restored.status_code == 200, restored.text
    assert restored.json()["status"] == "verified"

    held = client.post(
        "/v1/evidence/holds",
        json={
            "scope": "bundle",
            "target_id": bundle["evidence_id"],
            "hold_type": "legal",
            "reason": "audit",
        },
    )
    assert held.status_code == 201, held.text
    retention = client.post("/v1/evidence/retention/run")
    assert retention.status_code == 200
    assert len(retention.json()["decisions"]) >= 1


def test_router_maps_oversize_and_unsupported_media_type(
    client: TestClient, sample_plan: RunEvidencePlan
) -> None:
    client.post("/v1/evidence/plans", json=sample_plan.model_dump(mode="json"))
    base_identity = {
        "instance_id": INSTANCE_ID,
        "run_id": sample_plan.run_id,
        "attempt": 1,
        "shard_id": "shard-unit",
        "idempotency_key": "idem-router-limit-1",
    }
    huge = make_spec(b"x", artifact_type="screenshot").model_dump(mode="json")
    huge["size_bytes"] = 100 * 1024 * 1024
    resp = client.post(
        "/v1/evidence/uploads/start",
        json={"identity": base_identity, "payload": huge},
    )
    assert resp.status_code == 413
    assert resp.json()["error"]["code"] == "size_limit_exceeded"

    bad_type = make_spec(b"x", media_type="application/x-executable").model_dump(
        mode="json"
    )
    resp2 = client.post(
        "/v1/evidence/uploads/start",
        json={
            "identity": {**base_identity, "idempotency_key": "idem-router-limit-2"},
            "payload": bad_type,
        },
    )
    assert resp2.status_code == 415
    assert resp2.json()["error"]["code"] == "unsupported_media_type"
