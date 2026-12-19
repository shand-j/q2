"""M1 control-api evidence mount, RBAC, healthz, and worker wiring tests."""

from __future__ import annotations

import asyncio
import importlib
import json
import socket
import time
import uuid
from pathlib import Path
from typing import Any, ClassVar

import pytest
from fastapi.testclient import TestClient
from temporalio import activity as temporal_activity

from qaas.api.config import load_runtime_settings
from qaas.contracts.adapter_spi import IdempotencyIdentity
from qaas.contracts.canonical import sha256_digest
from qaas.contracts.common import DataClassification, ShardStatus
from qaas.contracts.models import EvidenceEnvironment, InstanceConfig
from qaas.deployment.errors import ConfigValidationError
from qaas.deployment.migrations import run_db_migrations
from qaas.deployment.secrets import SigningContext
from qaas.evidence.service import (
    BUNDLE_READ_PERMISSION,
    FINALIZE_ARTIFACT_PERMISSION,
    FINALIZE_PERMISSION,
    PLAN_PERMISSION,
    WRITE_PERMISSION,
    EvidenceService,
)
from qaas.evidence.specs import (
    ArtifactRequirement,
    ArtifactUploadSpec,
    RunEvidencePlan,
    ShardExecutionResult,
    ShardRequirement,
)
from qaas.evidence.storage import (
    LocalFilesystemBlobStore,
    S3BlobStore,
)
from qaas.evidence.store import InMemoryEvidenceStore, SqlAlchemyEvidenceStore
from qaas.orchestration.api import (
    CallerContext,
    HmacBearerAuthenticator,
    StaticTokenAuthenticator,
    TokenClaims,
)
from qaas.orchestration.db import InMemoryOrchestrationStore
from qaas.orchestration.ports import DeterministicFakeProvider
from qaas.orchestration.service import (
    LocalWorkflowStarter,
    TemporalOrchestrationService,
)
from qaas.workflows import worker as worker_module

REPO_ROOT = Path(__file__).resolve().parents[3]
INSTANCE_ID = "11111111-1111-4111-8111-111111111111"
OTHER_INSTANCE_ID = "22222222-2222-4222-8222-222222222222"
HMAC_HEX = "ab" * 32
BROKER_TOKEN = "m1-synthetic-broker-token-0123456789abcdef"


@pytest.fixture
def api_main_mod(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Any:
    for key, value in _env(tmp_path).items():
        monkeypatch.setenv(key, value)
    return importlib.import_module("qaas.api.main")


ALL_EVIDENCE_PERMS = frozenset(
    {
        PLAN_PERMISSION,
        WRITE_PERMISSION,
        FINALIZE_ARTIFACT_PERMISSION,
        FINALIZE_PERMISSION,
        BUNDLE_READ_PERMISSION,
        "artifact:read",
    }
)


def _instance_dict() -> dict[str, Any]:
    return json.loads(
        (REPO_ROOT / "tests/fixtures/contracts/valid/instance-config.json").read_text(
            encoding="utf-8"
        )
    )


def _spec_dict(run_id: str | None = None) -> dict[str, Any]:
    spec = json.loads(
        (REPO_ROOT / "tests/fixtures/contracts/valid/run-spec.json").read_text(
            encoding="utf-8"
        )
    )
    if run_id is not None:
        spec["run_id"] = run_id
        spec["intent_id"] = run_id
        spec["idempotency_key"] = f"{INSTANCE_ID}:{run_id}:api-ev"
    return spec


def _env(tmp_path: Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "QAAS_ENV": "test",
        "QAAS_INSTANCE_ID": INSTANCE_ID,
        "QAAS_INSTANCE_CONFIG_JSON": json.dumps(_instance_dict()),
        "QAAS_DATABASE_URL": f"sqlite+aiosqlite:///{tmp_path / 'qaas_app.sqlite'}",
        "QAAS_INVENTORY_HMAC_KEY": HMAC_HEX,
        "AGENT_AUTHORING": "false",
        "EVENT_ACTIVATION": "false",
        "INGESTION": "false",
        "INFERENCE_ENABLED": "false",
        "QAAS_INFERENCE_FALLBACK_POLICY": "fail_closed",
        "QAAS_DETERMINISTIC_EXECUTION": "true",
    }
    if extra:
        env.update(extra)
    return env


def _s3_env() -> dict[str, str]:
    return {
        "RAILWAY_BUCKET_NAME": "synthetic-bucket",
        "RAILWAY_BUCKET_ENDPOINT": "https://bucket.s3.example.test",
        "RAILWAY_BUCKET_REGION": "auto",
        "RAILWAY_BUCKET_ACCESS_KEY_ID": "synthetic-access-key",
        "RAILWAY_BUCKET_SECRET_ACCESS_KEY": "synthetic-secret-key",
    }


def _signing() -> SigningContext:
    return SigningContext(key_id="test-key", key_hex=HMAC_HEX, test_only=True)


def _hmac_auth() -> HmacBearerAuthenticator:
    return HmacBearerAuthenticator(_signing(), expected_instance_id=INSTANCE_ID)


def _token(
    roles: list[str],
    *,
    instance_id: str = INSTANCE_ID,
    sub: str = "caller@example.invalid",
    exp: int | None = None,
    signing: SigningContext | None = None,
) -> str:
    return HmacBearerAuthenticator.issue_token(
        signing or _signing(),
        TokenClaims(
            sub=sub,
            instance_id=instance_id,
            roles=tuple(roles),
            exp=exp if exp is not None else int(time.time()) + 3600,
        ),
    )


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _evidence_service(
    tmp_path: Path, *, export_root: Path | None = None, label: str = "ev"
) -> EvidenceService:
    return EvidenceService(
        InMemoryEvidenceStore(),
        LocalFilesystemBlobStore(tmp_path / f"{label}-blobs"),
        export_root=export_root,
    )


def _orch_service() -> TemporalOrchestrationService:
    return TemporalOrchestrationService(
        instance_config=InstanceConfig.model_validate(_instance_dict()),
        store=InMemoryOrchestrationStore(),
        provider=DeterministicFakeProvider(),
    )


def _plan(
    *,
    instance_id: str = INSTANCE_ID,
    run_id: str,
    artifact_type: str = "log",
    media_types: list[str] | None = None,
    attempt: int = 1,
) -> RunEvidencePlan:
    env = EvidenceEnvironment(
        images=["ghcr.io/synthetic/qe-runner@sha256:" + "a" * 64],
        image_digest="ghcr.io/synthetic/qe-runner@sha256:" + "a" * 64,
        dependencies=[],
        runtime={"language": "python", "version": "3.11", "browser": "none"},
        network_policy="egress-unit-default",
        data_snapshot=None,
    )
    return RunEvidencePlan.from_run_spec(
        _spec_dict(run_id),
        attempt=attempt,
        shards=[
            ShardRequirement(
                shard_id=f"shard-{run_id[:8]}",
                ordinal=1,
                required_artifacts=[
                    ArtifactRequirement(
                        artifact_type=artifact_type,
                        media_types=media_types or ["text/plain"],
                        min_count=1,
                        max_size_bytes=64 * 1024 * 1024,
                        required=True,
                    )
                ],
            )
        ],
        environment=env,
        started_at="2026-12-19T00:00:00Z",
    )


async def _seed_bundle(
    service: EvidenceService, plan: RunEvidencePlan
) -> tuple[str, str, bytes]:
    await service.create_plan(
        plan, instance_id=plan.instance_id, permissions=ALL_EVIDENCE_PERMS
    )
    data = b"1 passed in 0.01s\n"
    spec = ArtifactUploadSpec(
        artifact_id=str(uuid.uuid4()),
        shard_id=plan.shards[0].shard_id,
        artifact_type=plan.shards[0].required_artifacts[0].artifact_type,
        filename="stdout.log",
        media_type="text/plain",
        size_bytes=len(data),
        digest=sha256_digest(data),
        classification=DataClassification.INTERNAL,
        sandbox_vm_id="sbx-real-vm",
        runner_identity="uid:10001",
    )
    req_payload = spec.model_dump(mode="json")
    started = await service.start_upload(
        instance_id=plan.instance_id,
        identity=IdempotencyIdentity(
            instance_id=plan.instance_id,
            run_id=plan.run_id,
            attempt=plan.attempt,
            shard_id=spec.shard_id,
            idempotency_key=f"seed-{spec.artifact_id[:8]}-upload",
            request_sha256=sha256_digest(json.dumps(req_payload, sort_keys=True)),
        ),
        deadline={"timeout_seconds": 60},  # type: ignore[arg-type]
        payload=req_payload,
        permissions=ALL_EVIDENCE_PERMS,
    )
    assert started.provider_handle is not None
    upload_id = started.provider_handle.removeprefix("upl_")
    await service.write_chunk(
        instance_id=plan.instance_id,
        upload_id=upload_id,
        offset=0,
        data=data,
        permissions=ALL_EVIDENCE_PERMS,
    )
    stored = await service.finalize_upload(
        instance_id=plan.instance_id,
        upload_id=upload_id,
        permissions=ALL_EVIDENCE_PERMS,
    )
    await service.record_shard_result(
        instance_id=plan.instance_id,
        run_id=plan.run_id,
        attempt=plan.attempt,
        result=ShardExecutionResult(
            shard_id=plan.shards[0].shard_id,
            attempt=plan.attempt,
            terminal_classification=ShardStatus.PASSED,
            sandbox_vm_id="sbx-real-vm",
            exit_code=0,
            runner_identity="uid:10001",
        ),
        permissions=ALL_EVIDENCE_PERMS,
    )
    bundle = await service.finalize_run(
        instance_id=plan.instance_id,
        run_id=plan.run_id,
        attempt=plan.attempt,
        ended_at="2026-12-19T00:05:00Z",
        requested_status="passed",
        permissions=ALL_EVIDENCE_PERMS,
    )
    return bundle.evidence_id, stored.artifact_id, data


def test_di_mount_paths_and_healthz_evidence_mode(
    tmp_path: Path, api_main_mod: Any
) -> None:
    ev = _evidence_service(tmp_path)
    orch = _orch_service()
    auth = StaticTokenAuthenticator(
        {"tok": CallerContext(subject="u1", instance_id=INSTANCE_ID, roles=["viewer"])}
    )
    app = api_main_mod.create_app(orch, auth, evidence_service=ev)
    with TestClient(app) as client:
        h = client.get("/healthz")
        assert h.status_code == 200
        assert h.json()["evidence_mode"] == "required"
        assert h.json()["healthy"] is True

        # Single /v1/evidence prefix (401 from route auth proves mounted route).
        assert client.post("/v1/evidence/plans", json={}).status_code == 401
        assert client.post("/v1/evidence/v1/evidence/plans", json={}).status_code == 404
        assert client.get("/orchestration/runs/x").status_code == 401

    app_default = api_main_mod.create_app(orch, auth)
    with TestClient(app_default) as client:
        h2 = client.get("/healthz")
        assert h2.status_code == 200
        assert h2.json()["evidence_mode"] == "disabled"
        assert client.get(f"/v1/evidence/bundles/{uuid.uuid4()}").status_code == 404


def test_auth_status_codes_and_cross_instance_isolation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    api_main_mod: Any,
) -> None:
    monkeypatch.delenv("QAAS_EXPORT_ROOT", raising=False)
    ev = _evidence_service(tmp_path)
    orch = _orch_service()
    app = api_main_mod.create_app(orch, _hmac_auth(), evidence_service=ev)
    plan = _plan(run_id=str(uuid.uuid4()))
    plan_body = plan.model_dump(mode="json")

    with TestClient(app) as client:
        assert client.get(f"/v1/evidence/bundles/{uuid.uuid4()}").status_code == 401
        assert client.post("/v1/evidence/plans", json=plan_body).status_code == 401
        for bad in ("Bearer wrong", "Bearer qaas1.a.b", "Basic abc"):
            assert (
                client.get(
                    f"/v1/evidence/bundles/{uuid.uuid4()}",
                    headers={"Authorization": bad},
                ).status_code
                == 401
            )
        expired = _token(["admin"], exp=int(time.time()) - 5)
        assert (
            client.get(
                f"/v1/evidence/bundles/{uuid.uuid4()}",
                headers=_bearer(expired),
            ).status_code
            == 401
        )
        wrong_key = _token(
            ["admin"],
            signing=SigningContext(key_id="other", key_hex="cd" * 32, test_only=True),
        )
        assert (
            client.get(
                f"/v1/evidence/bundles/{uuid.uuid4()}",
                headers=_bearer(wrong_key),
            ).status_code
            == 401
        )

        # Foreign-instance signed token -> 403 (never 500 or cross-instance data).
        foreign_tok = _token(["admin"], instance_id=OTHER_INSTANCE_ID)
        r_foreign = client.get(
            f"/v1/evidence/bundles/{uuid.uuid4()}", headers=_bearer(foreign_tok)
        )
        assert r_foreign.status_code == 403

        # Cross-instance plan body instance_id rejected with 403.
        other_plan = plan.model_copy(update={"instance_id": OTHER_INSTANCE_ID})
        r_plan = client.post(
            "/v1/evidence/plans",
            json=other_plan.model_dump(mode="json"),
            headers=_bearer(_token(["temporal_worker"])),
        )
        assert r_plan.status_code == 403

        # Cross-instance restore target_instance_id rejected with 403.
        r_restore = client.post(
            "/v1/evidence/restores",
            json={
                "source": "some-export",
                "target_instance_id": OTHER_INSTANCE_ID,
            },
            headers=_bearer(_token(["temporal_worker"])),
        )
        assert r_restore.status_code == 403


@pytest.mark.parametrize("role", ["viewer", "human_reviewer", "consultant_launcher"])
def test_viewer_roles_read_but_cannot_write_or_admin(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    role: str,
    api_main_mod: Any,
) -> None:
    monkeypatch.delenv("QAAS_EXPORT_ROOT", raising=False)
    ev = _evidence_service(tmp_path)
    orch = _orch_service()
    app = api_main_mod.create_app(orch, _hmac_auth(), evidence_service=ev)
    plan = _plan(run_id=str(uuid.uuid4()))

    with TestClient(app) as client:
        asyncio.run(_seed_bundle(ev, plan))
        bundle_rec = asyncio.run(
            ev.store.get_bundle_for_attempt(INSTANCE_ID, plan.run_id, 1)
        )
        assert bundle_rec is not None
        evidence_id = bundle_rec.evidence_id
        arts = asyncio.run(
            ev.store.list_artifacts(INSTANCE_ID, run_id=plan.run_id, attempt=1)
        )
        artifact_id = arts[0].artifact_id
        headers = _bearer(_token([role]))

        rb = client.get(f"/v1/evidence/bundles/{evidence_id}", headers=headers)
        assert rb.status_code == 200 and rb.json()["evidence_id"] == evidence_id
        ra = client.get(f"/v1/evidence/artifacts/{artifact_id}", headers=headers)
        assert ra.status_code == 200 and ra.content == b"1 passed in 0.01s\n"

        fresh_plan = _plan(run_id=str(uuid.uuid4())).model_dump(mode="json")
        assert (
            client.post(
                "/v1/evidence/plans", json=fresh_plan, headers=headers
            ).status_code
            == 403
        )
        up_spec = ArtifactUploadSpec(
            artifact_id=str(uuid.uuid4()),
            shard_id=plan.shards[0].shard_id,
            artifact_type="log",
            filename="a.log",
            media_type="text/plain",
            size_bytes=2,
            digest=sha256_digest(b"hi"),
            classification=DataClassification.INTERNAL,
        )
        start_body = {
            "identity": IdempotencyIdentity(
                instance_id=INSTANCE_ID,
                run_id=plan.run_id,
                attempt=1,
                idempotency_key="viewer-upload-key-1",
            ).model_dump(mode="json"),
            "payload": up_spec.model_dump(mode="json"),
        }
        r_start = client.post(
            "/v1/evidence/uploads/start", json=start_body, headers=headers
        )
        assert r_start.status_code == 403
        r_chunk = client.put(
            f"/v1/evidence/uploads/{uuid.uuid4()}/chunks?offset=0",
            content=b"hi",
            headers=headers,
        )
        assert r_chunk.status_code == 403
        assert (
            client.post(
                f"/v1/evidence/uploads/{uuid.uuid4()}/finalize", headers=headers
            ).status_code
            == 403
        )
        assert (
            client.post(
                f"/v1/evidence/plans/{plan.run_id}/1/finalize",
                json={"ended_at": "2026-12-19T00:10:00Z"},
                headers=headers,
            ).status_code
            == 403
        )
        assert (
            client.post("/v1/evidence/retention/run", headers=headers).status_code
            == 403
        )
        assert (
            client.post(
                "/v1/evidence/holds",
                json={
                    "scope": "artifact",
                    "target_id": artifact_id,
                    "hold_type": "legal",
                    "reason": "test",
                },
                headers=headers,
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/v1/evidence/exports",
                json={"evidence_ids": [evidence_id], "destination": "x"},
                headers=headers,
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/v1/evidence/restores",
                json={"source": "x"},
                headers=headers,
            ).status_code
            == 403
        )


def test_policy_service_reads_bundles_without_artifact_download_or_write(
    tmp_path: Path,
    api_main_mod: Any,
) -> None:
    ev = _evidence_service(tmp_path)
    orch = _orch_service()
    app = api_main_mod.create_app(orch, _hmac_auth(), evidence_service=ev)
    plan = _plan(run_id=str(uuid.uuid4()))
    headers = _bearer(_token(["policy_service"]))

    with TestClient(app) as client:
        evidence_id, artifact_id, _data = asyncio.run(_seed_bundle(ev, plan))
        rb = client.get(f"/v1/evidence/bundles/{evidence_id}", headers=headers)
        assert rb.status_code == 200 and rb.json()["evidence_id"] == evidence_id
        assert (
            client.get(
                f"/v1/evidence/artifacts/{artifact_id}", headers=headers
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/v1/evidence/plans",
                json=_plan(run_id=str(uuid.uuid4())).model_dump(mode="json"),
                headers=headers,
            ).status_code
            == 403
        )
        assert (
            client.post("/v1/evidence/retention/run", headers=headers).status_code
            == 403
        )


@pytest.mark.parametrize("role", ["temporal_worker"])
def test_operator_roles_full_workflow_but_no_retention_export_restore(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    role: str,
    api_main_mod: Any,
) -> None:
    monkeypatch.delenv("QAAS_EXPORT_ROOT", raising=False)
    ev = _evidence_service(tmp_path)
    orch = _orch_service()
    app = api_main_mod.create_app(orch, _hmac_auth(), evidence_service=ev)
    run_id = str(uuid.uuid4())
    plan = _plan(run_id=run_id)
    plan.shards[0].shard_id = f"opshard-{role[:6]}"
    headers = _bearer(_token([role]))

    with TestClient(app) as client:
        rp = client.post(
            "/v1/evidence/plans",
            json=plan.model_dump(mode="json"),
            headers=headers,
        )
        assert rp.status_code == 201, rp.text

        data = b"operator artifact payload\n"
        spec = ArtifactUploadSpec(
            artifact_id=str(uuid.uuid4()),
            shard_id=plan.shards[0].shard_id,
            artifact_type="log",
            filename="op.log",
            media_type="text/plain",
            size_bytes=len(data),
            digest=sha256_digest(data),
            classification=DataClassification.INTERNAL,
        )
        identity = IdempotencyIdentity(
            instance_id=INSTANCE_ID,
            run_id=run_id,
            attempt=1,
            shard_id=spec.shard_id,
            idempotency_key=f"op-upload-{role}-key",
        )
        rs = client.post(
            "/v1/evidence/uploads/start",
            json={
                "identity": identity.model_dump(mode="json"),
                "payload": spec.model_dump(mode="json"),
            },
            headers=headers,
        )
        assert rs.status_code == 202, rs.text
        upload_id = rs.json()["provider_handle"].removeprefix("upl_")
        rc = client.put(
            f"/v1/evidence/uploads/{upload_id}/chunks?offset=0",
            content=data,
            headers=headers,
        )
        assert rc.status_code == 200 and rc.json()["next_offset"] == len(data)
        rf = client.post(f"/v1/evidence/uploads/{upload_id}/finalize", headers=headers)
        assert rf.status_code == 200 and rf.json()["status"] == "verified"

        rsr = client.post(
            f"/v1/evidence/plans/{run_id}/1/shards",
            json=ShardExecutionResult(
                shard_id=spec.shard_id,
                attempt=1,
                terminal_classification=ShardStatus.PASSED,
                exit_code=0,
            ).model_dump(mode="json"),
            headers=headers,
        )
        assert rsr.status_code == 204, rsr.text

        rfin = client.post(
            f"/v1/evidence/plans/{run_id}/1/finalize",
            json={
                "ended_at": "2026-12-19T00:20:00Z",
                "requested_status": "passed",
            },
            headers=headers,
        )
        assert rfin.status_code == 200, rfin.text
        evidence_id = rfin.json()["evidence_id"]
        assert (
            client.get(
                f"/v1/evidence/bundles/{evidence_id}", headers=headers
            ).status_code
            == 200
        )

        assert (
            client.post("/v1/evidence/retention/run", headers=headers).status_code
            == 403
        )
        assert (
            client.post(
                "/v1/evidence/exports",
                json={"evidence_ids": [evidence_id], "destination": "x"},
                headers=headers,
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/v1/evidence/restores",
                json={"source": "x"},
                headers=headers,
            ).status_code
            == 403
        )


@pytest.mark.parametrize("role", ["admin", "operator"])
def test_non_policy_admin_and_operator_alias_fail_closed_on_all_evidence_routes(
    tmp_path: Path,
    role: str,
    api_main_mod: Any,
) -> None:
    ev = _evidence_service(tmp_path)
    orch = _orch_service()
    app = api_main_mod.create_app(orch, _hmac_auth(), evidence_service=ev)
    nonexistent_run = str(uuid.uuid4())
    forged_plan = _plan(run_id=nonexistent_run)
    forged_plan.shards[0].required_artifacts = []
    headers = _bearer(_token([role]))

    with TestClient(app) as client:
        evidence_id, artifact_id, _data = asyncio.run(
            _seed_bundle(ev, _plan(run_id=str(uuid.uuid4())))
        )
        assert (
            client.post(
                "/v1/evidence/plans",
                json=forged_plan.model_dump(mode="json"),
                headers=headers,
            ).status_code
            == 403
        )
        assert (
            client.post(
                f"/v1/evidence/plans/{nonexistent_run}/1/shards",
                json=ShardExecutionResult(
                    shard_id=forged_plan.shards[0].shard_id,
                    attempt=1,
                    terminal_classification=ShardStatus.PASSED,
                    exit_code=0,
                ).model_dump(mode="json"),
                headers=headers,
            ).status_code
            == 403
        )
        assert (
            client.post(
                f"/v1/evidence/plans/{nonexistent_run}/1/finalize",
                json={
                    "ended_at": "2026-12-19T00:20:00Z",
                    "requested_status": "passed",
                },
                headers=headers,
            ).status_code
            == 403
        )
        assert (
            asyncio.run(
                ev.store.get_bundle_for_attempt(INSTANCE_ID, nonexistent_run, 1)
            )
            is None
        )

        upload_spec = ArtifactUploadSpec(
            artifact_id=str(uuid.uuid4()),
            shard_id=forged_plan.shards[0].shard_id,
            artifact_type="log",
            filename="forged.log",
            media_type="text/plain",
            size_bytes=2,
            digest=sha256_digest(b"hi"),
            classification=DataClassification.INTERNAL,
        )
        assert (
            client.post(
                "/v1/evidence/uploads/start",
                json={
                    "identity": IdempotencyIdentity(
                        instance_id=INSTANCE_ID,
                        run_id=nonexistent_run,
                        attempt=1,
                        idempotency_key=f"forged-{role}-upload-key",
                    ).model_dump(mode="json"),
                    "payload": upload_spec.model_dump(mode="json"),
                },
                headers=headers,
            ).status_code
            == 403
        )
        assert (
            client.put(
                f"/v1/evidence/uploads/{uuid.uuid4()}/chunks?offset=0",
                content=b"hi",
                headers=headers,
            ).status_code
            == 403
        )
        assert (
            client.post(
                f"/v1/evidence/uploads/{uuid.uuid4()}/finalize", headers=headers
            ).status_code
            == 403
        )
        assert (
            client.post("/v1/evidence/retention/run", headers=headers).status_code
            == 403
        )
        assert (
            client.post(
                "/v1/evidence/holds",
                json={
                    "scope": "artifact",
                    "target_id": artifact_id,
                    "hold_type": "legal",
                    "reason": "forged hold",
                },
                headers=headers,
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/v1/evidence/exports",
                json={"evidence_ids": [evidence_id], "destination": "export-a"},
                headers=headers,
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/v1/evidence/restores",
                json={"source": "export-a"},
                headers=headers,
            ).status_code
            == 403
        )


async def test_export_root_unset_fails_closed_in_evidence_service(
    tmp_path: Path,
) -> None:
    from qaas.evidence.errors import ExportRootNotConfiguredError
    from qaas.evidence.service import EXPORT_PERMISSION, RESTORE_PERMISSION

    ev = _evidence_service(tmp_path, export_root=None)
    assert ev.export_root is None
    plan = _plan(run_id=str(uuid.uuid4()))
    evidence_id, _aid, _data = await _seed_bundle(ev, plan)
    with pytest.raises(ExportRootNotConfiguredError):
        await ev.export_bundles(
            instance_id=INSTANCE_ID,
            evidence_ids=[evidence_id],
            destination=Path("export-a"),
            permissions=frozenset({EXPORT_PERMISSION}),
        )
    with pytest.raises(ExportRootNotConfiguredError):
        await ev.restore_export(
            source=Path("export-a"),
            instance_id=INSTANCE_ID,
            permissions=frozenset({RESTORE_PERMISSION}),
        )


@pytest.mark.parametrize(
    "roles",
    [
        ["sandbox_runner"],
        ["sandbox_broker"],
        ["acceptance_service"],
        ["knowledge_steward"],
        ["proposal_agent"],
        ["super_admin"],
        ["admin "],
        ["unknown"],
    ],
)
def test_unknown_and_machine_roles_fail_closed(
    tmp_path: Path,
    roles: list[str],
    api_main_mod: Any,
) -> None:
    ev = _evidence_service(tmp_path)
    orch = _orch_service()
    app = api_main_mod.create_app(orch, _hmac_auth(), evidence_service=ev)
    plan = _plan(run_id=str(uuid.uuid4()))
    with TestClient(app) as client:
        evidence_id, _aid, _data = asyncio.run(_seed_bundle(ev, plan))
        headers = _bearer(_token(roles))
        assert (
            client.get(
                f"/v1/evidence/bundles/{evidence_id}", headers=headers
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/v1/evidence/plans",
                json=plan.model_dump(mode="json"),
                headers=headers,
            ).status_code
            == 403
        )
        assert (
            client.post("/v1/evidence/retention/run", headers=headers).status_code
            == 403
        )


def test_create_app_from_env_required_construction_no_sockets_and_mounted(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    api_main_mod: Any,
) -> None:
    monkeypatch.delenv("QAAS_EXPORT_ROOT", raising=False)
    db_path = tmp_path / "qaas_app.sqlite"
    run_db_migrations(database_url=f"sqlite:///{db_path}")
    export_dir = tmp_path / "evidence-exports"
    env = _env(
        tmp_path,
        {
            "QAAS_EVIDENCE_MODE": "required",
            "QAAS_EXPORT_ROOT": str(export_dir),
            **_s3_env(),
            "BROKER_BASE_URL": "https://broker.internal:8443",
            "BROKER_SERVICE_TOKEN": BROKER_TOKEN,
        },
    )

    def _no_connect(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("unexpected socket connect during app construction")

    with monkeypatch.context() as mp:
        mp.setattr(socket.socket, "connect", _no_connect)
        app = api_main_mod.create_app_from_env(
            env, workflow_starter=LocalWorkflowStarter()
        )

    assert isinstance(app.state.evidence_service, EvidenceService)
    assert isinstance(app.state.evidence_service.blobs, S3BlobStore)
    assert isinstance(app.state.evidence_service.store, SqlAlchemyEvidenceStore)
    assert export_dir.is_dir()

    with TestClient(app) as client:
        hz = client.get("/healthz")
        assert hz.status_code == 200
        assert hz.json()["evidence_mode"] == "required"
        assert client.post("/v1/evidence/plans", json={}).status_code == 401
        assert app.state.evidence_service.export_root == export_dir
        # Viewer RBAC on mounted router -> 403 (no DDL at startup).
        viewer_token = _token(["viewer"])
        body = _plan(run_id=str(uuid.uuid4())).model_dump(mode="json")
        rv = client.post("/v1/evidence/plans", json=body, headers=_bearer(viewer_token))
        assert rv.status_code == 403


def test_evidence_mode_config_errors_raise_config_validation_error(
    tmp_path: Path,
    api_main_mod: Any,
) -> None:
    with pytest.raises(ConfigValidationError):
        api_main_mod.create_app_from_env(
            _env(tmp_path, {"QAAS_EVIDENCE_MODE": "bogus"})
        )
    with pytest.raises(ConfigValidationError):
        api_main_mod.create_app_from_env(
            _env(tmp_path, {"QAAS_EVIDENCE_MODE": "required"})
        )
    with pytest.raises(ConfigValidationError):
        load_runtime_settings(_env(tmp_path, {"QAAS_EVIDENCE_MODE": "enabled"}))


class _FakeTemporalClient:
    def __init__(self) -> None:
        self.connected = True


class _RecordingWorker:
    instances: ClassVar[list[_RecordingWorker]] = []

    def __init__(self, client: Any, **kwargs: Any) -> None:
        self.client = client
        self.kwargs = kwargs
        self.run_started = asyncio.Event()
        self.shutdown_calls = 0
        self._shutdown = asyncio.Event()
        _RecordingWorker.instances.append(self)

    async def run(self) -> None:
        self.run_started.set()
        await self._shutdown.wait()

    async def shutdown(self) -> None:
        self.shutdown_calls += 1
        self._shutdown.set()


async def test_worker_required_evidence_wiring_and_fail_closed_before_connect(
    tmp_path: Path,
) -> None:
    _RecordingWorker.instances.clear()
    env = _env(
        tmp_path,
        {
            "QAAS_EVIDENCE_MODE": "required",
            "TEMPORAL_TASK_QUEUE": "qaas-deterministic",
            "BROKER_BASE_URL": "https://broker.internal:8443",
            "BROKER_SERVICE_TOKEN": BROKER_TOKEN,
            **_s3_env(),
        },
    )
    runtime = await worker_module.build_worker_runtime(
        env,
        client=_FakeTemporalClient(),
        worker_factory=_RecordingWorker,
    )
    assert runtime.evidence_runtime is not None
    assert runtime.service.evidence_recorder is not None
    assert runtime.service.activities._deps.evidence_recorder is (
        runtime.service.evidence_recorder
    )
    assert isinstance(runtime.service.evidence_service.blobs, S3BlobStore)
    registered = {
        temporal_activity._Definition.from_callable(fn).name
        for fn in _RecordingWorker.instances[-1].kwargs["activities"]
    }
    assert len(registered) == 13
    assert "orchestration.execute_shard" in registered
    assert "orchestration.finalize_run" in registered
    await runtime.engine.dispose()
    if runtime.service.provider is not None:
        aclose = getattr(runtime.service.provider, "aclose", None)
        if callable(aclose):
            await aclose()
    if runtime.evidence_runtime is not None:
        await runtime.evidence_runtime.aclose()

    # run_worker shutdown disposes cleanly.
    _RecordingWorker.instances.clear()
    stop = asyncio.Event()
    stop.set()
    await asyncio.wait_for(
        worker_module.run_worker(
            env,
            client=_FakeTemporalClient(),
            stop_event=stop,
            install_signal_handlers=False,
            worker_factory=_RecordingWorker,
        ),
        timeout=10,
    )
    assert _RecordingWorker.instances[-1].shutdown_calls >= 1

    # Missing S3 in required mode refuses before Temporal connect.
    bad_env = _env(
        tmp_path,
        {"QAAS_EVIDENCE_MODE": "required", "BROKER_BASE_URL": "http://b:1"},
    )
    calls: list[Any] = []

    async def _spy_connect(**kwargs: Any) -> Any:
        calls.append(kwargs)
        raise AssertionError("must not connect Temporal on invalid evidence config")

    with pytest.raises(ConfigValidationError):
        await worker_module.build_worker_runtime(
            bad_env, temporal_client_factory=_spy_connect
        )
    assert calls == []

    # Bogus mode refuses before Temporal connect.
    bad_mode = _env(tmp_path, {"QAAS_EVIDENCE_MODE": "requiredish"})
    with pytest.raises(ConfigValidationError):
        await worker_module.build_worker_runtime(
            bad_mode, temporal_client_factory=_spy_connect
        )
    assert calls == []


def test_n7_create_app_from_env_preserves_caller_owned_evidence_runtime(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    api_main_mod: Any,
) -> None:
    from qaas.api.config import build_orchestration_service
    from qaas.orchestration.evidence_bridge import EvidenceRuntime

    db_path = tmp_path / "qaas_app.sqlite"
    run_db_migrations(database_url=f"sqlite:///{db_path}")
    env = _env(
        tmp_path,
        {
            "QAAS_EVIDENCE_MODE": "required",
            **_s3_env(),
            "BROKER_BASE_URL": "https://broker.internal:8443",
            "BROKER_SERVICE_TOKEN": BROKER_TOKEN,
        },
    )
    settings = load_runtime_settings(env)
    caller_orch = build_orchestration_service(
        settings,
        env=env,
        workflow_starter=LocalWorkflowStarter(),
    )
    caller_rt = caller_orch.evidence_runtime
    assert isinstance(caller_rt, EvidenceRuntime)
    assert caller_rt._owned_provider is None
    close_calls = 0
    real_aclose = caller_rt.aclose

    async def _spy_aclose() -> None:
        nonlocal close_calls
        close_calls += 1
        await real_aclose()

    monkeypatch.setattr(caller_rt, "aclose", _spy_aclose)
    app = api_main_mod.create_app_from_env(
        env,
        service=caller_orch,
        authenticator=_hmac_auth(),
        workflow_starter=LocalWorkflowStarter(),
    )
    with TestClient(app) as client:
        assert client.get("/healthz").status_code == 200
    assert close_calls == 0
    asyncio.run(caller_rt.aclose())
    assert close_calls == 1


async def test_n7_worker_shares_broker_provider_with_evidence_recorder(
    tmp_path: Path,
) -> None:
    from qaas.orchestration.broker_provider import HttpBrokerEffectProvider

    _RecordingWorker.instances.clear()
    env = _env(
        tmp_path,
        {
            "QAAS_EVIDENCE_MODE": "required",
            "BROKER_BASE_URL": "https://broker.internal:8443",
            "BROKER_SERVICE_TOKEN": BROKER_TOKEN,
            **_s3_env(),
        },
    )
    runtime = await worker_module.build_worker_runtime(
        env,
        client=_FakeTemporalClient(),
        worker_factory=_RecordingWorker,
    )
    try:
        assert isinstance(runtime.service.provider, HttpBrokerEffectProvider)
        assert runtime.evidence_runtime is not None
        assert runtime.evidence_runtime._owned_provider is None
        assert runtime.service.evidence_recorder is not None
        assert runtime.service.evidence_recorder._broker is runtime.service.provider
    finally:
        if runtime.evidence_runtime is not None:
            await runtime.evidence_runtime.aclose()
        if runtime.dispose_engine:
            await runtime.engine.dispose()
        aclose = getattr(runtime.service.provider, "aclose", None)
        if callable(aclose):
            await aclose()
