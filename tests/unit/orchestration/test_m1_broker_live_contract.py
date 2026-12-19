"""M1 broker bridge contract tests (offline MockTransport only, no AT marks)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import uuid
from pathlib import Path
from typing import Any

import httpx
import pytest

from qaas.api.config import load_broker_provider_config, load_runtime_settings
from qaas.contracts.adapter_spi import IdempotencyIdentity
from qaas.contracts.canonical import run_spec_sha256
from qaas.contracts.common import ErrorClass
from qaas.contracts.models import RunSpec
from qaas.deployment.errors import PlaintextSecretError
from qaas.orchestration.broker_provider import (
    BrokerProviderConfig,
    BrokerProviderError,
    HttpBrokerEffectProvider,
)
from qaas.orchestration.errors import ProfileResolutionError
from qaas.orchestration.ports import EffectOutcome, failed_outcome
from qaas.orchestration.sharding import shard_identity_parts

from ._m1_evidence_fake import (
    SYNTHETIC_BROKER_TOKEN,
    SyntheticStagedBroker,
    make_spec_with_profile,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
PROFILE_DIGEST = "sha256:" + "7" * 64
PROFILE_IMAGE = "ghcr.io/synthetic/qe-unit-runner@sha256:" + "e" * 64


def _instance_fixture() -> dict[str, Any]:
    return json.loads(
        (REPO_ROOT / "tests/fixtures/contracts/valid/instance-config.json").read_text(
            encoding="utf-8"
        )
    )


def _run_fixture() -> dict[str, Any]:
    return json.loads(
        (REPO_ROOT / "tests/fixtures/contracts/valid/run-spec.json").read_text(
            encoding="utf-8"
        )
    )


def _base_env(tmp_path: Path) -> dict[str, str]:
    return {
        "QAAS_ENV": "test",
        "QAAS_INSTANCE_ID": _instance_fixture()["instance_id"],
        "QAAS_INSTANCE_CONFIG_JSON": json.dumps(_instance_fixture()),
        "QAAS_DATABASE_URL": f"sqlite+aiosqlite:///{tmp_path / 'app.sqlite'}",
        "QAAS_INVENTORY_HMAC_KEY": "ab" * 32,
        "BROKER_SERVICE_TOKEN": SYNTHETIC_BROKER_TOKEN,
    }


def _make_broker(
    *,
    required_evidence: list[str] | None = None,
    profile_digest: str = PROFILE_DIGEST,
) -> SyntheticStagedBroker:
    return SyntheticStagedBroker(
        _instance_fixture()["instance_id"],
        profile_digest=profile_digest,
        profile_image=PROFILE_IMAGE,
        required_evidence=required_evidence,
    )


def _provider(
    broker: SyntheticStagedBroker,
    *,
    instance_id: str | None = None,
    shard_parameters: dict[str, Any] | None = None,
    execution_timeout_seconds: float = 5.0,
    teardown_confirm_timeout_seconds: float = 0.2,
) -> HttpBrokerEffectProvider:
    iid = instance_id or broker.instance_id
    client = httpx.AsyncClient(transport=broker.transport())
    return HttpBrokerEffectProvider(
        BrokerProviderConfig(
            base_url="http://broker.internal:8080",
            instance_id=iid,
            poll_interval_seconds=0.005,
            execution_timeout_seconds=execution_timeout_seconds,
            teardown_confirm_timeout_seconds=teardown_confirm_timeout_seconds,
        ),
        client=client,
        env={"BROKER_SERVICE_TOKEN": SYNTHETIC_BROKER_TOKEN},
        shard_parameters=shard_parameters,
    )


def _shard_identity(
    spec: dict[str, Any], ordinal: int, total: int, profile_digest: str = PROFILE_DIGEST
) -> IdempotencyIdentity:
    model = RunSpec.model_validate(spec)
    skey, idem, sid = shard_identity_parts(
        model,
        attempt=1,
        ordinal=ordinal,
        total=total,
        resolved_profile_digest=profile_digest,
    )
    assert skey.startswith("sha256:")
    return IdempotencyIdentity(
        instance_id=model.instance_id,
        run_id=model.run_id,
        attempt=1,
        shard_id=sid,
        idempotency_key=idem,
        request_sha256=run_spec_sha256(model),
    )


def test_broker_base_url_precedence_and_plaintext_rejection(tmp_path: Path) -> None:
    settings = load_runtime_settings(_base_env(tmp_path))

    env1 = {
        **_base_env(tmp_path),
        "BROKER_BASE_URL": "  https://broker-primary.internal:8443/  ",
        "QAAS_BROKER_URL": "https://broker-secondary.internal",
        "SANDBOX_BROKER_URL": "https://broker-tertiary.internal",
    }
    cfg = load_broker_provider_config(settings, env1)
    assert cfg is not None
    assert cfg.base_url == "https://broker-primary.internal:8443"
    assert cfg.token_ref == "env-ref://BROKER_SERVICE_TOKEN"

    env2 = {
        **_base_env(tmp_path),
        "BROKER_BASE_URL": "   ",
        "QAAS_BROKER_URL": " https://qaas-broker.internal ",
        "SANDBOX_BROKER_URL": "https://sandbox-broker.internal",
    }
    cfg2 = load_broker_provider_config(settings, env2)
    assert cfg2 is not None and cfg2.base_url == "https://qaas-broker.internal"

    env3 = {
        **_base_env(tmp_path),
        "SANDBOX_BROKER_URL": "  https://sandbox-only.internal:9000  ",
    }
    cfg3 = load_broker_provider_config(settings, env3)
    assert cfg3 is not None and cfg3.base_url == "https://sandbox-only.internal:9000"

    assert load_broker_provider_config(settings, _base_env(tmp_path)) is None

    for bad_key in ("BROKER_TOKEN", "QAAS_BROKER_TOKEN"):
        with pytest.raises(PlaintextSecretError):
            load_broker_provider_config(
                settings,
                {
                    **_base_env(tmp_path),
                    "BROKER_BASE_URL": "https://broker.internal",
                    bad_key: "plaintext-token-value-123456",
                },
            )


def test_failed_outcome_retains_result_with_type_invariants() -> None:
    outcome = failed_outcome(
        ErrorClass.PRODUCT_FAILURE,
        "assertion_failed",
        "expected 200 got 500",
        handle="exec_123",
        result={"railway_sandbox_id": "sbx-real-1", "exit_code": 1},
    )
    assert outcome.state == "failed"
    assert outcome.provider_handle == "exec_123"
    assert outcome.result == {
        "railway_sandbox_id": "sbx-real-1",
        "exit_code": 1,
    }
    assert outcome.error is not None
    assert outcome.error.outcome_unknown is False
    assert outcome.error.error_class == ErrorClass.PRODUCT_FAILURE

    default_outcome = failed_outcome(
        ErrorClass.TEST_FAILURE, "syntax_error", "compile failed"
    )
    assert default_outcome.result == {}


async def test_per_runspec_bounded_parameters_and_spi_fallback() -> None:
    broker = _make_broker()
    provider = _provider(broker)
    base = _run_fixture()

    spec_a = make_spec_with_profile(
        base, PROFILE_DIGEST, run_id=str(uuid.uuid4()), shard_limit=3
    )
    run_spec_a = RunSpec.model_validate(spec_a)
    run_spec_a.__dict__["parameters"] = {
        "target_url": "https://app.internal.example",
        "workers": 2,
        "headed": False,
        "ratio": 0.5,
    }
    run_spec_a.__dict__["shard_parameters"] = {
        1: {"workers": 3},
        2: {"workers": 4},
    }
    use_rest_a, shards_body_a = provider._resolve_shard_parameters(run_spec_a, 3)
    assert use_rest_a is True
    assert [s["ordinal"] for s in shards_body_a] == [1, 2, 3]
    assert all(s["total"] == 3 for s in shards_body_a)
    assert set(shards_body_a[0]) == {"ordinal", "total", "parameters"}
    p0 = shards_body_a[0]["parameters"]
    assert p0["target_url"] == "https://app.internal.example"
    assert p0["workers"] == 3
    assert p0["headed"] is False
    assert p0["ratio"] == 0.5
    assert shards_body_a[1]["parameters"]["workers"] == 4
    assert shards_body_a[2]["parameters"]["workers"] == 2
    assert shards_body_a[2]["parameters"] is not shards_body_a[0]["parameters"]

    # Invalid values/keys and >64-key maps are rejected non-retryably (never
    # silently dropped into a default SPI run).
    for bad_params in (
        {"bad_list": ["x", "y"]},
        {"bad_dict": {"nested": 1}},
        {"bad_none": None},
        {"bad key!": "x"},
        {"bad_float": float("nan")},
        {"bad_inf": float("inf")},
        {"too_long": "x" * 2000},
        {"bigint": 2**60},
        {f"p_{i:03d}": i for i in range(65)},
    ):
        bad_spec = RunSpec.model_validate(spec_a)
        bad_spec.__dict__["parameters"] = bad_params
        with pytest.raises(ValueError, match="parameter"):
            provider._resolve_shard_parameters(bad_spec, 3)
        rejected = await provider.provision_sandbox(
            identity=_shard_identity(spec_a, 1, 3),
            run_spec=bad_spec,
            shard_id="",
        )
        assert rejected.state == "failed"
        assert rejected.error is not None
        assert rejected.error.error_class == ErrorClass.MALFORMED_RESPONSE
        assert rejected.error.code == "invalid_shard_parameters"
        assert rejected.error.retryable is False
    bad_provider = _provider(
        broker, shard_parameters={"unit-python": {"suite_path": None}}
    )
    rejected_cfg = await bad_provider.provision_sandbox(
        identity=_shard_identity(spec_a, 1, 3),
        run_spec=spec_a,
        shard_id="",
    )
    assert rejected_cfg.state == "failed"
    assert rejected_cfg.error is not None
    assert rejected_cfg.error.code == "invalid_shard_parameters"
    assert rejected_cfg.error.retryable is False
    await bad_provider.aclose()
    assert broker.start_bodies == []

    # End-to-end REST dispatch via _ensure_execution for two distinct RunSpecs.
    r_a = await provider._ensure_execution(
        identity=_shard_identity(spec_a, 1, 3), spec=run_spec_a
    )
    assert r_a.provider_handle is not None
    spec_b = make_spec_with_profile(
        base, PROFILE_DIGEST, run_id=str(uuid.uuid4()), shard_limit=1
    )
    run_spec_b = RunSpec.model_validate(spec_b)
    run_spec_b.__dict__["parameters"] = {"workers": 7}
    r_b = await provider._ensure_execution(
        identity=_shard_identity(spec_b, 1, 1), spec=run_spec_b
    )
    assert r_b.provider_handle is not None

    rest_calls = [b for path, b in broker.start_bodies if path == "/v1/executions"]
    assert len(rest_calls) == 2
    assert (
        rest_calls[0]["shards"][0]["parameters"]["target_url"]
        == "https://app.internal.example"
    )
    b_params = rest_calls[1]["shards"][0]["parameters"]
    assert b_params == {"workers": 7}
    assert rest_calls[0]["shards"][0]["parameters"]["target_url"] != b_params.get(
        "target_url"
    )

    # Empty parameters falls back to SPI /execution/start.
    spec_c = make_spec_with_profile(
        base, PROFILE_DIGEST, run_id=str(uuid.uuid4()), shard_limit=1
    )
    out_c = await provider.provision_sandbox(
        identity=_shard_identity(spec_c, 1, 1),
        run_spec=spec_c,
        shard_id="",
    )
    assert out_c.state == "succeeded", out_c.error
    spi_paths = [path for path, _ in broker.start_bodies]
    assert spi_paths == [
        "/v1/executions",
        "/v1/executions",
        "/execution/start",
    ]
    replay = await provider.provision_sandbox(
        identity=_shard_identity(spec_c, 1, 1),
        run_spec=spec_c,
        shard_id="",
    )
    assert replay.state == "succeeded"
    assert replay.provider_handle == out_c.provider_handle
    assert len(broker.executions) == 3
    assert len(broker.start_bodies) == 4  # replay POST deduped by broker idempotency
    await provider.aclose()


async def test_concurrent_provision_singleflight_with_parameters() -> None:
    broker = _make_broker()
    provider = _provider(
        broker,
        shard_parameters={"unit-python": {1: {"suite_path": "tests/a"}}},
    )
    spec = make_spec_with_profile(
        _run_fixture(), PROFILE_DIGEST, run_id=str(uuid.uuid4()), shard_limit=2
    )
    i1 = _shard_identity(spec, 1, 2)
    i2 = _shard_identity(spec, 2, 2)
    r1, r2 = await asyncio.gather(
        provider.provision_sandbox(
            identity=i1, run_spec=spec, shard_id=i1.shard_id or ""
        ),
        provider.provision_sandbox(
            identity=i2, run_spec=spec, shard_id=i2.shard_id or ""
        ),
    )
    assert r1.state == r2.state == "succeeded"
    assert r1.provider_handle == r2.provider_handle
    assert len(broker.executions) == 1
    assert {path for path, _ in broker.start_bodies} == {"/v1/executions"}
    await provider.aclose()


async def test_execute_tests_rich_results_on_pass_and_failure_paths() -> None:
    broker = _make_broker()
    provider = _provider(broker)
    spec = make_spec_with_profile(
        _run_fixture(), PROFILE_DIGEST, run_id=str(uuid.uuid4()), shard_limit=2
    )
    s1 = _shard_identity(spec, 1, 2)
    prov = await provider.provision_sandbox(
        identity=s1, run_spec=spec, shard_id=s1.shard_id or ""
    )
    assert prov.state == "succeeded"
    exec_id = str(prov.provider_handle)
    assert prov.result["sandbox_vm_id"] == exec_id

    broker.add_artifact(
        exec_id,
        1,
        kind="junit_xml",
        name="junit.xml",
        content=b"<testsuite/>",
        media_type="application/xml",
    )
    broker.set_shard_result(
        exec_id,
        1,
        outcome="passed",
        classification=None,
        exit_code=0,
        sandbox_id="sbx-railway-real-001",
    )
    ok = await provider.execute_tests(
        identity=s1.model_copy(
            update={"idempotency_key": f"{s1.idempotency_key}:test"}
        ),
        sandbox_vm_id=exec_id,
        shard_id=s1.shard_id or "",
    )
    assert ok.state == "succeeded", ok.error
    assert ok.result["classification"] == "passed"
    assert ok.result["railway_sandbox_id"] == "sbx-railway-real-001"
    assert ok.result["exit_code"] == 0
    assert ok.result["egress_denials"] == 0
    assert ok.result["shard_key"].startswith("sha256:")
    assert ok.result["shard_id"] == s1.shard_id
    assert ok.result["provenance"]["destroyed"] is True
    assert ok.result["provenance"]["runner_uid"] == 10001
    art0 = ok.result["artifacts"][0]
    for field in (
        "download_path",
        "staged_sha256",
        "staged_size_bytes",
        "sha256",
        "size_bytes",
        "media_type",
        "evidence_kind",
        "name",
        "truncated",
    ):
        assert field in art0

    # Failure path keeps structured result alongside classified AdapterError.
    broker.add_artifact(
        exec_id,
        2,
        kind="junit_xml",
        name="junit.xml",
        content=b"<testsuite failures='1'/>",
        media_type="application/xml",
    )
    broker.set_shard_result(
        exec_id,
        2,
        outcome="failed",
        classification="product_failure",
        exit_code=42,
        sandbox_id="sbx-railway-real-002",
        missing_evidence=[],
    )
    s2 = _shard_identity(spec, 2, 2)
    failed = await provider.execute_tests(
        identity=s2.model_copy(
            update={"idempotency_key": f"{s2.idempotency_key}:test"}
        ),
        sandbox_vm_id=exec_id,
        shard_id=s2.shard_id or "",
    )
    assert failed.state == "failed"
    assert failed.error is not None
    assert failed.error.error_class == ErrorClass.PRODUCT_FAILURE
    assert failed.error.outcome_unknown is False
    assert failed.result["railway_sandbox_id"] == "sbx-railway-real-002"
    assert failed.result["exit_code"] == 42
    assert failed.result["classification"] == "failed"
    assert failed.result["outcome"] == "failed"
    assert failed.result["artifacts"][0]["name"] == "junit.xml"
    assert failed.result["provenance"]["runner_uid"] == 10001
    await provider.aclose()


async def test_fetch_staged_artifact_verifies_and_never_leaks_token() -> None:
    broker = _make_broker()
    provider = _provider(broker)
    payload = b"synthetic staged junit bytes\x00\x01"
    digest = f"sha256:{hashlib.sha256(payload).hexdigest()}"
    bare = digest.removeprefix("sha256:")
    exec_id = f"exec_{uuid.uuid4()}"
    broker.staged_blobs[(exec_id, bare)] = payload
    path = f"/v1/executions/{exec_id}/artifacts/{bare}"

    data = await provider.fetch_staged_artifact(
        path, expected_size_bytes=len(payload), staged_sha256=digest
    )
    assert data == payload
    # Bare hex digest normalization works too.
    data2 = await provider.fetch_staged_artifact(
        path, expected_size_bytes=len(payload), staged_sha256=bare
    )
    assert data2 == payload
    req = broker.download_requests[-1]
    assert req.headers["authorization"] == f"Bearer {SYNTHETIC_BROKER_TOKEN}"
    assert SYNTHETIC_BROKER_TOKEN not in str(req.url)

    before_bad = len(broker.requests)
    for bad_path in (
        "https://evil.example/v1/executions/x/artifacts/" + bare,
        "//evil.example/v1/executions/x/artifacts/" + bare,
        f"/v1/executions/../x/artifacts/{bare}",
        f"/v1/executions/{exec_id}/artifacts/not-hex",
        "/etc/passwd",
    ):
        with pytest.raises(BrokerProviderError):
            await provider.fetch_staged_artifact(
                bad_path, expected_size_bytes=len(payload), staged_sha256=digest
            )
    assert len(broker.requests) == before_bad

    # Redirect refused and never followed (even to another path on broker).
    before_redirect_downloads = len(broker.download_requests)
    broker.download_overrides[bare] = httpx.Response(
        302, headers={"Location": f"http://broker.internal:8080{path}"}
    )
    with pytest.raises(BrokerProviderError) as redirect_exc:
        await provider.fetch_staged_artifact(
            path, expected_size_bytes=len(payload), staged_sha256=digest
        )
    assert redirect_exc.value.code == "artifact_redirect_forbidden"
    assert redirect_exc.value.retryable is False
    assert len(broker.download_requests) == before_redirect_downloads + 1
    del broker.download_overrides[bare]

    # Wrong Content-Length rejected immediately.
    broker.download_overrides[bare] = httpx.Response(
        200,
        content=payload,
        headers={"Content-Length": str(len(payload) + 5)},
    )
    with pytest.raises(BrokerProviderError) as cl_exc:
        await provider.fetch_staged_artifact(
            path, expected_size_bytes=len(payload), staged_sha256=digest
        )
    assert cl_exc.value.code == "artifact_size_mismatch"
    del broker.download_overrides[bare]

    # Overrun when Content-Length omitted (mock stream without content-length).
    class _ChunkStream(httpx.AsyncByteStream):
        async def __aiter__(self) -> Any:
            yield b"x" * 10
            yield b"y" * 10

        async def aclose(self) -> None:
            return None

    broker.download_overrides[bare] = httpx.Response(
        200, stream=_ChunkStream(), headers={"Content-Type": "application/octet-stream"}
    )
    with pytest.raises(BrokerProviderError) as over_exc:
        await provider.fetch_staged_artifact(
            path, expected_size_bytes=5, staged_sha256=digest
        )
    assert over_exc.value.code in ("artifact_size_overrun", "artifact_size_mismatch")
    assert SYNTHETIC_BROKER_TOKEN not in str(over_exc.value)

    # Digest mismatch on exact byte count rejected.
    wrong = b"z" * len(payload)
    broker.staged_blobs[(exec_id, bare)] = wrong
    broker.download_overrides.pop(bare, None)
    with pytest.raises(BrokerProviderError) as dig_exc:
        await provider.fetch_staged_artifact(
            path, expected_size_bytes=len(payload), staged_sha256=digest
        )
    assert dig_exc.value.code == "artifact_digest_mismatch"
    assert dig_exc.value.retryable is False

    # HTTP 500 retryable error classification; token never in error text.
    broker.download_overrides[bare] = httpx.Response(500, json={"error": "boom"})
    with pytest.raises(BrokerProviderError) as http_exc:
        await provider.fetch_staged_artifact(
            path, expected_size_bytes=len(payload), staged_sha256=digest
        )
    assert http_exc.value.retryable is True
    assert SYNTHETIC_BROKER_TOKEN not in str(http_exc.value)
    await provider.aclose()


async def test_get_execution_record_and_profile_metadata_checks() -> None:
    broker = _make_broker(required_evidence=["junit_xml", "result_json"])
    provider = _provider(broker)
    spec = make_spec_with_profile(
        _run_fixture(), PROFILE_DIGEST, run_id=str(uuid.uuid4()), shard_limit=1
    )
    meta = await provider.resolve_profile_metadata(RunSpec.model_validate(spec))
    assert meta["digest"] == PROFILE_DIGEST
    assert meta["required_evidence"] == ["junit_xml", "result_json"]
    assert await provider.resolve_profile_digest(RunSpec.model_validate(spec)) == (
        PROFILE_DIGEST
    )

    s1 = _shard_identity(spec, 1, 1)
    prov = await provider.provision_sandbox(
        identity=s1, run_spec=spec, shard_id=s1.shard_id or ""
    )
    exec_id = str(prov.provider_handle)
    rec = await provider.get_execution_record(
        exec_id, expected_run_id=spec["run_id"], expected_attempt=1
    )
    assert rec["execution_id"] == exec_id
    assert rec["run_id"] == spec["run_id"]
    assert isinstance(rec["shards"], list) and rec["shards"][0]["shard_key"]

    with pytest.raises(BrokerProviderError) as mismatch_exc:
        await provider.get_execution_record(
            exec_id, expected_run_id=str(uuid.uuid4()), expected_attempt=1
        )
    assert mismatch_exc.value.code == "broker_identity_mismatch"

    # Tamper instance_id on broker response -> cross-instance refused.
    saved_instance = broker.executions[exec_id]["instance_id"]
    broker.executions[exec_id]["instance_id"] = str(uuid.uuid4())
    with pytest.raises(BrokerProviderError) as cross_exc:
        await provider.get_execution_record(exec_id)
    assert cross_exc.value.code == "cross_instance_access_denied"
    assert cross_exc.value.retryable is False
    broker.executions[exec_id]["instance_id"] = saved_instance

    # Profile digest mismatch when execution_profile.sha256 pinned differently.
    other_spec = RunSpec.model_validate(spec)
    pinned_other = other_spec.model_copy(
        update={
            "execution_profile": other_spec.execution_profile.model_copy(
                update={"sha256": "sha256:" + "8" * 64}
            )
        }
    )
    with pytest.raises(ProfileResolutionError) as prof_exc:
        await provider.resolve_profile_metadata(pinned_other)
    assert prof_exc.value.code == "profile_digest_mismatch"
    assert prof_exc.value.retryable is False
    await provider.aclose()


async def test_finalize_artifacts_bridge_structured_and_active_reconcile() -> None:
    broker = _make_broker()
    provider = _provider(broker, teardown_confirm_timeout_seconds=0.15)
    spec = make_spec_with_profile(
        _run_fixture(), PROFILE_DIGEST, run_id=str(uuid.uuid4()), shard_limit=2
    )
    s1 = _shard_identity(spec, 1, 2)
    prov = await provider.provision_sandbox(
        identity=s1, run_spec=spec, shard_id=s1.shard_id or ""
    )
    exec_id = str(prov.provider_handle)
    broker.add_artifact(
        exec_id,
        1,
        kind="junit_xml",
        name="junit.xml",
        content=b"<testsuite/>",
        media_type="application/xml",
    )
    broker.set_shard_result(
        exec_id, 1, outcome="passed", exit_code=0, sandbox_id="sbx-vm-real-1"
    )
    # Shard 2 stuck running; cancel_completes False means it ignores cancellation.
    broker.set_shard_result(
        exec_id, 2, outcome="queued", exit_code=None, sandbox_id="sbx-vm-real-2"
    )
    broker.cancel_completes = False
    broker.executions[exec_id]["shards"][1]["state"] = "running"
    broker.executions[exec_id]["shards"][1]["attempts"][-1]["state"] = "running"
    broker.executions[exec_id]["state"] = "running"

    fin_identity = IdempotencyIdentity(
        instance_id=spec["instance_id"],
        run_id=spec["run_id"],
        attempt=1,
        idempotency_key=f"{spec['idempotency_key']}:finalize:1",
        request_sha256=run_spec_sha256(spec),
    )
    stuck = await provider.finalize_artifacts(
        identity=fin_identity, shards=[{"shard_id": s1.shard_id}]
    )
    assert stuck.state == "failed", stuck
    assert stuck.error is not None
    assert stuck.error.retryable is True
    assert stuck.error.error_class == ErrorClass.INFRASTRUCTURE_FAILURE
    assert broker.cancel_calls, "active straggler cancel was requested"
    assert stuck.result["complete"] is False

    # Now shard 2 finishes failed -> finalize succeeds with honest non-pass details.
    broker.cancel_completes = True
    broker.add_artifact(
        exec_id,
        2,
        kind="stdout_log",
        name="stdout.log",
        content=b"boom\n",
        media_type="text/plain",
    )
    broker.set_shard_result(
        exec_id,
        2,
        outcome="failed",
        classification="product_failure",
        exit_code=3,
        sandbox_id="sbx-vm-real-2",
    )
    done = await provider.finalize_artifacts(
        identity=fin_identity, shards=[{"shard_id": s1.shard_id}]
    )
    assert done.state == "succeeded", done.error
    assert isinstance(done.provider_handle, str)
    uuid.UUID(done.provider_handle)
    assert "evidence_id" not in done.result
    assert done.result["complete"] is False
    shard_entries = done.result["shards"]
    assert len(shard_entries) == 2
    for entry in shard_entries:
        for key in (
            "shard_id",
            "shard_key",
            "railway_sandbox_id",
            "exit_code",
            "classification",
            "outcome",
            "artifacts",
            "egress_denials",
            "provenance",
            "complete",
            "missing_required",
        ):
            assert key in entry
    assert shard_entries[0]["railway_sandbox_id"] == "sbx-vm-real-1"
    assert shard_entries[1]["exit_code"] == 3
    assert shard_entries[1]["complete"] is False
    assert all("shard_id" in a and "shard_key" in a for a in done.result["artifacts"])
    assert {a["shard_key"] for a in done.result["artifacts"]} == {
        s["shard_key"] for s in shard_entries
    }
    await provider.aclose()


def test_effect_outcome_schema_accepts_structured_result() -> None:
    outcome = EffectOutcome(
        state="failed",
        provider_handle="exec_x",
        result={"railway_sandbox_id": "sbx-1", "shards": [{"shard_key": "k"}]},
        error=failed_outcome(ErrorClass.TEST_FAILURE, "t", "m").error,
    )
    assert outcome.result["railway_sandbox_id"] == "sbx-1"
