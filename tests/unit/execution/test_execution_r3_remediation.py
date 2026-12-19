"""Round-3 peer/QA remediation regressions for SPI and signed profiles."""

from __future__ import annotations

import asyncio
import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from spi_harness import BrokerApiError

from conftest import BROKER_DIR, wait_terminal
from qaas.contracts.canonical import canonical_json, verify_hmac_sha256_hex


@pytest.mark.at("AT-004-01")
@pytest.mark.at("AT-004-03")
async def test_spi_deadline_and_rest_identity_mismatches_fail_closed_pre_vm(
    broker_factory: Any, golden_run_spec: dict[str, Any]
) -> None:
    async with broker_factory() as (client, _):
        compiled = await client.compile(golden_run_spec)
        key = compiled["shards"][0]["shard_key"]
        expired = {
            "contract_version": "1.1.0",
            "identity": client.identity_for(golden_run_spec),
            "deadline": {
                "timeout_seconds": 1,
                "deadline_at": "2020-01-01T00:00:00Z",
            },
            "payload": {"run_spec": golden_run_spec, "shard_keys": [key]},
        }
        with pytest.raises(BrokerApiError) as expired_exc:
            await client.start(golden_run_spec, [key], raw_request=expired)
        assert expired_exc.value.code == "POLICY_REJECTED"

        bad_attempt = {
            "run_spec": golden_run_spec,
            "attempt": 1,
            "identity": client.identity_for(golden_run_spec, attempt=99),
            "shards": [{"ordinal": 1, "total": 1}],
        }
        with pytest.raises(BrokerApiError) as attempt_exc:
            await client.rest_post("/v1/executions", bad_attempt)
        assert attempt_exc.value.status_code == 422

        bad_key = {
            "run_spec": golden_run_spec,
            "attempt": 1,
            "identity": {
                "instance_id": golden_run_spec["instance_id"],
                "run_id": golden_run_spec["run_id"],
                "attempt": 1,
                "idempotency_key": "unrelated-idempotency-key-0001",
            },
            "shards": [{"ordinal": 1, "total": 1}],
        }
        with pytest.raises(BrokerApiError) as key_exc:
            await client.rest_post("/v1/executions", bad_key)
        assert key_exc.value.status_code in {409, 422}
        assert (await client.rest_get("/v1/metrics"))["sandboxes_created_total"] == 0


@pytest.mark.at("AT-004-01")
async def test_spi_provider_handle_with_mismatched_identity_rejected(
    broker_factory: Any, golden_run_spec: dict[str, Any]
) -> None:
    async with broker_factory() as (client, _):
        spec_a = copy.deepcopy(golden_run_spec)
        spec_b = copy.deepcopy(golden_run_spec)
        spec_b["run_id"] = "55555555-5555-4555-8555-5555555555b2"
        spec_b["idempotency_key"] = "run-b-identity-check-0001"
        run_a = await client.start(spec_a, ["1/1"])
        run_b = await client.start(spec_b, ["1/1"])
        await wait_terminal(
            client, client.identity_for(spec_a), run_a["provider_handle"]
        )
        await wait_terminal(
            client, client.identity_for(spec_b), run_b["provider_handle"]
        )

        identity_b = client.identity_for(spec_b)
        for op in ("status", "reconcile"):
            with pytest.raises(BrokerApiError) as exc_info:
                if op == "status":
                    await client.status(
                        identity_b, provider_handle=run_a["provider_handle"]
                    )
                else:
                    await client.reconcile(
                        identity_b, provider_handle=run_a["provider_handle"]
                    )
            assert exc_info.value.status_code in {403, 409}

        for path in ("/execution/shards", "/execution/logs"):
            with pytest.raises(BrokerApiError) as exc_info:
                await client.rest_post(
                    path,
                    {
                        "contract_version": "1.1.0",
                        "identity": identity_b,
                        "provider_handle": run_a["provider_handle"],
                    },
                )
            assert exc_info.value.status_code in {403, 409}


@pytest.mark.at("AT-004-01")
@pytest.mark.at("AT-004-02")
async def test_spi_sha256_shard_keys_accepted_without_execution_profile_sha256(
    broker_factory: Any, golden_run_spec: dict[str, Any]
) -> None:
    sparse = copy.deepcopy(golden_run_spec)
    sparse["execution_profile"].pop("sha256", None)
    async with broker_factory() as (client, _):
        compiled = await client.compile(sparse)
        key = compiled["shards"][0]["shard_key"]
        started = await client.start(sparse, [key])
        done = await wait_terminal(
            client, client.identity_for(sparse), started["provider_handle"]
        )
        assert done["state"] == "succeeded"


@pytest.mark.at("AT-004-05")
async def test_hard_restart_with_queued_never_provisioned_shard_allows_attempt_2(
    broker_factory: Any, golden_run_spec: dict[str, Any], tmp_path: Path
) -> None:
    state_dir = tmp_path / "restart-queued"
    spec = copy.deepcopy(golden_run_spec)
    spec["idempotency_key"] = "queued-restart-r3-0001"
    spec["resources"]["max_concurrent_shards"] = 2
    shards = [
        {"ordinal": 1, "total": 2, "parameters": {"suite_path": "tests/unit"}},
        {"ordinal": 2, "total": 2, "parameters": {"suite_path": "tests/unit"}},
    ]
    async with broker_factory(
        state_dir=state_dir,
        scenarios=[{"kind": "pass", "finishAfterMs": 1500}, {"kind": "pass"}],
        extra_env={
            "BROKER_MAX_CONCURRENCY": "1",
            "BROKER_MAX_INSTANCE_CONCURRENCY": "1",
            "BROKER_MAX_SOURCE_CONCURRENCY": "1",
        },
    ) as (client, _):
        compiled = await client.compile(spec, shards=shards)
        keys = [s["shard_key"] for s in compiled["shards"]]
        started = await client.start(spec, keys)
        handle = started["provider_handle"]
        proc = client.broker_process
        for _ in range(200):
            snap = await client.rest_get(f"/v1/executions/{handle}")
            states = [s["state"] for s in snap["execution"]["shards"]]
            if states == ["running", "queued"]:
                break
            await asyncio.sleep(0.01)
        assert states == ["running", "queued"]
        proc.kill()
        proc.wait(timeout=5)

    async with broker_factory(
        state_dir=state_dir,
        scenarios=[{"kind": "pass"}, {"kind": "pass"}],
    ) as (client, _):
        done = await wait_terminal(client, client.identity_for(spec), handle)
        assert done["state"] == "failed"
        restored = await client.shards(client.identity_for(spec))
        assert restored[1]["attempts"][0]["outcome"] == "infrastructure_failed"
        assert restored[1]["attempts"][0]["retryable"] is True

        retry = await client.start(spec, keys, attempt=2)
        retried = await wait_terminal(
            client, client.identity_for(spec, attempt=2), retry["provider_handle"]
        )
        assert retried["state"] == "succeeded"


@pytest.mark.at("AT-004-01")
@pytest.mark.at("AT-004-03")
@pytest.mark.at("AT-004-04")
def test_runtime_image_excludes_vectors_and_playwright_profile_emits_json() -> None:
    dockerfile = (BROKER_DIR / "Dockerfile").read_text(encoding="utf-8")
    runtime_stage = dockerfile.split(" AS runtime", maxsplit=1)[1]
    assert "COPY contracts/v1 contracts/v1" not in runtime_stage
    assert "*test-vectors*" in runtime_stage or "*vector*" in runtime_stage

    profile = json.loads(
        (BROKER_DIR / "test/fixtures/profiles/playwright.json").read_text(
            encoding="utf-8"
        )
    )
    template = profile["command_templates"][profile["command_template_id"]]
    assert any("json" in token for token in template["argv"])
    assert (
        template["env"]["PLAYWRIGHT_JSON_OUTPUT_NAME"]
        == "/qaas/out/playwright-results.json"
    )
    assert template["env"]["PLAYWRIGHT_BLOB_OUTPUT_DIR"] == "/qaas/out/blob-report"

    keyring = json.loads(
        (BROKER_DIR / "test/fixtures/signing-keys.synthetic.json").read_text(
            encoding="utf-8"
        )
    )
    key = next(
        k for k in keyring["keys"] if k["key_id"] == profile["signature"]["key_id"]
    )
    unsigned = {k: v for k, v in profile.items() if k != "signature"}
    canonical = canonical_json(unsigned)
    assert profile["signature"]["digest"] == (
        f"sha256:{hashlib.sha256(canonical.encode('utf-8')).hexdigest()}"
    )
    assert verify_hmac_sha256_hex(
        key["secret_hex"], canonical, profile["signature"]["value"]
    )
