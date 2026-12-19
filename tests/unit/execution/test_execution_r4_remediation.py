"""Round-4 non-AT regression tests for SPI reconcile, idempotency, and JUnit bounds."""

from __future__ import annotations

import asyncio
import copy
import json
from typing import Any

import pytest
from spi_harness import BrokerApiError

from conftest import wait_terminal


@pytest.mark.asyncio
async def test_r4_scoped_spi_and_rest_reconcile_preserve_sibling_live_vm(
    broker_factory: Any, golden_run_spec: dict[str, Any]
) -> None:
    scenarios = [
        {"kind": "pass", "finishAfterMs": 1500},
        {"kind": "pass", "finishAfterMs": 1500},
    ]
    async with broker_factory(scenarios=scenarios) as (client, _):
        spec_a = copy.deepcopy(golden_run_spec)
        spec_b = copy.deepcopy(golden_run_spec)
        spec_a["idempotency_key"] = "r4-scoped-a-0001"
        spec_b["idempotency_key"] = "r4-scoped-b-0001"
        spec_b["run_id"] = "77777777-7777-4777-8777-777777777777"

        compiled_a = await client.compile(spec_a)
        compiled_b = await client.compile(spec_b)
        start_a = await client.start(spec_a, [compiled_a["shards"][0]["shard_key"]])
        start_b = await client.start(spec_b, [compiled_b["shards"][0]["shard_key"]])
        handle_a = start_a["provider_handle"]
        handle_b = start_b["provider_handle"]
        id_a = client.identity_for(spec_a)
        id_b = client.identity_for(spec_b)

        try:
            for _ in range(200):
                snap_a = await client.rest_get(f"/v1/executions/{handle_a}")
                snap_b = await client.rest_get(f"/v1/executions/{handle_b}")
                states = (
                    snap_a["execution"]["shards"][0]["state"],
                    snap_b["execution"]["shards"][0]["state"],
                )
                if states == ("running", "running"):
                    break
                await asyncio.sleep(0.02)
            assert states == ("running", "running")

            b_sandbox_id = snap_b["execution"]["shards"][0]["attempts"][0]["sandbox_id"]
            assert isinstance(b_sandbox_id, str) and b_sandbox_id

            await client.reconcile(
                id_a, provider_handle=handle_a, reason="reconcile A only"
            )
            await client.rest_post(
                "/v1/reconcile",
                {"instance_id": client.instance_id, "execution_id": handle_a},
            )

            debug = await client.rest_get("/v1/debug/sandboxes")
            vm_b = next(vm for vm in debug["sandboxes"] if vm["id"] == b_sandbox_id)
            assert vm_b["destroyed"] is False
            snap_b_after = await client.rest_get(f"/v1/executions/{handle_b}")
            attempt_b = snap_b_after["execution"]["shards"][0]["attempts"][0]
            assert attempt_b["provenance"]["destroyed"] is False
        finally:
            await client.cancel(id_a, reason="test cleanup", term_grace_seconds=0)
            await client.cancel(id_b, reason="test cleanup", term_grace_seconds=0)
            await wait_terminal(client, id_a, handle_a)
            await wait_terminal(client, id_b, handle_b)


@pytest.mark.asyncio
async def test_r4_start_idempotency_conflict_on_shard_selection_change(
    broker_factory: Any, golden_run_spec: dict[str, Any]
) -> None:
    spec = copy.deepcopy(golden_run_spec)
    spec["idempotency_key"] = "r4-idem-shards-0001"
    spec["resources"]["max_concurrent_shards"] = 2
    async with broker_factory() as (client, _):
        first = await client.start(spec, ["1/2", "2/2"])
        assert first["provider_handle"]

        with pytest.raises(BrokerApiError) as exc_info:
            await client.start(spec, ["1/1"])
        assert exc_info.value.status_code == 409
        assert exc_info.value.code == "IDEMPOTENCY_CONFLICT"

        replay = await client.start(spec, ["1/2", "2/2"])
        assert replay["provider_handle"] == first["provider_handle"]

        await client.cancel(
            client.identity_for(spec), reason="test cleanup", term_grace_seconds=0
        )


@pytest.mark.asyncio
async def test_r4_large_junit_summary_preserved_over_http(
    broker_factory: Any, golden_run_spec: dict[str, Any]
) -> None:
    cases = "".join(
        f'<testcase classname="suite" name="case_{i}" time="0.001"/>'
        for i in range(1500)
    )
    suite_tag = (
        '<testsuite name="big" tests="1500" failures="0" errors="0" skipped="0">'
    )
    big_xml = (
        '<testsuites tests="1500" failures="0" errors="0" skipped="0">'
        f"{suite_tag}{cases}</testsuite>"
        "</testsuites>"
    )
    assert len(big_xml.encode("utf-8")) > 64 * 1024
    scenarios = [{"kind": "pass", "artifactFiles": {"junit.xml": big_xml}}]
    async with broker_factory(scenarios=scenarios) as (client, _):
        spec = copy.deepcopy(golden_run_spec)
        spec["idempotency_key"] = "r4-big-junit-0001"
        compiled = await client.compile(spec)
        started = await client.start(spec, [compiled["shards"][0]["shard_key"]])
        handle = started["provider_handle"]
        done = await wait_terminal(client, client.identity_for(spec), handle)
        assert done["state"] == "succeeded", json.dumps(done.get("error"))

        shards = await client.shards(client.identity_for(spec))
        attempt = shards[0]["attempts"][0]
        junit_artifact = next(
            a for a in attempt["artifacts"] if a["evidence_kind"] == "junit_xml"
        )
        summary = attempt.get("report_data", {}).get("junit_xml")
        assert isinstance(summary, dict), (
            f"missing junit_xml summary: {attempt.get('report_data')}"
        )
        assert summary.get("present") is True
        assert summary.get("size_bytes") == junit_artifact["size_bytes"]
        assert summary.get("sha256") == junit_artifact["sha256"]
        assert "<testcase" not in json.dumps(summary)
        assert len(json.dumps(attempt["report_data"]).encode("utf-8")) <= 256 * 1024

        report = await client.rest_get(f"/v1/executions/{handle}/report")
        assert report["shards_reported"] == 1
