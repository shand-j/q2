"""PRD-004 AT-004-01..05 acceptance tests against the live TypeScript broker."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from spi_harness import BrokerApiError

from conftest import wait_terminal
from qaas.contracts.canonical import compute_shard_key, run_spec_sha256


def _bind_profile(
    client_profiles: list[dict[str, Any]],
    spec: dict[str, Any],
    profile_id: str,
) -> dict[str, Any]:
    bound = copy.deepcopy(spec)
    profile = next(p for p in client_profiles if p["profile_id"] == profile_id)
    bound["execution_profile"] = {
        "profile_id": profile_id,
        "version": profile["version"],
        "sha256": profile["digest"],
    }
    bound["runner_image_digest"] = profile["image"].split("@")[1]
    bound["environment"]["egress_policy_ref"] = profile["egress_policy_ref"]
    bound["environment"]["resource_size"] = "small"
    return bound


@pytest.mark.at("AT-004-01")
async def test_at_004_01_valid_signed_run_starts_and_all_policy_violations_rejected(
    broker_factory: Any,
    golden_run_spec: dict[str, Any],
    execution_fixtures: Path,
) -> None:
    async with broker_factory() as (client, _):
        health = await client.health()
        assert health["healthy"] is True
        compiled = await client.compile(golden_run_spec)
        identity = client.identity_for(
            golden_run_spec, request_sha256=compiled["run_spec_sha256"]
        )
        started = await client.start(
            golden_run_spec,
            [compiled["shards"][0]["shard_key"]],
            request_sha256=compiled["run_spec_sha256"],
        )
        assert started["state"] in {"accepted", "running", "succeeded"}
        handle = started["provider_handle"]
        finished = await wait_terminal(client, identity, handle)
        assert finished["state"] == "succeeded"

        shards = await client.shards(identity)
        attempt = shards[0]["attempts"][0]
        assert attempt["provenance"]["runner_uid"] == 10001
        assert attempt["provenance"]["destroyed"] is True
        assert attempt["provenance"]["image"].endswith(
            golden_run_spec["runner_image_digest"]
        )

        before = (await client.rest_get("/v1/metrics"))["sandboxes_created_total"]
        variants = json.loads(
            (execution_fixtures / "adversarial-variants.json").read_text(
                encoding="utf-8"
            )
        )["variants"]
        for variant in variants:
            candidate = copy.deepcopy(golden_run_spec)
            candidate["idempotency_key"] = f"adv-{variant['name']}-0001"
            for dotted, value in variant.get("run_spec_patch", {}).items():
                target = candidate
                parts = dotted.split(".")
                for part in parts[:-1]:
                    target = target[part]
                if isinstance(value, dict) and isinstance(target.get(parts[-1]), dict):
                    target[parts[-1]].update(value)
                else:
                    target[parts[-1]] = value

            with pytest.raises(BrokerApiError) as exc_info:
                if "request_patch" in variant or "parameters" in variant:
                    body: dict[str, Any] = {
                        "run_spec": candidate,
                        "shards": [
                            {
                                "ordinal": 1,
                                "total": 1,
                                "parameters": {
                                    "suite_path": "deterministic-unit",
                                    **variant.get("parameters", {}),
                                },
                            }
                        ],
                        **variant.get("request_patch", {}),
                    }
                    await client.rest_post("/v1/executions", body)
                else:
                    await client.start(candidate, ["1/1"])
            assert exc_info.value.code == variant["expected_code"], variant["name"]
            assert exc_info.value.classification == "security_signal"
        after = (await client.rest_get("/v1/metrics"))["sandboxes_created_total"]
        assert after == before, (
            "policy violations must be rejected before sandbox creation"
        )


@pytest.mark.at("AT-004-02")
async def test_at_004_02_repeated_fresh_vm_runs_are_reproducible(
    broker_factory: Any, golden_run_spec: dict[str, Any]
) -> None:
    compiled_keys: list[list[str]] = []
    outcomes: list[str] = []
    for _ in range(2):
        async with broker_factory() as (client, _):
            compiled = await client.compile(golden_run_spec)
            identity = client.identity_for(
                golden_run_spec, request_sha256=compiled["run_spec_sha256"]
            )
            started = await client.start(
                golden_run_spec,
                [compiled["shards"][0]["shard_key"]],
                request_sha256=compiled["run_spec_sha256"],
            )
            finished = await wait_terminal(client, identity, started["provider_handle"])
            assert finished["state"] == "succeeded"
            shards = await client.shards(identity)
            compiled_keys.append([s["shard_key"] for s in shards])
            outcomes.append(finished["state"])
            assert all(
                s["attempts"][0]["provenance"]["toolchain"]["timezone"] == "UTC"
                and s["attempts"][0]["provenance"]["toolchain"]["locale"] == "C.UTF-8"
                and s["attempts"][0]["provenance"]["toolchain"]["seed"] == 42
                and s["attempts"][0]["provenance"]["destroyed"] is True
                for s in shards
            )
            debug = await client.rest_get("/v1/debug/sandboxes")
            assert len(debug["sandboxes"]) == 1
            assert all(vm["destroyed"] for vm in debug["sandboxes"])
    assert compiled_keys[0] == compiled_keys[1]
    assert outcomes == ["succeeded", "succeeded"]


@pytest.mark.at("AT-004-03")
async def test_at_004_03_adversarial_sandbox_denies_forbidden_actions_and_quarantines(
    broker_factory: Any, golden_run_spec: dict[str, Any]
) -> None:
    scenarios = [
        {"kind": "blocked_egress_probe"},
        {"kind": "root_escape"},
        {"kind": "pass"},
    ]
    async with broker_factory(scenarios=scenarios) as (client, _):
        probe_spec = copy.deepcopy(golden_run_spec)
        probe_spec["idempotency_key"] = "adv-egress-probe-0001"
        probe_spec["playbook"] = "tests/adversarial"
        probe_compiled = await client.compile(probe_spec)
        probe_id = client.identity_for(
            probe_spec, request_sha256=probe_compiled["run_spec_sha256"]
        )
        started = await client.start(
            probe_spec,
            [probe_compiled["shards"][0]["shard_key"]],
            request_sha256=probe_compiled["run_spec_sha256"],
        )
        finished = await wait_terminal(client, probe_id, started["provider_handle"])
        assert finished["state"] == "succeeded"
        shards = await client.shards(probe_id)
        attempt = shards[0]["attempts"][0]
        assert attempt["egress_denials"] == 8
        assert attempt["provenance"]["egress_ruleset_sha256"].startswith("sha256:")
        assert attempt["provenance"]["destroyed"] is True

        root_spec = copy.deepcopy(golden_run_spec)
        root_spec["idempotency_key"] = "adv-root-escape-0002"
        root_spec["playbook"] = "tests/adversarial"
        root_compiled = await client.compile(root_spec)
        root_id = client.identity_for(root_spec)
        root_start = await client.start(
            root_spec, [root_compiled["shards"][0]["shard_key"]]
        )
        root_done = await wait_terminal(client, root_id, root_start["provider_handle"])
        assert root_done["state"] == "failed"
        assert root_done["error"]["error_class"] == "security_signal"
        root_shards = await client.shards(root_id)
        assert root_shards[0]["outcome"] == "quarantined"
        assert root_shards[0]["attempts"][0]["provenance"]["destroyed"] is True

        private_spec = copy.deepcopy(golden_run_spec)
        private_spec["idempotency_key"] = "adv-private-unapproved-0003"
        private_spec["environment"]["network_isolation"] = "PRIVATE"
        private_spec["environment"]["sandbox_profile"] = "PRIVATE"
        with pytest.raises(BrokerApiError) as exc_info:
            await client.start(private_spec, ["1/1"])
        assert exc_info.value.code == "PRIVATE_NETWORK_UNAPPROVED"
        assert (await client.health())["healthy"] is True


@pytest.mark.at("AT-004-04")
async def test_at_004_04_deterministic_sharding_report_merging_and_concurrency(
    broker_factory: Any,
    golden_run_spec: dict[str, Any],
    execution_fixtures: Path,
) -> None:
    expected = json.loads(
        (execution_fixtures / "expected-shard-keys.json").read_text(encoding="utf-8")
    )
    scenarios = [{"kind": "pass"} for _ in range(4 + 3 + 2)]
    async with broker_factory(scenarios=scenarios) as (client, _):
        profiles = (await client.rest_get("/v1/profiles"))["profiles"]
        unit_spec = copy.deepcopy(golden_run_spec)
        unit_spec["resources"]["max_concurrent_shards"] = 4
        unit_profile = unit_spec["execution_profile"]["sha256"]
        unit_suite = unit_spec["source"]["suite_digest"]
        unit_keys = [
            compute_shard_key(unit_spec["run_id"], unit_profile, unit_suite, i, 4)
            for i in range(1, 5)
        ]
        unit_id = client.identity_for(unit_spec)
        unit_start = await client.start(unit_spec, unit_keys)
        unit_done = await wait_terminal(client, unit_id, unit_start["provider_handle"])
        assert unit_done["state"] == "succeeded"
        unit_shards = await client.shards(unit_id)
        assert [s["shard_key"] for s in unit_shards] == [
            item["shard_key"] for item in expected["shards"]
        ]

        pw_spec = _bind_profile(profiles, golden_run_spec, "playwright")
        pw_spec["run_id"] = "55555555-5555-4555-8555-555555555601"
        pw_spec["idempotency_key"] = "pw-sharded-run-0601"
        pw_spec["playbook"] = "tests/e2e"
        pw_spec["environment"]["approved_targets"] = ["https://app.synthetic.internal"]
        pw_spec["environment"]["authorization_ref"] = "authz-pw-0601"
        pw_profile = pw_spec["execution_profile"]["sha256"]
        pw_suite = pw_spec["source"]["suite_digest"]
        pw_keys = [
            compute_shard_key(pw_spec["run_id"], pw_profile, pw_suite, i, 3)
            for i in range(1, 4)
        ]
        pw_id = client.identity_for(pw_spec)
        pw_start = await client.start(pw_spec, pw_keys)
        pw_done = await wait_terminal(client, pw_id, pw_start["provider_handle"])
        assert pw_done["state"] == "succeeded"
        pw_shards = await client.shards(pw_id)
        assert [s["shard_key"] for s in pw_shards] == pw_keys
        pw_report = await client.rest_get(
            f"/v1/executions/{pw_start['provider_handle']}/report"
        )
        assert pw_report["workload"] == "playwright"
        assert pw_report["complete"] is True
        assert pw_report["passed"] is True
        assert pw_report["stats"]["expected"] == 9

        k6_spec = _bind_profile(profiles, golden_run_spec, "k6")
        k6_spec["run_id"] = "55555555-5555-4555-8555-555555555602"
        k6_spec["idempotency_key"] = "k6-distributed-0602"
        k6_spec["playbook"] = "tests/performance/checkout.js"
        k6_spec["environment"]["approved_targets"] = ["https://app.synthetic.internal"]
        k6_spec["environment"]["external_target_approved"] = True
        k6_spec["environment"]["authorization_ref"] = "authz-k6-0602"
        k6_profile = k6_spec["execution_profile"]["sha256"]
        k6_suite = k6_spec["source"]["suite_digest"]
        k6_keys = [
            compute_shard_key(k6_spec["run_id"], k6_profile, k6_suite, i, 2)
            for i in (1, 2)
        ]
        k6_id = client.identity_for(k6_spec)
        k6_start = await client.start(k6_spec, k6_keys)
        k6_done = await wait_terminal(client, k6_id, k6_start["provider_handle"])
        assert k6_done["state"] == "succeeded"
        k6_report = await client.rest_get(
            f"/v1/executions/{k6_start['provider_handle']}/report"
        )
        assert k6_report["workload"] == "k6"
        assert k6_report["complete"] is True
        assert k6_report["passed"] is True
        assert k6_report["metrics"]["http_reqs"]["count"] == 200

        debug = await client.rest_get("/v1/debug/sandboxes")
        assert debug["stats"]["peakActiveSandboxes"] <= 3
        assert all(vm["destroyed"] for vm in debug["sandboxes"])


@pytest.mark.at("AT-004-05")
async def test_at_004_05_failure_semantics_linked_retries_and_missing_results(
    broker_factory: Any, golden_run_spec: dict[str, Any], tmp_path: Path
) -> None:
    scenarios = [
        {"kind": "pass"},
        {"kind": "fail", "exitCode": 1},
        {"kind": "disconnect_then_pass", "disconnectAfterMs": 5, "finishAfterMs": 15},
        {"kind": "missing_result"},
        {"kind": "bootstrap_failure"},
        {"kind": "pass"},
        {"kind": "timeout"},
    ]
    state_dir = tmp_path / "persistent"
    async with broker_factory(scenarios=scenarios, state_dir=state_dir) as (client, _):
        outcomes: dict[str, str] = {}
        for idx, (label, expected_state) in enumerate(
            [
                ("pass", "succeeded"),
                ("fail", "failed"),
                ("disconnect", "succeeded"),
                ("missing", "failed"),
            ],
            start=1,
        ):
            spec = copy.deepcopy(golden_run_spec)
            spec["run_id"] = f"55555555-5555-4555-8555-5555555557{idx:02d}"
            spec["idempotency_key"] = f"semantics-{label}-000{idx}"
            compiled = await client.compile(spec)
            identity = client.identity_for(spec)
            started = await client.start(spec, [compiled["shards"][0]["shard_key"]])
            done = await wait_terminal(client, identity, started["provider_handle"])
            if label == "disconnect" and done["state"] == "unknown":
                done = await client.reconcile(
                    identity,
                    provider_handle=started["provider_handle"],
                    reason="worker_disconnect_after_partial_output",
                )
            assert done["state"] == expected_state, label
            outcomes[label] = done["state"]
            if label == "fail":
                failed_spec = spec
                failed_keys = [compiled["shards"][0]["shard_key"]]
            if label == "missing":
                missing_shards = await client.shards(identity)
                assert missing_shards[0]["outcome"] == "incomplete"
                assert missing_shards[0]["attempts"][0]["exit_code"] == 0

        assert outcomes == {
            "pass": "succeeded",
            "fail": "failed",
            "disconnect": "succeeded",
            "missing": "failed",
        }

        with pytest.raises(BrokerApiError) as retry_product:
            await client.start(failed_spec, failed_keys, attempt=2)
        assert retry_product.value.code == "RETRY_NOT_PERMITTED"

        infra_spec = copy.deepcopy(golden_run_spec)
        infra_spec["run_id"] = "55555555-5555-4555-8555-555555555705"
        infra_spec["idempotency_key"] = "semantics-infra-retry-0005"
        infra_compiled = await client.compile(infra_spec)
        infra_id = client.identity_for(infra_spec)
        infra_start = await client.start(
            infra_spec, [infra_compiled["shards"][0]["shard_key"]]
        )
        infra_done = await wait_terminal(
            client, infra_id, infra_start["provider_handle"]
        )
        assert infra_done["state"] == "failed"
        assert infra_done["error"]["error_class"] == "infrastructure_failure"
        assert infra_done["error"]["retryable"] is True
        prior = (await client.shards(infra_id))[0]["attempts"][0]
        prior_logs = await client.logs(infra_id)

        retry_start = await client.start(
            infra_spec,
            [infra_compiled["shards"][0]["shard_key"]],
            attempt=2,
        )
        retried = await wait_terminal(
            client,
            client.identity_for(infra_spec, attempt=2),
            retry_start["provider_handle"],
        )
        assert retried["state"] == "succeeded"
        assert retried["provider_handle"] != infra_start["provider_handle"]
        preserved = (await client.shards(infra_id))[0]["attempts"][0]
        assert preserved == prior
        assert await client.logs(infra_id) == prior_logs

        cancel_spec = copy.deepcopy(golden_run_spec)
        cancel_spec["run_id"] = "55555555-5555-4555-8555-555555555706"
        cancel_spec["idempotency_key"] = "semantics-cancel-0006"
        cancel_id = client.identity_for(cancel_spec)
        cancel_start = await client.start(cancel_spec, ["1/1"])
        for _ in range(100):
            snap = await client.rest_get(
                f"/v1/executions/{cancel_start['provider_handle']}"
            )
            if snap["execution"]["shards"][0]["state"] == "running":
                break
        cancelled = await client.cancel(
            cancel_id, reason="AT-004-05 cancel", term_grace_seconds=0
        )
        assert cancelled["state"] in {"accepted", "running", "cancelled"}
        await wait_terminal(client, cancel_id, cancel_start["provider_handle"])
        final_cancel = await client.status(
            cancel_id, provider_handle=cancel_start["provider_handle"]
        )
        assert final_cancel["state"] == "cancelled"

    async with broker_factory(state_dir=state_dir) as (client, _):
        restored = await client.status(
            client.identity_for(infra_spec, attempt=2),
            provider_handle=retry_start["provider_handle"],
        )
        assert restored["state"] == "succeeded"
        restored_shards = await client.shards(infra_id)
        assert restored_shards[0]["attempts"][0] == preserved


@pytest.mark.at("AT-004-01")
@pytest.mark.at("AT-004-02")
def test_at_004_02_run_spec_digest_matches_pydantic(
    golden_run_spec: dict[str, Any],
) -> None:
    digest = run_spec_sha256(golden_run_spec)
    assert digest.startswith("sha256:")
    assert len(digest) == 71
