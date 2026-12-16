"""Cross-language RunSpec canonical JSON, SHA-256, HMAC, and shard-key interop."""

from __future__ import annotations

import copy
import hashlib
import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from conftest import REPO_ROOT
from qaas.contracts.canonical import (
    canonical_json,
    compute_shard_idempotency_key,
    compute_shard_key,
    hmac_sha256_hex,
    run_spec_sha256,
    verify_hmac_sha256_hex,
)


@pytest.mark.at("AT-004-01")
@pytest.mark.at("AT-004-02")
async def test_shared_vector_matches_python_and_typescript_broker(
    broker_factory: Any, golden_run_spec: dict[str, Any]
) -> None:
    vector = json.loads(
        (REPO_ROOT / "contracts/v1/test-vectors/runspec-v1-vector.json").read_text(
            encoding="utf-8"
        )
    )
    canonical = canonical_json(golden_run_spec)
    assert canonical == vector["canonicalization"]["canonical_json"]
    assert run_spec_sha256(golden_run_spec) == vector["run_spec_sha256"]
    assert (
        hmac_sha256_hex(vector["hmac"]["secret_hex"], canonical)
        == vector["hmac"]["mac_hex"]
    )
    assert verify_hmac_sha256_hex(
        vector["hmac"]["secret_hex"], canonical, vector["hmac"]["mac_hex"]
    )

    async with broker_factory() as (client, _):
        compiled = await client.compile(
            golden_run_spec,
            shards=[
                {
                    "ordinal": 1,
                    "total": 1,
                    "parameters": {"suite_path": "deterministic-unit"},
                }
            ],
        )
        assert compiled["run_spec_sha256"] == vector["run_spec_sha256"]
        assert (
            compiled["profile_digest"] == golden_run_spec["execution_profile"]["sha256"]
        )

        for variant in vector["fractional_runspec_vectors"]:
            candidate = copy.deepcopy(golden_run_spec)
            candidate["resources"]["model_budget_usd"] = variant["model_budget_usd"]
            assert canonical_json(candidate) == variant["canonical_json"]
            assert run_spec_sha256(candidate) == variant["run_spec_sha256"]
            assert (
                hmac_sha256_hex(vector["hmac"]["secret_hex"], variant["canonical_json"])
                == variant["mac_hex"]
            )
            if variant["model_budget_usd"] == 0:
                broker_compiled = await client.compile(
                    candidate,
                    shards=[
                        {
                            "ordinal": 1,
                            "total": 1,
                            "parameters": {"suite_path": "deterministic-unit"},
                        }
                    ],
                )
                assert broker_compiled["run_spec_sha256"] == variant["run_spec_sha256"]

        for shard in vector["shard_vectors"]:
            key = compute_shard_key(
                golden_run_spec["run_id"],
                shard["profile_digest"],
                shard["suite_digest"],
                shard["ordinal"],
                shard["total"],
            )
            assert key == shard["shard_key"]
            assert (
                compute_shard_idempotency_key(
                    golden_run_spec["instance_id"],
                    golden_run_spec["run_id"],
                    shard["attempt"],
                    key,
                )
                == shard["idempotency_key"]
            )


@pytest.mark.at("AT-004-01")
@pytest.mark.at("AT-004-02")
async def test_sparse_runspec_defaults_hash_identically_in_python_and_broker(
    broker_factory: Any, golden_run_spec: dict[str, Any], execution_fixtures: Path
) -> None:
    expected = json.loads(
        (execution_fixtures / "expected-shard-keys.json").read_text(encoding="utf-8")
    )
    sparse = copy.deepcopy(golden_run_spec)
    for key in ("event_id", "context_manifest", "authoring_profile"):
        sparse.pop(key, None)
    for key in (
        "dependencies",
        "network_isolation",
        "approved_targets",
        "external_target_approved",
    ):
        sparse["environment"].pop(key, None)
    sparse["write_scope"].pop("allowed_paths", None)

    python_digest = run_spec_sha256(sparse)
    explicit_defaults = copy.deepcopy(sparse)
    explicit_defaults.update(
        event_id=None, context_manifest=None, authoring_profile=None
    )
    explicit_defaults["environment"].update(
        dependencies=[],
        network_isolation="ISOLATED",
        approved_targets=[],
        external_target_approved=False,
    )
    explicit_defaults["write_scope"]["allowed_paths"] = []
    assert run_spec_sha256(explicit_defaults) == python_digest

    shards = [
        {
            "ordinal": item["ordinal"],
            "total": item["total"],
            "parameters": {"suite_path": "deterministic-unit"},
        }
        for item in expected["shards"]
    ]
    async with broker_factory() as (client, _):
        compiled = await client.compile(sparse, shards=shards)
        assert compiled["run_spec_sha256"] == python_digest
        assert [s["shard_key"] for s in compiled["shards"]] == [
            item["shard_key"] for item in expected["shards"]
        ]
        assert [s["idempotency_key"] for s in compiled["shards"]] == [
            item["attempt_1_idempotency_key"] for item in expected["shards"]
        ]


@pytest.mark.at("AT-004-01")
@pytest.mark.at("AT-004-02")
async def test_python_signed_profile_is_verified_by_broker_and_tampering_fails_closed(
    broker_factory: Any, tmp_path: Path
) -> None:
    unsigned = json.loads(
        (
            REPO_ROOT
            / "services/sandbox-broker/test/fixtures/profiles/unit-python.json"
        ).read_text(encoding="utf-8")
    )
    unsigned.pop("signature", None)
    canonical = canonical_json(unsigned)
    secret_hex = "7a1f3c9d2b4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcd"
    digest = f"sha256:{hashlib.sha256(canonical.encode('utf-8')).hexdigest()}"
    signed = {
        **unsigned,
        "signature": {
            "algorithm": "HMAC-SHA256",
            "key_id": "qaas-py-synthetic-signer-v1",
            "digest": digest,
            "value": hmac_sha256_hex(secret_hex, canonical),
        },
    }
    profiles_dir = tmp_path / "profiles"
    profiles_dir.mkdir()
    (profiles_dir / "unit-python.json").write_text(json.dumps(signed), encoding="utf-8")
    keyring_path = tmp_path / "keys.json"
    keyring_path.write_text(
        json.dumps(
            {
                "schema_version": "1.0.0",
                "keyring_id": "qaas-py-test-only-keyring",
                "test_only": True,
                "warning": "SYNTHETIC TEST ONLY cross-language signing fixture",
                "keys": [
                    {
                        "key_id": "qaas-py-synthetic-signer-v1",
                        "algorithm": "HMAC-SHA256",
                        "test_only": True,
                        "secret_hex": secret_hex,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    env = {
        "BROKER_SIGNING_KEYS_PATH": str(keyring_path),
        "BROKER_PROFILE_DIR": str(profiles_dir),
    }
    async with broker_factory(extra_env=env) as (client, _):
        profiles = (await client.rest_get("/v1/profiles"))["profiles"]
        assert profiles[0]["digest"] == digest

    signed["parameters"]["seed"]["default"] = 43
    (profiles_dir / "unit-python.json").write_text(json.dumps(signed), encoding="utf-8")
    with pytest.raises(
        AssertionError, match=r"PROFILE_SIGNATURE_INVALID|digest mismatch"
    ):
        async with broker_factory(extra_env=env):
            pass


@pytest.mark.at("AT-004-01")
def test_shared_vector_verifier_script_passes() -> None:
    result = subprocess.run(
        ["node", "scripts/contracts/verify_runspec_vector.mjs"],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
        timeout=15,
    )
    payload = json.loads(result.stdout)
    assert payload["status"] == "passed"
    assert payload["hmac_verified"] is True
    assert payload["run_spec_sha256"] == (
        "sha256:707e2b350583ba1de0e7ad466b399287baa234991a81a956750c3c493933f7b5"
    )
