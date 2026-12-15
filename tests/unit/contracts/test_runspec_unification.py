"""Canonical RunSpec v1 unification, cross-language vector, and schema parity."""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from pydantic import ValidationError
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

from qaas.contracts import InstanceConfig, RunSpec, validate_contract
from qaas.contracts.canonical import (
    UNDEFINED,
    canonical_json,
    compute_shard_idempotency_key,
    compute_shard_key,
    hmac_sha256_hex,
    run_spec_sha256,
    sha256_hex,
    verify_hmac_sha256_hex,
)
from qaas.contracts.validation import CONTRACT_FORMAT_CHECKER


@pytest.fixture
def golden_spec(fixtures_root: Path) -> dict[str, Any]:
    return json.loads((fixtures_root / "valid/run-spec.json").read_text())


@pytest.fixture
def runspec_validator(repo_root: Path) -> Draft202012Validator:
    common = json.loads((repo_root / "contracts/v1/common.json").read_text())
    schema = json.loads((repo_root / "contracts/v1/run-spec.json").read_text())
    registry = Registry().with_resource(
        common["$id"], Resource.from_contents(common, DRAFT202012)
    )
    return Draft202012Validator(
        schema, registry=registry, format_checker=CONTRACT_FORMAT_CHECKER
    )


@pytest.mark.at("AT-001-01")
def test_shared_golden_runspec_matches_instance_config(
    repo_root: Path, fixtures_root: Path, golden_spec: dict[str, Any]
) -> None:
    example = (repo_root / "contracts/v1/examples/run-spec.json").read_bytes()
    fixture = (fixtures_root / "valid/run-spec.json").read_bytes()
    assert example == fixture

    config = InstanceConfig.model_validate(
        json.loads((fixtures_root / "valid/instance-config.json").read_text())
    )
    spec = RunSpec.model_validate(golden_spec)
    assert spec.instance_id == config.instance_id
    assert spec.source.instance_id == config.instance_id
    assert spec.source.project == config.hosting.project
    assert spec.environment.region == config.hosting.region

    profile = next(p for p in config.runner_profiles if p.profile_id == "unit-python")
    assert spec.execution_profile.profile_id == profile.profile_id
    assert spec.execution_profile.version == profile.version
    assert spec.execution_profile.sha256 is not None
    assert spec.runner_image_digest == profile.image_digest
    assert profile.image.endswith(f"@{spec.runner_image_digest}")
    assert spec.environment.resolved_egress_policy_ref == profile.egress_policy_ref
    policy_ids = {p.policy_id for p in config.network_policy.egress_policies}
    assert profile.egress_policy_ref in policy_ids
    assert spec.environment.resource_size == profile.resource_size


@pytest.mark.at("AT-001-01")
@pytest.mark.parametrize("field", ["workspace", "project", "environment", "stage"])
def test_railway_hosting_conditional_parity(fixtures_root: Path, field: str) -> None:
    config = json.loads((fixtures_root / "valid/instance-config.json").read_text())
    del config["hosting"][field]
    schema = json.loads(
        (fixtures_root.parents[2] / "contracts/v1/instance-config.json").read_text()
    )
    common = json.loads(
        (fixtures_root.parents[2] / "contracts/v1/common.json").read_text()
    )
    registry = Registry().with_resource(
        common["$id"], Resource.from_contents(common, DRAFT202012)
    )
    validator = Draft202012Validator(schema, registry=registry)
    assert list(validator.iter_errors(config)), f"JSON Schema accepted missing {field}"
    with pytest.raises(ValidationError):
        InstanceConfig.model_validate(config)
    result = validate_contract("InstanceConfig", config)
    assert not result.valid


@pytest.mark.at("AT-001-01")
@pytest.mark.parametrize(
    "data_class", ["synthetic", "internal", "public", "confidential", "restricted"]
)
def test_runspec_data_class_parity(
    golden_spec: dict[str, Any],
    runspec_validator: Draft202012Validator,
    data_class: str,
) -> None:
    payload = copy.deepcopy(golden_spec)
    payload["environment"]["data_class"] = data_class
    schema_ok = not list(runspec_validator.iter_errors(payload))
    pydantic_ok = True
    try:
        RunSpec.model_validate(payload)
    except ValidationError:
        pydantic_ok = False
    expected = data_class in {"synthetic", "internal"}
    assert schema_ok is expected
    assert pydantic_ok is expected


@pytest.mark.at("AT-001-01")
@pytest.mark.parametrize(
    "env_class",
    [
        "ephemeral-nonprod",
        "instance-local-integration",
        "ephemeral",
        "staging",
        "synthetic",
    ],
)
def test_runspec_nonproduction_environment_classes_accepted(
    golden_spec: dict[str, Any],
    runspec_validator: Draft202012Validator,
    env_class: str,
) -> None:
    payload = copy.deepcopy(golden_spec)
    payload["environment"]["class"] = env_class
    assert not list(runspec_validator.iter_errors(payload))
    assert RunSpec.model_validate(payload).environment.environment_class == env_class
    assert validate_contract("RunSpec", payload).valid


@pytest.mark.at("AT-001-02")
def test_runspec_rejects_shell_mount_and_secret_fields(
    golden_spec: dict[str, Any],
) -> None:
    for key, value in (
        ("shell", "rm -rf /"),
        ("host_mounts", ["/var/run/docker.sock"]),
        ("api_token", "sk-synthetic-ABCDEFGHIJKLMNOP123456"),
    ):
        payload = copy.deepcopy(golden_spec)
        payload[key] = value
        result = validate_contract("RunSpec", payload)
        assert not result.valid
        assert "sk-synthetic-ABCDEFGHIJKLMNOP123456" not in result.model_dump_json()


@pytest.mark.at("AT-001-04")
def test_prd004_aliases_and_write_scopes_reconcile(
    golden_spec: dict[str, Any], runspec_validator: Draft202012Validator
) -> None:
    payload = copy.deepcopy(golden_spec)
    env = payload["environment"]
    env["egress_policy"] = env.pop("egress_policy_ref")
    env["class"] = "staging"
    res = payload["resources"]
    res["shard_limit"] = res.pop("max_concurrent_shards")
    res["repair_limit"] = res.pop("max_repair_iterations")
    res["model_budget"] = res.pop("model_budget_usd")
    res["deadline"] = "2026-12-15T01:00:00Z"
    res.pop("deadline_seconds")
    payload["write_scope"] = {
        "type": "branch",
        "allowed_paths": ["tests/unit/test_checkout.py"],
    }

    assert not list(runspec_validator.iter_errors(payload))
    spec = RunSpec.model_validate(payload)
    assert spec.environment.resolved_egress_policy_ref == "netpol-unit-python-v1"
    assert spec.resources.resolved_shard_limit == 4
    assert validate_contract("RunSpec", payload).valid

    both = copy.deepcopy(payload)
    both["resources"]["max_concurrent_shards"] = 8
    assert not validate_contract("RunSpec", both).valid
    assert (
        list(runspec_validator.iter_errors(both)) == []
    )  # alias equality is cross-field

    no_deadline = copy.deepcopy(payload)
    no_deadline["resources"].pop("deadline")
    assert list(runspec_validator.iter_errors(no_deadline))
    assert not validate_contract("RunSpec", no_deadline).valid

    no_egress = copy.deepcopy(golden_spec)
    no_egress["environment"].pop("egress_policy_ref")
    assert list(runspec_validator.iter_errors(no_egress))
    assert not validate_contract("RunSpec", no_egress).valid


@pytest.mark.at("AT-001-04")
def test_canonical_wire_dict_materializes_zod_defaults(
    golden_spec: dict[str, Any],
) -> None:
    minimal = {
        "schema_version": "1.1.0",
        "instance_id": golden_spec["instance_id"],
        "intent_id": golden_spec["intent_id"],
        "run_id": golden_spec["run_id"],
        "idempotency_key": golden_spec["idempotency_key"],
        "playbook": "deterministic-unit",
        "source": {
            "repository": "synthetic-org/ledger-service",
            "revision": "9f3c2a1b4d5e6f708192a3b4c5d6e7f8091a2b3c",
        },
        "execution_profile": {"profile_id": "unit-python", "version": "1.0.0"},
        "acceptance_profile": {
            "profile_id": "unit-deterministic-gate",
            "version": "1.0.0",
        },
        "environment": {
            "class": "ephemeral-nonprod",
            "data_class": "synthetic",
            "egress_policy": "netpol-unit-python-v1",
        },
        "resources": {"deadline_seconds": 600, "shard_limit": 1},
        "write_scope": {"type": "report_only"},
        "runner_image_digest": golden_spec["runner_image_digest"],
    }
    assert validate_contract("RunSpec", minimal).valid
    wire = RunSpec.model_validate(minimal).canonical_wire_dict()
    assert wire["event_id"] is None
    assert wire["context_manifest"] is None
    assert wire["authoring_profile"] is None
    assert wire["environment"]["dependencies"] == []
    assert wire["environment"]["network_isolation"] == "ISOLATED"
    assert wire["environment"]["approved_targets"] == []
    assert wire["environment"]["external_target_approved"] is False
    assert "policy" not in wire
    assert "policy_ref" not in wire
    assert "region" not in wire["environment"]


@pytest.mark.at("AT-001-04")
def test_shared_canonicalization_hmac_and_shard_vector(
    repo_root: Path, golden_spec: dict[str, Any]
) -> None:
    vector = json.loads(
        (repo_root / "contracts/v1/test-vectors/runspec-v1-vector.json").read_text()
    )
    assert vector["test_only"] is True
    spec = RunSpec.model_validate(golden_spec)
    canon = canonical_json(spec)
    assert canon == vector["canonicalization"]["canonical_json"]
    assert (
        len(canon.encode("utf-8"))
        == vector["canonicalization"]["canonical_json_utf8_bytes"]
    )
    assert run_spec_sha256(spec) == vector["run_spec_sha256"]
    assert run_spec_sha256(golden_spec) == vector["run_spec_sha256"]

    secret_hex = vector["hmac"]["secret_hex"]
    mac = vector["hmac"]["mac_hex"]
    assert hmac_sha256_hex(secret_hex, canon) == mac
    assert verify_hmac_sha256_hex(secret_hex, canon, mac)
    assert verify_hmac_sha256_hex(secret_hex, canon, mac.upper())
    assert not verify_hmac_sha256_hex(secret_hex, canon + " ", mac)
    assert not verify_hmac_sha256_hex("00" * 32, canon, mac)
    assert not verify_hmac_sha256_hex(secret_hex, canon, "abc")
    assert not verify_hmac_sha256_hex(secret_hex, canon, "zz" * 32)

    for shard in vector["shard_vectors"]:
        key = compute_shard_key(
            spec.run_id,
            shard["profile_digest"],
            shard["suite_digest"],
            shard["ordinal"],
            shard["total"],
        )
        assert key == shard["shard_key"]
        assert (
            compute_shard_idempotency_key(
                spec.instance_id, spec.run_id, shard["attempt"], key
            )
            == shard["idempotency_key"]
        )

    proc = subprocess.run(
        [
            sys.executable,
            str(repo_root / "scripts/contracts/generate_runspec_vector.py"),
            "--check",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "up to date" in proc.stdout


@pytest.mark.at("AT-001-04")
def test_canonical_json_number_and_cycle_safety() -> None:
    assert canonical_json({"b": -0.0, "a": 1.0, "c": 0, "u": UNDEFINED}) == (
        '{"a":1,"b":0,"c":0}'
    )
    assert canonical_json("café") == '"café"'
    big = float(2**53 + 2)
    assert canonical_json(big) == str(int(big))
    for bad in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValueError, match="non-finite"):
            canonical_json(bad)
    cyclic_list: list[Any] = []
    cyclic_list.append(cyclic_list)
    with pytest.raises(ValueError, match="cyclic"):
        canonical_json(cyclic_list)
    cyclic_dict: dict[str, Any] = {}
    cyclic_dict["self"] = cyclic_dict
    with pytest.raises(ValueError, match="cyclic"):
        canonical_json(cyclic_dict)
    with pytest.raises(TypeError, match="cannot encode"):
        canonical_json(object())


@pytest.mark.at("AT-001-04")
def test_node_broker_verifier_accepts_shared_vector(repo_root: Path) -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js not installed")
    proc = subprocess.run(
        [node, str(repo_root / "scripts/contracts/verify_runspec_vector.mjs")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"{proc.stdout}\n{proc.stderr}"
    result = json.loads(proc.stdout)
    assert result["status"] == "passed"
    assert result["hmac_verified"] is True
    assert result["run_spec_sha256"] == run_spec_sha256(
        json.loads((repo_root / "contracts/v1/examples/run-spec.json").read_text())
    )


@pytest.mark.at("AT-001-01")
def test_jsonschema_rejects_invalid_runspec_corpus(
    fixtures_root: Path,
    manifest: dict[str, Any],
    runspec_validator: Draft202012Validator,
) -> None:
    invalid_runspecs = [
        item for item in manifest["invalid"] if item["contract"] == "RunSpec"
    ]
    assert len(invalid_runspecs) >= 10
    cross_field_only = {
        "invalid/run-spec-cross-instance-source.json",
        "invalid/run-spec-isolation-mismatch.json",
        "invalid/run-spec-policy-version-mismatch.json",
        "invalid/run-spec-egress-alias-mismatch.json",
        "invalid/run-spec-external-target-unapproved.json",
    }
    for item in invalid_runspecs:
        payload = json.loads((fixtures_root / item["file"]).read_text())
        if item["file"] not in cross_field_only:
            assert list(runspec_validator.iter_errors(payload)), item["file"]
        with pytest.raises(ValidationError):
            RunSpec.model_validate(payload)
        assert not validate_contract("RunSpec", payload).valid
    assert sha256_hex("qaas-synthetic-runspec-vector-key-v1")
