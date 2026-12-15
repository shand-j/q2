"""Regression tests for independent QA/security review findings B1-B5 and hardening."""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from qaas.contracts import (
    InstanceConfig,
    RunSpec,
    validate_contract,
)
from qaas.contracts.canonical import (
    canonical_json,
    format_ecmascript_number,
    hmac_sha256_hex,
    run_spec_sha256,
)
from qaas.contracts.redaction import is_sensitive_key


@pytest.fixture
def golden_spec(fixtures_root: Path) -> dict[str, Any]:
    return json.loads((fixtures_root / "valid/run-spec.json").read_text())


@pytest.fixture
def golden_config(fixtures_root: Path) -> dict[str, Any]:
    return json.loads((fixtures_root / "valid/instance-config.json").read_text())


@pytest.mark.at("AT-001-04")
@pytest.mark.parametrize(
    "budget", [0.00001, 0.000001, 1e-7, 1.5, 2.5, 1e20, 1e21, -0.0]
)
def test_b1_fractional_run_spec_digest_and_hmac_match_node(
    repo_root: Path, golden_spec: dict[str, Any], budget: float
) -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js not installed")
    payload = copy.deepcopy(golden_spec)
    payload["resources"]["model_budget_usd"] = budget
    assert validate_contract("RunSpec", payload).valid
    model = RunSpec.model_validate(payload)
    py_canon = canonical_json(model)
    py_digest = run_spec_sha256(model)
    assert py_digest == run_spec_sha256(payload)

    verifier = repo_root / "scripts/contracts/verify_runspec_vector.mjs"
    js = verifier.read_text(encoding="utf-8")
    fn = js[js.index("function canonicalJson") : js.index("const sha256Digest")]
    script = (
        fn
        + '\nimport { createHash } from "node:crypto";'
        + "const s = JSON.parse(process.argv[1]);"
        + "const c = canonicalJson(s);"
        + 'const d = "sha256:" + createHash("sha256").update(c, "utf8").digest("hex");'
        + "console.log(JSON.stringify({c, d}));"
    )
    out = subprocess.run(
        [node, "--input-type=module", "-e", script, json.dumps(payload)],
        capture_output=True,
        text=True,
        check=True,
    )
    node_result = json.loads(out.stdout)
    assert node_result["c"] == py_canon
    assert node_result["d"] == py_digest


@pytest.mark.at("AT-001-04")
def test_b1_shared_vector_number_and_fractional_entries(repo_root: Path) -> None:
    vector = json.loads(
        (repo_root / "contracts/v1/test-vectors/runspec-v1-vector.json").read_text()
    )
    assert len(vector["number_vectors"]) >= 16
    assert len(vector["fractional_runspec_vectors"]) >= 5
    for entry in vector["number_vectors"]:
        assert (
            format_ecmascript_number(json.loads(entry["input_json"]))
            == (entry["expected"])
        )
    secret_hex = vector["hmac"]["secret_hex"]
    golden = json.loads((repo_root / "contracts/v1/examples/run-spec.json").read_text())
    for entry in vector["fractional_runspec_vectors"]:
        variant = copy.deepcopy(golden)
        variant["resources"]["model_budget_usd"] = entry["model_budget_usd"]
        canon = canonical_json(RunSpec.model_validate(variant))
        assert canon == entry["canonical_json"]
        assert run_spec_sha256(variant) == entry["run_spec_sha256"]
        assert hmac_sha256_hex(secret_hex, canon) == entry["mac_hex"]


@pytest.mark.at("AT-001-02")
@pytest.mark.parametrize(
    "key",
    [
        "client_secret",
        "clientSecret",
        "ClientSecret",
        "accessToken",
        "authToken",
        "secretKey",
        "modelToken",
        "credentials",
        "secrets",
        "tokens",
        "apiKey",
        "apiKeys",
        "privateKey",
        "password",
        "access_key",
    ],
)
def test_b2_camelcase_and_plural_secret_keys_never_leak_in_array_echo(
    golden_spec: dict[str, Any], key: str
) -> None:
    secret = "OpaqueSecretValue987654321"
    assert is_sensitive_key(key)
    payload = copy.deepcopy(golden_spec)
    payload[key] = secret
    payload["write_scope"] = {"type": "test_paths", "allowed_paths": [secret] * 65}
    result = validate_contract("RunSpec", payload)
    rendered = result.model_dump_json()
    assert not result.valid
    assert "plaintext_secret_forbidden" in {e.code for e in result.errors}
    assert secret not in rendered
    assert "987654321" not in rendered

    payload["write_scope"] = {
        "type": "test_paths",
        "allowed_paths": [f"tests/{secret}.py", f"tests/{secret}.py"],
    }
    unique_result = validate_contract("RunSpec", payload)
    assert not unique_result.valid
    assert secret not in unique_result.model_dump_json()


@pytest.mark.at("AT-001-02")
def test_b2_nested_credentials_and_secret_property_names_are_redacted(
    golden_spec: dict[str, Any],
) -> None:
    secret = "NestedOpaqueSecret987654321"
    payload = copy.deepcopy(golden_spec)
    payload["credentials"] = {"user": "synthetic", "password": secret}
    payload[secret] = "unexpected"
    result = validate_contract("RunSpec", payload)
    rendered = result.model_dump_json()
    assert not result.valid
    assert secret not in rendered


@pytest.mark.at("AT-001-02")
@pytest.mark.parametrize(
    "key",
    [
        "secret_ref",
        "secretRef",
        "tokenRef",
        "apiKeyRef",
        "authorization_ref",
        "idempotency_key",
        "token_budget",
        "max_tokens_per_run",
        "redact_credentials",
        "dedupe_key",
        "shard_key",
    ],
)
def test_b2_reference_and_policy_keys_are_not_sensitive(key: str) -> None:
    assert not is_sensitive_key(key)


@pytest.mark.at("AT-001-02")
def test_b2_redact_credentials_boolean_survives_redaction(
    golden_config: dict[str, Any],
) -> None:
    assert validate_contract("InstanceConfig", golden_config).valid
    model = InstanceConfig.model_validate(golden_config)
    assert model.data_policy.minimization.redact_credentials is True


@pytest.mark.at("AT-001-01")
def test_b3_nonzero_prd004_aliases_accepted_when_canonical_omitted(
    golden_spec: dict[str, Any],
) -> None:
    payload = copy.deepcopy(golden_spec)
    del payload["resources"]["max_repair_iterations"]
    del payload["resources"]["model_budget_usd"]
    payload["resources"]["repair_limit"] = 5
    payload["resources"]["model_budget"] = 2.5

    result = validate_contract("RunSpec", payload)
    assert result.valid, [e.model_dump() for e in result.errors]
    model = RunSpec.model_validate(payload)
    assert model.resources.resolved_max_repair_iterations == 5
    assert model.resources.resolved_model_budget_usd == 2.5
    assert model.resources.resolved_shard_limit == 4

    conflict_repair = copy.deepcopy(payload)
    conflict_repair["resources"]["max_repair_iterations"] = 1
    assert not validate_contract("RunSpec", conflict_repair).valid
    with pytest.raises(ValidationError):
        RunSpec.model_validate(conflict_repair)

    conflict_budget = copy.deepcopy(payload)
    conflict_budget["resources"]["model_budget_usd"] = 1.0
    assert not validate_contract("RunSpec", conflict_budget).valid
    with pytest.raises(ValidationError):
        RunSpec.model_validate(conflict_budget)


@pytest.mark.at("AT-001-01")
def test_b4_uri_and_authorization_ref_parity(
    golden_spec: dict[str, Any], repo_root: Path
) -> None:
    bad_uri = copy.deepcopy(golden_spec)
    bad_uri["environment"]["approved_targets"] = ["not a valid uri"]
    bad_uri["environment"]["authorization_ref"] = "authz-synthetic-v1"
    assert not validate_contract("RunSpec", bad_uri).valid
    with pytest.raises(ValidationError):
        RunSpec.model_validate(bad_uri)

    no_auth = copy.deepcopy(golden_spec)
    no_auth["environment"]["approved_targets"] = [
        "https://app.synthetic-engagement-alpha.railway.internal"
    ]
    assert not validate_contract("RunSpec", no_auth).valid
    with pytest.raises(ValidationError):
        RunSpec.model_validate(no_auth)

    node = shutil.which("node")
    if node is not None:
        script = (
            'import { readFileSync } from "node:fs";\n'
            'import Ajv2020 from "ajv/dist/2020.js";\n'
            'import addFormats from "ajv-formats";\n'
            'import { join } from "node:path";\n'
            "const dir = join(process.argv[2], 'contracts', 'v1');\n"
            "const opts = { allErrors: true, strict: true, strictRequired: false };\n"
            "const ajv = new Ajv2020(opts);\n"
            "addFormats(ajv);\n"
            "const common = readFileSync(join(dir, 'common.json'), 'utf8');\n"
            "const schema = readFileSync(join(dir, 'run-spec.json'), 'utf8');\n"
            "ajv.addSchema(JSON.parse(common));\n"
            "const validate = ajv.compile(JSON.parse(schema));\n"
            "const s = JSON.parse(process.argv[1]);\n"
            "console.log(JSON.stringify(validate(s) ? [] : validate.errors));"
        )
        for candidate in (bad_uri, no_auth):
            out = subprocess.run(
                [
                    node,
                    "--input-type=module",
                    "-e",
                    script,
                    json.dumps(candidate),
                    str(repo_root),
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            assert json.loads(out.stdout), (
                "Node AJV unexpectedly accepted invalid RunSpec"
            )


@pytest.mark.at("AT-001-01")
def test_b5_direct_pydantic_strict_ints_ports_and_secret_refs(
    golden_spec: dict[str, Any], golden_config: dict[str, Any]
) -> None:
    for field, bad_value in (
        ("max_concurrent_shards", True),
        ("deadline_seconds", "1800"),
        ("deadline_seconds", 1.5),
        ("shard_limit", False),
        ("model_budget_usd", "0"),
        ("max_repair_iterations", "0"),
    ):
        payload = copy.deepcopy(golden_spec)
        payload["resources"][field] = bad_value
        with pytest.raises(ValidationError):
            RunSpec.model_validate(payload)

    for bad_port in (0, 70000, True, "443"):
        config = copy.deepcopy(golden_config)
        config["network_policy"]["egress_policies"][0]["destinations"][0]["ports"] = [
            bad_port
        ]
        with pytest.raises(ValidationError):
            InstanceConfig.model_validate(config)

    for bad_ref in ("secret://", "secret://foo bar", "vault://", "env-ref://"):
        config = copy.deepcopy(golden_config)
        config["connectors"][0]["secret_ref"] = bad_ref
        with pytest.raises(ValidationError):
            InstanceConfig.model_validate(config)
        assert not validate_contract("InstanceConfig", config).valid

    for good_ref in ("secret://railway/token", "vault://kv/qe", "env-ref://QE_TOKEN"):
        config = copy.deepcopy(golden_config)
        config["connectors"][0]["secret_ref"] = good_ref
        InstanceConfig.model_validate(config)


@pytest.mark.at("AT-001-04")
def test_run_spec_sha256_normalizes_raw_dicts(golden_spec: dict[str, Any]) -> None:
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
    assert run_spec_sha256(minimal) == run_spec_sha256(RunSpec.model_validate(minimal))


@pytest.mark.at("AT-001-02")
@pytest.mark.parametrize(
    "host",
    [
        "169.254.169.254",
        "metadata.google.internal",
        "METADATA.GOOGLE.INTERNAL.",
        "api.railway.app",
        "backboard.railway.app",
        "kubernetes.default.svc",
    ],
)
def test_egress_metadata_and_control_plane_hosts_rejected(
    golden_config: dict[str, Any], host: str
) -> None:
    config = copy.deepcopy(golden_config)
    config["network_policy"]["egress_policies"][0]["destinations"][0]["host"] = host
    assert not validate_contract("InstanceConfig", config).valid
    with pytest.raises(ValidationError):
        InstanceConfig.model_validate(config)
