"""AT-001-01 golden fixture validation across all seven contracts and states."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from qaas.contracts import CONTRACT_FILES, CONTRACT_MODELS, validate_contract
from qaas.contracts.common import DIGEST_PATTERN

MIN_VALID_FIXTURES = 26
MIN_INVALID_FIXTURES = 38

EXPECTED_TERMINAL = {
    "passed",
    "failed",
    "infrastructure_failed",
    "cancelled",
    "quarantined",
    "incomplete",
}
EXPECTED_ERROR_CLASSES = {
    "provider_throttle",
    "malformed_response",
    "infrastructure_failure",
    "product_failure",
    "test_failure",
    "missing_context",
    "security_signal",
    "unknown",
}


@pytest.mark.at("AT-001-01")
def test_all_seven_contract_schemas_are_strict_draft_2020_12(repo_root: Path) -> None:
    common = json.loads((repo_root / "contracts/v1/common.json").read_text())
    defs = common["$defs"]
    assert defs["digest"]["pattern"] == DIGEST_PATTERN == r"^sha256:[0-9a-f]{64}$"
    assert set(defs["RunStatus"]["enum"]) == EXPECTED_TERMINAL
    assert set(defs["ShardStatus"]["enum"]) == EXPECTED_TERMINAL
    assert set(defs["TerminalClassification"]["enum"]) == EXPECTED_TERMINAL
    assert set(defs["ErrorClass"]["enum"]) == EXPECTED_ERROR_CLASSES
    assert (
        "uuid" in defs["identifier"]["pattern"].lower()
        or "[0-9a-fA-F]{8}-" in defs["identifier"]["pattern"]
    )
    assert "[0-9]{4}-[0-9]{2}-[0-9]{2}T" in defs["timestamp"]["pattern"]

    for canonical, filename in CONTRACT_FILES.items():
        if canonical == "x-qaas":
            continue
        schema = json.loads((repo_root / "contracts/v1" / filename).read_text())
        Draft202012Validator.check_schema(schema)
        assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
        assert schema["$id"].startswith("https://factory.internal/schemas/qaas/v1/")
        assert schema["additionalProperties"] is False
        assert "schema_version" in schema["required"]
        assert canonical in CONTRACT_MODELS
        _assert_objects_closed(schema)


def _assert_objects_closed(node: Any) -> None:
    if isinstance(node, dict):
        if node.get("type") == "object" and "properties" in node:
            assert node.get("additionalProperties") is False
        for value in node.values():
            _assert_objects_closed(value)
    elif isinstance(node, list):
        for item in node:
            _assert_objects_closed(item)


@pytest.mark.at("AT-001-01")
def test_every_valid_fixture_passes_both_layers(
    fixtures_root: Path, manifest: dict[str, Any]
) -> None:
    assert len(manifest["valid"]) >= MIN_VALID_FIXTURES
    covered = {item["contract"] for item in manifest["valid"]}
    assert covered == set(CONTRACT_MODELS) | {"x-qaas"}
    for item in manifest["valid"]:
        payload = json.loads((fixtures_root / item["file"]).read_text())
        result = validate_contract(item["contract"], payload)
        assert result.valid, (
            f"{item['file']}: {[e.model_dump() for e in result.errors]}"
        )
        assert result.data is not None
        if item["contract"] in CONTRACT_MODELS:
            model = CONTRACT_MODELS[item["contract"]].model_validate(payload)
            assert model.schema_version == payload["schema_version"]


@pytest.mark.at("AT-001-01")
def test_every_invalid_fixture_fails_for_documented_reason(
    fixtures_root: Path, manifest: dict[str, Any]
) -> None:
    assert len(manifest["invalid"]) >= MIN_INVALID_FIXTURES
    covered = {item["contract"] for item in manifest["invalid"]}
    assert covered == set(CONTRACT_MODELS) | {"x-qaas"}
    for item in manifest["invalid"]:
        payload = json.loads((fixtures_root / item["file"]).read_text())
        result = validate_contract(item["contract"], payload)
        codes = {e.code for e in result.errors}
        assert not result.valid, f"{item['file']} unexpectedly passed"
        assert codes & set(item["expected_codes"]), (
            f"{item['file']}: expected {item['expected_codes']}, got {codes}"
        )
        assert result.data is None


@pytest.mark.at("AT-001-01")
def test_lifecycle_states_are_covered_by_golden_fixtures(fixtures_root: Path) -> None:
    valid_dir = fixtures_root / "valid"
    run_statuses = {
        json.loads(p.read_text())["status"]
        for p in valid_dir.glob("evidence-bundle-*.json")
    }
    assert run_statuses == EXPECTED_TERMINAL
    proposal_statuses = {
        json.loads(p.read_text())["status"] for p in valid_dir.glob("proposal-*.json")
    }
    assert proposal_statuses == {
        "draft",
        "validated",
        "qualified",
        "accepted",
        "rejected",
        "promoted",
        "quarantined",
    }
    knowledge_states = {
        json.loads(p.read_text())["verification_state"]
        for p in valid_dir.glob("knowledge-record-*.json")
    }
    assert knowledge_states == {
        "unverified",
        "verified",
        "disputed",
        "expired",
        "superseded",
    }


@pytest.mark.at("AT-001-01")
def test_signed_duplicate_and_forged_webhook_fixtures(fixtures_root: Path) -> None:
    hooks = json.loads((fixtures_root / "scenarios/webhooks.json").read_text())
    signed = hooks["signed_delivery"]
    assert signed["expected_accept"] is True
    assert validate_contract("EventEnvelope", signed["envelope"]).valid

    dup = hooks["duplicate_delivery"]
    assert dup["expected_dedupe_hit"] is True
    assert (
        dup["headers"]["X-Synthetic-Delivery"]
        == signed["headers"]["X-Synthetic-Delivery"]
    )
    assert dup["body_sha256"] == signed["body_sha256"]
    assert dup["envelope"]["dedupe_key"] == signed["envelope"]["dedupe_key"]
    assert validate_contract("EventEnvelope", dup["envelope"]).valid

    stale = hooks["out_of_order_older_revision"]
    assert stale["expected_stale_revision"] is True
    assert validate_contract("EventEnvelope", stale["envelope"]).valid

    forged = hooks["forged_signature"]
    assert forged["expected_accept"] is False
    assert (
        forged["headers"]["X-Synthetic-Signature-256"]
        != f"sha256={forged['body_sha256']}"
    )


@pytest.mark.at("AT-001-01")
def test_fixtures_contain_only_synthetic_data(fixtures_root: Path) -> None:
    for path in fixtures_root.rglob("*.json"):
        if "previous-bundle" in path.parts:
            continue
        text = path.read_text(encoding="utf-8")
        assert "BEGIN RSA PRIVATE KEY" not in text
        assert "BEGIN OPENSSH PRIVATE KEY" not in text
        assert "/root/.ssh" not in text
