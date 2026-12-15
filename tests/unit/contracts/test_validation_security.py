"""AT-001-02 secret redaction and cross-field policy validation tests."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from qaas.contracts import REDACTED, validate_contract, validate_x_qaas
from qaas.contracts.redaction import is_sensitive_key, redact_text
from qaas.contracts.validation import normalize_contract_name


@pytest.fixture
def base_config(fixtures_root: Path) -> dict[str, Any]:
    return json.loads((fixtures_root / "valid/instance-config.json").read_text())


@pytest.mark.at("AT-001-02")
def test_literal_model_token_fails_and_is_redacted_everywhere(
    base_config: dict[str, Any],
) -> None:
    literal_token = "sk-synthetic-AT00102-secret-value-0123456789abcdef"
    payload = copy.deepcopy(base_config)
    payload["inference_profile"]["chat_route"] = {
        "provider": "synthetic-llm",
        "endpoint": "https://llm.synthetic.example/v1",
        "model": "synthetic-chat",
        "secret_ref": "secret://railway/model-token",
        "residency": "us",
        "model_token": literal_token,
    }
    result = validate_contract("InstanceConfig", payload)
    assert not result.valid
    assert "plaintext_secret_forbidden" in {e.code for e in result.errors}
    rendered = result.model_dump_json()
    assert literal_token not in rendered
    assert "0123456789abcdef" not in rendered
    assert REDACTED in rendered or "forbidden" in rendered


@pytest.mark.at("AT-001-02")
@pytest.mark.parametrize(
    "key",
    ["token", "password", "secret", "api_key", "private_key", "client_secret"],
)
def test_all_plaintext_credential_keys_are_rejected_and_redacted(
    base_config: dict[str, Any], key: str
) -> None:
    secret_value = f"synthetic-{key}-value-987654321"
    payload = copy.deepcopy(base_config)
    payload["connectors"][0][key] = secret_value
    result = validate_contract("InstanceConfig", payload)
    assert not result.valid
    assert "plaintext_secret_forbidden" in {e.code for e in result.errors}
    assert secret_value not in result.model_dump_json()


@pytest.mark.at("AT-001-02")
def test_secret_refs_and_ref_suffix_keys_are_permitted(
    base_config: dict[str, Any],
) -> None:
    assert is_sensitive_key("secret_ref") is False
    assert is_sensitive_key("token_ref") is False
    assert is_sensitive_key("api_key_ref") is False
    assert is_sensitive_key("model_token") is True
    assert is_sensitive_key("private_key") is True
    result = validate_contract("InstanceConfig", base_config)
    assert result.valid


@pytest.mark.at("AT-001-02")
def test_token_patterns_inside_arbitrary_strings_are_redacted() -> None:
    raw = (
        "Authorization failed for Bearer syntheticjwt.abcdef123456 "
        "and sk-ant-abcdef1234567890"
    )
    cleaned = redact_text(raw)
    assert "syntheticjwt.abcdef123456" not in cleaned
    assert "sk-ant-abcdef1234567890" not in cleaned


@pytest.mark.at("AT-001-02")
@pytest.mark.parametrize("version", ["2.0.0", "0.9.0", "latest", "1"])
def test_unknown_schema_majors_rejected(
    base_config: dict[str, Any], version: str
) -> None:
    payload = copy.deepcopy(base_config)
    payload["schema_version"] = version
    result = validate_contract("InstanceConfig", payload)
    assert not result.valid
    assert "unsupported_schema_major" in {e.code for e in result.errors}


@pytest.mark.at("AT-001-02")
def test_agent_authoring_defaults_false_and_cannot_be_enabled(
    base_config: dict[str, Any],
) -> None:
    assert base_config["feature_flags"]["agent_authoring"] is False
    payload = copy.deepcopy(base_config)
    payload["feature_flags"]["agent_authoring"] = True
    result = validate_contract("InstanceConfig", payload)
    assert not result.valid
    assert any("agent_authoring" in e.message for e in result.errors)


@pytest.mark.at("AT-001-02")
def test_private_sandbox_profile_requires_narrow_instance_approval(
    base_config: dict[str, Any],
) -> None:
    payload = copy.deepcopy(base_config)
    payload["network_policy"]["sandbox_profile"] = "PRIVATE"
    payload["execution_policy"]["sandbox_profile"] = "PRIVATE"
    result = validate_contract("InstanceConfig", payload)
    assert not result.valid
    assert any("PRIVATE sandbox_profile" in e.message for e in result.errors)


@pytest.mark.at("AT-001-02")
def test_x_qaas_enforces_temporal_owner_and_disabled_agents(
    fixtures_root: Path,
) -> None:
    valid = json.loads((fixtures_root / "valid/x-qaas.json").read_text())
    assert validate_x_qaas(valid).valid
    for key, bad_value in (
        ("outerRetryOwner", "langgraph"),
        ("agentsEnabled", True),
        ("forbidProviderControlAccess", False),
    ):
        broken = {**valid, key: bad_value}
        assert not validate_x_qaas(broken).valid


@pytest.mark.at("AT-001-02")
def test_non_object_payload_and_name_aliases(base_config: dict[str, Any]) -> None:
    assert normalize_contract_name("instance-config.json") == "InstanceConfig"
    assert normalize_contract_name("run_spec") == "RunSpec"
    assert normalize_contract_name("evidence-bundle") == "EvidenceBundle"
    assert normalize_contract_name("knowledge_record") == "KnowledgeRecord"
    with pytest.raises(KeyError):
        normalize_contract_name("unknown-contract")

    result = validate_contract("InstanceConfig", ["not", "an", "object"])
    assert not result.valid
    assert result.errors[0].code == "invalid_type"
    assert validate_contract("InstanceConfig", base_config).valid
