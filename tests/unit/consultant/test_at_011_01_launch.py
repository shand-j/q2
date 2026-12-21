"""AT-011-01: consultant launch workflow."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from qaas.consultant.cli import app
from qaas.consultant.state import StateManager

runner = CliRunner()


@pytest.mark.at("AT-011-01")
def test_init_validates_config_and_displays_context(
    cli_json: Any,
    tmp_path: Path,
    sample_config: Path,
    instance_id: str,
    consultant_id: str,
    token: str,
) -> None:
    state_path = tmp_path / "state.json"
    context = cli_json(
        "init",
        "--instance",
        instance_id,
        "--consultant",
        consultant_id,
        "--token",
        token,
        "--config",
        str(sample_config),
        "--state",
        str(state_path),
    )
    assert context["instance_id"] == instance_id
    assert context["config_digest"]
    assert context["consultant_id"] == consultant_id
    assert state_path.is_file()


@pytest.mark.at("AT-011-01")
def test_validate_and_init_accept_canonical_hosting_config(
    cli_json: Any,
    tmp_path: Path,
    full_instance_config: Path,
    instance_id: str,
    consultant_id: str,
    token: str,
) -> None:
    validation = cli_json("validate", "--config", str(full_instance_config))
    assert validation["valid"] is True
    assert validation["config_digest"]

    context = cli_json(
        "init",
        "--instance",
        instance_id,
        "--consultant",
        consultant_id,
        "--token",
        token,
        "--config",
        str(full_instance_config),
        "--state",
        str(tmp_path / "canonical-state.json"),
    )
    assert context["project"] == "synthetic-engagement-alpha"
    assert context["environment"] == "validation"
    assert context["region"] == "us-west1"
    assert context["workspace_owner"] == "consultancy"


@pytest.mark.at("AT-011-01")
def test_validate_rejects_missing_required_fields(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"project": "x"}), encoding="utf-8")
    result = runner.invoke(app, ["validate", "--config", str(bad)])
    assert result.exit_code != 0
    assert "instance_id" in result.output


@pytest.mark.at("AT-011-01")
def test_deploy_records_explicit_instance_context(
    cli_json: Any,
    initialized_state: object,
    state_path: Path,
    instance_id: str,
    consultant_id: str,
    token: str,
    full_instance_config: Path,
) -> None:
    out = cli_json(
        "deploy",
        "--instance",
        instance_id,
        "--consultant",
        consultant_id,
        "--token",
        token,
        "--state",
        str(state_path),
        "--instance-config",
        str(full_instance_config),
    )
    assert out["instance_id"] == instance_id
    assert out["passed"] is True
    assert any("control-api" in r for r in out["resources"])
    manager = StateManager(state_path)
    state = manager.load(instance_id)
    assert state.steps["deploy"].status == "completed"


@pytest.mark.at("AT-011-01")
def test_configure_webhooks_connectors_profiles(
    cli_json: Any,
    initialized_state: object,
    state_path: Path,
    instance_id: str,
    consultant_id: str,
    token: str,
) -> None:
    webhook_payload = json.dumps(
        {
            "provider": "github",
            "endpoint": "https://example.com/webhook",
            "secret_ref": "secret://webhook-secret",
            "event_types": ["push", "pull_request"],
        }
    )
    connector_payload = json.dumps(
        {
            "connection_id": "github-main",
            "source_kind": "github",
            "read_only": True,
            "filters": {"repositories": ["synthetic/repo"]},
            "checkpoint_id": "cursor-1",
            "minimized_fields": ["sender.email"],
        }
    )
    profile_payload = json.dumps(
        {
            "profile_id": "sprint-runner",
            "runner_profile_ref": "profile://sprint-runner",
            "budget_usd": 50.0,
        }
    )
    for area, payload in [
        ("identity", "{}"),
        ("webhooks", webhook_payload),
        ("connectors", connector_payload),
        ("profiles", profile_payload),
    ]:
        out = cli_json(
            "configure",
            "--instance",
            instance_id,
            "--consultant",
            consultant_id,
            "--token",
            token,
            "--area",
            area,
            "--payload",
            payload,
            "--state",
            str(state_path),
        )
        assert out["area"] == area
        assert out["status"] == "configured"

    manager = StateManager(state_path)
    state = manager.load(instance_id)
    assert state.steps["identity_secrets"].status == "completed"
    assert state.steps["webhooks"].status == "completed"
    assert state.steps["connectors"].status == "completed"
    assert state.steps["profiles"].status == "completed"
    assert "github" in state.webhooks
    assert "github-main" in state.connectors
    assert "sprint-runner" in state.profiles


@pytest.mark.at("AT-011-01")
def test_connector_must_be_read_only(
    initialized_state: object,
    state_path: Path,
    instance_id: str,
    consultant_id: str,
    token: str,
) -> None:
    payload = json.dumps(
        {"connection_id": "bad", "source_kind": "github", "read_only": False}
    )
    result = runner.invoke(
        app,
        [
            "configure",
            "--instance",
            instance_id,
            "--consultant",
            consultant_id,
            "--token",
            token,
            "--area",
            "connectors",
            "--payload",
            payload,
            "--state",
            str(state_path),
        ],
    )
    assert result.exit_code != 0
    assert "read-only" in result.output
