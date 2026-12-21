"""Regression tests for PRD-011 R2 CLI fixes."""

from __future__ import annotations

import re
from typing import Any

import pytest
from typer.testing import CliRunner

from qaas.consultant.cli import app
from qaas.consultant.credentials import derive_test_token, synthetic_credential_provider
from qaas.consultant.models import LaunchStep, SmokeCase, SmokeResult, StepStatus
from qaas.consultant.state import StateManager

runner = CliRunner()


def _plain_output(result: Any) -> str:
    text = re.sub(r"\x1b\[[0-9;]*m", "", result.output)
    return " ".join(text.split())


@pytest.mark.at("AT-011-01")
def test_status_launch_view_serializes_nested_models(
    cli_json: Any,
    initialized_state: object,
    state_path: object,
    instance_id: str,
    consultant_id: str,
    token: str,
) -> None:
    """Regression: status --view launch must emit plain JSON."""
    view = cli_json(
        "status",
        "--instance",
        instance_id,
        "--consultant",
        consultant_id,
        "--token",
        token,
        "--state",
        str(state_path),
        "--view",
        "launch",
    )
    assert isinstance(view["context"], dict)
    assert view["context"]["instance_id"] == instance_id
    assert isinstance(view["steps"], dict)
    for step in view["steps"].values():
        assert isinstance(step, dict)
    for capability in view["capabilities"].values():
        assert isinstance(capability, dict)


@pytest.mark.at("AT-011-02")
def test_activate_requires_confirm_instance_id(
    initialized_state: object,
    state_path: object,
    instance_id: str,
    consultant_id: str,
    token: str,
) -> None:
    """Regression: activation must require --confirm-instance-id, not just --confirm."""
    manager = StateManager(state_path)
    state = manager.load(instance_id)
    for step in LaunchStep:
        if step != LaunchStep.ACTIVATE:
            state.steps[step.value].status = StepStatus.COMPLETED
    state.smoke_history.append(
        SmokeResult(
            instance_id=instance_id,
            overall="passed",
            cases=[SmokeCase(case_id="signed_event", passed=True)],
        )
    )
    manager.persist()

    result = runner.invoke(
        app,
        [
            "activate",
            "--instance",
            instance_id,
            "--consultant",
            consultant_id,
            "--token",
            token,
            "--state",
            str(state_path),
            "--capability",
            "deterministic_webhooks",
            "--confirm",
        ],
    )
    assert result.exit_code != 0
    normalized = " ".join(str(result.exception).split())
    assert "confirm-instance-id" in normalized.lower()


@pytest.mark.at("AT-011-01")
def test_init_rejects_config_instance_id_mismatch(
    tmp_path: object,
    sample_config: object,
    instance_id: str,
    consultant_id: str,
) -> None:
    """Regression: init must reject a config instance_id mismatch."""
    other_instance = "other-instance-id"
    other_token = derive_test_token(synthetic_credential_provider(), other_instance)
    result = runner.invoke(
        app,
        [
            "init",
            "--instance",
            other_instance,
            "--consultant",
            consultant_id,
            "--token",
            other_token,
            "--config",
            str(sample_config),
            "--state",
            str(tmp_path / "state.json"),
        ],
        terminal_width=200,
    )
    assert result.exit_code != 0
    assert "does not match" in result.output


@pytest.mark.at("AT-011-04")
def test_export_requires_explicit_playbook_selection(
    initialized_state: object,
    state_path: object,
    instance_id: str,
    consultant_id: str,
    token: str,
    tmp_path: object,
) -> None:
    """Regression: export must require explicit --playbook selections."""
    result = runner.invoke(
        app,
        [
            "export",
            "--instance",
            instance_id,
            "--consultant",
            consultant_id,
            "--token",
            token,
            "--state",
            str(state_path),
            "--out",
            str(tmp_path / "out"),
        ],
    )
    assert result.exit_code != 0
    assert "--playbook is required" in _plain_output(result)


@pytest.mark.at("AT-011-01")
def test_deploy_refuses_synthetic_pass_without_instance_config(
    initialized_state: object,
    state_path: object,
    instance_id: str,
    consultant_id: str,
    token: str,
) -> None:
    """Regression: deploy must fail closed without a real InstanceConfig."""
    result = runner.invoke(
        app,
        [
            "deploy",
            "--instance",
            instance_id,
            "--consultant",
            consultant_id,
            "--token",
            token,
            "--state",
            str(state_path),
        ],
    )
    assert result.exit_code != 0
    assert "--instance-config is required" in _plain_output(result)


@pytest.mark.at("AT-011-01")
def test_preflight_refuses_synthetic_pass_without_instance_config(
    initialized_state: object,
    state_path: object,
    instance_id: str,
    consultant_id: str,
    token: str,
) -> None:
    """Regression: preflight must fail closed without a real InstanceConfig."""
    result = runner.invoke(
        app,
        [
            "preflight",
            "--instance",
            instance_id,
            "--consultant",
            consultant_id,
            "--token",
            token,
            "--state",
            str(state_path),
        ],
    )
    assert result.exit_code != 0
    assert "--instance-config is required" in _plain_output(result)


@pytest.mark.at("AT-011-02")
def test_rollback_requires_confirm_instance_id(
    cli_json: Any,
    initialized_state: object,
    state_path: object,
    instance_id: str,
    consultant_id: str,
    token: str,
) -> None:
    """Regression: rollback must require --confirm-instance-id, not just --confirm."""
    # Activate a capability first so rollback has something to do.
    manager = StateManager(state_path)
    state = manager.load(instance_id)
    for step in LaunchStep:
        if step != LaunchStep.ACTIVATE:
            state.steps[step.value].status = StepStatus.COMPLETED
    state.smoke_history.append(
        SmokeResult(
            instance_id=instance_id,
            overall="passed",
            cases=[SmokeCase(case_id="signed_event", passed=True)],
        )
    )
    manager.persist()
    cli_json(
        "activate",
        "--instance",
        instance_id,
        "--consultant",
        consultant_id,
        "--token",
        token,
        "--state",
        str(state_path),
        "--capability",
        "deterministic_webhooks",
        "--confirm",
        "--confirm-instance-id",
        instance_id,
    )

    result = runner.invoke(
        app,
        [
            "rollback",
            "--instance",
            instance_id,
            "--consultant",
            consultant_id,
            "--token",
            token,
            "--state",
            str(state_path),
            "--capability",
            "deterministic_webhooks",
            "--confirm",
        ],
    )
    assert result.exit_code != 0
    normalized = " ".join(str(result.exception).split())
    assert "confirm-instance-id" in normalized.lower()


@pytest.mark.at("AT-011-01")
def test_deploy_rejects_invalid_railway_backend(
    initialized_state: object,
    state_path: object,
    instance_id: str,
    consultant_id: str,
    token: str,
    full_instance_config: object,
) -> None:
    """Regression: deploy must reject an invalid --railway-backend value."""
    result = runner.invoke(
        app,
        [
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
            "--railway-backend",
            "invalid",
        ],
    )
    assert result.exit_code != 0
    assert "Invalid value" in result.output


@pytest.mark.at("AT-011-01")
def test_preflight_rejects_invalid_railway_backend(
    initialized_state: object,
    state_path: object,
    instance_id: str,
    consultant_id: str,
    token: str,
    full_instance_config: object,
) -> None:
    """Regression: preflight must reject an invalid --railway-backend value."""
    result = runner.invoke(
        app,
        [
            "preflight",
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
            "--railway-backend",
            "invalid",
        ],
    )
    assert result.exit_code != 0
    assert "Invalid value" in result.output


@pytest.mark.at("AT-011-01")
def test_deploy_preserves_config_project(
    cli_json: Any,
    initialized_state: object,
    state_path: object,
    instance_id: str,
    consultant_id: str,
    token: str,
    full_instance_config: object,
) -> None:
    """Regression: deploy must not overwrite context.project with the instance ID."""
    cli_json(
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
    manager = StateManager(state_path)
    state = manager.load(instance_id)
    assert state.context.project == "synthetic-client"


@pytest.mark.at("AT-011-02")
def test_teardown_requires_confirm_instance_id(
    initialized_state: object,
    state_path: object,
    instance_id: str,
    consultant_id: str,
    token: str,
) -> None:
    """Teardown must require explicit instance confirmation."""
    result = runner.invoke(
        app,
        [
            "teardown",
            "--instance",
            instance_id,
            "--consultant",
            consultant_id,
            "--token",
            token,
            "--state",
            str(state_path),
            "--confirm",
        ],
    )
    assert result.exit_code != 0
    normalized = " ".join(str(result.exception).split())
    assert "confirm-instance-id" in normalized.lower()
