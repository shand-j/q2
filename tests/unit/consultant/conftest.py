"""Shared fixtures for PRD-011 consultant tests."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from qaas.consultant.cli import app
from qaas.consultant.credentials import (
    CREDENTIAL_ENV_VAR,
    derive_test_token,
    synthetic_credential_provider,
)
from qaas.consultant.models import LaunchState
from qaas.consultant.state import StateManager

runner = CliRunner()


@pytest.fixture(autouse=True)
def _set_test_master_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """Set the synthetic master key for all CLI invocations in this module."""
    monkeypatch.setenv(CREDENTIAL_ENV_VAR, "synthetic-test-master-key-32bytes")


@pytest.fixture
def cli_json() -> Any:
    """Return a helper that invokes the consultant CLI and parses JSON."""

    def _invoke(*args: str) -> dict[str, Any]:
        result = runner.invoke(app, list(args))
        assert result.exit_code == 0, f"CLI failed: {result.output}\n{result.exception}"
        return json.loads(result.output)

    return _invoke


@pytest.fixture
def token(instance_id: str) -> str:
    """Return the expected consultant token for the default test instance."""
    return derive_test_token(synthetic_credential_provider(), instance_id)


@pytest.fixture
def sample_config(tmp_path: Path) -> Path:
    """Write a minimal valid instance configuration and return its path."""
    config = {
        "instance_id": "11111111-1111-4111-8111-111111111111",
        "project": "synthetic-client",
        "environment": "validation",
        "region": "us-west",
        "workspace_owner": "consultancy",
        "blueprint_version": "1.0.0",
    }
    path = tmp_path / "instance-config.json"
    path.write_text(json.dumps(config), encoding="utf-8")
    return path


@pytest.fixture
def full_instance_config(tmp_path: Path) -> Path:
    """Return the path to a full valid InstanceConfig fixture."""
    source = (
        Path.cwd()
        / "tests"
        / "fixtures"
        / "contracts"
        / "valid"
        / "instance-config.json"
    )
    path = tmp_path / "full-instance-config.json"
    path.write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
    return path


@pytest.fixture
def instance_id() -> str:
    """Default synthetic instance id."""
    return "11111111-1111-4111-8111-111111111111"


@pytest.fixture
def consultant_id() -> str:
    """Default synthetic consultant id."""
    return "consultant-synthetic-1"


@pytest.fixture
def state_path(tmp_path: Path) -> Path:
    """Return a temporary launch state path."""
    return tmp_path / "consultant-state.json"


@pytest.fixture
def initialized_state(
    tmp_path: Path,
    sample_config: Path,
    state_path: Path,
    instance_id: str,
    consultant_id: str,
    token: str,
) -> LaunchState:
    """Create a launch state and run the frame step."""
    result = runner.invoke(
        app,
        [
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
        ],
    )
    assert result.exit_code == 0, result.output
    manager = StateManager(state_path)
    return manager.load(instance_id)
