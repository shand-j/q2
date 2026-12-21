"""AT-011-02: smoke pack and progressive activation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from qaas.consultant.cli import app
from qaas.consultant.models import Capability
from qaas.consultant.state import StateManager

runner = CliRunner()


@pytest.fixture
def configured_state(
    cli_json: Any,
    initialized_state: object,
    state_path: Path,
    instance_id: str,
    consultant_id: str,
    token: str,
    full_instance_config: Path,
) -> StateManager:
    """Run deploy and configure steps, leaving the state ready for smoke."""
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
    for area, payload in [
        ("identity", "{}"),
        (
            "webhooks",
            json.dumps(
                {
                    "provider": "github",
                    "endpoint": "https://e/webhook",
                    "secret_ref": "secret://s",
                }
            ),
        ),
        (
            "connectors",
            json.dumps(
                {
                    "connection_id": "gh",
                    "source_kind": "github",
                    "read_only": True,
                    "checkpoint_id": "c1",
                }
            ),
        ),
        ("profiles", json.dumps({"profile_id": "p1"})),
    ]:
        cli_json(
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
    return StateManager(state_path)


@pytest.mark.at("AT-011-02")
def test_smoke_pack_passes_before_activation(
    cli_json: Any,
    configured_state: StateManager,
    instance_id: str,
    consultant_id: str,
    token: str,
    tmp_path: Path,
) -> None:
    export_root = tmp_path / "exports"
    export_root.mkdir()
    out = cli_json(
        "smoke",
        "--instance",
        instance_id,
        "--consultant",
        consultant_id,
        "--token",
        token,
        "--state",
        str(configured_state.state_path),
        "--export-root",
        str(export_root),
        "--synthetic-smoke",
    )
    assert out["overall"] == "passed"
    assert {c["case_id"] for c in out["cases"]} == {
        "signed_event",
        "duplicate_replay",
        "unit_sample",
        "api_sample",
        "browser_sample",
        "cancellation",
        "evidence_export",
        "teardown_rehearsal",
    }
    state = configured_state.load(instance_id)
    assert state.steps["smoke"].status == "completed"


@pytest.mark.at("AT-011-02")
def test_smoke_pack_fails_closed(
    cli_json: Any,
    configured_state: StateManager,
    instance_id: str,
    consultant_id: str,
    token: str,
    tmp_path: Path,
) -> None:
    export_root = tmp_path / "exports"
    export_root.mkdir()
    out = cli_json(
        "smoke",
        "--instance",
        instance_id,
        "--consultant",
        consultant_id,
        "--token",
        token,
        "--state",
        str(configured_state.state_path),
        "--export-root",
        str(export_root),
        "--synthetic-smoke",
        "--fail-case",
        "signed_event",
    )
    assert out["overall"] == "failed"
    signed = next(c for c in out["cases"] if c["case_id"] == "signed_event")
    assert signed["passed"] is False
    state = configured_state.load(instance_id)
    assert state.steps["smoke"].status == "failed"


@pytest.mark.at("AT-011-02")
def test_progressive_activation_with_gates(
    cli_json: Any,
    configured_state: StateManager,
    instance_id: str,
    consultant_id: str,
    token: str,
    tmp_path: Path,
) -> None:
    export_root = tmp_path / "exports"
    export_root.mkdir()
    cli_json(
        "smoke",
        "--instance",
        instance_id,
        "--consultant",
        consultant_id,
        "--token",
        token,
        "--state",
        str(configured_state.state_path),
        "--export-root",
        str(export_root),
        "--synthetic-smoke",
    )
    for capability in [
        Capability.DETERMINISTIC_WEBHOOKS,
        Capability.SCHEDULES,
        Capability.DETERMINISTIC_GENERATORS,
        Capability.PROPOSAL_ONLY_AGENTS,
    ]:
        out = cli_json(
            "activate",
            "--instance",
            instance_id,
            "--consultant",
            consultant_id,
            "--token",
            token,
            "--state",
            str(configured_state.state_path),
            "--capability",
            capability.value,
            "--confirm",
            "--confirm-instance-id",
            instance_id,
        )
        assert out["state"] == "active"

    state = configured_state.load(instance_id)
    assert state.context.activation_state == "operational"
    assert state.steps["activate"].status == "completed"


@pytest.mark.at("AT-011-02")
def test_activation_blocked_without_smoke(
    configured_state: StateManager,
    instance_id: str,
    consultant_id: str,
    token: str,
) -> None:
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
            str(configured_state.state_path),
            "--capability",
            Capability.DETERMINISTIC_WEBHOOKS.value,
            "--confirm",
            "--confirm-instance-id",
            instance_id,
        ],
    )
    assert result.exit_code != 0
    assert "smoke" in str(result.exception).lower()


@pytest.mark.at("AT-011-02")
def test_rollback_disables_only_selected_capability_chain(
    cli_json: Any,
    configured_state: StateManager,
    instance_id: str,
    consultant_id: str,
    token: str,
    tmp_path: Path,
) -> None:
    export_root = tmp_path / "exports"
    export_root.mkdir()
    cli_json(
        "smoke",
        "--instance",
        instance_id,
        "--consultant",
        consultant_id,
        "--token",
        token,
        "--state",
        str(configured_state.state_path),
        "--export-root",
        str(export_root),
        "--synthetic-smoke",
    )
    for capability in [
        Capability.DETERMINISTIC_WEBHOOKS,
        Capability.SCHEDULES,
        Capability.DETERMINISTIC_GENERATORS,
        Capability.PROPOSAL_ONLY_AGENTS,
    ]:
        cli_json(
            "activate",
            "--instance",
            instance_id,
            "--consultant",
            consultant_id,
            "--token",
            token,
            "--state",
            str(configured_state.state_path),
            "--capability",
            capability.value,
            "--confirm",
            "--confirm-instance-id",
            instance_id,
        )

    out = cli_json(
        "rollback",
        "--instance",
        instance_id,
        "--consultant",
        consultant_id,
        "--token",
        token,
        "--state",
        str(configured_state.state_path),
        "--capability",
        Capability.SCHEDULES.value,
        "--confirm",
        "--confirm-instance-id",
        instance_id,
    )
    assert out["state"] == "rolled_back"

    state = configured_state.load(instance_id)
    assert state.capabilities["schedules"].state == "rolled_back"
    assert state.capabilities["deterministic_generators"].state == "rolled_back"
    assert state.capabilities["proposal_only_agents"].state == "rolled_back"
    assert state.capabilities["deterministic_webhooks"].state == "active"
