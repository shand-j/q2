"""Unit tests for consultant ``install`` command (live Railway provisioning)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from typer.testing import CliRunner

from qaas.consultant.cli import app
from qaas.consultant.models import ActivationState, LaunchStep, StepStatus
from qaas.consultant.state import StateManager
from qaas.deployment.live_iac import LiveIacDriver
from qaas.deployment.models import DeploymentRecord, DeploymentStatus

runner = CliRunner()


def _plain_output(result: Any) -> str:
    text = re.sub(r"\x1b\[[0-9;]*m", "", result.output)
    return " ".join(text.split())


@pytest.fixture
def live_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Set the synthetic Railway token and explicit scope environment."""
    monkeypatch.setenv("QAAS_RAILWAY_TOKEN", "railway-test-token-12345678901234567890")
    monkeypatch.setenv("QAAS_RAILWAY_TOKEN_SCOPE", "project_environment")
    monkeypatch.setenv("RAILWAY_PROJECT_ID", "proj-uuid")
    monkeypatch.setenv("RAILWAY_ENVIRONMENT_ID", "env-uuid")
    monkeypatch.setenv("QAAS_INSTANCE_SIGNING_KEY", "ab" * 32)


def _install_args(
    instance_id: str,
    consultant_id: str,
    token: str,
    state_path: Path,
    instance_config: Path,
) -> list[str]:
    return [
        "install",
        "--instance",
        instance_id,
        "--consultant",
        consultant_id,
        "--token",
        token,
        "--state",
        str(state_path),
        "--instance-config",
        str(instance_config),
        "--railway-backend",
        "live",
        "--reviewer",
        "rev-consultant-1",
        "--confirm",
        "--confirm-instance-id",
        instance_id,
    ]


def _make_plan_proc(out_path: str) -> MagicMock:
    proc = MagicMock()
    proc.returncode = 0
    proc.stdout = ""
    proc.stderr = ""
    Path(out_path).write_text(
        json.dumps(
            {
                "kind": "railway.config.plan",
                "version": 1,
                "cliVersion": "5.57.9",
                "sourceTree": "tree-abc",
                "environmentId": "env-uuid",
                "configEtag": "etag-abc",
                "changeSetHash": "sha256:plan-123",
                "changeSet": {"version": 1, "changes": []},
                "destructive": False,
            }
        ),
        encoding="utf-8",
    )
    return proc


def _bind_native_plan(plan: Any, rendered: Any) -> Path:
    """Write a synthetic native plan artifact and bind it to ``plan``."""
    import tempfile

    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".railway-plan.json", delete=False
    ) as fh:
        fh.write(
            json.dumps(
                {
                    "kind": "railway.config.plan",
                    "version": 1,
                    "cliVersion": "5.57.9",
                    "sourceTree": "tree-abc",
                    "environmentId": "env-uuid",
                    "configEtag": "etag-abc",
                    "changeSetHash": "sha256:plan-123",
                    "changeSet": {"version": 1, "changes": []},
                    "destructive": False,
                }
            )
        )
        path = Path(fh.name)
    plan.native_plan_id = "sha256:plan-123"
    plan.native_plan_etag = "etag-abc"
    plan.native_plan_path = str(path)
    return path


def _stubbed_driver() -> MagicMock:
    """Return a MagicMock configured like a LiveIacDriver for happy-path install."""
    driver = MagicMock(spec=LiveIacDriver)
    driver.mode = "live"
    driver.token_ref = "env-ref://QAAS_RAILWAY_TOKEN"
    driver.supported_live_reads.return_value = {
        "verify_token",
        "apply_plan",
        "get_deployment",
        "list_deployments",
        "list_resources",
    }
    driver.verify_token.return_value = MagicMock(
        valid=True, scope="project_environment"
    )
    driver.list_resources.return_value = []
    driver.is_target_empty.return_value = True
    driver.generate_native_plan.side_effect = _bind_native_plan
    submitted = [
        DeploymentRecord(
            deployment_id="dep-api",
            service="control-api",
            status=DeploymentStatus.PENDING,
            image="",
            plan_digest="",
        )
    ]
    driver.apply_plan.return_value = submitted
    driver.get_deployment.return_value = DeploymentRecord(
        deployment_id="dep-api",
        service="control-api",
        status=DeploymentStatus.SUCCESS,
        image="",
        plan_digest="",
    )
    return driver


@pytest.mark.at("AT-011-01")
def test_install_requires_live_backend(
    initialized_state: Any,
    state_path: Path,
    instance_id: str,
    consultant_id: str,
    token: str,
    full_instance_config: Path,
) -> None:
    """Install must refuse non-live backends."""
    result = runner.invoke(
        app,
        [
            "install",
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
            "fake",
            "--reviewer",
            "rev-consultant-1",
        ],
        color=True,
        terminal_width=60,
    )
    assert result.exit_code != 0
    assert "requires --railway-backend live" in _plain_output(result)


@pytest.mark.at("AT-011-01")
def test_install_requires_instance_confirmation(
    initialized_state: Any,
    state_path: Path,
    instance_id: str,
    consultant_id: str,
    token: str,
    full_instance_config: Path,
    live_env: None,
) -> None:
    """Install must require exact instance id confirmation."""
    result = runner.invoke(
        app,
        [
            "install",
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
            "live",
            "--reviewer",
            "rev-consultant-1",
            "--confirm",
        ],
    )
    assert result.exit_code != 0
    assert "confirm-instance-id" in " ".join(str(result.exception).split()).lower()


@pytest.mark.at("AT-011-01")
def test_install_preflight_only_stops_before_apply(
    initialized_state: Any,
    state_path: Path,
    instance_id: str,
    consultant_id: str,
    token: str,
    full_instance_config: Path,
    live_env: None,
) -> None:
    """--preflight-only must render, plan, and report readiness without applying."""
    base = _install_args(
        instance_id, consultant_id, token, state_path, full_instance_config
    )
    stub = _stubbed_driver()
    temporary_paths: list[Path] = []

    def bind_plan(plan: Any, rendered: Any) -> Path:
        path = _bind_native_plan(plan, rendered)
        temporary_paths.append(path)
        return path

    stub.generate_native_plan.side_effect = bind_plan
    with patch("qaas.consultant.cli.LiveIacDriver", return_value=stub):
        result = runner.invoke(app, [*base, "--preflight-only"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["preflight_only"] is True
    assert payload["applied"] is False
    assert payload["plan_digest"] is not None
    assert payload["native_plan_id"] == "sha256:plan-123"
    assert payload["native_plan_etag"] == "etag-abc"
    assert payload["readiness"]["passed"] is True
    stub.apply_plan.assert_not_called()
    assert len(temporary_paths) == 1
    assert not temporary_paths[0].exists()

    manager = StateManager(state_path)
    state = manager.load(instance_id)
    assert state.steps[LaunchStep.DEPLOY.value].status == StepStatus.COMPLETED
    assert state.context.activation_state != ActivationState.DEPLOYED


@pytest.mark.at("AT-011-01")
def test_install_applies_plan_and_polls_deployments(
    initialized_state: Any,
    state_path: Path,
    instance_id: str,
    consultant_id: str,
    token: str,
    full_instance_config: Path,
    live_env: None,
) -> None:
    """Install must apply the saved plan and poll deployment IDs to SUCCESS."""
    stub = _stubbed_driver()
    with patch("qaas.consultant.cli.LiveIacDriver", return_value=stub):
        result = runner.invoke(
            app,
            _install_args(
                instance_id, consultant_id, token, state_path, full_instance_config
            ),
        )

    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["preflight_only"] is False
    assert payload["applied"] is True
    assert payload["native_plan_id"] == "sha256:plan-123"
    assert payload["native_plan_etag"] == "etag-abc"
    assert payload["deployments"] == ["dep-api"]
    assert payload["health_evidence"]["status"] == "SUCCESS"

    manager = StateManager(state_path)
    state = manager.load(instance_id)
    assert state.steps[LaunchStep.DEPLOY.value].status == StepStatus.COMPLETED
    assert state.context.activation_state == ActivationState.DEPLOYED


@pytest.mark.at("AT-011-01")
def test_install_fails_when_deployment_does_not_succeed(
    initialized_state: Any,
    state_path: Path,
    instance_id: str,
    consultant_id: str,
    token: str,
    full_instance_config: Path,
    live_env: None,
) -> None:
    """Install must mark DEPLOY failed if a deployment never reaches SUCCESS."""
    base = _install_args(
        instance_id, consultant_id, token, state_path, full_instance_config
    )
    stub = _stubbed_driver()
    stub.get_deployment.return_value = DeploymentRecord(
        deployment_id="dep-api",
        service="control-api",
        status=DeploymentStatus.FAILED,
        image="",
        plan_digest="",
    )
    with patch("qaas.consultant.cli.LiveIacDriver", return_value=stub):
        result = runner.invoke(app, [*base, "--apply-timeout", "0.1"])

    assert result.exit_code != 0
    manager = StateManager(state_path)
    state = manager.load(instance_id)
    assert state.steps[LaunchStep.DEPLOY.value].status == StepStatus.FAILED


@pytest.mark.at("AT-011-01")
def test_install_fails_when_target_not_empty(
    initialized_state: Any,
    state_path: Path,
    instance_id: str,
    consultant_id: str,
    token: str,
    full_instance_config: Path,
    live_env: None,
) -> None:
    """Clean install must refuse a target that already has live resources."""
    base = _install_args(
        instance_id, consultant_id, token, state_path, full_instance_config
    )
    stub = _stubbed_driver()
    stub.is_target_empty.return_value = False
    with patch("qaas.consultant.cli.LiveIacDriver", return_value=stub):
        result = runner.invoke(app, base)

    assert result.exit_code != 0
    assert "not empty" in result.output


@pytest.mark.at("AT-011-01")
def test_install_writes_plan_artifacts(
    initialized_state: Any,
    state_path: Path,
    instance_id: str,
    consultant_id: str,
    token: str,
    full_instance_config: Path,
    tmp_path: Path,
    live_env: None,
) -> None:
    """Install with --plan-out must write saved plan and approval files."""
    base = _install_args(
        instance_id, consultant_id, token, state_path, full_instance_config
    )
    stub = _stubbed_driver()
    temporary_paths: list[Path] = []

    def bind_plan(plan: Any, rendered: Any) -> Path:
        path = _bind_native_plan(plan, rendered)
        temporary_paths.append(path)
        return path

    stub.generate_native_plan.side_effect = bind_plan
    with patch("qaas.consultant.cli.LiveIacDriver", return_value=stub):
        result = runner.invoke(
            app, [*base, "--preflight-only", "--plan-out", str(tmp_path / "plans")]
        )
    assert result.exit_code == 0, result.output
    assert (tmp_path / "plans" / "saved-plan.json").is_file()
    assert (tmp_path / "plans" / "plan-approval.json").is_file()
    assert (tmp_path / "plans" / "native-plan.json").is_file()
    assert len(temporary_paths) == 1
    assert not temporary_paths[0].exists()


@pytest.mark.at("AT-011-01")
def test_install_passes_source_build_options(
    initialized_state: Any,
    state_path: Path,
    instance_id: str,
    consultant_id: str,
    token: str,
    full_instance_config: Path,
    live_env: None,
) -> None:
    """Install must expose and forward source-build mode/commit-sha options."""
    base = _install_args(
        instance_id, consultant_id, token, state_path, full_instance_config
    )
    stub = _stubbed_driver()
    with patch("qaas.consultant.cli.LiveIacDriver", return_value=stub):
        result = runner.invoke(
            app,
            [
                *base,
                "--preflight-only",
                "--source-build-mode",
                "github",
                "--source-build-commit-sha",
                "abcd" * 10,
            ],
        )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["readiness"]["passed"] is True
    # The readiness report should include the source-build commit check.
    check_ids = {i["check_id"] for i in payload["readiness"]["issues"]}
    assert "source_build.commit_sha" in check_ids


@pytest.mark.at("AT-011-01")
def test_install_expected_plan_digest_match_proceeds(
    initialized_state: Any,
    state_path: Path,
    instance_id: str,
    consultant_id: str,
    token: str,
    full_instance_config: Path,
    live_env: None,
) -> None:
    """Matching --expected-plan-digest must allow apply and mark DEPLOYED."""
    base = _install_args(
        instance_id, consultant_id, token, state_path, full_instance_config
    )
    stub = _stubbed_driver()

    # Capture the deterministic plan digest from a preflight run.
    with patch("qaas.consultant.cli.LiveIacDriver", return_value=stub):
        preflight = runner.invoke(app, [*base, "--preflight-only"])
    assert preflight.exit_code == 0, preflight.output
    expected_digest = json.loads(preflight.output)["plan_digest"]

    # Re-run install with the captured digest; apply should proceed.
    with patch("qaas.consultant.cli.LiveIacDriver", return_value=stub):
        result = runner.invoke(app, [*base, "--expected-plan-digest", expected_digest])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["applied"] is True
    assert payload["plan_digest"] == expected_digest
    stub.apply_plan.assert_called_once()

    manager = StateManager(state_path)
    state = manager.load(instance_id)
    assert state.context.activation_state == ActivationState.DEPLOYED


@pytest.mark.at("AT-011-01")
def test_install_expected_plan_digest_mismatch_prevents_apply(
    initialized_state: Any,
    state_path: Path,
    instance_id: str,
    consultant_id: str,
    token: str,
    full_instance_config: Path,
    live_env: None,
) -> None:
    """Mismatching --expected-plan-digest must fail before apply is invoked."""
    base = _install_args(
        instance_id, consultant_id, token, state_path, full_instance_config
    )
    stub = _stubbed_driver()
    with patch("qaas.consultant.cli.LiveIacDriver", return_value=stub):
        result = runner.invoke(
            app,
            [
                *base,
                "--expected-plan-digest",
                "sha256:wrong",
            ],
        )

    assert result.exit_code != 0
    assert "not match expected plan digest" in result.output
    stub.apply_plan.assert_not_called()

    manager = StateManager(state_path)
    state = manager.load(instance_id)
    assert state.steps[LaunchStep.DEPLOY.value].status == StepStatus.FAILED
    assert state.context.activation_state != ActivationState.DEPLOYED
