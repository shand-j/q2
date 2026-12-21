"""Tests for the interactive client launch wizard."""

from __future__ import annotations

import json
import re
import subprocess
import uuid
from pathlib import Path
from typing import Any

import pytest
from typer.main import get_command
from typer.testing import CliRunner

from qaas.consultant.cli import app
from qaas.consultant.launch import (
    LaunchInputs,
    collect_launch_inputs,
    load_launch_inputs,
    prepare_launch,
)
from qaas.consultant.live_launch import apply_launch
from qaas.deployment.errors import DeploymentError, PreflightFailedError
from qaas.deployment.render import load_instance_config

REPO_ROOT = Path(__file__).resolve().parents[3]
RUNNER_DIGEST = "sha256:" + "a" * 64
LIVE_PLAN_DIGEST = "sha256:" + "f" * 64
runner = CliRunner()


def _plain_output(result: Any) -> str:
    text = re.sub(r"\x1b\[[0-9;]*m", "", result.output)
    return " ".join(text.split())


def _prompt_values(instance_id: str) -> dict[str, str]:
    return {
        "Client short name (lowercase letters, numbers, hyphens)": "client-alpha",
        "Engagement instance UUID": instance_id,
        "Railway workspace name": "client-workspace",
        "Client repository or project (owner/repository)": "client-org/payments",
        "Read-only repository HTTPS endpoint": (
            "https://github.com/client-org/payments.git"
        ),
        "Approved client test destinations (comma-separated host:port)": (
            "tests.client.example:443"
        ),
        "Approved runner image with @sha256: digest": (
            f"ghcr.io/shand-j/q2/client-qe-runner@{RUNNER_DIGEST}"
        ),
        "Runner signature reference (sigstore:// or hmac://)": (
            "sigstore://client-org/qe-runner/v1"
        ),
        "Deployment reviewer ID": "reviewer-client-1",
        "Deployment reviewer identity": "client.qe.lead@example.com",
        "Railway project ID": "11111111-1111-4111-8111-111111111111",
        "Railway environment ID": "22222222-2222-4222-8222-222222222222",
    }


def _collect_with_script(*, apply: bool = False) -> tuple[LaunchInputs, list[str]]:
    instance_id = str(uuid.uuid4())
    values = _prompt_values(instance_id)
    responses: list[str] = []

    def fake_prompt(text: str, default: Any = None, **_: Any) -> Any:
        answer = values.get(text, default)
        if answer is None:
            raise AssertionError(f"unexpected required prompt: {text}")
        responses.append(str(answer))
        return answer

    inputs = collect_launch_inputs(repo_root=REPO_ROOT, prompt=fake_prompt, apply=apply)
    assert len(responses) >= 35
    return inputs, responses


def _collect(*, apply: bool = False) -> LaunchInputs:
    return _collect_with_script(apply=apply)[0]


@pytest.mark.at("AT-011-01")
def test_interactive_inputs_replace_all_template_scope() -> None:
    inputs = _collect()
    config = inputs.instance_config
    assert config.instance_id != "11111111-1111-4111-8111-111111111111"
    assert config.hosting.project == "q2-client-alpha"
    assert config.hosting.workspace == "client-workspace"
    assert config.sources[0].repository_or_project == "client-org/payments"
    assert config.connectors[0].instance_id == config.instance_id
    assert config.runner_profiles[0].image_digest == RUNNER_DIGEST
    assert config.reviewers[0].reviewer_id == "reviewer-client-1"
    assert {p.policy_id for p in config.network_policy.egress_policies} == {
        "egress-runner"
    }
    assert all(
        item.instance_id == config.instance_id for item in config.resource_inventory
    )
    assert all(
        item.project == config.hosting.project for item in config.resource_inventory
    )
    assert not config.feature_flags.agent_authoring
    assert not config.inference_profile.enabled


@pytest.mark.at("AT-011-01")
def test_interactive_apply_collects_target_and_secret_references() -> None:
    inputs = _collect(apply=True)
    assert inputs.railway_project_id == "11111111-1111-4111-8111-111111111111"
    assert inputs.railway_environment_id == "22222222-2222-4222-8222-222222222222"
    assert inputs.railway_token_ref == "env-ref://QAAS_RAILWAY_TOKEN"
    assert inputs.signing_key_ref == "env-ref://QAAS_INSTANCE_SIGNING_KEY"


@pytest.mark.at("AT-011-01")
def test_prepare_launch_writes_validated_iac_and_ai_handoff(tmp_path: Path) -> None:
    inputs = _collect()
    output_dir = tmp_path / "client-launch"
    artifacts = prepare_launch(inputs, output_dir, repo_root=REPO_ROOT)

    assert artifacts.preflight_passed
    assert artifacts.deployment_status == "prepared"
    assert artifacts.config_digest.startswith("sha256:")
    for path in (
        artifacts.config_path,
        artifacts.inputs_path,
        artifacts.rendered_path,
        artifacts.graph_path,
        artifacts.offline_plan_path,
        artifacts.handoff_path,
        output_dir / "blueprint-config.json",
        output_dir / "offline-preflight.json",
    ):
        assert path.is_file(), path

    raw = json.loads(artifacts.config_path.read_text(encoding="utf-8"))
    parsed = load_instance_config(raw)
    assert parsed.instance_id == inputs.instance_config.instance_id
    graph = json.loads(artifacts.graph_path.read_text(encoding="utf-8"))
    assert graph
    assert inputs.source_build_commit_sha in json.dumps(graph)
    rendered = json.loads(artifacts.rendered_path.read_text(encoding="utf-8"))
    assert rendered["config"]["sourceBuildMode"] == "github"
    assert rendered["config"]["sourceBuildCommitSha"] == inputs.source_build_commit_sha
    handoff = artifacts.handoff_path.read_text(encoding="utf-8")
    assert "Continue the Q2 Railway client launch" in handoff
    assert "--apply --yes" in handoff
    assert str(artifacts.inputs_path) in handoff
    assert "QAAS_CONSULTANT_MASTER_KEY" in handoff

    resumed = load_launch_inputs(artifacts.inputs_path)
    assert resumed == inputs
    assert "QAAS_CONSULTANT_MASTER_KEY" not in artifacts.inputs_path.read_text(
        encoding="utf-8"
    )


@pytest.mark.at("AT-011-01")
def test_cli_launch_runs_interactive_terminal_prompts(tmp_path: Path) -> None:
    inputs, responses = _collect_with_script()
    output_dir = tmp_path / "interactive-launch"
    result = runner.invoke(
        app,
        ["launch", "--output-dir", str(output_dir)],
        input="\n".join(responses) + "\n",
    )
    assert result.exit_code == 0, result.output
    assert "Client short name" in result.output
    assert "Approved runner image" in result.output
    assert "Deployment reviewer ID" in result.output
    assert "AI handoff prompt:" in result.output
    saved = json.loads(
        (output_dir / "instance-config.json").read_text(encoding="utf-8")
    )
    assert saved["instance_id"] == inputs.instance_config.instance_id
    assert saved["hosting"]["workspace"] == "client-workspace"


@pytest.mark.at("AT-011-01")
def test_real_install_cli_exposes_wizard_contract() -> None:
    result = runner.invoke(app, ["install", "--help"], terminal_width=200)
    assert result.exit_code == 0, result.output
    root_command = get_command(app)
    install_command = root_command.commands["install"]
    options = {
        option for parameter in install_command.params for option in parameter.opts
    }
    for option in (
        "--instance-config",
        "--railway-backend",
        "--token-ref",
        "--reviewer",
        "--signing-key-ref",
        "--confirm-instance-id",
        "--plan-out",
        "--preflight-only",
        "--source-build-mode",
        "--source-build-commit-sha",
        "--expected-plan-digest",
        "--allow-seeded-shared-variables",
    ):
        assert option in options


@pytest.mark.at("AT-011-01")
def test_cli_launch_resumes_answers_without_interaction(tmp_path: Path) -> None:
    inputs = _collect()
    answers = tmp_path / "answers.json"
    answers.write_text(
        json.dumps(inputs.model_dump(mode="json"), indent=2), encoding="utf-8"
    )
    output_dir = tmp_path / "cli-launch"
    result = runner.invoke(
        app,
        [
            "launch",
            "--answers",
            str(answers),
            "--output-dir",
            str(output_dir),
        ],
    )
    assert result.exit_code == 0, result.output
    assert "Client launch artifacts:" in result.output
    assert "Deployment status: prepared" in result.output
    assert "AI handoff prompt:" in result.output
    assert (output_dir / "railway-graph.json").is_file()
    assert (output_dir / "ai-handoff.txt").is_file()


@pytest.mark.at("AT-011-01")
def test_cli_apply_requires_exact_instance_confirmation(tmp_path: Path) -> None:
    inputs = _collect(apply=True)
    answers = tmp_path / "answers.json"
    answers.write_text(inputs.model_dump_json(), encoding="utf-8")
    result = runner.invoke(
        app,
        [
            "launch",
            "--answers",
            str(answers),
            "--output-dir",
            str(tmp_path / "launch"),
            "--apply",
            "--yes",
            "--confirm-instance-id",
            "wrong-instance",
        ],
    )
    assert result.exit_code != 0
    assert "must exactly match" in result.output


def _secret_values() -> dict[str, str]:
    return {
        "QAAS_CONSULTANT_ID": "consultant-live-1",
        "QAAS_CONSULTANT_MASTER_KEY": "synthetic-live-master-key",
        "QAAS_RAILWAY_TOKEN": "railway-operator-secret",
        "QAAS_INSTANCE_SIGNING_KEY": "cd" * 32,
        "RAILWAY_BROKER_TOKEN": "railway-broker-secret",
        "QAAS_BROKER_SERVICE_TOKEN": "broker-service-secret-24-chars",
        "QAAS_INSTANCE_HMAC_KEY": "ab" * 32,
        "QAAS_CONTROL_API_TOKEN": "control-api-secret",
    }


def _set_secret_environment(monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    values = _secret_values()
    for name, value in values.items():
        monkeypatch.setenv(name, value)
    return values


@pytest.mark.at("AT-011-01")
def test_live_launch_seeds_secrets_and_calls_reviewed_install(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secrets = _set_secret_environment(monkeypatch)
    monkeypatch.setenv("RAILWAY_API_TOKEN", "account-scoped-secret")
    inputs = _collect(apply=True)
    artifacts = prepare_launch(inputs, tmp_path / "live", repo_root=REPO_ROOT)
    calls: list[tuple[list[str], dict[str, Any]]] = []
    variables_seeded = False

    def fake_run(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        nonlocal variables_seeded
        calls.append((command, kwargs))
        if command[1:3] == ["environment", "edit"]:
            variables_seeded = True
            output = "{}"
        elif command[1:3] == ["environment", "config"]:
            shared = (
                {
                    name: {"value": "<redacted>"}
                    for name in (
                        "RAILWAY_BROKER_TOKEN",
                        "QAAS_BROKER_SERVICE_TOKEN",
                        "QAAS_INSTANCE_HMAC_KEY",
                        "QAAS_CONTROL_API_TOKEN",
                    )
                }
                if variables_seeded
                else {}
            )
            output = json.dumps({"sharedVariables": shared})
        elif "install" in command and "--preflight-only" in command:
            output = json.dumps({"plan_digest": LIVE_PLAN_DIGEST})
        elif "install" in command:
            output = json.dumps(
                {"instance_id": inputs.instance_config.instance_id, "deployments": []}
            )
        else:
            output = "{}"
        return subprocess.CompletedProcess(command, 0, output, "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    apply_launch(
        inputs,
        artifacts,
        repo_root=REPO_ROOT,
        interactive=False,
        expected_plan_digest=LIVE_PLAN_DIGEST,
    )

    assert len(calls) == 6
    assert "init" in calls[0][0]
    assert "install" in calls[1][0]
    assert "--preflight-only" in calls[1][0]
    assert calls[2][0][1:3] == ["environment", "config"]
    assert calls[3][0][1:3] == ["environment", "edit"]
    assert calls[4][0][1:3] == ["environment", "config"]
    assert "install" in calls[5][0]
    assert "--preflight-only" not in calls[5][0]
    install = calls[5][0]
    assert "--source-build-commit-sha" in install
    assert install[install.index("--source-build-mode") + 1] == "github"
    assert inputs.source_build_commit_sha in install
    assert "--confirm-instance-id" in install
    assert install[install.index("--expected-plan-digest") + 1] == LIVE_PLAN_DIGEST
    assert "--allow-seeded-shared-variables" in install
    edit_input = calls[3][1]["input"]
    assert "RAILWAY_BROKER_TOKEN" in edit_input
    assert secrets["RAILWAY_BROKER_TOKEN"] in edit_input
    for command, kwargs in calls:
        assert "--token" not in command
        assert secrets["QAAS_RAILWAY_TOKEN"] not in command
        child_env = kwargs["env"]
        assert "RAILWAY_API_TOKEN" not in child_env
        if "qaas.consultant.cli" in command:
            assert child_env["QAAS_RAILWAY_TOKEN_SCOPE"] == "project_environment"
            assert "RAILWAY_BROKER_TOKEN" not in child_env
            assert "QAAS_CONTROL_API_TOKEN" not in child_env
        else:
            assert "QAAS_CONSULTANT_MASTER_KEY" not in child_env
            assert "QAAS_INSTANCE_SIGNING_KEY" not in child_env
    persisted = "\n".join(
        path.read_text(encoding="utf-8") for path in artifacts.output_dir.iterdir()
    )
    for value in secrets.values():
        if value != secrets["QAAS_CONSULTANT_ID"]:
            assert value not in persisted
    assert (artifacts.output_dir / "live-result.json").is_file()


@pytest.mark.at("AT-011-01")
def test_live_launch_fails_before_mutation_when_secret_is_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    values = _set_secret_environment(monkeypatch)
    monkeypatch.delenv("QAAS_INSTANCE_SIGNING_KEY")
    inputs = _collect(apply=True)
    artifacts = prepare_launch(inputs, tmp_path / "live", repo_root=REPO_ROOT)

    def fail_run(*_: Any, **__: Any) -> subprocess.CompletedProcess[str]:
        raise AssertionError("no subprocess should run when a secret is missing")

    monkeypatch.setattr(subprocess, "run", fail_run)
    with pytest.raises(DeploymentError, match="QAAS_INSTANCE_SIGNING_KEY"):
        apply_launch(inputs, artifacts, repo_root=REPO_ROOT, interactive=False)
    assert values["QAAS_RAILWAY_TOKEN"] not in artifacts.inputs_path.read_text(
        encoding="utf-8"
    )


@pytest.mark.at("AT-011-01")
def test_live_launch_redacts_command_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secrets = _set_secret_environment(monkeypatch)
    inputs = _collect(apply=True)
    artifacts = prepare_launch(inputs, tmp_path / "live", repo_root=REPO_ROOT)

    def fail_run(command: list[str], **_: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            command,
            1,
            f"failed with {secrets['QAAS_RAILWAY_TOKEN']}",
            "",
        )

    monkeypatch.setattr(subprocess, "run", fail_run)
    with pytest.raises(DeploymentError) as captured:
        apply_launch(inputs, artifacts, repo_root=REPO_ROOT, interactive=False)
    assert secrets["QAAS_RAILWAY_TOKEN"] not in str(captured.value)
    assert "<redacted>" in str(captured.value)


@pytest.mark.at("AT-011-01")
def test_prepare_launch_preserves_failed_preflight_evidence(tmp_path: Path) -> None:
    inputs = _collect()
    inputs.instance_config.hosting.region = "unsupported-region"
    output_dir = tmp_path / "failed-launch"
    with pytest.raises(PreflightFailedError, match=r"region\.supported"):
        prepare_launch(inputs, output_dir, repo_root=REPO_ROOT)
    report = json.loads((output_dir / "offline-preflight.json").read_text())
    assert report["passed"] is False
    assert (output_dir / "instance-config.json").is_file()
    assert not (output_dir / "offline-plan.json").exists()


@pytest.mark.at("AT-011-01")
def test_live_preflight_failure_prevents_railway_mutation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _set_secret_environment(monkeypatch)
    inputs = _collect(apply=True)
    artifacts = prepare_launch(inputs, tmp_path / "live", repo_root=REPO_ROOT)
    calls: list[list[str]] = []

    def fail_preflight(
        command: list[str], **_: Any
    ) -> subprocess.CompletedProcess[str]:
        calls.append(command)
        failed = "install" in command and "--preflight-only" in command
        return subprocess.CompletedProcess(
            command, 1 if failed else 0, "blocked live target" if failed else "{}", ""
        )

    monkeypatch.setattr(subprocess, "run", fail_preflight)
    with pytest.raises(DeploymentError, match="blocked live target"):
        apply_launch(inputs, artifacts, repo_root=REPO_ROOT, interactive=False)
    assert len(calls) == 2
    assert all("environment" not in command for command in calls)


@pytest.mark.at("AT-011-01")
def test_live_preflight_only_writes_plan_without_railway_mutation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _set_secret_environment(monkeypatch)
    for name in (
        "RAILWAY_BROKER_TOKEN",
        "QAAS_BROKER_SERVICE_TOKEN",
        "QAAS_INSTANCE_HMAC_KEY",
        "QAAS_CONTROL_API_TOKEN",
    ):
        monkeypatch.delenv(name)
    inputs = _collect(apply=True)
    artifacts = prepare_launch(inputs, tmp_path / "live", repo_root=REPO_ROOT)
    calls: list[list[str]] = []

    def fake_run(command: list[str], **_: Any) -> subprocess.CompletedProcess[str]:
        calls.append(command)
        output = (
            json.dumps({"plan_digest": LIVE_PLAN_DIGEST})
            if "install" in command
            else "{}"
        )
        return subprocess.CompletedProcess(command, 0, output, "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    digest = apply_launch(
        inputs,
        artifacts,
        repo_root=REPO_ROOT,
        interactive=False,
        preflight_only=True,
    )
    assert digest == LIVE_PLAN_DIGEST
    assert len(calls) == 2
    assert all("environment" not in command for command in calls)
    assert (
        json.loads((artifacts.output_dir / "live-preflight.json").read_text())[
            "plan_digest"
        ]
        == LIVE_PLAN_DIGEST
    )


@pytest.mark.at("AT-011-01")
def test_live_plan_digest_mismatch_prevents_railway_mutation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _set_secret_environment(monkeypatch)
    inputs = _collect(apply=True)
    artifacts = prepare_launch(inputs, tmp_path / "live", repo_root=REPO_ROOT)
    calls: list[list[str]] = []

    def fake_run(command: list[str], **_: Any) -> subprocess.CompletedProcess[str]:
        calls.append(command)
        output = (
            json.dumps({"plan_digest": LIVE_PLAN_DIGEST})
            if "install" in command
            else "{}"
        )
        return subprocess.CompletedProcess(command, 0, output, "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    with pytest.raises(DeploymentError, match="plan digest does not match"):
        apply_launch(
            inputs,
            artifacts,
            repo_root=REPO_ROOT,
            interactive=False,
            expected_plan_digest="sha256:" + "0" * 64,
        )
    assert len(calls) == 2
    assert all("environment" not in command for command in calls)


@pytest.mark.at("AT-011-01")
def test_failed_apply_removes_only_wizard_created_shared_variables(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _set_secret_environment(monkeypatch)
    inputs = _collect(apply=True)
    artifacts = prepare_launch(inputs, tmp_path / "live", repo_root=REPO_ROOT)
    variables_seeded = False
    edits: list[dict[str, Any]] = []

    def fake_run(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        nonlocal variables_seeded
        if "install" in command and "--preflight-only" not in command:
            return subprocess.CompletedProcess(command, 1, "apply failed", "")
        if "install" in command:
            output = json.dumps({"plan_digest": LIVE_PLAN_DIGEST})
        elif command[1:3] == ["environment", "edit"]:
            payload = json.loads(kwargs["input"])
            edits.append(payload)
            variables_seeded = "RAILWAY_BROKER_TOKEN" in payload["sharedVariables"]
            output = "{}"
        elif command[1:3] == ["environment", "config"]:
            shared = (
                {name: {"value": "<redacted>"} for name in _secret_values()}
                if variables_seeded
                else {}
            )
            output = json.dumps({"sharedVariables": shared})
        else:
            output = "{}"
        return subprocess.CompletedProcess(command, 0, output, "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    with pytest.raises(DeploymentError, match="apply failed"):
        apply_launch(
            inputs,
            artifacts,
            repo_root=REPO_ROOT,
            interactive=False,
            expected_plan_digest=LIVE_PLAN_DIGEST,
        )
    assert len(edits) == 2
    assert edits[0]["sharedVariables"]["RAILWAY_BROKER_TOKEN"]["value"]
    assert set(edits[1]["sharedVariables"].values()) == {None}


@pytest.mark.at("AT-011-01")
def test_cli_noninteractive_apply_requires_reviewed_plan_digest(tmp_path: Path) -> None:
    inputs = _collect(apply=True)
    answers = tmp_path / "answers.json"
    answers.write_text(inputs.model_dump_json(), encoding="utf-8")
    result = runner.invoke(
        app,
        [
            "launch",
            "--answers",
            str(answers),
            "--output-dir",
            str(tmp_path / "launch"),
            "--apply",
            "--yes",
            "--confirm-instance-id",
            inputs.instance_config.instance_id,
        ],
        color=True,
        terminal_width=60,
    )
    assert result.exit_code != 0
    assert "--confirm-plan-digest is required" in _plain_output(result)
