"""End-to-end offline tests for the PRD-002 Typer CLI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from qaas.deployment.cli import app, main

runner = CliRunner()


@pytest.fixture
def cli_env(monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    env = {
        "QAAS_INSTANCE_SIGNING_KEY": "ab" * 32,
        "QAAS_RAILWAY_TOKEN": "rw_synthetic_scoped_token_123456",
        "QAAS_RAILWAY_TOKEN_SCOPE": "project_environment",
    }
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    return env


def _invoke(*args: str) -> object:
    result = runner.invoke(app, list(args))
    assert result.exit_code == 0, f"CLI failed: {result.stdout}\n{result.exception}"
    return json.loads(result.stdout)


@pytest.mark.at("AT-002-01")
@pytest.mark.at("AT-002-04")
def test_cli_full_eight_command_lifecycle(
    tmp_path: Path, deployment_fixtures_dir: Path, cli_env: dict[str, str]
) -> None:
    config = deployment_fixtures_dir / "instance-consultancy-hosted.json"
    state = tmp_path / "state.json"
    out_dir = tmp_path / "rendered"
    plan_path = tmp_path / "saved-plan.json"
    inv_path = tmp_path / "inventory.json"

    rendered = _invoke("render", "--config", str(config), "--out", str(out_dir))
    assert rendered["instance_id"] == "11111111-1111-4111-8111-111111111111"  # type: ignore[index]
    assert (out_dir / "blueprint-config.json").is_file()

    pre = _invoke("preflight", "--config", str(config), "--state", str(state))
    assert pre["passed"] is True  # type: ignore[index]

    planned = _invoke(
        "plan",
        "--config",
        str(config),
        "--out",
        str(plan_path),
        "--state",
        str(state),
        "--reviewer",
        "rev-consultant-1",
    )
    approval_path = plan_path.with_suffix(".approval.json")
    assert approval_path.is_file()
    plan_digest = planned["plan_digest"]  # type: ignore[index]

    applied = _invoke(
        "apply",
        "--config",
        str(config),
        "--plan",
        str(plan_path),
        "--approval",
        str(approval_path),
        "--state",
        str(state),
    )
    assert applied["history_preserved"] is True  # type: ignore[index]
    assert all(  # type: ignore[index]
        d["status"] == "SUCCESS" for d in applied["deployments"]
    )

    inventoried = _invoke(
        "inventory",
        "--config",
        str(config),
        "--plan-digest",
        str(plan_digest),
        "--out",
        str(inv_path),
        "--state",
        str(state),
    )
    assert inventoried["coverage_complete"] is True  # type: ignore[index]

    upgraded = _invoke(
        "upgrade",
        "--config",
        str(config),
        "--previous-config",
        str(config),
        "--reviewer",
        "rev-consultant-1",
        "--state",
        str(state),
    )
    assert upgraded["operation"] == "upgrade"  # type: ignore[index]

    worker_dep = next(  # type: ignore[index]
        d["deployment_id"]
        for d in applied["deployments"]
        if d["service"] == "workflow-worker"
    )
    rolled_back = _invoke(
        "rollback",
        "--config",
        str(config),
        "--deployment-id",
        str(worker_dep),
        "--reviewer",
        "rev-consultant-1",
        "--state",
        str(state),
    )
    assert rolled_back["operation"] == "rollback"  # type: ignore[index]

    torn_down = _invoke(
        "teardown",
        "--config",
        str(config),
        "--reviewer",
        "rev-consultant-1",
        "--approve-destructive",
        "--state",
        str(state),
    )
    assert torn_down["verified_clean"] is True  # type: ignore[index]
    assert torn_down["orphans"] == []  # type: ignore[index]


@pytest.mark.at("AT-002-02")
def test_cli_preflight_rejects_cross_engagement_fixture(
    tmp_path: Path, deployment_fixtures_dir: Path
) -> None:
    bad = deployment_fixtures_dir / "invalid" / "cross-project-source.json"
    state = tmp_path / "state.json"
    result = runner.invoke(
        app, ["preflight", "--config", str(bad), "--state", str(state)]
    )
    assert result.exit_code != 0
    assert not state.exists()


@pytest.mark.at("AT-002-02")
def test_cli_plaintext_secret_redacted_in_error_output(
    tmp_path: Path, deployment_fixtures_dir: Path
) -> None:
    bad = deployment_fixtures_dir / "invalid" / "plaintext-secret.json"
    raw = json.loads(bad.read_text(encoding="utf-8"))
    literal = raw["sources"][0]["token"]
    result = runner.invoke(
        app,
        ["render", "--config", str(bad), "--out", str(tmp_path / "out")],
    )
    assert result.exit_code != 0
    combined = result.stdout + (result.stderr or "")
    assert literal not in combined


@pytest.mark.at("AT-002-02")
def test_cli_live_backend_fails_closed_without_token(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    deployment_fixtures_dir: Path,
) -> None:
    monkeypatch.delenv("QAAS_RAILWAY_TOKEN", raising=False)
    config = deployment_fixtures_dir / "instance-consultancy-hosted.json"
    result = runner.invoke(
        app,
        [
            "preflight",
            "--backend",
            "live",
            "--config",
            str(config),
            "--state",
            str(tmp_path / "state.json"),
        ],
    )
    assert result.exit_code != 0
    assert not (tmp_path / "state.json").exists()


def test_cli_main_entrypoint_help_and_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.argv", ["qaas-deployment", "--help"])
    with pytest.raises(SystemExit) as exc_info:
        main()
    assert exc_info.value.code == 0

    monkeypatch.setattr(
        "sys.argv",
        [
            "qaas-deployment",
            "render",
            "--config",
            "/nonexistent/instance.json",
            "--out",
            "/tmp/unused-qaas-out",
        ],
    )
    assert main() == 1
