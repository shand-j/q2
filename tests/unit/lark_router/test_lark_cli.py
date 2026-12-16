"""Tests for the router Typer CLI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from conftest import APP_ID, CTO_OPEN_ID, DELIVERY_CHAT_ID
from qaas.lark_router.cli import app
from qaas.lark_router.config import LarkRoutingConfig, RouterSettings

runner = CliRunner()


def test_validate_config_success(
    settings: RouterSettings, config: LarkRoutingConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    routing_file = settings.repo_path / "routing.json"
    routing_file.write_text(config.model_dump_json(), encoding="utf-8")
    for key, value in {
        "QAAS_LARK_ROUTER_ROUTING_CONFIG_PATH": str(routing_file),
        "QAAS_LARK_ROUTER_STATE_DIR": str(settings.state_dir),
        "QAAS_LARK_ROUTER_KIMI_BIN": str(settings.kimi_bin),
        "QAAS_LARK_ROUTER_LARK_CLI_BIN": str(settings.lark_cli_bin),
        "QAAS_LARK_ROUTER_REPO_PATH": str(settings.repo_path),
    }.items():
        monkeypatch.setenv(key, value)

    result = runner.invoke(app, ["validate-config"])
    assert result.exit_code == 0, result.output
    assert f"app_id={APP_ID}" in result.output
    assert f"cto={CTO_OPEN_ID}" in result.output
    assert f"delivery={DELIVERY_CHAT_ID}" in result.output


def test_validate_config_rejects_invalid_config(
    settings: RouterSettings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"schema_version": "1.0.0", "cto": {}}), encoding="utf-8")
    monkeypatch.setenv("QAAS_LARK_ROUTER_ROUTING_CONFIG_PATH", str(bad))
    monkeypatch.setenv("QAAS_LARK_ROUTER_STATE_DIR", str(settings.state_dir))
    monkeypatch.setenv("QAAS_LARK_ROUTER_KIMI_BIN", str(settings.kimi_bin))
    monkeypatch.setenv("QAAS_LARK_ROUTER_LARK_CLI_BIN", str(settings.lark_cli_bin))

    result = runner.invoke(app, ["validate-config"])
    assert result.exit_code == 1
    assert "validation failed" in result.output


def test_validate_config_fails_closed_on_corrupt_state(
    settings: RouterSettings, config: LarkRoutingConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    routing_file = settings.repo_path / "routing.json"
    routing_file.write_text(config.model_dump_json(), encoding="utf-8")
    settings.state_dir.mkdir(parents=True, exist_ok=True)
    (settings.state_dir / "state.json").write_text("{corrupt", encoding="utf-8")
    for key, value in {
        "QAAS_LARK_ROUTER_ROUTING_CONFIG_PATH": str(routing_file),
        "QAAS_LARK_ROUTER_STATE_DIR": str(settings.state_dir),
        "QAAS_LARK_ROUTER_KIMI_BIN": str(settings.kimi_bin),
        "QAAS_LARK_ROUTER_LARK_CLI_BIN": str(settings.lark_cli_bin),
        "QAAS_LARK_ROUTER_REPO_PATH": str(settings.repo_path),
    }.items():
        monkeypatch.setenv(key, value)

    result = runner.invoke(app, ["validate-config"])
    assert result.exit_code == 1
    assert "quarantined" in result.output
    assert list(settings.state_dir.glob("state.json.corrupt-*"))


def test_run_fails_closed_on_invalid_config(
    settings: RouterSettings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{bad", encoding="utf-8")
    monkeypatch.setenv("QAAS_LARK_ROUTER_ROUTING_CONFIG_PATH", str(bad))
    monkeypatch.setenv("QAAS_LARK_ROUTER_STATE_DIR", str(settings.state_dir))
    monkeypatch.setenv("QAAS_LARK_ROUTER_KIMI_BIN", str(settings.kimi_bin))
    monkeypatch.setenv("QAAS_LARK_ROUTER_LARK_CLI_BIN", str(settings.lark_cli_bin))

    result = runner.invoke(app, ["run"])
    assert result.exit_code == 1
    assert "Router startup failed" in result.output


def test_run_once_exits_cleanly(
    settings: RouterSettings, config: LarkRoutingConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    routing_file = settings.repo_path / "routing.json"
    routing_file.write_text(config.model_dump_json(), encoding="utf-8")
    for key, value in {
        "QAAS_LARK_ROUTER_ROUTING_CONFIG_PATH": str(routing_file),
        "QAAS_LARK_ROUTER_STATE_DIR": str(settings.state_dir),
        "QAAS_LARK_ROUTER_KIMI_BIN": str(settings.kimi_bin),
        "QAAS_LARK_ROUTER_LARK_CLI_BIN": str(settings.lark_cli_bin),
        "QAAS_LARK_ROUTER_REPO_PATH": str(settings.repo_path),
    }.items():
        monkeypatch.setenv(key, value)

    result = runner.invoke(app, ["run", "--once"])
    assert result.exit_code == 1
    assert "--once is not yet implemented" in result.output
