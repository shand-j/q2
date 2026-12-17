from unittest.mock import MagicMock, patch

from typer.testing import CliRunner

from qaas.quota.cli import app

runner = CliRunner()


def test_cli_help_exits_zero() -> None:
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "quota" in result.output.lower()


def test_cli_run_once_calls_tick() -> None:
    mock_scheduler = MagicMock()
    with patch("qaas.quota.cli.QuotaScheduler", return_value=mock_scheduler):
        result = runner.invoke(
            app,
            [
                "--once",
                "--registry",
                "/tmp/registry.json",
                "--session-base",
                "/tmp/sessions",
                "--kimi-dir",
                "/tmp/kimi",
            ],
        )
    assert result.exit_code == 0
    mock_scheduler.tick.assert_called_once_with()


def test_cli_passes_allowed_workspace_roots() -> None:
    mock_scheduler = MagicMock()
    with patch("qaas.quota.cli.QuotaScheduler", return_value=mock_scheduler) as cls:
        result = runner.invoke(
            app,
            [
                "--once",
                "--allowed-workspace-root",
                "/root/q2",
                "--allowed-workspace-root",
                "/var/lib/q2",
            ],
        )
    assert result.exit_code == 0
    assert cls.call_args.kwargs["allowed_workspace_roots"] == (
        "/root/q2",
        "/var/lib/q2",
    )
