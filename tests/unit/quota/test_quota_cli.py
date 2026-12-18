from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from typer.testing import CliRunner

from qaas.quota.cli import app
from qaas.quota.scheduler import QuotaScheduler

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


@pytest.mark.parametrize("interval", ["0", "-5", "0.0"])
def test_n3_cli_rejects_non_positive_interval(interval: str) -> None:
    with patch("qaas.quota.cli.QuotaScheduler") as cls:
        result = runner.invoke(app, ["--once", "--interval", interval])
    assert result.exit_code != 0
    cls.assert_not_called()


def test_n3_scheduler_clamps_non_positive_poll_interval(tmp_path: Path) -> None:
    scheduler = QuotaScheduler(
        registry_path=tmp_path / "r.json",
        session_base_dir=tmp_path / "sessions",
        kimi_dir=tmp_path / ".kimi-code",
        poll_interval_seconds=0.0,
    )
    assert scheduler.poll_interval_seconds >= 1.0
