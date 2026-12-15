"""Typer CLI for the Lark incoming-message router."""

from __future__ import annotations

import signal

import typer

from qaas.lark_router.config import RouterSettings
from qaas.lark_router.daemon import RouterDaemon, setup_logging

app = typer.Typer(help="Q2 Lark incoming-message router")


@app.command()
def run(
    log_level: str = typer.Option("INFO", help="Logging level"),
    once: bool = typer.Option(False, help="Process one event and exit (test mode)"),
) -> None:
    """Start the supervised Lark event router daemon."""
    setup_logging(log_level)
    settings = RouterSettings()
    daemon = RouterDaemon(settings)

    def _handle_signal(signum: int, _frame: object) -> None:
        typer.echo(f"Received signal {signum}, shutting down...")
        daemon.stop()

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    if once:
        typer.echo("--once is not yet implemented; use run")
        raise typer.Exit(1)

    daemon.run()


if __name__ == "__main__":
    app()
