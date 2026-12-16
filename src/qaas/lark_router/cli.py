"""Typer CLI for the Lark incoming-message router."""

from __future__ import annotations

import signal

import typer
from pydantic import ValidationError

from qaas.lark_router.config import (
    RouterSettings,
    RoutingConfigError,
    load_routing_config,
)
from qaas.lark_router.daemon import RouterDaemon, setup_logging
from qaas.lark_router.redact import redact_diagnostic
from qaas.lark_router.state import StateCorruptionError, StateStore

app = typer.Typer(help="Q2 Lark incoming-message router")


@app.command()
def validate_config(
    log_level: str = typer.Option("WARNING", help="Logging level"),
) -> None:
    """Validate routing configuration and persisted state, then exit."""
    setup_logging(log_level)
    try:
        settings = RouterSettings()
        config = load_routing_config(settings.routing_config_path)
        state = StateStore(settings.state_dir).load()
    except (RoutingConfigError, StateCorruptionError, ValidationError) as exc:
        detail = redact_diagnostic(str(exc), 1000)
        typer.echo(f"Router configuration validation failed: {detail}", err=True)
        raise typer.Exit(1) from exc
    typer.echo(
        f"OK: app_id={config.app_id} cto={config.cto_open_id} "
        f"delivery={config.delivery_chat_id} dev_updates={config.dev_updates_chat_id} "
        f"seen={len(state.seen_message_ids)} dead_letters={len(state.dead_letters)}"
    )


@app.command()
def run(
    log_level: str = typer.Option("INFO", help="Logging level"),
    once: bool = typer.Option(False, help="Process one event and exit (test mode)"),
) -> None:
    """Start the supervised Lark event router daemon."""
    setup_logging(log_level)
    try:
        settings = RouterSettings()
        daemon = RouterDaemon(settings)
    except (RoutingConfigError, StateCorruptionError, ValidationError) as exc:
        typer.echo(
            f"Router startup failed: {redact_diagnostic(str(exc), 1000)}",
            err=True,
        )
        raise typer.Exit(1) from exc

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
