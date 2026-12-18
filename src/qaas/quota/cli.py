"""Command-line entry points for the quota recovery scheduler."""

# ruff: noqa: B008

from __future__ import annotations

from pathlib import Path

import typer

from qaas.quota.notifier import LarkNotifier
from qaas.quota.scheduler import QuotaScheduler

_DEFAULT_KIMI_DIR = Path.home() / ".kimi-code"
_DEFAULT_SESSION_BASE = _DEFAULT_KIMI_DIR / "sessions"
_DEFAULT_REGISTRY = Path("/var/lib/q2/quota-registry.json")

app = typer.Typer(help="Cloud quota monitoring and reset-aware resume for Q2 agents.")


@app.command()
def run(
    registry: Path | None = typer.Option(
        None,
        "--registry",
        help="Path to the JSON registry file.",
    ),
    session_base: Path | None = typer.Option(
        None,
        "--session-base",
        help="Root directory containing workspace session folders.",
    ),
    kimi_dir: Path | None = typer.Option(
        None,
        "--kimi-dir",
        help="Kimi configuration directory.",
    ),
    chat_id: str | None = typer.Option(
        None,
        "--chat-id",
        help="Lark chat_id for Q2 Delivery notifications.",
    ),
    interval: float = typer.Option(
        60.0,
        "--interval",
        min=1.0,
        help="Polling interval in seconds (minimum 1.0).",
    ),
    start_server: bool = typer.Option(
        False,
        "--start-server",
        help="Start a Kimi local server if none is running.",
    ),
    once: bool = typer.Option(
        False,
        "--once",
        help="Run a single scheduler tick instead of looping.",
    ),
    role_map: Path | None = typer.Option(
        None,
        "--role-map",
        help="JSON file mapping session IDs to cloud roles.",
    ),
    allowed_workspace_root: list[str] | None = typer.Option(
        None,
        "--allowed-workspace-root",
        help="Workspace root allowed for automatic resume (repeatable).",
    ),
) -> None:
    """Start the quota recovery scheduler."""
    notifier = None
    if chat_id is not None:
        notifier = LarkNotifier(chat_id=chat_id)

    scheduler = QuotaScheduler(
        registry_path=registry or _DEFAULT_REGISTRY,
        session_base_dir=session_base or _DEFAULT_SESSION_BASE,
        kimi_dir=kimi_dir or _DEFAULT_KIMI_DIR,
        notifier=notifier,
        poll_interval_seconds=interval,
        start_server=start_server,
        role_map_path=role_map,
        allowed_workspace_roots=(
            tuple(allowed_workspace_root) if allowed_workspace_root else None
        ),
    )
    if once:
        scheduler.tick()
    else:
        scheduler.run()


if __name__ == "__main__":
    app()
