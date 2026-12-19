"""Database engine helpers and SQLite sidecar attachment for the ``events`` schema."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from sqlalchemy import Connection, event, text
from sqlalchemy.engine import URL, make_url
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine
from sqlalchemy.pool import StaticPool

from qaas.events.models import EVENTS_SCHEMA


def events_sidecar_target(url: URL) -> str | None:
    """Return the attached SQLite sidecar target for ``events`` or ``None`` on PG."""
    if not url.drivername.startswith("sqlite"):
        return None
    database = url.database
    if not database or database == ":memory:":
        return ":memory:"
    if database.startswith("file:"):
        return ":memory:"
    return str(Path(database).expanduser().resolve()) + ".events"


def attach_events_dbapi(dbapi_conn: Any, target: str) -> None:
    """Idempotently attach the SQLite ``events`` sidecar and enable FK enforcement."""
    cursor = dbapi_conn.cursor()
    try:
        cursor.execute("PRAGMA database_list")
        attached = {row[1] for row in cursor.fetchall()}
        if EVENTS_SCHEMA not in attached:
            escaped = target.replace("'", "''")
            cursor.execute(f"ATTACH DATABASE '{escaped}' AS {EVENTS_SCHEMA}")
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA busy_timeout=15000")
    finally:
        cursor.close()


def ensure_events_schema_attached(connection: Connection) -> None:
    """Ensure ``events`` is attached on a synchronous SQLite connection (Alembic)."""
    if connection.dialect.name != "sqlite":
        return
    rows = connection.exec_driver_sql("PRAGMA database_list").all()
    attached = {row[1] for row in rows}
    if EVENTS_SCHEMA in attached:
        return
    url = connection.engine.url
    target = events_sidecar_target(url) or ":memory:"
    escaped = target.replace("'", "''")
    connection.exec_driver_sql(f"ATTACH DATABASE '{escaped}' AS {EVENTS_SCHEMA}")


def build_events_async_engine(url: str | URL, **kwargs: Any) -> AsyncEngine:
    """Create an async engine with ``events`` attached and FK enforcement enabled.

    PostgreSQL uses the native ``events`` schema on ``qaas_app``. SQLite file
    databases attach ``<resolved_main_db>.events``; in-memory SQLite uses a
    ``StaticPool`` so every session shares the same attached ``:memory:`` schema.
    """
    parsed = make_url(url) if isinstance(url, str) else url
    if parsed.drivername in ("sqlite", "sqlite+pysqlite"):
        parsed = parsed.set(drivername="sqlite+aiosqlite")
    elif parsed.drivername in ("postgres", "postgresql", "postgresql+psycopg2"):
        parsed = parsed.set(drivername="postgresql+asyncpg")
    target = events_sidecar_target(parsed)
    engine_kwargs = dict(kwargs)
    if parsed.drivername.startswith("sqlite"):
        engine_kwargs.setdefault("pool_size", 2)
        engine_kwargs.setdefault("max_overflow", 0)
        engine_kwargs.setdefault(
            "connect_args", {"check_same_thread": False, "timeout": 15}
        )
    if target == ":memory:":
        engine_kwargs.pop("pool_size", None)
        engine_kwargs.pop("max_overflow", None)
        engine_kwargs.setdefault("poolclass", StaticPool)
    engine = create_async_engine(parsed, pool_pre_ping=True, **engine_kwargs)
    if target is not None:

        @event.listens_for(engine.sync_engine, "connect")
        def _on_connect(dbapi_conn: Any, _record: Any) -> None:
            attach_events_dbapi(dbapi_conn, target)

    return engine


async def assert_events_foreign_keys_enabled(engine: AsyncEngine) -> None:
    """Verify ``PRAGMA foreign_keys`` is ON for SQLite connections."""
    if engine.dialect.name != "sqlite":
        return
    async with engine.connect() as conn:
        enabled = await conn.scalar(text("PRAGMA foreign_keys"))
        if int(enabled or 0) != 1:
            msg = "SQLite foreign_keys pragma is not enabled"
            raise RuntimeError(msg)


__all__ = [
    "assert_events_foreign_keys_enabled",
    "attach_events_dbapi",
    "build_events_async_engine",
    "ensure_events_schema_attached",
    "events_sidecar_target",
]
