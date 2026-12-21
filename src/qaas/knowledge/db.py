"""Database engine helpers and SQLite sidecar attachment for ``knowledge``."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from sqlalchemy import Connection, event, text
from sqlalchemy.engine import URL, make_url
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import StaticPool

from qaas.events.db import attach_events_dbapi, events_sidecar_target
from qaas.evidence.models import EVIDENCE_SCHEMA
from qaas.inference.db import (
    attach_inference_dbapi,
    inference_sidecar_target,
)
from qaas.knowledge.models import KNOWLEDGE_SCHEMA


def knowledge_sidecar_target(url: URL) -> str | None:
    """Return the attached SQLite sidecar target for ``knowledge`` or ``None`` on PG."""
    if not url.drivername.startswith("sqlite"):
        return None
    database = url.database
    if not database or database == ":memory:" or database.startswith("file:"):
        return ":memory:"
    return str(Path(database).expanduser().resolve()) + ".knowledge"


def _evidence_sidecar_target(url: URL) -> str | None:
    if not url.drivername.startswith("sqlite"):
        return None
    database = url.database
    if not database or database == ":memory:" or database.startswith("file:"):
        return ":memory:"
    return str(Path(database).expanduser().resolve()) + ".evidence"


def _attach_schema_dbapi(dbapi_conn: Any, schema: str, target: str) -> None:
    cursor = dbapi_conn.cursor()
    try:
        cursor.execute("PRAGMA database_list")
        attached = {row[1] for row in cursor.fetchall()}
        if schema not in attached:
            escaped = target.replace("'", "''")
            cursor.execute(f"ATTACH DATABASE '{escaped}' AS {schema}")
    finally:
        cursor.close()


def attach_knowledge_dbapi(
    dbapi_conn: Any,
    target: str,
    *,
    evidence_target: str | None = None,
    events_target: str | None = None,
    inference_target: str | None = None,
) -> None:
    """Idempotently attach SQLite sidecars and enable FK enforcement + busy timeout."""
    if evidence_target is not None:
        _attach_schema_dbapi(dbapi_conn, EVIDENCE_SCHEMA, evidence_target)
    if events_target is not None:
        attach_events_dbapi(dbapi_conn, events_target)
    if inference_target is not None:
        attach_inference_dbapi(dbapi_conn, inference_target)
    _attach_schema_dbapi(dbapi_conn, KNOWLEDGE_SCHEMA, target)
    cursor = dbapi_conn.cursor()
    try:
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA busy_timeout=15000")
    finally:
        cursor.close()


def ensure_knowledge_schema_attached(connection: Connection) -> None:
    """Ensure ``knowledge`` is attached on a synchronous SQLite connection (Alembic)."""
    if connection.dialect.name != "sqlite":
        return
    rows = connection.exec_driver_sql("PRAGMA database_list").all()
    attached = {row[1] for row in rows}
    if KNOWLEDGE_SCHEMA in attached:
        return
    target = knowledge_sidecar_target(connection.engine.url) or ":memory:"
    escaped = target.replace("'", "''")
    connection.exec_driver_sql(f"ATTACH DATABASE '{escaped}' AS {KNOWLEDGE_SCHEMA}")
    connection.exec_driver_sql("PRAGMA foreign_keys=ON")


def build_knowledge_async_engine(
    url: str | URL, *, attach_related: bool = True, **kwargs: Any
) -> AsyncEngine:
    """Create an async engine with ``knowledge`` (and related) sidecars attached.

    PostgreSQL uses the native ``knowledge`` schema on ``qaas_app``. SQLite file
    databases attach ``<resolved_main_db>.knowledge`` alongside ``.evidence`` and
    ``.events`` when ``attach_related`` is true; in-memory SQLite uses a
    ``StaticPool`` so every session shares the same attached ``:memory:`` schemas.
    """
    parsed = make_url(url) if isinstance(url, str) else url
    if parsed.drivername in ("sqlite", "sqlite+pysqlite"):
        parsed = parsed.set(drivername="sqlite+aiosqlite")
    elif parsed.drivername in ("postgres", "postgresql", "postgresql+psycopg2"):
        parsed = parsed.set(drivername="postgresql+asyncpg")
    target = knowledge_sidecar_target(parsed)
    evidence_target = _evidence_sidecar_target(parsed) if attach_related else None
    events_target = events_sidecar_target(parsed) if attach_related else None
    inference_target = inference_sidecar_target(parsed) if attach_related else None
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
            attach_knowledge_dbapi(
                dbapi_conn,
                target,
                evidence_target=evidence_target,
                events_target=events_target,
                inference_target=inference_target,
            )

    return engine


def build_knowledge_session_factory(
    engine: AsyncEngine,
) -> async_sessionmaker[AsyncSession]:
    """Build an ``AsyncSession`` factory with ``expire_on_commit=False``."""
    return async_sessionmaker(engine, expire_on_commit=False)


async def assert_knowledge_foreign_keys_enabled(engine: AsyncEngine) -> None:
    """Verify ``PRAGMA foreign_keys`` is ON for SQLite connections."""
    if engine.dialect.name != "sqlite":
        return
    async with engine.connect() as conn:
        enabled = await conn.scalar(text("PRAGMA foreign_keys"))
        if int(enabled or 0) != 1:
            msg = "SQLite foreign_keys pragma is not enabled"
            raise RuntimeError(msg)


__all__ = [
    "assert_knowledge_foreign_keys_enabled",
    "attach_knowledge_dbapi",
    "build_knowledge_async_engine",
    "build_knowledge_session_factory",
    "ensure_knowledge_schema_attached",
    "knowledge_sidecar_target",
]
