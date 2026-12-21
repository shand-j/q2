"""Alembic migration environment supporting async PostgreSQL and sync SQLite."""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from logging.config import fileConfig
from pathlib import Path
from typing import Any

from alembic import context
from sqlalchemy import Connection, create_engine, event, pool
from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import ArgumentError
from sqlalchemy.ext.asyncio import create_async_engine

from qaas.deployment.errors import ConfigValidationError
from qaas.events.db import attach_events_dbapi, events_sidecar_target
from qaas.events.models import EventsBase
from qaas.evidence.models import EVIDENCE_SCHEMA, EvidenceBase
from qaas.inference.db import (
    InferenceBase,
    attach_inference_dbapi,
    inference_sidecar_target,
)
from qaas.knowledge.db import attach_knowledge_dbapi, knowledge_sidecar_target
from qaas.knowledge.models import KnowledgeBase
from qaas.orchestration.db import Base as OrchestrationBase

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = [
    OrchestrationBase.metadata,
    EvidenceBase.metadata,
    EventsBase.metadata,
    KnowledgeBase.metadata,
    InferenceBase.metadata,
]


def _resolve_url() -> URL:
    raw: object = config.attributes.get("qaas_database_url") or config.get_main_option(
        "sqlalchemy.url"
    )
    if isinstance(raw, URL):
        url = raw
    elif isinstance(raw, str) and raw.strip():
        try:
            url = make_url(raw.strip())
        except (ArgumentError, ValueError):
            raise ConfigValidationError("Alembic database URL is invalid") from None
    else:
        raise ConfigValidationError("Alembic database URL is not configured")
    if url.drivername == "postgres":
        url = url.set(drivername="postgresql+asyncpg")
    return url


def _normalize_online_url(url: URL) -> URL:
    if url.drivername == "postgresql":
        return url.set(drivername="postgresql+asyncpg")
    return url


def _sqlite_evidence_target(url: URL) -> str | None:
    """Return sidecar path next to resolved SQLite file, or ``:memory:``.

    Relative SQLite URLs resolve against CWD via ``Path.resolve()`` so the
    persistent ``<main_db>.evidence`` sidecar sits next to the resolved main
    file (never deleted automatically because it stores evidence tables).
    """
    if not url.drivername.startswith("sqlite"):
        return None
    database = url.database
    if not database or database == ":memory:":
        return ":memory:"
    return str(Path(database).expanduser().resolve()) + ".evidence"


def _attach_evidence_dbapi(dbapi_conn: Any, target: str) -> None:
    cursor = dbapi_conn.cursor()
    try:
        cursor.execute("PRAGMA database_list")
        attached = {row[1] for row in cursor.fetchall()}
        if EVIDENCE_SCHEMA not in attached:
            escaped = target.replace("'", "''")
            cursor.execute(f"ATTACH DATABASE '{escaped}' AS {EVIDENCE_SCHEMA}")
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA busy_timeout=15000")
    finally:
        cursor.close()


def _attach_sidecars_dbapi(
    dbapi_conn: Any,
    evidence_target: str | None,
    events_target: str | None,
    knowledge_target: str | None = None,
    inference_target: str | None = None,
) -> None:
    if evidence_target is not None:
        _attach_evidence_dbapi(dbapi_conn, evidence_target)
    if events_target is not None:
        attach_events_dbapi(dbapi_conn, events_target)
    if knowledge_target is not None:
        attach_knowledge_dbapi(dbapi_conn, knowledge_target)
    if inference_target is not None:
        attach_inference_dbapi(dbapi_conn, inference_target)


def run_migrations_offline() -> None:
    """Run migrations in offline SQL generation mode."""
    url = _resolve_url()
    context.configure(
        url=url.render_as_string(hide_password=False),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        include_schemas=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def _run_sync(connection: Connection) -> None:
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        include_schemas=True,
    )
    with context.begin_transaction():
        context.run_migrations()


async def _run_async(
    url: URL,
    sqlite_target: str | None,
    sqlite_events_target: str | None = None,
    sqlite_knowledge_target: str | None = None,
    sqlite_inference_target: str | None = None,
) -> None:
    connectable = create_async_engine(url, poolclass=pool.NullPool)
    if (
        sqlite_target is not None
        or sqlite_events_target is not None
        or sqlite_knowledge_target is not None
        or sqlite_inference_target is not None
    ):

        @event.listens_for(connectable.sync_engine, "connect")
        def _on_async_connect(dbapi_conn: Any, _record: Any) -> None:
            _attach_sidecars_dbapi(
                dbapi_conn,
                sqlite_target,
                sqlite_events_target,
                sqlite_knowledge_target,
                sqlite_inference_target,
            )

    try:
        async with connectable.connect() as connection:
            await connection.run_sync(_run_sync)
    finally:
        await connectable.dispose()


def _run_async_in_clean_context(
    url: URL,
    sqlite_target: str | None,
    sqlite_events_target: str | None = None,
    sqlite_knowledge_target: str | None = None,
    sqlite_inference_target: str | None = None,
) -> None:
    def _invoke() -> None:
        asyncio.run(
            _run_async(
                url,
                sqlite_target,
                sqlite_events_target,
                sqlite_knowledge_target,
                sqlite_inference_target,
            )
        )

    try:
        asyncio.get_running_loop()
    except RuntimeError:
        _invoke()
        return

    with ThreadPoolExecutor(
        max_workers=1, thread_name_prefix="qaas-alembic-env"
    ) as pool:
        pool.submit(_invoke).result()


def run_migrations_online() -> None:
    """Run migrations against a live sync or async SQLAlchemy URL."""
    url = _normalize_online_url(_resolve_url())
    sqlite_target = _sqlite_evidence_target(url)
    sqlite_events_target = events_sidecar_target(url)
    sqlite_knowledge_target = knowledge_sidecar_target(url)
    sqlite_inference_target = inference_sidecar_target(url)
    supplied = config.attributes.get("connection")
    if supplied is not None:
        if supplied.dialect.name == "sqlite" and (
            sqlite_target is not None
            or sqlite_events_target is not None
            or sqlite_knowledge_target is not None
            or sqlite_inference_target is not None
        ):
            _attach_sidecars_dbapi(
                supplied.connection,
                sqlite_target,
                sqlite_events_target,
                sqlite_knowledge_target,
                sqlite_inference_target,
            )
        _run_sync(supplied)
        return

    driver = url.drivername
    if "+asyncpg" in driver or "+aiosqlite" in driver:
        _run_async_in_clean_context(
            url,
            sqlite_target,
            sqlite_events_target,
            sqlite_knowledge_target,
            sqlite_inference_target,
        )
        return
    connectable = create_engine(url, poolclass=pool.NullPool)
    if (
        sqlite_target is not None
        or sqlite_events_target is not None
        or sqlite_knowledge_target is not None
        or sqlite_inference_target is not None
    ):

        @event.listens_for(connectable, "connect")
        def _on_sync_connect(dbapi_conn: Any, _record: Any) -> None:
            _attach_sidecars_dbapi(
                dbapi_conn,
                sqlite_target,
                sqlite_events_target,
                sqlite_knowledge_target,
                sqlite_inference_target,
            )

    try:
        with connectable.connect() as connection:
            _run_sync(connection)
    finally:
        connectable.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
