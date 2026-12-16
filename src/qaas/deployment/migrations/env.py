"""Alembic migration environment supporting async PostgreSQL and sync SQLite."""

from __future__ import annotations

import asyncio
from logging.config import fileConfig

from alembic import context
from sqlalchemy import create_engine, pool
from sqlalchemy.engine import URL, Connection, make_url
from sqlalchemy.ext.asyncio import create_async_engine

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = None


def _resolve_url() -> str:
    raw: object = config.attributes.get("qaas_database_url") or config.get_main_option(
        "sqlalchemy.url"
    )
    if isinstance(raw, URL):
        return raw.render_as_string(hide_password=False)
    if isinstance(raw, str) and raw:
        return raw
    msg = "Alembic database URL is not configured"
    raise RuntimeError(msg)


def run_migrations_offline() -> None:
    """Run migrations in offline SQL generation mode."""
    context.configure(
        url=_resolve_url(),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def _run_sync(connection: Connection) -> None:
    context.configure(connection=connection, target_metadata=target_metadata)
    with context.begin_transaction():
        context.run_migrations()


async def _run_async(url: str) -> None:
    connectable = create_async_engine(url, poolclass=pool.NullPool)
    async with connectable.connect() as connection:
        await connection.run_sync(_run_sync)
    await connectable.dispose()


def run_migrations_online() -> None:
    """Run migrations against a live sync or async SQLAlchemy URL."""
    url = _resolve_url()
    driver = make_url(url).drivername
    if "+asyncpg" in driver or "+aiosqlite" in driver:
        asyncio.run(_run_async(url))
        return
    connectable = create_engine(url, poolclass=pool.NullPool)
    with connectable.connect() as connection:
        _run_sync(connection)
    connectable.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
