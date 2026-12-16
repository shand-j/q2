"""Idempotent logical-database provisioning and Alembic migrations (FR-002-01)."""

from __future__ import annotations

import asyncio
import os
import re
from collections.abc import Mapping
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.engine import URL, make_url
from sqlalchemy.ext.asyncio import create_async_engine

from qaas.deployment.errors import ConfigValidationError, DeploymentError
from qaas.deployment.models import LOGICAL_DATABASES

MIGRATIONS_DIR = Path(__file__).resolve().parent
DB_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,62}$")


def build_database_url(env: Mapping[str, str], *, database: str | None = None) -> URL:
    """Build a SQLAlchemy URL from discrete PG* env vars without logging secrets."""
    host = env.get("PGHOST", "127.0.0.1")
    port = int(env.get("PGPORT", "5432"))
    user = env.get("PGUSER", "postgres")
    password = env.get("PGPASSWORD", "")
    db_name = database or env.get("QAAS_DATABASE_NAME", "qaas_app")
    if not DB_NAME_RE.match(db_name):
        msg = f"invalid logical database name: {db_name!r}"
        raise ConfigValidationError(msg)
    return URL.create(
        "postgresql+asyncpg",
        username=user,
        password=password,
        host=host,
        port=port,
        database=db_name,
    )


async def ensure_logical_databases(
    admin_url: str | URL, databases: tuple[str, ...] = LOGICAL_DATABASES
) -> list[str]:
    """Create missing logical databases idempotently on the instance PostgreSQL."""
    url = make_url(admin_url) if isinstance(admin_url, str) else admin_url
    for name in databases:
        if not DB_NAME_RE.match(name):
            msg = f"unsafe logical database identifier: {name!r}"
            raise ConfigValidationError(msg)
    if not url.drivername.startswith("postgresql"):
        return []

    engine = create_async_engine(url, isolation_level="AUTOCOMMIT")
    created: list[str] = []
    try:
        async with engine.connect() as conn:
            for name in databases:
                exists = await conn.scalar(
                    text("SELECT 1 FROM pg_database WHERE datname = :name"),
                    {"name": name},
                )
                if not exists:
                    await conn.exec_driver_sql(f'CREATE DATABASE "{name}"')
                    created.append(name)
    finally:
        await engine.dispose()
    return created


def run_alembic_upgrade(database_url: str | URL) -> None:
    """Run Alembic ``upgrade head`` against the target logical database."""
    cfg = Config()
    cfg.set_main_option("script_location", str(MIGRATIONS_DIR))
    url = make_url(database_url) if isinstance(database_url, str) else database_url
    cfg.attributes["qaas_database_url"] = url
    command.upgrade(cfg, "head")


def run_db_migrations(
    *,
    env: Mapping[str, str] | None = None,
    database_url: str | None = None,
) -> list[str]:
    """Provision logical databases and apply Alembic migrations to app/evidence DBs.

    Args:
        env: Environment mapping (defaults to ``os.environ``).
        database_url: Optional explicit SQLAlchemy URL (used by offline tests).

    Returns:
        List of logical databases newly created during this run.
    """
    source = os.environ if env is None else env
    if database_url:
        url = make_url(database_url)
        run_alembic_upgrade(url)
        return []

    admin_url = build_database_url(source, database="postgres")
    app_url = build_database_url(source, database="qaas_app")
    evidence_url = build_database_url(source, database="qaas_evidence")
    try:
        created = asyncio.run(ensure_logical_databases(admin_url))
        run_alembic_upgrade(app_url)
        run_alembic_upgrade(evidence_url)
    except ConfigValidationError:
        raise
    except Exception as exc:
        raise DeploymentError(
            f"database migration failed: {type(exc).__name__}"
        ) from exc
    return created


def main() -> int:
    """CLI entrypoint used by the Railway ``preDeploy`` hook."""
    created = run_db_migrations()
    for name in created:
        print(f"created logical database: {name}")
    print("alembic migrations applied")
    return 0
