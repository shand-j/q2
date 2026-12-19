"""Idempotent logical-database provisioning and Alembic migrations (FR-002-01)."""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import json
import os
import re
import sys
import time
from collections.abc import Awaitable, Callable, Iterable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote, quote_plus

from alembic import command
from alembic.config import Config
from sqlalchemy import (
    Column,
    Connection,
    DateTime,
    MetaData,
    String,
    Table,
    create_engine,
    select,
    text,
)
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import ArgumentError, OperationalError, SQLAlchemyError
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import NullPool

from qaas.contracts.redaction import redact_text
from qaas.deployment.errors import ConfigValidationError, DeploymentError
from qaas.deployment.models import LOGICAL_DATABASES

MIGRATIONS_DIR = Path(__file__).resolve().parent
DB_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,62}$")

SCHEMA_REVISION_HEAD = "0003_evidence"
DEFAULT_BLUEPRINT_VERSION = "v1.1.0"
ALLOWED_LOGICAL_DATABASES = frozenset(LOGICAL_DATABASES)
_URL_USERINFO_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^:/\s@]+:)[^@\s]+(@)")
_TRANSIENT_SQLSTATES = frozenset({"57P01", "57P02", "57P03", "53300"})

TableMetadataValues = dict[str, Any]


def _url_password_secrets(url: URL) -> set[str]:
    password = url.password
    if not password:
        return set()
    return {password, quote(password, safe=""), quote_plus(password)}


def _collect_secrets(source: Mapping[str, str], urls: Iterable[URL] = ()) -> set[str]:
    secrets: set[str] = set()
    value = source.get("PGPASSWORD", "")
    if value:
        secrets.update({value, quote(value, safe=""), quote_plus(value)})
    collected_urls = list(urls)
    for key in ("QAAS_DATABASE_URL", "DATABASE_URL"):
        raw_env_url = (source.get(key) or "").strip()
        if raw_env_url:
            try:
                collected_urls.append(make_url(raw_env_url))
            except (ArgumentError, ValueError):
                continue
    for url in collected_urls:
        secrets.update(_url_password_secrets(url))
    return {secret for secret in secrets if secret}


def _sqlstate_from_exc(exc: BaseException) -> str | None:
    queue: list[Any] = [exc]
    seen: set[int] = set()
    while queue and len(seen) < 32:
        node = queue.pop(0)
        if node is None or id(node) in seen:
            continue
        seen.add(id(node))
        for attr in ("sqlstate", "pgcode"):
            value = getattr(node, attr, None)
            if isinstance(value, str) and value.strip():
                return value.strip()
        for candidate in (
            getattr(node, "orig", None),
            getattr(node, "__cause__", None),
            (
                None
                if getattr(node, "__suppress_context__", False)
                else getattr(node, "__context__", None)
            ),
        ):
            if candidate is not None:
                queue.append(candidate)
    return None


def _is_retryable_connection_error(exc: BaseException) -> bool:
    sqlstate = _sqlstate_from_exc(exc)
    if sqlstate:
        if sqlstate.startswith("28") or sqlstate in {"42501", "42P04"}:
            return False
        return sqlstate.startswith("08") or sqlstate in _TRANSIENT_SQLSTATES
    orig = getattr(exc, "orig", None)
    if orig is not None and type(orig).__module__.startswith("sqlite3"):
        return False
    return isinstance(exc, (OperationalError, ConnectionError, TimeoutError))


def _retry_delay(attempt: int, initial_delay: float, max_delay: float) -> float:
    base = max(initial_delay, 0.0) * float(2 ** max(attempt - 1, 0))
    return min(base, max(max_delay, 0.0))


async def _await_value(awaitable: Awaitable[Any]) -> None:
    await awaitable


async def _async_sleep_for(sleep: Callable[[float], Any] | None, delay: float) -> None:
    if sleep is None:
        await asyncio.sleep(delay)
        return
    result = sleep(delay)
    if inspect.isawaitable(result):
        await result


def _sync_sleep_for(sleep: Callable[[float], Any] | None, delay: float) -> None:
    if sleep is None:
        time.sleep(delay)
        return
    result = sleep(delay)
    if inspect.isawaitable(result):
        asyncio.run(_await_value(result))


def _normalize_url_object(url: URL) -> URL:
    if url.drivername in {"postgres", "postgresql"}:
        return url.set(drivername="postgresql+asyncpg")
    return url


def _parse_database_url(raw: str | URL) -> URL:
    if isinstance(raw, URL):
        return _normalize_url_object(raw)
    if not isinstance(raw, str) or not raw.strip():
        raise ConfigValidationError("database URL is empty")
    try:
        url = make_url(raw.strip())
    except (ArgumentError, ValueError):
        raise ConfigValidationError("invalid database URL") from None
    return _normalize_url_object(url)


def build_database_url(env: Mapping[str, str], *, database: str | None = None) -> URL:
    """Build a SQLAlchemy URL from discrete PG* env vars without logging secrets."""
    db_name = database or env.get("QAAS_DATABASE_NAME", "qaas_app")
    if not DB_NAME_RE.match(db_name):
        msg = f"invalid logical database name: {db_name!r}"
        raise ConfigValidationError(msg)
    host = (env.get("PGHOST") or "").strip()
    if not host:
        raise ConfigValidationError(
            "missing PGHOST: set PGHOST or provide an explicit database URL"
        )
    raw_port = env.get("PGPORT", "5432") or "5432"
    try:
        port = int(raw_port)
    except (TypeError, ValueError):
        raise ConfigValidationError(
            "invalid PGPORT value: expected an integer between 1 and 65535"
        ) from None
    if port < 1 or port > 65535:
        raise ConfigValidationError(
            "invalid PGPORT value: expected an integer between 1 and 65535"
        )
    user = env.get("PGUSER", "postgres")
    password = env.get("PGPASSWORD", "")
    return URL.create(
        "postgresql+asyncpg",
        username=user,
        password=password,
        host=host,
        port=port,
        database=db_name,
    )


async def _create_missing_databases_once(url: URL, names: tuple[str, ...]) -> list[str]:
    engine = create_async_engine(url, isolation_level="AUTOCOMMIT")
    created: list[str] = []
    try:
        async with engine.connect() as conn:
            for name in names:
                exists = await conn.scalar(
                    text("SELECT 1 FROM pg_database WHERE datname = :name"),
                    {"name": name},
                )
                if exists:
                    continue
                try:
                    await conn.exec_driver_sql(f'CREATE DATABASE "{name}"')
                except SQLAlchemyError as exc:
                    if _sqlstate_from_exc(exc) == "42P04":
                        continue
                    raise
                created.append(name)
    finally:
        await engine.dispose()
    return created


async def ensure_logical_databases(
    admin_url: str | URL,
    databases: tuple[str, ...] = LOGICAL_DATABASES,
    *,
    max_attempts: int = 15,
    initial_delay: float = 0.5,
    max_delay: float = 5.0,
    sleep: Callable[[float], Any] | None = None,
) -> list[str]:
    """Create missing logical databases idempotently on the instance PostgreSQL.

    ``SQLSTATE 42P04`` duplicate-database races with another concurrent deployer
    are benign and skipped. Transient cold-start connection failures retry with
    bounded exponential backoff; authentication/permission failures fail fast.
    """
    names = tuple(databases)
    for name in names:
        if not DB_NAME_RE.match(name) or name not in ALLOWED_LOGICAL_DATABASES:
            msg = f"unsafe logical database identifier: {name!r}"
            raise ConfigValidationError(msg)
    if max_attempts < 1:
        raise ConfigValidationError("max_attempts must be at least 1")
    url = _parse_database_url(admin_url)
    if not url.drivername.startswith("postgresql"):
        return []

    for attempt in range(1, max_attempts + 1):
        try:
            return await _create_missing_databases_once(url, names)
        except Exception as exc:
            if _sqlstate_from_exc(exc) == "42P04":
                return []
            if not _is_retryable_connection_error(exc) or attempt >= max_attempts:
                raise
        delay = _retry_delay(attempt, initial_delay, max_delay)
        await _async_sleep_for(sleep, delay)
    return []


def run_alembic_upgrade(database_url: str | URL) -> None:
    """Run Alembic ``upgrade head`` against the target logical database."""
    cfg = Config()
    cfg.set_main_option("script_location", str(MIGRATIONS_DIR))
    url = _parse_database_url(database_url)
    cfg.attributes["qaas_database_url"] = url
    command.upgrade(cfg, "head")


def _run_alembic_upgrade_with_retry(
    url: URL,
    *,
    max_attempts: int,
    initial_delay: float,
    max_delay: float,
    sleep: Callable[[float], Any] | None,
) -> None:
    if not url.drivername.startswith("postgresql"):
        run_alembic_upgrade(url)
        return
    for attempt in range(1, max_attempts + 1):
        try:
            run_alembic_upgrade(url)
            return
        except Exception as exc:
            if not _is_retryable_connection_error(exc) or attempt >= max_attempts:
                raise
            _sync_sleep_for(sleep, _retry_delay(attempt, initial_delay, max_delay))


_METADATA_TABLE = Table(
    "deployment_instance_metadata",
    MetaData(),
    Column("instance_id", String(128), primary_key=True),
    Column("blueprint_version", String(32), nullable=False),
    Column("config_digest", String(80), nullable=False),
    Column("schema_revision", String(64), nullable=False),
    Column("applied_at", DateTime(timezone=True), nullable=False),
)


def _upsert_metadata_sync(conn: Connection, values: TableMetadataValues) -> None:
    dialect_name = conn.dialect.name
    non_pk_values = {
        key: value for key, value in values.items() if key != "instance_id"
    }
    if dialect_name == "postgresql":
        pg_stmt = pg_insert(_METADATA_TABLE).values(**values)
        pg_stmt = pg_stmt.on_conflict_do_update(
            index_elements=["instance_id"], set_=non_pk_values
        )
        conn.execute(pg_stmt)
        return
    if dialect_name == "sqlite":
        lite_stmt = sqlite_insert(_METADATA_TABLE).values(**values)
        lite_stmt = lite_stmt.on_conflict_do_update(
            index_elements=["instance_id"], set_=non_pk_values
        )
        conn.execute(lite_stmt)
        return
    existing = conn.execute(
        select(_METADATA_TABLE.c.instance_id).where(
            _METADATA_TABLE.c.instance_id == values["instance_id"]
        )
    ).first()
    if existing is None:
        conn.execute(_METADATA_TABLE.insert().values(**values))
    else:
        conn.execute(
            _METADATA_TABLE.update()
            .where(_METADATA_TABLE.c.instance_id == values["instance_id"])
            .values(non_pk_values)
        )


async def _upsert_metadata_async(url: URL, values: TableMetadataValues) -> None:
    engine = create_async_engine(url, poolclass=NullPool)
    try:
        async with engine.begin() as conn:
            await conn.run_sync(_upsert_metadata_sync, values)
    finally:
        await engine.dispose()


def _apply_instance_metadata(url: URL, values: TableMetadataValues) -> None:
    if url.drivername in {"postgresql+asyncpg", "sqlite+aiosqlite"}:
        asyncio.run(_upsert_metadata_async(url, values))
        return
    engine = create_engine(url, poolclass=NullPool)
    try:
        with engine.begin() as conn:
            _upsert_metadata_sync(conn, values)
    finally:
        engine.dispose()


def _upsert_after_head(
    url: URL,
    *,
    instance_id: str,
    blueprint_version: str | None,
    config_digest: str | None,
    source: Mapping[str, str],
) -> None:
    if len(instance_id) > 128:
        raise ConfigValidationError("instance_id exceeds 128 character limit")
    resolved_blueprint = (
        blueprint_version
        if blueprint_version is not None
        else (source.get("QAAS_BLUEPRINT_VERSION") or DEFAULT_BLUEPRINT_VERSION)
    )
    if not resolved_blueprint or len(resolved_blueprint) > 32:
        raise ConfigValidationError("invalid QAAS_BLUEPRINT_VERSION value")
    resolved_digest = (
        config_digest
        if config_digest is not None
        else (source.get("QAAS_CONFIG_DIGEST") or "")
    )
    if not resolved_digest:
        material = f"{instance_id}:{resolved_blueprint}".encode()
        resolved_digest = "sha256:" + hashlib.sha256(material).hexdigest()
    if len(resolved_digest) > 80:
        raise ConfigValidationError("config_digest exceeds 80 character limit")
    values: TableMetadataValues = {
        "instance_id": instance_id,
        "blueprint_version": resolved_blueprint,
        "config_digest": resolved_digest,
        "schema_revision": SCHEMA_REVISION_HEAD,
        "applied_at": datetime.now(UTC),
    }
    try:
        _apply_instance_metadata(url, values)
    except DeploymentError:
        raise
    except Exception as exc:
        secrets = _url_password_secrets(url)
        detail = _safe_failure_message(exc, secrets)
        safe_message = f"metadata upsert failed: {detail}"
        safe_cause = RuntimeError(redact_text(safe_message, sorted(secrets)))
        raise DeploymentError(safe_message, secrets=tuple(secrets)) from safe_cause


def _safe_driver_detail(exc: BaseException) -> str:
    orig = getattr(exc, "orig", None)
    raw = str(orig) if orig is not None else str(exc)
    raw = raw.split("[SQL:", 1)[0]
    return raw.replace("\r", " ").replace("\n", " ").strip()


def _safe_failure_message(exc: BaseException, secrets: set[str]) -> str:
    detail = redact_text(_safe_driver_detail(exc), sorted(secrets))
    detail = _URL_USERINFO_RE.sub(r"\1[REDACTED]\2", detail)[:300].strip()
    sqlstate = _sqlstate_from_exc(exc)
    prefix = type(exc).__name__
    if sqlstate:
        prefix = f"{prefix} (SQLSTATE {sqlstate})"
    if detail:
        return f"{prefix}: {detail}"
    return prefix


def run_db_migrations(
    *,
    env: Mapping[str, str] | None = None,
    database_url: str | None = None,
    instance_id: str | None = None,
    blueprint_version: str | None = None,
    config_digest: str | None = None,
    max_attempts: int = 15,
    initial_delay: float = 0.5,
    max_delay: float = 5.0,
    sleep: Callable[[float], Any] | None = None,
) -> list[str]:
    """Provision logical databases and apply Alembic migrations to ``qaas_app``.

    Evidence tables live in the ``evidence`` PostgreSQL schema on ``qaas_app``
    (the application ``settings.database_url``), so the full Alembic chain runs
    on ``qaas_app`` only. ``qaas_evidence`` remains in ``LOGICAL_DATABASES`` for
    provisioning compatibility, but no duplicate evidence schema is created in
    it. Explicit ``database_url`` (or env ``QAAS_DATABASE_URL``/``DATABASE_URL``)
    migrates that single database directly and returns ``[]``.

    After ``head`` is reached, ``deployment_instance_metadata`` is upserted when
    ``instance_id`` or env ``QAAS_INSTANCE_ID`` is set.
    """
    source = os.environ if env is None else env
    if max_attempts < 1:
        raise ConfigValidationError("max_attempts must be at least 1")

    explicit_raw: str | None = database_url
    if explicit_raw is None or not str(explicit_raw).strip():
        env_url = (source.get("QAAS_DATABASE_URL") or "").strip() or (
            source.get("DATABASE_URL") or ""
        ).strip()
        explicit_raw = env_url or None

    target_url: URL | None = None
    admin_url: URL | None = None
    try:
        if explicit_raw is not None:
            url = _parse_database_url(explicit_raw)
            if url.drivername not in {
                "postgresql+asyncpg",
                "sqlite",
                "sqlite+pysqlite",
                "sqlite+aiosqlite",
            }:
                raise ConfigValidationError(
                    f"unsupported database driver for migrations: {url.drivername}"
                )
            target_url = url
            _run_alembic_upgrade_with_retry(
                url,
                max_attempts=max_attempts,
                initial_delay=initial_delay,
                max_delay=max_delay,
                sleep=sleep,
            )
            effective_instance = (
                instance_id
                if instance_id is not None
                else source.get("QAAS_INSTANCE_ID", "")
            ).strip()
            if effective_instance:
                _upsert_after_head(
                    url,
                    instance_id=effective_instance,
                    blueprint_version=blueprint_version,
                    config_digest=config_digest,
                    source=source,
                )
            return []

        if not (source.get("PGHOST") or "").strip():
            raise ConfigValidationError(
                "missing database configuration: set PGHOST or QAAS_DATABASE_URL"
            )
        admin_url = build_database_url(source, database="postgres")
        app_url = build_database_url(source, database="qaas_app")
        created = asyncio.run(
            ensure_logical_databases(
                admin_url,
                max_attempts=max_attempts,
                initial_delay=initial_delay,
                max_delay=max_delay,
                sleep=sleep,
            )
        )
        _run_alembic_upgrade_with_retry(
            app_url,
            max_attempts=max_attempts,
            initial_delay=initial_delay,
            max_delay=max_delay,
            sleep=sleep,
        )
        effective_instance = (
            instance_id
            if instance_id is not None
            else source.get("QAAS_INSTANCE_ID", "")
        ).strip()
        if effective_instance:
            _upsert_after_head(
                app_url,
                instance_id=effective_instance,
                blueprint_version=blueprint_version,
                config_digest=config_digest,
                source=source,
            )
        return created
    except DeploymentError:
        raise
    except Exception as exc:
        secrets = _collect_secrets(
            source,
            tuple(url for url in (target_url, admin_url) if url is not None),
        )
        detail = _safe_failure_message(exc, secrets)
        safe_message = f"database migration failed: {detail}"
        safe_cause = RuntimeError(redact_text(safe_message, sorted(secrets)))
        raise DeploymentError(safe_message, secrets=tuple(secrets)) from safe_cause


def main() -> int:
    """CLI entrypoint used by the Railway ``preDeploy`` hook."""
    try:
        created = run_db_migrations()
    except Exception as exc:
        secrets = _collect_secrets(os.environ)
        raw_message = getattr(exc, "safe_message", None) or str(exc)
        safe_message = redact_text(str(raw_message), sorted(secrets))
        safe_message = _URL_USERINFO_RE.sub(r"\1[REDACTED]\2", safe_message)
        code = getattr(exc, "code", "deployment_error")
        print(
            json.dumps({"error": str(code), "message": safe_message}),
            file=sys.stderr,
        )
        return 1
    for name in created:
        print(f"created logical database: {name}")
    print("alembic migrations applied")
    return 0
