"""Idempotent logical-database provisioning and Alembic migrations (FR-002-01)."""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import json
import math
import os
import re
import sys
from collections.abc import Callable, Coroutine, Iterable, Mapping
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TypeVar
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
from qaas.deployment.models import BLUEPRINT_VERSION, LOGICAL_DATABASES

MIGRATIONS_DIR = Path(__file__).resolve().parent
DB_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,62}$")

SCHEMA_REVISION_HEAD = "0005_knowledge"
DEFAULT_BLUEPRINT_VERSION = BLUEPRINT_VERSION
ALLOWED_LOGICAL_DATABASES = frozenset(LOGICAL_DATABASES)

DEFAULT_MAX_ATTEMPTS = 12
MAX_ATTEMPTS_LIMIT = 30
DEFAULT_INITIAL_DELAY_SECONDS = 0.5
DEFAULT_MAX_DELAY_SECONDS = 5.0
MAX_SINGLE_DELAY_SECONDS = 5.0
DEFAULT_MAX_TOTAL_RETRY_SLEEP_SECONDS = 40.0
MAX_TOTAL_RETRY_SLEEP_SECONDS = 45.0
OVERRIDE_MAX_TOTAL_RETRY_SLEEP_SECONDS = 60.0

_URL_USERINFO_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^:/\s@]+:)[^@\s]+(@)")
_SQLSTATE_RE = re.compile(r"[0-9A-Z]{5}")
_CLASS_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
_CODE_RE = re.compile(r"[a-z0-9_]{1,64}")
_TRANSIENT_SQLSTATES = frozenset({"57P01", "57P02", "57P03", "53300"})

TableMetadataValues = dict[str, Any]
_T = TypeVar("_T")


def _make_sanitized_error(
    class_name: str, sqlstate: str | None, phase: str
) -> DeploymentError:
    message = _format_safe_failure(class_name, sqlstate, phase)
    err = DeploymentError(message)
    err.__dict__["original_type"] = class_name
    err.__dict__["sqlstate"] = sqlstate
    err.__dict__["phase"] = phase
    return err


def _safe_getattr(obj: Any, name: str) -> Any:
    try:
        return getattr(obj, name)
    except Exception:
        return None


def _url_password_secrets(url: URL) -> set[str]:
    password = url.password
    if not password:
        return set()
    return {password, quote(password, safe=""), quote_plus(password)}


def _collect_secrets(source: Mapping[str, str], urls: Iterable[URL] = ()) -> set[str]:
    secrets: set[str] = set()
    value = source.get("PGPASSWORD", "")
    if value:
        secrets.add(value)
    collected_urls = list(urls)
    for key in ("QAAS_DATABASE_URL", "DATABASE_URL"):
        raw_env_url = (source.get(key) or "").strip()
        if raw_env_url:
            parsed: URL | None = None
            try:
                parsed = make_url(raw_env_url)
            except (ArgumentError, ValueError):
                parsed = None
            if parsed is not None:
                collected_urls.append(parsed)
    for url in collected_urls:
        secrets.update(_url_password_secrets(url))
    return {secret for secret in secrets if secret}


def _redact_secrets(text: str, secrets: Iterable[str]) -> str:
    """Scrub secrets of length >=8 plus URL userinfo; keep short words intact."""
    result = _URL_USERINFO_RE.sub(r"\1***\2", text)
    long_secrets = sorted(
        {s for s in secrets if s and len(s) >= 8},
        key=len,
        reverse=True,
    )
    for secret in long_secrets:
        result = result.replace(secret, "***")
        encodings = {
            quote(secret, safe=""),
            quote_plus(secret),
            quote_plus(secret, safe=""),
        }
        for encoded in encodings:
            if len(encoded) >= 8:
                result = re.sub(
                    re.escape(encoded),
                    "***",
                    result,
                    flags=re.IGNORECASE,
                )
    return redact_text(result)


def _sqlstate_from_exc(exc: BaseException) -> str | None:
    queue: list[Any] = [exc]
    seen: set[int] = set()
    while queue and len(seen) < 32:
        node = queue.pop(0)
        if node is None or id(node) in seen:
            continue
        seen.add(id(node))
        for attr in ("sqlstate", "pgcode"):
            value = _safe_getattr(node, attr)
            if isinstance(value, str):
                candidate = value.strip()
                if _SQLSTATE_RE.fullmatch(candidate):
                    return candidate
        for candidate_node in (
            _safe_getattr(node, "orig"),
            _safe_getattr(node, "__cause__"),
            (
                None
                if _safe_getattr(node, "__suppress_context__")
                else _safe_getattr(node, "__context__")
            ),
        ):
            if candidate_node is not None:
                queue.append(candidate_node)
    return None


def _safe_class_name(exc: BaseException) -> str:
    name = type(exc).__name__
    return name if _CLASS_NAME_RE.fullmatch(name) else "Exception"


def _is_retryable_connection_error(exc: BaseException) -> bool:
    sqlstate = _sqlstate_from_exc(exc)
    if sqlstate:
        if sqlstate.startswith("28") or sqlstate in {"42501", "42P04"}:
            return False
        return sqlstate.startswith("08") or sqlstate in _TRANSIENT_SQLSTATES
    orig = _safe_getattr(exc, "orig")
    if orig is not None and type(orig).__module__.startswith("sqlite3"):
        return False
    return isinstance(exc, (OperationalError, ConnectionError, TimeoutError))


def _safe_float(value: Any, fallback: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return fallback
    converted = float(value)
    return converted if math.isfinite(converted) else fallback


def _clamp(value: float, low: float, high: float) -> float:
    return min(max(value, low), high)


def _build_retry_schedule(
    *,
    max_attempts: int = DEFAULT_MAX_ATTEMPTS,
    initial_delay: float = DEFAULT_INITIAL_DELAY_SECONDS,
    max_delay: float = DEFAULT_MAX_DELAY_SECONDS,
    max_total_sleep: float | None = None,
) -> tuple[int, tuple[float, ...]]:
    """Build an upfront bounded sleep schedule and effective max attempt count.

    ``max_attempts`` clamps to ``1..30`` and sleep delays clamp to ``0..5s`` each.
    Total scheduled sleep never exceeds ``max_total_sleep`` (default 40s; explicit
    overrides clamp to ``0..60s``). Returned attempt count is ``len(delays) + 1`` so
    sleeps and attempts are guaranteed by construction, never nested.
    """
    raw_attempts = _safe_float(max_attempts, float(DEFAULT_MAX_ATTEMPTS))
    attempts_cap = int(_clamp(raw_attempts, 1, float(MAX_ATTEMPTS_LIMIT)))
    budget = (
        DEFAULT_MAX_TOTAL_RETRY_SLEEP_SECONDS
        if max_total_sleep is None
        else _clamp(
            _safe_float(max_total_sleep, 0.0),
            0.0,
            OVERRIDE_MAX_TOTAL_RETRY_SLEEP_SECONDS,
        )
    )
    base_delay = _clamp(
        _safe_float(initial_delay, DEFAULT_INITIAL_DELAY_SECONDS),
        0.0,
        MAX_SINGLE_DELAY_SECONDS,
    )
    cap_delay = _clamp(
        _safe_float(max_delay, DEFAULT_MAX_DELAY_SECONDS),
        0.0,
        MAX_SINGLE_DELAY_SECONDS,
    )

    delays: list[float] = []
    total = 0.0
    for index in range(1, attempts_cap):
        remaining = budget - total
        if remaining <= 1e-12:
            break
        raw_delay = min(base_delay * (2.0 ** (index - 1)), cap_delay)
        step = max(min(raw_delay, remaining), 0.0)
        delays.append(step)
        total += step
    return len(delays) + 1, tuple(delays)


async def _async_sleep_for(sleep: Callable[[float], Any] | None, delay: float) -> None:
    if sleep is None:
        await asyncio.sleep(delay)
        return
    result = sleep(delay)
    if inspect.isawaitable(result):
        await result


def _has_running_loop() -> bool:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return False
    return True


def _run_in_clean_sync_context(fn: Callable[[], _T]) -> _T:
    if not _has_running_loop():
        return fn()
    with ThreadPoolExecutor(
        max_workers=1, thread_name_prefix="qaas-migration-runner"
    ) as pool:
        future = pool.submit(fn)
        return future.result()


def _run_coroutine_sync(
    factory: Callable[[], Coroutine[Any, Any, _T]],
) -> _T:
    def _invoke() -> _T:
        return asyncio.run(factory())

    return _run_in_clean_sync_context(_invoke)


def _normalize_url_object(url: URL) -> URL:
    if url.drivername in {"postgres", "postgresql"}:
        return url.set(drivername="postgresql+asyncpg")
    return url


def _parse_database_url(raw: str | URL) -> URL:
    if isinstance(raw, URL):
        return _normalize_url_object(raw)
    if not isinstance(raw, str) or not raw.strip():
        raise ConfigValidationError("database URL is empty")
    parsed: URL | None = None
    try:
        parsed = make_url(raw.strip())
    except (ArgumentError, ValueError):
        parsed = None
    if parsed is None:
        raise ConfigValidationError("invalid database URL")
    return _normalize_url_object(parsed)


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
    port: int | None = None
    try:
        port = int(raw_port)
    except (TypeError, ValueError):
        port = None
    if port is None or port < 1 or port > 65535:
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
    max_attempts: int = DEFAULT_MAX_ATTEMPTS,
    initial_delay: float = DEFAULT_INITIAL_DELAY_SECONDS,
    max_delay: float = DEFAULT_MAX_DELAY_SECONDS,
    max_total_sleep: float | None = None,
    sleep: Callable[[float], Any] | None = None,
) -> list[str]:
    """Create missing logical databases idempotently on instance PostgreSQL.

    Retries ONLY this admin provisioning/connectivity phase on one upfront
    bounded schedule (never DDL migrations). ``42P04`` duplicate-database races
    are benign; auth (``28*``) and permission (``42501``) errors fail fast.
    """
    names = tuple(databases)
    for name in names:
        if not DB_NAME_RE.match(name) or name not in ALLOWED_LOGICAL_DATABASES:
            msg = f"unsafe logical database identifier: {name!r}"
            raise ConfigValidationError(msg)
    url = _parse_database_url(admin_url)
    if not url.drivername.startswith("postgresql"):
        return []

    _, delays = _build_retry_schedule(
        max_attempts=max_attempts,
        initial_delay=initial_delay,
        max_delay=max_delay,
        max_total_sleep=max_total_sleep,
    )
    for attempt_index in range(len(delays) + 1):
        failure: BaseException | None = None
        race_duplicate = False
        created: list[str] = []
        succeeded = False
        try:
            created = await _create_missing_databases_once(url, names)
            succeeded = True
        except Exception as exc:
            if _sqlstate_from_exc(exc) == "42P04":
                race_duplicate = True
            else:
                failure = exc

        if succeeded:
            return created
        if race_duplicate:
            return []
        if failure is not None:
            if attempt_index < len(delays) and _is_retryable_connection_error(failure):
                await _async_sleep_for(sleep, delays[attempt_index])
                continue
            raise failure
    return []


def _run_alembic_once(database_url: str | URL) -> None:
    cfg = Config()
    cfg.set_main_option("script_location", str(MIGRATIONS_DIR))
    url = _parse_database_url(database_url)
    cfg.attributes["qaas_database_url"] = url
    command.upgrade(cfg, "head")


def run_alembic_upgrade(database_url: str | URL) -> None:
    """Run Alembic ``upgrade head`` exactly once with no DDL retry."""
    _run_in_clean_sync_context(lambda: _run_alembic_once(database_url))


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
        _run_coroutine_sync(lambda: _upsert_metadata_async(url, values))
        return
    engine = create_engine(url, poolclass=NullPool)
    try:
        with engine.begin() as conn:
            _upsert_metadata_sync(conn, values)
    finally:
        engine.dispose()


def _format_safe_failure(class_name: str, sqlstate: str | None, phase: str) -> str:
    if sqlstate is not None:
        return (
            f"database migration failed ({class_name}, SQLSTATE {sqlstate}) "
            f"during {phase}"
        )
    return f"database migration failed ({class_name}) during {phase}"


def _capture_safe(
    call: Callable[[], _T], *, phase: str
) -> tuple[_T | None, DeploymentError | None]:
    """Run risky work and convert any exception into a clean detached error.

    The new ``DeploymentError`` is constructed and returned after the
    ``except`` suite finishes and raised by callers outside ``except`` blocks, so
    neither ``__cause__`` nor ``__context__`` points to the original exception.
    """
    class_name = ""
    sqlstate: str | None = None
    failed = False
    result: _T | None = None
    try:
        result = call()
    except Exception as exc:
        class_name = _safe_class_name(exc)
        sqlstate = _sqlstate_from_exc(exc)
        failed = True

    if failed:
        return None, _make_sanitized_error(class_name, sqlstate, phase)
    return result, None


def _parse_env_int(raw: str) -> int | None:
    try:
        return int(raw.strip())
    except ValueError:
        return None


def _parse_env_nonnegative_float(raw: str) -> float | None:
    try:
        value = float(raw.strip())
    except ValueError:
        return None
    if not math.isfinite(value) or value < 0:
        return None
    return value


def _resolve_retry_options(
    source: Mapping[str, str],
    *,
    max_attempts: int | None,
    initial_delay: float | None,
    max_total_sleep: float | None,
) -> tuple[int, float, float | None]:
    resolved_attempts = max_attempts
    if resolved_attempts is None:
        raw_attempts_env = (source.get("QAAS_MIGRATION_MAX_ATTEMPTS") or "").strip()
        if raw_attempts_env:
            parsed_attempts = _parse_env_int(raw_attempts_env)
            if parsed_attempts is None:
                raise ConfigValidationError("invalid QAAS_MIGRATION_MAX_ATTEMPTS value")
            resolved_attempts = parsed_attempts
    if resolved_attempts is None:
        resolved_attempts = DEFAULT_MAX_ATTEMPTS

    resolved_initial = initial_delay
    if resolved_initial is None:
        raw_base_ms = (source.get("QAAS_MIGRATION_RETRY_BASE_MS") or "").strip()
        if raw_base_ms:
            parsed_ms = _parse_env_nonnegative_float(raw_base_ms)
            if parsed_ms is None:
                raise ConfigValidationError(
                    "invalid QAAS_MIGRATION_RETRY_BASE_MS value"
                )
            resolved_initial = parsed_ms / 1000.0
        else:
            resolved_initial = DEFAULT_INITIAL_DELAY_SECONDS

    resolved_total = max_total_sleep
    if resolved_total is None:
        raw_total_env = (
            source.get("QAAS_MIGRATION_MAX_TOTAL_SLEEP_SECONDS") or ""
        ).strip()
        if raw_total_env:
            parsed_total = _parse_env_nonnegative_float(raw_total_env)
            if parsed_total is None:
                raise ConfigValidationError(
                    "invalid QAAS_MIGRATION_MAX_TOTAL_SLEEP_SECONDS value"
                )
            resolved_total = parsed_total

    return resolved_attempts, resolved_initial, resolved_total


def _maybe_upsert_metadata(
    url: URL,
    *,
    instance_id: str | None,
    blueprint_version: str | None,
    config_digest: str | None,
    source: Mapping[str, str],
) -> DeploymentError | None:
    effective_instance = (
        instance_id
        if instance_id is not None
        else (source.get("QAAS_INSTANCE_ID") or "")
    ).strip()
    if not effective_instance:
        return None

    def _work() -> None:
        if len(effective_instance) > 128:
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
            material = f"{effective_instance}:{resolved_blueprint}".encode()
            resolved_digest = "sha256:" + hashlib.sha256(material).hexdigest()
        if len(resolved_digest) > 80:
            raise ConfigValidationError("config_digest exceeds 80 character limit")
        values: TableMetadataValues = {
            "instance_id": effective_instance,
            "blueprint_version": resolved_blueprint,
            "config_digest": resolved_digest,
            "schema_revision": SCHEMA_REVISION_HEAD,
            "applied_at": datetime.now(UTC),
        }
        _apply_instance_metadata(url, values)

    _, err = _capture_safe(_work, phase="instance metadata upsert")
    return err


def _run_db_migrations_impl(
    *,
    env: Mapping[str, str] | None,
    database_url: str | None,
    instance_id: str | None,
    blueprint_version: str | None,
    config_digest: str | None,
    max_attempts: int | None,
    initial_delay: float | None,
    max_delay: float,
    max_total_sleep: float | None,
    sleep: Callable[[float], Any] | None,
) -> list[str]:
    source = os.environ if env is None else env
    (
        resolved_attempts,
        resolved_initial,
        resolved_total,
    ) = _resolve_retry_options(
        source,
        max_attempts=max_attempts,
        initial_delay=initial_delay,
        max_total_sleep=max_total_sleep,
    )

    explicit_input: str | None = database_url
    if explicit_input is None or not str(explicit_input).strip():
        env_url = (source.get("QAAS_DATABASE_URL") or "").strip() or (
            source.get("DATABASE_URL") or ""
        ).strip()
        explicit_input = env_url or None

    if explicit_input is not None:
        url = _parse_database_url(explicit_input)
        if url.drivername not in {
            "postgresql+asyncpg",
            "sqlite",
            "sqlite+pysqlite",
            "sqlite+aiosqlite",
        }:
            raise ConfigValidationError("unsupported database driver for migrations")
        _, mig_err = _capture_safe(
            lambda: run_alembic_upgrade(url), phase="schema migration"
        )
        if mig_err is not None:
            raise mig_err
        meta_err = _maybe_upsert_metadata(
            url,
            instance_id=instance_id,
            blueprint_version=blueprint_version,
            config_digest=config_digest,
            source=source,
        )
        if meta_err is not None:
            raise meta_err
        return []

    if not (source.get("PGHOST") or "").strip():
        raise ConfigValidationError(
            "missing database configuration: set PGHOST or QAAS_DATABASE_URL"
        )
    admin_url = build_database_url(source, database="postgres")
    app_url = build_database_url(source, database="qaas_app")

    prov_result, prov_err = _capture_safe(
        lambda: _run_coroutine_sync(
            lambda: ensure_logical_databases(
                admin_url,
                max_attempts=resolved_attempts,
                initial_delay=resolved_initial,
                max_delay=max_delay,
                max_total_sleep=resolved_total,
                sleep=sleep,
            )
        ),
        phase="database provisioning",
    )
    if prov_err is not None:
        raise prov_err

    _, mig_err = _capture_safe(
        lambda: run_alembic_upgrade(app_url), phase="schema migration"
    )
    if mig_err is not None:
        raise mig_err

    meta_err = _maybe_upsert_metadata(
        app_url,
        instance_id=instance_id,
        blueprint_version=blueprint_version,
        config_digest=config_digest,
        source=source,
    )
    if meta_err is not None:
        raise meta_err
    return prov_result if prov_result is not None else []


def run_db_migrations(
    *,
    env: Mapping[str, str] | None = None,
    database_url: str | None = None,
    instance_id: str | None = None,
    blueprint_version: str | None = None,
    config_digest: str | None = None,
    max_attempts: int | None = None,
    initial_delay: float | None = None,
    max_delay: float = DEFAULT_MAX_DELAY_SECONDS,
    max_total_sleep: float | None = None,
    sleep: Callable[[float], Any] | None = None,
) -> list[str]:
    """Provision databases and apply Alembic ``head`` without replaying DDL.

    Evidence tables live in the ``evidence`` schema on ``qaas_app``. ``PGHOST``
    mode provisions all four ``LOGICAL_DATABASES`` (bounded transient connect
    retry on provisioning only: default max 12 attempts, total scheduled sleep
    <=40s) and runs Alembic ``command.upgrade`` once on ``qaas_app``. Explicit
    ``database_url`` (or ``QAAS_DATABASE_URL``/``DATABASE_URL``) migrates that
    single DB once and returns ``[]``.

    ``command.upgrade`` and metadata upsert never retry. Retry options may be
    overridden via kwargs or env ``QAAS_MIGRATION_MAX_ATTEMPTS``,
    ``QAAS_MIGRATION_RETRY_BASE_MS`` (milliseconds) and
    ``QAAS_MIGRATION_MAX_TOTAL_SLEEP_SECONDS`` within safe caps (attempts 1..30,
    total sleep 0..60s override; default <=40s). For relative SQLite file URLs
    the persistent sidecar ``<resolved_main_db>.evidence`` is created next to
    the resolved main DB file (tests should pass paths under ``tmp_path``).

    Safe when called from a running asyncio event loop: work is delegated to a
    joined single worker thread. Raises only redacted ``DeploymentError`` types
    with no ``__cause__``/``__context__`` chain to raw driver exceptions.
    """
    return _run_in_clean_sync_context(
        lambda: _run_db_migrations_impl(
            env=env,
            database_url=database_url,
            instance_id=instance_id,
            blueprint_version=blueprint_version,
            config_digest=config_digest,
            max_attempts=max_attempts,
            initial_delay=initial_delay,
            max_delay=max_delay,
            max_total_sleep=max_total_sleep,
            sleep=sleep,
        )
    )


def main() -> int:
    """CLI entrypoint used by the Railway ``preDeploy`` hook."""
    try:
        created = run_db_migrations()
    except Exception as exc:
        env_secrets = _collect_secrets(os.environ)
        if type(exc) is DeploymentError and "original_type" in vars(exc):
            raw_code = "database_migration_failed"
            message = _redact_secrets(exc.safe_message, env_secrets)
        elif isinstance(exc, ConfigValidationError):
            raw_code = getattr(exc, "code", "config_validation_error")
            raw_message = getattr(exc, "safe_message", "")
            message = _redact_secrets(str(raw_message), env_secrets)
        else:
            raw_code = "deployment_error"
            message = _redact_secrets(
                _format_safe_failure(
                    _safe_class_name(exc),
                    _sqlstate_from_exc(exc),
                    "migration execution",
                ),
                env_secrets,
            )
        code = (
            raw_code
            if isinstance(raw_code, str) and _CODE_RE.fullmatch(raw_code)
            else "deployment_error"
        )
        message = message.replace("\r", " ").replace("\n", " ")[:500]
        print(json.dumps({"error": code, "message": message}), file=sys.stderr)
        return 1
    for name in created:
        print(f"created logical database: {name}")
    print("alembic migrations applied")
    return 0
