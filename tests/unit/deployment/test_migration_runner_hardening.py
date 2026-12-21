"""Hardening tests for logical DB provisioning, retries, redaction, and upsert."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import IntegrityError, OperationalError

from qaas.deployment.errors import ConfigValidationError, DeploymentError
from qaas.deployment.migrations import (
    build_database_url,
    ensure_logical_databases,
    main,
    run_alembic_upgrade,
    run_db_migrations,
)
from qaas.deployment.models import BLUEPRINT_VERSION, LOGICAL_DATABASES

CANARY = "Sup3rSecretCanary99"
REPO_ROOT = Path(__file__).resolve().parents[3]


class _OrigError(Exception):
    def __init__(
        self, message: str, sqlstate: str | None = None, pgcode: str | None = None
    ) -> None:
        super().__init__(message)
        if sqlstate is not None:
            self.sqlstate = sqlstate
        if pgcode is not None:
            self.pgcode = pgcode


def _make_dbapi_error(
    cls: type[OperationalError] | type[IntegrityError],
    message: str,
    *,
    sqlstate: str | None = None,
    pgcode: str | None = None,
) -> OperationalError | IntegrityError:
    orig = _OrigError(message, sqlstate=sqlstate, pgcode=pgcode)
    return cls("CREATE DATABASE statement failed", {"password": CANARY}, orig)


@dataclass
class _ScriptState:
    connect_outcomes: list[BaseException | None] = field(default_factory=lambda: [None])
    existing: set[str] = field(default_factory=set)
    create_errors: dict[str, list[Exception]] = field(default_factory=dict)
    connect_calls: int = 0
    dispose_calls: int = 0
    create_sql: list[str] = field(default_factory=list)
    engine_urls: list[URL] = field(default_factory=list)


class _AsyncCtx:
    def __init__(
        self, conn: _ScriptedConn | None = None, exc: BaseException | None = None
    ) -> None:
        self._conn = conn
        self._exc = exc

    async def __aenter__(self) -> _ScriptedConn:
        if self._exc is not None:
            raise self._exc
        assert self._conn is not None
        return self._conn

    async def __aexit__(self, *_args: object) -> None:
        return None


class _ScriptedConn:
    def __init__(self, state: _ScriptState) -> None:
        self._state = state

    async def scalar(self, _stmt: object, params: dict[str, str]) -> int | None:
        name = params["name"]
        return 1 if name in self._state.existing else None

    async def exec_driver_sql(self, sql: str) -> None:
        self._state.create_sql.append(sql)
        name = sql.split('"')[1]
        queue = self._state.create_errors.get(name)
        if queue:
            exc = queue.pop(0)
            if exc is not None:
                raise exc
        self._state.existing.add(name)


class _ScriptedEngine:
    def __init__(self, state: _ScriptState) -> None:
        self._state = state

    def connect(self) -> _AsyncCtx:
        state = self._state
        idx = min(state.connect_calls, len(state.connect_outcomes) - 1)
        state.connect_calls += 1
        outcome = state.connect_outcomes[idx]
        if isinstance(outcome, BaseException):
            return _AsyncCtx(exc=outcome)
        return _AsyncCtx(conn=_ScriptedConn(state))

    async def dispose(self) -> None:
        self._state.dispose_calls += 1


def _install_engine_factory(
    monkeypatch: pytest.MonkeyPatch, state: _ScriptState
) -> None:
    def _factory(url: URL, **_kwargs: Any) -> _ScriptedEngine:
        state.engine_urls.append(url)
        return _ScriptedEngine(state)

    monkeypatch.setattr("qaas.deployment.migrations.create_async_engine", _factory)


def _forbid_socket(monkeypatch: pytest.MonkeyPatch) -> None:
    def _blocked(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("network socket attempt forbidden in test")

    monkeypatch.setattr(socket, "create_connection", _blocked)
    monkeypatch.setattr(socket.socket, "connect", _blocked)


def _forbid_upgrade(monkeypatch: pytest.MonkeyPatch) -> None:
    def _blocked(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("run_alembic_upgrade must not be called")

    monkeypatch.setattr("qaas.deployment.migrations.run_alembic_upgrade", _blocked)


def test_run_db_migrations_normalizes_postgres_urls_to_asyncpg(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: list[tuple[URL, str]] = []

    def _fake_upgrade(cfg: Any, revision: str) -> None:
        url = cfg.attributes["qaas_database_url"]
        captured.append((url, revision))

    monkeypatch.setattr("qaas.deployment.migrations.command.upgrade", _fake_upgrade)
    for raw in (
        f"postgres://qaas:{CANARY}@pg.internal:5432/qaas_app",
        f"postgresql://qaas:{CANARY}@pg.internal:5432/qaas_app",
    ):
        assert run_db_migrations(database_url=raw, env={}) == []

    assert len(captured) == 2
    for url, revision in captured:
        assert url.drivername == "postgresql+asyncpg"
        assert url.database == "qaas_app"
        assert url.host == "pg.internal"
        assert revision == "head"
        rendered = url.render_as_string(hide_password=False)
        assert rendered.startswith("postgresql+asyncpg://")
        assert CANARY in rendered
        assert CANARY not in url.render_as_string(hide_password=True)

    captured.clear()
    run_alembic_upgrade("postgres://qaas@pg.internal/qaas_app")
    assert captured[0][0].drivername == "postgresql+asyncpg"


def test_env_database_urls_supported_with_explicit_precedence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[str] = []

    def _fake_upgrade(cfg: Any, _revision: str) -> None:
        url = cfg.attributes["qaas_database_url"]
        seen.append(f"{url.drivername}|{url.host}|{url.database}")

    monkeypatch.setattr("qaas.deployment.migrations.command.upgrade", _fake_upgrade)
    run_db_migrations(
        env={
            "QAAS_DATABASE_URL": "postgresql://qaas@qaas-host/qaas_app",
            "DATABASE_URL": "postgresql://qaas@fallback-host/qaas_app",
        }
    )
    run_db_migrations(env={"DATABASE_URL": "postgresql://qaas@fallback-host/qaas_app"})
    run_db_migrations(
        env={"DATABASE_URL": "postgresql://qaas@fallback-host/qaas_app"},
        database_url="postgres://qaas@explicit-host/qaas_app",
    )
    assert seen == [
        "postgresql+asyncpg|qaas-host|qaas_app",
        "postgresql+asyncpg|fallback-host|qaas_app",
        "postgresql+asyncpg|explicit-host|qaas_app",
    ]


def test_missing_pg_host_fails_fast_with_zero_socket_or_engine_attempts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _forbid_socket(monkeypatch)
    _forbid_upgrade(monkeypatch)

    def _no_engine(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("create_async_engine must not be called")

    monkeypatch.setattr("qaas.deployment.migrations.create_async_engine", _no_engine)

    for bad_env in (
        {},
        {"PGHOST": "   "},
        {"PGPASSWORD": CANARY},
    ):
        with pytest.raises(DeploymentError) as exc_info:
            run_db_migrations(env=bad_env)
        assert CANARY not in str(exc_info.value)
        assert CANARY not in repr(exc_info.value.__cause__)
        assert "Traceback" not in str(exc_info.value)

    with pytest.raises(DeploymentError):
        build_database_url({})


def test_build_database_url_validates_port_and_database_identifier() -> None:
    for bad_port in ("notaport", "0", "65536", "-1"):
        with pytest.raises(ConfigValidationError, match="PGPORT"):
            build_database_url({"PGHOST": "pg.internal", "PGPORT": bad_port})
    url = build_database_url(
        {"PGHOST": "pg.internal", "PGPORT": "5433", "PGPASSWORD": CANARY}
    )
    assert url.drivername == "postgresql+asyncpg"
    assert url.port == 5433
    assert url.database == "qaas_app"
    assert CANARY not in url.render_as_string(hide_password=True)


def test_invalid_database_urls_fail_redacted_before_alembic(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _forbid_socket(monkeypatch)
    _forbid_upgrade(monkeypatch)

    with pytest.raises(DeploymentError) as exc_info:
        run_db_migrations(
            env={},
            database_url=f"postgresql://qaas:{CANARY}@pg.internal:notaport/qaas_app",
        )
    assert CANARY not in str(exc_info.value)
    assert CANARY not in repr(exc_info.value.__cause__)

    with pytest.raises(DeploymentError) as exc_info:
        run_db_migrations(
            env={}, database_url=f"mysql://qaas:{CANARY}@pg.internal/qaas_app"
        )
    assert CANARY not in str(exc_info.value)
    assert CANARY not in repr(exc_info.value.__cause__)


def test_duplicate_database_42p04_race_tolerated_per_database_and_connect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    race_err = _make_dbapi_error(
        OperationalError,
        'database "qaas_evidence" already exists',
        sqlstate="42P04",
        pgcode="42P04",
    )
    state = _ScriptState(
        existing={"qaas_app"},
        create_errors={"qaas_evidence": [race_err]},
    )
    _install_engine_factory(monkeypatch, state)
    delays: list[float] = []
    created = asyncio.run(
        ensure_logical_databases(
            "postgresql://qaas@pg.internal/postgres",
            sleep=delays.append,
            max_attempts=5,
        )
    )
    assert created == ["temporal", "temporal_visibility"]
    assert state.connect_calls == 1
    assert delays == []
    assert state.dispose_calls == 1
    assert state.create_sql == [
        'CREATE DATABASE "qaas_evidence"',
        'CREATE DATABASE "temporal"',
        'CREATE DATABASE "temporal_visibility"',
    ]

    outer_state = _ScriptState(
        connect_outcomes=[
            _make_dbapi_error(
                OperationalError, "duplicate database race", pgcode="42P04"
            )
        ]
    )
    _install_engine_factory(monkeypatch, outer_state)
    assert (
        asyncio.run(
            ensure_logical_databases(
                "postgresql+asyncpg://qaas@pg.internal/postgres",
                max_attempts=5,
                sleep=delays.append,
            )
        )
        == []
    )
    assert outer_state.connect_calls == 1
    assert delays == []


def test_ensure_logical_databases_rejects_non_allowlisted_names(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _no_engine(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("engine must not be created")

    monkeypatch.setattr("qaas.deployment.migrations.create_async_engine", _no_engine)
    for bad in ('bad"; DROP DATABASE postgres;--', "unapproved_db"):
        with pytest.raises(ConfigValidationError, match="unsafe logical database"):
            asyncio.run(
                ensure_logical_databases(
                    "postgresql://qaas@localhost/postgres", databases=(bad,)
                )
            )


def test_integrity_and_permission_errors_fail_closed_without_retry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    integrity = _make_dbapi_error(
        IntegrityError, "unique violation", sqlstate="23505", pgcode="23505"
    )
    integrity_state = _ScriptState(create_errors={"qaas_app": [integrity]})
    _install_engine_factory(monkeypatch, integrity_state)
    delays: list[float] = []
    with pytest.raises(IntegrityError):
        asyncio.run(
            ensure_logical_databases(
                "postgresql://qaas@pg.internal/postgres",
                sleep=delays.append,
            )
        )
    assert integrity_state.connect_calls == 1
    assert integrity_state.dispose_calls == 1
    assert delays == []

    for sqlstate in ("42501", "42601"):
        perm_state = _ScriptState(
            connect_outcomes=[
                _make_dbapi_error(
                    OperationalError, "denied", sqlstate=sqlstate, pgcode=sqlstate
                )
            ]
        )
        _install_engine_factory(monkeypatch, perm_state)
        with pytest.raises(OperationalError):
            asyncio.run(
                ensure_logical_databases(
                    "postgresql://qaas@pg.internal/postgres",
                    max_attempts=15,
                    sleep=delays.append,
                )
            )
        assert perm_state.connect_calls == 1
        assert delays == []


def test_cold_start_transient_retry_succeeds_on_nth_with_capped_backoff(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    outcomes: list[BaseException | None] = [
        _make_dbapi_error(OperationalError, "connection refused"),
        _make_dbapi_error(OperationalError, "connection reset", sqlstate="08006"),
        _make_dbapi_error(
            OperationalError, "starting up", sqlstate="57P03", pgcode="57P03"
        ),
        None,
    ]
    state = _ScriptState(connect_outcomes=outcomes)
    _install_engine_factory(monkeypatch, state)
    delays: list[float] = []
    created = asyncio.run(
        ensure_logical_databases(
            "postgresql://qaas@pg.internal/postgres",
            databases=("qaas_app",),
            max_attempts=5,
            initial_delay=0.25,
            max_delay=0.5,
            sleep=delays.append,
        )
    )
    assert created == ["qaas_app"]
    assert state.connect_calls == 4
    assert state.dispose_calls == 4
    assert delays == [0.25, 0.5, 0.5]


def test_cold_start_retry_exhaustion_and_run_db_migrations_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state = _ScriptState(
        connect_outcomes=[_make_dbapi_error(OperationalError, "refused")]
    )
    _install_engine_factory(monkeypatch, state)
    delays: list[float] = []
    with pytest.raises(OperationalError):
        asyncio.run(
            ensure_logical_databases(
                "postgresql://qaas@pg.internal/postgres",
                max_attempts=6,
                sleep=delays.append,
            )
        )
    assert state.connect_calls == 6
    assert delays == [0.5, 1.0, 2.0, 4.0, 5.0]

    full_state = _ScriptState(
        connect_outcomes=[
            _make_dbapi_error(OperationalError, f"refused password {CANARY}")
        ]
    )
    _install_engine_factory(monkeypatch, full_state)
    full_delays: list[float] = []
    with pytest.raises(DeploymentError) as exc_info:
        run_db_migrations(
            env={
                "PGHOST": "pg.internal",
                "PGUSER": "qaas",
                "PGPASSWORD": CANARY,
            },
            sleep=full_delays.append,
        )
    assert full_state.connect_calls == 12
    assert len(full_delays) == 11
    assert sum(full_delays) == pytest.approx(40.0, abs=1e-6)
    assert sum(full_delays) <= 45.0
    assert CANARY not in str(exc_info.value)
    assert CANARY not in repr(exc_info.value.__cause__)


def test_auth_failure_28p01_fails_fast_and_redacts_canary_everywhere(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    orig_msg = f'password authentication failed for user "qaas" ({CANARY})'
    state = _ScriptState(
        connect_outcomes=[
            _make_dbapi_error(
                OperationalError, orig_msg, sqlstate="28P01", pgcode="28P01"
            )
        ]
    )
    _install_engine_factory(monkeypatch, state)
    _forbid_socket(monkeypatch)
    delays: list[float] = []
    with pytest.raises(DeploymentError) as exc_info:
        run_db_migrations(
            env={
                "PGHOST": "pg.railway.internal",
                "PGUSER": "qaas",
                "PGPASSWORD": CANARY,
            },
            sleep=delays.append,
        )
    exc = exc_info.value
    assert isinstance(exc, DeploymentError)
    assert state.connect_calls == 1
    assert delays == []
    assert "28P01" in str(exc)
    assert CANARY not in str(exc)
    assert CANARY not in repr(exc)
    assert CANARY not in repr(exc.__cause__)
    assert "[parameters:" not in str(exc)

    url_state = _ScriptState(
        connect_outcomes=[
            _make_dbapi_error(
                OperationalError,
                f"auth failed for {CANARY} or {quote(CANARY, safe='')}",
                sqlstate="28P01",
            )
        ]
    )
    _install_engine_factory(monkeypatch, url_state)
    with pytest.raises(DeploymentError) as url_exc:
        run_db_migrations(
            env={},
            database_url=f"postgresql://qaas:{CANARY}@pg.internal:5432/qaas_app",
            max_attempts=5,
            sleep=delays.append,
        )
    assert CANARY not in str(url_exc.value)
    assert CANARY not in repr(url_exc.value.__cause__)
    assert delays == []


def test_main_prints_redacted_json_to_stderr_without_traceback(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def _boom_upgrade(*_args: Any, **_kwargs: Any) -> None:
        raise RuntimeError(
            f"connect failed for postgresql://qaas:{CANARY}@pg.internal/qaas_app "
            f"password={CANARY} [SQL: SELECT 1] [parameters: {{'p': '{CANARY}'}}]"
        )

    monkeypatch.setattr("qaas.deployment.migrations.command.upgrade", _boom_upgrade)
    monkeypatch.setenv(
        "QAAS_DATABASE_URL", f"postgresql://qaas:{CANARY}@pg.internal/qaas_app"
    )
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("PGHOST", raising=False)

    code = main()
    captured = capsys.readouterr()
    assert code != 0
    assert captured.out == ""
    payload = json.loads(captured.err)
    assert isinstance(payload, dict)
    assert set(payload) == {"error", "message"}
    assert isinstance(payload["error"], str) and payload["error"]
    assert isinstance(payload["message"], str) and payload["message"]
    assert CANARY not in captured.err
    assert "Traceback" not in captured.err


def test_python_dash_m_entrypoint_redacted_json_and_nonzero_exit() -> None:
    clean_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/tmp",
        "PYTHONPATH": str(REPO_ROOT / "src"),
        "TOKIO_WORKER_THREADS": "1",
        "DATABASE_URL": f"mysql://qaas:{CANARY}@127.0.0.1:1/qaas_app",
    }
    proc = subprocess.run(
        [sys.executable, "-m", "qaas.deployment.migrations"],
        cwd=REPO_ROOT,
        env=clean_env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode != 0
    assert proc.stdout == ""
    payload = json.loads(proc.stderr)
    assert set(payload) == {"error", "message"}
    assert CANARY not in proc.stderr
    assert "Traceback" not in proc.stderr

    missing_env = dict(clean_env)
    missing_env.pop("DATABASE_URL")
    proc2 = subprocess.run(
        [sys.executable, "-m", "qaas.deployment.migrations"],
        cwd=REPO_ROOT,
        env=missing_env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc2.returncode != 0
    assert proc2.stdout == ""
    json.loads(proc2.stderr)
    assert "Traceback" not in proc2.stderr


def test_pg_host_flow_creates_logical_dbs_and_migrates_only_qaas_app(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state = _ScriptState()
    _install_engine_factory(monkeypatch, state)
    upgraded: list[URL] = []

    def _fake_alembic(database_url: str | URL) -> None:
        url = make_url(database_url) if isinstance(database_url, str) else database_url
        upgraded.append(url)

    monkeypatch.setattr("qaas.deployment.migrations.run_alembic_upgrade", _fake_alembic)
    created = run_db_migrations(
        env={
            "PGHOST": "pg.railway.internal",
            "PGPORT": "5433",
            "PGUSER": "qaas",
            "PGPASSWORD": CANARY,
        },
        sleep=lambda _d: None,
    )
    assert created == list(LOGICAL_DATABASES)
    assert state.connect_calls == 1
    assert state.engine_urls[0].drivername == "postgresql+asyncpg"
    assert state.engine_urls[0].database == "postgres"
    assert len(upgraded) == 1
    assert upgraded[0].drivername == "postgresql+asyncpg"
    assert upgraded[0].database == "qaas_app"
    assert upgraded[0].port == 5433


def _metadata_rows(db_file: Path) -> list[dict[str, Any]]:
    engine = create_engine(f"sqlite:///{db_file}")
    try:
        with engine.connect() as conn:
            rows = (
                conn.execute(
                    text(
                        "SELECT instance_id, blueprint_version, config_digest, "
                        "schema_revision, applied_at FROM "
                        "deployment_instance_metadata"
                    )
                )
                .mappings()
                .all()
            )
            return [dict(row) for row in rows]
    finally:
        engine.dispose()


def test_deployment_instance_metadata_upsert_idempotent_and_conditional(
    tmp_path: Path,
) -> None:
    db_file = tmp_path / "meta.sqlite"
    url = f"sqlite:///{db_file}"
    iid = "22222222-2222-4222-8222-222222222222"
    digest = "sha256:" + "c" * 64
    env = {
        "QAAS_INSTANCE_ID": iid,
        "QAAS_BLUEPRINT_VERSION": "1.1.0",
        "QAAS_CONFIG_DIGEST": digest,
    }
    assert run_db_migrations(database_url=url, env=env) == []
    assert run_db_migrations(database_url=url, env=env) == []
    rows = _metadata_rows(db_file)
    assert len(rows) == 1
    row = rows[0]
    assert row["instance_id"] == iid
    assert row["blueprint_version"] == "1.1.0"
    assert row["config_digest"] == digest
    assert row["schema_revision"] == "0006_inference"
    assert row["applied_at"] is not None

    updated = run_db_migrations(database_url=url, env={"QAAS_INSTANCE_ID": iid})
    assert updated == []
    rows_after = _metadata_rows(db_file)
    assert len(rows_after) == 1
    assert rows_after[0]["blueprint_version"] == BLUEPRINT_VERSION == "1.0.0"
    new_digest = rows_after[0]["config_digest"]
    assert isinstance(new_digest, str)
    assert new_digest.startswith("sha256:")
    assert len(new_digest) == 71
    assert len(new_digest) <= 80

    async_file = tmp_path / "meta_async.sqlite"
    async_url = f"sqlite+aiosqlite:///{async_file}"
    explicit_iid = "33333333-3333-4333-8333-333333333333"
    run_db_migrations(database_url=async_url, env={}, instance_id=explicit_iid)
    run_db_migrations(database_url=async_url, env={}, instance_id=explicit_iid)
    async_rows = _metadata_rows(async_file)
    assert len(async_rows) == 1
    assert async_rows[0]["instance_id"] == explicit_iid
    assert async_rows[0]["schema_revision"] == "0006_inference"
    assert len(async_rows[0]["config_digest"]) <= 80

    plain_file = tmp_path / "no_instance.sqlite"
    run_db_migrations(database_url=f"sqlite:///{plain_file}", env={})
    assert _metadata_rows(plain_file) == []
