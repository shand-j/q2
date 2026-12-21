"""R2 security, retry-scope, and blueprint-default regression tests (no AT marks)."""

from __future__ import annotations

import asyncio
import gc
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.parse
import warnings
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from pydantic import BaseModel, ValidationError
from sqlalchemy import String, create_engine, event, inspect, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.pool import NullPool

import qaas.deployment.migrations as m
from qaas.deployment.errors import DeploymentError
from qaas.deployment.models import BLUEPRINT_VERSION

PW = "".join(["Canary", "Pw_9x", "!$%2B", "+enc", "oded"])
ENC_PLUS = urllib.parse.quote_plus(PW)
ENC_QUOTE = urllib.parse.quote(PW, safe="")


def _mixed_hex_case(value: str) -> str:
    def _swap(match: re.Match[str]) -> str:
        raw = match.group(1)
        return "%" + (raw.lower() if raw.isupper() else raw.upper())

    return re.sub(r"%([0-9A-Fa-f]{2})", _swap, value)


ENC_LOWER = ENC_PLUS.replace("%2B", "%2b")
ENC_MIXED = _mixed_hex_case(ENC_PLUS)
ENC_URL = f"postgresql://qaas:{ENC_PLUS}@pg.example:5432/qaas_app"
SQL_LITERAL_1 = "lit-param-abc"
SQL_LITERAL_2 = "Cust0merEmailLiteral999"

FRAGMENTS = sorted(
    {
        value[i : i + 8]
        for value in (PW, ENC_PLUS, ENC_QUOTE, ENC_LOWER, ENC_MIXED)
        for i in range(len(value) - 7)
    }
)
TOKENS = sorted(
    set(
        {
            PW,
            ENC_PLUS,
            ENC_QUOTE,
            ENC_LOWER,
            ENC_MIXED,
            PW[:9],
            SQL_LITERAL_1,
            SQL_LITERAL_2,
            "LiteralParamValue987",
        }
    )
    | set(FRAGMENTS),
    key=len,
    reverse=True,
)

WORKTREE_ROOT = Path(__file__).resolve().parents[3]


class _OrigError(Exception):
    def __init__(self, msg: str, code: str | None = None) -> None:
        super().__init__(msg)
        if code is not None:
            self.pgcode = code
            self.sqlstate = code


def _make_sa_error(
    cls: type[OperationalError] | type[IntegrityError] = OperationalError,
    *,
    sqlstate: str | None = None,
    orig_msg: str | None = None,
) -> OperationalError | IntegrityError:
    msg = orig_msg if orig_msg is not None else f"failure pw={PW} enc={ENC_PLUS}"
    orig = _OrigError(msg, sqlstate)
    return cls(
        f"INSERT INTO t (a, b) VALUES ('{SQL_LITERAL_1}', :p)",
        {"p": PW, "lit": SQL_LITERAL_2},
        orig,
    )


def _assert_no_tokens(text_value: str, context: str) -> None:
    hits = [token for token in TOKENS if token in text_value]
    assert not hits, f"{context} leaked tokens: {hits[:4]}"


def _collect_reachable_exception_nodes(exc: BaseException) -> list[BaseException]:
    nodes: list[BaseException] = []
    queue: list[Any] = [exc]
    seen: set[int] = set()
    while queue:
        node = queue.pop(0)
        if node is None or id(node) in seen:
            continue
        seen.add(id(node))
        if isinstance(node, BaseException):
            nodes.append(node)
        if isinstance(node, dict):
            queue.extend(node.values())
        elif isinstance(node, (list, tuple, set)):
            queue.extend(node)
        elif node is exc:
            queue.append(getattr(node, "__cause__", None))
            queue.append(getattr(node, "__context__", None))
            queue.append(getattr(node, "orig", None))
            queue.append(getattr(node, "__dict__", None))
    return nodes


def _assert_zero_leak_and_no_chain(exc: BaseException) -> None:
    assert type(exc) is DeploymentError
    assert isinstance(exc, DeploymentError)
    assert exc.__cause__ is None
    assert exc.__context__ is None
    assert getattr(exc, "orig", None) is None
    safe_message = getattr(exc, "safe_message", None)
    assert isinstance(safe_message, str) and safe_message

    nodes = _collect_reachable_exception_nodes(exc)
    assert nodes == [exc], f"other exception objects reachable: {nodes}"

    surfaces = {
        "str": str(exc),
        "repr": repr(exc),
        "safe_message": safe_message,
        "format_exception_default": "".join(traceback.format_exception(exc)),
        "format_exception_explicit_args": "".join(
            traceback.format_exception(type(exc), exc, exc.__traceback__)
        ),
        "format_exception_chain": "".join(traceback.format_exception(exc, chain=True)),
        "vars_repr": repr(vars(exc)),
        "walk_text": "\n".join(f"{type(n).__name__}:{n!r}" for n in nodes),
    }
    for name, surface in surfaces.items():
        _assert_no_tokens(surface, name)


def _clean_env_with_url(durl: str) -> dict[str, str]:
    return {"PGPASSWORD": PW, "QAAS_DATABASE_URL": durl, "DATABASE_URL": durl}


def test_metadata_upsert_failure_pg_url_without_password_clean(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    err = _make_sa_error(
        IntegrityError,
        sqlstate="23505",
        orig_msg=f"upsert failed pw={PW} enc={ENC_PLUS}",
    )
    monkeypatch.setattr(m.command, "upgrade", lambda *_a, **_k: None)
    monkeypatch.setattr(
        m, "_apply_instance_metadata", lambda *_a, **_k: (_ for _ in ()).throw(err)
    )

    with pytest.raises(DeploymentError) as exc_info:
        m.run_db_migrations(
            database_url="postgresql://qaas@pg.internal:5432/qaas_app",
            env={
                "PGPASSWORD": PW,
                "QAAS_DATABASE_URL": ENC_URL,
                "QAAS_INSTANCE_ID": "inst-1",
            },
        )
    _assert_zero_leak_and_no_chain(exc_info.value)
    assert "23505" in str(exc_info.value)
    assert isinstance(getattr(exc_info.value, "original_type", None), str)
    assert getattr(exc_info.value, "sqlstate", None) == "23505"


def test_metadata_upsert_failure_sqlite_url_with_pgpassword_clean(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _raise_metadata(*_a: Any, **_k: Any) -> None:
        raise RuntimeError(f"upsert runtime pw={PW} lower={ENC_LOWER} frag={PW[:9]}")

    monkeypatch.setattr(m.command, "upgrade", lambda *_a, **_k: None)
    monkeypatch.setattr(m, "_apply_instance_metadata", _raise_metadata)

    with pytest.raises(DeploymentError) as exc_info:
        m.run_db_migrations(
            database_url=f"sqlite:///{tmp_path / 'meta.sqlite'}",
            env={"PGPASSWORD": PW, "QAAS_INSTANCE_ID": "inst-1"},
        )
    _assert_zero_leak_and_no_chain(exc_info.value)


def test_metadata_upsert_failure_differing_passwords_both_redacted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    other_pw = "OtherUrlSecret987654"
    durl = f"postgresql://qaas:{other_pw}@pg.internal:5432/qaas_app"

    def _raise_metadata(*_a: Any, **_k: Any) -> None:
        raise RuntimeError(f"failed {other_pw} and {PW} and {ENC_QUOTE}")

    monkeypatch.setattr(m.command, "upgrade", lambda *_a, **_k: None)
    monkeypatch.setattr(m, "_apply_instance_metadata", _raise_metadata)

    with pytest.raises(DeploymentError) as exc_info:
        m.run_db_migrations(
            database_url=durl, env={"PGPASSWORD": PW, "QAAS_INSTANCE_ID": "i"}
        )
    _assert_zero_leak_and_no_chain(exc_info.value)
    assert other_pw not in str(exc_info.value)
    assert other_pw not in repr(vars(exc_info.value))


def test_upgrade_sql_error_zero_context_and_literal_leaks_and_single_call(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = {"n": 0}
    err = _make_sa_error(
        sqlstate="42601",
        orig_msg=(
            f"INSERT INTO x VALUES ('{SQL_LITERAL_2}') "
            f"driver failed pw={PW} enc={ENC_PLUS}"
        ),
    )

    def _boom(*_a: Any, **_k: Any) -> None:
        calls["n"] += 1
        raise err

    monkeypatch.setattr(m.command, "upgrade", _boom)
    sleeps: list[float] = []
    with pytest.raises(DeploymentError) as exc_info:
        m.run_db_migrations(
            database_url=ENC_URL,
            env={"PGPASSWORD": PW},
            max_attempts=5,
            sleep=sleeps.append,
        )
    _assert_zero_leak_and_no_chain(exc_info.value)
    assert calls["n"] == 1
    assert sleeps == []
    assert "42601" in str(exc_info.value)
    assert "INSERT INTO" not in str(exc_info.value)
    assert SQL_LITERAL_1 not in str(exc_info.value)
    assert SQL_LITERAL_2 not in str(exc_info.value)


def test_non_sqlstate_operational_error_during_upgrade_called_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = {"n": 0}

    def _boom(*_a: Any, **_k: Any) -> None:
        calls["n"] += 1
        raise OperationalError("CREATE TABLE t", {}, RuntimeError("ddl type mismatch"))

    monkeypatch.setattr(m.command, "upgrade", _boom)
    sleeps: list[float] = []
    with pytest.raises(DeploymentError) as exc_info:
        m.run_db_migrations(
            database_url="postgresql://qaas:pw12345678@pg.internal/db",
            env={},
            max_attempts=5,
            initial_delay=0,
            sleep=sleeps.append,
        )
    _assert_zero_leak_and_no_chain(exc_info.value)
    assert calls["n"] == 1
    assert sleeps == []


def test_inner_deployment_error_from_upgrade_and_metadata_sanitized(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        m.command,
        "upgrade",
        lambda *_a, **_k: (_ for _ in ()).throw(
            DeploymentError(f"inner failed pw={PW} url={ENC_URL} [parameters: {PW}]")
        ),
    )
    with pytest.raises(DeploymentError) as exc_info:
        m.run_db_migrations(database_url=ENC_URL, env={"PGPASSWORD": PW})
    _assert_zero_leak_and_no_chain(exc_info.value)

    monkeypatch.setattr(m.command, "upgrade", lambda *_a, **_k: None)
    monkeypatch.setattr(
        m,
        "_apply_instance_metadata",
        lambda *_a, **_k: (_ for _ in ()).throw(
            DeploymentError(f"inner metadata pw={PW} enc={ENC_LOWER}")
        ),
    )
    with pytest.raises(DeploymentError) as meta_exc:
        m.run_db_migrations(
            database_url=ENC_URL,
            env={"PGPASSWORD": PW, "QAAS_INSTANCE_ID": "inst-1"},
        )
    _assert_zero_leak_and_no_chain(meta_exc.value)


def test_lowercase_encoded_password_clean_in_runner_and_main_stderr(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    err = OperationalError(
        "SELECT :p",
        {"p": PW},
        _OrigError(f"auth failed password={ENC_LOWER} frag={PW[:9]}", "28P01"),
    )
    monkeypatch.setattr(
        m.command, "upgrade", lambda *_a, **_k: (_ for _ in ()).throw(err)
    )

    with pytest.raises(DeploymentError) as exc_info:
        m.run_db_migrations(database_url=ENC_URL, env={"PGPASSWORD": PW})
    _assert_zero_leak_and_no_chain(exc_info.value)
    assert "28P01" in str(exc_info.value)

    env = _clean_env_with_url(ENC_URL)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    rc = m.main()
    captured = capsys.readouterr()
    assert rc == 1
    assert captured.out == ""
    parsed = json.loads(captured.err)
    assert isinstance(parsed, dict) and set(parsed) == {"error", "message"}
    assert all(isinstance(v, str) and v for v in parsed.values())
    assert "Traceback" not in captured.err
    _assert_no_tokens(captured.err, "main stderr")


def test_main_catches_unexpected_exception_types_as_clean_json(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    class _Model(BaseModel):
        name: int

    try:
        _Model.model_validate({"name": f"not-int-{PW}-{ENC_LOWER}"})
    except ValidationError as validation_err:
        pydantic_error = validation_err

    bad_inputs: list[BaseException] = [
        KeyError(PW),
        ValueError(f"bad {ENC_LOWER} literal={SQL_LITERAL_1}"),
        pydantic_error,
        RuntimeError(f"unexpected {PW} {ENC_MIXED}"),
    ]
    env = _clean_env_with_url(ENC_URL)
    for key, value in env.items():
        monkeypatch.setenv(key, value)

    for raised in bad_inputs:
        monkeypatch.setattr(
            m,
            "run_db_migrations",
            lambda *_a, _e=raised, **_k: (_ for _ in ()).throw(_e),
        )
        capsys.readouterr()
        rc = m.main()
        captured = capsys.readouterr()
        assert rc == 1
        assert captured.out == ""
        parsed = json.loads(captured.err)
        assert set(parsed) == {"error", "message"}
        assert all(isinstance(v, str) and v for v in parsed.values())
        assert "Traceback" not in captured.err
        _assert_no_tokens(captured.err, f"main stderr for {type(raised).__name__}")


def test_short_password_not_over_redacted_and_url_masked_structurally(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    redact_helper = m._redact_secrets
    assert redact_helper("connection pool operation failed", ["p"]) == (
        "connection pool operation failed"
    )

    def _raise_pool(*_a: Any, **_k: Any) -> None:
        raise RuntimeError("connection pool operation failed password=p")

    monkeypatch.setattr(m.command, "upgrade", lambda *_a, **_k: None)
    monkeypatch.setattr(m, "_apply_instance_metadata", _raise_pool)
    with pytest.raises(DeploymentError) as exc_info:
        m.run_db_migrations(
            database_url="postgresql://u:p@pg.internal/db",
            env={"PGPASSWORD": "p", "QAAS_INSTANCE_ID": "inst-short"},
        )
    msg = str(exc_info.value)
    assert "database migration failed" in msg
    assert "[REDACTED]" not in msg
    assert "***" not in msg
    assert hasattr(exc_info.value, "sqlstate")
    masked_url = make_url("postgresql://u:p@pg.internal/db").set(password="***")
    assert masked_url.password == "***"
    assert "u:***@pg.internal" in masked_url.render_as_string(hide_password=True)


def test_partial_ddl_08006_upgrade_once_not_masked_and_fresh_db_succeeds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from alembic import command as alembic_command
    from alembic.config import Config as AlembicConfig
    from alembic.operations import Operations

    real_runner_upgrade = m.run_alembic_upgrade
    main_db = tmp_path / "partial_main.sqlite"
    ev_db = Path(str(main_db.resolve()) + ".evidence")
    engine = create_engine(
        f"sqlite:///{main_db}",
        isolation_level="AUTOCOMMIT",
        poolclass=NullPool,
        connect_args={"check_same_thread": False},
    )

    @event.listens_for(engine, "connect")
    def _attach(dbapi_conn: Any, _rec: Any) -> None:
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA database_list")
        if "evidence" not in {row[1] for row in cursor.fetchall()}:
            cursor.execute(f"ATTACH DATABASE '{ev_db}' AS evidence")
        cursor.close()

    real_create_table = Operations.create_table
    counts = {"runner": 0, "alembic": 0}

    def _backing_upgrade(_url: Any) -> None:
        counts["runner"] += 1
        cfg = AlembicConfig()
        cfg.set_main_option("script_location", str(m.MIGRATIONS_DIR))
        cfg.attributes["qaas_database_url"] = f"sqlite:///{main_db}"
        with engine.connect() as conn:
            cfg.attributes["connection"] = conn
            if counts["runner"] == 1:

                def _wrapped_ct(self: Any, name: str, *a: Any, **kw: Any) -> Any:
                    res = real_create_table(self, name, *a, **kw)
                    if str(name).startswith("evidence_"):
                        _wrapped_ct.cnt = getattr(_wrapped_ct, "cnt", 0) + 1  # type: ignore[attr-defined]
                        if _wrapped_ct.cnt == 4:  # type: ignore[attr-defined]
                            raise OperationalError(
                                "DDL",
                                {},
                                _OrigError("connection lost after 4 tables", "08006"),
                            )
                    return res

                with patch.object(Operations, "create_table", _wrapped_ct):
                    counts["alembic"] += 1
                    alembic_command.upgrade(cfg, "head")
            else:
                counts["alembic"] += 1
                alembic_command.upgrade(cfg, "head")

    monkeypatch.setattr(m, "run_alembic_upgrade", _backing_upgrade)
    sleeps: list[float] = []
    with pytest.raises(DeploymentError) as exc_info:
        m.run_db_migrations(
            database_url="postgresql://qaas:LongSyntheticPw123@pg.internal:5432/qaas_app",
            env={},
            max_attempts=5,
            initial_delay=0.5,
            sleep=sleeps.append,
        )
    engine.dispose()

    assert counts["runner"] == 1
    assert counts["alembic"] == 1
    assert sleeps == []
    assert "08006" in str(exc_info.value)
    assert "42P07" not in str(exc_info.value)
    assert "already exists" not in str(exc_info.value)
    assert "LongSyntheticPw123" not in str(exc_info.value)
    assert "LongSyntheticPw123" not in "".join(
        traceback.format_exception(exc_info.value)
    )
    assert exc_info.value.__cause__ is None and exc_info.value.__context__ is None

    monkeypatch.setattr(m, "run_alembic_upgrade", real_runner_upgrade)
    fresh_db = tmp_path / "fresh_clean.sqlite"
    assert (
        m.run_db_migrations(
            database_url=f"sqlite:///{fresh_db}", env={}, sleep=sleeps.append
        )
        == []
    )
    fresh_evidence = Path(str(fresh_db.resolve()) + ".evidence")
    fresh_inference = Path(str(fresh_db.resolve()) + ".inference")
    verify_engine = create_engine(f"sqlite:///{fresh_db}")

    @event.listens_for(verify_engine, "connect")
    def _attach_fresh(dbapi_conn: Any, _rec: Any) -> None:
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA database_list")
        attached = {row[1] for row in cursor.fetchall()}
        if "evidence" not in attached:
            cursor.execute(f"ATTACH DATABASE '{fresh_evidence}' AS evidence")
        if "inference" not in attached:
            cursor.execute(f"ATTACH DATABASE '{fresh_inference}' AS inference")
        cursor.close()

    try:
        ev_tables = inspect(verify_engine).get_table_names(schema="evidence")
        assert len(ev_tables) == 11
        inf_tables = inspect(verify_engine).get_table_names(schema="inference")
        assert len(inf_tables) == 1
        assert "inference_budgets" in inf_tables
        with verify_engine.connect() as conn:
            assert (
                conn.execute(
                    text("SELECT version_num FROM alembic_version")
                ).scalar_one()
                == "0006_inference"
            )
    finally:
        verify_engine.dispose()


def test_metadata_upsert_not_retried_on_transient_sqlstate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    upsert_calls = {"n": 0}
    upgrade_calls = {"n": 0}

    def _upgrade(*_a: Any, **_k: Any) -> None:
        upgrade_calls["n"] += 1

    def _upsert(*_a: Any, **_k: Any) -> None:
        upsert_calls["n"] += 1
        raise _make_sa_error(sqlstate="08006")

    monkeypatch.setattr(m.command, "upgrade", _upgrade)
    monkeypatch.setattr(m, "_apply_instance_metadata", _upsert)
    sleeps: list[float] = []
    with pytest.raises(DeploymentError) as exc_info:
        m.run_db_migrations(
            database_url="postgresql://qaas:pw12345678@pg.internal/qaas_app",
            env={"PGPASSWORD": PW, "QAAS_INSTANCE_ID": "inst-1"},
            sleep=sleeps.append,
        )
    assert upgrade_calls["n"] == 1
    assert upsert_calls["n"] == 1
    assert sleeps == []
    assert "08006" in str(exc_info.value)
    _assert_zero_leak_and_no_chain(exc_info.value)


def test_retry_schedule_builder_defaults_and_caps() -> None:
    attempts, delays = m._build_retry_schedule()
    assert attempts <= 12
    assert len(delays) == attempts - 1
    assert sum(delays) <= 40.0 + 1e-9
    assert sum(delays) <= m.MAX_TOTAL_RETRY_SLEEP_SECONDS
    assert max(delays) <= 5.0

    a_max, d_max = m._build_retry_schedule(max_attempts=999, max_total_sleep=999)
    assert a_max <= 30
    assert len(d_max) == a_max - 1
    assert sum(d_max) <= 60.0 + 1e-9

    a_min, d_min = m._build_retry_schedule(max_attempts=0)
    assert a_min == 1
    assert d_min == ()

    a_zero, d_zero = m._build_retry_schedule(max_total_sleep=0)
    assert sum(d_zero) == 0.0
    assert a_zero >= 1

    _, d_delay = m._build_retry_schedule(initial_delay=100, max_delay=200)
    assert max(d_delay, default=0.0) <= 5.0


def test_pg_host_persistent_provisioning_failure_single_bounded_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state = {"connects": 0}
    upgrade_calls = {"n": 0}

    class _Ctx:
        async def __aenter__(self) -> Any:
            state["connects"] += 1
            raise _make_sa_error(sqlstate="08006")

        async def __aexit__(self, *_a: Any) -> None:
            return None

    class _Engine:
        def connect(self) -> _Ctx:
            return _Ctx()

        async def dispose(self) -> None:
            return None

    monkeypatch.setattr(m, "create_async_engine", lambda *_a, **_k: _Engine())
    monkeypatch.setattr(
        m,
        "run_alembic_upgrade",
        lambda *_a, **_k: upgrade_calls.__setitem__("n", upgrade_calls["n"] + 1),
    )
    delays: list[float] = []
    with pytest.raises(DeploymentError) as exc_info:
        m.run_db_migrations(
            env={"PGHOST": "pg.internal", "PGPASSWORD": PW}, sleep=delays.append
        )
    assert state["connects"] == 12
    assert upgrade_calls["n"] == 0
    assert len(delays) == 11
    assert sum(delays) == pytest.approx(40.0, abs=1e-6)
    assert sum(delays) <= m.MAX_TOTAL_RETRY_SLEEP_SECONDS
    assert "08006" in str(exc_info.value)
    _assert_zero_leak_and_no_chain(exc_info.value)


def test_provisioning_retry_then_upgrade_failure_never_nests_retry_loops(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    prov_attempts = {"n": 0}
    upgrade_calls = {"n": 0}

    class _Ctx:
        async def __aenter__(self) -> Any:
            prov_attempts["n"] += 1
            if prov_attempts["n"] <= 3:
                raise _make_sa_error(sqlstate="08006")

            class _Conn:
                async def scalar(self, *_a: Any, **_k: Any) -> int:
                    return 1

            return _Conn()

        async def __aexit__(self, *_a: Any) -> None:
            return None

    class _Engine:
        def connect(self) -> _Ctx:
            return _Ctx()

        async def dispose(self) -> None:
            return None

    def _fail_upgrade(*_a: Any, **_k: Any) -> None:
        upgrade_calls["n"] += 1
        raise _make_sa_error(sqlstate="08006")

    monkeypatch.setattr(m, "create_async_engine", lambda *_a, **_k: _Engine())
    monkeypatch.setattr(m, "run_alembic_upgrade", _fail_upgrade)
    delays: list[float] = []
    with pytest.raises(DeploymentError) as exc_info:
        m.run_db_migrations(
            env={"PGHOST": "pg.internal", "PGPASSWORD": PW},
            sleep=delays.append,
            initial_delay=0.1,
        )
    assert prov_attempts["n"] == 4
    assert upgrade_calls["n"] == 1
    assert len(delays) == 3
    assert "08006" in str(exc_info.value)
    assert prov_attempts["n"] + upgrade_calls["n"] <= 12


def test_retry_env_overrides_validated_and_kwarg_precedence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state = {"connects": 0}

    class _Ctx:
        async def __aenter__(self) -> Any:
            state["connects"] += 1
            raise _make_sa_error(sqlstate="08006")

        async def __aexit__(self, *_a: Any) -> None:
            return None

    class _Engine:
        def connect(self) -> _Ctx:
            return _Ctx()

        async def dispose(self) -> None:
            return None

    monkeypatch.setattr(m, "create_async_engine", lambda *_a, **_k: _Engine())
    delays: list[float] = []
    with pytest.raises(DeploymentError):
        m.run_db_migrations(
            env={
                "PGHOST": "pg.internal",
                "PGPASSWORD": PW,
                "QAAS_MIGRATION_MAX_ATTEMPTS": "4",
                "QAAS_MIGRATION_RETRY_BASE_MS": "1",
            },
            sleep=delays.append,
        )
    assert state["connects"] == 4
    assert sum(delays) < 0.1

    state["connects"] = 0
    with pytest.raises(DeploymentError):
        m.run_db_migrations(
            env={
                "PGHOST": "pg.internal",
                "PGPASSWORD": PW,
                "QAAS_MIGRATION_MAX_ATTEMPTS": "4",
                "QAAS_MIGRATION_RETRY_BASE_MS": "1",
            },
            max_attempts=2,
            sleep=delays.append,
        )
    assert state["connects"] == 2

    for bad_env in (
        {"QAAS_MIGRATION_MAX_ATTEMPTS": "not-int"},
        {"QAAS_MIGRATION_RETRY_BASE_MS": "-1"},
        {"QAAS_MIGRATION_RETRY_BASE_MS": "nan"},
    ):
        before = state["connects"]
        with pytest.raises(DeploymentError):
            m.run_db_migrations(
                env={"PGHOST": "pg.internal", "PGPASSWORD": PW} | bad_env
            )
        assert state["connects"] == before


def test_blueprint_version_default_matches_models_constant_and_overrides(
    tmp_path: Path,
) -> None:
    assert m.DEFAULT_BLUEPRINT_VERSION == BLUEPRINT_VERSION
    assert BLUEPRINT_VERSION == "1.0.0"
    db_file = tmp_path / "bp.sqlite"
    url = f"sqlite:///{db_file}"
    iid = "bp-instance-1"

    m.run_db_migrations(database_url=url, env={"QAAS_INSTANCE_ID": iid})
    engine = create_engine(url)
    try:
        cols = {
            c["name"]: c
            for c in inspect(engine).get_columns("deployment_instance_metadata")
        }
        assert isinstance(cols["blueprint_version"]["type"], String)
        assert cols["blueprint_version"]["type"].length == 32
        with engine.connect() as conn:
            row = conn.execute(
                text(
                    "SELECT blueprint_version, schema_revision FROM "
                    "deployment_instance_metadata WHERE instance_id=:i"
                ),
                {"i": iid},
            ).one()
        assert row[0] == BLUEPRINT_VERSION == "1.0.0"
        assert row[1] == "0006_inference"
    finally:
        engine.dispose()

    m.run_db_migrations(
        database_url=url,
        env={"QAAS_INSTANCE_ID": iid, "QAAS_BLUEPRINT_VERSION": "2.4.0-custom"},
    )
    engine = create_engine(url)
    try:
        with engine.connect() as conn:
            val = conn.execute(
                text("SELECT blueprint_version FROM deployment_instance_metadata")
            ).scalar_one()
        assert val == "2.4.0-custom"
    finally:
        engine.dispose()

    m.run_db_migrations(
        database_url=url,
        env={"QAAS_INSTANCE_ID": iid, "QAAS_BLUEPRINT_VERSION": "9.9.9-env"},
        blueprint_version="3.0.0",
    )
    engine = create_engine(url)
    try:
        with engine.connect() as conn:
            rows = conn.execute(
                text(
                    "SELECT blueprint_version FROM deployment_instance_metadata "
                    "WHERE instance_id=:i"
                ),
                {"i": iid},
            ).all()
        assert rows == [("3.0.0",)]
    finally:
        engine.dispose()


@pytest.mark.parametrize("mode", ["aiosqlite", "pg_mocked", "pghost_mocked"])
def test_sync_runner_inside_running_event_loop_no_warnings_no_threads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    baseline_threads = threading.active_count()

    async def _runner() -> tuple[Any, list[str]]:
        with warnings.catch_warnings(record=True) as wlist:
            warnings.simplefilter("always")
            if mode == "aiosqlite":
                result = m.run_db_migrations(
                    database_url=f"sqlite+aiosqlite:///{tmp_path / 'loop.sqlite'}",
                    env={},
                )
            elif mode == "pg_mocked":
                monkeypatch.setattr(m.command, "upgrade", lambda *_a, **_k: None)
                result = m.run_db_migrations(
                    database_url="postgresql://qaas:pw12345678@pg.internal/qaas_app",
                    env={},
                )
            else:

                class _Ctx:
                    async def __aenter__(self) -> Any:
                        class _Conn:
                            async def scalar(self, *_a: Any, **_k: Any) -> int:
                                return 1

                        return _Conn()

                    async def __aexit__(self, *_a: Any) -> None:
                        return None

                class _Engine:
                    def connect(self) -> _Ctx:
                        return _Ctx()

                    async def dispose(self) -> None:
                        return None

                monkeypatch.setattr(
                    m, "create_async_engine", lambda *_a, **_k: _Engine()
                )
                monkeypatch.setattr(m, "run_alembic_upgrade", lambda *_a: None)
                result = m.run_db_migrations(
                    env={"PGHOST": "pg.internal", "PGPASSWORD": PW}
                )
            gc.collect()
            runtime_warnings = [
                str(w.message) for w in wlist if issubclass(w.category, RuntimeWarning)
            ]
            return result, runtime_warnings

    result, runtime_warnings = asyncio.run(_runner())
    assert result == []
    assert runtime_warnings == []
    time.sleep(0.05)
    gc.collect()
    assert threading.active_count() <= baseline_threads


def test_run_alembic_upgrade_directly_inside_running_loop() -> None:
    async def _runner(tmp_dir: Path) -> None:
        with warnings.catch_warnings(record=True) as wlist:
            warnings.simplefilter("always")
            m.run_alembic_upgrade(f"sqlite+aiosqlite:///{tmp_dir / 'direct.sqlite'}")
            gc.collect()
        assert [w for w in wlist if issubclass(w.category, RuntimeWarning)] == []

    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        asyncio.run(_runner(Path(tmp)))


def test_relative_sqlite_sidecar_in_tmp_cwd_and_repo_porcelain_clean(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rel_cwd = tmp_path / "rel_cwd"
    rel_cwd.mkdir()
    monkeypatch.chdir(rel_cwd)
    assert m.run_db_migrations(database_url="sqlite:///rel-test.db", env={}) == []
    assert (rel_cwd / "rel-test.db").exists()
    assert (rel_cwd / "rel-test.db.evidence").exists()
    assert (rel_cwd / "rel-test.db.inference").exists()
    assert m.run_db_migrations(database_url="sqlite://", env={}) == []
    assert not (rel_cwd / ".evidence").exists()
    assert not (rel_cwd / ".inference").exists()

    proc = subprocess.run(
        ["git", "status", "--porcelain"],
        cwd=WORKTREE_ROOT,
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    for line in proc.stdout.splitlines():
        assert (
            ".evidence" not in line
            and ".inference" not in line
            and ".sqlite" not in line
        )


def test_subprocess_main_loopback_and_provisioning_retry_env_fast_and_clean() -> None:
    base_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/tmp",
        "TOKIO_WORKER_THREADS": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    cases = [
        {
            **base_env,
            "DATABASE_URL": f"postgresql://qaas:{ENC_PLUS}@127.0.0.1:1/qaas_app",
            "PGPASSWORD": PW,
            "QAAS_MIGRATION_MAX_ATTEMPTS": "5",
            "QAAS_MIGRATION_RETRY_BASE_MS": "0",
        },
        {
            **base_env,
            "PGHOST": "127.0.0.1",
            "PGPORT": "1",
            "PGUSER": "qaas",
            "PGPASSWORD": PW,
            "QAAS_MIGRATION_MAX_ATTEMPTS": "3",
            "QAAS_MIGRATION_RETRY_BASE_MS": "1",
        },
    ]
    for env in cases:
        t0 = time.monotonic()
        proc = subprocess.run(
            [sys.executable, "-m", "qaas.deployment.migrations"],
            cwd="/tmp",
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        elapsed = time.monotonic() - t0
        assert elapsed < 15.0
        assert proc.returncode == 1
        assert proc.stdout == ""
        parsed = json.loads(proc.stderr)
        assert set(parsed) == {"error", "message"}
        assert "Traceback" not in proc.stderr
        _assert_no_tokens(proc.stderr, "subprocess stderr")


def test_subprocess_main_sitecustomize_sql_and_canary_fault_clean(
    tmp_path: Path,
) -> None:
    site_dir = tmp_path / "site"
    site_dir.mkdir()
    (site_dir / "sitecustomize.py").write_text(
        "import os\n"
        "import urllib.parse\n"
        "from sqlalchemy.exc import OperationalError\n"
        "import qaas.deployment.migrations as m\n"
        "class E(Exception):\n"
        "    pgcode = '28P01'\n"
        "    sqlstate = '28P01'\n"
        "def boom(*a, **k):\n"
        "    pw = os.environ.get('PGPASSWORD', '')\n"
        "    low = urllib.parse.quote_plus(pw).replace('%2B', '%2b')\n"
        "    msg = 'lit=Cust0merEmailLiteral999 pw=' + pw + ' enc=' + low\n"
        "    raise OperationalError('SELECT :p', {'p': pw}, E(msg))\n"
        "m.command.upgrade = boom\n",
        encoding="utf-8",
    )
    src_path = str(WORKTREE_ROOT / "src")
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/tmp",
        "TOKIO_WORKER_THREADS": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPATH": str(site_dir) + os.pathsep + src_path,
        "PGPASSWORD": PW,
        "DATABASE_URL": ENC_URL.replace("pg.example:5432", "127.0.0.1:1"),
        "QAAS_DATABASE_URL": ENC_URL.replace("pg.example:5432", "127.0.0.1:1"),
    }
    t0 = time.monotonic()
    proc = subprocess.run(
        [sys.executable, "-m", "qaas.deployment.migrations"],
        cwd="/tmp",
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert time.monotonic() - t0 < 15.0
    assert proc.returncode == 1
    assert proc.stdout == ""
    parsed = json.loads(proc.stderr)
    assert set(parsed) == {"error", "message"}
    assert "Traceback" not in proc.stderr
    _assert_no_tokens(proc.stderr, "sitecustomize subprocess stderr")
    assert "28P01" in parsed["message"]
