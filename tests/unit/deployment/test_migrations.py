"""Offline tests for logical database provisioning and Alembic migrations."""

from __future__ import annotations

import asyncio
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from sqlalchemy import create_engine, inspect

from qaas.deployment.errors import ConfigValidationError
from qaas.deployment.migrations import (
    build_database_url,
    ensure_logical_databases,
    run_db_migrations,
)
from qaas.deployment.models import LOGICAL_DATABASES


def test_alembic_upgrade_creates_instance_metadata_table_idempotently(
    tmp_path: Path,
) -> None:
    db_file = tmp_path / "qaas_app.sqlite"
    url = f"sqlite:///{db_file}"
    assert run_db_migrations(database_url=url) == []
    assert run_db_migrations(database_url=url) == []

    engine = create_engine(url)
    try:
        inspector = inspect(engine)
        assert "deployment_instance_metadata" in inspector.get_table_names()
        assert "alembic_version" in inspector.get_table_names()
        columns = {
            c["name"] for c in inspector.get_columns("deployment_instance_metadata")
        }
        assert {
            "instance_id",
            "blueprint_version",
            "config_digest",
            "schema_revision",
            "applied_at",
        }.issubset(columns)
    finally:
        engine.dispose()


def test_build_database_url_rejects_unsafe_identifier_and_hides_password() -> None:
    url = build_database_url(
        {
            "PGHOST": "postgres.railway.internal",
            "PGPORT": "5432",
            "PGUSER": "qaas",
            "PGPASSWORD": "synthetic-secret-password",
        }
    )
    assert url.database == "qaas_app"
    assert "synthetic-secret-password" not in url.render_as_string(hide_password=True)

    with pytest.raises(ConfigValidationError, match="invalid logical database"):
        build_database_url({}, database='qaas_app"; DROP DATABASE postgres;--')


def test_ensure_logical_databases_creates_only_missing_databases() -> None:
    class _FakeConn:
        def __init__(self) -> None:
            self.created: list[str] = []

        async def scalar(self, _stmt: object, params: dict[str, str]) -> int | None:
            return 1 if params["name"] == "qaas_app" else None

        async def exec_driver_sql(self, sql: str) -> None:
            self.created.append(sql)

    class _FakeCtx:
        def __init__(self, conn: _FakeConn) -> None:
            self.conn = conn

        async def __aenter__(self) -> _FakeConn:
            return self.conn

        async def __aexit__(self, *_args: object) -> None:
            return None

    fake_conn = _FakeConn()
    fake_engine = MagicMock()
    fake_engine.connect = MagicMock(return_value=_FakeCtx(fake_conn))
    fake_engine.dispose = AsyncMock()

    with patch(
        "qaas.deployment.migrations.create_async_engine", return_value=fake_engine
    ):
        created = asyncio.run(
            ensure_logical_databases(
                "postgresql+asyncpg://qaas:synthetic@postgres.railway.internal/postgres"
            )
        )

    expected_missing = [n for n in LOGICAL_DATABASES if n != "qaas_app"]
    assert created == expected_missing
    assert fake_conn.created == [f'CREATE DATABASE "{n}"' for n in expected_missing]


def test_ensure_logical_databases_rejects_unsafe_name() -> None:
    with pytest.raises(ConfigValidationError, match="unsafe logical database"):
        asyncio.run(
            ensure_logical_databases(
                "postgresql+asyncpg://qaas@localhost/postgres",
                databases=('bad"; DROP DATABASE postgres;--',),
            )
        )
