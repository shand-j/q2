"""Real-SQLite verification of the Alembic ``0002_orchestration`` migration."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import aiosqlite
import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import Engine, create_engine, inspect, text
from sqlalchemy.dialects import postgresql
from sqlalchemy.engine import make_url
from sqlalchemy.schema import CreateIndex, CreateTable

from qaas.deployment.migrations import (
    MIGRATIONS_DIR,
    run_alembic_upgrade,
    run_db_migrations,
)
from qaas.orchestration.db import Base

EXPECTED_ORCHESTRATION_TABLES = {
    "orchestration_audit",
    "orchestration_credentials",
    "orchestration_runs",
    "orchestration_shards",
    "orchestration_side_effects",
    "orchestration_submissions",
    "orchestration_transitions",
    "orchestration_waits",
}
BASELINE_TABLE = "deployment_instance_metadata"


def _alembic_config(url: str) -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", str(MIGRATIONS_DIR))
    cfg.attributes["qaas_database_url"] = make_url(url)
    return cfg


def _orchestration_tables(engine: Engine) -> set[str]:
    return {
        name
        for name in inspect(engine).get_table_names()
        if name.startswith("orchestration_")
    }


def _table_schema(engine: Engine, table: str) -> dict[str, Any]:
    inspector = inspect(engine)
    columns = {
        col["name"]: (str(col["type"]), bool(col["nullable"]), int(col["primary_key"]))
        for col in inspector.get_columns(table)
    }
    pk = tuple(inspector.get_pk_constraint(table)["constrained_columns"] or ())
    uniques = {
        uc["name"]: tuple(uc["column_names"])
        for uc in inspector.get_unique_constraints(table)
    }
    foreign_keys = {
        (
            tuple(fk["constrained_columns"]),
            fk["referred_table"],
            tuple(fk["referred_columns"]),
        )
        for fk in inspector.get_foreign_keys(table)
    }
    indexes = {
        ix["name"]: (tuple(ix["column_names"]), bool(ix["unique"]))
        for ix in inspector.get_indexes(table)
    }
    return {
        "columns": columns,
        "pk": pk,
        "uniques": uniques,
        "foreign_keys": foreign_keys,
        "indexes": indexes,
    }


def _orchestration_schema(engine: Engine) -> dict[str, dict[str, Any]]:
    return {
        table: _table_schema(engine, table)
        for table in sorted(_orchestration_tables(engine))
    }


def test_alembic_revision_chain_has_single_orchestration_head() -> None:
    cfg = _alembic_config("sqlite://")
    script = ScriptDirectory.from_config(cfg)
    heads = script.get_heads()
    assert heads == ["0006_inference"]
    head_revision = script.get_revision("0006_inference")
    assert head_revision is not None
    assert head_revision.down_revision == "0005_knowledge"
    events_revision = script.get_revision("0004_events")
    assert events_revision is not None
    assert events_revision.down_revision == "0003_evidence"
    revision = script.get_revision("0002_orchestration")
    assert revision is not None
    assert revision.down_revision == "0001_instance_baseline"


def test_upgrade_head_matches_db_metadata_on_fresh_sqlite(tmp_path: Path) -> None:
    migrated_url = f"sqlite:///{tmp_path / 'migrated.sqlite'}"
    metadata_url = f"sqlite:///{tmp_path / 'metadata.sqlite'}"

    assert run_db_migrations(database_url=migrated_url) == []
    assert run_db_migrations(database_url=migrated_url) == []

    migrated_engine = create_engine(migrated_url)
    metadata_engine = create_engine(metadata_url)
    try:
        Base.metadata.create_all(metadata_engine)

        assert _orchestration_tables(migrated_engine) == EXPECTED_ORCHESTRATION_TABLES
        assert BASELINE_TABLE in inspect(migrated_engine).get_table_names()
        assert _orchestration_schema(migrated_engine) == _orchestration_schema(
            metadata_engine
        )

        with migrated_engine.connect() as conn:
            context = MigrationContext.configure(conn)
            diffs = [
                diff
                for diff in compare_metadata(context, Base.metadata)
                if not (diff[0] == "remove_table" and diff[1].name == BASELINE_TABLE)
            ]
            assert diffs == []
            revision = conn.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
            assert revision == "0006_inference"
    finally:
        migrated_engine.dispose()
        metadata_engine.dispose()


def test_upgrade_from_0001_preserves_rows_and_downgrade_drops_only_orchestration(
    tmp_path: Path,
) -> None:
    url = f"sqlite:///{tmp_path / 'upgrade_from_0001.sqlite'}"
    cfg = _alembic_config(url)

    command.upgrade(cfg, "0001_instance_baseline")
    engine = create_engine(url)
    try:
        assert _orchestration_tables(engine) == set()
        assert BASELINE_TABLE in inspect(engine).get_table_names()

        baseline_row = {
            "instance_id": "11111111-1111-4111-8111-111111111111",
            "blueprint_version": "1.0.0",
            "config_digest": "sha256:" + "a" * 64,
            "schema_revision": "0001_instance_baseline",
        }
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO deployment_instance_metadata "
                    "(instance_id, blueprint_version, config_digest, schema_revision) "
                    "VALUES (:instance_id, :blueprint_version, :config_digest, "
                    ":schema_revision)"
                ),
                baseline_row,
            )

        command.upgrade(cfg, "head")

        assert _orchestration_tables(engine) == EXPECTED_ORCHESTRATION_TABLES
        with engine.connect() as conn:
            rows = (
                conn.execute(
                    text(
                        "SELECT instance_id, blueprint_version, config_digest, "
                        "schema_revision FROM deployment_instance_metadata"
                    )
                )
                .mappings()
                .all()
            )
        assert len(rows) == 1
        assert dict(rows[0]) == baseline_row

        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO orchestration_runs ("
                    "instance_id, run_id, intent_id, idempotency_key, state, "
                    "policy_version, input_digest, run_spec, created_by, "
                    "causation_id, created_at, updated_at, version, attempt, "
                    "dormant, cancel_requested"
                    ") VALUES ("
                    "'11111111-1111-4111-8111-111111111111', 'run-1', 'intent-1', "
                    "'key-1', 'REQUESTED', '1.1.0', :digest, '{}', 'tester', "
                    "'cause-1', '2026-12-18T00:00:00Z', '2026-12-18T00:00:00Z', "
                    "1, 1, 0, 0)"
                ),
                {"digest": "sha256:" + "b" * 64},
            )

        command.downgrade(cfg, "0001_instance_baseline")

        inspector = inspect(engine)
        assert _orchestration_tables(engine) == set()
        assert BASELINE_TABLE in inspector.get_table_names()
        assert "alembic_version" in inspector.get_table_names()
        with engine.connect() as conn:
            assert (
                conn.execute(
                    text("SELECT version_num FROM alembic_version")
                ).scalar_one()
                == "0001_instance_baseline"
            )
            rows_after = (
                conn.execute(
                    text(
                        "SELECT instance_id, blueprint_version, config_digest, "
                        "schema_revision FROM deployment_instance_metadata"
                    )
                )
                .mappings()
                .all()
            )
        assert [dict(r) for r in rows_after] == [baseline_row]

        command.upgrade(cfg, "head")
        assert _orchestration_tables(engine) == EXPECTED_ORCHESTRATION_TABLES
    finally:
        engine.dispose()


def test_async_sqlite_upgrade_head_creates_orchestration_tables(tmp_path: Path) -> None:
    url = f"sqlite+aiosqlite:///{tmp_path / 'async_qaas_app.sqlite'}"
    run_alembic_upgrade(url)

    async def _assert_aiosqlite_driver() -> None:
        async with aiosqlite.connect(tmp_path / "async_qaas_app.sqlite") as conn:
            assert isinstance(conn, aiosqlite.Connection)
            cursor = await conn.execute("SELECT 1")
            assert await cursor.fetchone() == (1,)

    asyncio.run(_assert_aiosqlite_driver())

    sync_engine = create_engine(f"sqlite:///{tmp_path / 'async_qaas_app.sqlite'}")
    try:
        assert _orchestration_tables(sync_engine) == EXPECTED_ORCHESTRATION_TABLES
        assert BASELINE_TABLE in inspect(sync_engine).get_table_names()
    finally:
        sync_engine.dispose()


def test_offline_postgres_ddl_matches_orm_metadata(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Compile 0002_orchestration for PostgreSQL offline and match ORM DDL."""
    cfg = Config()
    cfg.set_main_option("script_location", str(MIGRATIONS_DIR))
    cfg.attributes["qaas_database_url"] = make_url(
        "postgresql://qaas@postgres.internal:5432/qaas_app"
    )
    command.upgrade(cfg, "head", sql=True)
    migration_sql = " ".join(capsys.readouterr().out.split())

    dialect = postgresql.dialect()
    for table_name in sorted(EXPECTED_ORCHESTRATION_TABLES):
        table = Base.metadata.tables[table_name]
        orm_create = " ".join(str(CreateTable(table).compile(dialect=dialect)).split())
        assert f"CREATE TABLE {table_name}" in migration_sql
        assert f"CREATE TABLE {table_name} ( {orm_create.split('( ', 1)[1]}" in (
            migration_sql
        )
        for index in table.indexes:
            orm_index = " ".join(
                str(CreateIndex(index).compile(dialect=dialect)).split()
            )
            assert orm_index in migration_sql

    # Portable SQLAlchemy types only: no Postgres-only column types in schema.
    for table_name in EXPECTED_ORCHESTRATION_TABLES:
        ddl = " ".join(
            str(
                CreateTable(Base.metadata.tables[table_name]).compile(dialect=dialect)
            ).split()
        )
        assert "JSONB" not in ddl
        assert "UUID" not in ddl
        assert "TIMESTAMP" not in ddl
