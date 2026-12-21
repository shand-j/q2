"""Real-SQLite and offline-PostgreSQL verification of ``0003_evidence``."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import Connection, Engine, create_engine, event, inspect, text
from sqlalchemy.dialects import postgresql
from sqlalchemy.engine import make_url
from sqlalchemy.exc import IntegrityError
from sqlalchemy.pool import NullPool, StaticPool
from sqlalchemy.schema import CreateIndex, CreateTable

from qaas.deployment.migrations import MIGRATIONS_DIR, run_db_migrations
from qaas.events.models import EventsBase
from qaas.evidence.models import EVIDENCE_SCHEMA, EvidenceBase
from qaas.inference.db import InferenceBase
from qaas.knowledge.models import KnowledgeBase
from qaas.orchestration.db import Base as OrchestrationBase

EXPECTED_EVIDENCE_TABLES = {
    "evidence_artifacts",
    "evidence_bundles",
    "evidence_defects",
    "evidence_holds",
    "evidence_projections",
    "evidence_proposal_refs",
    "evidence_retention_events",
    "evidence_runs",
    "evidence_shards",
    "evidence_upload_parts",
    "evidence_uploads",
}
EXPECTED_ORCHESTRATION_TABLES = {
    name
    for name in OrchestrationBase.metadata.tables
    if name.startswith("orchestration_")
}


def _alembic_config(url: str) -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", str(MIGRATIONS_DIR))
    cfg.attributes["qaas_database_url"] = make_url(url)
    return cfg


def _make_attached_engine(
    main_db: Path,
    evidence_db: Path,
    events_db: Path | None = None,
    *,
    static: bool = False,
) -> Engine:
    escaped_ev = str(evidence_db).replace("'", "''")
    if events_db is None:
        events_db = (
            ":memory:"
            if str(main_db) == ":memory:"
            else Path(str(Path(main_db).expanduser().resolve()) + ".events")
        )
    escaped_events = str(events_db).replace("'", "''")
    knowledge_db = (
        ":memory:"
        if str(main_db) == ":memory:"
        else Path(str(Path(main_db).expanduser().resolve()) + ".knowledge")
    )
    escaped_knowledge = str(knowledge_db).replace("'", "''")
    inference_db = (
        ":memory:"
        if str(main_db) == ":memory:"
        else Path(str(Path(main_db).expanduser().resolve()) + ".inference")
    )
    escaped_inference = str(inference_db).replace("'", "''")
    engine = create_engine(
        f"sqlite:///{main_db}",
        poolclass=StaticPool if static else NullPool,
        connect_args={"check_same_thread": False, "timeout": 15},
    )

    @event.listens_for(engine, "connect")
    def _attach_and_fk(dbapi_conn: Any, _record: Any) -> None:
        cursor = dbapi_conn.cursor()
        try:
            cursor.execute("PRAGMA database_list")
            attached = {row[1] for row in cursor.fetchall()}
            if "evidence" not in attached:
                cursor.execute(f"ATTACH DATABASE '{escaped_ev}' AS evidence")
            if "events" not in attached:
                cursor.execute(f"ATTACH DATABASE '{escaped_events}' AS events")
            if "knowledge" not in attached:
                cursor.execute(f"ATTACH DATABASE '{escaped_knowledge}' AS knowledge")
            if "inference" not in attached:
                cursor.execute(f"ATTACH DATABASE '{escaped_inference}' AS inference")
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA busy_timeout=15000")
        finally:
            cursor.close()

    return engine


def _run_alembic(engine: Engine, url: str, action: str, revision: str) -> None:
    cfg = _alembic_config(url)
    with engine.connect() as conn:
        cfg.attributes["connection"] = conn
        try:
            if action == "upgrade":
                command.upgrade(cfg, revision)
            elif action == "downgrade":
                command.downgrade(cfg, revision)
            else:
                raise AssertionError(f"unexpected action {action}")
        finally:
            cfg.attributes.pop("connection", None)


def _schema_snapshot(engine: Engine) -> dict[str, dict[str, Any]]:
    inspector = inspect(engine)
    snapshot: dict[str, dict[str, Any]] = {}
    for table_name in sorted(inspector.get_table_names(schema=EVIDENCE_SCHEMA)):
        cols = inspector.get_columns(table_name, schema=EVIDENCE_SCHEMA)
        pk = inspector.get_pk_constraint(table_name, schema=EVIDENCE_SCHEMA)
        uniques = {
            uc["name"]: tuple(uc["column_names"])
            for uc in inspector.get_unique_constraints(
                table_name, schema=EVIDENCE_SCHEMA
            )
        }
        fks = {
            (
                fk["name"],
                tuple(fk["constrained_columns"]),
                fk.get("referred_schema"),
                fk["referred_table"],
                tuple(fk["referred_columns"]),
                fk["options"].get("ondelete"),
            )
            for fk in inspector.get_foreign_keys(table_name, schema=EVIDENCE_SCHEMA)
        }
        indexes = {
            ix["name"]: (tuple(ix["column_names"]), bool(ix["unique"]))
            for ix in inspector.get_indexes(table_name, schema=EVIDENCE_SCHEMA)
        }
        snapshot[table_name] = {
            "column_order": [c["name"] for c in cols],
            "columns": {
                c["name"]: (
                    str(c["type"]),
                    bool(c["nullable"]),
                    bool(c["primary_key"]),
                )
                for c in cols
            },
            "pk": (pk["name"], tuple(pk["constrained_columns"] or ())),
            "uniques": uniques,
            "foreign_keys": fks,
            "indexes": indexes,
        }
    return snapshot


def _assert_full_parity(migrated_engine: Engine, ref_engine: Engine) -> None:
    with ref_engine.begin() as ref_conn:
        EvidenceBase.metadata.create_all(ref_conn, checkfirst=True)

    mig_snapshot = _schema_snapshot(migrated_engine)
    ref_snapshot = _schema_snapshot(ref_engine)
    assert set(mig_snapshot) == EXPECTED_EVIDENCE_TABLES
    assert mig_snapshot == ref_snapshot

    for table in EvidenceBase.metadata.sorted_tables:
        entry = mig_snapshot[table.name]
        assert entry["pk"] == (
            table.primary_key.name,
            tuple(c.name for c in table.primary_key.columns),
        )
        expected_uq_names = {
            c.name
            for c in table.constraints
            if isinstance(c, sa.UniqueConstraint) and c.name is not None
        }
        assert set(entry["uniques"]) == expected_uq_names
        expected_fk_names = {fk.name for fk in table.foreign_key_constraints}
        assert {fk[0] for fk in entry["foreign_keys"]} == expected_fk_names
        for fk in table.foreign_key_constraints:
            matches = [item for item in entry["foreign_keys"] if item[0] == fk.name]
            assert len(matches) == 1
            _, constrained, ref_schema, ref_table, ref_cols, ondelete = matches[0]
            assert constrained == tuple(c.name for c in fk.columns)
            assert ref_table == fk.elements[0].column.table.name
            assert ref_schema == fk.elements[0].column.table.schema
            assert ref_cols == tuple(el.column.name for el in fk.elements)
            assert ondelete == fk.ondelete
        assert entry["indexes"] == {
            ix.name: (tuple(c.name for c in ix.columns), bool(ix.unique))
            for ix in table.indexes
        }

    uploads_cols = mig_snapshot["evidence_uploads"]["columns"]
    assert "runner_identity" in uploads_cols
    assert "sandbox_vm_id" in uploads_cols
    assert uploads_cols["runner_identity"][1] is True
    assert uploads_cols["sandbox_vm_id"][1] is True
    assert uploads_cols["runner_identity"][0] == "VARCHAR(256)"
    assert uploads_cols["sandbox_vm_id"][0] == "VARCHAR(128)"

    with migrated_engine.connect() as conn:
        ctx = MigrationContext.configure(conn, opts={"include_schemas": True})
        metadata = [OrchestrationBase.metadata, EvidenceBase.metadata]
        if inspect(migrated_engine).get_table_names(schema="events"):
            metadata.append(EventsBase.metadata)
        if inspect(migrated_engine).get_table_names(schema="knowledge"):
            metadata.append(KnowledgeBase.metadata)
        if inspect(migrated_engine).get_table_names(schema="inference"):
            metadata.append(InferenceBase.metadata)
        diffs = compare_metadata(ctx, metadata)
        remaining = [
            diff
            for diff in diffs
            if not (
                diff[0] == "remove_table"
                and getattr(diff[1], "name", None) in ("deployment_instance_metadata",)
            )
        ]
        assert remaining == []


def _orchestration_tables_in_main(engine: Engine) -> set[str]:
    return {
        name
        for name in inspect(engine).get_table_names()
        if name.startswith("orchestration_")
    }


def _alembic_version(engine: Engine) -> str:
    with engine.connect() as conn:
        return conn.execute(
            text("SELECT version_num FROM alembic_version")
        ).scalar_one()


def _insert_valid_bundle_and_shard(conn: Connection) -> None:
    now = datetime.now(UTC)
    bundles = EvidenceBase.metadata.tables["evidence.evidence_bundles"]
    shards = EvidenceBase.metadata.tables["evidence.evidence_shards"]
    runs = EvidenceBase.metadata.tables["evidence.evidence_runs"]
    conn.execute(
        runs.insert().values(
            run_id="run-1",
            instance_id="inst-1",
            attempt=1,
            run_spec_sha256="sha256:" + "a" * 64,
            status="running",
            plan={"shards": []},
            started_at=now,
            ended_at=None,
            created_at=now,
            updated_at=now,
        )
    )
    conn.execute(
        bundles.insert().values(
            evidence_id="bundle-1",
            instance_id="inst-1",
            run_id="run-1",
            attempt=1,
            run_spec_sha256="sha256:" + "a" * 64,
            status="proposed",
            bundle_sha256="sha256:" + "b" * 64,
            document={"bundle": True},
            completeness={"complete": True},
            started_at=now,
            ended_at=now,
            finalized_at=now,
        )
    )
    conn.execute(
        shards.insert().values(
            evidence_id="bundle-1",
            instance_id="inst-1",
            run_id="run-1",
            shard_id="shard-1",
            attempt=1,
            terminal_classification="passed",
            required_artifacts_present=True,
        )
    )


def test_single_alembic_head_is_0006_inference() -> None:
    cfg = _alembic_config("sqlite://")
    script = ScriptDirectory.from_config(cfg)
    assert script.get_heads() == ["0006_inference"]
    rev = script.get_revision("0006_inference")
    assert rev is not None
    assert rev.down_revision == "0005_knowledge"
    assert not rev.branch_labels
    assert rev.module.branch_labels is None
    assert rev.module.depends_on is None
    prev = script.get_revision("0005_knowledge")
    assert prev is not None and prev.down_revision == "0004_events"
    base = script.get_revision("0004_events")
    assert base is not None and base.down_revision == "0003_evidence"


def test_online_sqlite_nullpool_full_parity_fk_and_downgrade_upgrade(
    tmp_path: Path,
) -> None:
    main_db = tmp_path / "qaas_main.sqlite"
    ev_db = tmp_path / "qaas_evidence.sqlite"
    ref_main = tmp_path / "ref_main.sqlite"
    ref_ev = tmp_path / "ref_ev.sqlite"
    url = f"sqlite:///{main_db}"
    engine = _make_attached_engine(main_db, ev_db)
    ref_engine = _make_attached_engine(ref_main, ref_ev)
    try:
        _run_alembic(engine, url, "upgrade", "base")
        _run_alembic(engine, url, "upgrade", "head")
        _run_alembic(engine, url, "upgrade", "head")

        assert _alembic_version(engine) == "0006_inference"
        assert _orchestration_tables_in_main(engine) == (EXPECTED_ORCHESTRATION_TABLES)
        assert "deployment_instance_metadata" in inspect(engine).get_table_names()
        _assert_full_parity(engine, ref_engine)

        with engine.connect() as conn:
            assert conn.exec_driver_sql("PRAGMA foreign_keys").scalar_one() == 1
            _insert_valid_bundle_and_shard(conn)
            assert conn.exec_driver_sql("PRAGMA evidence.foreign_key_check").all() == []
            assert conn.exec_driver_sql("PRAGMA foreign_key_check").all() == []

            shards = EvidenceBase.metadata.tables["evidence.evidence_shards"]
            with pytest.raises(IntegrityError), conn.begin_nested():
                conn.execute(
                    shards.insert().values(
                        evidence_id="missing-bundle",
                        instance_id="inst-1",
                        run_id="run-1",
                        shard_id="bad-shard",
                        attempt=1,
                        terminal_classification="failed",
                        required_artifacts_present=False,
                    )
                )
            assert conn.exec_driver_sql("PRAGMA evidence.foreign_key_check").all() == []
            count = conn.execute(
                text("SELECT COUNT(*) FROM evidence.evidence_shards")
            ).scalar_one()
            assert count == 1
            conn.commit()

        _run_alembic(engine, url, "downgrade", "0002_orchestration")
        assert _alembic_version(engine) == "0002_orchestration"
        assert inspect(engine).get_table_names(schema="evidence") == []
        assert _orchestration_tables_in_main(engine) == (EXPECTED_ORCHESTRATION_TABLES)
        assert "deployment_instance_metadata" in inspect(engine).get_table_names()

        _run_alembic(engine, url, "upgrade", "head")
        assert _alembic_version(engine) == "0006_inference"
        assert set(inspect(engine).get_table_names(schema="evidence")) == (
            EXPECTED_EVIDENCE_TABLES
        )
        _assert_full_parity(engine, ref_engine)
    finally:
        engine.dispose()
        ref_engine.dispose()


def test_online_sqlite_staticpool_upgrade_to_0003_downgrade_and_reupgrade(
    tmp_path: Path,
) -> None:
    main_db = tmp_path / "static_main.sqlite"
    ev_db = tmp_path / "static_ev.sqlite"
    ref_main = tmp_path / "static_ref_main.sqlite"
    ref_ev = tmp_path / "static_ref_ev.sqlite"
    url = f"sqlite:///{main_db}"
    engine = _make_attached_engine(main_db, ev_db, static=True)
    ref_engine = _make_attached_engine(ref_main, ref_ev, static=True)
    try:
        _run_alembic(engine, url, "upgrade", "0003_evidence")
        assert _alembic_version(engine) == "0003_evidence"
        assert set(inspect(engine).get_table_names(schema="evidence")) == (
            EXPECTED_EVIDENCE_TABLES
        )
        _assert_full_parity(engine, ref_engine)

        _run_alembic(engine, url, "downgrade", "0001_instance_baseline")
        assert _alembic_version(engine) == "0001_instance_baseline"
        assert inspect(engine).get_table_names(schema="evidence") == []
        assert _orchestration_tables_in_main(engine) == set()
        assert "deployment_instance_metadata" in inspect(engine).get_table_names()

        _run_alembic(engine, url, "upgrade", "head")
        assert _alembic_version(engine) == "0006_inference"
        _assert_full_parity(engine, ref_engine)
    finally:
        engine.dispose()
        ref_engine.dispose()


def test_async_sqlite_runner_creates_evidence_schema_and_0003_head(
    tmp_path: Path,
) -> None:
    main_db = tmp_path / "async_qaas_app.sqlite"
    sidecar_ev = Path(str(main_db.resolve()) + ".evidence")
    url = f"sqlite+aiosqlite:///{main_db}"
    assert run_db_migrations(database_url=url) == []
    assert run_db_migrations(database_url=url) == []
    assert sidecar_ev.exists()

    engine = _make_attached_engine(main_db, sidecar_ev)
    ref_engine = _make_attached_engine(
        tmp_path / "async_ref_main.sqlite", tmp_path / "async_ref_ev.sqlite"
    )
    try:
        assert _alembic_version(engine) == "0006_inference"
        _assert_full_parity(engine, ref_engine)
        assert _orchestration_tables_in_main(engine) == (EXPECTED_ORCHESTRATION_TABLES)
    finally:
        engine.dispose()
        ref_engine.dispose()


def _offline_pg_config() -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", str(MIGRATIONS_DIR))
    cfg.attributes["qaas_database_url"] = make_url(
        "postgresql://qaas@postgres.internal:5432/qaas_app"
    )
    return cfg


def test_offline_postgres_upgrade_sql_matches_orm_ddl(
    capsys: pytest.CaptureFixture[str],
) -> None:
    command.upgrade(_offline_pg_config(), "base:head", sql=True)
    raw_sql = capsys.readouterr().out
    sql = " ".join(raw_sql.split())

    assert "CREATE SCHEMA IF NOT EXISTS evidence" in sql
    assert sql.count("CREATE TABLE evidence.") == 11

    dialect = postgresql.dialect()
    for table in EvidenceBase.metadata.sorted_tables:
        orm_create = " ".join(str(CreateTable(table).compile(dialect=dialect)).split())
        assert f"CREATE TABLE evidence.{table.name} (" in sql
        inner = orm_create.split(" (", 1)[1]
        inner = inner[: inner.rfind(")")].strip()
        parts = inner.split(", CONSTRAINT ")
        assert parts[0] in sql
        for fragment in parts[1:]:
            assert f"CONSTRAINT {fragment}" in sql
        for index in table.indexes:
            orm_index = " ".join(
                str(CreateIndex(index).compile(dialect=dialect)).split()
            )
            assert orm_index in sql

    assert "JSONB" in sql
    assert "ON DELETE CASCADE" in sql
    assert "ON DELETE RESTRICT" in sql
    assert "REFERENCES evidence.evidence_bundles (evidence_id)" in sql
    assert "REFERENCES evidence.evidence_uploads (upload_id)" in sql
    assert "alembic_version" in sql
    assert "0003_evidence" in sql
    assert "version_num='0003_evidence'" in sql or "('0003_evidence')" in sql


def test_offline_postgres_downgrade_sql_drops_only_evidence(
    capsys: pytest.CaptureFixture[str],
) -> None:
    command.downgrade(_offline_pg_config(), "head:0002_orchestration", sql=True)
    sql = " ".join(capsys.readouterr().out.split())

    assert "DROP SCHEMA IF EXISTS evidence" in sql
    assert sql.count("DROP TABLE evidence.") == 11
    for name in EXPECTED_EVIDENCE_TABLES:
        assert f"DROP TABLE evidence.{name}" in sql
    assert "DROP TABLE orchestration" not in sql
    assert "DROP TABLE deployment_instance_metadata" not in sql
    assert "0002_orchestration" in sql


def test_env_url_precedence_and_sqlalchemy_url_fallback(
    capsys: pytest.CaptureFixture[str],
) -> None:
    cfg = Config()
    cfg.set_main_option("script_location", str(MIGRATIONS_DIR))
    cfg.set_main_option("sqlalchemy.url", "postgresql://ignored@wronghost:5432/wrongdb")
    cfg.attributes["qaas_database_url"] = make_url(
        "postgresql://qaas@postgres.internal:5432/qaas_app"
    )
    command.upgrade(cfg, "0002_orchestration:head", sql=True)
    sql = capsys.readouterr().out
    assert "CREATE TABLE evidence." in sql

    fallback_cfg = Config()
    fallback_cfg.set_main_option("script_location", str(MIGRATIONS_DIR))
    fallback_cfg.set_main_option(
        "sqlalchemy.url", "postgresql+asyncpg://qaas@postgres.internal/qaas_app"
    )
    command.upgrade(fallback_cfg, "0002_orchestration:head", sql=True)
    fallback_sql = capsys.readouterr().out
    assert "CREATE SCHEMA IF NOT EXISTS evidence" in fallback_sql
    assert fallback_sql.count("CREATE TABLE evidence.") == 11


def test_table_metadata_static_consistency() -> None:
    assert len(EXPECTED_EVIDENCE_TABLES) == 11
    assert len(EvidenceBase.metadata.tables) == 11
    for table in EvidenceBase.metadata.tables.values():
        assert table.schema == EVIDENCE_SCHEMA
        assert table.name in EXPECTED_EVIDENCE_TABLES
        assert table.primary_key.name is not None
