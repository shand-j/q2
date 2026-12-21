"""Real-SQLite and offline-PostgreSQL verification of ``0006_inference``."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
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
from qaas.events.models import EVENTS_SCHEMA, EventsBase
from qaas.evidence.models import EVIDENCE_SCHEMA, EvidenceBase
from qaas.inference.db import INFERENCE_SCHEMA, InferenceBase
from qaas.knowledge.models import KNOWLEDGE_SCHEMA, KnowledgeBase
from qaas.orchestration.db import Base as OrchestrationBase

EXPECTED_KNOWLEDGE_TABLES = {
    "knowledge_checkpoints",
    "knowledge_context_bundles",
    "knowledge_embeddings",
    "knowledge_links",
    "knowledge_observations",
    "knowledge_records",
    "knowledge_rejected_records",
    "knowledge_source_dedupe",
    "knowledge_stewardship_audit",
}


def _alembic_config(url: str) -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", str(MIGRATIONS_DIR))
    cfg.attributes["qaas_database_url"] = make_url(url)
    return cfg


def _make_attached_engine(main_db: Path | str, *, static: bool = False) -> Engine:
    root = (
        None
        if str(main_db) == ":memory:"
        else Path(str(Path(main_db).expanduser().resolve()))
    )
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
            for schema in (
                EVIDENCE_SCHEMA,
                EVENTS_SCHEMA,
                KNOWLEDGE_SCHEMA,
                INFERENCE_SCHEMA,
            ):
                if schema not in attached:
                    target = (
                        ":memory:" if root is None else str(root) + f".{schema}"
                    ).replace("'", "''")
                    cursor.execute(f"ATTACH DATABASE '{target}' AS {schema}")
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
    for table_name in sorted(inspector.get_table_names(schema=KNOWLEDGE_SCHEMA)):
        cols = inspector.get_columns(table_name, schema=KNOWLEDGE_SCHEMA)
        pk = inspector.get_pk_constraint(table_name, schema=KNOWLEDGE_SCHEMA)
        uniques = {
            uc["name"]: tuple(uc["column_names"])
            for uc in inspector.get_unique_constraints(
                table_name, schema=KNOWLEDGE_SCHEMA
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
            for fk in inspector.get_foreign_keys(table_name, schema=KNOWLEDGE_SCHEMA)
        }
        checks = {
            ck["name"]: ck["sqltext"]
            for ck in inspector.get_check_constraints(
                table_name, schema=KNOWLEDGE_SCHEMA
            )
        }
        indexes = {
            ix["name"]: (tuple(ix["column_names"]), bool(ix["unique"]))
            for ix in inspector.get_indexes(table_name, schema=KNOWLEDGE_SCHEMA)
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
            "checks": checks,
            "indexes": indexes,
        }
    return snapshot


def _assert_full_parity(migrated_engine: Engine, ref_engine: Engine) -> None:
    with ref_engine.begin() as ref_conn:
        KnowledgeBase.metadata.create_all(ref_conn, checkfirst=True)

    mig_snapshot = _schema_snapshot(migrated_engine)
    ref_snapshot = _schema_snapshot(ref_engine)
    assert set(mig_snapshot) == EXPECTED_KNOWLEDGE_TABLES
    assert mig_snapshot == ref_snapshot

    for table in KnowledgeBase.metadata.sorted_tables:
        entry = mig_snapshot[table.name]
        assert entry["pk"] == (
            table.primary_key.name,
            tuple(c.name for c in table.primary_key.columns),
        )
        assert entry["indexes"] == {
            ix.name: (tuple(c.name for c in ix.columns), bool(ix.unique))
            for ix in table.indexes
        }

    with migrated_engine.connect() as conn:
        attached = {row[1] for row in conn.exec_driver_sql("PRAGMA database_list")}
        assert {EVIDENCE_SCHEMA, EVENTS_SCHEMA, KNOWLEDGE_SCHEMA} <= attached
        ctx = MigrationContext.configure(conn, opts={"include_schemas": True})
        diffs = compare_metadata(
            ctx,
            [
                OrchestrationBase.metadata,
                EvidenceBase.metadata,
                EventsBase.metadata,
                KnowledgeBase.metadata,
                InferenceBase.metadata,
            ],
        )
        remaining = [
            diff
            for diff in diffs
            if not (
                diff[0] == "remove_table"
                and getattr(diff[1], "name", None) == "deployment_instance_metadata"
            )
        ]
        assert remaining == []


def _alembic_version(engine: Engine) -> str:
    with engine.connect() as conn:
        return conn.execute(
            text("SELECT version_num FROM alembic_version")
        ).scalar_one()


def _insert_valid_record(conn: Connection) -> None:
    records = KnowledgeBase.metadata.tables["knowledge.knowledge_records"]
    conn.execute(
        records.insert().values(
            instance_id="11111111-1111-4111-8111-111111111111",
            knowledge_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            version=1,
            record_group="qe_practice",
            knowledge_kind="curated",
            verification_state="verified",
            document={"knowledge_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"},
            provenance=[
                {
                    "source": "synthetic-org/ledger-service",
                    "source_version": "9f3c2a1b4d5e6f708192a3b4c5d6e7f8091a2b3c",
                    "connector_version": "1.0.0",
                    "evidence_ref": None,
                }
            ],
            observed_at="2026-12-20T00:00:00Z",
            observed_at_ts=1789603200.0,
            valid_from="2026-12-20T00:00:00Z",
            valid_from_ts=1789603200.0,
            valid_to=None,
            valid_to_ts=None,
            confidence=0.95,
            owner="owner@example.invalid",
            classification="synthetic",
            retention="365d",
            content_ref="knowledge://synthetic/rounding",
            title="Rounding rule",
            content_text="Use HALF_EVEN rounding for ledger lines.",
            content_sha256="sha256:" + "a" * 64,
            source_connector_id=None,
            record_key=None,
            source_object_uri=None,
            source_object_digest=None,
            source_object_media_type=None,
            repository="synthetic-org/ledger-service",
            revision="9f3c2a1b4d5e6f708192a3b4c5d6e7f8091a2b3c",
            environment="staging",
            task_id=None,
            task_tags=["rounding"],
            instruction_trust="untrusted_data",
            supersedes_knowledge_id=None,
            supersedes_version=None,
            is_current=True,
            created_by="steward@example.invalid",
            created_by_role="knowledge_steward",
            created_at="2026-12-20T00:00:00Z",
        )
    )


def test_knowledge_revision_is_single_head_after_0005_knowledge() -> None:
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


def test_online_sqlite_upgrade_parity_fk_checks_and_downgrade(tmp_path: Path) -> None:
    main_db = tmp_path / "qaas_main.sqlite"
    url = f"sqlite:///{main_db}"
    engine = _make_attached_engine(main_db)
    ref_engine = _make_attached_engine(tmp_path / "ref_main.sqlite", static=True)
    try:
        _run_alembic(engine, url, "upgrade", "head")
        _run_alembic(engine, url, "upgrade", "head")
        assert _alembic_version(engine) == "0006_inference"
        assert Path(str(main_db.resolve()) + ".knowledge").exists()
        _assert_full_parity(engine, ref_engine)

        with engine.connect() as conn:
            assert conn.exec_driver_sql("PRAGMA foreign_keys").scalar_one() == 1
            _insert_valid_record(conn)
            assert (
                conn.exec_driver_sql("PRAGMA knowledge.foreign_key_check").all() == []
            )

            links = KnowledgeBase.metadata.tables["knowledge.knowledge_links"]
            with pytest.raises(IntegrityError), conn.begin_nested():
                conn.execute(
                    links.insert().values(
                        instance_id="11111111-1111-4111-8111-111111111111",
                        src_knowledge_id="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
                        src_version=1,
                        relationship="supports",
                        dst_knowledge_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                        dst_version=1,
                        resolution_status="resolved",
                        resolved_by=None,
                        resolved_at=None,
                        resolution_note=None,
                        created_by="steward@example.invalid",
                        created_at="2026-12-20T00:01:00Z",
                    )
                )

            records = KnowledgeBase.metadata.tables["knowledge.knowledge_records"]
            base_values = {
                "instance_id": "11111111-1111-4111-8111-111111111111",
                "record_group": "qe_practice",
                "document": {},
                "provenance": [],
                "observed_at": "2026-12-20T00:00:00Z",
                "observed_at_ts": 1789603200.0,
                "valid_from": "2026-12-20T00:00:00Z",
                "valid_from_ts": 1789603200.0,
                "valid_to": None,
                "valid_to_ts": None,
                "owner": "agent",
                "classification": "synthetic",
                "retention": "90d",
                "content_ref": "knowledge://synthetic/bad",
                "title": "bad",
                "content_text": "bad",
                "content_sha256": "sha256:" + "b" * 64,
                "task_tags": [],
                "instruction_trust": "untrusted_data",
                "is_current": True,
                "created_by": "agent",
                "created_by_role": "agent",
                "created_at": "2026-12-20T00:01:00Z",
            }
            with pytest.raises(IntegrityError), conn.begin_nested():
                conn.execute(
                    records.insert().values(
                        **base_values,
                        knowledge_id="cccccccc-cccc-4ccc-8ccc-cccccccccccc",
                        version=1,
                        knowledge_kind="candidate",
                        verification_state="verified",
                        confidence=0.4,
                    )
                )
            with pytest.raises(IntegrityError), conn.begin_nested():
                conn.execute(
                    records.insert().values(
                        **base_values,
                        knowledge_id="dddddddd-dddd-4ddd-8ddd-dddddddddddd",
                        version=1,
                        knowledge_kind="curated",
                        verification_state="verified",
                        confidence=1.5,
                    )
                )
            with pytest.raises(IntegrityError), conn.begin_nested():
                conn.execute(
                    records.insert().values(
                        **base_values,
                        knowledge_id="eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
                        version=1,
                        knowledge_kind="curated",
                        verification_state="verified",
                        supersedes_knowledge_id="ffffffff-ffff-4fff-8fff-ffffffffffff",
                        supersedes_version=1,
                    )
                )
            assert (
                conn.exec_driver_sql("PRAGMA knowledge.foreign_key_check").all() == []
            )
            conn.commit()

        _run_alembic(engine, url, "downgrade", "0004_events")
        assert _alembic_version(engine) == "0004_events"
        assert inspect(engine).get_table_names(schema=KNOWLEDGE_SCHEMA) == []
        assert len(inspect(engine).get_table_names(schema=EVIDENCE_SCHEMA)) == 11
        assert len(inspect(engine).get_table_names(schema=EVENTS_SCHEMA)) == 9

        _run_alembic(engine, url, "upgrade", "head")
        assert _alembic_version(engine) == "0006_inference"
        _assert_full_parity(engine, ref_engine)
        with engine.connect() as conn:
            assert (
                conn.execute(
                    text("SELECT COUNT(*) FROM knowledge.knowledge_records")
                ).scalar_one()
                == 0
            )
    finally:
        engine.dispose()
        ref_engine.dispose()


def test_in_memory_sqlite_attaches_knowledge_and_migrates() -> None:
    engine = _make_attached_engine(":memory:", static=True)
    try:
        _run_alembic(engine, "sqlite://", "upgrade", "head")
        assert _alembic_version(engine) == "0006_inference"
        assert set(inspect(engine).get_table_names(schema=KNOWLEDGE_SCHEMA)) == (
            EXPECTED_KNOWLEDGE_TABLES
        )
    finally:
        engine.dispose()


def test_async_sqlite_runner_creates_all_sidecars_at_0006(tmp_path: Path) -> None:
    main_db = tmp_path / "async_qaas_app.sqlite"
    url = f"sqlite+aiosqlite:///{main_db}"
    assert run_db_migrations(database_url=url) == []
    assert run_db_migrations(database_url=url) == []
    for suffix in (".evidence", ".events", ".knowledge", ".inference"):
        assert Path(str(main_db.resolve()) + suffix).exists()

    engine = _make_attached_engine(main_db)
    try:
        assert _alembic_version(engine) == "0006_inference"
        assert set(inspect(engine).get_table_names(schema=KNOWLEDGE_SCHEMA)) == (
            EXPECTED_KNOWLEDGE_TABLES
        )
        with engine.connect() as conn:
            assert conn.exec_driver_sql("PRAGMA foreign_keys").scalar_one() == 1
            assert (
                conn.exec_driver_sql("PRAGMA knowledge.foreign_key_check").all() == []
            )
    finally:
        engine.dispose()


def test_0004_to_0005_upgrade_and_downgrade_preserves_prior_rows(
    tmp_path: Path,
) -> None:
    main_db = tmp_path / "preserve_main.sqlite"
    url = f"sqlite:///{main_db}"
    engine = _make_attached_engine(main_db)
    try:
        _run_alembic(engine, url, "upgrade", "0004_events")
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO deployment_instance_metadata "
                    "(instance_id, blueprint_version, config_digest, "
                    "schema_revision, applied_at) "
                    "VALUES ('inst-keep', '1.0.0', :digest, '0004_events', "
                    "'2026-12-20T00:00:00Z')"
                ),
                {"digest": "sha256:" + "c" * 64},
            )
            conn.execute(
                EventsBase.metadata.tables["events.events_source_states"]
                .insert()
                .values(
                    instance_id="inst-keep",
                    connection_id="conn-keep",
                    enabled=True,
                    reason="",
                    updated_by="tester",
                    updated_at="2026-12-20T00:00:00Z",
                )
            )

        _run_alembic(engine, url, "upgrade", "head")
        assert _alembic_version(engine) == "0006_inference"
        with engine.begin() as conn:
            _insert_valid_record(conn)

        _run_alembic(engine, url, "downgrade", "0004_events")
        assert _alembic_version(engine) == "0004_events"
        assert inspect(engine).get_table_names(schema=KNOWLEDGE_SCHEMA) == []
        with engine.connect() as conn:
            assert (
                conn.execute(
                    text("SELECT COUNT(*) FROM events.events_source_states")
                ).scalar_one()
                == 1
            )
            assert (
                conn.execute(
                    text(
                        "SELECT schema_revision FROM deployment_instance_metadata "
                        "WHERE instance_id='inst-keep'"
                    )
                ).scalar_one()
                == "0004_events"
            )
    finally:
        engine.dispose()


def _offline_pg_config() -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", str(MIGRATIONS_DIR))
    cfg.attributes["qaas_database_url"] = make_url(
        "postgresql://qaas@postgres.internal:5432/qaas_app"
    )
    return cfg


def test_offline_postgres_upgrade_sql_matches_knowledge_orm_ddl(
    capsys: pytest.CaptureFixture[str],
) -> None:
    command.upgrade(_offline_pg_config(), "0004_events:head", sql=True)
    sql = " ".join(capsys.readouterr().out.split())

    assert "CREATE SCHEMA IF NOT EXISTS knowledge" in sql
    assert "CREATE SCHEMA IF NOT EXISTS inference" in sql
    assert sql.count("CREATE TABLE knowledge.") == 9
    assert sql.count("CREATE TABLE inference.") == 1
    dialect = postgresql.dialect()
    for table in KnowledgeBase.metadata.sorted_tables:
        orm_create = " ".join(str(CreateTable(table).compile(dialect=dialect)).split())
        assert f"CREATE TABLE knowledge.{table.name} (" in sql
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
    assert "0006_inference" in sql


def test_offline_postgres_downgrade_from_head_drops_only_inference(
    capsys: pytest.CaptureFixture[str],
) -> None:
    command.downgrade(_offline_pg_config(), "head:0005_knowledge", sql=True)
    sql = " ".join(capsys.readouterr().out.split())
    assert "DROP TABLE inference.inference_budgets" in sql
    assert "DROP SCHEMA IF EXISTS inference" in sql
    assert "DROP TABLE knowledge." not in sql
    assert "DROP TABLE evidence." not in sql
    assert "DROP TABLE events." not in sql
    assert "DROP TABLE orchestration_" not in sql
    assert "0005_knowledge" in sql


def test_knowledge_table_metadata_static_consistency() -> None:
    assert len(EXPECTED_KNOWLEDGE_TABLES) == 9
    assert len(KnowledgeBase.metadata.tables) == 9
    for table in KnowledgeBase.metadata.tables.values():
        assert table.schema == KNOWLEDGE_SCHEMA
        assert table.name in EXPECTED_KNOWLEDGE_TABLES
        assert table.primary_key.name is not None
