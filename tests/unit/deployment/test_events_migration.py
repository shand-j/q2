"""Real-SQLite and offline-PostgreSQL verification of ``0004_events``."""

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
from qaas.events.models import EVENTS_SCHEMA, EventsBase
from qaas.evidence.models import EVIDENCE_SCHEMA, EvidenceBase
from qaas.inference.db import INFERENCE_SCHEMA, InferenceBase
from qaas.knowledge.models import KNOWLEDGE_SCHEMA, KnowledgeBase
from qaas.orchestration.db import Base as OrchestrationBase

EXPECTED_EVENTS_TABLES = {
    "events_audit",
    "events_dead_letters",
    "events_event_envelopes",
    "events_outbox",
    "events_poll_checkpoints",
    "events_rate_buckets",
    "events_source_states",
    "events_storm_groups",
    "events_subject_revisions",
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
    main_db: Path | str,
    evidence_db: Path | str,
    events_db: Path | str,
    *,
    static: bool = False,
) -> Engine:
    escaped_ev = str(evidence_db).replace("'", "''")
    escaped_events = str(events_db).replace("'", "''")
    root = (
        None
        if str(main_db) == ":memory:"
        else Path(str(Path(main_db).expanduser().resolve()))
    )
    knowledge_db = ":memory:" if root is None else str(root) + ".knowledge"
    inference_db = ":memory:" if root is None else str(root) + ".inference"
    escaped_knowledge = str(knowledge_db).replace("'", "''")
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
            if EVIDENCE_SCHEMA not in attached:
                cursor.execute(f"ATTACH DATABASE '{escaped_ev}' AS evidence")
            if EVENTS_SCHEMA not in attached:
                cursor.execute(f"ATTACH DATABASE '{escaped_events}' AS events")
            if KNOWLEDGE_SCHEMA not in attached:
                cursor.execute(f"ATTACH DATABASE '{escaped_knowledge}' AS knowledge")
            if INFERENCE_SCHEMA not in attached:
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
    for table_name in sorted(inspector.get_table_names(schema=EVENTS_SCHEMA)):
        cols = inspector.get_columns(table_name, schema=EVENTS_SCHEMA)
        pk = inspector.get_pk_constraint(table_name, schema=EVENTS_SCHEMA)
        uniques = {
            uc["name"]: tuple(uc["column_names"])
            for uc in inspector.get_unique_constraints(table_name, schema=EVENTS_SCHEMA)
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
            for fk in inspector.get_foreign_keys(table_name, schema=EVENTS_SCHEMA)
        }
        indexes = {
            ix["name"]: (tuple(ix["column_names"]), bool(ix["unique"]))
            for ix in inspector.get_indexes(table_name, schema=EVENTS_SCHEMA)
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
        EventsBase.metadata.create_all(ref_conn, checkfirst=True)

    mig_snapshot = _schema_snapshot(migrated_engine)
    ref_snapshot = _schema_snapshot(ref_engine)
    assert set(mig_snapshot) == EXPECTED_EVENTS_TABLES
    assert mig_snapshot == ref_snapshot

    for table in EventsBase.metadata.sorted_tables:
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

    with migrated_engine.connect() as conn:
        ctx = MigrationContext.configure(conn, opts={"include_schemas": True})
        metadata = [
            OrchestrationBase.metadata,
            EvidenceBase.metadata,
            EventsBase.metadata,
        ]
        if inspect(migrated_engine).get_table_names(schema=KNOWLEDGE_SCHEMA):
            metadata.append(KnowledgeBase.metadata)
        if inspect(migrated_engine).get_table_names(schema=INFERENCE_SCHEMA):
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


def _alembic_version(engine: Engine) -> str:
    with engine.connect() as conn:
        return conn.execute(
            text("SELECT version_num FROM alembic_version")
        ).scalar_one()


def _insert_valid_envelope_and_outbox(conn: Connection) -> None:
    envelopes = EventsBase.metadata.tables["events.events_event_envelopes"]
    outbox = EventsBase.metadata.tables["events.events_outbox"]
    conn.execute(
        envelopes.insert().values(
            instance_id="inst-1",
            event_id="evt-1",
            source_connection="conn-1",
            provider_delivery_id="deliv-1",
            dedupe_key="dedupe:sha256:" + "a" * 64,
            payload_sha256="sha256:" + "b" * 64,
            event_type="pull_request.opened",
            repository_or_project="org/repo",
            status="accepted",
            envelope={"event_id": "evt-1"},
            policy_version="1.1.0",
            group_id=None,
            observed_at="2026-12-19T00:00:00Z",
            received_at="2026-12-19T00:00:01Z",
            created_at="2026-12-19T00:00:01Z",
            updated_at="2026-12-19T00:00:01Z",
        )
    )
    conn.execute(
        outbox.insert().values(
            instance_id="inst-1",
            outbox_id="out-1",
            event_id="evt-1",
            intent_id="int-1",
            run_id="run-1",
            idempotency_key="inst-1:int-1:event-v1",
            start_request={"payload": {}},
            status="pending",
            attempts=0,
            max_attempts=5,
            next_attempt_at="2026-12-19T00:00:01Z",
            lease_owner=None,
            lease_expires_at=None,
            last_error_code=None,
            last_error_message=None,
            provider_handle=None,
            created_at="2026-12-19T00:00:01Z",
            updated_at="2026-12-19T00:00:01Z",
            dispatched_at=None,
        )
    )


def test_events_revision_follows_0003_evidence() -> None:
    cfg = _alembic_config("sqlite://")
    script = ScriptDirectory.from_config(cfg)
    assert script.get_heads() == ["0006_inference"]
    head = script.get_revision("0006_inference")
    assert head is not None and head.down_revision == "0005_knowledge"
    rev = script.get_revision("0005_knowledge")
    assert rev is not None
    assert rev.down_revision == "0004_events"
    assert not rev.branch_labels
    assert rev.module.branch_labels is None
    assert rev.module.depends_on is None
    prev = script.get_revision("0004_events")
    assert prev is not None and prev.down_revision == "0003_evidence"


def test_online_sqlite_upgrade_parity_fk_enforcement_and_downgrade(
    tmp_path: Path,
) -> None:
    main_db = tmp_path / "qaas_main.sqlite"
    ev_db = tmp_path / "qaas_evidence.sqlite"
    events_db = tmp_path / "qaas_events.sqlite"
    url = f"sqlite:///{main_db}"
    engine = _make_attached_engine(main_db, ev_db, events_db)
    ref_engine = _make_attached_engine(
        tmp_path / "ref_main.sqlite",
        tmp_path / "ref_ev.sqlite",
        tmp_path / "ref_events.sqlite",
    )
    try:
        _run_alembic(engine, url, "upgrade", "head")
        _run_alembic(engine, url, "upgrade", "head")
        assert _alembic_version(engine) == "0006_inference"
        _assert_full_parity(engine, ref_engine)

        with engine.connect() as conn:
            assert conn.exec_driver_sql("PRAGMA foreign_keys").scalar_one() == 1
            _insert_valid_envelope_and_outbox(conn)
            assert conn.exec_driver_sql("PRAGMA events.foreign_key_check").all() == []
            outbox = EventsBase.metadata.tables["events.events_outbox"]
            with pytest.raises(IntegrityError), conn.begin_nested():
                conn.execute(
                    outbox.insert().values(
                        instance_id="inst-1",
                        outbox_id="out-orphan",
                        event_id="missing-event",
                        intent_id="int-orphan",
                        run_id="run-orphan",
                        idempotency_key="inst-1:int-orphan:event-v1",
                        start_request={"payload": {}},
                        status="pending",
                        attempts=0,
                        max_attempts=5,
                        next_attempt_at="2026-12-19T00:00:01Z",
                        created_at="2026-12-19T00:00:01Z",
                        updated_at="2026-12-19T00:00:01Z",
                    )
                )
            assert conn.exec_driver_sql("PRAGMA events.foreign_key_check").all() == []
            conn.commit()

        _run_alembic(engine, url, "downgrade", "0003_evidence")
        assert _alembic_version(engine) == "0003_evidence"
        assert inspect(engine).get_table_names(schema=EVENTS_SCHEMA) == []
        assert len(inspect(engine).get_table_names(schema=EVIDENCE_SCHEMA)) == 11
        assert {
            name
            for name in inspect(engine).get_table_names()
            if name.startswith("orchestration_")
        } == EXPECTED_ORCHESTRATION_TABLES

        _run_alembic(engine, url, "upgrade", "head")
        assert _alembic_version(engine) == "0006_inference"
        _assert_full_parity(engine, ref_engine)
    finally:
        engine.dispose()
        ref_engine.dispose()


def test_in_memory_sqlite_attaches_events_and_migrates() -> None:
    engine = _make_attached_engine(":memory:", ":memory:", ":memory:", static=True)
    try:
        _run_alembic(engine, "sqlite://", "upgrade", "head")
        assert _alembic_version(engine) == "0006_inference"
        assert set(inspect(engine).get_table_names(schema=EVENTS_SCHEMA)) == (
            EXPECTED_EVENTS_TABLES
        )
    finally:
        engine.dispose()


def test_async_sqlite_runner_creates_events_sidecar_at_0004(tmp_path: Path) -> None:
    main_db = tmp_path / "async_qaas_app.sqlite"
    sidecar = Path(str(main_db.resolve()) + ".events")
    url = f"sqlite+aiosqlite:///{main_db}"
    assert run_db_migrations(database_url=url) == []
    assert run_db_migrations(database_url=url) == []
    assert sidecar.exists()

    engine = _make_attached_engine(
        main_db, Path(str(main_db.resolve()) + ".evidence"), sidecar
    )
    try:
        assert _alembic_version(engine) == "0006_inference"
        assert set(inspect(engine).get_table_names(schema=EVENTS_SCHEMA)) == (
            EXPECTED_EVENTS_TABLES
        )
    finally:
        engine.dispose()


def test_env_attaches_all_sidecars_and_records_head_metadata(tmp_path: Path) -> None:
    main_db = tmp_path / "plain_caller.sqlite"
    url = f"sqlite:///{main_db}"
    iid = "11111111-1111-4111-8111-111111111111"
    assert run_db_migrations(database_url=url, env={"QAAS_INSTANCE_ID": iid}) == []

    ev_sidecar = Path(str(main_db.resolve()) + ".evidence")
    events_sidecar = Path(str(main_db.resolve()) + ".events")
    knowledge_sidecar = Path(str(main_db.resolve()) + ".knowledge")
    inference_sidecar = Path(str(main_db.resolve()) + ".inference")
    assert ev_sidecar.exists()
    assert events_sidecar.exists()
    assert knowledge_sidecar.exists()
    assert inference_sidecar.exists()

    plain_engine = create_engine(
        url,
        poolclass=StaticPool,
        connect_args={"check_same_thread": False, "timeout": 15},
    )
    try:
        with plain_engine.connect() as conn:
            attached = {row[1] for row in conn.exec_driver_sql("PRAGMA database_list")}
            assert "evidence" not in attached and "events" not in attached

        _run_alembic(plain_engine, url, "upgrade", "head")
        with plain_engine.connect() as conn:
            attached = {row[1] for row in conn.exec_driver_sql("PRAGMA database_list")}
            assert {"evidence", "events", "knowledge", "inference"} <= attached
            assert conn.exec_driver_sql("PRAGMA foreign_keys").scalar_one() == 1
            assert _alembic_version(plain_engine) == "0006_inference"
            assert (
                conn.execute(
                    text(
                        "SELECT schema_revision FROM deployment_instance_metadata "
                        "WHERE instance_id=:iid"
                    ),
                    {"iid": iid},
                ).scalar_one()
                == "0006_inference"
            )
            assert conn.exec_driver_sql("PRAGMA evidence.foreign_key_check").all() == []
            assert conn.exec_driver_sql("PRAGMA events.foreign_key_check").all() == []
            assert (
                conn.exec_driver_sql("PRAGMA knowledge.foreign_key_check").all() == []
            )
            assert (
                conn.exec_driver_sql("PRAGMA inference.foreign_key_check").all() == []
            )
    finally:
        plain_engine.dispose()


def test_0003_to_0004_upgrade_and_downgrade_preserves_existing_rows(
    tmp_path: Path,
) -> None:
    main_db = tmp_path / "preserve_main.sqlite"
    ev_db = tmp_path / "preserve_ev.sqlite"
    events_db = tmp_path / "preserve_events.sqlite"
    url = f"sqlite:///{main_db}"
    engine = _make_attached_engine(main_db, ev_db, events_db)
    try:
        _run_alembic(engine, url, "upgrade", "0003_evidence")
        now_dt = datetime.now(UTC)
        now = now_dt.isoformat().replace("+00:00", "Z")
        with engine.begin() as conn:
            digest = "sha256:" + "a" * 64
            conn.execute(
                text(
                    "INSERT INTO deployment_instance_metadata "
                    "(instance_id, blueprint_version, config_digest, "
                    "schema_revision, applied_at) "
                    "VALUES ('inst-keep', '1.0.0', :digest, '0003_evidence', :now)"
                ),
                {"digest": digest, "now": now},
            )
            conn.execute(
                EvidenceBase.metadata.tables["evidence.evidence_runs"]
                .insert()
                .values(
                    run_id="run-keep",
                    instance_id="inst-keep",
                    attempt=1,
                    run_spec_sha256="sha256:" + "b" * 64,
                    status="running",
                    plan={"shards": []},
                    started_at=now_dt,
                    ended_at=None,
                    created_at=now_dt,
                    updated_at=now_dt,
                )
            )

        _run_alembic(engine, url, "upgrade", "0004_events")
        assert _alembic_version(engine) == "0004_events"
        with engine.begin() as conn:
            _insert_valid_envelope_and_outbox(conn)

        _run_alembic(engine, url, "downgrade", "0003_evidence")
        assert _alembic_version(engine) == "0003_evidence"
        assert inspect(engine).get_table_names(schema=EVENTS_SCHEMA) == []
        with engine.connect() as conn:
            assert (
                conn.execute(
                    text(
                        "SELECT COUNT(*) FROM evidence.evidence_runs "
                        "WHERE run_id='run-keep'"
                    )
                ).scalar_one()
                == 1
            )
            assert (
                conn.execute(
                    text(
                        "SELECT COUNT(*) FROM deployment_instance_metadata "
                        "WHERE instance_id='inst-keep'"
                    )
                ).scalar_one()
                == 1
            )
            assert conn.exec_driver_sql("PRAGMA evidence.foreign_key_check").all() == []

        _run_alembic(engine, url, "upgrade", "head")
        assert _alembic_version(engine) == "0006_inference"
        assert set(inspect(engine).get_table_names(schema=EVENTS_SCHEMA)) == (
            EXPECTED_EVENTS_TABLES
        )
        with engine.connect() as conn:
            assert (
                conn.execute(
                    text(
                        "SELECT COUNT(*) FROM events.events_event_envelopes "
                        "WHERE event_id='evt-1'"
                    )
                ).scalar_one()
                == 0
            )
            assert (
                conn.execute(
                    text(
                        "SELECT COUNT(*) FROM evidence.evidence_runs "
                        "WHERE run_id='run-keep'"
                    )
                ).scalar_one()
                == 1
            )
            assert (
                conn.execute(
                    text(
                        "SELECT COUNT(*) FROM deployment_instance_metadata "
                        "WHERE instance_id='inst-keep'"
                    )
                ).scalar_one()
                == 1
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


def test_offline_postgres_upgrade_sql_matches_events_orm_ddl(
    capsys: pytest.CaptureFixture[str],
) -> None:
    command.upgrade(_offline_pg_config(), "0003_evidence:head", sql=True)
    sql = " ".join(capsys.readouterr().out.split())

    assert "CREATE SCHEMA IF NOT EXISTS events" in sql
    assert sql.count("CREATE TABLE events.") == 9
    dialect = postgresql.dialect()
    for table in EventsBase.metadata.sorted_tables:
        orm_create = " ".join(str(CreateTable(table).compile(dialect=dialect)).split())
        assert f"CREATE TABLE events.{table.name} (" in sql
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
    assert "0004_events" in sql


def test_offline_postgres_downgrade_drops_only_events(
    capsys: pytest.CaptureFixture[str],
) -> None:
    command.downgrade(_offline_pg_config(), "head:0003_evidence", sql=True)
    sql = " ".join(capsys.readouterr().out.split())
    assert "DROP SCHEMA IF EXISTS events" in sql
    assert sql.count("DROP TABLE events.") == 9
    assert "DROP TABLE evidence." not in sql
    assert "DROP TABLE orchestration_" not in sql
    assert "0003_evidence" in sql


def test_events_table_metadata_static_consistency() -> None:
    assert len(EXPECTED_EVENTS_TABLES) == 9
    assert len(EventsBase.metadata.tables) == 9
    for table in EventsBase.metadata.tables.values():
        assert table.schema == EVENTS_SCHEMA
        assert table.name in EXPECTED_EVENTS_TABLES
        assert table.primary_key.name is not None
