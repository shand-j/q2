"""Targeted unit tests for PRD-007 edge cases, fallbacks, and conflict paths."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from sqlalchemy.dialects import postgresql

from qaas.contracts.models import SourceRevision
from qaas.knowledge.connectors import (
    BaseConnector,
    ConnectorScope,
    ConnectorSpec,
    InMemoryReadOnlySource,
    SourceObjectRef,
    SourcePage,
    SourceRecord,
    extract_repo_path,
    path_matches_globs,
)
from qaas.knowledge.context import (
    ContextAssemblyRequest,
    compute_context_bundle_sha256,
    estimate_tokens,
    parse_record_ref,
)
from qaas.knowledge.db import (
    assert_knowledge_foreign_keys_enabled,
    build_knowledge_async_engine,
    build_knowledge_session_factory,
    ensure_knowledge_schema_attached,
    knowledge_sidecar_target,
)
from qaas.knowledge.errors import (
    EmbeddingRouteUnavailableError,
    KnowledgeConflictError,
    KnowledgeNotFoundError,
    KnowledgeValidationError,
)
from qaas.knowledge.export import KnowledgeExporter, KnowledgeRestorer
from qaas.knowledge.minimize import DataMinimizer, MinimizationPolicy, redact_pii_text
from qaas.knowledge.models import InstructionTrust, RelationshipType
from qaas.knowledge.retrieval import (
    ApprovedEmbeddingRoute,
    DeterministicLocalEmbeddingRoute,
    KnowledgeRetriever,
    RetrievalFilter,
    RetrievalQuery,
    cosine_similarity,
)
from qaas.knowledge.stewardship import primary_role, require_steward
from qaas.knowledge.store import (
    KnowledgeCheckpoint,
    KnowledgeRef,
    KnowledgeStore,
    RecordContent,
)
from qaas.knowledge.telemetry import configure_from_env

from .conftest import (
    INSTANCE_ID,
    REVISION_V1,
    TASK_ID,
    KnowledgeRig,
    make_record,
)


async def test_in_memory_engine_and_fk_assertion() -> None:
    engine = build_knowledge_async_engine("sqlite://")
    try:
        await assert_knowledge_foreign_keys_enabled(engine)
        from qaas.knowledge.models import KnowledgeBase

        async with engine.begin() as conn:
            await conn.run_sync(KnowledgeBase.metadata.create_all)
        store = KnowledgeStore(build_knowledge_session_factory(engine))
        from qaas.orchestration.api import CallerContext

        caller = CallerContext(
            subject="steward", instance_id=INSTANCE_ID, roles=["knowledge_steward"]
        )
        await store.write_record(
            caller,
            make_record(),
            content=RecordContent(content_text="in-memory rule"),
        )
        loaded = await store.get_record(
            caller, INSTANCE_ID, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        )
        assert loaded is not None
        assert loaded.content.content_text == "in-memory rule"
    finally:
        await engine.dispose()

    from sqlalchemy import create_engine
    from sqlalchemy.engine import make_url

    assert knowledge_sidecar_target(make_url("postgresql://u:p@localhost/db")) is None
    lite = create_engine("sqlite://")
    try:
        with lite.connect() as conn:
            ensure_knowledge_schema_attached(conn)
            assert "knowledge" in {
                row[1] for row in conn.exec_driver_sql("PRAGMA database_list")
            }
            ensure_knowledge_schema_attached(conn)
    finally:
        lite.dispose()


def test_redact_mode_and_pii_patterns() -> None:
    text, changed = redact_pii_text(
        "card 4111-1111-1111-1111 invalid 1234-5678-9012-3456 ip 10.0.0.1"
    )
    assert changed is True
    assert text.count("[REDACTED]") == 2
    assert "1234-5678-9012-3456" in text

    minimizer = DataMinimizer(MinimizationPolicy(mode="redact", max_string_length=32))
    from qaas.orchestration.api import CallerContext

    caller = CallerContext(subject="w", instance_id=INSTANCE_ID, roles=["agent"])
    result = minimizer.minimize(
        {
            "note": "hello world",
            "nested": {
                "password": "literal-pw",
                "email": "bob@example.invalid",
                "keep": "yes",
            },
            "nan": float("nan"),
            "blank": "   ",
            "deep": {"a": {"b": {"c": {"d": {"e": "too-deep"}}}}},
        },
        caller=caller,
        source="unit:redact",
        record_key="unit:redact",
    )
    assert result.accepted is True
    assert result.sanitized_payload is not None
    assert result.sanitized_payload["note"] == "hello world"
    assert result.sanitized_payload["nested"] == {"keep": "yes"}
    assert "nan" not in result.sanitized_payload
    assert "blank" not in result.sanitized_payload
    assert result.sanitized_payload["deep"] == {"a": {}}
    assert result.disposition == "sanitized"


def test_path_globs_and_repo_uri_edge_cases() -> None:
    assert extract_repo_path("repo://org/repo/docs/a.md", "org/repo") == "docs/a.md"
    assert extract_repo_path("repo://org/repo/docs/a.md") == "docs/a.md"
    assert extract_repo_path("repo://org/repo/docs/a.md", "other/repo") is None
    assert extract_repo_path("repo://org/repo") is None
    assert extract_repo_path("https://example.invalid/x") is None
    assert extract_repo_path("docs/../secret") is None
    assert extract_repo_path("docs\\win") is None
    assert path_matches_globs("docs/a/b/c.md", ("docs/**",))
    assert path_matches_globs("src/app.py", ("src/*.py",))
    assert path_matches_globs("src/a.py", ("src/?.py",))
    assert not path_matches_globs("src/a/b.py", ("src/*.py",))


def test_retrieval_helpers_and_pg_fts_sql(rig: KnowledgeRig) -> None:
    assert cosine_similarity([0.0, 0.0], [1.0, 2.0]) == 0.0
    with pytest.raises(KnowledgeValidationError):
        cosine_similarity([1.0], [1.0, 2.0])
    with pytest.raises(ValueError):
        DeterministicLocalEmbeddingRoute(dimensions=2)
    with pytest.raises(ValueError, match="requires text"):
        RetrievalQuery(filters=RetrievalFilter(as_of="2026-12-20T10:00:00Z"))

    stmt = KnowledgeRetriever._metadata_stmt(
        INSTANCE_ID,
        RetrievalQuery(
            text="rounding",
            filters=RetrievalFilter(as_of="2026-12-20T10:00:00Z"),
        ),
        1789603200.0,
    )
    compiled = str(stmt.compile(dialect=postgresql.dialect()))
    assert "knowledge.knowledge_records" in compiled
    assert estimate_tokens("") == 0
    assert estimate_tokens("abcd") == 1

    with pytest.raises(KnowledgeValidationError):
        parse_record_ref("no-version")
    with pytest.raises(KnowledgeValidationError):
        parse_record_ref("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa@zero")


async def test_embedding_route_guards_and_fts5_fallback(
    rig: KnowledgeRig, monkeypatch: pytest.MonkeyPatch
) -> None:
    local = DeterministicLocalEmbeddingRoute()
    approved = ApprovedEmbeddingRoute(
        local,
        approved_instance_id=INSTANCE_ID,
        route_id="local-hash-embedding",
        index_version="v1",
    )
    with pytest.raises(EmbeddingRouteUnavailableError):
        await approved.embed(["direct call forbidden"])

    await rig.store.write_record(
        rig.steward,
        make_record(),
        content=RecordContent(
            title="rounding",
            content_text="invoice rounding rule",
            repository="synthetic-org/ledger-service",
            revision=REVISION_V1,
        ),
    )
    retriever = KnowledgeRetriever(rig.store, embedding_route=approved, clock=rig.clock)
    with pytest.raises(EmbeddingRouteUnavailableError):
        await retriever.retrieve(
            rig.viewer,
            RetrievalQuery(
                text="rounding",
                mode="hybrid",
                embedding_route_id="other-route",
                filters=RetrievalFilter(as_of="2026-12-20T10:00:00Z"),
            ),
        )

    def _no_fts(*_args: object, **_kwargs: object) -> object:
        raise sqlite3.OperationalError("no such module: fts5")

    monkeypatch.setattr("qaas.knowledge.retrieval.sqlite3.connect", _no_fts)
    auto_retriever = KnowledgeRetriever(rig.store, sqlite_fts="auto", clock=rig.clock)
    hits = await auto_retriever.retrieve(
        rig.viewer,
        RetrievalQuery(
            text="invoice rounding",
            filters=RetrievalFilter(as_of="2026-12-20T10:00:00Z"),
        ),
    )
    assert len(hits) == 1

    strict_retriever = KnowledgeRetriever(rig.store, sqlite_fts="fts5", clock=rig.clock)
    with pytest.raises(sqlite3.OperationalError):
        await strict_retriever.retrieve(
            rig.viewer,
            RetrievalQuery(
                text="invoice rounding",
                filters=RetrievalFilter(as_of="2026-12-20T10:00:00Z"),
            ),
        )


async def test_connector_pagination_and_scope_denials(rig: KnowledgeRig) -> None:
    class EmptyCursorSource:
        async def fetch_page(self, *, cursor: str | None, limit: int) -> SourcePage:
            return SourcePage(records=[], next_cursor="advanced", high_watermark="hw")

    spec = ConnectorSpec(
        connector_id="conn-empty",
        instance_id=INSTANCE_ID,
        kind="test_history",
        connector_version="1.0.0",
    )
    connector = BaseConnector(spec, EmptyCursorSource(), rig.store, clock=rig.clock)
    summary = await connector.resume()
    assert summary.cursor == "advanced"
    assert (await connector.checkpoint()).high_watermark == "hw"  # type: ignore[union-attr]

    repo_spec = ConnectorSpec(
        connector_id="conn-scopes",
        instance_id=INSTANCE_ID,
        kind="repository",
        connector_version="1.0.0",
        scope=ConnectorScope(
            allowed_repositories=("org/repo",),
            allowed_path_globs=("src/**",),
        ),
    )
    bad_revision = SourceRecord(
        record_key="src/a.py",
        cursor="1",
        source_version="not-a-sha",
        observed_at="2026-12-20T09:00:00Z",
        title="a",
        text="A = 1",
        source_object=SourceObjectRef(
            uri="repo://org/repo/src/a.py",
            digest="sha256:" + "a" * 64,
            classification="synthetic",
        ),
        repository="org/repo",
        revision="not-a-sha",
    )
    bad_env = bad_revision.model_copy(
        update={
            "record_key": "src/b.py",
            "cursor": "2",
            "revision": REVISION_V1,
            "environment": "production",
        }
    )
    bad_class = bad_revision.model_copy(
        update={
            "record_key": "src/c.py",
            "cursor": "3",
            "revision": REVISION_V1,
            "source_object": SourceObjectRef(
                uri="repo://org/repo/src/c.py",
                digest="sha256:" + "b" * 64,
                classification="confidential",
            ),
        }
    )
    scoped = BaseConnector(
        repo_spec,
        InMemoryReadOnlySource([bad_revision, bad_env, bad_class]),
        rig.store,
        clock=rig.clock,
    )
    result = await scoped.resume()
    assert result.rejected == 3
    codes = {
        r.reason_code for r in await rig.store.list_rejections(rig.steward, INSTANCE_ID)
    }
    assert {
        "invalid_source_revision",
        "out_of_scope_environment",
        "out_of_scope_classification",
    } <= codes


async def test_store_conflicts_idempotency_and_checkpoint_versions(
    rig: KnowledgeRig,
) -> None:
    rec = make_record()
    content = RecordContent(content_text="version one")
    first = await rig.store.write_record(rig.steward, rec, content=content)
    replay = await rig.store.write_record(rig.steward, rec, content=content)
    assert replay.idempotent_replay is True
    assert replay.stored.ref == first.stored.ref

    with pytest.raises(KnowledgeConflictError):
        await rig.store.write_record(
            rig.steward, rec, content=RecordContent(content_text="different body")
        )
    with pytest.raises(KnowledgeNotFoundError):
        await rig.store.write_record(
            rig.steward,
            rec.model_copy(
                update={
                    "knowledge_id": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
                    "version": 2,
                }
            ),
            content=content,
        )
    assert (
        await rig.store.get_record(
            rig.steward, INSTANCE_ID, "ffffffff-ffff-4fff-8fff-ffffffffffff"
        )
        is None
    )

    cp = KnowledgeCheckpoint(
        instance_id=INSTANCE_ID,
        connector_id="conn-opt",
        connector_kind="issue",
        connector_version="1.0.0",
    )
    saved = await rig.store.save_checkpoint(cp, expected_version=0)
    with pytest.raises(KnowledgeConflictError):
        await rig.store.save_checkpoint(cp, expected_version=99)
    with pytest.raises(KnowledgeConflictError):
        await rig.store.save_checkpoint(cp, expected_version=None)
    assert saved.version == 1

    with pytest.raises(KnowledgeValidationError):
        await rig.store.resolve_contradiction(
            rig.steward,
            INSTANCE_ID,
            src=KnowledgeRef(knowledge_id=rec.knowledge_id, version=1),
            dst_knowledge_id=rec.knowledge_id,
            note="   ",
        )
    with pytest.raises(KnowledgeNotFoundError):
        await rig.store.resolve_contradiction(
            rig.steward,
            INSTANCE_ID,
            src=KnowledgeRef(knowledge_id=rec.knowledge_id, version=1),
            dst_knowledge_id=rec.knowledge_id,
            note="missing link",
        )
    with pytest.raises(KnowledgeValidationError):
        await rig.store.save_embedding(
            rig.steward,
            INSTANCE_ID,
            KnowledgeRef(knowledge_id=rec.knowledge_id, version=1),
            route_id="r",
            index_version="v1",
            vector=[],
            content_sha256="sha256:" + "a" * 64,
        )
    with pytest.raises(KnowledgeNotFoundError):
        await rig.store.save_embedding(
            rig.steward,
            INSTANCE_ID,
            KnowledgeRef(
                knowledge_id="ffffffff-ffff-4fff-8fff-ffffffffffff", version=1
            ),
            route_id="r",
            index_version="v1",
            vector=[0.5],
            content_sha256="sha256:" + "a" * 64,
        )


async def test_context_multi_revision_and_missing_historical(rig: KnowledgeRig) -> None:
    with pytest.raises(KnowledgeNotFoundError):
        await rig.assembler.explain_historical_bundle(
            rig.steward, INSTANCE_ID, "ffffffff-ffff-4fff-8fff-ffffffffffff"
        )
    bundle = await rig.assembler.assemble(
        rig.viewer,
        ContextAssemblyRequest(
            instance_id=INSTANCE_ID,
            task_id=TASK_ID,
            query="anything",
            source_revisions=[
                SourceRevision(repository="org/a", revision=REVISION_V1),
                SourceRevision(repository="org/b", revision=REVISION_V1),
            ],
            token_budget=100,
            required_connector_ids=("conn-implicit",),
            as_of="2026-12-20T10:00:00Z",
        ),
    )
    assert bundle.bundle.knowledge_records == []
    assert any(
        o.scope == "connector:conn-implicit" for o in bundle.bundle.omitted_context
    )
    assert compute_context_bundle_sha256(bundle.bundle) == bundle.bundle.bundle_sha256


async def test_restore_conflicting_snapshot_and_missing_evidence_store(
    rig: KnowledgeRig, export_root: Path, tmp_path: Path
) -> None:
    await rig.store.write_record(
        rig.steward, make_record(), content=RecordContent(content_text="original")
    )
    exporter = KnowledgeExporter(rig.store, export_root=export_root, clock=rig.clock)
    manifest = await exporter.export_directory(rig.steward, INSTANCE_ID, "snap")

    import json

    manifest_path = export_root / "snap" / "manifest.json"
    doc = manifest.model_dump(mode="json")
    doc["manifest_sha256"] = "sha256:" + "0" * 64
    manifest_path.write_text(json.dumps(doc), encoding="utf-8")
    restorer = KnowledgeRestorer(rig.store, export_root=export_root)
    with pytest.raises(Exception, match="manifest_sha256"):
        await restorer.restore_directory(rig.steward, "snap")

    clean_manifest = await exporter.export_directory(rig.steward, INSTANCE_ID, "snap2")
    manifest_path2 = export_root / "snap2" / "manifest.json"
    doc2 = clean_manifest.model_dump(mode="json")
    doc2["files"].pop("links.json")
    from qaas.contracts.canonical import canonical_sha256

    doc2["manifest_sha256"] = canonical_sha256(
        {k: v for k, v in doc2.items() if k != "manifest_sha256"}
    )
    manifest_path2.write_text(json.dumps(doc2), encoding="utf-8")
    with pytest.raises(Exception, match="missing entry"):
        await restorer.restore_directory(rig.steward, "snap2")

    clean_manifest3 = await exporter.export_directory(rig.steward, INSTANCE_ID, "snap3")
    doc3 = clean_manifest3.model_dump(mode="json")
    doc3["evidence_export"] = {"format": "q2-evidence-export/1"}
    doc3["manifest_sha256"] = canonical_sha256(
        {k: v for k, v in doc3.items() if k != "manifest_sha256"}
    )
    (export_root / "snap3" / "manifest.json").write_text(
        json.dumps(doc3), encoding="utf-8"
    )
    with pytest.raises(Exception, match="no evidence store"):
        await restorer.restore_directory(rig.steward, "snap3")

    from qaas.knowledge.store import KnowledgeExportSnapshot

    snap = await rig.store.export_snapshot(rig.steward, INSTANCE_ID)
    altered = snap.records[0].model_copy(
        update={"content_sha256": "sha256:" + "f" * 64}
    )
    conflict_snap = KnowledgeExportSnapshot(
        instance_id=INSTANCE_ID,
        records=(altered,),
        links=(),
        observations=(),
        checkpoints=(),
        rejections=(),
        bundles=(),
        embeddings=(),
        audit=(),
    )
    with pytest.raises(KnowledgeConflictError):
        await rig.store.restore_snapshot(rig.steward, conflict_snap)


def test_telemetry_configure_and_roles(monkeypatch: pytest.MonkeyPatch) -> None:
    from opentelemetry.sdk.metrics.export import MetricExporter
    from opentelemetry.sdk.trace.export import SpanExporter

    class _FakeSpanExporter(SpanExporter):
        def __init__(self, *_args: object, **_kwargs: object) -> None:
            super().__init__()

        def export(self, *_args: object, **_kwargs: object) -> object:
            from opentelemetry.sdk.trace.export import SpanExportResult

            return SpanExportResult.SUCCESS

        def shutdown(self) -> None:
            return None

    class _FakeMetricExporter(MetricExporter):
        def __init__(self, *_args: object, **_kwargs: object) -> None:
            super().__init__()

        def export(self, *_args: object, **_kwargs: object) -> object:
            from opentelemetry.sdk.metrics.export import MetricExportResult

            return MetricExportResult.SUCCESS

        def shutdown(self, **_kwargs: object) -> None:
            return None

        def force_flush(self, **_kwargs: object) -> bool:
            return True

    monkeypatch.setattr(
        "opentelemetry.exporter.otlp.proto.grpc.trace_exporter.OTLPSpanExporter",
        _FakeSpanExporter,
    )
    monkeypatch.setattr(
        "opentelemetry.exporter.otlp.proto.grpc.metric_exporter.OTLPMetricExporter",
        _FakeMetricExporter,
    )
    assert configure_from_env({}).sink is None
    configured = configure_from_env(
        {
            "OTEL_EXPORTER_OTLP_ENDPOINT": "http://localhost:4317",
            "OTEL_SERVICE_NAME": "qaas-knowledge-test",
        }
    )
    with configured.span("unit-span", {"k": "v"}):
        pass
    configured.record_checkpoint(
        connector_id="c",
        connector_version="1.0.0",
        checkpoint_version=1,
        age_seconds=0.5,
    )
    configured.record_authorization_denial(actor_role="agent", action="verify")

    from qaas.orchestration.api import CallerContext

    with pytest.raises(Exception, match="requires knowledge_steward"):
        require_steward(
            CallerContext(subject="v", instance_id=INSTANCE_ID, roles=["viewer"]),
            INSTANCE_ID,
            "verify",
        )
    assert (
        primary_role(
            CallerContext(subject="x", instance_id=INSTANCE_ID, roles=["agent"])
        )
        == "agent"
    )
    assert InstructionTrust.UNTRUSTED_DATA.value == "untrusted_data"
    assert RelationshipType.DERIVED_FROM.value == "derived_from"
