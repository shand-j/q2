"""R3 surgical red regression tests for peer R2-1..3 and QA R2-1..3."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from sqlalchemy import update
from sqlalchemy.dialects import postgresql

from qaas.contracts.canonical import canonical_sha256, sha256_digest
from qaas.contracts.models import SourceRevision
from qaas.knowledge.connectors import (
    BaseConnector,
    ConnectorSpec,
    InMemoryReadOnlySource,
    SourceObjectRef,
    SourceRecord,
)
from qaas.knowledge.context import ContextAssemblyRequest, estimate_tokens
from qaas.knowledge.errors import KnowledgeError
from qaas.knowledge.export import KnowledgeExporter, KnowledgeRestorer
from qaas.knowledge.models import KnowledgeRecordRow, RelationshipType
from qaas.knowledge.retrieval import KnowledgeRetriever, RetrievalFilter, RetrievalQuery
from qaas.knowledge.store import (
    KnowledgeExportSnapshot,
    KnowledgeRef,
    ObservationCreate,
    RecordContent,
    validate_snapshot_instances,
)

from .conftest import (
    INSTANCE_ID,
    REVISION_V1,
    TASK_ID,
    KnowledgeRig,
    make_record,
)

K = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
KB = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
KC = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"

URL_PW = "UrlPw" + "Canary77!"
FRAG = "FragTok" + "enCanary12345"
QTOK = "QueryTok" + "enCanary67890"
CANARIES = (URL_PW, FRAG, QTOK)


@pytest.mark.at("AT-007-03")
async def test_not_exists_guard_excludes_legacy_duplicate_verified(
    rig: KnowledgeRig,
) -> None:
    await rig.store.write_record(
        rig.steward,
        make_record(knowledge_id=K),
        content=RecordContent(content_text="v1 rule"),
    )
    await rig.store.write_record(
        rig.steward,
        make_record(knowledge_id=K, version=2),
        content=RecordContent(content_text="v2 rule"),
    )
    old_bundle = await rig.assembler.assemble(
        rig.viewer,
        ContextAssemblyRequest(
            instance_id=INSTANCE_ID,
            task_id=TASK_ID,
            query="rule",
            source_revisions=[
                SourceRevision(
                    repository="synthetic-org/ledger-service", revision=REVISION_V1
                )
            ],
            token_budget=500,
            pinned_refs=(f"{K}@1",),
            as_of="2026-12-20T10:00:00Z",
        ),
    )
    async with rig.session_factory() as session, session.begin():
        row = await session.get(KnowledgeRecordRow, (INSTANCE_ID, K, 1))
        assert row is not None
        doc = dict(row.document)
        doc["verification_state"] = "verified"
        row.document = doc
        await session.execute(
            update(KnowledgeRecordRow)
            .where(
                KnowledgeRecordRow.instance_id == INSTANCE_ID,
                KnowledgeRecordRow.knowledge_id == K,
                KnowledgeRecordRow.version == 1,
            )
            .values(verification_state="verified")
        )

    hits = await rig.retriever.retrieve(
        rig.viewer,
        RetrievalQuery(
            text="rule", filters=RetrievalFilter(as_of="2026-12-20T10:00:00Z")
        ),
    )
    assert [h.stored.ref for h in hits] == [f"{K}@2"]

    stmt = KnowledgeRetriever._metadata_stmt(
        INSTANCE_ID,
        RetrievalQuery(
            text="rule", filters=RetrievalFilter(as_of="2026-12-20T10:00:00Z")
        ),
        1789603200.0,
    )
    pg_sql = str(stmt.compile(dialect=postgresql.dialect()))
    assert "knowledge.knowledge_records AS newer_vr" in pg_sql
    assert "newer_vr.version > knowledge.knowledge_records.version" in pg_sql

    bundle = await rig.assembler.assemble(
        rig.viewer,
        ContextAssemblyRequest(
            instance_id=INSTANCE_ID,
            task_id=TASK_ID,
            query="rule",
            source_revisions=[
                SourceRevision(
                    repository="synthetic-org/ledger-service", revision=REVISION_V1
                )
            ],
            token_budget=1000,
            as_of="2026-12-20T10:00:00Z",
        ),
    )
    assert [(e.ref, e.trust_label) for e in bundle.entries] == [(f"{K}@2", "trusted")]
    hist = await rig.assembler.explain_historical_bundle(
        rig.viewer, INSTANCE_ID, old_bundle.bundle.context_id
    )
    assert hist.entries[0].ref == f"{K}@1"
    assert hist.entries[0].content_text == "v1 rule"


@pytest.mark.at("AT-007-04")
async def test_unendorsed_proposal_does_not_block_reverify_after_endorsed_resolve(
    rig: KnowledgeRig,
) -> None:
    await rig.store.write_record(
        rig.steward,
        make_record(knowledge_id=K),
        content=RecordContent(content_text="A"),
    )
    await rig.store.write_record(
        rig.steward,
        make_record(knowledge_id=KB),
        content=RecordContent(content_text="B"),
    )
    await rig.store.write_record(
        rig.agent,
        make_record(
            knowledge_id=KC,
            knowledge_kind="candidate",
            verification_state="unverified",
            confidence=0.4,
            retention="90d",
            links=[{"relationship": "contradicts", "knowledge_id": K}],
        ),
        content=RecordContent(content_text="unendorsed proposal"),
    )
    await rig.store.add_link(
        rig.steward,
        INSTANCE_ID,
        src=KnowledgeRef(knowledge_id=K, version=1),
        relationship=RelationshipType.CONTRADICTS,
        dst_knowledge_id=KB,
    )
    await rig.store.resolve_contradiction(
        rig.steward,
        INSTANCE_ID,
        src=KnowledgeRef(knowledge_id=K, version=1),
        dst_knowledge_id=KB,
        note="steward resolved endorsed dispute",
    )
    async with rig.session_factory() as session:
        for kid in (K, KB):
            row = await session.get(KnowledgeRecordRow, (INSTANCE_ID, kid, 1))
            assert row is not None
            assert row.verification_state == "verified", (
                f"{kid} stayed {row.verification_state} due to unendorsed proposal"
            )
            assert row.document["verification_state"] == "verified"


@pytest.mark.at("AT-007-02")
async def test_source_object_uri_and_provenance_sanitized_everywhere(
    rig: KnowledgeRig,
) -> None:
    dirty_uri = (
        f"https://svc:{URL_PW}@traces.invalid/t/1?token={QTOK}#access_token={FRAG}"
    )
    await rig.store.write_record(
        rig.steward,
        make_record(
            knowledge_id=K,
            source=dirty_uri,
            evidence_ref=f"https://evidence.invalid/e/1?api_key={QTOK}",
        ).model_copy(update={"content_ref": dirty_uri}),
        content=RecordContent(
            title="linked source",
            content_text="safe body",
            repository="synthetic-org/ledger-service",
            revision=REVISION_V1,
            source_object_uri=dirty_uri,
            source_object_digest="sha256:" + "a" * 64,
        ),
    )
    spec = ConnectorSpec(
        connector_id="conn-r3-uri",
        instance_id=INSTANCE_ID,
        kind="observability",
        connector_version="1.0.0",
    )
    conn_summary = await BaseConnector(
        spec,
        InMemoryReadOnlySource(
            [
                SourceRecord(
                    record_key="obs:r3-uri",
                    cursor="1",
                    source_version="w1",
                    observed_at="2026-12-20T09:59:00Z",
                    title="safe title",
                    text="safe connector body",
                    payload={"error_signature": "Safe"},
                    source_object=SourceObjectRef(
                        uri=f"https://traces.invalid/t/2?token={QTOK}#access_token={FRAG}",
                        digest="sha256:" + "b" * 64,
                    ),
                    repository="synthetic-org/ledger-service",
                    revision=REVISION_V1,
                )
            ]
        ),
        rig.store,
        clock=rig.clock,
    ).resume()
    assert conn_summary.created == 1
    await rig.store.write_observation(
        rig.agent,
        ObservationCreate(
            source=f"https://svc:{URL_PW}@acme/ledger/x?token={QTOK}#access_token={FRAG}",
            source_version="run-1",
            connector_version="1.0.0",
            summary="safe obs",
        ),
    )
    snap = await rig.store.export_snapshot(rig.steward, INSTANCE_ID)
    for canary in CANARIES:
        assert canary not in snap.model_dump_json()
    stored_k = next(r for r in snap.records if r.record.knowledge_id == K)
    assert "[REDACTED]" in (stored_k.content.source_object_uri or "")
    assert "[REDACTED]" in stored_k.record.content_ref

    bundle = await rig.assembler.assemble(
        rig.viewer,
        ContextAssemblyRequest(
            instance_id=INSTANCE_ID,
            task_id=TASK_ID,
            query="safe",
            source_revisions=[
                SourceRevision(
                    repository="synthetic-org/ledger-service", revision=REVISION_V1
                )
            ],
            token_budget=2000,
            as_of="2026-12-20T10:00:00Z",
        ),
    )
    wire = bundle.bundle.model_dump_json()
    for canary in CANARIES:
        assert canary not in wire
    assert bundle.bundle.source_objects
    assert all(
        ("[REDACTED]" in obj.uri or "%5BREDACTED%5D" in obj.uri)
        for obj in bundle.bundle.source_objects
    )


@pytest.mark.at("AT-007-06")
async def test_pinned_trusted_entry_token_count_exact_fit(rig: KnowledgeRig) -> None:
    await rig.store.write_record(
        rig.steward,
        make_record(knowledge_id=K),
        content=RecordContent(
            title="rounding",
            content_text="x" * 40,
            repository="synthetic-org/ledger-service",
            revision=REVISION_V1,
        ),
    )
    probe = await rig.assembler.assemble(
        rig.viewer,
        ContextAssemblyRequest(
            instance_id=INSTANCE_ID,
            task_id=TASK_ID,
            query="rounding",
            source_revisions=[
                SourceRevision(
                    repository="synthetic-org/ledger-service", revision=REVISION_V1
                )
            ],
            token_budget=1000,
            pinned_refs=(f"{K}@1",),
            as_of="2026-12-20T10:00:00Z",
        ),
    )
    entry = probe.entries[0]
    assert entry.trust_label == "trusted"
    rendered = f"[TRUSTED] {entry.citation}\n{entry.title}\n{entry.content_text}"
    assert entry.token_count == estimate_tokens(rendered)

    exact = await rig.assembler.assemble(
        rig.viewer,
        ContextAssemblyRequest(
            instance_id=INSTANCE_ID,
            task_id=TASK_ID,
            query="rounding",
            source_revisions=[
                SourceRevision(
                    repository="synthetic-org/ledger-service", revision=REVISION_V1
                )
            ],
            token_budget=entry.token_count,
            pinned_refs=(f"{K}@1",),
            as_of="2026-12-20T10:00:00Z",
        ),
    )
    assert [e.ref for e in exact.entries] == [f"{K}@1"]
    assert exact.total_tokens == entry.token_count
    assert exact.bundle.omitted_context == []


@pytest.mark.at("AT-007-07")
async def test_restore_missing_instance_id_clean_error_and_rollback(
    rig: KnowledgeRig, tmp_path: Path
) -> None:
    bad_snap = KnowledgeExportSnapshot(
        instance_id=INSTANCE_ID,
        records=(),
        links=(),
        observations=(),
        checkpoints=(),
        rejections=(),
        bundles=(),
        embeddings=({"knowledge_id": K, "version": 1},),
        audit=(),
        source_dedupe=({"connector_id": "c"},),
    )
    with pytest.raises(KnowledgeError) as exc_info:
        validate_snapshot_instances(bad_snap)
    assert exc_info.value.status_code in (403, 422)

    root = tmp_path / "exports"
    root.mkdir()
    await rig.store.write_record(
        rig.steward,
        make_record(knowledge_id=K),
        content=RecordContent(content_text="base"),
    )
    exporter = KnowledgeExporter(rig.store, export_root=root, clock=rig.clock)
    await exporter.export_directory(rig.steward, INSTANCE_ID, "clean")
    from qaas.knowledge.models import KnowledgeEmbeddingRow

    async with rig.session_factory() as session, session.begin():
        session.add(
            KnowledgeEmbeddingRow(
                instance_id=INSTANCE_ID,
                knowledge_id=K,
                version=1,
                route_id="r",
                index_version="v1",
                dimensions=2,
                vector=[0.1, 0.2],
                content_sha256="sha256:" + "a" * 64,
                created_at="2026-12-20T10:00:00Z",
            )
        )
    await exporter.export_directory(rig.steward, INSTANCE_ID, "with-emb")
    emb_path = root / "with-emb" / "embeddings.json"
    rows = json.loads(emb_path.read_text(encoding="utf-8"))
    del rows[0]["instance_id"]
    raw = (json.dumps(rows, indent=2, sort_keys=True) + "\n").encode("utf-8")
    emb_path.write_bytes(raw)
    manifest_path = root / "with-emb" / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["files"]["embeddings.json"]["sha256"] = sha256_digest(raw)
    manifest["files"]["embeddings.json"]["size_bytes"] = len(raw)
    manifest["manifest_sha256"] = canonical_sha256(
        {k: v for k, v in manifest.items() if k != "manifest_sha256"}
    )
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(KnowledgeError) as restore_exc:
        await KnowledgeRestorer(rig.store, export_root=root).restore_directory(
            rig.steward, "with-emb"
        )
    assert restore_exc.value.status_code in (403, 422)
