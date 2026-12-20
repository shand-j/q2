"""R2 red regression tests: minimization, export/restore, connectors, telemetry."""

from __future__ import annotations

from pathlib import Path

import pytest

from qaas.deployment.migrations import run_db_migrations
from qaas.events.redaction import GatewayRedactor
from qaas.knowledge.connectors import (
    BaseConnector,
    ConnectorScope,
    ConnectorSpec,
    InMemoryReadOnlySource,
    SourceObjectRef,
    SourceRecord,
)
from qaas.knowledge.context import ContextAssemblyRequest
from qaas.knowledge.db import (
    build_knowledge_async_engine,
    build_knowledge_session_factory,
)
from qaas.knowledge.errors import CrossInstanceKnowledgeError
from qaas.knowledge.export import KnowledgeExporter, KnowledgeRestorer
from qaas.knowledge.minimize import DataMinimizer, MinimizationPolicy
from qaas.knowledge.models import IngestionHealthStatus, RelationshipType
from qaas.knowledge.retrieval import KnowledgeRetriever, RetrievalFilter, RetrievalQuery
from qaas.knowledge.store import (
    AuditEntry,
    KnowledgeCheckpoint,
    KnowledgeExportSnapshot,
    KnowledgeRef,
    KnowledgeStore,
    ObservationCreate,
    RecordContent,
)

from .conftest import (
    FOREIGN_INSTANCE_ID,
    INSTANCE_ID,
    REVISION_V1,
    TASK_ID,
    FakeClock,
    KnowledgeRig,
    make_record,
)

JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFsaWNlIn0."
    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
)
STRIPE_LIVE = "sk_" + "live_" + "synthetic" + "A" * 20
STRIPE_TEST = "sk_" + "test_" + "synthetic" + "B" * 20
STRIPE_RK = "rk_" + "live_" + "synthetic" + "C" * 20
EMAIL = "victim.qa@example.invalid"
ZERO_WIDTH_EMAIL = "victim\u200b.qa@example.invalid"
URL_PASS = "UrlPassw0rd!Canary"
FRAG_TOKEN = "FragAccessTokenCanary987654"
QUERY_TOKEN = "QueryTokenCanary123456"
USER_ID = "user-987654321-canary"
SSN = "078-05-1120"
PEM_BODY = "CanaryTruncatedPrivateKeyMaterialWithoutEndMarker"
PEM_TRUNCATED = (
    "-----BEGIN OPENSSH PRIVATE KEY-----\n"
    f"b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW{PEM_BODY}"
)
CANARIES = (
    JWT,
    STRIPE_LIVE,
    STRIPE_TEST,
    STRIPE_RK,
    EMAIL,
    ZERO_WIDTH_EMAIL,
    URL_PASS,
    FRAG_TOKEN,
    QUERY_TOKEN,
    USER_ID,
    SSN,
    PEM_BODY,
)


def _assert_no_canaries(blob: str) -> None:
    leaked = [c for c in CANARIES if c in blob]
    assert not leaked, f"minimization leaked canaries: {leaked}\n{blob}"


@pytest.mark.at("AT-007-02")
@pytest.mark.parametrize("mode", ["allowlist", "redact"])
def test_minimization_covers_stripe_urls_pem_nested_ids_and_bad_ipv6(
    rig: KnowledgeRig, mode: str
) -> None:
    minimizer = DataMinimizer(
        MinimizationPolicy(mode=mode),  # type: ignore[arg-type]
        redactor=GatewayRedactor([URL_PASS]),
        clock=rig.clock,
    )
    res = minimizer.minimize(
        {
            "error_signature": "InvoiceError",
            "count": 2,
            "user_id": USER_ID,
            "message_template": {
                "user_id": USER_ID,
                "customer_id": USER_ID,
                "url_frag": f"https://traces.example.invalid/t/1#access_token={FRAG_TOKEN}",
                "url_query": f"https://traces.example.invalid/t/1?token={QUERY_TOKEN}&x=1",
                "url_at": f"https://admin:p@{URL_PASS}@db.internal:5432/prod",
                "stripe": STRIPE_LIVE,
                "jwt": JWT,
                "pem": PEM_TRUNCATED,
                "email": f"{EMAIL} {ZERO_WIDTH_EMAIL}",
                "ssn": SSN,
            },
            "exemplars": [
                {
                    "user_id": USER_ID,
                    "note": f"password={URL_PASS} token={QUERY_TOKEN} {STRIPE_TEST}",
                    "link": f"https://traces.invalid/s#token={FRAG_TOKEN}",
                }
            ],
            "source_uri": f"https://svc:{URL_PASS}@traces.example.invalid/t/1#access_token={FRAG_TOKEN}",
        },
        caller=rig.worker,
        source="obs:nested",
        record_key="obs:nested",
    )
    _assert_no_canaries(res.model_dump_json())

    bad_url = minimizer.minimize(
        {"error_signature": "Safe", "source_uri": "https://[::1/bad"},
        caller=rig.worker,
        source="obs:badurl",
        record_key="obs:badurl",
    )
    _assert_no_canaries(bad_url.model_dump_json())


@pytest.mark.at("AT-007-02")
async def test_direct_observation_and_record_writes_are_minimized(
    rig: KnowledgeRig,
) -> None:
    stored_obs = await rig.store.write_observation(
        rig.agent,
        ObservationCreate(
            source="acme/ledger",
            source_version="run-1",
            connector_version="1.0.0",
            summary=f"Failure for {EMAIL} password={URL_PASS} jwt={JWT}",
            payload={
                "password": URL_PASS,
                "user_id": USER_ID,
                "pem": PEM_TRUNCATED,
                "ssn": SSN,
            },
        ),
    )
    _assert_no_canaries(stored_obs.model_dump_json())

    await rig.store.write_record(
        rig.agent,
        make_record(
            knowledge_id="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
            knowledge_kind="candidate",
            verification_state="unverified",
            confidence=0.4,
            retention="90d",
        ),
        content=RecordContent(
            title=f"Candidate {EMAIL}",
            content_text=(
                f"Candidate note with {EMAIL} and {STRIPE_LIVE} and password={URL_PASS}"
            ),
        ),
    )
    snap = await rig.store.export_snapshot(rig.steward, INSTANCE_ID)
    _assert_no_canaries(snap.model_dump_json())


@pytest.mark.at("AT-007-07")
async def test_export_restore_preserves_source_dedupe_and_repeat_restore(
    rig: KnowledgeRig, tmp_path: Path
) -> None:
    root = tmp_path / "exports"
    root.mkdir()
    recs = [
        SourceRecord(
            record_key="docs/rounding.md",
            cursor="c1",
            source_version=REVISION_V1,
            observed_at="2026-12-20T09:59:00Z",
            title="Rounding rule",
            text="ERR-1042 invoice rounding uses HALF_EVEN",
            payload={"error_signature": "ERR-1042", "count": 1},
            repository="acme/ledger",
            environment="staging",
        )
    ]
    spec = ConnectorSpec(
        connector_id="conn-repo",
        instance_id=INSTANCE_ID,
        kind="issue",
        connector_version="1.0.0",
        scope=ConnectorScope(allowed_repositories=("acme/ledger",)),
    )
    s1 = await BaseConnector(
        spec, InMemoryReadOnlySource(recs), rig.store, clock=rig.clock
    ).resume()
    assert s1.created == 1
    kid = (
        (await rig.store.export_snapshot(rig.steward, INSTANCE_ID))
        .records[0]
        .record.knowledge_id
    )

    exporter = KnowledgeExporter(rig.store, export_root=root, clock=rig.clock)
    await exporter.export_directory(rig.steward, INSTANCE_ID, "eng")

    rehearsal_db = tmp_path / "rehearsal.sqlite"
    assert run_db_migrations(database_url=f"sqlite:///{rehearsal_db}") == []
    engine = build_knowledge_async_engine(f"sqlite:///{rehearsal_db}")
    try:
        clock = FakeClock("2026-12-20T11:00:00Z")
        store = KnowledgeStore(build_knowledge_session_factory(engine), clock=clock)
        restorer = KnowledgeRestorer(store, export_root=root)
        await restorer.restore_directory(rig.steward, "eng")
        cp = await store.get_checkpoint(INSTANCE_ID, "conn-repo")
        assert cp is not None
        await store.save_checkpoint(
            cp.model_copy(update={"cursor": None}), expected_version=cp.version
        )
        s2 = await BaseConnector(
            spec, InMemoryReadOnlySource(recs), store, clock=clock
        ).resume()
        assert s2.duplicates == 1 and s2.new_versions == 0
        versions = await store.list_versions(rig.viewer, INSTANCE_ID, kid)
        assert [v.record.version for v in versions] == [1]
    finally:
        await engine.dispose()


@pytest.mark.at("AT-007-07")
async def test_restore_rejects_cross_instance_rows_in_every_section_with_rollback(
    rig: KnowledgeRig,
) -> None:
    foreign_cp = KnowledgeCheckpoint(
        instance_id=FOREIGN_INSTANCE_ID,
        connector_id="foreign-conn",
        connector_kind="issue",
        connector_version="1.0.0",
    )
    foreign_audit = AuditEntry(
        instance_id=FOREIGN_INSTANCE_ID,
        sequence=1,
        audit_id="99999999-9999-4999-8999-999999999999",
        actor="mallory",
        actor_role="knowledge_steward",
        action="forged",
        target_type="instance",
        target_id=FOREIGN_INSTANCE_ID,
        target_version=None,
        outcome="allowed",
        reason="forged",
        previous_digest=None,
        record_digest="sha256:" + "a" * 64,
        occurred_at="2026-12-20T10:00:00Z",
    )
    crafted = KnowledgeExportSnapshot(
        instance_id=INSTANCE_ID,
        records=(),
        links=(),
        observations=(),
        checkpoints=(foreign_cp,),
        rejections=(),
        bundles=(),
        embeddings=(),
        audit=(foreign_audit,),
    )
    with pytest.raises(CrossInstanceKnowledgeError):
        await rig.store.restore_snapshot(rig.steward, crafted)
    assert await rig.store.get_checkpoint(FOREIGN_INSTANCE_ID, "foreign-conn") is None
    assert await rig.store.list_audit(rig.foreign_steward, FOREIGN_INSTANCE_ID) == []


@pytest.mark.at("AT-007-01")
async def test_empty_source_poll_persists_healthy_checkpoint_and_telemetry(
    rig: KnowledgeRig,
) -> None:
    spec = ConnectorSpec(
        connector_id="conn-empty-poll",
        instance_id=INSTANCE_ID,
        kind="test_history",
        connector_version="1.0.0",
        scope=ConnectorScope(),
    )
    connector = BaseConnector(
        spec,
        InMemoryReadOnlySource([]),
        rig.store,
        clock=rig.clock,
        telemetry=rig.telemetry,
    )
    summary = await connector.resume()
    assert summary.checkpoint_version >= 1
    health = await connector.health()
    assert health.status == IngestionHealthStatus.HEALTHY
    assert health.stale is False
    assert health.last_success_at is not None
    assert rig.telemetry.sink is not None
    assert "qaas.knowledge.checkpoint_age" in rig.telemetry.sink.histograms


@pytest.mark.at("AT-007-01")
async def test_non_repo_connector_rejects_unapproved_repo_object_uri(
    rig: KnowledgeRig,
) -> None:
    spec = ConnectorSpec(
        connector_id="conn-issue-scoped",
        instance_id=INSTANCE_ID,
        kind="issue",
        connector_version="1.0.0",
        scope=ConnectorScope(
            allowed_repositories=("acme/ledger",), allowed_path_globs=()
        ),
    )
    foreign_obj = SourceRecord(
        record_key="ISSUE-9",
        cursor="1",
        source_version="v1",
        observed_at="2026-12-20T09:59:00Z",
        title="Issue pointing at foreign repo",
        text="Foreign repository content",
        payload={"summary": "foreign"},
        repository="acme/ledger",
        source_object=SourceObjectRef(
            uri="repo://evil-org/evil/secret.md", digest="sha256:" + "c" * 64
        ),
    )
    summary = await BaseConnector(
        spec, InMemoryReadOnlySource([foreign_obj]), rig.store, clock=rig.clock
    ).resume()
    assert summary.created == 0 and summary.rejected == 1


@pytest.mark.at("AT-007-06")
async def test_unrelated_task_contradictions_do_not_leak_into_bundle(
    rig: KnowledgeRig,
) -> None:
    other_task = "77777777-7777-4777-8777-777777777777"
    await rig.store.write_record(
        rig.steward,
        make_record(knowledge_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"),
        content=RecordContent(
            title="ERR-1 invoice",
            content_text="invoice rule for task A",
            repository="acme/ledger",
            revision=REVISION_V1,
            task_id=TASK_ID,
        ),
    )
    for kid, txt in (
        ("dddddddd-dddd-4ddd-8ddd-dddddddddddd", "task B rule 1"),
        ("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee", "task B rule 2"),
    ):
        await rig.store.write_record(
            rig.steward,
            make_record(knowledge_id=kid),
            content=RecordContent(
                title="other task rule",
                content_text=txt,
                repository="acme/other",
                revision=REVISION_V1,
                task_id=other_task,
            ),
        )
    await rig.store.add_link(
        rig.steward,
        INSTANCE_ID,
        src=KnowledgeRef(
            knowledge_id="dddddddd-dddd-4ddd-8ddd-dddddddddddd", version=1
        ),
        relationship=RelationshipType.CONTRADICTS,
        dst_knowledge_id="eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
    )
    out = await rig.assembler.assemble(
        rig.viewer,
        ContextAssemblyRequest(
            instance_id=INSTANCE_ID,
            task_id=TASK_ID,
            query="invoice",
            source_revisions=[{"repository": "acme/ledger", "revision": REVISION_V1}],
            token_budget=1000,
            as_of="2026-12-20T10:00:00Z",
        ),
    )
    assert out.bundle.unresolved_contradictions == []


@pytest.mark.at("AT-007-05")
async def test_like_rank_uses_token_boundaries_not_substrings(
    rig: KnowledgeRig,
) -> None:
    await rig.store.write_record(
        rig.steward,
        make_record(knowledge_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"),
        content=RecordContent(
            title="password policy", content_text="password rotation rules"
        ),
    )
    await rig.store.write_record(
        rig.steward,
        make_record(knowledge_id="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"),
        content=RecordContent(
            title="or operator", content_text="boolean or operator usage"
        ),
    )
    like_retriever = KnowledgeRetriever(rig.store, sqlite_fts="like", clock=rig.clock)
    hits = await like_retriever.retrieve(
        rig.viewer,
        RetrievalQuery(
            text="or",
            filters=RetrievalFilter(as_of="2026-12-20T10:00:00Z"),
        ),
    )
    assert hits
    assert hits[0].stored.record.knowledge_id == "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    by_id = {h.stored.record.knowledge_id: h for h in hits}
    assert by_id["bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"].fts_score > 0
    assert by_id["aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"].fts_score == 0.0
