"""R2 red regression tests: versioning, metadata filters, and stewardship RBAC."""

from __future__ import annotations

import asyncio
from itertools import pairwise

import pytest

from qaas.contracts.common import DataClassification
from qaas.contracts.models import SourceRevision
from qaas.knowledge.context import ContextAssemblyRequest
from qaas.knowledge.errors import KnowledgeAuthorizationError
from qaas.knowledge.models import (
    InstructionTrust,
    KnowledgeKind,
    KnowledgeRecordRow,
    RelationshipType,
    VerificationState,
)
from qaas.knowledge.retrieval import RetrievalFilter, RetrievalQuery
from qaas.knowledge.store import (
    KnowledgeRef,
    ObservationCreate,
    RecordContent,
)

from .conftest import (
    INSTANCE_ID,
    REVISION_V1,
    REVISION_V2,
    TASK_ID,
    KnowledgeRig,
    make_record,
)

RULE = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
RULE_B = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
CAND = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
SECRET = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
REV_C = "2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e"


@pytest.mark.at("AT-007-03")
async def test_steward_promotion_supersedes_all_prior_versions(
    rig: KnowledgeRig,
) -> None:
    v1 = make_record(knowledge_id=RULE)
    await rig.store.write_record(
        rig.steward, v1, content=RecordContent(title="rule", content_text="HALF_UP v1")
    )
    old_bundle = await rig.assembler.assemble(
        rig.viewer,
        ContextAssemblyRequest(
            instance_id=INSTANCE_ID,
            task_id=TASK_ID,
            query="HALF_UP",
            source_revisions=[
                SourceRevision(
                    repository="synthetic-org/ledger-service", revision=REVISION_V1
                )
            ],
            token_budget=500,
            as_of="2026-12-20T10:00:00Z",
        ),
    )
    cand_v2 = v1.model_copy(
        update={
            "version": 2,
            "knowledge_kind": "candidate",
            "verification_state": "unverified",
            "confidence": 0.4,
        }
    )
    res2 = await rig.store.write_record(
        rig.worker,
        cand_v2,
        content=RecordContent(title="rule", content_text="maybe HALF_EVEN v2"),
    )
    assert res2.action == "propose_candidate_revision"
    assert res2.superseded_previous is False
    still_v1 = await rig.store.get_record(rig.steward, INSTANCE_ID, RULE, 1)
    assert still_v1 is not None and still_v1.record.verification_state == "verified"

    promo_v3 = cand_v2.model_copy(
        update={
            "version": 3,
            "knowledge_kind": "curated",
            "verification_state": "verified",
            "confidence": 0.9,
        }
    )
    res3 = await rig.store.write_record(
        rig.steward,
        promo_v3,
        content=RecordContent(title="rule", content_text="HALF_EVEN v3"),
    )
    assert res3.action == "promote"

    versions = await rig.store.list_versions(rig.steward, INSTANCE_ID, RULE)
    assert [(v.record.version, v.record.verification_state) for v in versions] == [
        (1, "superseded"),
        (2, "superseded"),
        (3, "verified"),
    ]
    assert [v.is_current for v in versions] == [False, False, True]

    hits = await rig.retriever.retrieve(
        rig.viewer,
        RetrievalQuery(
            text="HALF",
            filters=RetrievalFilter(as_of="2026-12-20T10:05:00Z"),
        ),
    )
    assert [(h.stored.ref, h.trust_label) for h in hits] == [(f"{RULE}@3", "trusted")]

    bundle = await rig.assembler.assemble(
        rig.viewer,
        ContextAssemblyRequest(
            instance_id=INSTANCE_ID,
            task_id=TASK_ID,
            query="HALF",
            source_revisions=[
                SourceRevision(
                    repository="synthetic-org/ledger-service", revision=REVISION_V1
                )
            ],
            token_budget=1000,
            as_of="2026-12-20T10:05:00Z",
        ),
    )
    assert [(e.ref, e.trust_label) for e in bundle.entries] == [
        (f"{RULE}@3", "trusted")
    ]

    hist = await rig.assembler.explain_historical_bundle(
        rig.viewer, INSTANCE_ID, old_bundle.bundle.context_id
    )
    assert hist.entries[0].ref == f"{RULE}@1"
    assert hist.entries[0].current_verification_state == "superseded"
    assert hist.entries[0].superseded_by == f"{RULE}@3"
    assert hist.entries[0].content_text == "HALF_UP v1"


@pytest.mark.at("AT-007-05")
async def test_pinned_refs_enforce_classification_repo_revision_env_and_validity(
    rig: KnowledgeRig,
) -> None:
    await rig.store.write_record(
        rig.steward,
        make_record(
            knowledge_id=SECRET,
            classification=DataClassification.RESTRICTED,
            source_version=REVISION_V2,
        ),
        content=RecordContent(
            title="restricted oracle",
            content_text="RESTRICTED-PRODUCTION-SECRET-ORACLE",
            repository="other-org/private-repo",
            revision=REVISION_V2,
            environment="production",
            instruction_trust=InstructionTrust.STEWARD_AUTHORED,
        ),
    )
    confidential_id = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
    await rig.store.write_record(
        rig.steward,
        make_record(
            knowledge_id=confidential_id,
            classification=DataClassification.CONFIDENTIAL,
        ),
        content=RecordContent(
            title="confidential oracle",
            content_text="CONFIDENTIAL-ORACLE-BODY",
            repository="synthetic-org/ledger-service",
            revision=REVISION_V1,
            environment="staging",
        ),
    )
    await rig.store.write_record(
        rig.steward,
        make_record(knowledge_id=RULE),
        content=RecordContent(
            title="public synthetic oracle",
            content_text="synthetic oracle for ledger",
            repository="synthetic-org/ledger-service",
            revision=REVISION_V1,
            environment="staging",
        ),
    )
    out = await rig.assembler.assemble(
        rig.viewer,
        ContextAssemblyRequest(
            instance_id=INSTANCE_ID,
            task_id=TASK_ID,
            query="oracle",
            source_revisions=[
                SourceRevision(
                    repository="synthetic-org/ledger-service", revision=REVISION_V1
                )
            ],
            environment="staging",
            max_classification=DataClassification.SYNTHETIC,
            token_budget=1000,
            pinned_refs=(f"{SECRET}@1", f"{confidential_id}@1"),
            as_of="2026-12-20T10:00:00Z",
        ),
    )
    assert [e.ref for e in out.entries] == [f"{RULE}@1"]
    assert out.trusted_instructions == ()
    assert "RESTRICTED-PRODUCTION-SECRET-ORACLE" not in out.bundle.model_dump_json()
    assert "CONFIDENTIAL-ORACLE-BODY" not in out.bundle.model_dump_json()
    omitted_scopes = {
        o.scope
        for o in out.bundle.omitted_context
        if o.reason.startswith("pinned_record_filtered:")
    }
    assert omitted_scopes == {
        f"knowledge:{SECRET}@1",
        f"knowledge:{confidential_id}@1",
    }


@pytest.mark.at("AT-007-05")
async def test_multi_revision_context_preserves_repo_and_revision_filters(
    rig: KnowledgeRig,
) -> None:
    for kid, repo, rev in (
        (RULE, "acme/ledger", REVISION_V1),
        (RULE_B, "acme/secrets", REVISION_V1),
        (CAND, "acme/ledger", REVISION_V2),
    ):
        actor = rig.steward
        await rig.store.write_record(
            actor,
            make_record(knowledge_id=kid, source=repo, source_version=rev),
            content=RecordContent(
                title="ERR-1042 invoice",
                content_text="ERR-1042 invoice rounding",
                repository=repo,
                revision=rev,
                environment="staging",
                task_id=TASK_ID,
            ),
        )
    bundle = await rig.assembler.assemble(
        rig.viewer,
        ContextAssemblyRequest(
            instance_id=INSTANCE_ID,
            task_id=TASK_ID,
            query="ERR-1042 invoice",
            source_revisions=[
                SourceRevision(repository="acme/ledger", revision=REVISION_V1),
                SourceRevision(repository="acme/payments", revision=REV_C),
            ],
            environment="staging",
            token_budget=2000,
            as_of="2026-12-20T10:00:00Z",
        ),
    )
    assert {e.knowledge_id for e in bundle.entries} == {RULE}


@pytest.mark.at("AT-007-05")
@pytest.mark.parametrize(
    "wildcard_repo", ["acme/%", "acme/ledg_r", "%/ledger", "acme/ledger%"]
)
async def test_repository_like_wildcards_cannot_bypass_scope(
    rig: KnowledgeRig, wildcard_repo: str
) -> None:
    await rig.store.write_record(
        rig.steward,
        make_record(knowledge_id=RULE, source="acme/ledger"),
        content=RecordContent(
            title="ERR-1042",
            content_text="ERR-1042 invoice",
            repository="acme/ledger",
            source_object_uri="repo://acme/ledger/docs/a.md",
            source_object_digest="sha256:" + "a" * 64,
        ),
    )
    hits = await rig.retriever.retrieve(
        rig.viewer,
        RetrievalQuery(
            text="ERR-1042",
            filters=RetrievalFilter(
                repository=wildcard_repo, as_of="2026-12-20T10:00:00Z"
            ),
        ),
    )
    assert hits == []


@pytest.mark.at("AT-007-04")
async def test_agent_contradictions_never_mutate_or_downgrade_verified_rules(
    rig: KnowledgeRig,
) -> None:
    await rig.store.write_record(
        rig.steward,
        make_record(knowledge_id=RULE),
        content=RecordContent(
            title="verified A",
            content_text="verified A",
            repository="synthetic-org/ledger-service",
            revision=REVISION_V1,
        ),
    )
    await rig.store.write_record(
        rig.steward,
        make_record(knowledge_id=RULE_B),
        content=RecordContent(title="verified B", content_text="verified B"),
    )
    with pytest.raises(KnowledgeAuthorizationError):
        await rig.store.add_link(
            rig.agent,
            INSTANCE_ID,
            src=KnowledgeRef(knowledge_id=RULE, version=1),
            relationship=RelationshipType.CONTRADICTS,
            dst_knowledge_id=RULE_B,
        )
    after_a = await rig.store.get_record(rig.steward, INSTANCE_ID, RULE, 1)
    after_b = await rig.store.get_record(rig.steward, INSTANCE_ID, RULE_B, 1)
    assert after_a is not None and after_a.record.verification_state == "verified"
    assert after_b is not None and after_b.record.verification_state == "verified"
    async with rig.session_factory() as session:
        row = await session.get(KnowledgeRecordRow, (INSTANCE_ID, RULE, 1))
        assert row is not None
        assert (
            row.document["verification_state"] == row.verification_state == "verified"
        )

    await rig.store.write_record(
        rig.agent,
        make_record(
            knowledge_id=CAND,
            knowledge_kind=KnowledgeKind.CANDIDATE.value,
            verification_state=VerificationState.UNVERIFIED.value,
            confidence=0.4,
            retention="90d",
            links=[{"relationship": "contradicts", "knowledge_id": RULE}],
        ),
        content=RecordContent(content_text="candidate claims A is wrong"),
    )
    out = await rig.assembler.assemble(
        rig.viewer,
        ContextAssemblyRequest(
            instance_id=INSTANCE_ID,
            task_id=TASK_ID,
            query="verified",
            source_revisions=[
                SourceRevision(
                    repository="synthetic-org/ledger-service", revision=REVISION_V1
                )
            ],
            token_budget=1000,
            as_of="2026-12-20T10:00:00Z",
        ),
    )
    assert f"{RULE}@1" in {e.ref for e in out.entries if e.trust_label == "trusted"}


@pytest.mark.at("AT-007-04")
async def test_rbac_before_replay_and_consistent_403_on_all_writes(
    rig: KnowledgeRig,
) -> None:
    steward_rec = make_record(knowledge_id=RULE)
    steward_content = RecordContent(content_text="verified steward content")
    await rig.store.write_record(rig.steward, steward_rec, content=steward_content)
    with pytest.raises(KnowledgeAuthorizationError) as replay_exc:
        await rig.store.write_record(rig.agent, steward_rec, content=steward_content)
    assert replay_exc.value.status_code == 403

    with pytest.raises(KnowledgeAuthorizationError) as obs_exc:
        await rig.store.write_observation(
            rig.viewer,
            ObservationCreate(
                source="acme/ledger",
                source_version="v1",
                connector_version="1.0.0",
                summary="viewer write",
            ),
        )
    assert obs_exc.value.status_code == 403

    with pytest.raises(KnowledgeAuthorizationError) as link_exc:
        await rig.store.add_link(
            rig.viewer,
            INSTANCE_ID,
            src=KnowledgeRef(knowledge_id=RULE, version=1),
            relationship=RelationshipType.SUPPORTS,
            dst_knowledge_id=RULE,
        )
    assert link_exc.value.status_code == 403

    assert rig.telemetry.sink is not None
    assert rig.telemetry.sink.total("qaas.knowledge.authorization_denials") >= 3.0


@pytest.mark.at("AT-007-04")
async def test_document_json_synced_on_dispute_resolve_and_supersede(
    rig: KnowledgeRig,
) -> None:
    await rig.store.write_record(
        rig.steward,
        make_record(knowledge_id=RULE),
        content=RecordContent(content_text="A"),
    )
    await rig.store.write_record(
        rig.steward,
        make_record(knowledge_id=RULE_B),
        content=RecordContent(content_text="B"),
    )
    await rig.store.add_link(
        rig.steward,
        INSTANCE_ID,
        src=KnowledgeRef(knowledge_id=RULE, version=1),
        relationship=RelationshipType.CONTRADICTS,
        dst_knowledge_id=RULE_B,
    )
    await rig.store.resolve_contradiction(
        rig.steward,
        INSTANCE_ID,
        src=KnowledgeRef(knowledge_id=RULE, version=1),
        dst_knowledge_id=RULE_B,
        note="steward reviewed",
    )
    await rig.store.write_record(
        rig.steward,
        make_record(
            knowledge_id=CAND,
            supersedes={"knowledge_id": RULE_B, "version": 1},
        ),
        content=RecordContent(content_text="C supersedes B"),
    )
    snap = await rig.store.export_snapshot(rig.steward, INSTANCE_ID)
    async with rig.session_factory() as session:
        for stored in snap.records:
            row = await session.get(
                KnowledgeRecordRow,
                (INSTANCE_ID, stored.record.knowledge_id, stored.record.version),
            )
            assert row is not None
            assert row.document["verification_state"] == row.verification_state
            assert (
                row.document["verification_state"] == stored.record.verification_state
            )
    await rig.store.restore_snapshot(rig.steward, snap)
    await rig.store.restore_snapshot(rig.steward, snap)


@pytest.mark.at("AT-007-04")
async def test_concurrent_audit_chain_serialization(rig: KnowledgeRig) -> None:
    ids = [f"00000000-0000-4000-8000-{idx:012d}" for idx in range(1, 9)]
    await asyncio.gather(
        *(
            rig.store.write_record(
                rig.steward,
                make_record(knowledge_id=kid),
                content=RecordContent(content_text=f"rule {kid}"),
            )
            for kid in ids
        )
    )
    audit = await rig.store.list_audit(rig.steward, INSTANCE_ID)
    assert [e.sequence for e in audit] == list(range(1, len(ids) + 1))
    for prev, curr in pairwise(audit):
        assert curr.previous_digest == prev.record_digest
