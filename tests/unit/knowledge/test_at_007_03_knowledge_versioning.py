"""AT-007-03: Knowledge versioning, steward promotion, and historical explainability."""

from __future__ import annotations

import pytest
from sqlalchemy.exc import IntegrityError

from qaas.contracts.models import SourceRevision
from qaas.knowledge.context import ContextAssemblyRequest, compute_context_bundle_sha256
from qaas.knowledge.errors import KnowledgeAuthorizationError
from qaas.knowledge.models import KnowledgeKind, VerificationState
from qaas.knowledge.retrieval import RetrievalFilter, RetrievalQuery
from qaas.knowledge.store import RecordContent

from .conftest import (
    INSTANCE_ID,
    REVISION_V1,
    TASK_ID,
    KnowledgeRig,
    make_record,
)

JOURNEY_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
ORACLE_ID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
CANDIDATE_ID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"


@pytest.mark.at("AT-007-03")
async def test_client_owner_correction_supersedes_old_rule_and_preserves_audit(
    rig: KnowledgeRig,
) -> None:
    journey_v1 = make_record(
        knowledge_id=JOURNEY_ID,
        owner="client.owner@example.invalid",
        evidence_ref="88888888-8888-4888-8888-888888888888",
    )
    oracle_v1 = make_record(
        knowledge_id=ORACLE_ID,
        owner="client.owner@example.invalid",
        links=[{"relationship": "supports", "knowledge_id": JOURNEY_ID}],
    )
    await rig.store.write_record(
        rig.client_owner,
        journey_v1,
        content=RecordContent(
            title="Checkout journey rounding",
            content_text="Checkout journey rounds each line item using HALF_UP.",
        ),
    )
    await rig.store.write_record(
        rig.client_owner,
        oracle_v1,
        content=RecordContent(
            title="Checkout total oracle",
            content_text="Expected checkout total uses HALF_UP rounding.",
        ),
    )

    old_bundle = await rig.assembler.assemble(
        rig.viewer,
        ContextAssemblyRequest(
            instance_id=INSTANCE_ID,
            task_id=TASK_ID,
            query="checkout rounding",
            source_revisions=[
                SourceRevision(
                    repository="synthetic-org/ledger-service", revision=REVISION_V1
                )
            ],
            token_budget=2000,
            as_of="2026-12-20T10:00:00Z",
        ),
    )
    old_refs = {
        f"{r.knowledge_id}@{r.version}" for r in old_bundle.bundle.knowledge_records
    }
    assert old_refs == {f"{JOURNEY_ID}@1", f"{ORACLE_ID}@1"}

    agent_curated = make_record(
        knowledge_id=CANDIDATE_ID,
        knowledge_kind="curated",
        verification_state="verified",
        confidence=0.9,
    )
    with pytest.raises(KnowledgeAuthorizationError):
        await rig.store.write_record(
            rig.agent,
            agent_curated,
            content=RecordContent(content_text="agent self-promotion attempt"),
        )

    candidate = make_record(
        knowledge_id=CANDIDATE_ID,
        knowledge_kind="candidate",
        verification_state="unverified",
        confidence=0.4,
        retention="90d",
    )
    cand_result = await rig.store.write_record(
        rig.agent,
        candidate,
        content=RecordContent(
            title="Observed rounding discrepancy",
            content_text="Observed HALF_EVEN rounding in synthetic ledger run.",
        ),
    )
    assert cand_result.action == "create_candidate"

    promoted = candidate.model_copy(
        update={
            "version": 2,
            "knowledge_kind": "curated",
            "verification_state": "verified",
            "confidence": 0.9,
        }
    )
    promo_result = await rig.store.write_record(
        rig.steward,
        promoted,
        content=RecordContent(
            title="Observed rounding discrepancy",
            content_text="Verified HALF_EVEN discrepancy in synthetic ledger run.",
        ),
    )
    assert promo_result.action == "promote"
    assert promo_result.superseded_previous is True

    journey_v2 = journey_v1.model_copy(
        update={"version": 2, "confidence": 0.98, "observed_at": "2026-12-20T10:05:00Z"}
    )
    correction = await rig.store.write_record(
        rig.client_owner,
        journey_v2,
        content=RecordContent(
            title="Checkout journey rounding",
            content_text=(
                "Corrected: checkout journey rounds each line item using HALF_EVEN."
            ),
        ),
    )
    assert correction.action == "correct"
    assert correction.superseded_previous is True
    assert correction.stored.ref == f"{JOURNEY_ID}@2"

    oracle_v2 = oracle_v1.model_copy(update={"version": 2})
    await rig.store.write_record(
        rig.client_owner,
        oracle_v2,
        content=RecordContent(
            title="Checkout total oracle",
            content_text="Corrected: expected checkout total uses HALF_EVEN rounding.",
        ),
    )

    current_hits = await rig.retriever.retrieve(
        rig.viewer,
        RetrievalQuery(
            text="checkout rounding",
            filters=RetrievalFilter(
                repository="synthetic-org/ledger-service",
                source_revision=REVISION_V1,
                as_of="2026-12-20T10:06:00Z",
            ),
        ),
    )
    current_refs = {h.stored.ref for h in current_hits}
    assert f"{JOURNEY_ID}@2" in current_refs
    assert f"{ORACLE_ID}@2" in current_refs
    assert f"{JOURNEY_ID}@1" not in current_refs
    assert f"{ORACLE_ID}@1" not in current_refs
    journey_hit = next(h for h in current_hits if h.stored.ref == f"{JOURNEY_ID}@2")
    assert "HALF_EVEN" in journey_hit.stored.content.content_text
    assert journey_hit.trust_label == "trusted"

    old_entries = {
        e.ref: e
        for e in await rig.store.list_versions(rig.steward, INSTANCE_ID, JOURNEY_ID)
    }
    assert old_entries[f"{JOURNEY_ID}@1"].record.verification_state == "superseded"
    assert old_entries[f"{JOURNEY_ID}@1"].is_current is False
    assert old_entries[f"{JOURNEY_ID}@2"].is_current is True

    reloaded_old = await rig.store.get_context_bundle(
        rig.viewer, INSTANCE_ID, old_bundle.bundle.context_id
    )
    assert reloaded_old is not None
    assert reloaded_old.bundle == old_bundle.bundle
    assert (
        compute_context_bundle_sha256(reloaded_old.bundle)
        == old_bundle.bundle.bundle_sha256
    )

    explanation = await rig.assembler.explain_historical_bundle(
        rig.viewer, INSTANCE_ID, old_bundle.bundle.context_id
    )
    by_ref = {e.ref: e for e in explanation.entries}
    assert (
        by_ref[f"{JOURNEY_ID}@1"].verification_state_at_assembly
        == VerificationState.VERIFIED
    )
    assert (
        by_ref[f"{JOURNEY_ID}@1"].current_verification_state
        == VerificationState.SUPERSEDED
    )
    assert by_ref[f"{JOURNEY_ID}@1"].superseded_by == f"{JOURNEY_ID}@2"
    assert "HALF_UP" in by_ref[f"{JOURNEY_ID}@1"].content_text
    assert by_ref[f"{ORACLE_ID}@1"].superseded_by == f"{ORACLE_ID}@2"

    new_bundle = await rig.assembler.assemble(
        rig.viewer,
        ContextAssemblyRequest(
            instance_id=INSTANCE_ID,
            task_id=TASK_ID,
            query="checkout rounding",
            source_revisions=[
                SourceRevision(
                    repository="synthetic-org/ledger-service", revision=REVISION_V1
                )
            ],
            token_budget=2000,
            as_of="2026-12-20T10:06:00Z",
        ),
    )
    new_refs = {
        f"{r.knowledge_id}@{r.version}" for r in new_bundle.bundle.knowledge_records
    }
    assert new_refs == {f"{JOURNEY_ID}@2", f"{ORACLE_ID}@2", f"{CANDIDATE_ID}@2"}
    assert f"{CANDIDATE_ID}@1" not in new_refs
    assert new_bundle.bundle.bundle_sha256 != old_bundle.bundle.bundle_sha256


@pytest.mark.at("AT-007-03")
async def test_candidate_cannot_be_verified_without_promotion(
    rig: KnowledgeRig,
) -> None:
    with pytest.raises(
        ValueError, match="candidate KnowledgeRecord cannot be verified"
    ):
        make_record(
            knowledge_kind=KnowledgeKind.CANDIDATE.value,
            verification_state=VerificationState.VERIFIED.value,
        )

    await rig.store.write_record(
        rig.client_owner,
        make_record(knowledge_id=JOURNEY_ID),
        content=RecordContent(content_text="verified v1"),
    )
    async with rig.session_factory() as session, session.begin():
        from qaas.knowledge.models import KnowledgeRecordRow

        row = await session.get(KnowledgeRecordRow, (INSTANCE_ID, JOURNEY_ID, 1))
        assert row is not None
        row.knowledge_kind = KnowledgeKind.CANDIDATE.value
        with pytest.raises(IntegrityError):
            await session.flush()


@pytest.mark.at("AT-007-03")
async def test_cross_instance_records_are_invisible(rig: KnowledgeRig) -> None:
    await rig.store.write_record(
        rig.client_owner,
        make_record(knowledge_id=JOURNEY_ID),
        content=RecordContent(content_text="instance A private rule"),
    )
    foreign_view = await rig.store.get_record(
        rig.foreign_steward, rig.foreign_steward.instance_id, JOURNEY_ID
    )
    assert foreign_view is None
    hits = await rig.retriever.retrieve(
        rig.foreign_steward,
        RetrievalQuery(
            text="private rule",
            filters=RetrievalFilter(as_of="2026-12-20T10:00:00Z"),
        ),
    )
    assert hits == []
