"""AT-010-05: review semantics, states, signatures, rejection labels."""

from __future__ import annotations

import pytest

from qaas.acceptance import (
    AcceptanceService,
    AcceptanceState,
    RejectionClass,
    ReviewCapacity,
)
from qaas.acceptance.service import AcceptanceError

from .helpers import make_proposal

pytestmark = pytest.mark.at("AT-010-05")


@pytest.fixture
def service(
    acceptance_profile,
    reviewer_registry,
    evidence_store,
    passing_test_backend,
    signature_service,
):
    return AcceptanceService(
        profile=acceptance_profile,
        reviewer_registry=reviewer_registry,
        evidence_store=evidence_store,
        test_backend=passing_test_backend,
        signature_service=signature_service,
    )


@pytest.mark.asyncio
async def test_states_remain_distinct(service: AcceptanceService) -> None:
    proposal = make_proposal()
    record = await service.evaluate(proposal)
    assert record.state == AcceptanceState.QUALIFIED
    accepted = await service.record_review(
        record.record_id, "human-reviewer-1", "approved", "LGTM", set()
    )
    assert accepted.state == AcceptanceState.ACCEPTED
    promoted = await service.promote(accepted.record_id, "human-reviewer-2", set())
    assert promoted.state == AcceptanceState.PROMOTED


@pytest.mark.asyncio
async def test_rejection_records_reason_and_label(service: AcceptanceService) -> None:
    proposal = make_proposal()
    record = await service.evaluate(proposal)
    rejected = await service.reject(
        record.record_id,
        "human-reviewer-1",
        "too large and duplicated",
        RejectionClass.MAINTENANCE,
        set(),
    )
    assert rejected.state == AcceptanceState.REJECTED
    assert rejected.rejection_class == RejectionClass.MAINTENANCE
    assert rejected.decision_signatures


@pytest.mark.asyncio
async def test_decision_signature_verifies(service: AcceptanceService) -> None:
    proposal = make_proposal()
    record = await service.evaluate(proposal)
    accepted = await service.record_review(
        record.record_id, "human-reviewer-1", "approved", "LGTM", set()
    )
    assert accepted.decision_signatures
    reviewer = service.registry.get("human-reviewer-1")
    assert reviewer is not None
    verified = service.signer.verify(
        proposal_id=accepted.proposal_id,
        decision="approved",
        reason="LGTM",
        reviewer=reviewer,
        patch_digest=service._patch_digest(proposal),
        context_bundle_sha256=proposal.context_bundle_sha256,
        profile_id=service.profile.profile_id,
        profile_version=service.profile.version,
        decided_at=accepted.reviewer_decisions[0].decided_at,
        signature=accepted.decision_signatures[-1],
    )
    assert verified is True


@pytest.mark.asyncio
async def test_review_view_shows_raw_evidence(service: AcceptanceService) -> None:
    proposal = make_proposal()
    record = await service.evaluate(proposal)
    view = service.build_review_view(record.record_id)
    assert view.status == AcceptanceState.QUALIFIED
    assert view.gate_results
    assert any(g.gate_id.value == "provenance" for g in view.gate_results)
    assert view.missing_gates == []


@pytest.mark.asyncio
async def test_capacity_unavailable_blocks_decisions(
    acceptance_profile,
    reviewer_registry,
    evidence_store,
    passing_test_backend,
    signature_service,
) -> None:
    service = AcceptanceService(
        profile=acceptance_profile,
        reviewer_registry=reviewer_registry,
        evidence_store=evidence_store,
        test_backend=passing_test_backend,
        signature_service=signature_service,
    )
    proposal = make_proposal()
    record = await service.evaluate(proposal)
    reviewer_registry.set_capacity(ReviewCapacity.UNAVAILABLE)
    with pytest.raises(AcceptanceError, match="capacity unavailable"):
        await service.record_review(
            record.record_id, "human-reviewer-1", "approved", "LGTM", set()
        )


@pytest.mark.asyncio
async def test_all_decision_signatures_retained(service: AcceptanceService) -> None:
    proposal = make_proposal()
    record = await service.evaluate(proposal)
    accepted = await service.record_review(
        record.record_id, "human-reviewer-1", "approved", "LGTM", set()
    )
    assert len(accepted.decision_signatures) == 1
    promoted = await service.promote(accepted.record_id, "human-reviewer-2", set())
    assert len(promoted.decision_signatures) == 2
    assert promoted.decision_signatures[0] != promoted.decision_signatures[1]
