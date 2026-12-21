"""AT-010-01: independence and self-acceptance prevention."""

from __future__ import annotations

import pytest

from qaas.acceptance import AcceptanceService, AcceptanceState
from qaas.acceptance.service import AcceptanceError

from .helpers import make_proposal

pytestmark = pytest.mark.at("AT-010-01")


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
async def test_author_agent_cannot_approve(service: AcceptanceService) -> None:
    proposal = make_proposal()
    record = await service.evaluate(proposal)
    assert record.state == AcceptanceState.QUALIFIED
    with pytest.raises(AcceptanceError, match="authoring agents cannot award"):
        await service.record_review(
            record.record_id,
            "author-agent",
            "approved",
            "I approve my own work",
            {"author-agent"},
        )


@pytest.mark.asyncio
async def test_incomplete_proposal_cannot_progress(service: AcceptanceService) -> None:
    proposal = make_proposal(
        allowed_paths=[],
        evidence_ids=["00000000-0000-4000-8000-000000000000"],
    )
    record = await service.evaluate(proposal)
    assert record.state == AcceptanceState.REJECTED
    assert record.rejection_class is not None


@pytest.mark.asyncio
async def test_human_reviewer_can_accept(service: AcceptanceService) -> None:
    proposal = make_proposal()
    record = await service.evaluate(proposal)
    assert record.state == AcceptanceState.QUALIFIED
    accepted = await service.record_review(
        record.record_id,
        "human-reviewer-1",
        "approved",
        "LGTM",
        set(),
    )
    assert accepted.state == AcceptanceState.ACCEPTED
    assert accepted.decision_signatures


@pytest.mark.asyncio
async def test_author_identity_cannot_review_own_proposal(
    service: AcceptanceService,
) -> None:
    proposal = make_proposal()
    record = await service.evaluate(proposal)
    with pytest.raises(AcceptanceError, match="author cannot review"):
        await service.record_review(
            record.record_id,
            "human-reviewer-1",
            "approved",
            "self-approval",
            {"human-reviewer-1"},
        )
