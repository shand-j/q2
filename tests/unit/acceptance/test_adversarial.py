"""Adversarial tests for PRD-010 acceptance and publication."""

from __future__ import annotations

import pytest

from qaas.acceptance import (
    AcceptanceService,
    AcceptanceState,
    GateKind,
    GateStatus,
    InMemoryEvidenceStore,
    PublicationService,
    PublicationTarget,
    ReviewCapacity,
    ReviewerIdentity,
    ReviewerRegistry,
    SyntheticPublicationBackend,
)
from qaas.acceptance.publication import IdempotencyConflict, PublicationError
from qaas.acceptance.service import AcceptanceError

from .helpers import make_proposal


@pytest.fixture
def adversarial_registry() -> ReviewerRegistry:
    registry = ReviewerRegistry()
    registry.register(
        ReviewerIdentity(
            reviewer_id="44444444-4444-4444-8444-444444444444",
            identity="reviewer-a",
            identity_kind="human",
            scopes=["review", "approve"],
        )
    )
    registry.register(
        ReviewerIdentity(
            reviewer_id="55555555-5555-4555-8555-555555555555",
            identity="reviewer-b",
            identity_kind="human",
            scopes=["review", "approve"],
        )
    )
    registry.register(
        ReviewerIdentity(
            reviewer_id="66666666-6666-4666-8666-666666666666",
            identity="agent-voter",
            identity_kind="similarity_check",
            scopes=["review", "approve"],
            is_similar_to_author=True,
        )
    )
    return registry


@pytest.fixture
def adversarial_service(
    acceptance_profile,
    adversarial_registry,
    evidence_store,
    passing_test_backend,
    signature_service,
):
    return AcceptanceService(
        profile=acceptance_profile,
        reviewer_registry=adversarial_registry,
        evidence_store=evidence_store,
        test_backend=passing_test_backend,
        signature_service=signature_service,
    )


@pytest.mark.asyncio
async def test_similar_agent_voting_not_independence(
    adversarial_service: AcceptanceService,
) -> None:
    proposal = make_proposal()
    record = await adversarial_service.evaluate(proposal)
    with pytest.raises(AcceptanceError, match="similar-agent identities"):
        await adversarial_service.record_review(
            record.record_id, "agent-voter", "approved", "I vote yes", set()
        )


@pytest.mark.asyncio
async def test_self_approval_by_human_identity_denied(
    adversarial_service: AcceptanceService,
) -> None:
    proposal = make_proposal()
    record = await adversarial_service.evaluate(proposal)
    with pytest.raises(AcceptanceError, match="author cannot review"):
        await adversarial_service.record_review(
            record.record_id,
            "reviewer-a",
            "approved",
            "self-approval",
            {"reviewer-a"},
        )


@pytest.mark.asyncio
async def test_single_approver_cannot_self_promote(
    acceptance_profile,
    adversarial_registry,
    evidence_store,
    passing_test_backend,
    signature_service,
) -> None:
    service = AcceptanceService(
        profile=acceptance_profile,
        reviewer_registry=adversarial_registry,
        evidence_store=evidence_store,
        test_backend=passing_test_backend,
        signature_service=signature_service,
    )
    proposal = make_proposal()
    record = await service.evaluate(proposal)
    accepted = await service.record_review(
        record.record_id, "reviewer-a", "approved", "LGTM", set()
    )
    with pytest.raises(AcceptanceError, match="second independent approver"):
        await service.promote(accepted.record_id, "reviewer-a", set())


@pytest.mark.asyncio
async def test_stale_evidence_rejects(
    acceptance_profile, adversarial_registry, passing_test_backend, signature_service
) -> None:
    store = InMemoryEvidenceStore(
        payloads={"44444444-4444-4444-8444-444444444444": {"passed": True}},
        trusted=set(),
    )
    service = AcceptanceService(
        profile=acceptance_profile,
        reviewer_registry=adversarial_registry,
        evidence_store=store,
        test_backend=passing_test_backend,
        signature_service=signature_service,
    )
    proposal = make_proposal()
    record = await service.evaluate(proposal)
    evidence = next(
        r for r in record.gate_results if r.gate_id == GateKind.EVIDENCE_COMPLETENESS
    )
    assert evidence.status == GateStatus.STALE
    assert record.state == AcceptanceState.REJECTED


@pytest.mark.asyncio
async def test_tampered_signature_fails_verification(
    acceptance_profile,
    adversarial_registry,
    evidence_store,
    passing_test_backend,
    signature_service,
) -> None:
    service = AcceptanceService(
        profile=acceptance_profile,
        reviewer_registry=adversarial_registry,
        evidence_store=evidence_store,
        test_backend=passing_test_backend,
        signature_service=signature_service,
    )
    proposal = make_proposal()
    record = await service.evaluate(proposal)
    accepted = await service.record_review(
        record.record_id, "reviewer-a", "approved", "LGTM", set()
    )
    reviewer = service.registry.get("reviewer-a")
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
        signature=accepted.decision_signatures[-1] + "x",
    )
    assert verified is False


@pytest.mark.asyncio
async def test_publication_idempotency_key_collision(
    acceptance_profile,
    adversarial_registry,
    evidence_store,
    passing_test_backend,
    signature_service,
) -> None:
    service = AcceptanceService(
        profile=acceptance_profile,
        reviewer_registry=adversarial_registry,
        evidence_store=evidence_store,
        test_backend=passing_test_backend,
        signature_service=signature_service,
    )
    proposal = make_proposal()
    record = await service.evaluate(proposal)
    accepted = await service.record_review(
        record.record_id, "reviewer-a", "approved", "LGTM", set()
    )
    backend = SyntheticPublicationBackend()
    pub = PublicationService(backend)
    await pub.publish(
        accepted, PublicationTarget.PULL_REQUEST, "rev-abc", ["tests/test_foo.py"]
    )

    # Pre-seed backend with same handle for a different proposal to simulate collision.
    key = PublicationService.idempotency_key(
        accepted.proposal_id, PublicationTarget.PULL_REQUEST, "rev-abc"
    )
    backend._artifacts[key] = {
        "proposal_id": "99999999-9999-4999-8999-999999999999",
        "target": PublicationTarget.PULL_REQUEST.value,
        "revision": "rev-abc",
        "allowed_paths": ["tests/test_foo.py"],
    }
    with pytest.raises(IdempotencyConflict):
        await pub.publish(
            accepted, PublicationTarget.PULL_REQUEST, "rev-abc", ["tests/test_foo.py"]
        )


@pytest.mark.asyncio
async def test_revalidation_required_after_update(
    acceptance_profile,
    adversarial_registry,
    evidence_store,
    passing_test_backend,
    signature_service,
) -> None:
    service = AcceptanceService(
        profile=acceptance_profile,
        reviewer_registry=adversarial_registry,
        evidence_store=evidence_store,
        test_backend=passing_test_backend,
        signature_service=signature_service,
    )
    proposal = make_proposal()
    record = await service.evaluate(proposal)
    accepted = await service.record_review(
        record.record_id, "reviewer-a", "approved", "LGTM", set()
    )
    pub = PublicationService(SyntheticPublicationBackend())
    await pub.publish(
        accepted, PublicationTarget.PULL_REQUEST, "rev-abc", ["tests/test_foo.py"]
    )
    # Updating without fresh acceptance is denied because the record state is unchanged.
    with pytest.raises(PublicationError):
        await pub.publish_update(
            accepted, PublicationTarget.PULL_REQUEST, "rev-abc", ["tests/test_foo.py"]
        )


@pytest.mark.asyncio
async def test_capacity_ceiling_blocks_evaluation(
    acceptance_profile,
    adversarial_registry,
    evidence_store,
    passing_test_backend,
    signature_service,
) -> None:
    adversarial_registry.set_capacity(ReviewCapacity.AVAILABLE, max_pending=0)
    service = AcceptanceService(
        profile=acceptance_profile,
        reviewer_registry=adversarial_registry,
        evidence_store=evidence_store,
        test_backend=passing_test_backend,
        signature_service=signature_service,
    )
    proposal = make_proposal()
    with pytest.raises(AcceptanceError, match="capacity exceeded"):
        await service.evaluate(proposal)


@pytest.mark.asyncio
async def test_revoked_publication_cannot_be_revoked_again(
    acceptance_profile,
    adversarial_registry,
    evidence_store,
    passing_test_backend,
    signature_service,
) -> None:
    service = AcceptanceService(
        profile=acceptance_profile,
        reviewer_registry=adversarial_registry,
        evidence_store=evidence_store,
        test_backend=passing_test_backend,
        signature_service=signature_service,
    )
    proposal = make_proposal()
    record = await service.evaluate(proposal)
    accepted = await service.record_review(
        record.record_id, "reviewer-a", "approved", "LGTM", set()
    )
    pub = PublicationService(SyntheticPublicationBackend())
    await pub.publish(
        accepted, PublicationTarget.PULL_REQUEST, "rev-abc", ["tests/test_foo.py"]
    )
    await pub.revoke(
        accepted.proposal_id, PublicationTarget.PULL_REQUEST, "rev-abc", "rollback"
    )
    with pytest.raises(PublicationError, match="already revoked"):
        await pub.revoke(
            accepted.proposal_id, PublicationTarget.PULL_REQUEST, "rev-abc", "again"
        )
