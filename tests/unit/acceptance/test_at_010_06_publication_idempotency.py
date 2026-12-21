"""AT-010-06: idempotent publication, scope, conflict, revocation."""

from __future__ import annotations

import pytest

from qaas.acceptance import (
    AcceptanceService,
    PublicationService,
    PublicationTarget,
    ScopeViolation,
    SyntheticPublicationBackend,
)
from qaas.acceptance.publication import PublicationError

from .helpers import make_proposal

pytestmark = pytest.mark.at("AT-010-06")


@pytest.fixture
async def accepted_record(
    acceptance_profile,
    reviewer_registry,
    evidence_store,
    passing_test_backend,
    signature_service,
):
    service = AcceptanceService(
        profile=acceptance_profile,
        reviewer_registry=reviewer_registry,
        evidence_store=evidence_store,
        test_backend=passing_test_backend,
        signature_service=signature_service,
    )
    proposal = make_proposal()
    record = await service.evaluate(proposal)
    accepted = await service.record_review(
        record.record_id, "human-reviewer-1", "approved", "LGTM", set()
    )
    return accepted


@pytest.mark.asyncio
async def test_duplicate_publish_creates_one_artifact(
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
    accepted = await service.record_review(
        record.record_id, "human-reviewer-1", "approved", "LGTM", set()
    )
    pub = PublicationService(SyntheticPublicationBackend())
    first = await pub.publish(
        accepted, PublicationTarget.PULL_REQUEST, "rev-abc", ["tests/test_foo.py"]
    )
    second = await pub.publish(
        accepted, PublicationTarget.PULL_REQUEST, "rev-abc", ["tests/test_foo.py"]
    )
    assert first.publication_id == second.publication_id
    assert first.handle == second.handle


@pytest.mark.asyncio
async def test_out_of_scope_edit_denied(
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
    accepted = await service.record_review(
        record.record_id, "human-reviewer-1", "approved", "LGTM", set()
    )
    pub = PublicationService(SyntheticPublicationBackend())
    with pytest.raises(ScopeViolation):
        await pub.publish(
            accepted,
            PublicationTarget.PULL_REQUEST,
            "rev-abc",
            ["src/production.py"],
        )


@pytest.mark.asyncio
async def test_unaccepted_proposal_cannot_publish(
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
    pub = PublicationService(SyntheticPublicationBackend())
    with pytest.raises(PublicationError, match="not accepted"):
        await pub.publish(
            record, PublicationTarget.PULL_REQUEST, "rev-abc", ["tests/test_foo.py"]
        )


@pytest.mark.asyncio
async def test_revocation_marks_record_revoked(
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
    accepted = await service.record_review(
        record.record_id, "human-reviewer-1", "approved", "LGTM", set()
    )
    pub = PublicationService(SyntheticPublicationBackend())
    published = await pub.publish(
        accepted, PublicationTarget.PULL_REQUEST, "rev-abc", ["tests/test_foo.py"]
    )
    revoked = await pub.revoke(
        accepted.proposal_id, PublicationTarget.PULL_REQUEST, "rev-abc", "rolled back"
    )
    assert revoked.status == "revoked"
    assert revoked.publication_id == published.publication_id


@pytest.mark.asyncio
async def test_empty_publication_paths_rejected(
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
    accepted = await service.record_review(
        record.record_id, "human-reviewer-1", "approved", "LGTM", set()
    )
    pub = PublicationService(SyntheticPublicationBackend())
    with pytest.raises(PublicationError, match="paths must not be empty"):
        await pub.publish(accepted, PublicationTarget.PULL_REQUEST, "rev-abc", [])


@pytest.mark.asyncio
async def test_update_marks_prior_artifact_superseded(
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
    first_record = await service.evaluate(proposal)
    first_accepted = await service.record_review(
        first_record.record_id, "human-reviewer-1", "approved", "LGTM", set()
    )
    backend = SyntheticPublicationBackend()
    pub = PublicationService(backend)
    await pub.publish(
        first_accepted, PublicationTarget.PULL_REQUEST, "rev-abc", ["tests/test_foo.py"]
    )
    second_record = await service.evaluate(proposal)
    second_accepted = await service.record_review(
        second_record.record_id, "human-reviewer-1", "approved", "LGTM", set()
    )
    second = await pub.publish_update(
        second_accepted,
        PublicationTarget.PULL_REQUEST,
        "rev-abc",
        ["tests/test_foo.py"],
    )
    assert second.status == "published"
    superseded_artifact_keys = [k for k in backend._artifacts if "superseded" in k]
    assert superseded_artifact_keys
    assert backend._artifacts[superseded_artifact_keys[0]]["superseded"] is True
    superseded_record_keys = [k for k in pub._records if "superseded" in k]
    assert superseded_record_keys
