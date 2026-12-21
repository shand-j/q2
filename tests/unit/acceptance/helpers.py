"""Test helpers for PRD-010 acceptance tests."""

from __future__ import annotations

from qaas.contracts.models import Proposal, QualityGate, WriteScope


def make_proposal(
    *,
    status: str = "draft",
    allowed_paths: list[str] | None = None,
    evidence_ids: list[str] | None = None,
    proposal_id: str = "11111111-1111-4111-8111-111111111111",
    proposal_type: str = "patch",
    content_ref: str = "evidence://proposal-001/patch",
    context_bundle_sha256: str = "sha256:" + "c" * 64,
) -> Proposal:
    return Proposal(
        schema_version="1.1.0",
        proposal_id=proposal_id,
        instance_id="22222222-2222-4222-8222-222222222222",
        run_id="33333333-3333-4333-8333-333333333333",
        proposal_type=proposal_type,  # type: ignore[arg-type]
        context_bundle_sha256=context_bundle_sha256,
        evidence_ids=evidence_ids
        if evidence_ids is not None
        else ["44444444-4444-4444-8444-444444444444"],
        content_ref=content_ref,
        uncertainty=["needs independent review"],
        quality_gates=[
            QualityGate(
                gate_id="independent-human-review",
                status="pending",
                evidence_ref=None,
                evaluator_version="1.0.0",
            )
        ],
        status=status,  # type: ignore[arg-type]
        write_scope=WriteScope(
            type="test_paths",
            allowed_paths=allowed_paths or ["tests/test_foo.py"],
        ),
        reviewer_decisions=[],
    )
