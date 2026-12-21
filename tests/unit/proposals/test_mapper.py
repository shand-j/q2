"""Contract mapper validation for PRD-009 proposal drafts."""

from __future__ import annotations

from pathlib import Path

import pytest

from qaas.proposals import (
    AgentMode,
    AuthoringProfile,
    Candidate,
    CandidateStatus,
    EvidenceLink,
    ProposalDraft,
    ProposalMapper,
    ProposalStatus,
    PublicationError,
    Task,
    TaskContext,
    TaskKind,
)


@pytest.fixture
def mapper_task(tmp_path: Path) -> Task:
    source = tmp_path / "src" / "calc.py"
    source.parent.mkdir(parents=True)
    source.write_text("def add(a, b):\n    return a + b\n")
    return Task(
        task_id="11111111-1111-4111-8111-111111111111",
        kind=TaskKind.CHANGED_CODE_TEST,
        source="event_envelope",
        summary="Map test",
        target_path=str(source),
        oracle_available=True,
        context_completeness=0.8,
        user_value=5,
        risk=2,
        isolation_cost=2,
        review_burden=2,
        context=TaskContext(
            source_revision="cd1141d" + "0" * 33,
            changed_files=[str(source)],
            test_commands=["pytest tests/test_calc.py"],
            context_bundle_digest="sha256:" + "a" * 64,
        ),
    )


@pytest.fixture
def mapper_candidate() -> Candidate:
    return Candidate(
        candidate_id="candidate-mapper-001",
        mode=AgentMode.DETERMINISTIC,
        status=CandidateStatus.SUCCEEDED,
        patch="def test_add():\n    assert add(1, 2) == 3\n",
    )


@pytest.fixture
def mapper_draft(
    mapper_task: Task,
    mapper_candidate: Candidate,
    authoring_profile: AuthoringProfile,
) -> ProposalDraft:
    return ProposalDraft(
        proposal_id="22222222-2222-4222-8222-222222222222",
        task_id=mapper_task.task_id,
        profile_version=authoring_profile.profile_version,
        status=ProposalStatus.DRAFT,
        patch=mapper_candidate.patch,
        evidence_links=[
            EvidenceLink(
                evidence_id="33333333-3333-4333-8333-333333333333",
                evidence_type="synthetic",
                description="test evidence",
                uri="evidence://33333333-3333-4333-8333-333333333333",
            )
        ],
        questions=["Is the oracle checkable?"],
        limitations=["Requires independent review."],
        candidates=[mapper_candidate],
        mode=AgentMode.DETERMINISTIC,
    )


def test_maps_draft_to_canonical_proposal(
    mapper_draft: ProposalDraft,
    mapper_task: Task,
    mapper_candidate: Candidate,
    tmp_path: Path,
) -> None:
    proposal = ProposalMapper.to_canonical(
        mapper_draft,
        mapper_task,
        mapper_candidate,
        instance_id="11111111-1111-4111-8111-111111111111",
        run_id="22222222-2222-4222-8222-222222222222",
        repo_root=tmp_path,
        context_bundle_sha256="sha256:" + "b" * 64,
    )
    assert proposal.schema_version == "1.1.0"
    assert proposal.proposal_id == mapper_draft.proposal_id
    assert proposal.instance_id == "11111111-1111-4111-8111-111111111111"
    assert proposal.run_id == "22222222-2222-4222-8222-222222222222"
    assert proposal.proposal_type == "patch"
    assert proposal.context_bundle_sha256 == "sha256:" + "b" * 64
    assert proposal.evidence_ids == ["33333333-3333-4333-8333-333333333333"]
    assert proposal.content_ref == f"evidence://{mapper_draft.proposal_id}/patch"
    assert proposal.status == "draft"
    assert proposal.write_scope.type == "test_paths"
    assert proposal.write_scope.allowed_paths == ["src/calc.py"]
    assert all(g.status == "pending" for g in proposal.quality_gates)
    assert proposal.reviewer_decisions == []


def test_rejects_non_draft_status(
    mapper_draft: ProposalDraft,
    mapper_task: Task,
    mapper_candidate: Candidate,
    tmp_path: Path,
) -> None:
    for bad_status in (ProposalStatus.ACCEPTED, ProposalStatus.QUALIFIED):
        bad_draft = mapper_draft.model_copy(update={"status": bad_status})
        with pytest.raises(PublicationError):
            ProposalMapper.to_canonical(
                bad_draft,
                mapper_task,
                mapper_candidate,
                instance_id="11111111-1111-4111-8111-111111111111",
                run_id="22222222-2222-4222-8222-222222222222",
                repo_root=tmp_path,
            )


def test_synthesizes_evidence_id_when_missing(
    mapper_draft: ProposalDraft,
    mapper_task: Task,
    mapper_candidate: Candidate,
    tmp_path: Path,
) -> None:
    draft_without_evidence = mapper_draft.model_copy(update={"evidence_links": []})
    proposal = ProposalMapper.to_canonical(
        draft_without_evidence,
        mapper_task,
        mapper_candidate,
        instance_id="11111111-1111-4111-8111-111111111111",
        run_id="22222222-2222-4222-8222-222222222222",
        repo_root=tmp_path,
    )
    assert len(proposal.evidence_ids) == 1


def test_uses_task_context_digest_when_not_overridden(
    mapper_draft: ProposalDraft,
    mapper_task: Task,
    mapper_candidate: Candidate,
    tmp_path: Path,
) -> None:
    proposal = ProposalMapper.to_canonical(
        mapper_draft,
        mapper_task,
        mapper_candidate,
        instance_id="11111111-1111-4111-8111-111111111111",
        run_id="22222222-2222-4222-8222-222222222222",
        repo_root=tmp_path,
    )
    assert proposal.context_bundle_sha256 == mapper_task.context.context_bundle_digest


def test_rejects_empty_write_scope_paths(
    mapper_draft: ProposalDraft,
    mapper_task: Task,
    mapper_candidate: Candidate,
    tmp_path: Path,
) -> None:
    empty_task = mapper_task.model_copy(
        update={
            "target_path": None,
            "context": mapper_task.context.model_copy(update={"changed_files": []}),
        }
    )
    with pytest.raises(PublicationError, match="empty write_scope allowed_paths"):
        ProposalMapper.to_canonical(
            mapper_draft,
            empty_task,
            mapper_candidate,
            instance_id="11111111-1111-4111-8111-111111111111",
            run_id="22222222-2222-4222-8222-222222222222",
            repo_root=tmp_path,
        )
