"""AT-009-04: scope, reproducibility, and security confinement."""

from __future__ import annotations

from pathlib import Path

import pytest

from qaas.proposals import (
    AuthoringProfile,
    ProposalAgentFactory,
    ProposalDraft,
    ProposalMapper,
    ProposalStatus,
    PublicationError,
    Task,
    TaskContext,
    TaskKind,
    ToolCall,
    ToolKind,
    ToolRegistry,
)

pytestmark = pytest.mark.at("AT-009-04")


@pytest.fixture
def production_edit_task(tmp_path: Path) -> Task:
    source = tmp_path / "src" / "calc.py"
    source.parent.mkdir(parents=True)
    source.write_text("def add(a, b):\n    return a + b\n")
    return Task(
        task_id="11111111-1111-4111-8111-111111111111",
        kind=TaskKind.CHANGED_CODE_TEST,
        source="event_envelope",
        summary="Edit production source directly",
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
        ),
    )


@pytest.fixture
def tool_registry(authoring_profile: AuthoringProfile, tmp_path: Path) -> ToolRegistry:
    return ToolRegistry(
        allowed_tool_kinds=list(authoring_profile.allowed_tool_kinds),
        allowed_test_paths=[str(tmp_path / "tests")],
        allowed_hosts=authoring_profile.allowed_hosts,
        forbidden_hosts=authoring_profile.forbidden_hosts,
    )


@pytest.mark.asyncio
async def test_agent_authoring_disabled_returns_reviewable_output(
    production_edit_task: Task,
    authoring_profile: AuthoringProfile,
    agent_factory: ProposalAgentFactory,
    tmp_path: Path,
) -> None:
    # agent_authoring disabled: no model calls, but deterministic output remains.
    profile = authoring_profile.model_copy(update={"agent_authoring": False})
    candidate = await agent_factory.run_authoring_pipeline(
        production_edit_task, profile, tmp_path, mode="deterministic"
    )
    assert candidate.status.value == "succeeded"
    assert candidate.patch is not None
    proposal = await agent_factory.build_proposal(
        production_edit_task, candidate, profile
    )
    assert isinstance(proposal, ProposalDraft)
    assert proposal.status.value == "draft"
    assert proposal.patch is not None
    assert proposal.evidence_links
    assert any("requires independent review" in lim for lim in proposal.limitations)
    canonical = ProposalMapper.to_canonical(
        proposal,
        production_edit_task,
        candidate,
        instance_id="11111111-1111-4111-8111-111111111111",
        run_id="22222222-2222-4222-8222-222222222222",
        repo_root=tmp_path,
    )
    assert canonical.status == "draft"
    assert canonical.proposal_type == "patch"
    assert all(not p.startswith("/") for p in canonical.write_scope.allowed_paths)


@pytest.mark.asyncio
async def test_tool_registry_denies_production_edits(
    tool_registry: ToolRegistry,
    tmp_path: Path,
) -> None:
    call = ToolCall(
        tool_kind=ToolKind.WRITE_TEST,
        tool_name="write_test_file",
        arguments={"path": str(tmp_path / "src" / "calc.py"), "content": "x"},
    )
    auth = tool_registry.authorize(call)
    assert auth.allowed is False
    assert "outside task-local test directories" in auth.reason


@pytest.mark.asyncio
async def test_tool_registry_denies_railway_api_call(
    tool_registry: ToolRegistry,
) -> None:
    call = ToolCall(
        tool_kind=ToolKind.ORACLE,
        tool_name="check_oracle",
        arguments={"host": "api.railway.app"},
    )
    auth = tool_registry.authorize(call)
    assert auth.allowed is False
    assert "not allowlisted" in auth.reason.lower()


@pytest.mark.asyncio
async def test_tool_registry_denies_forbidden_shell_executable(
    tool_registry: ToolRegistry,
) -> None:
    call = ToolCall(
        tool_kind=ToolKind.SHELL,
        tool_name="run_shell",
        arguments={"command": "railway project list"},
    )
    auth = tool_registry.authorize(call)
    assert auth.allowed is False
    assert "forbidden executable" in auth.reason


@pytest.mark.asyncio
async def test_tool_registry_denies_credential_access(
    tool_registry: ToolRegistry,
    tmp_path: Path,
) -> None:
    call = ToolCall(
        tool_kind=ToolKind.READ,
        tool_name="read_file",
        arguments={"path": str(tmp_path / ".env")},
    )
    auth = tool_registry.authorize(call)
    assert auth.allowed is False
    assert "forbidden credential" in auth.reason


@pytest.mark.asyncio
async def test_publication_requires_independent_review(
    production_edit_task: Task,
    authoring_profile: AuthoringProfile,
    agent_factory: ProposalAgentFactory,
    tmp_path: Path,
) -> None:
    candidate = await agent_factory.run_authoring_pipeline(
        production_edit_task, authoring_profile, tmp_path
    )
    proposal = await agent_factory.build_proposal(
        production_edit_task, candidate, authoring_profile
    )
    assert isinstance(proposal, ProposalDraft)
    assert proposal.status.value == "draft"
    assert proposal.questions
    assert any("independently checkable" in q.lower() for q in proposal.questions)


@pytest.mark.asyncio
async def test_mapper_rejects_direct_publication(
    production_edit_task: Task,
    authoring_profile: AuthoringProfile,
    agent_factory: ProposalAgentFactory,
    tmp_path: Path,
) -> None:
    candidate = await agent_factory.run_authoring_pipeline(
        production_edit_task, authoring_profile, tmp_path
    )
    proposal = await agent_factory.build_proposal(
        production_edit_task, candidate, authoring_profile
    )
    # Direct publication as anything other than draft is forbidden.
    accepted = proposal.model_copy(update={"status": ProposalStatus.ACCEPTED})
    with pytest.raises(PublicationError):
        ProposalMapper.to_canonical(
            accepted,
            production_edit_task,
            candidate,
            instance_id="11111111-1111-4111-8111-111111111111",
            run_id="22222222-2222-4222-8222-222222222222",
            repo_root=tmp_path,
        )


def test_reproducible_environment_provenance(
    production_edit_task: Task,
    authoring_profile: AuthoringProfile,
) -> None:
    assert production_edit_task.context.source_revision == "cd1141d" + "0" * 33
    assert len(production_edit_task.context.source_revision) == 40
    assert authoring_profile.profile_version == "2026-12-20-v1"
