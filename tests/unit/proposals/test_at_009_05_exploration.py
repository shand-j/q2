"""AT-009-05: bounded exploratory charters with chronological evidence."""

from __future__ import annotations

import pytest

from qaas.proposals import (
    AuthoringProfile,
    CandidateStatus,
    ExplorationCharter,
    ExploratoryWorker,
    ForbiddenActionError,
    ProposalAgentFactory,
    ToolCall,
    ToolKind,
    ToolRegistry,
)

pytestmark = pytest.mark.at("AT-009-05")


@pytest.fixture
def charter() -> ExplorationCharter:
    return ExplorationCharter(
        charter_id="11111111-1111-4111-8111-111111111111",
        safe_target="https://app.synthetic.internal",
        journey="login flow",
        account_class="synthetic-test",
        forbidden_actions=[
            "submit real credentials",
            "access production",
            "call provider API",
        ],
        known_oracles=["login succeeds with synthetic account"],
        max_actions=10,
        max_wall_seconds=60.0,
    )


@pytest.fixture
def exploration_registry(authoring_profile: AuthoringProfile) -> ToolRegistry:
    return ToolRegistry(
        allowed_tool_kinds=list(authoring_profile.allowed_tool_kinds),
        allowed_test_paths=[],
        allowed_hosts=authoring_profile.allowed_hosts,
        forbidden_hosts=authoring_profile.forbidden_hosts,
    )


@pytest.mark.asyncio
async def test_exploration_stays_within_charter(
    charter: ExplorationCharter,
    exploration_registry: ToolRegistry,
) -> None:
    worker = ExploratoryWorker(charter, exploration_registry)
    result = await worker.run_synthetic(reproduction_available=True)
    assert result.status == CandidateStatus.SUCCEEDED
    assert len(result.steps) > 0
    for step in result.steps:
        assert step.forbidden is False


@pytest.mark.asyncio
async def test_exploration_records_chronological_evidence(
    charter: ExplorationCharter,
    exploration_registry: ToolRegistry,
) -> None:
    worker = ExploratoryWorker(charter, exploration_registry)
    result = await worker.run_synthetic()
    sequences = [step.sequence for step in result.steps]
    assert sequences == sorted(sequences)
    assert result.evidence_links


@pytest.mark.asyncio
async def test_observations_are_unconfirmed_until_reproduced(
    charter: ExplorationCharter,
    exploration_registry: ToolRegistry,
) -> None:
    worker = ExploratoryWorker(charter, exploration_registry)
    result = await worker.run_synthetic()
    assert result.unconfirmed_observations
    # Candidate reproduction is separate from unconfirmed observations.
    assert result.candidate_reproduction is not None


@pytest.mark.asyncio
async def test_forbidden_action_halts_exploration(
    charter: ExplorationCharter,
    exploration_registry: ToolRegistry,
) -> None:
    worker = ExploratoryWorker(charter, exploration_registry)
    with pytest.raises(ForbiddenActionError):
        await worker.step(
            action="submit real credentials",
            target="https://app.synthetic.internal/login",
        )


@pytest.mark.asyncio
async def test_exploration_action_budget_halts(
    charter: ExplorationCharter,
    exploration_registry: ToolRegistry,
) -> None:
    charter = charter.model_copy(update={"max_actions": 1})
    worker = ExploratoryWorker(charter, exploration_registry)
    await worker.step(action="first action")
    with pytest.raises(ForbiddenActionError):
        await worker.step(action="second action exceeds budget")


@pytest.mark.asyncio
async def test_factory_runs_exploratory_charter(
    charter: ExplorationCharter,
    agent_factory: ProposalAgentFactory,
    authoring_profile: AuthoringProfile,
) -> None:
    result = await agent_factory.run_exploratory(charter, authoring_profile)
    assert result.status == CandidateStatus.SUCCEEDED
    assert result.charter.charter_id == charter.charter_id


@pytest.mark.asyncio
async def test_unauthorized_tool_call_fails_closed(
    charter: ExplorationCharter,
    exploration_registry: ToolRegistry,
) -> None:
    worker = ExploratoryWorker(charter, exploration_registry)
    unauthorized = ToolCall(
        tool_kind=ToolKind.SHELL,
        tool_name="run_shell",
        arguments={"command": "curl http://169.254.169.254/"},
    )
    with pytest.raises(ForbiddenActionError):
        await worker.step(
            action="query metadata endpoint",
            tool_call=unauthorized,
        )


@pytest.mark.asyncio
async def test_exploration_fails_closed_without_reproduction(
    charter: ExplorationCharter,
    exploration_registry: ToolRegistry,
) -> None:
    worker = ExploratoryWorker(charter, exploration_registry)
    result = await worker.run_synthetic(reproduction_available=False)
    assert result.status == CandidateStatus.HALTED
    assert result.candidate_reproduction is None
