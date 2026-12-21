"""AT-009-06: deterministic/agent/mixed/multi-agent portfolio evaluation."""

from __future__ import annotations

from pathlib import Path

import pytest

from qaas.proposals import (
    AgentMode,
    AuthoringProfile,
    PortfolioConfig,
    ProposalAgentFactory,
    Task,
    TaskContext,
    TaskKind,
)

pytestmark = pytest.mark.at("AT-009-06")


@pytest.fixture
def portfolio_task(tmp_path: Path) -> Task:
    source = tmp_path / "src" / "calc.py"
    source.parent.mkdir(parents=True)
    source.write_text("def add(a, b):\n    return a + b\n")
    return Task(
        task_id="11111111-1111-4111-8111-111111111111",
        kind=TaskKind.CHANGED_CODE_TEST,
        source="event_envelope",
        summary="Test calc.add portfolio",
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
        ),
    )


@pytest.fixture
def portfolio_configs(authoring_profile: AuthoringProfile) -> list[PortfolioConfig]:
    deterministic = PortfolioConfig(
        name="deterministic",
        mode=AgentMode.DETERMINISTIC,
        profile=authoring_profile.model_copy(update={"agent_authoring": False}),
        agent_adapter="none",
    )
    agent = PortfolioConfig(
        name="agent",
        mode=AgentMode.AGENT,
        profile=authoring_profile.model_copy(update={"agent_authoring": True}),
        agent_adapter="fake_openhands",
    )
    mixed = PortfolioConfig(
        name="mixed",
        mode=AgentMode.MIXED,
        profile=authoring_profile.model_copy(update={"agent_authoring": True}),
        agent_adapter="fake_langgraph",
    )
    multi = PortfolioConfig(
        name="multi_agent",
        mode=AgentMode.MULTI_AGENT,
        profile=authoring_profile.model_copy(update={"agent_authoring": True}),
        agent_adapter="fake_openhands",
    )
    return [deterministic, agent, mixed, multi]


@pytest.mark.asyncio
async def test_portfolio_retains_only_unique_value(
    portfolio_task: Task,
    portfolio_configs: list[PortfolioConfig],
    agent_factory: ProposalAgentFactory,
    tmp_path: Path,
) -> None:
    results = await agent_factory.evaluate_portfolio(
        portfolio_configs, portfolio_task, tmp_path
    )
    assert len(results) == len(portfolio_configs)
    retained = [r for r in results if r.retained]
    unique_patches = {r.config.name for r in results if r.unique}
    # Deterministic, agent, mixed produce three structurally distinct patches;
    # multi-agent duplicates the OpenHands adapter so it is not unique.
    assert len(retained) == 3
    assert "deterministic" in unique_patches
    assert "agent" in unique_patches
    assert "mixed" in unique_patches
    assert "multi_agent" not in unique_patches
    # Agent voting is not counted as independent acceptance.
    for result in results:
        assert result.config.mode != AgentMode.MULTI_AGENT or not result.retained


@pytest.mark.asyncio
async def test_voting_is_not_independent_acceptance(
    portfolio_task: Task,
    portfolio_configs: list[PortfolioConfig],
    agent_factory: ProposalAgentFactory,
    tmp_path: Path,
) -> None:
    results = await agent_factory.evaluate_portfolio(
        portfolio_configs, portfolio_task, tmp_path
    )
    multi = next(r for r in results if r.config.mode == AgentMode.MULTI_AGENT)
    # Multi-agent does not get extra weight from voting; retention depends on
    # unique qualified value, not on agreement across agents.
    assert multi.retained is False
    assert multi.unique is False


@pytest.mark.asyncio
async def test_portfolio_reports_reliability_and_cost(
    portfolio_task: Task,
    portfolio_configs: list[PortfolioConfig],
    agent_factory: ProposalAgentFactory,
    tmp_path: Path,
) -> None:
    results = await agent_factory.evaluate_portfolio(
        portfolio_configs, portfolio_task, tmp_path
    )
    for result in results:
        assert 0.0 <= result.reliability <= 1.0
        assert result.total_cost_usd >= 0.0
        assert result.accepted_value >= 0.0
