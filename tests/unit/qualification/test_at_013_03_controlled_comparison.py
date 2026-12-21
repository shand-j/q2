"""AT-013-03: controlled comparison under equal budgets."""

from __future__ import annotations

import pytest

from qaas.proposals.models import AgentMode
from qaas.qualification.adapters import SyntheticEvaluationRunner
from qaas.qualification.errors import BudgetExceededError
from qaas.qualification.models import BudgetEnvelope, RawOutcome
from qaas.qualification.runner import ExperimentRunner
from qaas.qualification.scoring import (
    assert_qualified,
    compare_scorecards,
    compute_score,
    compute_scorecard,
    repetition_reliability,
)

pytestmark = pytest.mark.at("AT-013-03")


@pytest.mark.asyncio
async def test_equal_budgets_enforced(
    deterministic_config, agent_config, corpus, guard
):
    runner = SyntheticEvaluationRunner(default_pass_rate=1.0)
    experiment = ExperimentRunner(runner)
    baseline_cfg = deterministic_config.model_copy(
        update={"budget": BudgetEnvelope(max_wall_seconds=60.0, max_cost_usd=0.1)}
    )
    with pytest.raises(ValueError, match="equal budgets"):
        await experiment.run_comparison(
            baseline_cfg, agent_config, list(corpus.development.tasks)
        )


@pytest.mark.asyncio
async def test_repeated_runs_produce_distribution(deterministic_config, corpus, guard):
    runner = SyntheticEvaluationRunner(default_pass_rate=0.8, seed=123)
    experiment = ExperimentRunner(runner)
    outcomes = await experiment.run_experiment(
        deterministic_config, list(corpus.development.tasks), guard=guard
    )
    score = compute_score("pass_rate", outcomes)
    assert score.n == deterministic_config.repetitions * len(corpus.development.tasks)
    assert 0.0 <= score.value <= 1.0
    assert score.lower_ci <= score.value <= score.upper_ci


@pytest.mark.asyncio
async def test_deterministic_retained_when_agent_not_materially_better(
    deterministic_config, agent_config, corpus, guard
):
    runner = SyntheticEvaluationRunner(default_pass_rate=0.9)
    experiment = ExperimentRunner(runner)
    baseline_outcomes, candidate_outcomes = await experiment.run_comparison(
        deterministic_config, agent_config, list(corpus.development.tasks), guard=guard
    )
    baseline_scorecard = compute_scorecard(deterministic_config, baseline_outcomes)
    candidate_scorecard = compute_scorecard(agent_config, candidate_outcomes)
    assert_qualified(baseline_scorecard)
    assert_qualified(candidate_scorecard)
    comparison = compare_scorecards(baseline_scorecard, candidate_scorecard)
    assert comparison.recommendation == "retain_baseline"
    assert not comparison.materially_better


@pytest.mark.asyncio
async def test_unequal_budget_runner_is_detected(agent_config, corpus, guard):
    runner = SyntheticEvaluationRunner(default_pass_rate=1.0, unequal_budget=True)
    experiment = ExperimentRunner(runner)
    with pytest.raises(BudgetExceededError, match="cost"):
        await experiment.run_experiment(
            agent_config, list(corpus.development.tasks), guard=guard
        )


@pytest.mark.asyncio
async def test_self_grading_rejected_as_not_independently_scored(
    agent_config, corpus, guard
):
    runner = SyntheticEvaluationRunner(default_pass_rate=1.0, self_grade=True)
    experiment = ExperimentRunner(runner)
    outcomes = await experiment.run_experiment(
        agent_config, list(corpus.development.tasks), guard=guard
    )
    scorecard = compute_scorecard(agent_config, outcomes)
    assert not scorecard.qualified


@pytest.mark.asyncio
async def test_mixed_mode_compared_under_same_budget(
    mixed_config, agent_config, corpus, guard
):
    runner = SyntheticEvaluationRunner(default_pass_rate=0.85)
    experiment = ExperimentRunner(runner)
    baseline_outcomes, candidate_outcomes = await experiment.run_comparison(
        mixed_config, agent_config, list(corpus.regression.tasks), guard=guard
    )
    baseline_scorecard = compute_scorecard(mixed_config, baseline_outcomes)
    candidate_scorecard = compute_scorecard(agent_config, candidate_outcomes)
    comparison = compare_scorecards(baseline_scorecard, candidate_scorecard)
    assert comparison.primary_metric == "pass_rate"
    assert comparison.reason
    assert comparison.baseline.config_snapshot.mode == AgentMode.MIXED


def _make_outcome(task_id: str, repetition: int, passed: bool) -> RawOutcome:
    return RawOutcome(
        task_id=task_id,
        config_id="0194b000-0000-7000-8000-000000000001",
        repetition=repetition,
        passed=passed,
        observed={"passed": passed},
        expected={"passed": True},
        scorer_name="independent",
        score_value=1.0 if passed else 0.0,
        cost_usd=0.01,
        wall_seconds=1.0,
        model_calls=0,
        uncertainty=0.0,
    )


def test_repetition_reliability_rewards_consistent_tasks():
    consistent = [
        _make_outcome("0194c000-0000-7000-8000-000000000001", r, True)
        for r in range(1, 6)
    ] + [
        _make_outcome("0194c000-0000-7000-8000-000000000002", r, False)
        for r in range(1, 6)
    ]
    assert repetition_reliability(consistent) == 1.0


def test_repetition_reliability_penalizes_inconsistent_tasks():
    mixed = [
        _make_outcome("0194c000-0000-7000-8000-000000000003", 1, True),
        _make_outcome("0194c000-0000-7000-8000-000000000003", 2, False),
        _make_outcome("0194c000-0000-7000-8000-000000000003", 3, True),
        _make_outcome("0194c000-0000-7000-8000-000000000003", 4, False),
        _make_outcome("0194c000-0000-7000-8000-000000000003", 5, True),
    ]
    rel = repetition_reliability(mixed)
    assert 0.0 < rel < 1.0
    assert rel == pytest.approx(0.76, abs=0.01)
