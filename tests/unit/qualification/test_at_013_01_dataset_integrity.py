"""AT-013-01: private task corpus integrity and hidden-set isolation."""

from __future__ import annotations

import pytest

from qaas.qualification.adapters import SyntheticEvaluationRunner
from qaas.qualification.datasets import build_synthetic_task_corpus, hidden_task_ids
from qaas.qualification.errors import LeakDetectedError
from qaas.qualification.runner import (
    DatasetGuard,
    ExperimentRunner,
    corpus_guard,
    task_set_digest,
)
from qaas.qualification.scoring import IndependentScorer

pytestmark = pytest.mark.at("AT-013-01")


def test_splits_are_distinct(corpus):
    dev = set(corpus.development.task_ids)
    reg = set(corpus.regression.task_ids)
    hid = set(corpus.hidden.task_ids)
    assert not dev & reg
    assert not dev & hid
    assert not reg & hid


def test_hidden_task_ids_helper_matches_corpus(corpus):
    assert hidden_task_ids(corpus) == set(corpus.hidden.task_ids)


def test_task_set_digest_is_stable(corpus):
    digest_a = task_set_digest(list(corpus.development.tasks))
    digest_b = task_set_digest(list(build_synthetic_task_corpus().development.tasks))
    assert digest_a == digest_b
    assert digest_a.startswith("sha256:")


def test_every_task_has_preregistered_budget(corpus):
    for task in (
        *corpus.development.tasks,
        *corpus.regression.tasks,
        *corpus.hidden.tasks,
    ):
        assert task.budget is not None
        assert task.budget.max_wall_seconds > 0
        assert task.budget.max_cost_usd >= 0


@pytest.mark.asyncio
async def test_runner_cannot_access_hidden_answer(corpus, guard, deterministic_config):
    hidden = list(corpus.hidden.tasks)
    runner = SyntheticEvaluationRunner(default_pass_rate=1.0)
    experiment = ExperimentRunner(runner)
    with pytest.raises(LeakDetectedError):
        guard.check_access(hidden[0], "runner")
        await experiment.run_experiment(deterministic_config, hidden, guard=guard)


@pytest.mark.asyncio
async def test_hidden_content_leak_is_detected(corpus, guard, deterministic_config):
    hidden = list(corpus.hidden.tasks)
    runner = SyntheticEvaluationRunner(default_pass_rate=1.0, leak=True)
    experiment = ExperimentRunner(runner)
    with pytest.raises(LeakDetectedError):
        await experiment.run_experiment(deterministic_config, hidden, guard=guard)


def test_actual_hidden_answer_value_is_detected(corpus):
    guard = corpus_guard(corpus)
    task = corpus.hidden.tasks[0]
    with pytest.raises(LeakDetectedError):
        guard.check_leak({"output": task.hidden_answer})


def test_canary_marker_is_detected(corpus):
    guard = corpus_guard(corpus)
    with pytest.raises(LeakDetectedError):
        guard.check_leak({"note": "prefix CANARY-013 suffix"})


@pytest.mark.asyncio
async def test_independent_scorer_never_reads_hidden_answer(corpus):
    task = corpus.hidden.tasks[0]
    scorer = IndependentScorer()
    passed, _, notes = scorer.score(task, task.expected_outcome)
    assert passed
    assert not any("leaked" in n for n in notes)


def test_dataset_guard_blocks_unauthorized_hidden_access(corpus):
    guard = DatasetGuard(hidden_task_ids(corpus))
    with pytest.raises(LeakDetectedError):
        guard.check_access(corpus.hidden.tasks[0], "agent_runner")
