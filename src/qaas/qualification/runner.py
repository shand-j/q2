"""Experiment runner and dataset guard for PRD-013."""

from __future__ import annotations

import json
from typing import Any

from qaas.contracts.canonical import canonical_sha256
from qaas.qualification.datasets import hidden_task_ids, leak_marker
from qaas.qualification.errors import BudgetExceededError, LeakDetectedError
from qaas.qualification.models import (
    BudgetEnvelope,
    EvaluationTask,
    ExperimentConfig,
    RawOutcome,
)
from qaas.qualification.ports import EvaluationRunnerPort
from qaas.qualification.scoring import IndependentScorer


class DatasetGuard:
    """Ensures hidden tasks are isolated and not leaked to runners."""

    def __init__(
        self, hidden_ids: set[str], hidden_answers: dict[str, str] | None = None
    ) -> None:
        self.hidden_ids = hidden_ids
        self.hidden_answers = hidden_answers or {}

    def check_access(self, task: EvaluationTask, caller_context: str) -> None:
        """Fail closed if a caller context attempts to read a hidden task answer."""
        if (
            task.task_id in self.hidden_ids
            and task.hidden_answer
            and caller_context != "hidden_scorer"
        ):
            raise LeakDetectedError(
                f"unauthorized access to hidden answer for {task.task_id}"
            )

    def check_leak(self, payload: dict[str, Any], label: str = "runner output") -> None:
        """Detect hidden markers, actual hidden answers, and canary tokens."""
        text = json.dumps(payload, sort_keys=True)
        marker = leak_marker()
        if marker in text:
            raise LeakDetectedError(f"hidden content marker found in {label}")
        for task_id, answer in self.hidden_answers.items():
            if answer and answer in text:
                raise LeakDetectedError(
                    f"actual hidden answer for {task_id} found in {label}"
                )
        if "CANARY-013" in text:
            raise LeakDetectedError(f"canary marker found in {label}")


class _BudgetGuard:
    """Accumulates spend across tasks and repetitions for one config."""

    def __init__(self, budget: BudgetEnvelope) -> None:
        self.budget = budget
        self.total_cost = 0.0
        self.total_wall_seconds = 0.0
        self.total_model_calls = 0

    def add(self, outcome: RawOutcome) -> None:
        self.total_cost += outcome.cost_usd
        self.total_wall_seconds += outcome.wall_seconds
        self.total_model_calls += outcome.model_calls

    def check(self, label: str) -> None:
        if self.total_cost > self.budget.max_cost_usd:
            raise BudgetExceededError(
                f"{label} cost {self.total_cost:.4f} exceeds budget "
                f"{self.budget.max_cost_usd:.4f}"
            )
        if self.total_wall_seconds > self.budget.max_wall_seconds:
            raise BudgetExceededError(
                f"{label} wall time {self.total_wall_seconds:.2f}s exceeds budget "
                f"{self.budget.max_wall_seconds:.2f}s"
            )
        if self.total_model_calls > self.budget.max_model_calls:
            raise BudgetExceededError(
                f"{label} model calls {self.total_model_calls} exceed budget "
                f"{self.budget.max_model_calls}"
            )


class ExperimentRunner:
    """Runs controlled experiments across task sets under equal budgets."""

    def __init__(
        self,
        runner: EvaluationRunnerPort,
        *,
        scorer: IndependentScorer | None = None,
    ) -> None:
        self.runner = runner
        self.scorer = scorer or IndependentScorer()

    async def run_experiment(
        self,
        config: ExperimentConfig,
        tasks: list[EvaluationTask],
        *,
        guard: DatasetGuard | None = None,
    ) -> list[RawOutcome]:
        """Run every task repetition under the config budget and return outcomes."""
        budget_guard = _BudgetGuard(config.budget)
        outcomes: list[RawOutcome] = []
        for task in tasks:
            if guard is not None:
                guard.check_access(task, "runner")
            task_budget = task.budget or config.budget
            task_guard = _BudgetGuard(task_budget)
            for repetition in range(1, config.repetitions + 1):
                outcome = await self.runner.run_task(task, config, repetition)
                if guard is not None:
                    guard.check_leak(outcome.observed, f"task {task.task_id}")
                budget_guard.add(outcome)
                task_guard.add(outcome)
                budget_guard.check(f"config {config.config_id}")
                task_guard.check(f"task {task.task_id}")
                passed, score_value, notes = self.scorer.score(
                    task, outcome.observed, cost_usd=outcome.cost_usd
                )
                outcomes.append(
                    outcome.model_copy(
                        update={
                            "passed": passed,
                            "score_value": score_value,
                            "notes": outcome.notes + notes,
                        }
                    )
                )
        return outcomes

    async def run_comparison(
        self,
        baseline_config: ExperimentConfig,
        candidate_config: ExperimentConfig,
        tasks: list[EvaluationTask],
        *,
        guard: DatasetGuard | None = None,
    ) -> tuple[list[RawOutcome], list[RawOutcome]]:
        """Run two configurations on the same task set with equal budgets."""
        if baseline_config.budget != candidate_config.budget:
            raise ValueError("comparison requires equal budgets")
        baseline_outcomes = await self.run_experiment(
            baseline_config, tasks, guard=guard
        )
        candidate_outcomes = await self.run_experiment(
            candidate_config, tasks, guard=guard
        )
        return baseline_outcomes, candidate_outcomes


def corpus_guard(corpus: Any) -> DatasetGuard:
    """Build a dataset guard for a split corpus."""
    hidden_answers = {
        t.task_id: t.hidden_answer for t in corpus.hidden.tasks if t.hidden_answer
    }
    return DatasetGuard(hidden_task_ids(corpus), hidden_answers)


def task_set_digest(tasks: list[EvaluationTask]) -> str:
    """Return a canonical digest for a list of evaluation tasks."""
    return canonical_sha256([t.model_dump(mode="json") for t in tasks])
