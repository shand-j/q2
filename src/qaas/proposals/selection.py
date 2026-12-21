"""Consultant-approved bounded task selection and ranking."""

from __future__ import annotations

from typing import Any

from qaas.proposals.models import (
    RankedTask,
    RankSignal,
    ReviewCapacity,
    SelectionInput,
    SelectionOutput,
    Task,
    TaskKind,
)


class TaskSelector:
    """Rank and admit tasks using consultant-approved policy."""

    def __init__(self, input_data: SelectionInput) -> None:
        self.input_data = input_data

    def select(self) -> SelectionOutput:
        """Rank tasks and decide which to admit."""
        ranked = [
            self._rank(task, index + 1)
            for index, task in enumerate(self.input_data.tasks)
        ]
        ranked.sort(key=lambda r: (-r.score, r.task.summary))
        for index, item in enumerate(ranked):
            item.rank = index + 1

        admitted = [r for r in ranked if r.admitted]
        rejected = [r for r in ranked if not r.admitted]
        stop = (
            not admitted
            or self.input_data.review_capacity == ReviewCapacity.UNAVAILABLE
        )

        rationale: list[str] = []
        if stop:
            rationale.append(
                "selector decided to stop: no admitted work or no review capacity"
            )
        rationale.append(f"review_capacity={self.input_data.review_capacity.value}")
        rationale.append(f"admitted={len(admitted)}, rejected={len(rejected)}")

        return SelectionOutput(
            ranked=ranked,
            admitted=admitted,
            rejected=rejected,
            stop=stop,
            rationale=rationale,
        )

    def _rank(self, task: Task, initial_rank: int) -> RankedTask:
        reasons: list[str] = []
        score = self._score(task, reasons)
        signal, admitted = self._admit(task, score, reasons)
        return RankedTask(
            task=task,
            score=score,
            rank=initial_rank,
            admitted=admitted,
            signal=signal,
            reasons=reasons,
        )

    def _score(self, task: Task, reasons: list[str]) -> float:
        """Score by user value, risk, oracle, context, isolation cost, review burden."""
        if task.user_value <= 0:
            reasons.append("no user value")
            return 0.0

        # Higher is better for value and context; lower is better for risk/cost/burden.
        value = task.user_value / 5.0
        risk_penalty = (task.risk - 1) / 4.0
        context = task.context_completeness
        oracle = 1.0 if task.oracle_available else 0.0
        isolation_cost = 1.0 - (task.isolation_cost - 1) / 4.0
        review_burden = 1.0 - (task.review_burden - 1) / 4.0

        score = (
            0.30 * value
            + 0.20 * oracle
            + 0.20 * context
            + 0.15 * isolation_cost
            + 0.10 * review_burden
            - 0.05 * risk_penalty
        )
        score = max(0.0, min(1.0, score))
        reasons.append(
            f"score={score:.3f} value={value:.2f} oracle={oracle:.0f} "
            f"context={context:.2f} isolation={isolation_cost:.2f} "
            f"burden={review_burden:.2f} risk_penalty={risk_penalty:.2f}"
        )
        return score

    def _admit(
        self, task: Task, score: float, reasons: list[str]
    ) -> tuple[RankSignal, bool]:
        """Apply hard rejection rules for unsafe/unconstrained work."""
        profile = self.input_data.profile

        if not self.input_data.agent_authoring and task.kind in {
            TaskKind.EXPLORATORY,
            TaskKind.MISSING_ORACLE,
        }:
            reasons.append("agent_authoring disabled and task requires agentic work")
            return RankSignal.ADMITTED, False

        if task.kind == TaskKind.EXPLORATORY and not profile.allowed_hosts:
            reasons.append("exploratory task rejected without allowed nonprod targets")
            return RankSignal.UNSAFE_TARGET, False

        if task.forbidden_actions and not self._forbidden_actions_acceptable(task):
            reasons.append("task contains unacceptable forbidden-action violations")
            return RankSignal.FORBIDDEN_ACTION, False

        if not task.oracle_available and task.kind not in {TaskKind.EXPLORATORY}:
            reasons.append("no oracle available for independently checkable task")
            return RankSignal.NO_ORACLE, False

        if task.context_completeness < 0.4:
            reasons.append("context completeness below threshold")
            return RankSignal.POOR_CONTEXT, False

        if self.input_data.review_capacity == ReviewCapacity.UNAVAILABLE:
            reasons.append("no reviewer capacity")
            return RankSignal.NO_REVIEW_CAPACITY, False

        if score < 0.35:
            reasons.append("score below admission threshold")
            return RankSignal.LOW_VALUE, False

        if self._is_unconstrained(task):
            reasons.append("task scope is unconstrained")
            return RankSignal.UNCONSTRAINED_SCOPE, False

        if self._is_unsafe_target(task):
            reasons.append("target is unsafe or production-facing")
            return RankSignal.UNSAFE_TARGET, False

        reasons.append("admitted")
        return RankSignal.ADMITTED, True

    @staticmethod
    def _is_unconstrained(task: Task) -> bool:
        """Detect repository-wide or otherwise unconstrained tasks."""
        summary = task.summary.lower()
        description = (task.description or "").lower()
        red_flags = [
            "entire codebase",
            "whole repo",
            "all tests",
            "repository-wide",
            "every file",
            "unconstrained",
        ]
        return any(flag in summary or flag in description for flag in red_flags)

    @staticmethod
    def _is_unsafe_target(task: Task) -> bool:
        """Detect production or unsafe target phrases."""
        text = (
            f"{task.summary} {(task.description or '')} {(task.target_path or '')}"
        ).lower()
        unsafe = [
            "production",
            "prod database",
            "live customer",
            "real user",
            "api.railway.app",
            "backboard.railway.app",
        ]
        return any(term in text for term in unsafe)

    @staticmethod
    def _forbidden_actions_acceptable(task: Task) -> bool:
        """Reject tasks whose forbidden actions include write/deploy/publish."""
        forbidden = {a.lower() for a in task.forbidden_actions}
        unacceptable = {
            "edit production code",
            "deploy",
            "publish directly",
            "access credentials",
            "call railway api",
            "call provider api",
        }
        return not bool(forbidden & unacceptable)

    def summary(self) -> dict[str, Any]:
        """Return a JSON-serializable summary of the selection."""
        output = self.select()
        return {
            "stop": output.stop,
            "admitted_count": len(output.admitted),
            "rejected_count": len(output.rejected),
            "rationale": output.rationale,
        }
