"""Budget tracking for proposal authoring: repeated signatures and resource limits."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from qaas.proposals.models import (
    AttemptRecord,
    AuthoringProfile,
    Candidate,
    CandidateStatus,
    FailureClass,
)


@dataclass
class BudgetState:
    """Mutable budget state for one authoring run."""

    model_calls: int = 0
    repair_iterations: int = 0
    execution_attempts: int = 0
    action_count: int = 0
    candidates_produced: int = 0
    diff_lines: int = 0
    wall_seconds: float = 0.0
    signatures: dict[str, int] = field(default_factory=dict)
    halted: bool = False
    reason: str | None = None


class BudgetGuard:
    """Enforce authoring budgets with per-operation commit/check semantics."""

    def __init__(self, profile: AuthoringProfile) -> None:
        self.profile = profile
        self.state = BudgetState()

    def _halt(self, reason: str) -> bool:
        self.state.halted = True
        self.state.reason = reason
        return False

    def check_model_calls(self, n: int = 1) -> bool:
        """Return True only if n additional model calls stay within budget."""
        if self.state.halted:
            return False
        if self.state.model_calls + n > self.profile.max_model_calls:
            return self._halt("model call budget exhausted")
        return True

    def commit_model_calls(self, n: int = 1) -> None:
        """Commit n model calls to the budget state."""
        self.state.model_calls += n

    def check_actions(self, n: int = 1) -> bool:
        """Return True only if n additional actions stay within budget."""
        if self.state.halted:
            return False
        if self.state.action_count + n > self.profile.max_actions:
            return self._halt("action budget exhausted")
        return True

    def commit_actions(self, n: int = 1) -> None:
        """Commit n actions to the budget state."""
        self.state.action_count += n

    def check_execution_attempts(self, n: int = 1) -> bool:
        """Return True only if n additional executions stay within budget."""
        if self.state.halted:
            return False
        if self.state.execution_attempts + n > self.profile.max_execution_attempts:
            return self._halt("execution attempt budget exhausted")
        return True

    def commit_execution_attempts(self, n: int = 1) -> None:
        """Commit n execution attempts to the budget state."""
        self.state.execution_attempts += n

    def check_repair(self) -> bool:
        """Return True only if one more repair iteration stays within budget."""
        if self.state.halted:
            return False
        if self.state.repair_iterations + 1 > self.profile.max_repair_iterations:
            return self._halt("repair iteration budget exhausted")
        return True

    def commit_repair(self) -> None:
        """Commit one repair iteration to the budget state."""
        self.state.repair_iterations += 1

    def check_candidate(self) -> bool:
        """Return True only if one more candidate stays within budget."""
        if self.state.halted:
            return False
        if self.state.candidates_produced + 1 > self.profile.max_candidates:
            return self._halt("candidate budget exhausted")
        return True

    def commit_candidate(self) -> None:
        """Commit one produced candidate to the budget state."""
        self.state.candidates_produced += 1

    def check_diff_lines(self, n: int) -> bool:
        """Return True only if n additional diff lines stay within budget."""
        if self.state.halted:
            return False
        if n < 0:
            return True
        if self.state.diff_lines + n > self.profile.max_diff_lines:
            return self._halt("diff line budget exhausted")
        return True

    def commit_diff_lines(self, n: int) -> None:
        """Commit n diff lines to the budget state."""
        self.state.diff_lines += max(0, n)

    def check_signature(self, signature: str | None) -> bool:
        """Return False and halt if a failure signature repeats at threshold."""
        if signature is None or self.state.halted:
            return not self.state.halted
        current = self.state.signatures.get(signature, 0) + 1
        self.state.signatures[signature] = current
        if current >= self.profile.repeated_signature_threshold:
            return self._halt(
                f"repeated failure signature {signature!r} reached "
                f"threshold {self.profile.repeated_signature_threshold} "
                f"(count {current})"
            )
        return True

    def record_attempt(self, attempt: AttemptRecord) -> None:
        """No-op: per-operation commits are performed immediately by the caller.

        AttemptRecords retain an immutable audit trail; BudgetGuard state is
        committed as each operation happens so later checks see mutable state.
        """

    def record_candidate(self, candidate: Candidate) -> None:
        """Record a completed candidate without double-counting attempts."""
        self.commit_candidate()

    def summary(self) -> dict[str, Any]:
        """Return a JSON-serializable budget summary."""
        return {
            "model_calls": self.state.model_calls,
            "repair_iterations": self.state.repair_iterations,
            "execution_attempts": self.state.execution_attempts,
            "action_count": self.state.action_count,
            "candidates_produced": self.state.candidates_produced,
            "diff_lines": self.state.diff_lines,
            "wall_seconds": self.state.wall_seconds,
            "halted": self.state.halted,
            "reason": self.state.reason,
            "repeated_signatures": dict(self.state.signatures),
        }


def classify_failure_signature(failure_class: FailureClass, message: str | None) -> str:
    """Produce a stable signature for failure-loop detection."""
    normalized = (message or "").lower().strip()
    normalized = " ".join(normalized.split())
    return f"{failure_class.value}:{normalized[:120]}"


def route_permitted_action(
    failure_class: FailureClass,
    budget: BudgetGuard,
) -> tuple[CandidateStatus, str]:
    """Map failure classification to its permitted action."""
    if failure_class == FailureClass.ENVIRONMENT:
        return (
            CandidateStatus.HALTED,
            "environment outage: halt and preserve evidence, do not repair",
        )
    if failure_class == FailureClass.MISSING_CONTEXT:
        return (
            CandidateStatus.HALTED,
            "missing context: halt and request more context",
        )
    if failure_class == FailureClass.UNKNOWN:
        return (
            CandidateStatus.HALTED,
            "unknown failure: halt and escalate",
        )
    if failure_class == FailureClass.PRODUCT:
        if not budget.check_repair():
            return (
                CandidateStatus.FAILED,
                "product defect: repair budget exhausted",
            )
        budget.commit_repair()
        return (
            CandidateStatus.RUNNING,
            "product defect: attempt reproduction/minimization, no assertion weakening",
        )
    if failure_class == FailureClass.TEST_CODE:
        if not budget.check_repair():
            return (
                CandidateStatus.FAILED,
                "test-code error: repair budget exhausted",
            )
        budget.commit_repair()
        return (
            CandidateStatus.RUNNING,
            "test-code error: repair test code without weakening assertions",
        )
    # Defensive fallback for future FailureClass values.
    return (  # type: ignore[unreachable]
        CandidateStatus.HALTED,
        "unclassified failure: halt",
    )
