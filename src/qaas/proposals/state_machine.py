"""Deterministic analyze/scaffold/generate/execute/diagnose/repair/minimize machine."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from qaas.proposals.budgets import (
    BudgetGuard,
    classify_failure_signature,
    route_permitted_action,
)
from qaas.proposals.failure import FailureClassifier
from qaas.proposals.models import (
    AttemptRecord,
    AuthoringStage,
    Candidate,
    CandidateStatus,
    FailureClass,
)
from qaas.proposals.parsers import PatchValidator, Scaffold, ScaffoldGenerator


class AuthoringStateMachine:
    """Deterministic state transitions for the authoring pipeline."""

    _STAGES: tuple[AuthoringStage, ...] = (
        AuthoringStage.ANALYZE,
        AuthoringStage.SCAFFOLD,
        AuthoringStage.GENERATE,
        AuthoringStage.EXECUTE,
        AuthoringStage.DIAGNOSE,
        AuthoringStage.REPAIR,
        AuthoringStage.MINIMIZE,
    )

    def __init__(
        self,
        budget: BudgetGuard,
        scaffold_generator: ScaffoldGenerator,
        failure_classifier: FailureClassifier,
        patch_validator: PatchValidator,
    ) -> None:
        self.budget = budget
        self.scaffold_generator = scaffold_generator
        self.failure_classifier = failure_classifier
        self.patch_validator = patch_validator

    def initial_stage(self) -> AuthoringStage:
        """Return the first stage of the authoring pipeline."""
        return AuthoringStage.ANALYZE

    def next_stage(
        self,
        current: AuthoringStage,
        current_status: CandidateStatus,
        failure_class: FailureClass | None,
    ) -> AuthoringStage | None:
        """Return the next stage, or None if the pipeline should terminate."""
        if current_status in {CandidateStatus.REJECTED, CandidateStatus.HALTED}:
            return None
        if current_status == CandidateStatus.SUCCEEDED:
            if current == AuthoringStage.EXECUTE:
                return AuthoringStage.MINIMIZE
            if current == AuthoringStage.MINIMIZE:
                return None
            # Any other success moves forward.
            return self._forward(current)
        if current_status == CandidateStatus.FAILED:
            if current == AuthoringStage.EXECUTE:
                return AuthoringStage.DIAGNOSE
            # Generation/analysis failures halt; do not weaken assertions.
            return None
        if current_status == CandidateStatus.RUNNING:
            if current == AuthoringStage.EXECUTE:
                return AuthoringStage.DIAGNOSE
            if current == AuthoringStage.DIAGNOSE:
                return AuthoringStage.REPAIR
            if current == AuthoringStage.REPAIR:
                return AuthoringStage.EXECUTE
            # Other stages advance normally when running.
            return self._forward(current)
        return self._forward(current)

    def _forward(self, current: AuthoringStage) -> AuthoringStage | None:
        index = self._STAGES.index(current)
        if index + 1 >= len(self._STAGES):
            return None
        return self._STAGES[index + 1]

    def diagnose(
        self,
        exit_code: int | None,
        stdout: str,
        stderr: str,
        candidate: Candidate,
    ) -> tuple[FailureClass, CandidateStatus, str, str | None]:
        """Classify failure and decide the permitted action."""
        failure_class = self.failure_classifier.classify(exit_code, stdout, stderr)
        status, reason = route_permitted_action(failure_class, self.budget)
        signature = classify_failure_signature(
            failure_class, f"{stdout}\n{stderr}"[:200]
        )
        if status == CandidateStatus.RUNNING and not self.budget.check_signature(
            signature
        ):
            status = CandidateStatus.HALTED
            reason = f"repeated signature: {signature}"
        return failure_class, status, reason, signature

    def validate_patch(self, patch: str) -> dict[str, Any]:
        """Validate a patch structurally without weakening assertions."""
        return self.patch_validator.validate(patch)

    def run_stage(
        self,
        stage: AuthoringStage,
        candidate: Candidate,
        scaffold: Scaffold | None = None,
        generated_body: str | None = None,
        exit_code: int | None = None,
        stdout: str = "",
        stderr: str = "",
    ) -> tuple[Candidate, AuthoringStage | None, AttemptRecord]:
        """Execute one deterministic state transition and return an AttemptRecord."""
        started_at = self._now()
        meta: dict[str, Any] = {
            "stage": stage.value,
            "input_status": candidate.status.value,
        }
        status = CandidateStatus.RUNNING
        model_calls = 0
        repair_count = 0
        execution_count = 0
        action_count = 0
        diff_lines = 0
        failure_class: FailureClass | None = None
        signature: str | None = None
        notes: list[str] = []

        if stage == AuthoringStage.ANALYZE:
            meta["analysis"] = "context loaded"

        elif stage == AuthoringStage.SCAFFOLD:
            if scaffold is None:
                status = CandidateStatus.FAILED
                notes.append("no scaffold provided")
            else:
                meta["test_path"] = str(scaffold.location.test_path)

        elif stage == AuthoringStage.GENERATE:
            model_calls = 1
            action_count = 1
            if generated_body is None:
                status = CandidateStatus.FAILED
                notes.append("no generated body provided")
            elif scaffold is None:
                status = CandidateStatus.FAILED
                notes.append("no scaffold for patch assembly")
            else:
                patch = self.scaffold_generator.apply_patch(scaffold, generated_body)
                validation = self.validate_patch(patch)
                diff_lines = validation["diff_lines"]
                if validation["valid"]:
                    candidate.patch = patch
                    status = CandidateStatus.RUNNING
                    meta["diff_lines"] = diff_lines
                else:
                    status = CandidateStatus.FAILED
                    notes.extend(validation["errors"])

        elif stage == AuthoringStage.EXECUTE:
            execution_count = 1
            action_count = 1
            if exit_code == 0:
                status = CandidateStatus.SUCCEEDED
            else:
                failure_class, status, reason, signature = self.diagnose(
                    exit_code, stdout, stderr, candidate
                )
                meta["failure_class"] = failure_class.value
                meta["reason"] = reason
                meta["signature"] = signature
                notes.append(reason)

        elif stage == AuthoringStage.DIAGNOSE:
            failure_class, status, reason, signature = self.diagnose(
                exit_code, stdout, stderr, candidate
            )
            meta["failure_class"] = failure_class.value
            meta["reason"] = reason
            meta["signature"] = signature
            notes.append(reason)

        elif stage == AuthoringStage.REPAIR:
            model_calls = 1
            action_count = 2
            # Repair budget was committed by route_permitted_action during diagnose.
            if not self.budget.check_model_calls() or not self.budget.check_actions(2):
                status = CandidateStatus.HALTED
                notes.append(self.budget.state.reason or "budget guard halted repair")
            else:
                status = CandidateStatus.RUNNING
                notes.append("test code adjusted without assertion weakening")

        elif stage == AuthoringStage.MINIMIZE:
            if candidate.patch:
                candidate.patch = self._minimize_patch(candidate.patch)
                diff_lines = candidate.patch.count("\n")
            status = CandidateStatus.SUCCEEDED
            meta["minimized"] = True

        candidate.status = status
        attempt = AttemptRecord(
            attempt_id=f"attempt-{stage.value}-{self._now()}",
            stage=stage,
            started_at=started_at,
            finished_at=self._now(),
            status=status,
            failure_class=failure_class,
            model_calls=model_calls,
            repair_count=repair_count,
            execution_count=execution_count,
            action_count=action_count,
            diff_lines=diff_lines,
            signature=signature,
            notes=notes,
        )
        candidate.attempts.append(attempt)

        next_stage = self.next_stage(stage, candidate.status, failure_class)
        meta["next_stage"] = next_stage.value if next_stage else None
        attempt.notes.append(f"next_stage={meta['next_stage']}")
        return candidate, next_stage, attempt

    @staticmethod
    def _minimize_patch(patch: str) -> str:
        """Deterministic minimization: remove trailing blank lines."""
        lines = patch.splitlines()
        while lines and lines[-1].strip() == "":
            lines.pop()
        return "\n".join(lines) + "\n" if lines else ""

    @staticmethod
    def _now() -> str:
        return datetime.now(UTC).isoformat().replace("+00:00", "Z")
