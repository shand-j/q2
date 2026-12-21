"""Bounded exploratory charters with safe targets and chronological evidence."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from qaas.proposals.models import (
    CandidateStatus,
    EvidenceLink,
    ExplorationCharter,
    ExplorationResult,
    ExplorationStep,
    ToolCall,
)
from qaas.proposals.tools import ToolRegistry


class ForbiddenActionError(Exception):
    """Raised when an exploratory step violates a forbidden action."""


class ExploratoryWorker:
    """Run a bounded exploratory charter and produce chronological evidence."""

    def __init__(
        self,
        charter: ExplorationCharter,
        tool_registry: ToolRegistry,
    ) -> None:
        self.charter = charter
        self.registry = tool_registry
        self.steps: list[ExplorationStep] = []
        self._action_count = 0
        self._start = datetime.now(UTC)

    def _check_budget(self) -> bool:
        if self._action_count >= self.charter.max_actions:
            return False
        elapsed = (datetime.now(UTC) - self._start).total_seconds()
        return elapsed < self.charter.max_wall_seconds

    def _is_forbidden(self, action: str) -> bool:
        lowered = action.lower()
        return any(
            forbidden.lower() in lowered for forbidden in self.charter.forbidden_actions
        )

    async def step(
        self,
        action: str,
        target: str | None = None,
        observation: str | None = None,
        oracle_passed: bool | None = None,
        tool_call: ToolCall | None = None,
    ) -> ExplorationStep:
        """Record one chronological exploration step."""
        if not self._check_budget():
            raise ForbiddenActionError("exploration budget exhausted")
        if self._is_forbidden(action):
            step = ExplorationStep(
                step_id=f"{self.charter.charter_id}-{len(self.steps)}",
                sequence=len(self.steps),
                action=action,
                target=target,
                observation=observation,
                confirmed=False,
                oracle_passed=False,
                forbidden=True,
            )
            self.steps.append(step)
            raise ForbiddenActionError(f"forbidden action: {action}")

        confirmed = False
        if tool_call is not None:
            auth = self.registry.authorize(tool_call)
            if not auth.allowed:
                raise ForbiddenActionError(f"unauthorized tool call: {auth.reason}")
            confirmed = True

        step = ExplorationStep(
            step_id=f"{self.charter.charter_id}-{len(self.steps)}",
            sequence=len(self.steps),
            action=action,
            target=target,
            observation=observation,
            confirmed=confirmed,
            oracle_passed=oracle_passed,
            forbidden=False,
            evidence_id=tool_call.evidence_id if tool_call else None,
        )
        self.steps.append(step)
        self._action_count += 1
        return step

    async def run_synthetic(
        self,
        reproduction_available: bool = True,
    ) -> ExplorationResult:
        """Run a deterministic synthetic exploration for tests and qualification."""
        try:
            await self.step(
                action="navigate to safe target",
                target=self.charter.safe_target,
                observation="landing page loaded",
            )
            await self.step(
                action="perform journey",
                target=self.charter.journey,
                observation="expected control visible",
            )
            await self.step(
                action="inject reproducible defect trigger",
                target=self.charter.journey,
                observation="defect reproduced",
                oracle_passed=reproduction_available,
            )
            unconfirmed = [
                "visual anomaly observed",
                "console error observed",
            ]
            candidate_reproduction = (
                f"curl -X GET {self.charter.safe_target}/repro"
                if reproduction_available
                else None
            )
            if not reproduction_available:
                return ExplorationResult(
                    charter=self.charter,
                    status=CandidateStatus.HALTED,
                    steps=list(self.steps),
                    candidate_reproduction=None,
                    unconfirmed_observations=unconfirmed,
                    evidence_links=[
                        EvidenceLink(
                            evidence_id="ev-exploration-001",
                            evidence_type="exploration_log",
                            description="chronological exploration log",
                            uri="evidence://ev-exploration-001",
                        )
                    ],
                )
            return ExplorationResult(
                charter=self.charter,
                status=CandidateStatus.SUCCEEDED,
                steps=list(self.steps),
                candidate_reproduction=candidate_reproduction,
                unconfirmed_observations=unconfirmed,
                evidence_links=[
                    EvidenceLink(
                        evidence_id="ev-exploration-001",
                        evidence_type="exploration_log",
                        description="chronological exploration log",
                        uri="evidence://ev-exploration-001",
                    )
                ],
            )
        except ForbiddenActionError:
            return ExplorationResult(
                charter=self.charter,
                status=CandidateStatus.HALTED,
                steps=list(self.steps),
                candidate_reproduction=None,
                unconfirmed_observations=["halted by forbidden action or budget"],
            )

    def summarize(self) -> dict[str, Any]:
        """Return a JSON-serializable summary."""
        return {
            "charter_id": self.charter.charter_id,
            "steps": len(self.steps),
            "actions_used": self._action_count,
            "budget_actions": self.charter.max_actions,
            "budget_seconds": self.charter.max_wall_seconds,
            "forbidden_actions": self.charter.forbidden_actions,
        }
