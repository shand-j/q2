"""Optional adapter boundaries for OpenHands, LangGraph, and deterministic generators.

These adapters are synthetic boundaries; no real agent framework is required.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from qaas.proposals.models import (
    AgentMode,
    AuthoringProfile,
    Candidate,
    CandidateStatus,
    Task,
)


class AgentAdapter(ABC):
    """Boundary for an optional agentic worker (OpenHands, LangGraph, etc.)."""

    @abstractmethod
    async def run(
        self,
        task: Task,
        profile: AuthoringProfile,
        mode: AgentMode,
        budget_snapshot: dict[str, Any],
    ) -> Candidate:
        """Run the bounded agent worker and return a candidate."""


class FakeOpenHandsAdapter(AgentAdapter):
    """Synthetic OpenHands adapter that never talks to a real agent server."""

    async def run(
        self,
        task: Task,
        profile: AuthoringProfile,
        mode: AgentMode,
        budget_snapshot: dict[str, Any],
    ) -> Candidate:
        """Return a synthetic OpenHands candidate without real agent calls."""
        if not profile.agent_authoring:
            return Candidate(
                candidate_id=f"fake-openhands-{task.task_id}",
                mode=mode,
                status=CandidateStatus.HALTED,
                patch=None,
                findings=["synthetic OpenHands finding"],
                commands=["synthetic test command"],
                attempts=[],
            )
        return Candidate(
            candidate_id=f"fake-openhands-{task.task_id}",
            mode=mode,
            status=CandidateStatus.SUCCEEDED,
            patch="# Synthetic OpenHands patch\n",
            findings=["synthetic OpenHands finding"],
            commands=["synthetic test command"],
            attempts=[],
        )


class FakeLangGraphAdapter(AgentAdapter):
    """Synthetic LangGraph worker-local state adapter."""

    async def run(
        self,
        task: Task,
        profile: AuthoringProfile,
        mode: AgentMode,
        budget_snapshot: dict[str, Any],
    ) -> Candidate:
        """Return a synthetic LangGraph candidate without real agent calls."""
        if not profile.agent_authoring:
            return Candidate(
                candidate_id=f"fake-langgraph-{task.task_id}",
                mode=mode,
                status=CandidateStatus.HALTED,
                patch=None,
                findings=["synthetic LangGraph finding"],
                commands=["synthetic test command"],
                attempts=[],
            )
        return Candidate(
            candidate_id=f"fake-langgraph-{task.task_id}",
            mode=mode,
            status=CandidateStatus.SUCCEEDED,
            patch="# Synthetic LangGraph patch\n",
            findings=["synthetic LangGraph finding"],
            commands=["synthetic test command"],
            attempts=[],
        )


class DeterministicGeneratorAdapter(ABC):
    """Boundary for deterministic/specialist generators (Keploy, Schemathesis, etc.)."""

    @abstractmethod
    async def generate(self, task: Task, profile: AuthoringProfile) -> Candidate:
        """Run a deterministic generator and return a candidate."""


class FakeDeterministicGenerator(DeterministicGeneratorAdapter):
    """Synthetic deterministic generator for qualification."""

    async def generate(self, task: Task, profile: AuthoringProfile) -> Candidate:
        """Return a synthetic deterministic candidate without a real generator."""
        return Candidate(
            candidate_id=f"fake-deterministic-{task.task_id}",
            mode=AgentMode.DETERMINISTIC,
            status=CandidateStatus.SUCCEEDED,
            patch="# Synthetic deterministic patch\n",
            findings=[],
            commands=[],
            attempts=[],
        )


class AdapterFactory:
    """Factory for optional agent and generator adapters."""

    def __init__(self) -> None:
        self._agent_adapters: dict[str, AgentAdapter] = {
            "fake_openhands": FakeOpenHandsAdapter(),
            "fake_langgraph": FakeLangGraphAdapter(),
        }
        self._generator_adapters: dict[str, DeterministicGeneratorAdapter] = {
            "fake_deterministic": FakeDeterministicGenerator(),
        }

    def get_agent_adapter(self, name: str) -> AgentAdapter:
        """Return a synthetic agent adapter by name."""
        if name not in self._agent_adapters:
            msg = f"agent adapter {name!r} is not registered"
            raise ValueError(msg)
        return self._agent_adapters[name]

    def get_generator_adapter(self, name: str) -> DeterministicGeneratorAdapter:
        """Return a deterministic generator adapter by name."""
        if name not in self._generator_adapters:
            msg = f"generator adapter {name!r} is not registered"
            raise ValueError(msg)
        return self._generator_adapters[name]

    def register_agent_adapter(self, name: str, adapter: AgentAdapter) -> None:
        """Register a custom agent adapter boundary."""
        self._agent_adapters[name] = adapter

    def register_generator_adapter(
        self, name: str, adapter: DeterministicGeneratorAdapter
    ) -> None:
        """Register a custom deterministic generator adapter boundary."""
        self._generator_adapters[name] = adapter
