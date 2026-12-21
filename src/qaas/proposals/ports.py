"""Integration ports for inference, execution, and evidence."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from qaas.contracts.common import DataClassification
from qaas.inference.adapter import InferenceAdapter
from qaas.inference.models import StructuredOutputRequest
from qaas.proposals.models import EvidenceLink


class InferencePort(ABC):
    """Policy-checked adapter interface for PRD-008 inference."""

    @abstractmethod
    async def structured_request(
        self,
        task_id: str,
        run_id: str,
        task_type: str,
        output_schema: dict[str, Any],
        messages: list[dict[str, Any]],
        context_bundle_digest: str | None,
    ) -> dict[str, Any]:
        """Run a bounded structured chat completion."""


class InferenceAdapterPort(InferencePort):
    """Concrete port integrating the PRD-008 InferenceAdapter."""

    def __init__(self, adapter: InferenceAdapter) -> None:
        self.adapter = adapter

    async def structured_request(
        self,
        task_id: str,
        run_id: str,
        task_type: str,
        output_schema: dict[str, Any],
        messages: list[dict[str, Any]],
        context_bundle_digest: str | None,
    ) -> dict[str, Any]:
        """Run a bounded structured chat completion through the PRD-008 adapter."""
        request = StructuredOutputRequest(
            task_id=task_id,
            run_id=run_id,
            task_type=task_type,
            context_bundle_digest=context_bundle_digest,
            data_class=DataClassification.SYNTHETIC,
            output_schema=output_schema,
            messages=messages,
            estimated_input_tokens=sum(len(m.get("content", "")) for m in messages)
            // 4,
            estimated_cost_usd=0.01,
            estimated_time_seconds=5.0,
        )
        result = await self.adapter.complete_structured(request)
        return result.content or {}


class ExecutionPort(ABC):
    """Port for sandboxed test execution through PRD-004/Temporal."""

    @abstractmethod
    async def run_tests(
        self,
        command: str,
        task_id: str,
        run_id: str,
        environment: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Run a test command inside a fresh Railway Sandbox and return results."""


class InMemoryExecutionPort(ExecutionPort):
    """Deterministic fake execution port for unit tests."""

    def __init__(self, outcomes: dict[str, dict[str, Any]] | None = None) -> None:
        self.outcomes = outcomes or {}
        self.calls: list[dict[str, Any]] = []

    async def run_tests(
        self,
        command: str,
        task_id: str,
        run_id: str,
        environment: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Return a deterministic fake test result for the command."""
        call = {
            "command": command,
            "task_id": task_id,
            "run_id": run_id,
            "environment": environment,
        }
        self.calls.append(call)
        outcome = self.outcomes.get(
            command, {"exit_code": 0, "stdout": "", "stderr": ""}
        )
        return {
            "exit_code": outcome.get("exit_code", 0),
            "stdout": outcome.get("stdout", ""),
            "stderr": outcome.get("stderr", ""),
        }


class EvidencePort(ABC):
    """Port for evidence retention through PRD-005 evidence service."""

    @abstractmethod
    async def link(
        self,
        proposal_id: str,
        artifact_id: str,
        description: str,
    ) -> EvidenceLink:
        """Link a proposal to retained evidence."""


class InMemoryEvidencePort(EvidencePort):
    """Deterministic fake evidence port for unit tests."""

    def __init__(self) -> None:
        self.links: list[EvidenceLink] = []

    async def link(
        self,
        proposal_id: str,
        artifact_id: str,
        description: str,
    ) -> EvidenceLink:
        """Create an in-memory evidence link for tests."""
        import uuid

        link = EvidenceLink(
            evidence_id=str(uuid.uuid4()),
            evidence_type="synthetic",
            description=f"{description} (artifact={artifact_id})",
            uri=f"evidence://{artifact_id}",
        )
        self.links.append(link)
        return link
