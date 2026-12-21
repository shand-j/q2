"""Abstract ports for PRD-013 evaluation, execution, and release backends."""

from __future__ import annotations

from typing import Any, Protocol

from qaas.qualification.models import (
    ApprovalRef,
    BudgetEnvelope,
    EvaluationTask,
    ExperimentConfig,
    RawOutcome,
    RehearsalReport,
)


class EvaluationRunnerPort(Protocol):
    """Port that executes one evaluation task under a given config and budget."""

    async def run_task(
        self,
        task: EvaluationTask,
        config: ExperimentConfig,
        repetition: int,
    ) -> RawOutcome:
        """Run one repetition and return a raw, independently scored outcome."""


class ExecutionBackendPort(Protocol):
    """Port for sandboxed test execution used during evaluation."""

    async def run_command(
        self,
        command: str,
        environment: dict[str, str] | None,
        budget: BudgetEnvelope,
    ) -> dict[str, Any]:
        """Run a command under the given environment and budget."""


class InferenceBackendPort(Protocol):
    """Port for bounded inference calls used by agent configurations."""

    async def structured_request(
        self,
        task_id: str,
        messages: list[dict[str, str]],
        output_schema: dict[str, Any],
        budget: BudgetEnvelope,
    ) -> dict[str, Any]:
        """Run a structured inference request and return parsed content."""


class EvidenceBackendPort(Protocol):
    """Port for storing and retrieving evaluation evidence."""

    async def store(self, key: str, payload: dict[str, Any]) -> None:
        """Store an evidence payload."""

    async def retrieve(self, key: str) -> dict[str, Any] | None:
        """Retrieve an evidence payload."""


class ConsultantBackendPort(Protocol):
    """Port for consultant runbook access during rehearsals."""

    async def runbook_steps(self, runbook_id: str) -> list[dict[str, Any]]:
        """Return the steps of a named runbook."""

    async def validate_connector_combination(self, connectors: list[str]) -> bool:
        """Return True if the connector combination is supported."""


class RehearsalBackendPort(Protocol):
    """Port for second-consultant clean-environment rehearsals."""

    async def deploy_fresh_instance(
        self,
        consultant_id: str,
        connector_combination: tuple[str, ...],
    ) -> str:
        """Deploy a fresh synthetic instance and return its ID."""

    async def run_smoke_tests(self, instance_id: str) -> bool:
        """Run synthetic smoke tests against the instance."""

    async def export_instance(self, instance_id: str) -> str:
        """Export the instance and return a manifest reference."""

    async def restore_instance(
        self,
        target_instance_id: str,
        manifest_ref: str,
    ) -> bool:
        """Restore the manifest into a fresh instance."""

    async def teardown_instance(self, instance_id: str) -> bool:
        """Tear down the instance and report whether it is clean."""

    async def list_orphan_resources(self, instance_id: str) -> list[str]:
        """Return any remaining resources after teardown."""

    def report(self, consultant_id: str, instance_id: str) -> RehearsalReport:
        """Return a rehearsal report for the instance."""


class AuthorizerPort(Protocol):
    """Port for fail-closed authorization of promotion/rollback actions."""

    async def is_approved(
        self,
        action: str,
        approval_refs: tuple[ApprovalRef, ...],
    ) -> bool:
        """Return True only when every required approval is valid and signed."""


class QualificationPorts(Protocol):
    """Aggregate of all backend ports required by the qualification system."""

    runner: EvaluationRunnerPort
    execution: ExecutionBackendPort
    inference: InferenceBackendPort
    evidence: EvidenceBackendPort
    consultant: ConsultantBackendPort
    rehearsal: RehearsalBackendPort
    authorizer: AuthorizerPort


class QualificationPortGroup:
    """Concrete container implementing the aggregate port protocol."""

    def __init__(
        self,
        runner: EvaluationRunnerPort,
        execution: ExecutionBackendPort,
        inference: InferenceBackendPort,
        evidence: EvidenceBackendPort,
        consultant: ConsultantBackendPort,
        rehearsal: RehearsalBackendPort,
        authorizer: AuthorizerPort,
    ) -> None:
        self.runner = runner
        self.execution = execution
        self.inference = inference
        self.evidence = evidence
        self.consultant = consultant
        self.rehearsal = rehearsal
        self.authorizer = authorizer
