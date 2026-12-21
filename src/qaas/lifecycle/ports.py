"""Abstract backend ports for lifecycle operations (synthetic or real adapters)."""
# ruff: noqa: D102

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol

from qaas.lifecycle.models import (
    ResourceKind,
)


@dataclass(frozen=True)
class TestLocation:
    """A discovered test code location."""

    location_id: str
    path: str
    revision: str
    digest: str


@dataclass(frozen=True)
class NativeArtifact:
    """Reference to a native artifact object."""

    artifact_id: str
    storage_key: str
    digest: str
    size_bytes: int


@dataclass(frozen=True)
class RunMetadata:
    """Minimal run/proposal metadata for export."""

    run_id: str
    event_id: str | None
    status: str
    run_spec_sha256: str
    started_at: str


@dataclass(frozen=True)
class ProposalMetadata:
    """Proposal metadata for export."""

    proposal_id: str
    run_id: str
    status: str
    created_at: str


@dataclass(frozen=True)
class ConfigReference:
    """A configuration reference with schema version."""

    config_id: str
    schema_version: str
    config_type: str
    ref: str


@dataclass(frozen=True)
class ScheduleEntry:
    """One scheduled activation entry."""

    schedule_id: str
    enabled: bool
    kind: str


@dataclass(frozen=True)
class IdentityEntry:
    """One identity that can be revoked."""

    identity_id: str
    kind: str
    owner: str


@dataclass(frozen=True)
class ResourceEntry:
    """One live resource for reconciliation."""

    resource_id: str
    kind: ResourceKind
    managed: bool
    owner: str | None = None


@dataclass(frozen=True)
class TeardownAction:
    """Result of one reconciliation action."""

    resource_id: str
    kind: ResourceKind
    action: str
    success: bool
    detail: str


class DeploymentPort(Protocol):
    """Deployment/infrastructure inventory and control port."""

    async def get_project_id(self, instance_id: str) -> str | None:
        """Return the Railway project ID for an instance, if any."""
        ...

    async def list_services(self, instance_id: str) -> list[str]: ...

    async def list_databases(self, instance_id: str) -> list[str]: ...

    async def list_buckets(self, instance_id: str) -> list[str]: ...

    async def list_volumes(self, instance_id: str) -> list[str]: ...

    async def list_variables(self, instance_id: str) -> list[str]: ...

    async def list_domains(self, instance_id: str) -> list[str]: ...

    async def list_tokens(self, instance_id: str) -> list[str]: ...

    async def list_deployments(self, instance_id: str) -> list[str]: ...

    async def list_schedules(self, instance_id: str) -> list[ScheduleEntry]: ...

    async def disable_schedule(self, instance_id: str, schedule_id: str) -> bool: ...

    async def disable_webhooks(self, instance_id: str) -> bool: ...

    async def delete_resource(
        self, instance_id: str, kind: ResourceKind, resource_id: str
    ) -> bool: ...


class EvidencePort(Protocol):
    """Evidence bundle, artifact, hold, and retention port."""

    async def list_evidence_ids(self, instance_id: str) -> list[str]: ...

    async def get_evidence_bytes(self, instance_id: str, evidence_id: str) -> bytes: ...

    async def list_artifacts(self, instance_id: str) -> list[NativeArtifact]: ...

    async def get_artifact_bytes(self, storage_key: str) -> bytes: ...

    async def list_holds(self, instance_id: str) -> list[dict[str, Any]]: ...

    async def list_retention_decisions(
        self, instance_id: str
    ) -> list[dict[str, Any]]: ...

    async def list_reports(self, instance_id: str) -> list[dict[str, Any]]: ...


class KnowledgePort(Protocol):
    """Knowledge record and relationship port."""

    async def list_record_ids(self, instance_id: str) -> list[str]: ...

    async def list_links(self, instance_id: str) -> list[dict[str, Any]]: ...

    async def list_checkpoints(self, instance_id: str) -> list[dict[str, Any]]: ...

    async def get_record_bytes(self, instance_id: str, record_id: str) -> bytes: ...


class EventPort(Protocol):
    """Event envelope port."""

    async def list_event_ids(self, instance_id: str) -> list[str]: ...

    async def get_event_bytes(self, instance_id: str, event_id: str) -> bytes: ...


class OrchestrationPort(Protocol):
    """Temporal workflow and sandbox control port."""

    async def list_active_runs(self, instance_id: str) -> list[RunMetadata]: ...

    async def list_proposals(self, instance_id: str) -> list[ProposalMetadata]: ...

    async def list_sandboxes(self, instance_id: str) -> list[str]: ...

    async def destroy_sandbox(self, instance_id: str, sandbox_id: str) -> bool: ...

    async def cancel_run(self, instance_id: str, run_id: str) -> bool: ...

    async def drain_workflows(
        self, instance_id: str, timeout_seconds: float
    ) -> bool: ...

    async def terminate_workflow(self, instance_id: str, workflow_id: str) -> bool: ...

    async def cancel_workflow(self, instance_id: str, workflow_id: str) -> bool: ...

    async def list_workflows(self, instance_id: str) -> list[str]: ...


class ConsultantPort(Protocol):
    """Consultant launch/playbook port."""

    async def list_playbooks(self, instance_id: str) -> list[dict[str, Any]]: ...

    async def list_config_references(
        self, instance_id: str
    ) -> list[ConfigReference]: ...

    async def list_identities(self, instance_id: str) -> list[IdentityEntry]: ...

    async def revoke_identity(self, instance_id: str, identity_id: str) -> bool: ...


class OpsPort(Protocol):
    """Runbooks and operational metadata port."""

    async def list_runbooks(self, instance_id: str) -> list[str]: ...

    async def get_runbook_bytes(self, instance_id: str, runbook_id: str) -> bytes: ...


class LifecyclePorts(Protocol):
    """Aggregate of all backend ports required by lifecycle services."""

    deployment: DeploymentPort
    evidence: EvidencePort
    knowledge: KnowledgePort
    events: EventPort
    orchestration: OrchestrationPort
    consultant: ConsultantPort
    ops: OpsPort

    async def is_authorized(
        self,
        instance_id: str,
        actor: str,
        action: str,
        *,
        approval_ref: str | None = None,
    ) -> bool:
        """Fail-closed authorization check for consequential lifecycle actions."""
        ...

    async def record_audit(self, instance_id: str, event: dict[str, Any]) -> None: ...


class LifecyclePortGroup:
    """Concrete container implementing the aggregate port protocol."""

    def __init__(
        self,
        deployment: DeploymentPort,
        evidence: EvidencePort,
        knowledge: KnowledgePort,
        events: EventPort,
        orchestration: OrchestrationPort,
        consultant: ConsultantPort,
        ops: OpsPort,
        authorizer: Any | None = None,
        audit_sink: Any | None = None,
    ) -> None:
        self.deployment = deployment
        self.evidence = evidence
        self.knowledge = knowledge
        self.events = events
        self.orchestration = orchestration
        self.consultant = consultant
        self.ops = ops
        self._authorizer = authorizer
        self._audit_sink = audit_sink

    async def is_authorized(
        self,
        instance_id: str,
        actor: str,
        action: str,
        *,
        approval_ref: str | None = None,
    ) -> bool:
        if self._authorizer is None:
            return False
        return bool(await self._authorizer(instance_id, actor, action, approval_ref))

    async def record_audit(self, instance_id: str, event: dict[str, Any]) -> None:
        if self._audit_sink is not None:
            await self._audit_sink(instance_id, event)
