"""Synthetic in-memory backend adapters for lifecycle rehearsals and tests."""
# ruff: noqa: D102

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from typing import Any

from qaas.contracts.canonical import sha256_digest
from qaas.lifecycle.models import ResourceKind
from qaas.lifecycle.ports import (
    ConfigReference,
    IdentityEntry,
    NativeArtifact,
    ProposalMetadata,
    RunMetadata,
    ScheduleEntry,
)


class SyntheticDeploymentAdapter:
    """In-memory Railway-like deployment adapter."""

    def __init__(self) -> None:
        self.project_id: str | None = None
        self.services: set[str] = set()
        self.databases: set[str] = set()
        self.buckets: set[str] = set()
        self.volumes: set[str] = set()
        self.variables: set[str] = set()
        self.domains: set[str] = set()
        self.tokens: set[str] = set()
        self.deployments: set[str] = set()
        self.schedules: dict[str, ScheduleEntry] = {}
        self.webhooks_enabled: bool = True
        self.deletion_refusals: set[tuple[str, str]] = set()

    async def get_project_id(self, instance_id: str) -> str | None:
        return self.project_id

    async def list_services(self, instance_id: str) -> list[str]:
        return sorted(self.services)

    async def list_databases(self, instance_id: str) -> list[str]:
        return sorted(self.databases)

    async def list_buckets(self, instance_id: str) -> list[str]:
        return sorted(self.buckets)

    async def list_volumes(self, instance_id: str) -> list[str]:
        return sorted(self.volumes)

    async def list_variables(self, instance_id: str) -> list[str]:
        return sorted(self.variables)

    async def list_domains(self, instance_id: str) -> list[str]:
        return sorted(self.domains)

    async def list_tokens(self, instance_id: str) -> list[str]:
        return sorted(self.tokens)

    async def list_deployments(self, instance_id: str) -> list[str]:
        return sorted(self.deployments)

    async def list_schedules(self, instance_id: str) -> list[ScheduleEntry]:
        return list(self.schedules.values())

    async def disable_schedule(self, instance_id: str, schedule_id: str) -> bool:
        if schedule_id in self.schedules:
            entry = self.schedules[schedule_id]
            self.schedules[schedule_id] = ScheduleEntry(
                schedule_id=entry.schedule_id, enabled=False, kind=entry.kind
            )
            return True
        return False

    async def disable_webhooks(self, instance_id: str) -> bool:
        self.webhooks_enabled = False
        return True

    async def delete_resource(
        self, instance_id: str, kind: ResourceKind, resource_id: str
    ) -> bool:
        if (kind.value, resource_id) in self.deletion_refusals:
            return False
        attr_name = f"{kind.value}s"
        if attr_name == "schedules":
            if resource_id in self.schedules:
                del self.schedules[resource_id]
                return True
            return False
        container = getattr(self, attr_name, None)
        if isinstance(container, set) and resource_id in container:
            container.discard(resource_id)
            return True
        if isinstance(container, dict) and resource_id in container:
            del container[resource_id]
            return True
        return False


class SyntheticEvidenceAdapter:
    """In-memory evidence/artifact/hold adapter."""

    def __init__(self) -> None:
        self.evidence: dict[str, bytes] = {}
        self.artifacts: dict[str, NativeArtifact] = {}
        self.blobs: dict[str, bytes] = {}
        self.holds: list[dict[str, Any]] = []
        self.retention: list[dict[str, Any]] = []
        self.reports: list[dict[str, Any]] = []

    async def list_evidence_ids(self, instance_id: str) -> list[str]:
        return sorted(self.evidence.keys())

    async def get_evidence_bytes(self, instance_id: str, evidence_id: str) -> bytes:
        return self.evidence.get(evidence_id, b"")

    async def list_artifacts(self, instance_id: str) -> list[NativeArtifact]:
        return list(self.artifacts.values())

    async def get_artifact_bytes(self, storage_key: str) -> bytes:
        return self.blobs.get(storage_key, b"")

    async def list_holds(self, instance_id: str) -> list[dict[str, Any]]:
        return list(self.holds)

    async def list_retention_decisions(self, instance_id: str) -> list[dict[str, Any]]:
        return list(self.retention)

    async def list_reports(self, instance_id: str) -> list[dict[str, Any]]:
        return list(self.reports)

    def seed_artifact(
        self,
        instance_id: str,
        artifact_id: str,
        data: bytes,
        *,
        storage_key: str | None = None,
    ) -> None:
        key = storage_key or f"s3://{instance_id}/artifacts/{artifact_id}"
        artifact = NativeArtifact(
            artifact_id=artifact_id,
            storage_key=key,
            digest=sha256_digest(data),
            size_bytes=len(data),
        )
        self.artifacts[artifact_id] = artifact
        self.blobs[key] = data

    def seed_evidence_bundle(
        self, instance_id: str, evidence_id: str, document: Any
    ) -> None:
        payload = json.dumps(document, sort_keys=True).encode()
        self.evidence[evidence_id] = payload


class SyntheticKnowledgeAdapter:
    """In-memory knowledge record and relationship adapter."""

    def __init__(self) -> None:
        self.records: dict[str, bytes] = {}
        self.links: list[dict[str, Any]] = []
        self.checkpoints: list[dict[str, Any]] = []
        self.test_locations: list[dict[str, str]] = []

    async def list_test_locations(self, instance_id: str) -> list[dict[str, str]]:
        return list(self.test_locations)

    async def list_record_ids(self, instance_id: str) -> list[str]:
        return sorted(self.records.keys())

    async def list_links(self, instance_id: str) -> list[dict[str, Any]]:
        return list(self.links)

    async def list_checkpoints(self, instance_id: str) -> list[dict[str, Any]]:
        return list(self.checkpoints)

    async def get_record_bytes(self, instance_id: str, record_id: str) -> bytes:
        return self.records.get(record_id, b"")

    def seed_record(self, instance_id: str, record_id: str, document: Any) -> None:
        self.records[record_id] = json.dumps(document, sort_keys=True).encode()


class SyntheticEventAdapter:
    """In-memory event envelope adapter."""

    def __init__(self) -> None:
        self.events: dict[str, bytes] = {}

    async def list_event_ids(self, instance_id: str) -> list[str]:
        return sorted(self.events.keys())

    async def get_event_bytes(self, instance_id: str, event_id: str) -> bytes:
        return self.events.get(event_id, b"")

    def seed_event(self, instance_id: str, event_id: str, document: Any) -> None:
        self.events[event_id] = json.dumps(document, sort_keys=True).encode()


class SyntheticOrchestrationAdapter:
    """In-memory Temporal/sandbox adapter."""

    def __init__(self) -> None:
        self.runs: list[RunMetadata] = []
        self.proposals: list[ProposalMetadata] = []
        self.sandboxes: set[str] = set()
        self.workflows: set[str] = set()
        self.sandbox_deletion_refusals: set[str] = set()
        self.workflow_deletion_refusals: set[str] = set()

    async def list_active_runs(self, instance_id: str) -> list[RunMetadata]:
        return list(self.runs)

    async def list_proposals(self, instance_id: str) -> list[ProposalMetadata]:
        return list(self.proposals)

    async def list_sandboxes(self, instance_id: str) -> list[str]:
        return sorted(self.sandboxes)

    async def destroy_sandbox(self, instance_id: str, sandbox_id: str) -> bool:
        if sandbox_id in self.sandbox_deletion_refusals:
            return False
        if sandbox_id in self.sandboxes:
            self.sandboxes.discard(sandbox_id)
            return True
        return True

    async def cancel_run(self, instance_id: str, run_id: str) -> bool:
        self.runs = [r for r in self.runs if r.run_id != run_id]
        return True

    async def drain_workflows(self, instance_id: str, timeout_seconds: float) -> bool:
        self.workflows.clear()
        return True

    async def terminate_workflow(self, instance_id: str, workflow_id: str) -> bool:
        if workflow_id in self.workflow_deletion_refusals:
            return False
        self.workflows.discard(workflow_id)
        return True

    async def cancel_workflow(self, instance_id: str, workflow_id: str) -> bool:
        if workflow_id in self.workflow_deletion_refusals:
            return False
        self.workflows.discard(workflow_id)
        return True

    async def list_workflows(self, instance_id: str) -> list[str]:
        return sorted(self.workflows)


class SyntheticConsultantAdapter:
    """In-memory consultant launch/playbook/identity adapter."""

    def __init__(self) -> None:
        self.playbooks: list[dict[str, Any]] = []
        self.configs: list[ConfigReference] = []
        self.identities: dict[str, IdentityEntry] = {}

    async def list_playbooks(self, instance_id: str) -> list[dict[str, Any]]:
        return list(self.playbooks)

    async def list_config_references(self, instance_id: str) -> list[ConfigReference]:
        return list(self.configs)

    async def list_identities(self, instance_id: str) -> list[IdentityEntry]:
        return list(self.identities.values())

    async def revoke_identity(self, instance_id: str, identity_id: str) -> bool:
        if identity_id in self.identities:
            del self.identities[identity_id]
            return True
        return False


class SyntheticOpsAdapter:
    """In-memory runbook adapter."""

    def __init__(self) -> None:
        self.runbooks: dict[str, bytes] = {}

    async def list_runbooks(self, instance_id: str) -> list[str]:
        return sorted(self.runbooks.keys())

    async def get_runbook_bytes(self, instance_id: str, runbook_id: str) -> bytes:
        return self.runbooks.get(runbook_id, b"")

    def seed_runbook(self, instance_id: str, runbook_id: str, content: bytes) -> None:
        self.runbooks[runbook_id] = content


class SyntheticLifecycleBackend:
    """Aggregate synthetic backend with all lifecycle ports and audit/authorization."""

    def __init__(
        self,
        *,
        authorizer: Callable[..., Awaitable[bool]] | None = None,
        audit_sink: Callable[..., Awaitable[None]] | None = None,
    ) -> None:
        self.deployment = SyntheticDeploymentAdapter()
        self.evidence = SyntheticEvidenceAdapter()
        self.knowledge = SyntheticKnowledgeAdapter()
        self.events = SyntheticEventAdapter()
        self.orchestration = SyntheticOrchestrationAdapter()
        self.consultant = SyntheticConsultantAdapter()
        self.ops = SyntheticOpsAdapter()
        self._authorizer = authorizer
        self._audit_sink = audit_sink
        self.audit_log: list[dict[str, Any]] = []

    async def is_authorized(
        self,
        instance_id: str,
        actor: str,
        action: str,
        *,
        approval_ref: str | None = None,
    ) -> bool:
        if self._authorizer is not None:
            result = self._authorizer(instance_id, actor, action, approval_ref)
            if hasattr(result, "__await__"):
                return await result
            return bool(result)
        return False

    async def record_audit(self, instance_id: str, event: dict[str, Any]) -> None:
        entry = {"instance_id": instance_id, **event}
        self.audit_log.append(entry)
        if self._audit_sink is not None:
            await self._audit_sink(instance_id, event)
