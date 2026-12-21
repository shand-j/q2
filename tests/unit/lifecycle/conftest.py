"""Fixtures for PRD-014 lifecycle unit tests."""

from __future__ import annotations

import pytest

from qaas.lifecycle.adapters import SyntheticLifecycleBackend
from qaas.lifecycle.closure import ClosureExecutor
from qaas.lifecycle.crypto import SyntheticEncryptionService
from qaas.lifecycle.export import LifecycleExporter
from qaas.lifecycle.handover import HandoverPackageBuilder
from qaas.lifecycle.models import ResourceInventory, ResourceKind
from qaas.lifecycle.ports import (
    ConfigReference,
    IdentityEntry,
    ProposalMetadata,
    RunMetadata,
    ScheduleEntry,
)
from qaas.lifecycle.reconcile import ResourceReconciler
from qaas.lifecycle.restore import LifecycleRestorer


@pytest.fixture
def signing_secret() -> str:
    return "a" * 64


@pytest.fixture
def instance_id() -> str:
    return "0193e1f0-1234-7abc-8def-0123456789ab"


@pytest.fixture
def actor() -> str:
    return "lifecycle-engineer-1"


@pytest.fixture
def approval_ref() -> str:
    return "approval-2026-014-001"


@pytest.fixture
def authorizer():
    async def _authorize(instance_id, actor, action, approval_ref):
        return approval_ref is not None and approval_ref.startswith("approval-")

    return _authorize


@pytest.fixture
def backend(authorizer):
    return SyntheticLifecycleBackend(authorizer=authorizer)


@pytest.fixture
def ports(backend):
    return backend


@pytest.fixture
def encryption_service(signing_secret):
    svc = SyntheticEncryptionService()
    svc.register_key("secret://qaas/export-key-1", bytes.fromhex(signing_secret))
    return svc


@pytest.fixture
def exporter(ports, signing_secret, encryption_service):
    return LifecycleExporter(
        ports,
        signing_secret_hex=signing_secret,
        encryption_service=encryption_service,
    )


@pytest.fixture
def restorer(ports, signing_secret, encryption_service):
    return LifecycleRestorer(
        ports,
        signing_secret_hex=signing_secret,
        encryption_service=encryption_service,
    )


@pytest.fixture
def handover_builder(ports, signing_secret):
    return HandoverPackageBuilder(ports, signing_secret_hex=signing_secret)


@pytest.fixture
def reconciler(ports):
    return ResourceReconciler(ports)


@pytest.fixture
def closure(ports, signing_secret):
    return ClosureExecutor(ports, signing_secret_hex=signing_secret)


@pytest.fixture
def seeded_instance(backend, instance_id):
    """Seed an instance with representative data across all ports."""
    backend.deployment.project_id = "railway-project-123"
    backend.deployment.services = {"api", "worker", "broker"}
    backend.deployment.databases = {"app-db", "temporal-db"}
    backend.deployment.buckets = {"artifacts-bucket"}
    backend.deployment.volumes = {"cache-vol"}
    backend.deployment.variables = {"RAILWAY_TOKEN", "DB_URL"}
    backend.deployment.domains = {"qe.example.com"}
    backend.deployment.tokens = {"consultant-token-1", "source-token-1"}
    backend.deployment.deployments = {"deploy-1", "deploy-2"}
    backend.deployment.schedules = {
        "sched-1": ScheduleEntry(schedule_id="sched-1", enabled=True, kind="cron"),
        "sched-2": ScheduleEntry(schedule_id="sched-2", enabled=True, kind="webhook"),
    }

    backend.knowledge.seed_record(
        instance_id, "krec-1", {"knowledge_id": "krec-1", "title": "Test pattern"}
    )
    backend.knowledge.links.append(
        {
            "src_knowledge_id": "krec-1",
            "dst_knowledge_id": "krec-2",
            "relationship": "depends_on",
        }
    )
    backend.knowledge.checkpoints.append(
        {"connector_id": "conn-1", "cursor": "c123", "version": 1}
    )
    backend.knowledge.test_locations = [
        {
            "location_id": "loc-1",
            "path": "tests/unit/test_example.py:42",
            "revision": "a" * 40,
            "digest": "sha256:" + "b" * 64,
        }
    ]

    backend.events.seed_event(
        instance_id, "evt-1", {"event_id": "evt-1", "event_type": "push"}
    )

    backend.orchestration.runs = [
        RunMetadata(
            run_id="run-1",
            event_id="evt-1",
            status="passed",
            run_spec_sha256="sha256:" + "c" * 64,
            started_at="2026-12-20T10:00:00Z",
        )
    ]
    backend.orchestration.proposals = [
        ProposalMetadata(
            proposal_id="prop-1",
            run_id="run-1",
            status="accepted",
            created_at="2026-12-20T10:05:00Z",
        )
    ]
    backend.orchestration.sandboxes = {"sandbox-1", "sandbox-2"}
    backend.orchestration.workflows = {"wf-1"}

    backend.evidence.seed_evidence_bundle(
        instance_id, "evid-1", {"evidence_id": "evid-1", "status": "finalized"}
    )
    backend.evidence.seed_artifact(instance_id, "art-1", b"artifact bytes")
    backend.evidence.holds.append(
        {
            "hold_id": "hold-1",
            "hold_type": "legal",
            "reason": "pending_review",
            "object_class": "evidence_bundle",
            "object_id": "evid-1",
            "retention_until": "2027-06-30T23:59:59Z",
        }
    )
    backend.evidence.retention.append(
        {
            "decision_id": "dec-1",
            "action": "retain",
            "reason": "audit",
            "object_class": "artifact",
            "object_id": "art-1",
            "retention_until": "2028-01-01T00:00:00Z",
        }
    )
    backend.evidence.reports.append({"report_id": "report-1", "title": "AT-014"})

    backend.consultant.playbooks.append(
        {
            "playbook_id": "pb-1",
            "kind": "regression",
            "title": "Regression playbook",
        }
    )
    backend.consultant.configs.append(
        ConfigReference(
            config_id="cfg-1",
            schema_version="1.1.0",
            config_type="runner_profile",
            ref="profiles://runner-1",
        )
    )
    backend.consultant.identities = {
        "consultant-1": IdentityEntry(
            identity_id="consultant-1", kind="consultant", owner="consultancy"
        ),
        "source-1": IdentityEntry(
            identity_id="source-1", kind="source", owner="client"
        ),
        "model-1": IdentityEntry(identity_id="model-1", kind="model", owner="client"),
        "railway-1": IdentityEntry(
            identity_id="railway-1", kind="railway", owner="consultancy"
        ),
    }

    backend.ops.seed_runbook(instance_id, "rb-1", b"Runbook content")

    return backend


@pytest.fixture
def inventory(instance_id):
    return ResourceInventory(
        instance_id=instance_id,
        expected_resources={
            ResourceKind.SERVICE: ["api", "worker", "broker"],
            ResourceKind.DATABASE: ["app-db", "temporal-db"],
            ResourceKind.BUCKET: ["artifacts-bucket"],
            ResourceKind.VOLUME: ["cache-vol"],
            ResourceKind.VARIABLE: ["RAILWAY_TOKEN", "DB_URL"],
            ResourceKind.DOMAIN: ["qe.example.com"],
            ResourceKind.TOKEN: ["consultant-token-1", "source-token-1"],
            ResourceKind.DEPLOYMENT: ["deploy-1", "deploy-2"],
            ResourceKind.SCHEDULE: ["sched-1", "sched-2"],
            ResourceKind.SANDBOX: ["sandbox-1", "sandbox-2"],
            ResourceKind.WORKFLOW: ["wf-1"],
        },
    )
