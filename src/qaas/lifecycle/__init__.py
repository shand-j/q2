"""Engagement lifecycle: export, restore, handover, closure, and teardown (PRD-014)."""

from __future__ import annotations

from qaas.lifecycle.adapters import SyntheticLifecycleBackend
from qaas.lifecycle.closure import ClosureExecutor, ClosureReport
from qaas.lifecycle.crypto import (
    ExportEncryptionService,
    SyntheticEncryptionService,
    generate_export_key,
)
from qaas.lifecycle.export import LifecycleExporter
from qaas.lifecycle.handover import HandoverPackage, HandoverPackageBuilder
from qaas.lifecycle.models import (
    ExportedClass,
    ExportedObject,
    ExportEncryptionEnvelope,
    IdentityKind,
    IdentityRevocation,
    LifecycleExportManifest,
    ObjectStatus,
    RedactionReason,
    ResidualResource,
    ResourceAction,
    ResourceInventory,
    ResourceKind,
    RestoreVerification,
    RetentionDecision,
    SupportAccessTerm,
)
from qaas.lifecycle.ports import (
    ConfigReference,
    ConsultantPort,
    DeploymentPort,
    EventPort,
    EvidencePort,
    IdentityEntry,
    KnowledgePort,
    LifecyclePorts,
    NativeArtifact,
    OpsPort,
    OrchestrationPort,
    ProposalMetadata,
    RunMetadata,
    ScheduleEntry,
    TeardownAction,
)
from qaas.lifecycle.reconcile import ResourceReconciler
from qaas.lifecycle.restore import LifecycleRestorer
from qaas.lifecycle.sign import (
    compute_manifest_digest,
    sign_manifest,
    verify_manifest,
)

__all__ = [
    "ClosureExecutor",
    "ClosureReport",
    "ConfigReference",
    "ConsultantPort",
    "DeploymentPort",
    "EventPort",
    "EvidencePort",
    "ExportEncryptionEnvelope",
    "ExportEncryptionService",
    "ExportedClass",
    "ExportedObject",
    "HandoverPackage",
    "HandoverPackageBuilder",
    "IdentityEntry",
    "IdentityKind",
    "IdentityRevocation",
    "KnowledgePort",
    "LifecycleExportManifest",
    "LifecycleExporter",
    "LifecyclePorts",
    "LifecycleRestorer",
    "NativeArtifact",
    "ObjectStatus",
    "OpsPort",
    "OrchestrationPort",
    "ProposalMetadata",
    "RedactionReason",
    "ResidualResource",
    "ResourceAction",
    "ResourceInventory",
    "ResourceKind",
    "ResourceReconciler",
    "RestoreVerification",
    "RetentionDecision",
    "RunMetadata",
    "ScheduleEntry",
    "SupportAccessTerm",
    "SyntheticEncryptionService",
    "SyntheticLifecycleBackend",
    "TeardownAction",
    "compute_manifest_digest",
    "generate_export_key",
    "sign_manifest",
    "verify_manifest",
]
