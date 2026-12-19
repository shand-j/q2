"""Cohesive, permission-checked facade wiring all PRD-005 evidence components."""

from __future__ import annotations

from pathlib import Path

from qaas.contracts.adapter_spi import (
    Deadline,
    IdempotencyIdentity,
    OperationResult,
    StartRequest,
)
from qaas.contracts.common import RunStatus
from qaas.contracts.models import EvidenceBundle
from qaas.evidence.errors import CrossInstanceAccessError, ExportRootNotConfiguredError
from qaas.evidence.export_restore import (
    EXPORT_ROOT_ENV,
    EvidenceExporter,
    EvidenceRestorer,
    ExportManifest,
    RestoreReport,
    resolve_confined_export_path,
    resolve_export_root,
)
from qaas.evidence.registry import (
    FINALIZE_PERMISSION,
    EvidenceRegistry,
)
from qaas.evidence.reporting import ReportingAdapter
from qaas.evidence.retention import RetentionEngine, RetentionPolicy, RetentionReport
from qaas.evidence.safety import ArtifactSafetyInspector, SafetyPolicy
from qaas.evidence.specs import (
    RunEvidencePlan,
    SafeDownload,
    ShardExecutionResult,
    StoredArtifact,
)
from qaas.evidence.storage import ArtifactBlobStore
from qaas.evidence.store import EvidenceStore
from qaas.evidence.telemetry import DEFAULT_METRICS, EvidenceMetrics
from qaas.evidence.uploads import (
    ArtifactStorageAdapter,
    ResumableUploadManager,
    UploadPolicy,
    UploadProgress,
)

WRITE_PERMISSION = "artifact:write"
FINALIZE_ARTIFACT_PERMISSION = "artifact:finalize"
PLAN_PERMISSION = "evidence:write"
BUNDLE_READ_PERMISSION = "evidence:read"
RETENTION_PERMISSION = "artifact:retention"
EXPORT_PERMISSION = "evidence:export"
RESTORE_PERMISSION = "evidence:restore"


class EvidenceService:
    """Instance-scoped facade enforcing separate evidence permissions."""

    def __init__(
        self,
        store: EvidenceStore,
        blobs: ArtifactBlobStore,
        *,
        safety_policy: SafetyPolicy | None = None,
        upload_policy: UploadPolicy | None = None,
        retention_policy: RetentionPolicy | None = None,
        export_root: Path | str | None = None,
        metrics: EvidenceMetrics = DEFAULT_METRICS,
    ) -> None:
        """Initialize all PRD-005 sub-services over shared persistence."""
        self.store = store
        self.blobs = blobs
        self.metrics = metrics
        self.safety_policy = safety_policy or SafetyPolicy()
        self.inspector = ArtifactSafetyInspector(self.safety_policy)
        self.registry = EvidenceRegistry(
            store,
            blobs,
            safety_policy=self.safety_policy,
            metrics=metrics,
        )
        self.uploads = ResumableUploadManager(
            store,
            blobs,
            self.inspector,
            policy=upload_policy,
            metrics=metrics,
        )
        self.storage_adapter = ArtifactStorageAdapter(self.uploads)
        self.retention = RetentionEngine(
            store, blobs, policy=retention_policy, metrics=metrics
        )
        self.export_root = resolve_export_root(export_root)
        self.exporter = EvidenceExporter(
            store,
            blobs,
            registry=self.registry,
            export_root=self.export_root,
            metrics=metrics,
        )
        self.restorer = EvidenceRestorer(
            store, blobs, export_root=self.export_root, metrics=metrics
        )
        self.reporting = ReportingAdapter(store, blobs, self.registry)

    async def create_plan(
        self,
        plan: RunEvidencePlan,
        *,
        instance_id: str | None = None,
        permissions: frozenset[str],
    ) -> RunEvidencePlan:
        """Register a run evidence plan bound to the caller's instance."""
        _require(permissions, PLAN_PERMISSION)
        return await self.registry.create_plan(plan, instance_id=instance_id)

    async def record_shard_result(
        self,
        *,
        instance_id: str,
        run_id: str,
        attempt: int,
        result: ShardExecutionResult,
        permissions: frozenset[str],
    ) -> None:
        """Record a shard outcome for a run attempt."""
        _require(permissions, PLAN_PERMISSION)
        await self.registry.record_shard_result(
            instance_id=instance_id, run_id=run_id, attempt=attempt, result=result
        )

    async def start_upload(
        self,
        *,
        instance_id: str,
        identity: IdempotencyIdentity,
        deadline: Deadline,
        payload: dict[str, object],
        permissions: frozenset[str],
    ) -> OperationResult:
        """Start or resume an upload bound to the caller's instance."""
        _require(permissions, WRITE_PERMISSION)
        scoped = identity.model_copy(update={"instance_id": instance_id})
        return await self.uploads.start(
            StartRequest(
                contract_version="1.1.0",
                identity=scoped,
                deadline=deadline,
                payload=dict(payload),
            )
        )

    async def write_chunk(
        self,
        *,
        instance_id: str,
        upload_id: str,
        offset: int,
        data: bytes,
        permissions: frozenset[str],
    ) -> UploadProgress:
        """Append a contiguous upload chunk after verifying instance ownership."""
        _require(permissions, WRITE_PERMISSION)
        session = await self.uploads._require_upload(upload_id)
        if session.instance_id != instance_id:
            raise CrossInstanceAccessError("upload belongs to another instance")
        return await self.uploads.write_chunk(upload_id, offset=offset, data=data)

    async def finalize_upload(
        self,
        *,
        instance_id: str,
        upload_id: str,
        permissions: frozenset[str],
        identity: IdempotencyIdentity | None = None,
    ) -> StoredArtifact:
        """Finalize an upload with SHA-256 and hostile-content verification."""
        _require(permissions, FINALIZE_ARTIFACT_PERMISSION)
        session = await self.uploads._require_upload(upload_id)
        if session.instance_id != instance_id:
            raise CrossInstanceAccessError("upload belongs to another instance")
        return await self.uploads.finalize(upload_id, identity=identity)

    async def finalize_run(
        self,
        *,
        instance_id: str,
        run_id: str,
        attempt: int,
        ended_at: str,
        requested_status: RunStatus,
        permissions: frozenset[str],
    ) -> EvidenceBundle:
        """Finalize the immutable EvidenceBundle for a run attempt."""
        _require(permissions, FINALIZE_PERMISSION)
        return await self.registry.finalize_bundle(
            instance_id=instance_id,
            run_id=run_id,
            attempt=attempt,
            ended_at=ended_at,
            requested_status=RunStatus(requested_status),
        )

    async def assert_passing(self, bundle: EvidenceBundle) -> None:
        """Enforce that only complete, verified, all-passed bundles pass."""
        await self.registry.assert_passing(bundle)

    async def get_bundle(
        self, *, instance_id: str, evidence_id: str, permissions: frozenset[str]
    ) -> EvidenceBundle:
        """Fetch a finalized EvidenceBundle."""
        _require(permissions, BUNDLE_READ_PERMISSION)
        return await self.registry.get_bundle(
            instance_id=instance_id, evidence_id=evidence_id
        )

    async def read_artifact(
        self,
        *,
        instance_id: str,
        artifact_id: str,
        permissions: frozenset[str],
        inline: bool = False,
        on_artifact_origin: bool = False,
    ) -> SafeDownload:
        """Read an artifact with separate-origin safe headers."""
        return await self.registry.read_artifact(
            instance_id=instance_id,
            artifact_id=artifact_id,
            permissions=permissions,
            inline=inline,
            on_artifact_origin=on_artifact_origin,
        )

    async def run_retention(
        self, *, instance_id: str, permissions: frozenset[str]
    ) -> RetentionReport:
        """Run retention for the caller's instance."""
        _require(permissions, RETENTION_PERMISSION)
        return await self.retention.apply_retention(instance_id)

    def _require_export_root(self, override: Path | str | None) -> Path:
        root = (
            override
            if override is not None and str(override).strip()
            else self.export_root
        )
        if root is None or not str(root).strip():
            msg = f"{EXPORT_ROOT_ENV} (export_root) is not configured"
            raise ExportRootNotConfiguredError(msg)
        return Path(root)

    async def export_bundles(
        self,
        *,
        instance_id: str,
        evidence_ids: list[str],
        destination: Path,
        permissions: frozenset[str],
        include_quarantined: bool = False,
        export_root: Path | str | None = None,
    ) -> ExportManifest:
        """Export canonical bundles and objects inside the configured export root."""
        _require(permissions, EXPORT_PERMISSION)
        root = self._require_export_root(export_root)
        confined = resolve_confined_export_path(
            destination, export_root=root, must_exist=False
        )
        if confined.suffix == ".tar":
            return await self.exporter.export_tar(
                instance_id=instance_id,
                evidence_ids=evidence_ids,
                destination=confined,
                include_quarantined=include_quarantined,
                export_root=root,
            )
        return await self.exporter.export_directory(
            instance_id=instance_id,
            evidence_ids=evidence_ids,
            destination=confined,
            include_quarantined=include_quarantined,
            export_root=root,
        )

    async def restore_export(
        self,
        *,
        source: Path,
        permissions: frozenset[str],
        instance_id: str | None = None,
        target_instance_id: str | None = None,
        export_root: Path | str | None = None,
    ) -> RestoreReport:
        """Restore a portable export bound to the caller's instance."""
        _require(permissions, RESTORE_PERMISSION)
        if (
            instance_id is not None
            and target_instance_id is not None
            and target_instance_id != instance_id
        ):
            raise CrossInstanceAccessError(
                "target_instance_id differs from caller instance"
            )
        root = self._require_export_root(export_root)
        confined = resolve_confined_export_path(
            source, export_root=root, must_exist=True
        )
        if confined.is_dir():
            return await self.restorer.restore_directory(
                confined,
                target_instance_id=target_instance_id,
                caller_instance_id=instance_id,
                export_root=root,
            )
        return await self.restorer.restore_tar(
            confined,
            target_instance_id=target_instance_id,
            caller_instance_id=instance_id,
            export_root=root,
        )

    async def project_allure(
        self, *, instance_id: str, evidence_id: str, permissions: frozenset[str]
    ) -> OperationResult:
        """Generate or return the replaceable Allure per-run projection."""
        _require(permissions, BUNDLE_READ_PERMISSION)
        bundle = await self.registry.get_bundle(
            instance_id=instance_id, evidence_id=evidence_id
        )
        return await self.reporting.start(
            StartRequest(
                contract_version="1.1.0",
                identity=IdempotencyIdentity(
                    instance_id=instance_id,
                    run_id=bundle.run_id,
                    attempt=bundle.attempt,
                    idempotency_key=f"{evidence_id}:allure",
                ),
                deadline=Deadline(timeout_seconds=60),
                payload={"evidence_id": evidence_id, "projection_kind": "allure"},
            )
        )


def _require(permissions: frozenset[str], required: str) -> None:
    if required not in permissions:
        msg = f"missing required permission: {required}"
        raise CrossInstanceAccessError(msg)


__all__ = [
    "BUNDLE_READ_PERMISSION",
    "EXPORT_PERMISSION",
    "FINALIZE_ARTIFACT_PERMISSION",
    "PLAN_PERMISSION",
    "RESTORE_PERMISSION",
    "RETENTION_PERMISSION",
    "WRITE_PERMISSION",
    "EvidenceService",
]
