"""Resumable streaming uploads and the ArtifactStorageAdapter SPI v1 implementation."""

from __future__ import annotations

import hashlib
import time
from collections.abc import AsyncIterator
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from qaas.contracts.adapter_spi import (
    AdapterError,
    CancelRequest,
    HealthResult,
    IdempotencyIdentity,
    OperationResult,
    ReconcileRequest,
    StartRequest,
    StatusRequest,
    check_adapter_version,
)
from qaas.contracts.canonical import canonical_sha256, sha256_digest
from qaas.contracts.common import CONTRACT_VERSION, DataClassification, ErrorClass
from qaas.contracts.redaction import redact_payload
from qaas.evidence.errors import (
    ArtifactTooLargeError,
    DigestMismatchError,
    EvidenceError,
    EvidenceImmutableError,
    UnsupportedMediaTypeError,
    UploadConflictError,
    UploadNotFoundError,
    UploadStateError,
)
from qaas.evidence.models import (
    ArtifactStatus,
    DefectAction,
    DefectSeverity,
    DefectType,
    UploadState,
)
from qaas.evidence.safety import (
    DEFAULT_ALLOWED_MEDIA_TYPES,
    DEFAULT_MAX_ARTIFACT_BYTES,
    ArtifactSafetyInspector,
    redact_diagnostic,
    sanitize_filename,
)
from qaas.evidence.specs import (
    ArtifactUploadSpec,
    EvidenceDefect,
    StoredArtifact,
    UploadPartRecord,
    UploadSession,
    new_id,
    utc_now,
)
from qaas.evidence.storage import ArtifactBlobStore, normalize_storage_key
from qaas.evidence.store import (
    EvidenceStore,
    _check_reupload_compatible,
    _check_spec_against_artifact,
)
from qaas.evidence.telemetry import DEFAULT_METRICS, EvidenceMetrics, trace_operation


class UploadPolicy(BaseModel):
    """Per-artifact size, media-type, and chunking limits."""

    model_config = ConfigDict(extra="forbid")

    max_artifact_bytes: int = Field(default=DEFAULT_MAX_ARTIFACT_BYTES, ge=1)
    max_chunk_bytes: int = Field(default=8 * 1024 * 1024, ge=1)
    allowed_media_types: frozenset[str] = DEFAULT_ALLOWED_MEDIA_TYPES
    per_type_max_bytes: dict[str, int] = Field(
        default_factory=lambda: {
            "screenshot": 20 * 1024 * 1024,
            "log": 64 * 1024 * 1024,
            "junit_xml": 32 * 1024 * 1024,
            "coverage": 64 * 1024 * 1024,
            "trace": 256 * 1024 * 1024,
        }
    )
    retention_default: str = "90d"


class UploadProgress(BaseModel):
    """Resume cursor returned after each contiguous chunk."""

    model_config = ConfigDict(extra="forbid")

    upload_id: str
    state: UploadState
    bytes_received: int = Field(ge=0)
    expected_size_bytes: int = Field(ge=0)
    next_offset: int = Field(ge=0)
    part_count: int = Field(ge=0)
    retry_count: int = Field(ge=0)


class ResumableUploadManager:
    """Coordinates chunked uploads, SHA-256 checks, safety inspection, and dedup."""

    def __init__(
        self,
        store: EvidenceStore,
        blobs: ArtifactBlobStore,
        inspector: ArtifactSafetyInspector,
        *,
        policy: UploadPolicy | None = None,
        metrics: EvidenceMetrics = DEFAULT_METRICS,
    ) -> None:
        """Initialize the upload manager over an evidence store and blob backend."""
        self.store = store
        self.blobs = blobs
        self.inspector = inspector
        self.policy = policy or UploadPolicy()
        self.metrics = metrics

    def max_bytes_for(self, artifact_type: str) -> int:
        """Return the effective byte ceiling for an artifact category."""
        return min(
            self.policy.max_artifact_bytes,
            self.inspector.policy.max_artifact_bytes,
            self.policy.per_type_max_bytes.get(
                artifact_type, self.policy.max_artifact_bytes
            ),
        )

    async def start(self, request: StartRequest) -> OperationResult:
        """Start or resume an upload idempotently without duplicating sessions."""
        check_adapter_version(request.contract_version)
        payload = dict(request.payload)
        payload.setdefault("retention", self.policy.retention_default)
        spec = ArtifactUploadSpec.model_validate(payload)
        request_digest = request.identity.request_sha256 or canonical_sha256(
            request.payload
        )
        with trace_operation(
            "evidence.upload.start",
            attributes={
                "qaas.instance_id": request.identity.instance_id,
                "qaas.run_id": request.identity.run_id,
                "qaas.attempt": request.identity.attempt,
                "qaas.shard_id": request.identity.shard_id,
                "qaas.artifact_id": spec.artifact_id,
                "qaas.digest": spec.digest,
            },
        ):
            self._validate_declared_limits(spec)
            now = utc_now()
            upload_id = new_id()
            candidate = UploadSession(
                upload_id=upload_id,
                instance_id=request.identity.instance_id,
                run_id=request.identity.run_id,
                attempt=request.identity.attempt,
                shard_id=request.identity.shard_id or spec.shard_id,
                idempotency_key=request.identity.idempotency_key,
                request_sha256=request_digest,
                spec=spec.model_copy(
                    update={"shard_id": request.identity.shard_id or spec.shard_id}
                ),
                state=UploadState.ACCEPTED,
                provider_handle=f"upl_{upload_id}",
                created_at=now,
                updated_at=now,
            )
            session, created = await self.store.create_upload(candidate)
            if not created:
                self.metrics.upload_retries.add(
                    1,
                    {"reason": "duplicate_start", "artifact_type": spec.artifact_type},
                )
            return self._operation_result(
                request.contract_version, request.identity, session
            )

    def _validate_declared_limits(self, spec: ArtifactUploadSpec) -> None:
        media_type = spec.media_type.split(";", 1)[0].strip().lower()
        if media_type not in self.policy.allowed_media_types:
            msg = f"declared media type {media_type!r} is not allowed"
            raise UnsupportedMediaTypeError(msg)
        limit = self.max_bytes_for(spec.artifact_type)
        if spec.size_bytes > limit:
            msg = (
                f"declared size {spec.size_bytes} exceeds "
                f"{spec.artifact_type} limit {limit}"
            )
            raise ArtifactTooLargeError(msg)

    @staticmethod
    def _operation_result(
        contract_version: str,
        identity: IdempotencyIdentity,
        session: UploadSession,
    ) -> OperationResult:
        return OperationResult(
            contract_version=contract_version,
            identity=identity,
            state=session.state.value,
            provider_handle=session.provider_handle,
            accepted_at=session.created_at.isoformat().replace("+00:00", "Z"),
            updated_at=session.updated_at.isoformat().replace("+00:00", "Z"),
            error=(
                AdapterError.model_validate(session.error) if session.error else None
            ),
        )

    async def write_chunk(
        self, upload_id: str, *, offset: int, data: bytes
    ) -> UploadProgress:
        """Append a contiguous chunk, recognizing exact retries idempotently."""
        if offset < 0:
            msg = "chunk offset must be >= 0"
            raise ValueError(msg)
        if len(data) > self.policy.max_chunk_bytes:
            msg = (
                f"chunk size {len(data)} exceeds "
                f"max_chunk_bytes={self.policy.max_chunk_bytes}"
            )
            raise ArtifactTooLargeError(msg)
        session = await self._require_upload(upload_id)
        if session.state == UploadState.CANCELLED:
            raise UploadStateError("upload was cancelled", code="upload_cancelled")
        if session.state == UploadState.FAILED:
            raise UploadStateError(
                session.error.get("message", "upload failed")
                if session.error
                else "upload failed",
                code=session.error.get("code", "upload_failed")
                if session.error
                else "upload_failed",
            )
        if session.state == UploadState.SUCCEEDED:
            if offset + len(data) <= session.bytes_received:
                return self._progress(session)
            raise UploadStateError(
                "upload is already finalized", code="already_finalized"
            )

        limit = self.max_bytes_for(session.spec.artifact_type)
        if offset + len(data) > min(limit, session.spec.size_bytes):
            await self._record_defect(
                session,
                defect_type=DefectType.SIZE_LIMIT_EXCEEDED,
                action=DefectAction.REJECTED,
                detail={
                    "limit_bytes": limit,
                    "attempted_offset": offset,
                    "chunk_bytes": len(data),
                },
            )
            msg = f"chunk at {offset} exceeds limit {limit}"
            raise ArtifactTooLargeError(msg)

        part_digest = sha256_digest(data)
        if offset < session.bytes_received:
            _, retry_delta = await self.store.add_upload_part(
                upload_id,
                UploadPartRecord(
                    part_number=session.part_count + 1,
                    byte_offset=offset,
                    size_bytes=len(data),
                    digest=part_digest,
                    storage_key="retry-probe",
                    created_at=utc_now(),
                ),
            )
            if retry_delta:
                self.metrics.upload_retries.add(1, {"reason": "duplicate_chunk"})
            return self._progress(await self._require_upload(upload_id))

        part_number = session.part_count + 1
        digest_hex = part_digest.removeprefix("sha256:")
        staging_key = normalize_storage_key(
            f"staging/{session.instance_id}/{session.run_id}/{session.attempt}/"
            f"{upload_id}/part-{part_number:06d}-{digest_hex[:16]}"
        )
        await self.blobs.write_stream(
            staging_key,
            _single_chunk(data),
            max_bytes=limit,
            expected_digest=part_digest,
        )
        part = UploadPartRecord(
            part_number=part_number,
            byte_offset=offset,
            size_bytes=len(data),
            digest=part_digest,
            storage_key=staging_key,
            created_at=utc_now(),
        )
        try:
            added, retry_delta = await self.store.add_upload_part(upload_id, part)
        except BaseException:
            await self.blobs.delete(staging_key)
            raise
        if not added:
            await self.blobs.delete(staging_key)
        if retry_delta:
            self.metrics.upload_retries.add(1, {"reason": "duplicate_chunk"})
        return self._progress(await self._require_upload(upload_id))

    async def iter_upload_bytes(self, session: UploadSession) -> AsyncIterator[bytes]:
        """Yield staging chunks in contiguous order."""
        parts = await self.store.list_upload_parts(session.upload_id)
        for part in parts:
            async for chunk in self.blobs.iter_bytes(part.storage_key):
                yield chunk

    async def finalize(
        self,
        upload_id: str,
        *,
        identity: IdempotencyIdentity | None = None,
    ) -> StoredArtifact:
        """Verify, sanitize, commit one logical artifact, and clean staging chunks."""
        started = time.monotonic()
        session = await self._require_upload(upload_id)
        if identity is not None and (
            identity.instance_id != session.instance_id
            or identity.run_id != session.run_id
            or identity.attempt != session.attempt
            or identity.idempotency_key != session.idempotency_key
            or (bool(identity.shard_id) and identity.shard_id != session.shard_id)
        ):
            msg = "finalize identity does not match original upload identity"
            raise UploadConflictError(msg)

        existing_bundle = await self.store.get_bundle_for_attempt(
            session.instance_id, session.run_id, session.attempt
        )
        existing_artifact = await self.store.get_artifact(
            session.instance_id, session.spec.artifact_id
        )
        if session.state == UploadState.SUCCEEDED:
            if existing_artifact is None:
                raise UploadStateError("finalized upload missing artifact record")
            _check_spec_against_artifact(existing_artifact, session)
            if (
                existing_bundle is not None
                and existing_artifact.evidence_id is not None
                and existing_artifact.evidence_id != existing_bundle.evidence_id
            ):
                raise EvidenceImmutableError(
                    "finalized artifact is bound to another bundle"
                )
            return existing_artifact
        if existing_artifact is not None:
            _check_reupload_compatible(existing_artifact, session)
            if existing_bundle is not None:
                if existing_artifact.evidence_id not in (
                    None,
                    existing_bundle.evidence_id,
                ):
                    raise EvidenceImmutableError("artifact is bound to another bundle")
                await self.store.update_upload(
                    session.model_copy(
                        update={
                            "state": UploadState.SUCCEEDED,
                            "updated_at": utc_now(),
                        }
                    )
                )
                await self._cleanup_parts(upload_id)
                return existing_artifact
        if existing_bundle is not None:
            raise EvidenceImmutableError(
                "cannot finalize a new artifact after the attempt bundle is finalized"
            )
        if session.state == UploadState.CANCELLED:
            raise UploadStateError("upload was cancelled", code="upload_cancelled")
        if session.state == UploadState.FAILED:
            code = (
                session.error.get("code", "upload_failed")
                if session.error
                else "upload_failed"
            )
            message = (
                session.error.get("message", "upload failed")
                if session.error
                else "upload failed"
            )
            raise UploadStateError(message, code=code)
        if session.bytes_received != session.spec.size_bytes:
            msg = (
                f"upload incomplete: received {session.bytes_received} "
                f"of {session.spec.size_bytes} bytes"
            )
            raise UploadStateError(msg, code="incomplete_upload")

        with trace_operation(
            "evidence.upload.finalize",
            attributes={
                "qaas.instance_id": session.instance_id,
                "qaas.run_id": session.run_id,
                "qaas.attempt": session.attempt,
                "qaas.shard_id": session.shard_id,
                "qaas.artifact_id": session.spec.artifact_id,
                "qaas.digest": session.spec.digest,
            },
        ):
            try:
                inspection = await self.inspector.inspect_stream(
                    self.iter_upload_bytes(session),
                    spec=session.spec,
                    declared_digest=session.spec.digest,
                )
            except EvidenceError as exc:
                await self._reject_failed_upload(session, exc)
                raise

            folder = "quarantine" if inspection.quarantined else "originals"
            safe_name = sanitize_filename(session.spec.filename)
            storage_key = normalize_storage_key(
                f"{folder}/{session.instance_id}/{session.run_id}/{session.attempt}/"
                f"{session.spec.artifact_id}/{safe_name}"
            )
            staging_final_key = normalize_storage_key(
                f"staging/{session.instance_id}/{session.run_id}/{session.attempt}/"
                f"{upload_id}/sanitized-{new_id()}-"
                f"{inspection.stored_digest.removeprefix('sha256:')[:16]}"
            )
            await self.blobs.write_stream(
                staging_final_key,
                _single_chunk(inspection.content),
                max_bytes=max(inspection.stored_size_bytes, 1),
                expected_digest=inspection.stored_digest,
                media_type=inspection.media_type,
            )
            now = utc_now()
            artifact = StoredArtifact(
                artifact_id=session.spec.artifact_id,
                instance_id=session.instance_id,
                run_id=session.run_id,
                attempt=session.attempt,
                shard_id=session.shard_id,
                artifact_type=session.spec.artifact_type,
                uri=self.blobs.uri_for(storage_key),
                storage_key=storage_key,
                filename=safe_name,
                media_type=inspection.media_type,
                size_bytes=inspection.stored_size_bytes,
                digest=inspection.stored_digest,
                declared_digest=session.spec.digest,
                classification=DataClassification(session.spec.classification),
                retention=session.spec.retention,
                status=(
                    ArtifactStatus.QUARANTINED
                    if inspection.quarantined
                    else ArtifactStatus.VERIFIED
                ),
                runner_identity=session.spec.runner_identity,
                sandbox_vm_id=session.spec.sandbox_vm_id,
                quarantine_reason=inspection.quarantine_reason,
                created_at=now,
                updated_at=now,
            )
            try:
                stored = await self.store.put_artifact(artifact)
                if stored.storage_key == storage_key:
                    await self.blobs.write_stream(
                        storage_key,
                        self.blobs.iter_bytes(staging_final_key),
                        max_bytes=max(stored.size_bytes, 1),
                        expected_digest=stored.digest,
                        media_type=stored.media_type,
                    )
                    await self._verify_final_blob(
                        storage_key, stored.digest, stored.size_bytes
                    )
            finally:
                await self.blobs.delete(staging_final_key)
            for finding in inspection.findings:
                await self._record_defect(
                    session,
                    defect_type=finding.defect_type,
                    action=finding.action,
                    detail=finding.detail,
                    severity=finding.severity,
                )
            succeeded = session.model_copy(
                update={"state": UploadState.SUCCEEDED, "updated_at": utc_now()}
            )
            await self.store.update_upload(succeeded)
            await self._cleanup_parts(upload_id)
            self.metrics.artifacts_ingested.add(
                1,
                {
                    "classification": stored.classification.value,
                    "quarantined": str(
                        stored.status == ArtifactStatus.QUARANTINED
                    ).lower(),
                },
            )
            if stored.status == ArtifactStatus.QUARANTINED:
                self.metrics.artifacts_rejected.add(1, {"reason": "quarantined"})
            self.metrics.ingest_duration.record(
                time.monotonic() - started,
                {"artifact_type": stored.artifact_type},
            )
            return stored

    async def _reject_failed_upload(
        self, session: UploadSession, exc: EvidenceError
    ) -> None:
        defect_type = _defect_type_for_code(exc.code)
        safe_message = redact_diagnostic(str(exc))
        await self._record_defect(
            session,
            defect_type=defect_type,
            action=DefectAction.REJECTED,
            detail={"code": exc.code, "message": safe_message},
        )
        failed = session.model_copy(
            update={
                "state": UploadState.FAILED,
                "error": {
                    "error_class": exc.error_class.value,
                    "code": exc.code,
                    "message": safe_message,
                    "retryable": exc.retryable,
                    "outcome_unknown": False,
                },
                "updated_at": utc_now(),
            }
        )
        await self.store.update_upload(failed)
        await self._cleanup_parts(session.upload_id)
        self.metrics.artifacts_rejected.add(1, {"reason": exc.code})

    async def _verify_final_blob(
        self, storage_key: str, expected_digest: str, expected_size: int
    ) -> None:
        hasher = hashlib.sha256()
        size = 0
        async for chunk in self.blobs.iter_bytes(storage_key):
            size += len(chunk)
            if size > expected_size:
                msg = "published artifact exceeds committed size"
                raise DigestMismatchError(msg)
            hasher.update(chunk)
        if size != expected_size or f"sha256:{hasher.hexdigest()}" != expected_digest:
            msg = "published artifact failed post-publish SHA-256 verification"
            raise DigestMismatchError(msg)

    async def _cleanup_parts(self, upload_id: str) -> None:
        keys = await self.store.delete_upload_parts(upload_id)
        for key in keys:
            if key:
                await self.blobs.delete(key)

    async def _record_defect(
        self,
        session: UploadSession,
        *,
        defect_type: DefectType,
        action: DefectAction,
        detail: dict[str, Any],
        severity: DefectSeverity = DefectSeverity.CRITICAL,
    ) -> None:
        await self.store.add_defect(
            EvidenceDefect(
                instance_id=session.instance_id,
                run_id=session.run_id,
                attempt=session.attempt,
                artifact_id=session.spec.artifact_id,
                shard_id=session.shard_id or None,
                defect_type=defect_type,
                severity=severity,
                action=action,
                detail=_redact_detail(detail),
                created_at=utc_now(),
            )
        )

    async def _require_upload(self, upload_id: str) -> UploadSession:
        session = await self.store.get_upload_by_handle(upload_id)
        if session is None:
            raise UploadNotFoundError(f"upload {upload_id} not found")
        return session

    @staticmethod
    def _progress(session: UploadSession) -> UploadProgress:
        return UploadProgress(
            upload_id=session.upload_id,
            state=session.state,
            bytes_received=session.bytes_received,
            expected_size_bytes=session.spec.size_bytes,
            next_offset=session.bytes_received,
            part_count=session.part_count,
            retry_count=session.retry_count,
        )

    async def status(self, request: StatusRequest) -> OperationResult:
        """Return current upload status by original idempotency identity."""
        check_adapter_version(request.contract_version)
        identity = request.identity
        session = (
            await self._require_upload(request.provider_handle.removeprefix("upl_"))
            if request.provider_handle
            else await self.store.get_upload_by_identity(
                identity.instance_id,
                identity.run_id,
                identity.attempt,
                identity.shard_id or "",
                identity.idempotency_key,
            )
        )
        if session is None:
            return OperationResult(
                contract_version=request.contract_version,
                identity=identity,
                state="unknown",
                provider_handle=None,
                accepted_at=utc_now().isoformat().replace("+00:00", "Z"),
                updated_at=utc_now().isoformat().replace("+00:00", "Z"),
                error=AdapterError(
                    error_class=ErrorClass.INFRASTRUCTURE_FAILURE,
                    code="operation_not_found",
                    message="no upload recorded for identity",
                    retryable=False,
                    outcome_unknown=True,
                ),
            )
        if request.provider_handle and (
            session.instance_id != identity.instance_id
            or session.run_id != identity.run_id
        ):
            msg = "provider handle belongs to another instance or run"
            raise UploadConflictError(msg)
        return self._operation_result(request.contract_version, identity, session)

    async def cancel(self, request: CancelRequest) -> OperationResult:
        """Cancel an active upload idempotently and remove staging chunks."""
        check_adapter_version(request.contract_version)
        identity = request.identity
        session = await self.store.get_upload_by_identity(
            identity.instance_id,
            identity.run_id,
            identity.attempt,
            identity.shard_id or "",
            identity.idempotency_key,
        )
        if session is None:
            return await self.status(
                StatusRequest(
                    contract_version=request.contract_version, identity=identity
                )
            )
        if session.state in (UploadState.SUCCEEDED, UploadState.CANCELLED):
            return self._operation_result(request.contract_version, identity, session)
        cancelled = session.model_copy(
            update={
                "state": UploadState.CANCELLED,
                "error": {
                    "error_class": ErrorClass.PRODUCT_FAILURE.value,
                    "code": "cancelled",
                    "message": request.reason,
                    "retryable": False,
                    "outcome_unknown": False,
                },
                "updated_at": utc_now(),
            }
        )
        await self.store.update_upload(cancelled)
        await self._cleanup_parts(session.upload_id)
        return self._operation_result(request.contract_version, identity, cancelled)

    async def reconcile(self, request: ReconcileRequest) -> OperationResult:
        """Reconcile an interrupted or unknown upload by original identity."""
        check_adapter_version(request.contract_version)
        identity = request.identity
        session = await self.store.get_upload_by_identity(
            identity.instance_id,
            identity.run_id,
            identity.attempt,
            identity.shard_id or "",
            identity.idempotency_key,
        )
        if session is None:
            return await self.status(
                StatusRequest(
                    contract_version=request.contract_version,
                    identity=identity,
                    provider_handle=request.provider_handle,
                )
            )
        if session.state == UploadState.UNKNOWN:
            resumed = session.model_copy(
                update={"state": UploadState.ACCEPTED, "updated_at": utc_now()}
            )
            await self.store.update_upload(resumed)
            session = resumed
        if (
            session.state
            in (UploadState.ACCEPTED, UploadState.RUNNING, UploadState.SUCCEEDED)
            and session.bytes_received == session.spec.size_bytes
        ):
            await self.finalize(session.upload_id, identity=identity)
            session = await self._require_upload(session.upload_id)
        return self._operation_result(request.contract_version, identity, session)

    async def health(self, contract_version: str = CONTRACT_VERSION) -> HealthResult:
        """Check upload adapter readiness and backend reachability."""
        check_adapter_version(contract_version)
        healthy = await self.blobs.health()
        return HealthResult(
            contract_version=contract_version,
            healthy=healthy,
            checked_at=utc_now().isoformat().replace("+00:00", "Z"),
            capabilities=[
                "start",
                "status",
                "cancel",
                "reconcile",
                "health",
                "resumable_upload",
                "sha256_verification",
            ],
            error=(
                None
                if healthy
                else AdapterError(
                    error_class=ErrorClass.INFRASTRUCTURE_FAILURE,
                    code="blob_backend_unhealthy",
                    message="artifact blob backend failed health check",
                    retryable=True,
                    outcome_unknown=False,
                )
            ),
        )


class ArtifactStorageAdapter:
    """Adapter SPI v1 facade exposing ``start/status/cancel/reconcile/health``."""

    def __init__(self, manager: ResumableUploadManager) -> None:
        """Wrap a resumable upload manager."""
        self.manager = manager

    async def start(self, request: StartRequest) -> OperationResult:
        """Start an idempotent destination-scoped artifact upload."""
        return await self.manager.start(request)

    async def status(self, request: StatusRequest) -> OperationResult:
        """Query upload status by original identity."""
        return await self.manager.status(request)

    async def cancel(self, request: CancelRequest) -> OperationResult:
        """Cancel an active upload idempotently."""
        return await self.manager.cancel(request)

    async def reconcile(self, request: ReconcileRequest) -> OperationResult:
        """Reconcile an interrupted upload by original identity."""
        return await self.manager.reconcile(request)

    async def health(self, contract_version: str = CONTRACT_VERSION) -> HealthResult:
        """Report adapter health and capabilities."""
        return await self.manager.health(contract_version)


async def _single_chunk(data: bytes) -> AsyncIterator[bytes]:
    yield data


def _redact_detail(detail: dict[str, Any]) -> dict[str, Any]:
    redacted = redact_payload(detail)
    return {
        key: redact_diagnostic(value) if isinstance(value, str) else value
        for key, value in redacted.items()
    }


def _defect_type_for_code(code: str) -> DefectType:
    mapping = {
        "digest_mismatch": DefectType.DIGEST_MISMATCH,
        "size_limit_exceeded": DefectType.SIZE_LIMIT_EXCEEDED,
        "unsupported_media_type": DefectType.UNSUPPORTED_MEDIA_TYPE,
        "disguised_executable": DefectType.DISGUISED_EXECUTABLE,
        "archive_bomb": DefectType.ARCHIVE_BOMB,
        "archive_traversal": DefectType.ARCHIVE_TRAVERSAL,
        "mime_mismatch": DefectType.MIME_MISMATCH,
        "secret_detected": DefectType.SECRET_DETECTED,
    }
    return mapping.get(code, DefectType.MIME_MISMATCH)


__all__ = [
    "ArtifactStorageAdapter",
    "ResumableUploadManager",
    "UploadPolicy",
    "UploadProgress",
]
