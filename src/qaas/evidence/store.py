"""Persistence protocol, deterministic in-memory store, and SQLAlchemy async store."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Iterator, Mapping, Sequence
from contextlib import asynccontextmanager, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from typing import Any, Protocol, cast, runtime_checkable

from sqlalchemy import and_, delete, or_, select, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from qaas.contracts.common import DataClassification, parse_utc_timestamp
from qaas.evidence.errors import (
    CrossInstanceAccessError,
    EvidenceError,
    EvidenceImmutableError,
    EvidenceNotFoundError,
    UploadConflictError,
)
from qaas.evidence.models import (
    ArtifactStatus,
    DefectAction,
    DefectSeverity,
    DefectType,
    EvidenceArtifactRow,
    EvidenceBundleRow,
    EvidenceDefectRow,
    EvidenceHoldRow,
    EvidenceProjectionRow,
    EvidenceProposalRefRow,
    EvidenceRetentionEventRow,
    EvidenceRunRow,
    EvidenceShardRow,
    EvidenceUploadPartRow,
    EvidenceUploadRow,
    HoldScope,
    HoldType,
    RetentionAction,
    UploadState,
)
from qaas.evidence.safety import sanitize_filename
from qaas.evidence.specs import (
    ArtifactUploadSpec,
    BundleRecord,
    EvidenceDefect,
    EvidenceHold,
    ProjectionRecord,
    ProjectionState,
    ProposalEvidenceRef,
    RetentionDecision,
    RunEvidencePlan,
    ShardExecutionResult,
    StoredArtifact,
    UploadPartRecord,
    UploadSession,
)


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


@dataclass(frozen=True)
class RestoreRollback:
    """Newly inserted record identifiers to remove if a restore fails partway."""

    instance_id: str
    run_keys: tuple[tuple[str, int], ...] = ()
    evidence_ids: tuple[str, ...] = ()
    artifact_ids: tuple[str, ...] = ()
    rebound_artifact_ids: tuple[str, ...] = ()
    hold_ids: tuple[str, ...] = ()
    proposal_links: tuple[tuple[str, str], ...] = ()
    defect_ids: tuple[str, ...] = ()
    retention_decision_ids: tuple[str, ...] = ()


@dataclass
class RestoreJournal:
    """Records rows actually inserted or rebound by one restore attempt."""

    run_keys: list[tuple[str, int]] = field(default_factory=list)
    evidence_ids: list[str] = field(default_factory=list)
    artifact_ids: list[str] = field(default_factory=list)
    rebound_artifact_ids: list[str] = field(default_factory=list)
    hold_ids: list[str] = field(default_factory=list)
    proposal_links: list[tuple[str, str]] = field(default_factory=list)
    defect_ids: list[str] = field(default_factory=list)
    retention_decision_ids: list[str] = field(default_factory=list)

    def has_changes(self) -> bool:
        """Return True when this attempt inserted or rebound any rows."""
        return any(
            (
                self.run_keys,
                self.evidence_ids,
                self.artifact_ids,
                self.rebound_artifact_ids,
                self.hold_ids,
                self.proposal_links,
                self.defect_ids,
                self.retention_decision_ids,
            )
        )

    def to_rollback(self, instance_id: str) -> RestoreRollback:
        """Build a deduplicated rollback scoped to the journaled insertions."""
        return RestoreRollback(
            instance_id=instance_id,
            run_keys=tuple(dict.fromkeys(self.run_keys)),
            evidence_ids=tuple(dict.fromkeys(self.evidence_ids)),
            artifact_ids=tuple(dict.fromkeys(self.artifact_ids)),
            rebound_artifact_ids=tuple(dict.fromkeys(self.rebound_artifact_ids)),
            hold_ids=tuple(dict.fromkeys(self.hold_ids)),
            proposal_links=tuple(dict.fromkeys(self.proposal_links)),
            defect_ids=tuple(dict.fromkeys(self.defect_ids)),
            retention_decision_ids=tuple(dict.fromkeys(self.retention_decision_ids)),
        )


_ACTIVE_RESTORE_JOURNAL: ContextVar[RestoreJournal | None] = ContextVar(
    "qaas_evidence_restore_journal", default=None
)


@contextmanager
def use_restore_journal(journal: RestoreJournal) -> Iterator[None]:
    """Bind the task-local insertion journal for one restore write attempt."""
    token = _ACTIVE_RESTORE_JOURNAL.set(journal)
    try:
        yield
    finally:
        _ACTIVE_RESTORE_JOURNAL.reset(token)


@runtime_checkable
class EvidenceStore(Protocol):
    """Transactional persistence boundary for PRD-005 registry and upload state."""

    async def upsert_plan(self, plan: RunEvidencePlan) -> None:
        """Create or replace an unfinalized run evidence plan."""
        ...

    async def get_plan(
        self, instance_id: str, run_id: str, attempt: int
    ) -> RunEvidencePlan | None:
        """Load a run evidence plan scoped to its instance."""
        ...

    async def record_shard_result(
        self, instance_id: str, run_id: str, attempt: int, result: ShardExecutionResult
    ) -> None:
        """Record the terminal classification and lineage of one shard attempt."""
        ...

    async def list_shard_results(
        self, instance_id: str, run_id: str, attempt: int
    ) -> list[ShardExecutionResult]:
        """List shard results for a run attempt."""
        ...

    async def create_upload(self, session: UploadSession) -> tuple[UploadSession, bool]:
        """Insert a resumable upload idempotently, returning ``(session, created)``."""
        ...

    async def get_upload_by_handle(self, upload_id: str) -> UploadSession | None:
        """Load an upload by its provider handle / upload ID."""
        ...

    async def get_upload_by_identity(
        self,
        instance_id: str,
        run_id: str,
        attempt: int,
        shard_id: str,
        idempotency_key: str,
    ) -> UploadSession | None:
        """Load an upload by its Adapter SPI idempotency identity."""
        ...

    async def update_upload(
        self, session: UploadSession, *, expected_version: datetime | None = None
    ) -> None:
        """Persist an updated upload state with optimistic concurrency."""
        ...

    async def add_upload_part(
        self, upload_id: str, part: UploadPartRecord, *, retry_delta: int = 0
    ) -> tuple[bool, int]:
        """Atomically append a chunk and update upload progress/retry count."""
        ...

    async def list_upload_parts(self, upload_id: str) -> list[UploadPartRecord]:
        """List contiguous chunks for an upload ordered by part number."""
        ...

    async def delete_upload_parts(self, upload_id: str) -> list[str]:
        """Remove staging chunk rows and return their blob storage keys."""
        ...

    async def put_artifact(self, artifact: StoredArtifact) -> StoredArtifact:
        """Insert or idempotently return the logical artifact record."""
        ...

    async def get_artifact(
        self, instance_id: str, artifact_id: str
    ) -> StoredArtifact | None:
        """Load an artifact scoped to its instance."""
        ...

    async def list_artifacts(
        self,
        instance_id: str,
        *,
        run_id: str | None = None,
        attempt: int | None = None,
        evidence_id: str | None = None,
    ) -> list[StoredArtifact]:
        """List artifacts matching optional run, attempt, or bundle filters."""
        ...

    async def update_artifact_status(
        self,
        instance_id: str,
        artifact_id: str,
        status: ArtifactStatus,
        *,
        deleted_at: datetime | None = None,
    ) -> None:
        """Transition an artifact lifecycle status."""
        ...

    async def bind_artifacts_to_bundle(
        self, evidence_id: str, artifact_ids: Sequence[str]
    ) -> None:
        """Bind verified artifacts immutably to a finalized EvidenceBundle."""
        ...

    async def save_bundle(
        self,
        record: BundleRecord,
        shards: Sequence[ShardExecutionResult],
        *,
        artifact_ids: Sequence[str] = (),
        check_verified_snapshot: bool = True,
    ) -> BundleRecord:
        """Persist an immutable EvidenceBundle, shards, and bindings atomically."""
        ...

    async def get_bundle(
        self, instance_id: str, evidence_id: str
    ) -> BundleRecord | None:
        """Load a finalized EvidenceBundle scoped to its instance."""
        ...

    async def get_bundle_for_attempt(
        self, instance_id: str, run_id: str, attempt: int
    ) -> BundleRecord | None:
        """Load the finalized bundle for a run attempt, if present."""
        ...

    async def add_defect(self, defect: EvidenceDefect) -> None:
        """Append a safe, redacted evidence-defect audit event."""
        ...

    async def list_defects(
        self,
        instance_id: str,
        *,
        run_id: str | None = None,
        evidence_id: str | None = None,
    ) -> list[EvidenceDefect]:
        """List evidence defects for an instance, run, or bundle."""
        ...

    async def put_hold(self, hold: EvidenceHold) -> EvidenceHold:
        """Create or update a legal/quarantine/proposal hold."""
        ...

    async def release_hold(
        self, instance_id: str, hold_id: str, *, released_by: str, released_at: datetime
    ) -> EvidenceHold:
        """Release an active hold with audit attribution."""
        ...

    async def list_holds(
        self, instance_id: str, *, active_only: bool = True
    ) -> list[EvidenceHold]:
        """List holds for an instance."""
        ...

    async def link_proposal(self, ref: ProposalEvidenceRef) -> None:
        """Record or update a Proposal-to-EvidenceBundle reference."""
        ...

    async def list_proposal_refs(
        self, instance_id: str, *, evidence_id: str | None = None
    ) -> list[ProposalEvidenceRef]:
        """List proposal references protecting bundles from deletion."""
        ...

    async def add_retention_decision(self, decision: RetentionDecision) -> None:
        """Record an auditable retention evaluation outcome."""
        ...

    async def list_retention_decisions(
        self, instance_id: str
    ) -> list[RetentionDecision]:
        """List retention decisions for an instance."""
        ...

    async def save_projection(self, record: ProjectionRecord) -> ProjectionRecord:
        """Persist or update a replaceable reporting projection."""
        ...

    async def get_projection(
        self, instance_id: str, evidence_id: str, projection_kind: str
    ) -> ProjectionRecord | None:
        """Load a reporting projection by bundle and kind."""
        ...

    async def rollback_restore(self, rollback: RestoreRollback) -> None:
        """Remove rows inserted during a failed restore transaction sequence."""
        ...

    async def storage_keys_in_use(self, storage_keys: Sequence[str]) -> set[str]:
        """Return storage keys referenced by any committed artifact row."""
        ...


def _upload_identity(session: UploadSession) -> tuple[str, str, int, str, str]:
    return (
        session.instance_id,
        session.run_id,
        session.attempt,
        session.shard_id,
        session.idempotency_key,
    )


def _artifact_identity(artifact: StoredArtifact) -> tuple[str, str, int, str, str]:
    return (
        artifact.instance_id,
        artifact.run_id,
        artifact.attempt,
        artifact.shard_id,
        artifact.artifact_id,
    )


def _check_upload_compatible(existing: UploadSession, candidate: UploadSession) -> None:
    if (
        existing.request_sha256 != candidate.request_sha256
        or existing.spec.artifact_id != candidate.spec.artifact_id
        or existing.spec.digest != candidate.spec.digest
        or existing.spec.size_bytes != candidate.spec.size_bytes
        or existing.spec.media_type != candidate.spec.media_type
    ):
        msg = "upload idempotency identity reused with a different artifact request"
        raise UploadConflictError(msg)


def _check_artifact_compatible(
    existing: StoredArtifact, candidate: StoredArtifact
) -> None:
    if existing.instance_id != candidate.instance_id:
        raise CrossInstanceAccessError(
            f"artifact {candidate.artifact_id} belongs to another instance"
        )
    if candidate.evidence_id is not None and existing.evidence_id not in (
        None,
        candidate.evidence_id,
    ):
        msg = (
            f"artifact {candidate.artifact_id} already finalized with a "
            "different digest or bundle binding"
        )
        raise EvidenceImmutableError(msg)
    if (
        existing.run_id != candidate.run_id
        or existing.attempt != candidate.attempt
        or existing.shard_id != candidate.shard_id
        or existing.artifact_type != candidate.artifact_type
        or existing.filename != sanitize_filename(candidate.filename)
        or existing.media_type != candidate.media_type
        or existing.size_bytes != candidate.size_bytes
        or existing.digest != candidate.digest
        or existing.declared_digest != candidate.declared_digest
    ):
        msg = (
            f"artifact {candidate.artifact_id} already exists under a different "
            "run, attempt, shard, media type, filename, or digest"
        )
        raise UploadConflictError(msg)


def _bundle_integrity_error(exc: IntegrityError) -> EvidenceError:
    orig = exc.orig
    sqlstate = getattr(orig, "sqlstate", None) or getattr(orig, "pgcode", None)
    if sqlstate == "23503" or "foreign key constraint failed" in str(exc).lower():
        return EvidenceError(
            "bundle foreign key reference violation",
            code="bundle_foreign_key_violation",
        )
    return EvidenceImmutableError("concurrent bundle finalization conflict")


def _check_spec_against_artifact(
    existing: StoredArtifact, session: UploadSession
) -> None:
    if existing.instance_id != session.instance_id:
        raise CrossInstanceAccessError(
            f"artifact {session.spec.artifact_id} belongs to another instance"
        )
    if (
        existing.run_id != session.run_id
        or existing.attempt != session.attempt
        or existing.shard_id != session.shard_id
        or existing.declared_digest != session.spec.digest
        or (
            existing.digest == existing.declared_digest
            and existing.size_bytes != session.spec.size_bytes
        )
    ):
        msg = (
            f"artifact {session.spec.artifact_id} already exists for a different "
            "run, attempt, shard, declared digest, or size"
        )
        raise UploadConflictError(msg)


def _canonical_field_value(value: Any) -> Any:
    if isinstance(value, datetime):
        return _utc(value).isoformat()
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, Mapping):
        return {str(key): _canonical_field_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_canonical_field_value(item) for item in value]
    return value


def _records_field_identical(left: Any, right: Any) -> bool:
    left_data = left.model_dump() if hasattr(left, "model_dump") else left
    right_data = right.model_dump() if hasattr(right, "model_dump") else right
    return bool(_canonical_field_value(left_data) == _canonical_field_value(right_data))


def _check_reupload_compatible(
    existing: StoredArtifact, session: UploadSession
) -> None:
    _check_spec_against_artifact(existing, session)
    declared_media = session.spec.media_type.split(";", 1)[0].strip().lower()
    if (
        existing.artifact_type != session.spec.artifact_type
        or existing.filename != sanitize_filename(session.spec.filename)
        or (
            declared_media != "application/octet-stream"
            and existing.media_type != declared_media
        )
    ):
        msg = (
            f"artifact {session.spec.artifact_id} already exists with a different "
            "media type, filename, or artifact type"
        )
        raise UploadConflictError(msg)


class InMemoryEvidenceStore:
    """Concurrency-safe deterministic store implementing the exact store invariants."""

    def __init__(self) -> None:
        """Initialize empty instance-scoped tables."""
        self._lock = asyncio.Lock()
        self._plans: dict[tuple[str, str, int], RunEvidencePlan] = {}
        self._shards: dict[tuple[str, str, int], dict[str, ShardExecutionResult]] = {}
        self._uploads: dict[str, UploadSession] = {}
        self._upload_keys: dict[tuple[str, str, int, str, str], str] = {}
        self._parts: dict[str, list[UploadPartRecord]] = {}
        self._artifacts: dict[str, StoredArtifact] = {}
        self._artifact_keys: dict[tuple[str, str, int, str, str], str] = {}
        self._bundles: dict[str, BundleRecord] = {}
        self._bundle_attempts: dict[tuple[str, str, int], str] = {}
        self._defects: list[EvidenceDefect] = []
        self._holds: dict[str, EvidenceHold] = {}
        self._proposals: dict[tuple[str, str], ProposalEvidenceRef] = {}
        self._retention: list[RetentionDecision] = []
        self._projections: dict[tuple[str, str], ProjectionRecord] = {}

    async def upsert_plan(self, plan: RunEvidencePlan) -> None:
        """Create or replace an unfinalized plan, rejecting post-finalization edits."""
        journal = _ACTIVE_RESTORE_JOURNAL.get()
        key = (plan.instance_id, plan.run_id, plan.attempt)
        async with self._lock:
            if key in self._bundle_attempts:
                existing = self._plans[key]
                if existing.run_spec_sha256 != plan.run_spec_sha256:
                    msg = (
                        "cannot replace evidence plan for an already finalized attempt"
                    )
                    raise EvidenceImmutableError(msg)
                return
            existing_plan = self._plans.get(key)
            if existing_plan is not None and _records_field_identical(
                existing_plan, plan
            ):
                return
            if existing_plan is None and journal is not None:
                journal.run_keys.append((plan.run_id, plan.attempt))
            self._plans[key] = plan

    async def get_plan(
        self, instance_id: str, run_id: str, attempt: int
    ) -> RunEvidencePlan | None:
        """Load a run evidence plan."""
        async with self._lock:
            plan = self._plans.get((instance_id, run_id, attempt))
            if plan is not None and plan.instance_id != instance_id:
                return None
            return plan

    async def record_shard_result(
        self, instance_id: str, run_id: str, attempt: int, result: ShardExecutionResult
    ) -> None:
        """Record a shard result unless the attempt bundle is already finalized."""
        if result.attempt != attempt:
            msg = "shard result attempt does not match run attempt"
            raise UploadConflictError(msg)
        key = (instance_id, run_id, attempt)
        async with self._lock:
            if key in self._bundle_attempts:
                msg = "cannot modify shard results after bundle finalization"
                raise EvidenceImmutableError(msg)
            self._shards.setdefault(key, {})[result.shard_id] = result

    async def list_shard_results(
        self, instance_id: str, run_id: str, attempt: int
    ) -> list[ShardExecutionResult]:
        """List shard results for an attempt."""
        async with self._lock:
            return list(self._shards.get((instance_id, run_id, attempt), {}).values())

    async def create_upload(self, session: UploadSession) -> tuple[UploadSession, bool]:
        """Create an upload idempotently, rejecting conflicting identity reuse."""
        identity = _upload_identity(session)
        async with self._lock:
            existing_id = self._upload_keys.get(identity)
            if existing_id is not None:
                existing = self._uploads[existing_id]
                _check_upload_compatible(existing, session)
                if existing.spec.artifact_id != session.spec.artifact_id:
                    msg = "idempotency key rebound to a different artifact"
                    raise UploadConflictError(msg)
                return existing, False
            existing_art = self._artifacts.get(session.spec.artifact_id)
            if existing_art is not None:
                _check_spec_against_artifact(existing_art, session)
            self._uploads[session.upload_id] = session
            self._upload_keys[identity] = session.upload_id
            self._parts[session.upload_id] = []
            return session, True

    async def get_upload_by_handle(self, upload_id: str) -> UploadSession | None:
        """Load an upload by handle."""
        async with self._lock:
            return self._uploads.get(upload_id)

    async def get_upload_by_identity(
        self,
        instance_id: str,
        run_id: str,
        attempt: int,
        shard_id: str,
        idempotency_key: str,
    ) -> UploadSession | None:
        """Load an upload by idempotency identity."""
        async with self._lock:
            upload_id = self._upload_keys.get(
                (instance_id, run_id, attempt, shard_id, idempotency_key)
            )
            return self._uploads.get(upload_id) if upload_id else None

    async def update_upload(
        self, session: UploadSession, *, expected_version: datetime | None = None
    ) -> None:
        """Update upload state, rejecting stale writers."""
        async with self._lock:
            current = self._uploads.get(session.upload_id)
            if current is None:
                raise EvidenceNotFoundError(f"upload {session.upload_id} not found")
            if expected_version is not None and current.updated_at != expected_version:
                msg = "concurrent upload modification detected"
                raise UploadConflictError(msg)
            self._uploads[session.upload_id] = session

    async def add_upload_part(
        self, upload_id: str, part: UploadPartRecord, *, retry_delta: int = 0
    ) -> tuple[bool, int]:
        """Atomically append a part and update progress/retry under one lock."""
        async with self._lock:
            session = self._uploads.get(upload_id)
            if session is None:
                raise EvidenceNotFoundError(f"upload {upload_id} not found")
            parts = self._parts.setdefault(upload_id, [])
            expected_offset = (
                parts[-1].byte_offset + parts[-1].size_bytes if parts else 0
            )
            if part.byte_offset < expected_offset:
                for existing in parts:
                    if (
                        existing.byte_offset == part.byte_offset
                        and existing.size_bytes == part.size_bytes
                        and existing.digest == part.digest
                    ):
                        self._uploads[upload_id] = session.model_copy(
                            update={
                                "retry_count": session.retry_count + 1,
                                "updated_at": part.created_at,
                            }
                        )
                        return False, 1
                msg = "overlapping upload chunk does not match previously stored bytes"
                raise UploadConflictError(msg)
            if part.byte_offset != expected_offset:
                msg = (
                    f"non-contiguous upload offset {part.byte_offset}; "
                    f"expected {expected_offset}"
                )
                raise UploadConflictError(msg)
            parts.append(part)
            self._uploads[upload_id] = session.model_copy(
                update={
                    "bytes_received": part.byte_offset + part.size_bytes,
                    "part_count": part.part_number,
                    "retry_count": session.retry_count + retry_delta,
                    "state": UploadState.RUNNING,
                    "updated_at": part.created_at,
                }
            )
            return True, 0

    async def list_upload_parts(self, upload_id: str) -> list[UploadPartRecord]:
        """List parts in contiguous order."""
        async with self._lock:
            return list(self._parts.get(upload_id, ()))

    async def delete_upload_parts(self, upload_id: str) -> list[str]:
        """Clear staging parts and return blob keys for cleanup."""
        async with self._lock:
            parts = self._parts.pop(upload_id, [])
            return [part.storage_key for part in parts]

    async def put_artifact(self, artifact: StoredArtifact) -> StoredArtifact:
        """Insert or idempotently return an artifact keyed by logical identity."""
        journal = _ACTIVE_RESTORE_JOURNAL.get()
        key = _artifact_identity(artifact)
        async with self._lock:
            existing_id = self._artifact_keys.get(key)
            if existing_id is not None:
                existing = self._artifacts[existing_id]
                _check_artifact_compatible(existing, artifact)
                return existing
            if artifact.artifact_id in self._artifacts:
                existing = self._artifacts[artifact.artifact_id]
                _check_artifact_compatible(existing, artifact)
                return existing
            bound_bundle = self._bundle_attempts.get(
                (artifact.instance_id, artifact.run_id, artifact.attempt)
            )
            if bound_bundle is not None and artifact.evidence_id != bound_bundle:
                msg = (
                    "cannot finalize a new artifact after the attempt bundle "
                    "is finalized"
                )
                raise EvidenceImmutableError(msg)
            self._artifacts[artifact.artifact_id] = artifact
            self._artifact_keys[key] = artifact.artifact_id
            if journal is not None:
                journal.artifact_ids.append(artifact.artifact_id)
            return artifact

    async def get_artifact(
        self, instance_id: str, artifact_id: str
    ) -> StoredArtifact | None:
        """Load an artifact scoped to its instance."""
        async with self._lock:
            artifact = self._artifacts.get(artifact_id)
            if artifact is None or artifact.instance_id != instance_id:
                return None
            return artifact

    async def list_artifacts(
        self,
        instance_id: str,
        *,
        run_id: str | None = None,
        attempt: int | None = None,
        evidence_id: str | None = None,
    ) -> list[StoredArtifact]:
        """List artifacts for an instance with optional filters."""
        async with self._lock:
            items = [
                art
                for art in self._artifacts.values()
                if art.instance_id == instance_id
                and (run_id is None or art.run_id == run_id)
                and (attempt is None or art.attempt == attempt)
                and (evidence_id is None or art.evidence_id == evidence_id)
            ]
            return sorted(items, key=lambda art: (art.shard_id, art.artifact_id))

    async def update_artifact_status(
        self,
        instance_id: str,
        artifact_id: str,
        status: ArtifactStatus,
        *,
        deleted_at: datetime | None = None,
    ) -> None:
        """Update an artifact status within its instance."""
        async with self._lock:
            artifact = self._artifacts.get(artifact_id)
            if artifact is None or artifact.instance_id != instance_id:
                raise EvidenceNotFoundError(f"artifact {artifact_id} not found")
            self._artifacts[artifact_id] = artifact.model_copy(
                update={
                    "status": status,
                    "deleted_at": deleted_at,
                    "updated_at": _utc(datetime.now(UTC)),
                }
            )

    async def bind_artifacts_to_bundle(
        self, evidence_id: str, artifact_ids: Sequence[str]
    ) -> None:
        """Bind same-attempt artifacts to a finalized bundle atomically."""
        journal = _ACTIVE_RESTORE_JOURNAL.get()
        async with self._lock:
            record = self._bundles.get(evidence_id)
            if record is None:
                raise EvidenceNotFoundError(f"bundle {evidence_id} not found")
            staged: list[tuple[str, StoredArtifact]] = []
            for artifact_id in dict.fromkeys(artifact_ids):
                artifact = self._artifacts.get(artifact_id)
                if (
                    artifact is None
                    or artifact.instance_id != record.instance_id
                    or artifact.run_id != record.run_id
                    or artifact.attempt != record.attempt
                ):
                    raise CrossInstanceAccessError(
                        "bundle binding references a foreign or missing artifact"
                    )
                if artifact.evidence_id not in (None, evidence_id):
                    raise EvidenceImmutableError(
                        "artifact is already bound to another bundle"
                    )
                if artifact.evidence_id is None and journal is not None:
                    journal.rebound_artifact_ids.append(artifact_id)
                staged.append(
                    (
                        artifact_id,
                        artifact.model_copy(update={"evidence_id": evidence_id}),
                    )
                )
            for artifact_id, updated in staged:
                self._artifacts[artifact_id] = updated

    async def save_bundle(
        self,
        record: BundleRecord,
        shards: Sequence[ShardExecutionResult],
        *,
        artifact_ids: Sequence[str] = (),
        check_verified_snapshot: bool = True,
    ) -> BundleRecord:
        """Save an immutable bundle and bind its artifacts under one lock."""
        journal = _ACTIVE_RESTORE_JOURNAL.get()
        key = (record.instance_id, record.run_id, record.attempt)
        async with self._lock:
            existing_id = self._bundle_attempts.get(key)
            if existing_id is not None:
                existing = self._bundles[existing_id]
                if existing.bundle["bundle_sha256"] != record.bundle["bundle_sha256"]:
                    msg = (
                        "attempt already finalized with a different "
                        "EvidenceBundle digest"
                    )
                    raise EvidenceImmutableError(msg)
                return existing
            if record.evidence_id in self._bundles:
                existing = self._bundles[record.evidence_id]
                if existing.bundle["bundle_sha256"] != record.bundle["bundle_sha256"]:
                    msg = "evidence_id already bound to another bundle digest"
                    raise EvidenceImmutableError(msg)
                return existing
            if check_verified_snapshot:
                live_verified = {
                    art.artifact_id
                    for art in self._artifacts.values()
                    if art.instance_id == record.instance_id
                    and art.run_id == record.run_id
                    and art.attempt == record.attempt
                    and art.status == ArtifactStatus.VERIFIED
                }
                if live_verified != set(artifact_ids):
                    raise UploadConflictError(
                        "verified artifacts changed while finalizing bundle",
                        code="bundle_artifacts_changed",
                    )
            to_bind: list[StoredArtifact] = []
            for artifact_id in dict.fromkeys(artifact_ids):
                artifact = self._artifacts.get(artifact_id)
                if (
                    artifact is None
                    or artifact.instance_id != record.instance_id
                    or artifact.run_id != record.run_id
                    or artifact.attempt != record.attempt
                ):
                    raise CrossInstanceAccessError(
                        "bundle binding references a foreign or missing artifact"
                    )
                if artifact.evidence_id not in (None, record.evidence_id):
                    raise EvidenceImmutableError(
                        "artifact is already bound to another bundle"
                    )
                to_bind.append(artifact)
            self._bundles[record.evidence_id] = record
            self._bundle_attempts[key] = record.evidence_id
            self._shards[key] = {shard.shard_id: shard for shard in shards}
            if journal is not None:
                journal.evidence_ids.append(record.evidence_id)
            for artifact in to_bind:
                if artifact.evidence_id is None and journal is not None:
                    journal.rebound_artifact_ids.append(artifact.artifact_id)
                self._artifacts[artifact.artifact_id] = artifact.model_copy(
                    update={"evidence_id": record.evidence_id}
                )
            return record

    async def get_bundle(
        self, instance_id: str, evidence_id: str
    ) -> BundleRecord | None:
        """Load a bundle scoped to its instance."""
        async with self._lock:
            record = self._bundles.get(evidence_id)
            if record is None or record.instance_id != instance_id:
                return None
            return record

    async def get_bundle_for_attempt(
        self, instance_id: str, run_id: str, attempt: int
    ) -> BundleRecord | None:
        """Load a bundle by run attempt."""
        async with self._lock:
            evidence_id = self._bundle_attempts.get((instance_id, run_id, attempt))
            return self._bundles.get(evidence_id) if evidence_id else None

    async def add_defect(self, defect: EvidenceDefect) -> None:
        """Append a defect audit record, skipping exact-identical repeats."""
        journal = _ACTIVE_RESTORE_JOURNAL.get()
        async with self._lock:
            for existing in self._defects:
                if existing.defect_id == defect.defect_id:
                    if existing.instance_id != defect.instance_id:
                        raise CrossInstanceAccessError(
                            "defect_id belongs to another instance"
                        )
                    if not _records_field_identical(existing, defect):
                        raise EvidenceImmutableError(
                            f"defect {defect.defect_id} already exists with "
                            "different content"
                        )
                    return
            self._defects.append(defect)
            if journal is not None:
                journal.defect_ids.append(defect.defect_id)

    async def list_defects(
        self,
        instance_id: str,
        *,
        run_id: str | None = None,
        evidence_id: str | None = None,
    ) -> list[EvidenceDefect]:
        """List defects scoped to the instance."""
        async with self._lock:
            return [
                defect
                for defect in self._defects
                if defect.instance_id == instance_id
                and (run_id is None or defect.run_id == run_id)
                and (evidence_id is None or defect.evidence_id == evidence_id)
            ]

    async def put_hold(self, hold: EvidenceHold) -> EvidenceHold:
        """Create a hold idempotently; existing holds cannot be altered or released."""
        journal = _ACTIVE_RESTORE_JOURNAL.get()
        async with self._lock:
            existing = self._holds.get(hold.hold_id)
            if existing is not None:
                _check_hold_compatible(existing, hold)
                return existing
            self._holds[hold.hold_id] = hold
            if journal is not None:
                journal.hold_ids.append(hold.hold_id)
            return hold

    async def release_hold(
        self, instance_id: str, hold_id: str, *, released_by: str, released_at: datetime
    ) -> EvidenceHold:
        """Release an active hold."""
        async with self._lock:
            hold = self._holds.get(hold_id)
            if hold is None or hold.instance_id != instance_id:
                raise EvidenceNotFoundError(f"hold {hold_id} not found")
            if not hold.active:
                return hold
            released = hold.model_copy(
                update={
                    "active": False,
                    "released_by": released_by,
                    "released_at": _utc(released_at),
                }
            )
            self._holds[hold_id] = released
            return released

    async def list_holds(
        self, instance_id: str, *, active_only: bool = True
    ) -> list[EvidenceHold]:
        """List holds for an instance."""
        async with self._lock:
            return [
                hold
                for hold in self._holds.values()
                if hold.instance_id == instance_id and (hold.active or not active_only)
            ]

    async def link_proposal(self, ref: ProposalEvidenceRef) -> None:
        """Link a proposal to a bundle."""
        journal = _ACTIVE_RESTORE_JOURNAL.get()
        async with self._lock:
            key = (ref.proposal_id, ref.evidence_id)
            existing = self._proposals.get(key)
            if existing is not None and existing.instance_id != ref.instance_id:
                raise CrossInstanceAccessError(
                    "proposal reference belongs to another instance"
                )
            if existing is None and journal is not None:
                journal.proposal_links.append(key)
            self._proposals[key] = ref

    async def list_proposal_refs(
        self, instance_id: str, *, evidence_id: str | None = None
    ) -> list[ProposalEvidenceRef]:
        """List proposal references for an instance."""
        async with self._lock:
            return [
                ref
                for ref in self._proposals.values()
                if ref.instance_id == instance_id
                and (evidence_id is None or ref.evidence_id == evidence_id)
            ]

    async def add_retention_decision(self, decision: RetentionDecision) -> None:
        """Append a retention decision, skipping exact-identical repeats."""
        journal = _ACTIVE_RESTORE_JOURNAL.get()
        async with self._lock:
            for existing in self._retention:
                if existing.decision_id == decision.decision_id:
                    if existing.instance_id != decision.instance_id:
                        raise CrossInstanceAccessError(
                            "retention decision_id belongs to another instance"
                        )
                    if not _records_field_identical(existing, decision):
                        raise EvidenceImmutableError(
                            f"retention decision {decision.decision_id} already "
                            "exists with different content"
                        )
                    return
            self._retention.append(decision)
            if journal is not None:
                journal.retention_decision_ids.append(decision.decision_id)

    async def list_retention_decisions(
        self, instance_id: str
    ) -> list[RetentionDecision]:
        """List retention decisions for an instance."""
        async with self._lock:
            return [item for item in self._retention if item.instance_id == instance_id]

    async def save_projection(self, record: ProjectionRecord) -> ProjectionRecord:
        """Save or replace a reporting projection."""
        key = (record.evidence_id, record.projection_kind)
        async with self._lock:
            self._projections[key] = record
            return record

    async def get_projection(
        self, instance_id: str, evidence_id: str, projection_kind: str
    ) -> ProjectionRecord | None:
        """Load a reporting projection scoped to its instance."""
        async with self._lock:
            record = self._projections.get((evidence_id, projection_kind))
            if record is None or record.instance_id != instance_id:
                return None
            return record

    async def rollback_restore(self, rollback: RestoreRollback) -> None:
        """Remove rows inserted during a failed restore."""
        async with self._lock:
            for artifact_id in rollback.artifact_ids:
                art = self._artifacts.get(artifact_id)
                if art is not None and art.instance_id == rollback.instance_id:
                    self._artifacts.pop(artifact_id, None)
                    self._artifact_keys.pop(_artifact_identity(art), None)
            for artifact_id in rollback.rebound_artifact_ids:
                art = self._artifacts.get(artifact_id)
                if art is not None and art.instance_id == rollback.instance_id:
                    self._artifacts[artifact_id] = art.model_copy(
                        update={"evidence_id": None}
                    )
            for evidence_id in rollback.evidence_ids:
                rec = self._bundles.get(evidence_id)
                if rec is not None and rec.instance_id == rollback.instance_id:
                    self._bundles.pop(evidence_id, None)
                    self._bundle_attempts.pop(
                        (rec.instance_id, rec.run_id, rec.attempt), None
                    )
            for run_id, attempt in rollback.run_keys:
                key = (rollback.instance_id, run_id, attempt)
                has_artifacts = any(
                    art.instance_id == rollback.instance_id
                    and art.run_id == run_id
                    and art.attempt == attempt
                    for art in self._artifacts.values()
                )
                if key not in self._bundle_attempts and not has_artifacts:
                    self._plans.pop(key, None)
                    self._shards.pop(key, None)
            for hold_id in rollback.hold_ids:
                hold = self._holds.get(hold_id)
                if hold is not None and hold.instance_id == rollback.instance_id:
                    self._holds.pop(hold_id, None)
            for pair in rollback.proposal_links:
                ref = self._proposals.get(pair)
                if ref is not None and ref.instance_id == rollback.instance_id:
                    self._proposals.pop(pair, None)
            self._defects = [
                item
                for item in self._defects
                if not (
                    item.instance_id == rollback.instance_id
                    and item.defect_id in rollback.defect_ids
                )
            ]
            self._retention = [
                item
                for item in self._retention
                if not (
                    item.instance_id == rollback.instance_id
                    and item.decision_id in rollback.retention_decision_ids
                )
            ]

    async def storage_keys_in_use(self, storage_keys: Sequence[str]) -> set[str]:
        """Return storage keys referenced by any committed artifact row."""
        if not storage_keys:
            return set()
        wanted = set(storage_keys)
        async with self._lock:
            return {
                art.storage_key
                for art in self._artifacts.values()
                if art.storage_key in wanted
            }


def _plan_from_row(row: EvidenceRunRow) -> RunEvidencePlan:
    data = {key: value for key, value in row.plan.items() if key != "shard_results"}
    return RunEvidencePlan.model_validate(data)


def _upload_from_row(row: EvidenceUploadRow) -> UploadSession:
    return UploadSession(
        upload_id=row.upload_id,
        instance_id=row.instance_id,
        run_id=row.run_id,
        attempt=row.attempt,
        shard_id=row.shard_id,
        idempotency_key=row.idempotency_key,
        request_sha256=row.request_sha256,
        spec=ArtifactUploadSpec(
            artifact_id=row.artifact_id,
            shard_id=row.shard_id,
            artifact_type=row.artifact_type,
            filename=row.filename,
            media_type=row.media_type,
            size_bytes=row.expected_size_bytes,
            digest=row.expected_digest,
            classification=DataClassification(row.classification),
            retention=row.retention,
            runner_identity=row.runner_identity,
            sandbox_vm_id=row.sandbox_vm_id,
        ),
        bytes_received=row.bytes_received,
        part_count=row.part_count,
        retry_count=row.retry_count,
        state=UploadState(row.state),
        provider_handle=row.provider_handle,
        error=row.error,
        created_at=_utc(row.created_at),
        updated_at=_utc(row.updated_at),
    )


def _hold_from_row(row: EvidenceHoldRow) -> EvidenceHold:
    return EvidenceHold(
        hold_id=row.hold_id,
        instance_id=row.instance_id,
        scope=HoldScope(row.scope),
        target_id=row.target_id,
        hold_type=HoldType(row.hold_type),
        reason=row.reason,
        active=row.active,
        created_by=row.created_by,
        created_at=_utc(row.created_at),
        released_at=_utc(row.released_at) if row.released_at else None,
        released_by=row.released_by,
    )


def _check_hold_compatible(existing: EvidenceHold, candidate: EvidenceHold) -> None:
    if (
        existing.instance_id != candidate.instance_id
        or existing.scope != candidate.scope
        or existing.target_id != candidate.target_id
        or existing.hold_type != candidate.hold_type
        or existing.reason != candidate.reason
        or existing.created_by != candidate.created_by
        or _utc(existing.created_at) != _utc(candidate.created_at)
        or existing.active != candidate.active
        or (
            existing.released_at is not None
            and candidate.released_at is not None
            and _utc(existing.released_at) != _utc(candidate.released_at)
        )
        or existing.released_by != candidate.released_by
    ):
        msg = (
            f"hold {candidate.hold_id} already exists with a different state; "
            "holds cannot be overwritten or released outside release_hold"
        )
        raise EvidenceImmutableError(msg)


def _defect_from_row(row: EvidenceDefectRow) -> EvidenceDefect:
    return EvidenceDefect(
        defect_id=row.defect_id,
        instance_id=row.instance_id,
        run_id=row.run_id,
        attempt=row.attempt,
        evidence_id=row.evidence_id,
        artifact_id=row.artifact_id,
        shard_id=row.shard_id,
        defect_type=DefectType(row.defect_type),
        severity=DefectSeverity(row.severity),
        action=DefectAction(row.action),
        detail=row.detail,
        created_at=_utc(row.created_at),
    )


def _retention_from_row(row: EvidenceRetentionEventRow) -> RetentionDecision:
    return RetentionDecision(
        decision_id=row.event_id,
        artifact_id=row.artifact_id,
        instance_id=row.instance_id,
        action=RetentionAction(row.action),
        reason=row.reason,
        policy=row.policy,
        evaluated_at=_utc(row.created_at),
    )


def _artifact_from_row(row: EvidenceArtifactRow) -> StoredArtifact:
    return StoredArtifact(
        artifact_id=row.artifact_id,
        instance_id=row.instance_id,
        run_id=row.run_id,
        attempt=row.attempt,
        evidence_id=row.evidence_id,
        shard_id=row.shard_id,
        artifact_type=row.artifact_type,
        uri=row.uri,
        storage_key=row.storage_key,
        filename=row.filename,
        media_type=row.media_type,
        size_bytes=row.size_bytes,
        digest=row.digest,
        declared_digest=row.declared_digest,
        classification=DataClassification(row.classification),
        retention=row.retention,
        status=ArtifactStatus(row.status),
        runner_identity=row.runner_identity,
        sandbox_vm_id=row.sandbox_vm_id,
        quarantine_reason=row.quarantine_reason,
        created_at=_utc(row.created_at),
        updated_at=_utc(row.updated_at),
        deleted_at=_utc(row.deleted_at) if row.deleted_at else None,
    )


class SqlAlchemyEvidenceStore:
    """PostgreSQL/SQLAlchemy async implementation of :class:`EvidenceStore`.

    Uses ``async_sessionmaker[AsyncSession]`` so PRD-003 wires the instance-local
    Railway PostgreSQL engine (``postgresql+asyncpg://...``) directly.
    """

    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        """Initialize with an async session factory."""
        self._sessions = session_factory
        factory_kw = getattr(session_factory, "kw", None)
        bind = factory_kw.get("bind") if isinstance(factory_kw, dict) else None
        self._is_sqlite = (
            getattr(getattr(bind, "dialect", None), "name", None) == "sqlite"
        )
        self._sqlite_write_lock = asyncio.Lock()

    @asynccontextmanager
    async def _sqlite_lock_guard(self) -> AsyncIterator[None]:
        if self._is_sqlite:
            async with self._sqlite_write_lock:
                yield
        else:
            yield

    @asynccontextmanager
    async def _write_tx(self) -> AsyncIterator[AsyncSession]:
        async with self._sqlite_lock_guard(), self._sessions.begin() as session:
            yield session

    async def upsert_plan(self, plan: RunEvidencePlan) -> None:
        """Insert or update an unfinalized run plan."""
        journal = _ACTIVE_RESTORE_JOURNAL.get()
        now = datetime.now(UTC)
        try:
            async with self._write_tx() as session:
                existing_bundle = await session.scalar(
                    select(EvidenceBundleRow.evidence_id).where(
                        EvidenceBundleRow.instance_id == plan.instance_id,
                        EvidenceBundleRow.run_id == plan.run_id,
                        EvidenceBundleRow.attempt == plan.attempt,
                    )
                )
                if existing_bundle is not None:
                    return
                row = await session.get(EvidenceRunRow, (plan.run_id, plan.attempt))
                payload = plan.model_dump(mode="json")
                if row is None:
                    session.add(
                        EvidenceRunRow(
                            run_id=plan.run_id,
                            instance_id=plan.instance_id,
                            attempt=plan.attempt,
                            run_spec_sha256=plan.run_spec_sha256,
                            status="running",
                            plan=payload,
                            started_at=plan.started_at_dt,
                            created_at=now,
                            updated_at=now,
                        )
                    )
                    if journal is not None:
                        journal.run_keys.append((plan.run_id, plan.attempt))
                elif row.instance_id != plan.instance_id:
                    raise CrossInstanceAccessError(
                        "run attempt already exists under another instance"
                    )
                else:
                    if _records_field_identical(_plan_from_row(row), plan):
                        return
                    staged = (
                        row.plan.get("shard_results")
                        if isinstance(row.plan, dict)
                        else None
                    )
                    if staged:
                        payload["shard_results"] = staged
                    row.plan = payload
                    row.run_spec_sha256 = plan.run_spec_sha256
                    row.updated_at = now
        except IntegrityError as exc:
            raise UploadConflictError("concurrent conflicting plan insert") from exc

    async def get_plan(
        self, instance_id: str, run_id: str, attempt: int
    ) -> RunEvidencePlan | None:
        """Load a run plan scoped to its instance."""
        async with self._sessions() as session:
            row = await session.get(EvidenceRunRow, (run_id, attempt))
            if row is None or row.instance_id != instance_id:
                return None
            return _plan_from_row(row)

    async def record_shard_result(
        self, instance_id: str, run_id: str, attempt: int, result: ShardExecutionResult
    ) -> None:
        """Stage a shard result in the run plan JSON until bundle finalization."""
        if result.attempt != attempt:
            msg = "shard result attempt does not match run attempt"
            raise UploadConflictError(msg)
        async with self._write_tx() as session:
            row = await session.get(EvidenceRunRow, (run_id, attempt))
            if row is None or row.instance_id != instance_id:
                raise EvidenceNotFoundError("run evidence plan not found")
            plan_data = dict(row.plan)
            results = dict(plan_data.get("shard_results", {}))
            results[result.shard_id] = result.model_dump(mode="json")
            plan_data["shard_results"] = results
            row.plan = plan_data
            row.updated_at = datetime.now(UTC)

    async def list_shard_results(
        self, instance_id: str, run_id: str, attempt: int
    ) -> list[ShardExecutionResult]:
        """List shard results for an unfinalized attempt."""
        async with self._sessions() as session:
            row = await session.get(EvidenceRunRow, (run_id, attempt))
            if row is None or row.instance_id != instance_id:
                return []
            raw = row.plan.get("shard_results", {})
            return [ShardExecutionResult.model_validate(item) for item in raw.values()]

    async def create_upload(self, session: UploadSession) -> tuple[UploadSession, bool]:
        """Insert a resumable upload idempotently."""
        async with self._write_tx() as db:
            existing = await db.scalar(
                select(EvidenceUploadRow).where(
                    EvidenceUploadRow.instance_id == session.instance_id,
                    EvidenceUploadRow.run_id == session.run_id,
                    EvidenceUploadRow.attempt == session.attempt,
                    EvidenceUploadRow.shard_id == session.shard_id,
                    EvidenceUploadRow.idempotency_key == session.idempotency_key,
                )
            )
            if existing is not None:
                loaded = _upload_from_row(existing)
                _check_upload_compatible(loaded, session)
                return loaded, False
            existing_art_row = await db.get(
                EvidenceArtifactRow, session.spec.artifact_id
            )
            if existing_art_row is not None:
                _check_spec_against_artifact(
                    _artifact_from_row(existing_art_row), session
                )
            row = EvidenceUploadRow(
                upload_id=session.upload_id,
                instance_id=session.instance_id,
                run_id=session.run_id,
                attempt=session.attempt,
                shard_id=session.shard_id,
                idempotency_key=session.idempotency_key,
                request_sha256=session.request_sha256,
                artifact_id=session.spec.artifact_id,
                artifact_type=session.spec.artifact_type,
                filename=session.spec.filename,
                media_type=session.spec.media_type,
                expected_size_bytes=session.spec.size_bytes,
                expected_digest=session.spec.digest,
                classification=session.spec.classification.value,
                retention=session.spec.retention,
                runner_identity=session.spec.runner_identity,
                sandbox_vm_id=session.spec.sandbox_vm_id,
                bytes_received=session.bytes_received,
                part_count=session.part_count,
                retry_count=session.retry_count,
                state=session.state.value,
                provider_handle=session.provider_handle,
                error=session.error,
                created_at=session.created_at,
                updated_at=session.updated_at,
            )
            db.add(row)
            try:
                await db.flush()
            except IntegrityError as exc:
                raise UploadConflictError(
                    "concurrent conflicting upload insert"
                ) from exc
            return session, True

    async def get_upload_by_handle(self, upload_id: str) -> UploadSession | None:
        """Load an upload by handle."""
        async with self._sessions() as db:
            row = await db.get(EvidenceUploadRow, upload_id)
            return _upload_from_row(row) if row else None

    async def get_upload_by_identity(
        self,
        instance_id: str,
        run_id: str,
        attempt: int,
        shard_id: str,
        idempotency_key: str,
    ) -> UploadSession | None:
        """Load an upload by idempotency identity."""
        async with self._sessions() as db:
            row = await db.scalar(
                select(EvidenceUploadRow).where(
                    EvidenceUploadRow.instance_id == instance_id,
                    EvidenceUploadRow.run_id == run_id,
                    EvidenceUploadRow.attempt == attempt,
                    EvidenceUploadRow.shard_id == shard_id,
                    EvidenceUploadRow.idempotency_key == idempotency_key,
                )
            )
            return _upload_from_row(row) if row else None

    async def update_upload(
        self, session: UploadSession, *, expected_version: datetime | None = None
    ) -> None:
        """Update upload progress with optimistic version checking."""
        async with self._write_tx() as db:
            stmt = (
                update(EvidenceUploadRow)
                .where(EvidenceUploadRow.upload_id == session.upload_id)
                .values(
                    bytes_received=session.bytes_received,
                    part_count=session.part_count,
                    retry_count=session.retry_count,
                    state=session.state.value,
                    error=session.error,
                    updated_at=session.updated_at,
                )
            )
            if expected_version is not None:
                stmt = stmt.where(EvidenceUploadRow.updated_at == expected_version)
            result = cast("CursorResult[Any]", await db.execute(stmt))
            if result.rowcount != 1:
                raise UploadConflictError("upload update conflict or missing upload")

    async def add_upload_part(
        self, upload_id: str, part: UploadPartRecord, *, retry_delta: int = 0
    ) -> tuple[bool, int]:
        """Atomically append a part and bump progress/retry in one transaction."""
        async with self._write_tx() as db:
            upload = await db.get(EvidenceUploadRow, upload_id, with_for_update=True)
            if upload is None:
                raise EvidenceNotFoundError(f"upload {upload_id} not found")
            last = await db.scalar(
                select(EvidenceUploadPartRow)
                .where(EvidenceUploadPartRow.upload_id == upload_id)
                .order_by(EvidenceUploadPartRow.part_number.desc())
                .limit(1)
            )
            expected_offset = (
                last.byte_offset + last.size_bytes if last is not None else 0
            )
            if part.byte_offset < expected_offset:
                duplicate = await db.scalar(
                    select(EvidenceUploadPartRow).where(
                        EvidenceUploadPartRow.upload_id == upload_id,
                        EvidenceUploadPartRow.byte_offset == part.byte_offset,
                        EvidenceUploadPartRow.size_bytes == part.size_bytes,
                        EvidenceUploadPartRow.digest == part.digest,
                    )
                )
                if duplicate is not None:
                    upload.retry_count += 1
                    upload.updated_at = part.created_at
                    return False, 1
                raise UploadConflictError("overlapping upload chunk digest mismatch")
            if part.byte_offset != expected_offset:
                raise UploadConflictError(
                    f"non-contiguous chunk offset {part.byte_offset} "
                    f"!= {expected_offset}"
                )
            db.add(
                EvidenceUploadPartRow(
                    upload_id=upload_id,
                    part_number=part.part_number,
                    byte_offset=part.byte_offset,
                    size_bytes=part.size_bytes,
                    digest=part.digest,
                    storage_key=part.storage_key,
                    created_at=part.created_at,
                )
            )
            upload.bytes_received = part.byte_offset + part.size_bytes
            upload.part_count = part.part_number
            upload.retry_count += retry_delta
            upload.state = UploadState.RUNNING.value
            upload.updated_at = part.created_at
            return True, 0

    async def list_upload_parts(self, upload_id: str) -> list[UploadPartRecord]:
        """List upload parts ordered by part number."""
        async with self._sessions() as db:
            rows = await db.scalars(
                select(EvidenceUploadPartRow)
                .where(EvidenceUploadPartRow.upload_id == upload_id)
                .order_by(EvidenceUploadPartRow.part_number)
            )
            return [
                UploadPartRecord(
                    part_number=row.part_number,
                    byte_offset=row.byte_offset,
                    size_bytes=row.size_bytes,
                    digest=row.digest,
                    storage_key=row.storage_key,
                    created_at=_utc(row.created_at),
                )
                for row in rows
            ]

    async def delete_upload_parts(self, upload_id: str) -> list[str]:
        """Delete staging part rows and return their blob keys."""
        async with self._write_tx() as db:
            rows = await db.scalars(
                select(EvidenceUploadPartRow).where(
                    EvidenceUploadPartRow.upload_id == upload_id
                )
            )
            keys = [row.storage_key for row in rows]
            await db.execute(
                delete(EvidenceUploadPartRow).where(
                    EvidenceUploadPartRow.upload_id == upload_id
                )
            )
            return keys

    async def put_artifact(self, artifact: StoredArtifact) -> StoredArtifact:
        """Insert an artifact or return the existing identical logical record."""
        journal = _ACTIVE_RESTORE_JOURNAL.get()
        async with self._write_tx() as db:
            await db.scalar(
                select(EvidenceRunRow)
                .where(
                    EvidenceRunRow.instance_id == artifact.instance_id,
                    EvidenceRunRow.run_id == artifact.run_id,
                    EvidenceRunRow.attempt == artifact.attempt,
                )
                .with_for_update()
            )
            existing = await db.scalar(
                select(EvidenceArtifactRow).where(
                    EvidenceArtifactRow.instance_id == artifact.instance_id,
                    EvidenceArtifactRow.run_id == artifact.run_id,
                    EvidenceArtifactRow.attempt == artifact.attempt,
                    EvidenceArtifactRow.shard_id == artifact.shard_id,
                    EvidenceArtifactRow.artifact_id == artifact.artifact_id,
                )
            )
            if existing is not None:
                loaded = _artifact_from_row(existing)
                _check_artifact_compatible(loaded, artifact)
                return loaded
            by_pk = await db.get(EvidenceArtifactRow, artifact.artifact_id)
            if by_pk is not None:
                loaded = _artifact_from_row(by_pk)
                _check_artifact_compatible(loaded, artifact)
                return loaded
            bound_bundle = await db.scalar(
                select(EvidenceBundleRow.evidence_id).where(
                    EvidenceBundleRow.instance_id == artifact.instance_id,
                    EvidenceBundleRow.run_id == artifact.run_id,
                    EvidenceBundleRow.attempt == artifact.attempt,
                )
            )
            if bound_bundle is not None and artifact.evidence_id != bound_bundle:
                msg = (
                    "cannot finalize a new artifact after the attempt bundle "
                    "is finalized"
                )
                raise EvidenceImmutableError(msg)
            db.add(
                EvidenceArtifactRow(
                    artifact_id=artifact.artifact_id,
                    instance_id=artifact.instance_id,
                    run_id=artifact.run_id,
                    attempt=artifact.attempt,
                    evidence_id=artifact.evidence_id,
                    shard_id=artifact.shard_id,
                    artifact_type=artifact.artifact_type,
                    uri=artifact.uri,
                    storage_key=artifact.storage_key,
                    filename=artifact.filename,
                    media_type=artifact.media_type,
                    size_bytes=artifact.size_bytes,
                    digest=artifact.digest,
                    declared_digest=artifact.declared_digest,
                    classification=artifact.classification.value,
                    retention=artifact.retention,
                    status=artifact.status.value,
                    runner_identity=artifact.runner_identity,
                    sandbox_vm_id=artifact.sandbox_vm_id,
                    quarantine_reason=artifact.quarantine_reason,
                    created_at=artifact.created_at,
                    updated_at=artifact.updated_at,
                    deleted_at=artifact.deleted_at,
                )
            )
            try:
                await db.flush()
            except IntegrityError as exc:
                raise UploadConflictError(
                    "concurrent conflicting artifact insert"
                ) from exc
            if journal is not None:
                journal.artifact_ids.append(artifact.artifact_id)
            return artifact

    async def get_artifact(
        self, instance_id: str, artifact_id: str
    ) -> StoredArtifact | None:
        """Load an artifact scoped to its instance."""
        async with self._sessions() as db:
            row = await db.get(EvidenceArtifactRow, artifact_id)
            if row is None or row.instance_id != instance_id:
                return None
            return _artifact_from_row(row)

    async def list_artifacts(
        self,
        instance_id: str,
        *,
        run_id: str | None = None,
        attempt: int | None = None,
        evidence_id: str | None = None,
    ) -> list[StoredArtifact]:
        """List artifacts with optional filters."""
        async with self._sessions() as db:
            stmt = select(EvidenceArtifactRow).where(
                EvidenceArtifactRow.instance_id == instance_id
            )
            if run_id is not None:
                stmt = stmt.where(EvidenceArtifactRow.run_id == run_id)
            if attempt is not None:
                stmt = stmt.where(EvidenceArtifactRow.attempt == attempt)
            if evidence_id is not None:
                stmt = stmt.where(EvidenceArtifactRow.evidence_id == evidence_id)
            rows = await db.scalars(
                stmt.order_by(
                    EvidenceArtifactRow.shard_id, EvidenceArtifactRow.artifact_id
                )
            )
            return [_artifact_from_row(row) for row in rows]

    async def update_artifact_status(
        self,
        instance_id: str,
        artifact_id: str,
        status: ArtifactStatus,
        *,
        deleted_at: datetime | None = None,
    ) -> None:
        """Update artifact lifecycle status."""
        async with self._write_tx() as db:
            result = cast(
                "CursorResult[Any]",
                await db.execute(
                    update(EvidenceArtifactRow)
                    .where(
                        EvidenceArtifactRow.instance_id == instance_id,
                        EvidenceArtifactRow.artifact_id == artifact_id,
                    )
                    .values(
                        status=status.value,
                        deleted_at=deleted_at,
                        updated_at=datetime.now(UTC),
                    )
                ),
            )
            if result.rowcount != 1:
                raise EvidenceNotFoundError(f"artifact {artifact_id} not found")

    async def bind_artifacts_to_bundle(
        self, evidence_id: str, artifact_ids: Sequence[str]
    ) -> None:
        """Bind same-attempt artifacts to a finalized bundle under the run lock."""
        journal = _ACTIVE_RESTORE_JOURNAL.get()
        unique_ids = list(dict.fromkeys(artifact_ids))
        async with self._write_tx() as db:
            bundle = await db.get(EvidenceBundleRow, evidence_id)
            if bundle is None:
                raise EvidenceNotFoundError(f"bundle {evidence_id} not found")
            await db.scalar(
                select(EvidenceRunRow)
                .where(
                    EvidenceRunRow.instance_id == bundle.instance_id,
                    EvidenceRunRow.run_id == bundle.run_id,
                    EvidenceRunRow.attempt == bundle.attempt,
                )
                .with_for_update()
            )
            if not unique_ids:
                return
            newly_bound: list[str] = []
            for artifact_id in unique_ids:
                art_row = await db.get(EvidenceArtifactRow, artifact_id)
                if (
                    art_row is None
                    or art_row.instance_id != bundle.instance_id
                    or art_row.run_id != bundle.run_id
                    or art_row.attempt != bundle.attempt
                ):
                    raise CrossInstanceAccessError(
                        "bundle binding references a foreign or missing artifact"
                    )
                if art_row.evidence_id not in (None, evidence_id):
                    raise EvidenceImmutableError(
                        "artifact is already bound to another bundle"
                    )
                if art_row.evidence_id is None:
                    newly_bound.append(artifact_id)
            result = cast(
                "CursorResult[Any]",
                await db.execute(
                    update(EvidenceArtifactRow)
                    .where(
                        EvidenceArtifactRow.artifact_id.in_(unique_ids),
                        EvidenceArtifactRow.instance_id == bundle.instance_id,
                        EvidenceArtifactRow.run_id == bundle.run_id,
                        EvidenceArtifactRow.attempt == bundle.attempt,
                        or_(
                            EvidenceArtifactRow.evidence_id.is_(None),
                            EvidenceArtifactRow.evidence_id == evidence_id,
                        ),
                    )
                    .values(evidence_id=evidence_id)
                ),
            )
            if result.rowcount != len(unique_ids):
                raise EvidenceImmutableError("concurrent bundle binding conflict")
            if journal is not None:
                journal.rebound_artifact_ids.extend(newly_bound)

    async def save_bundle(
        self,
        record: BundleRecord,
        shards: Sequence[ShardExecutionResult],
        *,
        artifact_ids: Sequence[str] = (),
        check_verified_snapshot: bool = True,
    ) -> BundleRecord:
        """Persist an immutable EvidenceBundle, shards, and bindings in one tx."""
        journal = _ACTIVE_RESTORE_JOURNAL.get()
        async with self._write_tx() as db:
            await db.scalar(
                select(EvidenceRunRow)
                .where(
                    EvidenceRunRow.instance_id == record.instance_id,
                    EvidenceRunRow.run_id == record.run_id,
                    EvidenceRunRow.attempt == record.attempt,
                )
                .with_for_update()
            )
            existing = await db.scalar(
                select(EvidenceBundleRow).where(
                    EvidenceBundleRow.instance_id == record.instance_id,
                    EvidenceBundleRow.run_id == record.run_id,
                    EvidenceBundleRow.attempt == record.attempt,
                )
            )
            if existing is not None:
                if existing.bundle_sha256 != record.bundle["bundle_sha256"]:
                    raise EvidenceImmutableError(
                        "attempt finalized with another digest"
                    )
                return BundleRecord(
                    evidence_id=existing.evidence_id,
                    instance_id=existing.instance_id,
                    run_id=existing.run_id,
                    attempt=existing.attempt,
                    bundle=existing.document,
                    finalized_at=_utc(existing.finalized_at),
                )
            if check_verified_snapshot:
                live_verified_rows = await db.scalars(
                    select(EvidenceArtifactRow.artifact_id).where(
                        EvidenceArtifactRow.instance_id == record.instance_id,
                        EvidenceArtifactRow.run_id == record.run_id,
                        EvidenceArtifactRow.attempt == record.attempt,
                        EvidenceArtifactRow.status == ArtifactStatus.VERIFIED.value,
                    )
                )
                if set(live_verified_rows) != set(artifact_ids):
                    raise UploadConflictError(
                        "verified artifacts changed while finalizing bundle",
                        code="bundle_artifacts_changed",
                    )
            to_bind: list[EvidenceArtifactRow] = []
            for artifact_id in dict.fromkeys(artifact_ids):
                art_row = await db.get(EvidenceArtifactRow, artifact_id)
                if (
                    art_row is None
                    or art_row.instance_id != record.instance_id
                    or art_row.run_id != record.run_id
                    or art_row.attempt != record.attempt
                ):
                    raise CrossInstanceAccessError(
                        "bundle binding references a foreign or missing artifact"
                    )
                if art_row.evidence_id not in (None, record.evidence_id):
                    raise EvidenceImmutableError(
                        "artifact is already bound to another bundle"
                    )
                to_bind.append(art_row)
            doc = record.bundle
            db.add(
                EvidenceBundleRow(
                    evidence_id=record.evidence_id,
                    instance_id=record.instance_id,
                    run_id=record.run_id,
                    attempt=record.attempt,
                    run_spec_sha256=doc["run_spec_sha256"],
                    status=doc["status"],
                    bundle_sha256=doc["bundle_sha256"],
                    document=doc,
                    completeness=doc["completeness"],
                    started_at=parse_utc_timestamp(doc["started_at"]),
                    ended_at=(
                        parse_utc_timestamp(doc["ended_at"])
                        if doc["ended_at"]
                        else record.finalized_at
                    ),
                    finalized_at=record.finalized_at,
                )
            )
            for shard in shards:
                db.add(
                    EvidenceShardRow(
                        evidence_id=record.evidence_id,
                        instance_id=record.instance_id,
                        run_id=record.run_id,
                        shard_id=shard.shard_id,
                        attempt=shard.attempt,
                        terminal_classification=shard.terminal_classification.value,
                        required_artifacts_present=all(
                            item["required_artifacts_present"]
                            for item in doc["shards"]
                            if item["shard_id"] == shard.shard_id
                        ),
                        previous_attempt_id=shard.previous_attempt_id,
                        sandbox_vm_id=shard.sandbox_vm_id,
                        exit_code=shard.exit_code,
                        runner_identity=shard.runner_identity,
                    )
                )
            try:
                await db.flush()
            except IntegrityError as exc:
                raise _bundle_integrity_error(exc) from exc
            if journal is not None:
                journal.evidence_ids.append(record.evidence_id)
            for art_row in to_bind:
                if art_row.evidence_id is None and journal is not None:
                    journal.rebound_artifact_ids.append(art_row.artifact_id)
                art_row.evidence_id = record.evidence_id
            try:
                await db.flush()
            except IntegrityError as exc:
                raise _bundle_integrity_error(exc) from exc
            return record

    async def get_bundle(
        self, instance_id: str, evidence_id: str
    ) -> BundleRecord | None:
        """Load a bundle scoped to its instance."""
        async with self._sessions() as db:
            row = await db.get(EvidenceBundleRow, evidence_id)
            if row is None or row.instance_id != instance_id:
                return None
            return BundleRecord(
                evidence_id=row.evidence_id,
                instance_id=row.instance_id,
                run_id=row.run_id,
                attempt=row.attempt,
                bundle=row.document,
                finalized_at=_utc(row.finalized_at),
            )

    async def get_bundle_for_attempt(
        self, instance_id: str, run_id: str, attempt: int
    ) -> BundleRecord | None:
        """Load a bundle by run attempt."""
        async with self._sessions() as db:
            row = await db.scalar(
                select(EvidenceBundleRow).where(
                    EvidenceBundleRow.instance_id == instance_id,
                    EvidenceBundleRow.run_id == run_id,
                    EvidenceBundleRow.attempt == attempt,
                )
            )
            if row is None:
                return None
            return BundleRecord(
                evidence_id=row.evidence_id,
                instance_id=row.instance_id,
                run_id=row.run_id,
                attempt=row.attempt,
                bundle=row.document,
                finalized_at=_utc(row.finalized_at),
            )

    async def add_defect(self, defect: EvidenceDefect) -> None:
        """Append a defect audit record, skipping exact-identical repeats."""
        journal = _ACTIVE_RESTORE_JOURNAL.get()
        async with self._write_tx() as db:
            existing = await db.scalar(
                select(EvidenceDefectRow).where(
                    EvidenceDefectRow.defect_id == defect.defect_id
                )
            )
            if existing is not None:
                if existing.instance_id != defect.instance_id:
                    raise CrossInstanceAccessError(
                        "defect_id belongs to another instance"
                    )
                if not _records_field_identical(_defect_from_row(existing), defect):
                    raise EvidenceImmutableError(
                        f"defect {defect.defect_id} already exists with "
                        "different content"
                    )
                return
            db.add(
                EvidenceDefectRow(
                    defect_id=defect.defect_id,
                    instance_id=defect.instance_id,
                    run_id=defect.run_id,
                    attempt=defect.attempt,
                    evidence_id=defect.evidence_id,
                    artifact_id=defect.artifact_id,
                    shard_id=defect.shard_id,
                    defect_type=defect.defect_type.value,
                    severity=defect.severity.value,
                    action=defect.action.value,
                    detail=defect.detail,
                    created_at=defect.created_at,
                )
            )
            try:
                await db.flush()
            except IntegrityError as exc:
                raise UploadConflictError(
                    "concurrent conflicting defect insert"
                ) from exc
            if journal is not None:
                journal.defect_ids.append(defect.defect_id)

    async def list_defects(
        self,
        instance_id: str,
        *,
        run_id: str | None = None,
        evidence_id: str | None = None,
    ) -> list[EvidenceDefect]:
        """List defects for an instance, run, or bundle."""
        async with self._sessions() as db:
            stmt = select(EvidenceDefectRow).where(
                EvidenceDefectRow.instance_id == instance_id
            )
            if run_id is not None:
                stmt = stmt.where(EvidenceDefectRow.run_id == run_id)
            if evidence_id is not None:
                stmt = stmt.where(EvidenceDefectRow.evidence_id == evidence_id)
            rows = await db.scalars(stmt.order_by(EvidenceDefectRow.created_at))
            return [_defect_from_row(row) for row in rows]

    async def put_hold(self, hold: EvidenceHold) -> EvidenceHold:
        """Create a hold idempotently; existing holds cannot be altered or released."""
        journal = _ACTIVE_RESTORE_JOURNAL.get()
        try:
            async with self._write_tx() as db:
                row = await db.get(EvidenceHoldRow, hold.hold_id)
                if row is None:
                    db.add(
                        EvidenceHoldRow(
                            hold_id=hold.hold_id,
                            instance_id=hold.instance_id,
                            scope=hold.scope.value,
                            target_id=hold.target_id,
                            hold_type=hold.hold_type.value,
                            reason=hold.reason,
                            active=hold.active,
                            created_by=hold.created_by,
                            created_at=hold.created_at,
                            released_at=hold.released_at,
                            released_by=hold.released_by,
                        )
                    )
                    if journal is not None:
                        journal.hold_ids.append(hold.hold_id)
                    return hold
                existing = _hold_from_row(row)
                _check_hold_compatible(existing, hold)
                return existing
        except IntegrityError as exc:
            raise UploadConflictError("concurrent conflicting hold insert") from exc

    async def release_hold(
        self, instance_id: str, hold_id: str, *, released_by: str, released_at: datetime
    ) -> EvidenceHold:
        """Release a hold with attribution, idempotently when already released."""
        async with self._write_tx() as db:
            row = await db.get(EvidenceHoldRow, hold_id)
            if row is None or row.instance_id != instance_id:
                raise EvidenceNotFoundError(f"hold {hold_id} not found")
            if not row.active:
                return _hold_from_row(row)
            row.active = False
            row.released_by = released_by
            row.released_at = released_at
            return EvidenceHold(
                hold_id=row.hold_id,
                instance_id=row.instance_id,
                scope=HoldScope(row.scope),
                target_id=row.target_id,
                hold_type=HoldType(row.hold_type),
                reason=row.reason,
                active=False,
                created_by=row.created_by,
                created_at=_utc(row.created_at),
                released_at=_utc(released_at),
                released_by=released_by,
            )

    async def list_holds(
        self, instance_id: str, *, active_only: bool = True
    ) -> list[EvidenceHold]:
        """List holds for an instance."""
        async with self._sessions() as db:
            stmt = select(EvidenceHoldRow).where(
                EvidenceHoldRow.instance_id == instance_id
            )
            if active_only:
                stmt = stmt.where(EvidenceHoldRow.active.is_(True))
            rows = await db.scalars(stmt)
            return [
                EvidenceHold(
                    hold_id=row.hold_id,
                    instance_id=row.instance_id,
                    scope=HoldScope(row.scope),
                    target_id=row.target_id,
                    hold_type=HoldType(row.hold_type),
                    reason=row.reason,
                    active=row.active,
                    created_by=row.created_by,
                    created_at=_utc(row.created_at),
                    released_at=_utc(row.released_at) if row.released_at else None,
                    released_by=row.released_by,
                )
                for row in rows
            ]

    async def link_proposal(self, ref: ProposalEvidenceRef) -> None:
        """Link a proposal to a bundle."""
        journal = _ACTIVE_RESTORE_JOURNAL.get()
        try:
            async with self._write_tx() as db:
                row = await db.get(
                    EvidenceProposalRefRow, (ref.proposal_id, ref.evidence_id)
                )
                if row is None:
                    db.add(
                        EvidenceProposalRefRow(
                            proposal_id=ref.proposal_id,
                            evidence_id=ref.evidence_id,
                            instance_id=ref.instance_id,
                            proposal_status=ref.proposal_status,
                            updated_at=ref.updated_at,
                        )
                    )
                    if journal is not None:
                        journal.proposal_links.append(
                            (ref.proposal_id, ref.evidence_id)
                        )
                elif row.instance_id != ref.instance_id:
                    raise CrossInstanceAccessError(
                        "proposal reference belongs to another instance"
                    )
                else:
                    row.proposal_status = ref.proposal_status
                    row.updated_at = ref.updated_at
        except IntegrityError as exc:
            raise UploadConflictError(
                "concurrent conflicting proposal link insert"
            ) from exc

    async def list_proposal_refs(
        self, instance_id: str, *, evidence_id: str | None = None
    ) -> list[ProposalEvidenceRef]:
        """List proposal references for an instance."""
        async with self._sessions() as db:
            stmt = select(EvidenceProposalRefRow).where(
                EvidenceProposalRefRow.instance_id == instance_id
            )
            if evidence_id is not None:
                stmt = stmt.where(EvidenceProposalRefRow.evidence_id == evidence_id)
            rows = await db.scalars(stmt)
            return [
                ProposalEvidenceRef(
                    proposal_id=row.proposal_id,
                    evidence_id=row.evidence_id,
                    instance_id=row.instance_id,
                    proposal_status=row.proposal_status,
                    updated_at=_utc(row.updated_at),
                )
                for row in rows
            ]

    async def add_retention_decision(self, decision: RetentionDecision) -> None:
        """Append a retention decision, skipping exact-identical repeats."""
        journal = _ACTIVE_RESTORE_JOURNAL.get()
        async with self._write_tx() as db:
            existing = await db.scalar(
                select(EvidenceRetentionEventRow).where(
                    EvidenceRetentionEventRow.event_id == decision.decision_id
                )
            )
            if existing is not None:
                if existing.instance_id != decision.instance_id:
                    raise CrossInstanceAccessError(
                        "retention decision_id belongs to another instance"
                    )
                if not _records_field_identical(
                    _retention_from_row(existing), decision
                ):
                    raise EvidenceImmutableError(
                        f"retention decision {decision.decision_id} already "
                        "exists with different content"
                    )
                return
            db.add(
                EvidenceRetentionEventRow(
                    event_id=decision.decision_id,
                    instance_id=decision.instance_id,
                    artifact_id=decision.artifact_id,
                    action=decision.action.value,
                    reason=decision.reason,
                    policy=decision.policy,
                    created_at=decision.evaluated_at,
                )
            )
            try:
                await db.flush()
            except IntegrityError as exc:
                raise UploadConflictError(
                    "concurrent conflicting retention decision insert"
                ) from exc
            if journal is not None:
                journal.retention_decision_ids.append(decision.decision_id)

    async def list_retention_decisions(
        self, instance_id: str
    ) -> list[RetentionDecision]:
        """List retention decisions for an instance."""
        async with self._sessions() as db:
            rows = await db.scalars(
                select(EvidenceRetentionEventRow).where(
                    EvidenceRetentionEventRow.instance_id == instance_id
                )
            )
            return [_retention_from_row(row) for row in rows]

    async def save_projection(self, record: ProjectionRecord) -> ProjectionRecord:
        """Save or update a reporting projection."""
        async with self._write_tx() as db:
            row = await db.scalar(
                select(EvidenceProjectionRow).where(
                    EvidenceProjectionRow.evidence_id == record.evidence_id,
                    EvidenceProjectionRow.projection_kind == record.projection_kind,
                )
            )
            if row is None:
                db.add(
                    EvidenceProjectionRow(
                        projection_id=record.projection_id,
                        evidence_id=record.evidence_id,
                        instance_id=record.instance_id,
                        projection_kind=record.projection_kind,
                        state=record.state,
                        uri=record.uri,
                        error=record.error,
                        created_at=record.created_at,
                        updated_at=record.updated_at,
                    )
                )
            else:
                row.state = record.state
                row.uri = record.uri
                row.error = record.error
                row.updated_at = record.updated_at
            return record

    async def get_projection(
        self, instance_id: str, evidence_id: str, projection_kind: str
    ) -> ProjectionRecord | None:
        """Load a projection scoped to its instance."""
        async with self._sessions() as db:
            row = await db.scalar(
                select(EvidenceProjectionRow).where(
                    EvidenceProjectionRow.instance_id == instance_id,
                    EvidenceProjectionRow.evidence_id == evidence_id,
                    EvidenceProjectionRow.projection_kind == projection_kind,
                )
            )
            if row is None:
                return None
            return ProjectionRecord(
                projection_id=row.projection_id,
                evidence_id=row.evidence_id,
                instance_id=row.instance_id,
                projection_kind=row.projection_kind,
                state=cast("ProjectionState", row.state),
                uri=row.uri,
                error=row.error,
                created_at=_utc(row.created_at),
                updated_at=_utc(row.updated_at),
            )

    async def rollback_restore(self, rollback: RestoreRollback) -> None:
        """Delete rows inserted during a failed restore in one transaction."""
        async with self._write_tx() as db:
            if rollback.defect_ids:
                await db.execute(
                    delete(EvidenceDefectRow).where(
                        EvidenceDefectRow.instance_id == rollback.instance_id,
                        EvidenceDefectRow.defect_id.in_(rollback.defect_ids),
                    )
                )
            if rollback.retention_decision_ids:
                await db.execute(
                    delete(EvidenceRetentionEventRow).where(
                        EvidenceRetentionEventRow.instance_id == rollback.instance_id,
                        EvidenceRetentionEventRow.event_id.in_(
                            rollback.retention_decision_ids
                        ),
                    )
                )
            if rollback.proposal_links:
                pair_clauses = [
                    and_(
                        EvidenceProposalRefRow.proposal_id == proposal_id,
                        EvidenceProposalRefRow.evidence_id == evidence_id,
                    )
                    for proposal_id, evidence_id in rollback.proposal_links
                ]
                await db.execute(
                    delete(EvidenceProposalRefRow).where(
                        EvidenceProposalRefRow.instance_id == rollback.instance_id,
                        or_(*pair_clauses),
                    )
                )
            if rollback.hold_ids:
                await db.execute(
                    delete(EvidenceHoldRow).where(
                        EvidenceHoldRow.instance_id == rollback.instance_id,
                        EvidenceHoldRow.hold_id.in_(rollback.hold_ids),
                    )
                )
            if rollback.artifact_ids:
                await db.execute(
                    delete(EvidenceArtifactRow).where(
                        EvidenceArtifactRow.instance_id == rollback.instance_id,
                        EvidenceArtifactRow.artifact_id.in_(rollback.artifact_ids),
                    )
                )
            if rollback.rebound_artifact_ids:
                await db.execute(
                    update(EvidenceArtifactRow)
                    .where(
                        EvidenceArtifactRow.instance_id == rollback.instance_id,
                        EvidenceArtifactRow.artifact_id.in_(
                            rollback.rebound_artifact_ids
                        ),
                    )
                    .values(evidence_id=None)
                )
            if rollback.evidence_ids:
                await db.execute(
                    delete(EvidenceShardRow).where(
                        EvidenceShardRow.instance_id == rollback.instance_id,
                        EvidenceShardRow.evidence_id.in_(rollback.evidence_ids),
                    )
                )
                await db.execute(
                    delete(EvidenceBundleRow).where(
                        EvidenceBundleRow.instance_id == rollback.instance_id,
                        EvidenceBundleRow.evidence_id.in_(rollback.evidence_ids),
                    )
                )
            for run_id, attempt in rollback.run_keys:
                bound = await db.scalar(
                    select(EvidenceBundleRow.evidence_id).where(
                        EvidenceBundleRow.instance_id == rollback.instance_id,
                        EvidenceBundleRow.run_id == run_id,
                        EvidenceBundleRow.attempt == attempt,
                    )
                )
                has_artifacts = await db.scalar(
                    select(EvidenceArtifactRow.artifact_id)
                    .where(
                        EvidenceArtifactRow.instance_id == rollback.instance_id,
                        EvidenceArtifactRow.run_id == run_id,
                        EvidenceArtifactRow.attempt == attempt,
                    )
                    .limit(1)
                )
                if bound is None and has_artifacts is None:
                    await db.execute(
                        delete(EvidenceRunRow).where(
                            EvidenceRunRow.instance_id == rollback.instance_id,
                            EvidenceRunRow.run_id == run_id,
                            EvidenceRunRow.attempt == attempt,
                        )
                    )

    async def storage_keys_in_use(self, storage_keys: Sequence[str]) -> set[str]:
        """Return storage keys referenced by any committed artifact row."""
        if not storage_keys:
            return set()
        async with self._sessions() as db:
            rows = await db.scalars(
                select(EvidenceArtifactRow.storage_key)
                .where(EvidenceArtifactRow.storage_key.in_(list(storage_keys)))
                .distinct()
            )
            return set(rows)


__all__ = [
    "EvidenceStore",
    "InMemoryEvidenceStore",
    "RestoreJournal",
    "RestoreRollback",
    "SqlAlchemyEvidenceStore",
]
