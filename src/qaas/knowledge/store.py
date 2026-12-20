"""Transactional SQLAlchemy 2.0 async store for PRD-007 knowledge and stewardship."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Mapping, Sequence
from functools import wraps
from typing import Any, Protocol, TypeVar

from pydantic import Field
from sqlalchemy import func, or_, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from qaas.contracts.canonical import canonical_json, canonical_sha256, sha256_digest
from qaas.contracts.common import (
    ContractModel,
    DataClassification,
    Identifier,
    JsonInt,
    SemVer,
    Sha256Digest,
    UtcTimestamp,
    parse_utc_timestamp,
)
from qaas.contracts.models import ContextBundle, KnowledgeRecord
from qaas.knowledge.errors import (
    CrossInstanceKnowledgeError,
    KnowledgeAuthorizationError,
    KnowledgeConflictError,
    KnowledgeImmutableError,
    KnowledgeNotFoundError,
    KnowledgeValidationError,
)
from qaas.knowledge.models import (
    ContradictionStatus,
    IngestionHealthStatus,
    InstructionTrust,
    KnowledgeCheckpointRow,
    KnowledgeContextBundleRow,
    KnowledgeEmbeddingRow,
    KnowledgeLinkRow,
    KnowledgeObservationRow,
    KnowledgeRecordRow,
    KnowledgeRejectedRecordRow,
    KnowledgeSourceDedupeRow,
    KnowledgeStewardshipAuditRow,
    RelationshipType,
    VerificationState,
)
from qaas.knowledge.stewardship import (
    authorize_record_write,
    is_steward,
    primary_role,
    require_candidate_writer,
    require_exporter,
    require_read,
    require_steward,
)
from qaas.knowledge.telemetry import KnowledgeTelemetry
from qaas.orchestration.api import CallerContext
from qaas.orchestration.models import Clock, SystemClock, deterministic_id

_T = TypeVar("_T")


def _audit_denials(
    action: str,
) -> Callable[[Callable[..., Awaitable[_T]]], Callable[..., Awaitable[_T]]]:
    def _wrap(fn: Callable[..., Awaitable[_T]]) -> Callable[..., Awaitable[_T]]:
        @wraps(fn)
        async def _inner(
            self: KnowledgeStore,
            caller: CallerContext,
            *args: Any,
            **kwargs: Any,
        ) -> _T:
            try:
                return await fn(self, caller, *args, **kwargs)
            except KnowledgeAuthorizationError:
                self.telemetry.record_authorization_denial(
                    actor_role=primary_role(caller), action=action
                )
                raise

        return _inner

    return _wrap


class _MinimizerProtocol(Protocol):
    def sanitize_text(self, text: str) -> tuple[str, bool]: ...

    def sanitize_link(self, value: str) -> tuple[str, bool]: ...

    def minimize(
        self,
        payload: dict[str, Any],
        *,
        caller: CallerContext,
        source: str,
        record_key: str,
        connector_id: str | None = None,
        source_version: str | None = None,
        classification: DataClassification = DataClassification.INTERNAL,
    ) -> Any: ...


class RecordContent(ContractModel):
    """Minimized content and retrieval metadata stored alongside a record version."""

    content_text: str = Field(min_length=1)
    title: str = Field(default="", max_length=512)
    source_connector_id: str | None = Field(default=None, min_length=1, max_length=128)
    record_key: str | None = Field(default=None, min_length=1, max_length=512)
    source_object_uri: str | None = Field(default=None, min_length=1)
    source_object_digest: Sha256Digest | None = None
    source_object_media_type: str | None = Field(
        default=None, min_length=1, max_length=128
    )
    repository: str | None = Field(default=None, min_length=1, max_length=512)
    revision: str | None = Field(default=None, min_length=1, max_length=64)
    environment: str | None = Field(default=None, min_length=1, max_length=64)
    task_id: Identifier | None = None
    task_tags: tuple[str, ...] = ()
    instruction_trust: InstructionTrust = InstructionTrust.UNTRUSTED_DATA
    source_material_sha256: Sha256Digest | None = None


class StoredKnowledgeRecord(ContractModel):
    """One persisted ``KnowledgeRecord`` version with its minimized content."""

    record: KnowledgeRecord
    content: RecordContent
    content_sha256: Sha256Digest
    is_current: bool
    created_by: str
    created_by_role: str
    created_at: UtcTimestamp

    @property
    def ref(self) -> str:
        """Return the canonical ``<knowledge_id>@<version>`` reference."""
        return f"{self.record.knowledge_id}@{self.record.version}"

    @property
    def citation(self) -> str:
        """Return a compact human-readable provenance citation."""
        first = self.record.provenance[0]
        return (
            f"{self.ref} ({first.source}@{first.source_version}, "
            f"connector {first.connector_version})"
        )


class WriteResult(ContractModel):
    """Outcome of an authorized record write."""

    stored: StoredKnowledgeRecord
    action: str
    superseded_previous: bool
    audit_reasons: tuple[str, ...] = ()
    idempotent_replay: bool = False


class ObservationCreate(ContractModel):
    """Immutable observation submitted by an agent, worker, or steward."""

    observation_id: Identifier | None = None
    run_id: Identifier | None = None
    evidence_id: Identifier | None = None
    knowledge_id: Identifier | None = None
    source: str = Field(min_length=1, max_length=512)
    source_version: str = Field(min_length=1, max_length=256)
    connector_version: SemVer
    summary: str = Field(min_length=1)
    payload: dict[str, Any] = Field(default_factory=dict)
    classification: DataClassification = DataClassification.INTERNAL
    observed_at: UtcTimestamp | None = None


class StoredObservation(ContractModel):
    """Persisted immutable observation."""

    instance_id: Identifier
    observation_id: Identifier
    run_id: str | None
    evidence_id: str | None
    knowledge_id: str | None
    source: str
    source_version: str
    connector_version: SemVer
    summary: str
    payload: dict[str, Any]
    payload_sha256: Sha256Digest
    classification: DataClassification
    observed_by: str
    observed_by_role: str
    observed_at: UtcTimestamp
    created_at: UtcTimestamp


class KnowledgeRef(ContractModel):
    """Exact versioned pointer to a knowledge record."""

    knowledge_id: Identifier
    version: JsonInt = Field(ge=1)


class LinkView(ContractModel):
    """Typed relationship between two records with contradiction resolution state."""

    instance_id: Identifier
    src: KnowledgeRef
    relationship: RelationshipType
    dst_knowledge_id: Identifier
    dst_version: int | None
    resolution_status: ContradictionStatus
    steward_endorsed: bool = False
    resolved_by: str | None
    resolved_at: UtcTimestamp | None
    resolution_note: str | None
    created_by: str
    created_at: UtcTimestamp


class KnowledgeCheckpoint(ContractModel):
    """Durable connector checkpoint with optimistic concurrency version."""

    instance_id: Identifier
    connector_id: str = Field(min_length=1, max_length=128)
    connector_kind: str = Field(min_length=1, max_length=32)
    connector_version: SemVer
    cursor: str | None = None
    high_watermark: str | None = None
    in_flight: dict[str, Any] | None = None
    version: JsonInt = Field(default=0, ge=0)
    status: IngestionHealthStatus = IngestionHealthStatus.NEVER_RUN
    last_error_code: str | None = None
    last_error_detail: str | None = None
    last_run_rejected: JsonInt = Field(default=0, ge=0)
    last_started_at: UtcTimestamp | None = None
    last_committed_at: UtcTimestamp | None = None
    last_success_at: UtcTimestamp | None = None
    stale_after_seconds: float = Field(default=3600.0, gt=0.0)
    updated_at: UtcTimestamp | None = None


class RejectedRecordReport(ContractModel):
    """Safe rejected-record report containing no raw personal data or secrets."""

    rejection_id: Identifier
    instance_id: Identifier
    connector_id: str | None = None
    source: str = Field(min_length=1, max_length=512)
    source_version: str | None = Field(default=None, max_length=256)
    record_key_digest: Sha256Digest
    reason_code: str = Field(min_length=1, max_length=128)
    reason_detail: str = Field(min_length=1)
    field_paths: tuple[str, ...] = ()
    policy_version: SemVer
    payload_sha256: Sha256Digest
    created_at: UtcTimestamp


class AuditEntry(ContractModel):
    """One hash-chained stewardship audit entry."""

    instance_id: Identifier
    sequence: JsonInt = Field(ge=1)
    audit_id: Identifier
    actor: str
    actor_role: str
    action: str
    target_type: str
    target_id: str
    target_version: int | None
    outcome: str
    reason: str
    previous_digest: Sha256Digest | None
    record_digest: Sha256Digest
    occurred_at: UtcTimestamp


class StoredContextBundle(ContractModel):
    """Persisted immutable ContextBundle with its minimized entries and health."""

    bundle: ContextBundle
    entries: tuple[dict[str, Any], ...]
    health_snapshot: tuple[dict[str, Any], ...]


class KnowledgeExportSnapshot(ContractModel):
    """Complete instance-scoped knowledge snapshot for portable export/restore."""

    instance_id: Identifier
    records: tuple[StoredKnowledgeRecord, ...]
    links: tuple[LinkView, ...]
    observations: tuple[StoredObservation, ...]
    checkpoints: tuple[KnowledgeCheckpoint, ...]
    rejections: tuple[RejectedRecordReport, ...]
    bundles: tuple[StoredContextBundle, ...]
    embeddings: tuple[dict[str, Any], ...]
    audit: tuple[AuditEntry, ...]
    source_dedupe: tuple[dict[str, Any], ...] = ()

    def counts(self) -> dict[str, int]:
        """Return per-entity row counts for manifest verification."""
        return {
            "records": len(self.records),
            "links": len(self.links),
            "observations": len(self.observations),
            "checkpoints": len(self.checkpoints),
            "rejections": len(self.rejections),
            "bundles": len(self.bundles),
            "embeddings": len(self.embeddings),
            "audit": len(self.audit),
            "source_dedupe": len(self.source_dedupe),
        }


class KnowledgeStore:
    """Async SQLAlchemy 2.0 store enforcing instance scope and stewardship RBAC."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        *,
        clock: Clock | None = None,
        telemetry: KnowledgeTelemetry | None = None,
        minimizer: _MinimizerProtocol | None = None,
    ) -> None:
        """Bind the store to an ``AsyncSession`` factory, clock, and telemetry."""
        self.session_factory = session_factory
        self.clock = clock or SystemClock()
        self.telemetry = telemetry or KnowledgeTelemetry.noop()
        self._minimizer = minimizer
        self._write_lock = asyncio.Lock()

    def _get_minimizer(self) -> _MinimizerProtocol:
        if self._minimizer is None:
            from qaas.knowledge.minimize import DataMinimizer, MinimizationPolicy

            self._minimizer = DataMinimizer(
                MinimizationPolicy(mode="redact"), clock=self.clock
            )
        return self._minimizer

    async def _run_serialized_write(
        self,
        caller: CallerContext,
        action: str,
        fn: Callable[[AsyncSession], Awaitable[_T]],
    ) -> _T:
        async with self._write_lock:
            for attempt in range(8):
                try:
                    async with self.session_factory() as session, session.begin():
                        return await fn(session)
                except IntegrityError:
                    if attempt == 7:
                        raise
                    await asyncio.sleep(0.005 * (attempt + 1))
        msg = "unreachable serialized knowledge write state"
        raise KnowledgeConflictError(msg, code="serialized_write_exhausted")

    @staticmethod
    async def _lock_instance(session: AsyncSession, instance_id: str) -> None:
        bind = session.get_bind()
        if bind is not None and bind.dialect.name == "postgresql":
            await session.execute(
                text("SELECT pg_advisory_xact_lock(hashtext(:iid))"),
                {"iid": instance_id},
            )

    @staticmethod
    def _set_verification_state(
        row: KnowledgeRecordRow, state: VerificationState
    ) -> None:
        row.verification_state = state.value
        document = dict(row.document)
        document["verification_state"] = state.value
        row.document = document

    @_audit_denials("write_record")
    async def write_record(
        self, caller: CallerContext, record: KnowledgeRecord, *, content: RecordContent
    ) -> WriteResult:
        """Persist a new record version under fail-closed stewardship RBAC.

        RBAC runs before idempotent replay handling. Record insertion,
        supersession of all prior versions (when privileged), typed links,
        source content dedupe key, and the hash-chained audit entry commit
        atomically under the instance write lock.
        """
        if record.instance_id != caller.instance_id:
            raise CrossInstanceKnowledgeError()
        if content.instruction_trust == InstructionTrust.STEWARD_AUTHORED and (
            not is_steward(caller)
        ):
            raise KnowledgeAuthorizationError(
                "only stewards may author trusted instruction content"
            )
        minimizer = self._get_minimizer()
        clean_title, _ = (
            minimizer.sanitize_text(content.title) if content.title else ("", False)
        )
        clean_text, _ = minimizer.sanitize_text(content.content_text)
        if not clean_text.strip():
            raise KnowledgeValidationError("record content is empty after minimization")
        clean_object_uri = (
            minimizer.sanitize_link(content.source_object_uri)[0]
            if content.source_object_uri
            else None
        )
        clean_content = content.model_copy(
            update={
                "title": clean_title,
                "content_text": clean_text,
                "source_object_uri": clean_object_uri,
            }
        )
        clean_content_ref = minimizer.sanitize_link(record.content_ref)[0]
        clean_provenance = [
            prov.model_copy(
                update={
                    "source": minimizer.sanitize_link(prov.source)[0],
                    "evidence_ref": (
                        minimizer.sanitize_link(prov.evidence_ref)[0]
                        if prov.evidence_ref
                        else None
                    ),
                }
            )
            for prov in record.provenance
        ]
        clean_record = record.model_copy(
            update={
                "content_ref": clean_content_ref,
                "provenance": clean_provenance,
            }
        )
        content_sha256 = sha256_digest(clean_text)
        now = self.clock.now_iso()

        async def _write(session: AsyncSession) -> WriteResult:
            latest_row = await self._latest_row(
                session, record.instance_id, record.knowledge_id, lock=True
            )
            existing = _row_to_contract(latest_row) if latest_row is not None else None
            if existing is not None and record.version == existing.version:
                same_version = await self._load_row(
                    session,
                    record.instance_id,
                    record.knowledge_id,
                    record.version,
                )
                assert same_version is not None
                identical = (
                    canonical_json(
                        _row_to_contract(same_version).model_dump(mode="json")
                    )
                    == canonical_json(clean_record.model_dump(mode="json"))
                    and same_version.content_sha256 == content_sha256
                )
                authorize_record_write(
                    caller,
                    record,
                    existing=existing,
                    instruction_trust=clean_content.instruction_trust,
                    is_replay=True,
                )
                if identical:
                    return WriteResult(
                        stored=row_to_stored_record(same_version),
                        action="idempotent_replay",
                        superseded_previous=False,
                        idempotent_replay=True,
                    )
                msg = f"conflicting write to {record.knowledge_id}@{record.version}"
                raise KnowledgeConflictError(msg)

            if record.version > 1 and latest_row is None:
                msg = f"cannot append version to missing record {record.knowledge_id}"
                raise KnowledgeNotFoundError(msg)
            decision = authorize_record_write(
                caller,
                record,
                existing=existing,
                instruction_trust=clean_content.instruction_trust,
            )

            if record.supersedes is not None:
                target = await self._load_row(
                    session,
                    record.instance_id,
                    record.supersedes.knowledge_id,
                    record.supersedes.version,
                )
                if target is None:
                    msg = (
                        "supersedes target not found: "
                        f"{record.supersedes.knowledge_id}@{record.supersedes.version}"
                    )
                    raise KnowledgeNotFoundError(msg)
                self._set_verification_state(target, VerificationState.SUPERSEDED)
                target.is_current = False

            superseded_previous = False
            if record.version > 1:
                prior_rows = (
                    await session.scalars(
                        select(KnowledgeRecordRow).where(
                            KnowledgeRecordRow.instance_id == record.instance_id,
                            KnowledgeRecordRow.knowledge_id == record.knowledge_id,
                            KnowledgeRecordRow.version < record.version,
                        )
                    )
                ).all()
                steward_write = is_steward(caller)
                for prior in prior_rows:
                    prior.is_current = False
                    if (
                        decision.supersede_previous
                        and prior.verification_state
                        != VerificationState.SUPERSEDED.value
                        and (
                            steward_write
                            or prior.verification_state
                            != VerificationState.VERIFIED.value
                        )
                    ):
                        self._set_verification_state(
                            prior, VerificationState.SUPERSEDED
                        )
                        superseded_previous = True

            row = KnowledgeRecordRow(
                instance_id=record.instance_id,
                knowledge_id=record.knowledge_id,
                version=record.version,
                record_group=record.record_group,
                knowledge_kind=record.knowledge_kind,
                verification_state=record.verification_state,
                document=clean_record.model_dump(mode="json"),
                provenance=[p.model_dump(mode="json") for p in clean_record.provenance],
                observed_at=record.observed_at,
                observed_at_ts=parse_utc_timestamp(record.observed_at).timestamp(),
                valid_from=record.valid_from,
                valid_from_ts=parse_utc_timestamp(record.valid_from).timestamp(),
                valid_to=record.valid_to,
                valid_to_ts=(
                    parse_utc_timestamp(record.valid_to).timestamp()
                    if record.valid_to
                    else None
                ),
                confidence=record.confidence,
                owner=record.owner,
                classification=record.classification,
                retention=record.retention,
                content_ref=clean_record.content_ref,
                title=clean_content.title,
                content_text=clean_content.content_text,
                content_sha256=content_sha256,
                source_connector_id=clean_content.source_connector_id,
                record_key=clean_content.record_key,
                source_object_uri=clean_content.source_object_uri,
                source_object_digest=clean_content.source_object_digest,
                source_object_media_type=clean_content.source_object_media_type,
                repository=clean_content.repository,
                revision=clean_content.revision,
                environment=clean_content.environment,
                task_id=clean_content.task_id,
                task_tags=list(clean_content.task_tags),
                instruction_trust=clean_content.instruction_trust.value,
                supersedes_knowledge_id=(
                    record.supersedes.knowledge_id if record.supersedes else None
                ),
                supersedes_version=(
                    record.supersedes.version if record.supersedes else None
                ),
                is_current=True,
                created_by=caller.subject,
                created_by_role=primary_role(caller),
                created_at=now,
            )
            session.add(row)
            await session.flush()
            steward_endorsed = is_steward(caller)
            for link in record.links:
                dst_row = await self._latest_row(
                    session, record.instance_id, link.knowledge_id
                )
                if dst_row is None:
                    raise KnowledgeNotFoundError(
                        f"linked knowledge record {link.knowledge_id} not found"
                    )
                is_contradiction = (
                    link.relationship == RelationshipType.CONTRADICTS.value
                )
                session.add(
                    KnowledgeLinkRow(
                        instance_id=record.instance_id,
                        src_knowledge_id=record.knowledge_id,
                        src_version=record.version,
                        relationship=link.relationship,
                        dst_knowledge_id=link.knowledge_id,
                        dst_version=dst_row.version,
                        resolution_status=(
                            ContradictionStatus.OPEN.value
                            if is_contradiction
                            else ContradictionStatus.RESOLVED.value
                        ),
                        steward_endorsed=steward_endorsed,
                        created_by=caller.subject,
                        created_at=now,
                    )
                )
                if (
                    is_contradiction
                    and steward_endorsed
                    and dst_row.verification_state == VerificationState.VERIFIED.value
                ):
                    self._set_verification_state(dst_row, VerificationState.DISPUTED)
            if record.supersedes is not None and not any(
                link.relationship == RelationshipType.SUPERSEDES.value
                and link.knowledge_id == record.supersedes.knowledge_id
                for link in record.links
            ):
                session.add(
                    KnowledgeLinkRow(
                        instance_id=record.instance_id,
                        src_knowledge_id=record.knowledge_id,
                        src_version=record.version,
                        relationship=RelationshipType.SUPERSEDES.value,
                        dst_knowledge_id=record.supersedes.knowledge_id,
                        dst_version=record.supersedes.version,
                        resolution_status=ContradictionStatus.RESOLVED.value,
                        steward_endorsed=True,
                        created_by=caller.subject,
                        created_at=now,
                    )
                )
            if clean_content.source_connector_id and clean_content.record_key:
                session.add(
                    KnowledgeSourceDedupeRow(
                        instance_id=record.instance_id,
                        connector_id=clean_content.source_connector_id,
                        record_key_digest=sha256_digest(clean_content.record_key),
                        content_sha256=(
                            clean_content.source_material_sha256 or content_sha256
                        ),
                        knowledge_id=record.knowledge_id,
                        version=record.version,
                        source_version=clean_record.provenance[0].source_version,
                        created_at=now,
                    )
                )
            await session.flush()
            await self._append_audit(
                session,
                caller=caller,
                action=decision.action,
                target_type="knowledge_record",
                target_id=record.knowledge_id,
                target_version=record.version,
                reason=",".join(decision.audit_reasons) or "authorized_write",
                occurred_at=now,
            )
            return WriteResult(
                stored=row_to_stored_record(row),
                action=decision.action,
                superseded_previous=superseded_previous,
                audit_reasons=decision.audit_reasons,
            )

        return await self._run_serialized_write(caller, "write_record", _write)

    async def get_record(
        self,
        caller: CallerContext,
        instance_id: str,
        knowledge_id: str,
        version: int | None = None,
    ) -> StoredKnowledgeRecord | None:
        """Load an exact version, or the latest version when ``version`` is None."""
        require_read(caller, instance_id)
        async with self.session_factory() as session:
            if version is None:
                row = await self._latest_row(session, instance_id, knowledge_id)
            else:
                row = await self._load_row(session, instance_id, knowledge_id, version)
            return row_to_stored_record(row) if row is not None else None

    async def list_versions(
        self, caller: CallerContext, instance_id: str, knowledge_id: str
    ) -> list[StoredKnowledgeRecord]:
        """Return every preserved version of ``knowledge_id`` in ascending order."""
        require_read(caller, instance_id)
        async with self.session_factory() as session:
            rows = (
                await session.scalars(
                    select(KnowledgeRecordRow)
                    .where(
                        KnowledgeRecordRow.instance_id == instance_id,
                        KnowledgeRecordRow.knowledge_id == knowledge_id,
                    )
                    .order_by(KnowledgeRecordRow.version)
                )
            ).all()
            return [row_to_stored_record(row) for row in rows]

    async def find_source_dedupe(
        self,
        instance_id: str,
        connector_id: str,
        record_key: str,
        content_sha256: str,
    ) -> StoredKnowledgeRecord | None:
        """Return the already-persisted record for unchanged connector content."""
        async with self.session_factory() as session:
            dedupe = await session.get(
                KnowledgeSourceDedupeRow,
                (instance_id, connector_id, sha256_digest(record_key), content_sha256),
            )
            if dedupe is None:
                return None
            row = await self._load_row(
                session, instance_id, dedupe.knowledge_id, dedupe.version
            )
            return row_to_stored_record(row) if row is not None else None

    async def latest_connector_record(
        self, instance_id: str, connector_id: str, record_key: str
    ) -> StoredKnowledgeRecord | None:
        """Return the latest record version previously written by ``connector_id``."""
        async with self.session_factory() as session:
            row = await session.scalar(
                select(KnowledgeRecordRow)
                .where(
                    KnowledgeRecordRow.instance_id == instance_id,
                    KnowledgeRecordRow.source_connector_id == connector_id,
                    KnowledgeRecordRow.record_key == record_key,
                )
                .order_by(KnowledgeRecordRow.version.desc())
                .limit(1)
            )
            return row_to_stored_record(row) if row is not None else None

    @_audit_denials("add_link")
    async def add_link(
        self,
        caller: CallerContext,
        instance_id: str,
        *,
        src: KnowledgeRef,
        relationship: RelationshipType,
        dst_knowledge_id: str,
        dst_version: int | None = None,
    ) -> LinkView:
        """Create a typed relationship; ``contradicts`` opens an unresolved dispute.

        Only steward-endorsed contradictions mutate verified records to
        ``disputed``. Agent/worker contradictions are recorded as unendorsed
        proposals awaiting steward review without mutating verified rules.
        """
        require_candidate_writer(caller, instance_id, "add_link")
        now = self.clock.now_iso()
        endorsed = is_steward(caller)

        async def _write(session: AsyncSession) -> LinkView:
            src_row = await self._load_row(
                session, instance_id, src.knowledge_id, src.version
            )
            if src_row is None:
                raise KnowledgeNotFoundError("source knowledge record not found")
            if (
                relationship == RelationshipType.CONTRADICTS
                and not endorsed
                and src_row.verification_state == VerificationState.VERIFIED.value
            ):
                raise KnowledgeAuthorizationError(
                    "disputing a verified rule requires knowledge_steward or "
                    "client_owner; submit a candidate contradiction proposal"
                )
            dst_row = await self._latest_row(session, instance_id, dst_knowledge_id)
            if dst_row is None:
                raise KnowledgeNotFoundError("target knowledge record not found")
            if dst_version is not None and dst_version != dst_row.version:
                pinned = await self._load_row(
                    session, instance_id, dst_knowledge_id, dst_version
                )
                if pinned is None:
                    raise KnowledgeNotFoundError("pinned target version not found")
            status = (
                ContradictionStatus.OPEN
                if relationship == RelationshipType.CONTRADICTS
                else ContradictionStatus.RESOLVED
            )
            existing = await session.get(
                KnowledgeLinkRow,
                (
                    instance_id,
                    src.knowledge_id,
                    src.version,
                    relationship.value,
                    dst_knowledge_id,
                ),
            )
            if existing is None:
                row = KnowledgeLinkRow(
                    instance_id=instance_id,
                    src_knowledge_id=src.knowledge_id,
                    src_version=src.version,
                    relationship=relationship.value,
                    dst_knowledge_id=dst_knowledge_id,
                    dst_version=(
                        dst_version if dst_version is not None else dst_row.version
                    ),
                    resolution_status=status.value,
                    steward_endorsed=endorsed,
                    created_by=caller.subject,
                    created_at=now,
                )
                session.add(row)
                await session.flush()
                if endorsed and relationship == RelationshipType.CONTRADICTS:
                    if src_row.verification_state == VerificationState.VERIFIED.value:
                        self._set_verification_state(
                            src_row, VerificationState.DISPUTED
                        )
                    if dst_row.verification_state == VerificationState.VERIFIED.value:
                        self._set_verification_state(
                            dst_row, VerificationState.DISPUTED
                        )
                await self._append_audit(
                    session,
                    caller=caller,
                    action=f"link_{relationship.value}",
                    target_type="knowledge_record",
                    target_id=src.knowledge_id,
                    target_version=src.version,
                    reason=f"{relationship.value}:{dst_knowledge_id}",
                    occurred_at=now,
                )
                return _row_to_link(row)
            return _row_to_link(existing)

        return await self._run_serialized_write(caller, "add_link", _write)

    @_audit_denials("resolve_contradiction")
    async def resolve_contradiction(
        self,
        caller: CallerContext,
        instance_id: str,
        *,
        src: KnowledgeRef,
        dst_knowledge_id: str,
        note: str,
    ) -> LinkView:
        """Resolve an open contradiction (steward or client owner only)."""
        require_steward(caller, instance_id, "resolve_contradiction")
        clean_note, _ = self._get_minimizer().sanitize_text(note)
        if not clean_note.strip():
            raise KnowledgeValidationError("contradiction resolution note is required")
        now = self.clock.now_iso()
        async with self.session_factory() as session, session.begin():
            row = await session.get(
                KnowledgeLinkRow,
                (
                    instance_id,
                    src.knowledge_id,
                    src.version,
                    RelationshipType.CONTRADICTS.value,
                    dst_knowledge_id,
                ),
            )
            if row is None:
                raise KnowledgeNotFoundError("contradiction link not found")
            row.resolution_status = ContradictionStatus.RESOLVED.value
            row.resolved_by = caller.subject
            row.resolved_at = now
            row.resolution_note = clean_note
            for kid, ver in (
                (src.knowledge_id, src.version),
                (dst_knowledge_id, row.dst_version),
            ):
                if ver is None:
                    target = await self._latest_row(session, instance_id, kid)
                else:
                    target = await self._load_row(session, instance_id, kid, ver)
                if target is not None and target.verification_state == (
                    VerificationState.DISPUTED.value
                ):
                    remaining = await session.scalar(
                        select(func.count(KnowledgeLinkRow.src_knowledge_id)).where(
                            KnowledgeLinkRow.instance_id == instance_id,
                            KnowledgeLinkRow.relationship
                            == RelationshipType.CONTRADICTS.value,
                            KnowledgeLinkRow.resolution_status
                            == ContradictionStatus.OPEN.value,
                            KnowledgeLinkRow.steward_endorsed.is_(True),
                            or_(
                                KnowledgeLinkRow.src_knowledge_id == kid,
                                KnowledgeLinkRow.dst_knowledge_id == kid,
                            ),
                        )
                    )
                    if not remaining:
                        self._set_verification_state(target, VerificationState.VERIFIED)
            await self._append_audit(
                session,
                caller=caller,
                action="resolve_contradiction",
                target_type="knowledge_record",
                target_id=src.knowledge_id,
                target_version=src.version,
                reason=clean_note[:256],
                occurred_at=now,
            )
            return _row_to_link(row)

    async def list_open_contradictions(
        self,
        instance_id: str,
        refs: set[tuple[str, int]] | None = None,
    ) -> list[LinkView]:
        """Return unresolved contradictions touching any of ``refs`` (or all)."""
        async with self.session_factory() as session:
            stmt = select(KnowledgeLinkRow).where(
                KnowledgeLinkRow.instance_id == instance_id,
                KnowledgeLinkRow.relationship == RelationshipType.CONTRADICTS.value,
                KnowledgeLinkRow.resolution_status == ContradictionStatus.OPEN.value,
            )
            rows = (await session.scalars(stmt)).all()
            views = [_row_to_link(row) for row in rows]
            if refs is None:
                return views
            return [
                view
                for view in views
                if (view.src.knowledge_id, view.src.version) in refs
                or (
                    view.dst_version is not None
                    and (view.dst_knowledge_id, view.dst_version) in refs
                )
                or (
                    view.dst_version is None
                    and any(kid == view.dst_knowledge_id for kid, _ in refs)
                )
            ]

    @_audit_denials("write_observation")
    async def write_observation(
        self, caller: CallerContext, obs: ObservationCreate
    ) -> StoredObservation:
        """Append an immutable minimized observation (idempotent replay)."""
        require_candidate_writer(caller, caller.instance_id, "write_observation")
        minimizer = self._get_minimizer()
        min_result = minimizer.minimize(
            obs.payload,
            caller=caller,
            source=obs.source,
            record_key=obs.observation_id or obs.source,
            classification=obs.classification,
        )
        clean_summary, _ = minimizer.sanitize_text(obs.summary)
        if not clean_summary.strip():
            raise KnowledgeValidationError(
                "observation summary is empty after minimization"
            )
        clean_obs_source = minimizer.sanitize_link(obs.source)[0]
        clean_payload = min_result.sanitized_payload or {}
        payload_sha256 = canonical_sha256(clean_payload)
        now = self.clock.now_iso()
        observed_at = obs.observed_at or now
        obs_id = obs.observation_id or deterministic_id(
            "qaas-observation-v1",
            caller.instance_id,
            clean_obs_source,
            obs.source_version,
            payload_sha256,
        )

        async def _write(session: AsyncSession) -> StoredObservation:
            existing = await session.get(
                KnowledgeObservationRow, (caller.instance_id, obs_id)
            )
            if existing is not None:
                if existing.payload_sha256 != payload_sha256:
                    raise KnowledgeConflictError(
                        "observation_id reused with different payload"
                    )
                return _row_to_observation(existing)
            row = KnowledgeObservationRow(
                instance_id=caller.instance_id,
                observation_id=obs_id,
                run_id=obs.run_id,
                evidence_id=obs.evidence_id,
                knowledge_id=obs.knowledge_id,
                source=clean_obs_source,
                source_version=obs.source_version,
                connector_version=obs.connector_version,
                summary=clean_summary,
                payload=clean_payload,
                payload_sha256=payload_sha256,
                classification=obs.classification.value,
                observed_by=caller.subject,
                observed_by_role=primary_role(caller),
                observed_at=observed_at,
                created_at=now,
            )
            session.add(row)
            if min_result.rejection is not None:
                report = min_result.rejection.model_copy(
                    update={
                        "rejection_id": deterministic_id(
                            "qaas-knowledge-rejection-v1", caller.instance_id, obs_id
                        )
                    }
                )
                session.add(
                    KnowledgeRejectedRecordRow(
                        instance_id=report.instance_id,
                        rejection_id=report.rejection_id,
                        connector_id=report.connector_id,
                        source=report.source,
                        source_version=report.source_version,
                        record_key_digest=report.record_key_digest,
                        reason_code=report.reason_code,
                        reason_detail=report.reason_detail,
                        field_paths=list(report.field_paths),
                        policy_version=report.policy_version,
                        payload_sha256=report.payload_sha256,
                        created_at=report.created_at,
                    )
                )
            await self._append_audit(
                session,
                caller=caller,
                action="write_observation",
                target_type="observation",
                target_id=obs_id,
                target_version=None,
                reason=clean_obs_source,
                occurred_at=now,
            )
            return _row_to_observation(row)

        return await self._run_serialized_write(caller, "write_observation", _write)

    async def update_observation(self, *_args: Any, **_kwargs: Any) -> None:
        """Observations are immutable; all mutation attempts fail closed."""
        raise KnowledgeImmutableError("observations are append-only and immutable")

    async def get_observation(
        self, caller: CallerContext, instance_id: str, observation_id: str
    ) -> StoredObservation | None:
        """Load an immutable observation scoped to ``instance_id``."""
        require_read(caller, instance_id)
        async with self.session_factory() as session:
            row = await session.get(
                KnowledgeObservationRow, (instance_id, observation_id)
            )
            return _row_to_observation(row) if row is not None else None

    async def list_observations(
        self, caller: CallerContext, instance_id: str
    ) -> list[StoredObservation]:
        """List immutable observations for an instance in creation order."""
        require_read(caller, instance_id)
        async with self.session_factory() as session:
            rows = (
                await session.scalars(
                    select(KnowledgeObservationRow)
                    .where(KnowledgeObservationRow.instance_id == instance_id)
                    .order_by(
                        KnowledgeObservationRow.created_at,
                        KnowledgeObservationRow.observation_id,
                    )
                )
            ).all()
            return [_row_to_observation(row) for row in rows]

    async def get_checkpoint(
        self, instance_id: str, connector_id: str
    ) -> KnowledgeCheckpoint | None:
        """Load a connector checkpoint by ``(instance_id, connector_id)``."""
        async with self.session_factory() as session:
            row = await session.get(KnowledgeCheckpointRow, (instance_id, connector_id))
            return _row_to_checkpoint(row) if row is not None else None

    async def list_checkpoints(self, instance_id: str) -> list[KnowledgeCheckpoint]:
        """List all connector checkpoints for an instance."""
        async with self.session_factory() as session:
            rows = (
                await session.scalars(
                    select(KnowledgeCheckpointRow)
                    .where(KnowledgeCheckpointRow.instance_id == instance_id)
                    .order_by(KnowledgeCheckpointRow.connector_id)
                )
            ).all()
            return [_row_to_checkpoint(row) for row in rows]

    async def save_checkpoint(
        self, checkpoint: KnowledgeCheckpoint, *, expected_version: int | None
    ) -> KnowledgeCheckpoint:
        """Insert or optimistically update a connector checkpoint."""
        now = self.clock.now_iso()
        async with self.session_factory() as session, session.begin():
            row = await session.get(
                KnowledgeCheckpointRow,
                (checkpoint.instance_id, checkpoint.connector_id),
            )
            if row is None:
                if expected_version not in (None, 0):
                    raise KnowledgeConflictError(
                        "checkpoint does not exist",
                        code="checkpoint_version_conflict",
                    )
                row = KnowledgeCheckpointRow(
                    instance_id=checkpoint.instance_id,
                    connector_id=checkpoint.connector_id,
                    connector_kind=checkpoint.connector_kind,
                    connector_version=checkpoint.connector_version,
                    cursor=checkpoint.cursor,
                    high_watermark=checkpoint.high_watermark,
                    in_flight=checkpoint.in_flight,
                    version=1,
                    status=checkpoint.status.value,
                    last_error_code=checkpoint.last_error_code,
                    last_error_detail=checkpoint.last_error_detail,
                    last_run_rejected=checkpoint.last_run_rejected,
                    last_started_at=checkpoint.last_started_at,
                    last_committed_at=checkpoint.last_committed_at,
                    last_success_at=checkpoint.last_success_at,
                    stale_after_seconds=checkpoint.stale_after_seconds,
                    updated_at=now,
                )
                session.add(row)
                await session.flush()
                return _row_to_checkpoint(row)
            if expected_version is None or row.version != expected_version:
                raise KnowledgeConflictError(
                    f"checkpoint version mismatch: expected {expected_version}, "
                    f"found {row.version}",
                    code="checkpoint_version_conflict",
                )
            row.connector_kind = checkpoint.connector_kind
            row.connector_version = checkpoint.connector_version
            row.cursor = checkpoint.cursor
            row.high_watermark = checkpoint.high_watermark
            row.in_flight = checkpoint.in_flight
            row.version += 1
            row.status = checkpoint.status.value
            row.last_error_code = checkpoint.last_error_code
            row.last_error_detail = checkpoint.last_error_detail
            row.last_run_rejected = checkpoint.last_run_rejected
            row.last_started_at = checkpoint.last_started_at
            row.last_committed_at = checkpoint.last_committed_at
            row.last_success_at = checkpoint.last_success_at
            row.stale_after_seconds = checkpoint.stale_after_seconds
            row.updated_at = now
            await session.flush()
            return _row_to_checkpoint(row)

    async def record_rejection(self, report: RejectedRecordReport) -> None:
        """Persist a safe rejected-record report idempotently."""
        async with self.session_factory() as session, session.begin():
            existing = await session.get(
                KnowledgeRejectedRecordRow,
                (report.instance_id, report.rejection_id),
            )
            if existing is not None:
                return
            session.add(
                KnowledgeRejectedRecordRow(
                    instance_id=report.instance_id,
                    rejection_id=report.rejection_id,
                    connector_id=report.connector_id,
                    source=report.source,
                    source_version=report.source_version,
                    record_key_digest=report.record_key_digest,
                    reason_code=report.reason_code,
                    reason_detail=report.reason_detail,
                    field_paths=list(report.field_paths),
                    policy_version=report.policy_version,
                    payload_sha256=report.payload_sha256,
                    created_at=report.created_at,
                )
            )

    async def list_rejections(
        self,
        caller: CallerContext,
        instance_id: str,
        *,
        connector_id: str | None = None,
    ) -> list[RejectedRecordReport]:
        """List safe rejected-record reports for an instance or connector."""
        require_read(caller, instance_id)
        async with self.session_factory() as session:
            stmt = select(KnowledgeRejectedRecordRow).where(
                KnowledgeRejectedRecordRow.instance_id == instance_id
            )
            if connector_id is not None:
                stmt = stmt.where(
                    KnowledgeRejectedRecordRow.connector_id == connector_id
                )
            rows = (
                await session.scalars(
                    stmt.order_by(
                        KnowledgeRejectedRecordRow.created_at,
                        KnowledgeRejectedRecordRow.rejection_id,
                    )
                )
            ).all()
            return [_row_to_rejection(row) for row in rows]

    async def save_context_bundle(
        self,
        bundle: ContextBundle,
        *,
        entries: Sequence[Mapping[str, Any]],
        health_snapshot: Sequence[Mapping[str, Any]],
    ) -> None:
        """Persist an immutable ContextBundle idempotently by ``context_id``."""
        async with self.session_factory() as session, session.begin():
            existing = await session.get(
                KnowledgeContextBundleRow, (bundle.instance_id, bundle.context_id)
            )
            if existing is not None:
                if existing.bundle_sha256 != bundle.bundle_sha256:
                    raise KnowledgeConflictError(
                        "context_id already bound to a different bundle digest"
                    )
                return
            session.add(
                KnowledgeContextBundleRow(
                    instance_id=bundle.instance_id,
                    context_id=bundle.context_id,
                    task_id=bundle.task_id,
                    bundle_sha256=bundle.bundle_sha256,
                    document=context_bundle_to_wire(bundle),
                    entries=[dict(e) for e in entries],
                    health_snapshot=[dict(h) for h in health_snapshot],
                    created_at=bundle.created_at,
                )
            )

    async def get_context_bundle(
        self, caller: CallerContext, instance_id: str, context_id: str
    ) -> StoredContextBundle | None:
        """Load a historical ContextBundle by ``context_id`` for audit review."""
        require_read(caller, instance_id)
        async with self.session_factory() as session:
            row = await session.get(
                KnowledgeContextBundleRow, (instance_id, context_id)
            )
            return _row_to_bundle(row) if row is not None else None

    async def list_context_bundles(
        self, caller: CallerContext, instance_id: str
    ) -> list[StoredContextBundle]:
        """List historical ContextBundles for an instance."""
        require_exporter(caller, instance_id)
        async with self.session_factory() as session:
            rows = (
                await session.scalars(
                    select(KnowledgeContextBundleRow)
                    .where(KnowledgeContextBundleRow.instance_id == instance_id)
                    .order_by(KnowledgeContextBundleRow.created_at)
                )
            ).all()
            return [_row_to_bundle(row) for row in rows]

    @_audit_denials("save_embedding")
    async def save_embedding(
        self,
        caller: CallerContext,
        instance_id: str,
        ref: KnowledgeRef,
        *,
        route_id: str,
        index_version: str,
        vector: Sequence[float],
        content_sha256: str,
    ) -> None:
        """Store an embedding vector with approved route and index-version lineage."""
        require_steward(caller, instance_id, "save_embedding")
        if not vector:
            raise KnowledgeValidationError("embedding vector must not be empty")
        now = self.clock.now_iso()
        async with self.session_factory() as session, session.begin():
            row = await session.get(
                KnowledgeRecordRow,
                (instance_id, ref.knowledge_id, ref.version),
            )
            if row is None:
                raise KnowledgeNotFoundError("record for embedding not found")
            existing = await session.get(
                KnowledgeEmbeddingRow,
                (instance_id, ref.knowledge_id, ref.version, route_id, index_version),
            )
            if existing is not None:
                if list(vector) != list(existing.vector):
                    raise KnowledgeConflictError(
                        "conflicting embedding for index version"
                    )
                return
            session.add(
                KnowledgeEmbeddingRow(
                    instance_id=instance_id,
                    knowledge_id=ref.knowledge_id,
                    version=ref.version,
                    route_id=route_id,
                    index_version=index_version,
                    dimensions=len(vector),
                    vector=[float(v) for v in vector],
                    content_sha256=content_sha256,
                    created_at=now,
                )
            )

    async def list_embeddings(
        self, instance_id: str, *, route_id: str, index_version: str
    ) -> dict[tuple[str, int], list[float]]:
        """Load stored embeddings for ``(route_id, index_version)`` keyed by record."""
        async with self.session_factory() as session:
            rows = (
                await session.scalars(
                    select(KnowledgeEmbeddingRow).where(
                        KnowledgeEmbeddingRow.instance_id == instance_id,
                        KnowledgeEmbeddingRow.route_id == route_id,
                        KnowledgeEmbeddingRow.index_version == index_version,
                    )
                )
            ).all()
            return {(r.knowledge_id, r.version): list(r.vector) for r in rows}

    async def list_audit(
        self,
        caller: CallerContext,
        instance_id: str,
        *,
        target_id: str | None = None,
    ) -> list[AuditEntry]:
        """Return the hash-chained stewardship audit log for an instance."""
        require_read(caller, instance_id)
        async with self.session_factory() as session:
            stmt = select(KnowledgeStewardshipAuditRow).where(
                KnowledgeStewardshipAuditRow.instance_id == instance_id
            )
            if target_id is not None:
                stmt = stmt.where(KnowledgeStewardshipAuditRow.target_id == target_id)
            rows = (
                await session.scalars(
                    stmt.order_by(KnowledgeStewardshipAuditRow.sequence)
                )
            ).all()
            return [_row_to_audit(row) for row in rows]

    async def list_links(
        self, caller: CallerContext, instance_id: str
    ) -> list[LinkView]:
        """List all typed relationships for an instance."""
        require_read(caller, instance_id)
        async with self.session_factory() as session:
            rows = (
                await session.scalars(
                    select(KnowledgeLinkRow)
                    .where(KnowledgeLinkRow.instance_id == instance_id)
                    .order_by(
                        KnowledgeLinkRow.src_knowledge_id,
                        KnowledgeLinkRow.src_version,
                        KnowledgeLinkRow.relationship,
                        KnowledgeLinkRow.dst_knowledge_id,
                    )
                )
            ).all()
            return [_row_to_link(row) for row in rows]

    @_audit_denials("export_snapshot")
    async def export_snapshot(
        self, caller: CallerContext, instance_id: str
    ) -> KnowledgeExportSnapshot:
        """Read a consistent, instance-scoped snapshot for portable export."""
        require_exporter(caller, instance_id)
        async with self.session_factory() as session:
            record_rows = (
                await session.scalars(
                    select(KnowledgeRecordRow)
                    .where(KnowledgeRecordRow.instance_id == instance_id)
                    .order_by(
                        KnowledgeRecordRow.created_at,
                        KnowledgeRecordRow.knowledge_id,
                        KnowledgeRecordRow.version,
                    )
                )
            ).all()
            links = (
                await session.scalars(
                    select(KnowledgeLinkRow)
                    .where(KnowledgeLinkRow.instance_id == instance_id)
                    .order_by(
                        KnowledgeLinkRow.src_knowledge_id,
                        KnowledgeLinkRow.src_version,
                        KnowledgeLinkRow.relationship,
                        KnowledgeLinkRow.dst_knowledge_id,
                    )
                )
            ).all()
            observations = (
                await session.scalars(
                    select(KnowledgeObservationRow)
                    .where(KnowledgeObservationRow.instance_id == instance_id)
                    .order_by(
                        KnowledgeObservationRow.created_at,
                        KnowledgeObservationRow.observation_id,
                    )
                )
            ).all()
            checkpoints = (
                await session.scalars(
                    select(KnowledgeCheckpointRow)
                    .where(KnowledgeCheckpointRow.instance_id == instance_id)
                    .order_by(KnowledgeCheckpointRow.connector_id)
                )
            ).all()
            rejections = (
                await session.scalars(
                    select(KnowledgeRejectedRecordRow)
                    .where(KnowledgeRejectedRecordRow.instance_id == instance_id)
                    .order_by(
                        KnowledgeRejectedRecordRow.created_at,
                        KnowledgeRejectedRecordRow.rejection_id,
                    )
                )
            ).all()
            bundles = (
                await session.scalars(
                    select(KnowledgeContextBundleRow)
                    .where(KnowledgeContextBundleRow.instance_id == instance_id)
                    .order_by(
                        KnowledgeContextBundleRow.created_at,
                        KnowledgeContextBundleRow.context_id,
                    )
                )
            ).all()
            embeddings = (
                await session.scalars(
                    select(KnowledgeEmbeddingRow)
                    .where(KnowledgeEmbeddingRow.instance_id == instance_id)
                    .order_by(
                        KnowledgeEmbeddingRow.knowledge_id,
                        KnowledgeEmbeddingRow.version,
                        KnowledgeEmbeddingRow.route_id,
                        KnowledgeEmbeddingRow.index_version,
                    )
                )
            ).all()
            audit = (
                await session.scalars(
                    select(KnowledgeStewardshipAuditRow)
                    .where(KnowledgeStewardshipAuditRow.instance_id == instance_id)
                    .order_by(KnowledgeStewardshipAuditRow.sequence)
                )
            ).all()
            dedupe_rows = (
                await session.scalars(
                    select(KnowledgeSourceDedupeRow)
                    .where(KnowledgeSourceDedupeRow.instance_id == instance_id)
                    .order_by(
                        KnowledgeSourceDedupeRow.connector_id,
                        KnowledgeSourceDedupeRow.record_key_digest,
                        KnowledgeSourceDedupeRow.content_sha256,
                    )
                )
            ).all()
            return KnowledgeExportSnapshot(
                instance_id=instance_id,
                records=tuple(row_to_stored_record(r) for r in record_rows),
                links=tuple(_row_to_link(r) for r in links),
                observations=tuple(_row_to_observation(r) for r in observations),
                checkpoints=tuple(_row_to_checkpoint(r) for r in checkpoints),
                rejections=tuple(_row_to_rejection(r) for r in rejections),
                bundles=tuple(_row_to_bundle(r) for r in bundles),
                embeddings=tuple(
                    {
                        "instance_id": r.instance_id,
                        "knowledge_id": r.knowledge_id,
                        "version": r.version,
                        "route_id": r.route_id,
                        "index_version": r.index_version,
                        "dimensions": r.dimensions,
                        "vector": list(r.vector),
                        "content_sha256": r.content_sha256,
                        "created_at": r.created_at,
                    }
                    for r in embeddings
                ),
                audit=tuple(_row_to_audit(r) for r in audit),
                source_dedupe=tuple(
                    {
                        "instance_id": r.instance_id,
                        "connector_id": r.connector_id,
                        "record_key_digest": r.record_key_digest,
                        "content_sha256": r.content_sha256,
                        "knowledge_id": r.knowledge_id,
                        "version": r.version,
                        "source_version": r.source_version,
                        "created_at": r.created_at,
                    }
                    for r in dedupe_rows
                ),
            )

    @_audit_denials("restore_knowledge")
    async def restore_snapshot(
        self, caller: CallerContext, snapshot: KnowledgeExportSnapshot
    ) -> dict[str, int]:
        """Idempotently restore a verified snapshot, rejecting conflicting rows."""
        require_steward(caller, snapshot.instance_id, "restore_knowledge")
        validate_snapshot_instances(snapshot)
        inserted = {
            "records": 0,
            "links": 0,
            "observations": 0,
            "checkpoints": 0,
            "rejections": 0,
            "bundles": 0,
            "embeddings": 0,
            "audit": 0,
            "source_dedupe": 0,
        }
        now = self.clock.now_iso()
        async with self.session_factory() as session, session.begin():
            pending = list(snapshot.records)
            while pending:
                progressed = False
                remaining: list[StoredKnowledgeRecord] = []
                for stored in pending:
                    rec = stored.record
                    if rec.instance_id != snapshot.instance_id:
                        raise CrossInstanceKnowledgeError()
                    if rec.supersedes is not None:
                        target = await session.get(
                            KnowledgeRecordRow,
                            (
                                rec.instance_id,
                                rec.supersedes.knowledge_id,
                                rec.supersedes.version,
                            ),
                        )
                        if target is None:
                            remaining.append(stored)
                            continue
                    existing = await session.get(
                        KnowledgeRecordRow,
                        (rec.instance_id, rec.knowledge_id, rec.version),
                    )
                    if existing is not None:
                        if existing.content_sha256 != stored.content_sha256 or (
                            canonical_json(
                                _row_to_contract(existing).model_dump(mode="json")
                            )
                            != canonical_json(rec.model_dump(mode="json"))
                        ):
                            raise KnowledgeConflictError(
                                f"conflicting restored record {stored.ref}"
                            )
                        continue
                    session.add(_stored_to_row(stored, now))
                    inserted["records"] += 1
                    progressed = True
                if not progressed and remaining:
                    raise KnowledgeValidationError(
                        "cyclic or unresolvable supersedes chain in export"
                    )
                pending = remaining
            await session.flush()

            for link in snapshot.links:
                existing_link = await session.get(
                    KnowledgeLinkRow,
                    (
                        snapshot.instance_id,
                        link.src.knowledge_id,
                        link.src.version,
                        link.relationship.value,
                        link.dst_knowledge_id,
                    ),
                )
                if existing_link is not None:
                    continue
                session.add(
                    KnowledgeLinkRow(
                        instance_id=snapshot.instance_id,
                        src_knowledge_id=link.src.knowledge_id,
                        src_version=link.src.version,
                        relationship=link.relationship.value,
                        dst_knowledge_id=link.dst_knowledge_id,
                        dst_version=link.dst_version,
                        resolution_status=link.resolution_status.value,
                        steward_endorsed=link.steward_endorsed,
                        resolved_by=link.resolved_by,
                        resolved_at=link.resolved_at,
                        resolution_note=link.resolution_note,
                        created_by=link.created_by,
                        created_at=link.created_at,
                    )
                )
                inserted["links"] += 1

            for obs in snapshot.observations:
                existing_obs = await session.get(
                    KnowledgeObservationRow,
                    (snapshot.instance_id, obs.observation_id),
                )
                if existing_obs is not None:
                    if existing_obs.payload_sha256 != obs.payload_sha256:
                        raise KnowledgeConflictError(
                            f"conflicting observation {obs.observation_id}"
                        )
                    continue
                session.add(
                    KnowledgeObservationRow(
                        instance_id=snapshot.instance_id,
                        observation_id=obs.observation_id,
                        run_id=obs.run_id,
                        evidence_id=obs.evidence_id,
                        knowledge_id=obs.knowledge_id,
                        source=obs.source,
                        source_version=obs.source_version,
                        connector_version=obs.connector_version,
                        summary=obs.summary,
                        payload=obs.payload,
                        payload_sha256=obs.payload_sha256,
                        classification=obs.classification.value,
                        observed_by=obs.observed_by,
                        observed_by_role=obs.observed_by_role,
                        observed_at=obs.observed_at,
                        created_at=obs.created_at,
                    )
                )
                inserted["observations"] += 1

            for cp in snapshot.checkpoints:
                existing_cp = await session.get(
                    KnowledgeCheckpointRow,
                    (snapshot.instance_id, cp.connector_id),
                )
                if existing_cp is not None:
                    continue
                session.add(_checkpoint_to_row(cp, now))
                inserted["checkpoints"] += 1

            for rej in snapshot.rejections:
                existing_rej = await session.get(
                    KnowledgeRejectedRecordRow,
                    (snapshot.instance_id, rej.rejection_id),
                )
                if existing_rej is not None:
                    continue
                session.add(
                    KnowledgeRejectedRecordRow(
                        instance_id=snapshot.instance_id,
                        rejection_id=rej.rejection_id,
                        connector_id=rej.connector_id,
                        source=rej.source,
                        source_version=rej.source_version,
                        record_key_digest=rej.record_key_digest,
                        reason_code=rej.reason_code,
                        reason_detail=rej.reason_detail,
                        field_paths=list(rej.field_paths),
                        policy_version=rej.policy_version,
                        payload_sha256=rej.payload_sha256,
                        created_at=rej.created_at,
                    )
                )
                inserted["rejections"] += 1

            for bundle in snapshot.bundles:
                doc = bundle.bundle
                existing_b = await session.get(
                    KnowledgeContextBundleRow,
                    (snapshot.instance_id, doc.context_id),
                )
                if existing_b is not None:
                    if existing_b.bundle_sha256 != doc.bundle_sha256:
                        raise KnowledgeConflictError(
                            f"conflicting ContextBundle {doc.context_id}"
                        )
                    continue
                session.add(
                    KnowledgeContextBundleRow(
                        instance_id=snapshot.instance_id,
                        context_id=doc.context_id,
                        task_id=doc.task_id,
                        bundle_sha256=doc.bundle_sha256,
                        document=context_bundle_to_wire(doc),
                        entries=[dict(e) for e in bundle.entries],
                        health_snapshot=[dict(h) for h in bundle.health_snapshot],
                        created_at=doc.created_at,
                    )
                )
                inserted["bundles"] += 1

            for emb in snapshot.embeddings:
                key = (
                    snapshot.instance_id,
                    str(emb["knowledge_id"]),
                    int(emb["version"]),
                    str(emb["route_id"]),
                    str(emb["index_version"]),
                )
                existing_emb = await session.get(KnowledgeEmbeddingRow, key)
                if existing_emb is not None:
                    continue
                session.add(
                    KnowledgeEmbeddingRow(
                        instance_id=snapshot.instance_id,
                        knowledge_id=str(emb["knowledge_id"]),
                        version=int(emb["version"]),
                        route_id=str(emb["route_id"]),
                        index_version=str(emb["index_version"]),
                        dimensions=int(emb["dimensions"]),
                        vector=list(emb["vector"]),
                        content_sha256=str(emb["content_sha256"]),
                        created_at=str(emb["created_at"]),
                    )
                )
                inserted["embeddings"] += 1

            for dd in snapshot.source_dedupe:
                dd_key = (
                    snapshot.instance_id,
                    str(dd["connector_id"]),
                    str(dd["record_key_digest"]),
                    str(dd["content_sha256"]),
                )
                existing_dd = await session.get(KnowledgeSourceDedupeRow, dd_key)
                if existing_dd is not None:
                    if existing_dd.knowledge_id != str(
                        dd["knowledge_id"]
                    ) or existing_dd.version != int(dd["version"]):
                        raise KnowledgeConflictError(
                            "conflicting source dedupe entry on restore"
                        )
                    continue
                session.add(
                    KnowledgeSourceDedupeRow(
                        instance_id=snapshot.instance_id,
                        connector_id=str(dd["connector_id"]),
                        record_key_digest=str(dd["record_key_digest"]),
                        content_sha256=str(dd["content_sha256"]),
                        knowledge_id=str(dd["knowledge_id"]),
                        version=int(dd["version"]),
                        source_version=str(dd["source_version"]),
                        created_at=str(dd["created_at"]),
                    )
                )
                inserted["source_dedupe"] += 1

            for entry in snapshot.audit:
                existing_audit = await session.scalar(
                    select(KnowledgeStewardshipAuditRow).where(
                        KnowledgeStewardshipAuditRow.instance_id
                        == snapshot.instance_id,
                        KnowledgeStewardshipAuditRow.sequence == entry.sequence,
                    )
                )
                if existing_audit is not None:
                    if existing_audit.record_digest != entry.record_digest:
                        raise KnowledgeConflictError(
                            f"conflicting audit entry at sequence {entry.sequence}"
                        )
                    continue
                session.add(
                    KnowledgeStewardshipAuditRow(
                        instance_id=snapshot.instance_id,
                        sequence=entry.sequence,
                        audit_id=entry.audit_id,
                        actor=entry.actor,
                        actor_role=entry.actor_role,
                        action=entry.action,
                        target_type=entry.target_type,
                        target_id=entry.target_id,
                        target_version=entry.target_version,
                        outcome=entry.outcome,
                        reason=entry.reason,
                        previous_digest=entry.previous_digest,
                        record_digest=entry.record_digest,
                        occurred_at=entry.occurred_at,
                    )
                )
                inserted["audit"] += 1
            await session.flush()
            await self._append_audit(
                session,
                caller=caller,
                action="restore_knowledge",
                target_type="instance",
                target_id=snapshot.instance_id,
                target_version=None,
                reason=f"restored_records:{inserted['records']}",
                occurred_at=now,
            )
        return inserted

    async def _append_audit(
        self,
        session: AsyncSession,
        *,
        caller: CallerContext,
        action: str,
        target_type: str,
        target_id: str,
        target_version: int | None,
        reason: str,
        occurred_at: str,
    ) -> None:
        await self._lock_instance(session, caller.instance_id)
        last = await session.scalar(
            select(KnowledgeStewardshipAuditRow)
            .where(KnowledgeStewardshipAuditRow.instance_id == caller.instance_id)
            .order_by(KnowledgeStewardshipAuditRow.sequence.desc())
            .limit(1)
        )
        sequence = (last.sequence + 1) if last is not None else 1
        previous_digest = last.record_digest if last is not None else None
        role = primary_role(caller)
        material = {
            "instance_id": caller.instance_id,
            "sequence": sequence,
            "actor": caller.subject,
            "actor_role": role,
            "action": action,
            "target_type": target_type,
            "target_id": target_id,
            "target_version": target_version,
            "outcome": "allowed",
            "reason": reason,
            "previous_digest": previous_digest,
            "occurred_at": occurred_at,
        }
        session.add(
            KnowledgeStewardshipAuditRow(
                instance_id=caller.instance_id,
                sequence=sequence,
                audit_id=deterministic_id(
                    "qaas-knowledge-audit-v1",
                    caller.instance_id,
                    sequence,
                    canonical_sha256(material),
                ),
                actor=caller.subject,
                actor_role=role,
                action=action,
                target_type=target_type,
                target_id=target_id,
                target_version=target_version,
                outcome="allowed",
                reason=reason,
                previous_digest=previous_digest,
                record_digest=canonical_sha256(material),
                occurred_at=occurred_at,
            )
        )

    @staticmethod
    async def _latest_row(
        session: AsyncSession,
        instance_id: str,
        knowledge_id: str,
        *,
        lock: bool = False,
    ) -> KnowledgeRecordRow | None:
        stmt = (
            select(KnowledgeRecordRow)
            .where(
                KnowledgeRecordRow.instance_id == instance_id,
                KnowledgeRecordRow.knowledge_id == knowledge_id,
            )
            .order_by(KnowledgeRecordRow.version.desc())
            .limit(1)
        )
        if lock:
            stmt = stmt.with_for_update()
        return await session.scalar(stmt)

    @staticmethod
    async def _load_row(
        session: AsyncSession, instance_id: str, knowledge_id: str, version: int
    ) -> KnowledgeRecordRow | None:
        return await session.get(
            KnowledgeRecordRow, (instance_id, knowledge_id, version)
        )


def obs_payload_instance(caller: CallerContext) -> str:
    """Return the caller's bound instance ID for observation writes."""
    return caller.instance_id


def context_bundle_to_wire(bundle: ContextBundle) -> dict[str, Any]:
    """Return the canonical ContextBundle wire mapping without unset optionals."""
    data = bundle.model_dump(mode="json")
    for rev in data["source_revisions"]:
        if rev.get("instance_id") is None:
            rev.pop("instance_id", None)
    for obj in data["source_objects"]:
        if obj.get("media_type") is None:
            obj.pop("media_type", None)
    return data


def validate_snapshot_instances(snapshot: KnowledgeExportSnapshot) -> None:
    """Fail closed if any row in any section belongs to another instance."""
    expected = snapshot.instance_id
    row_instances = (
        [r.record.instance_id for r in snapshot.records]
        + [link.instance_id for link in snapshot.links]
        + [o.instance_id for o in snapshot.observations]
        + [c.instance_id for c in snapshot.checkpoints]
        + [r.instance_id for r in snapshot.rejections]
        + [b.bundle.instance_id for b in snapshot.bundles]
        + [e.get("instance_id") for e in snapshot.embeddings]
        + [a.instance_id for a in snapshot.audit]
        + [d.get("instance_id") for d in snapshot.source_dedupe]
    )
    if any(iid != expected for iid in row_instances):
        raise CrossInstanceKnowledgeError(
            "export snapshot contains rows bound to another engagement instance"
        )


def _stored_to_row(stored: StoredKnowledgeRecord, now: str) -> KnowledgeRecordRow:
    rec = stored.record
    content = stored.content
    return KnowledgeRecordRow(
        instance_id=rec.instance_id,
        knowledge_id=rec.knowledge_id,
        version=rec.version,
        record_group=rec.record_group,
        knowledge_kind=rec.knowledge_kind,
        verification_state=rec.verification_state,
        document=rec.model_dump(mode="json"),
        provenance=[p.model_dump(mode="json") for p in rec.provenance],
        observed_at=rec.observed_at,
        observed_at_ts=parse_utc_timestamp(rec.observed_at).timestamp(),
        valid_from=rec.valid_from,
        valid_from_ts=parse_utc_timestamp(rec.valid_from).timestamp(),
        valid_to=rec.valid_to,
        valid_to_ts=(
            parse_utc_timestamp(rec.valid_to).timestamp() if rec.valid_to else None
        ),
        confidence=rec.confidence,
        owner=rec.owner,
        classification=rec.classification.value,
        retention=rec.retention,
        content_ref=rec.content_ref,
        title=content.title,
        content_text=content.content_text,
        content_sha256=stored.content_sha256,
        source_connector_id=content.source_connector_id,
        record_key=content.record_key,
        source_object_uri=content.source_object_uri,
        source_object_digest=content.source_object_digest,
        source_object_media_type=content.source_object_media_type,
        repository=content.repository,
        revision=content.revision,
        environment=content.environment,
        task_id=content.task_id,
        task_tags=list(content.task_tags),
        instruction_trust=content.instruction_trust.value,
        supersedes_knowledge_id=(
            rec.supersedes.knowledge_id if rec.supersedes else None
        ),
        supersedes_version=rec.supersedes.version if rec.supersedes else None,
        is_current=stored.is_current,
        created_by=stored.created_by,
        created_by_role=stored.created_by_role,
        created_at=stored.created_at or now,
    )


def _checkpoint_to_row(cp: KnowledgeCheckpoint, now: str) -> KnowledgeCheckpointRow:
    return KnowledgeCheckpointRow(
        instance_id=cp.instance_id,
        connector_id=cp.connector_id,
        connector_kind=cp.connector_kind,
        connector_version=cp.connector_version,
        cursor=cp.cursor,
        high_watermark=cp.high_watermark,
        in_flight=cp.in_flight,
        version=cp.version,
        status=cp.status.value,
        last_error_code=cp.last_error_code,
        last_error_detail=cp.last_error_detail,
        last_run_rejected=cp.last_run_rejected,
        last_started_at=cp.last_started_at,
        last_committed_at=cp.last_committed_at,
        last_success_at=cp.last_success_at,
        stale_after_seconds=cp.stale_after_seconds,
        updated_at=cp.updated_at or now,
    )


def _row_to_contract(row: KnowledgeRecordRow) -> KnowledgeRecord:
    document = dict(row.document)
    document["verification_state"] = row.verification_state
    return KnowledgeRecord.model_validate(document)


def row_to_stored_record(row: KnowledgeRecordRow) -> StoredKnowledgeRecord:
    """Reconstruct a ``StoredKnowledgeRecord`` from its ORM row."""
    return StoredKnowledgeRecord(
        record=_row_to_contract(row),
        content=RecordContent(
            content_text=row.content_text,
            title=row.title,
            source_connector_id=row.source_connector_id,
            record_key=row.record_key,
            source_object_uri=row.source_object_uri,
            source_object_digest=row.source_object_digest,
            source_object_media_type=row.source_object_media_type,
            repository=row.repository,
            revision=row.revision,
            environment=row.environment,
            task_id=row.task_id,
            task_tags=tuple(row.task_tags or ()),
            instruction_trust=InstructionTrust(row.instruction_trust),
        ),
        content_sha256=row.content_sha256,
        is_current=row.is_current,
        created_by=row.created_by,
        created_by_role=row.created_by_role,
        created_at=row.created_at,
    )


def _row_to_link(row: KnowledgeLinkRow) -> LinkView:
    return LinkView(
        instance_id=row.instance_id,
        src=KnowledgeRef(knowledge_id=row.src_knowledge_id, version=row.src_version),
        relationship=RelationshipType(row.relationship),
        dst_knowledge_id=row.dst_knowledge_id,
        dst_version=row.dst_version,
        resolution_status=ContradictionStatus(row.resolution_status),
        steward_endorsed=row.steward_endorsed,
        resolved_by=row.resolved_by,
        resolved_at=row.resolved_at,
        resolution_note=row.resolution_note,
        created_by=row.created_by,
        created_at=row.created_at,
    )


def _row_to_observation(row: KnowledgeObservationRow) -> StoredObservation:
    return StoredObservation(
        instance_id=row.instance_id,
        observation_id=row.observation_id,
        run_id=row.run_id,
        evidence_id=row.evidence_id,
        knowledge_id=row.knowledge_id,
        source=row.source,
        source_version=row.source_version,
        connector_version=row.connector_version,
        summary=row.summary,
        payload=dict(row.payload),
        payload_sha256=row.payload_sha256,
        classification=DataClassification(row.classification),
        observed_by=row.observed_by,
        observed_by_role=row.observed_by_role,
        observed_at=row.observed_at,
        created_at=row.created_at,
    )


def _row_to_checkpoint(row: KnowledgeCheckpointRow) -> KnowledgeCheckpoint:
    return KnowledgeCheckpoint(
        instance_id=row.instance_id,
        connector_id=row.connector_id,
        connector_kind=row.connector_kind,
        connector_version=row.connector_version,
        cursor=row.cursor,
        high_watermark=row.high_watermark,
        in_flight=dict(row.in_flight) if row.in_flight is not None else None,
        version=row.version,
        status=IngestionHealthStatus(row.status),
        last_error_code=row.last_error_code,
        last_error_detail=row.last_error_detail,
        last_run_rejected=row.last_run_rejected,
        last_started_at=row.last_started_at,
        last_committed_at=row.last_committed_at,
        last_success_at=row.last_success_at,
        stale_after_seconds=row.stale_after_seconds,
        updated_at=row.updated_at,
    )


def _row_to_rejection(row: KnowledgeRejectedRecordRow) -> RejectedRecordReport:
    return RejectedRecordReport(
        rejection_id=row.rejection_id,
        instance_id=row.instance_id,
        connector_id=row.connector_id,
        source=row.source,
        source_version=row.source_version,
        record_key_digest=row.record_key_digest,
        reason_code=row.reason_code,
        reason_detail=row.reason_detail,
        field_paths=tuple(row.field_paths),
        policy_version=row.policy_version,
        payload_sha256=row.payload_sha256,
        created_at=row.created_at,
    )


def _row_to_bundle(row: KnowledgeContextBundleRow) -> StoredContextBundle:
    return StoredContextBundle(
        bundle=ContextBundle.model_validate(row.document),
        entries=tuple(dict(e) for e in row.entries),
        health_snapshot=tuple(dict(h) for h in row.health_snapshot),
    )


def _row_to_audit(row: KnowledgeStewardshipAuditRow) -> AuditEntry:
    return AuditEntry(
        instance_id=row.instance_id,
        sequence=row.sequence,
        audit_id=row.audit_id,
        actor=row.actor,
        actor_role=row.actor_role,
        action=row.action,
        target_type=row.target_type,
        target_id=row.target_id,
        target_version=row.target_version,
        outcome=row.outcome,
        reason=row.reason,
        previous_digest=row.previous_digest,
        record_digest=row.record_digest,
        occurred_at=row.occurred_at,
    )


__all__ = [
    "AuditEntry",
    "KnowledgeCheckpoint",
    "KnowledgeExportSnapshot",
    "KnowledgeRef",
    "KnowledgeStore",
    "LinkView",
    "ObservationCreate",
    "RecordContent",
    "RejectedRecordReport",
    "StoredContextBundle",
    "StoredKnowledgeRecord",
    "StoredObservation",
    "WriteResult",
    "context_bundle_to_wire",
    "row_to_stored_record",
    "validate_snapshot_instances",
]
