"""SQLAlchemy 2.0 async persistence and transactional store (FR-003-01..03).

The PostgreSQL schema lives in the instance-local ``qaas_app`` logical database
alongside ``deployment_instance_metadata``. ``SqlAlchemyOrchestrationStore``
executes every mutation through ``AsyncSession`` transactions with row locks
and optimistic version checks; ``InMemoryOrchestrationStore`` implements the
same transactional contract for deterministic offline verification.
"""

from __future__ import annotations

import asyncio
from collections.abc import Collection, Sequence
from contextlib import asynccontextmanager
from copy import deepcopy
from typing import Any, Protocol

from sqlalchemy import (
    JSON,
    Boolean,
    Float,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
    select,
    text,
)
from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from qaas.contracts.adapter_spi import AdapterError, IdempotencyIdentity
from qaas.contracts.canonical import canonical_sha256
from qaas.contracts.common import RunState, Sha256Digest, ShardStatus
from qaas.orchestration.errors import (
    IdempotencyConflictError,
    InvalidTransitionError,
    RunNotFoundError,
)
from qaas.orchestration.models import (
    AuditRecord,
    CredentialRecord,
    EffectOwner,
    IdempotencyStrategy,
    RunRecord,
    RunSubmissionRecord,
    RunTransitionRecord,
    ShardPhase,
    ShardState,
    SideEffectKind,
    SideEffectRecord,
    SideEffectState,
    WaitKind,
    WaitRecord,
    WaitTimeoutAction,
    deterministic_id,
)


class Base(DeclarativeBase):
    """Declarative base for PRD-003 orchestration tables."""


class OrchestrationRunRow(Base):
    """Durable run header keyed by instance and run ID."""

    __tablename__ = "orchestration_runs"
    __table_args__ = (
        UniqueConstraint(
            "instance_id",
            "intent_id",
            "idempotency_key",
            name="uq_orchestration_runs_intent_key",
        ),
        Index("ix_orchestration_runs_instance_state", "instance_id", "state"),
    )

    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    run_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    intent_id: Mapped[str] = mapped_column(String(64), nullable=False)
    event_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    idempotency_key: Mapped[str] = mapped_column(String(256), nullable=False)
    state: Mapped[str] = mapped_column(String(32), nullable=False)
    policy_version: Mapped[str] = mapped_column(String(64), nullable=False)
    input_digest: Mapped[str] = mapped_column(String(80), nullable=False)
    run_spec: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    created_by: Mapped[str] = mapped_column(String(256), nullable=False)
    causation_id: Mapped[str] = mapped_column(String(256), nullable=False)
    created_at: Mapped[str] = mapped_column(String(40), nullable=False)
    updated_at: Mapped[str] = mapped_column(String(40), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    attempt: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    dormant: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    dormant_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    cancel_requested: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    cancellation_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    cancelled_by: Mapped[str | None] = mapped_column(String(256), nullable=True)
    cancel_persisted_at: Mapped[str | None] = mapped_column(String(40), nullable=True)
    cancel_persisted_monotonic: Mapped[float | None] = mapped_column(
        Float, nullable=True
    )
    cancel_observed_monotonic: Mapped[float | None] = mapped_column(
        Float, nullable=True
    )
    cancel_term_grace_seconds: Mapped[float | None] = mapped_column(
        Float, nullable=True
    )


class OrchestrationSubmissionRow(Base):
    """Every original and duplicate submission linked to one durable run."""

    __tablename__ = "orchestration_submissions"
    __table_args__ = (
        ForeignKeyConstraint(
            ["instance_id", "run_id"],
            ["orchestration_runs.instance_id", "orchestration_runs.run_id"],
        ),
        Index("ix_orchestration_submissions_run", "instance_id", "run_id"),
    )

    submission_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    instance_id: Mapped[str] = mapped_column(String(64), nullable=False)
    intent_id: Mapped[str] = mapped_column(String(64), nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(256), nullable=False)
    run_id: Mapped[str] = mapped_column(String(64), nullable=False)
    submitted_by: Mapped[str] = mapped_column(String(256), nullable=False)
    request_sha256: Mapped[str] = mapped_column(String(80), nullable=False)
    submitted_at: Mapped[str] = mapped_column(String(40), nullable=False)
    is_duplicate: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)


class OrchestrationTransitionRow(Base):
    """Immutable, append-only guarded run transition history."""

    __tablename__ = "orchestration_transitions"
    __table_args__ = (
        ForeignKeyConstraint(
            ["instance_id", "run_id"],
            ["orchestration_runs.instance_id", "orchestration_runs.run_id"],
        ),
    )

    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    run_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    sequence: Mapped[int] = mapped_column(Integer, primary_key=True)
    transition_id: Mapped[str] = mapped_column(String(64), nullable=False)
    from_state: Mapped[str] = mapped_column(String(32), nullable=False)
    to_state: Mapped[str] = mapped_column(String(32), nullable=False)
    guard: Mapped[str] = mapped_column(String(128), nullable=False)
    actor: Mapped[str] = mapped_column(String(128), nullable=False)
    causation_id: Mapped[str] = mapped_column(String(256), nullable=False)
    policy_version: Mapped[str] = mapped_column(String(64), nullable=False)
    input_digest: Mapped[str] = mapped_column(String(80), nullable=False)
    occurred_at: Mapped[str] = mapped_column(String(40), nullable=False)


class OrchestrationSideEffectRow(Base):
    """Transactional side-effect ownership ledger (FR-003-03, INV-004)."""

    __tablename__ = "orchestration_side_effects"
    __table_args__ = (
        UniqueConstraint(
            "instance_id",
            "run_id",
            "attempt",
            "shard_key",
            "kind",
            "idempotency_key",
            name="uq_orchestration_side_effects_identity",
        ),
        Index("ix_orchestration_side_effects_state", "instance_id", "state"),
    )

    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    effect_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    run_id: Mapped[str] = mapped_column(String(64), nullable=False)
    kind: Mapped[str] = mapped_column(String(48), nullable=False)
    owner: Mapped[str] = mapped_column(String(32), nullable=False)
    activity_name: Mapped[str] = mapped_column(String(128), nullable=False)
    strategy: Mapped[str] = mapped_column(String(48), nullable=False)
    attempt: Mapped[int] = mapped_column(Integer, nullable=False)
    shard_key: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    idempotency_key: Mapped[str] = mapped_column(String(256), nullable=False)
    identity: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    request_sha256: Mapped[str] = mapped_column(String(80), nullable=False)
    state: Mapped[str] = mapped_column(String(32), nullable=False)
    previous_effect_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    provider_handle: Mapped[str | None] = mapped_column(String(256), nullable=True)
    result: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    error: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    lease_expires_at: Mapped[str | None] = mapped_column(String(40), nullable=True)
    created_at: Mapped[str] = mapped_column(String(40), nullable=False)
    updated_at: Mapped[str] = mapped_column(String(40), nullable=False)
    reconciled_at: Mapped[str | None] = mapped_column(String(40), nullable=True)
    reconcile_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    history: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)


class OrchestrationShardRow(Base):
    """Per-attempt shard state and partial evidence references."""

    __tablename__ = "orchestration_shards"

    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    run_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    attempt: Mapped[int] = mapped_column(Integer, primary_key=True)
    shard_id: Mapped[str] = mapped_column(String(80), primary_key=True)
    ordinal: Mapped[int] = mapped_column(Integer, nullable=False)
    total: Mapped[int] = mapped_column(Integer, nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(256), nullable=False)
    phase: Mapped[str] = mapped_column(String(32), nullable=False)
    sandbox_vm_id: Mapped[str | None] = mapped_column(String(256), nullable=True)
    command_handle: Mapped[str | None] = mapped_column(String(256), nullable=True)
    credential_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    evidence_refs: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    classification: Mapped[str | None] = mapped_column(String(48), nullable=True)
    failure_signature: Mapped[str | None] = mapped_column(Text, nullable=True)
    repair_iteration: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    cleanup_stats: Mapped[dict[str, int]] = mapped_column(
        JSON, nullable=False, default=dict
    )
    provisioned_at: Mapped[str | None] = mapped_column(String(40), nullable=True)
    updated_at: Mapped[str] = mapped_column(String(40), nullable=False)


class OrchestrationCredentialRow(Base):
    """Short-lived sandbox credential lineage and revocation state."""

    __tablename__ = "orchestration_credentials"
    __table_args__ = (
        Index("ix_orchestration_credentials_run", "instance_id", "run_id"),
    )

    credential_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    run_id: Mapped[str] = mapped_column(String(64), nullable=False)
    shard_id: Mapped[str] = mapped_column(String(128), nullable=False)
    audience: Mapped[str] = mapped_column(String(256), nullable=False)
    secret_ref: Mapped[str] = mapped_column(String(512), nullable=False)
    issued_at: Mapped[str] = mapped_column(String(40), nullable=False)
    expires_at: Mapped[str] = mapped_column(String(40), nullable=False)
    revoked_at: Mapped[str | None] = mapped_column(String(40), nullable=True)


class OrchestrationWaitRow(Base):
    """Durable approval and capacity wait records."""

    __tablename__ = "orchestration_waits"
    __table_args__ = (Index("ix_orchestration_waits_run", "instance_id", "run_id"),)

    wait_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    instance_id: Mapped[str] = mapped_column(String(64), nullable=False)
    run_id: Mapped[str] = mapped_column(String(64), nullable=False)
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    opened_at: Mapped[str] = mapped_column(String(40), nullable=False)
    deadline_at: Mapped[str] = mapped_column(String(40), nullable=False)
    on_timeout: Mapped[str] = mapped_column(String(32), nullable=False)
    resume_state: Mapped[str] = mapped_column(String(32), nullable=False)
    resolved_at: Mapped[str | None] = mapped_column(String(40), nullable=True)
    resolution: Mapped[str | None] = mapped_column(String(256), nullable=True)
    decided_by: Mapped[str | None] = mapped_column(String(256), nullable=True)
    resources_released: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True
    )


class OrchestrationAuditRow(Base):
    """Append-only hash-chained audit trail."""

    __tablename__ = "orchestration_audit"

    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    sequence: Mapped[int] = mapped_column(Integer, primary_key=True)
    audit_id: Mapped[str] = mapped_column(String(64), nullable=False)
    actor: Mapped[str] = mapped_column(String(256), nullable=False)
    roles: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    action: Mapped[str] = mapped_column(String(128), nullable=False)
    target_id: Mapped[str] = mapped_column(String(128), nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    request_digest: Mapped[str] = mapped_column(String(80), nullable=False)
    previous_digest: Mapped[str | None] = mapped_column(String(80), nullable=True)
    record_digest: Mapped[str] = mapped_column(String(80), nullable=False)
    occurred_at: Mapped[str] = mapped_column(String(40), nullable=False)


def build_async_engine(url: str | URL, **kwargs: Any) -> AsyncEngine:
    """Create an async SQLAlchemy engine for the instance ``qaas_app`` DB."""
    parsed = make_url(url) if isinstance(url, str) else url
    return create_async_engine(parsed, pool_pre_ping=True, **kwargs)


def build_session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    """Create an ``AsyncSession`` factory with expire-on-commit disabled."""
    return async_sessionmaker(engine, expire_on_commit=False)


def compute_audit_digest(
    *,
    audit_id: str,
    instance_id: str,
    sequence: int,
    actor: str,
    roles: Sequence[str],
    action: str,
    target_id: str,
    outcome: str,
    reason: str,
    request_digest: str,
    previous_digest: str | None,
    occurred_at: str,
) -> Sha256Digest:
    """Compute the tamper-evident hash-chain digest binding all audit fields."""
    return canonical_sha256(
        {
            "audit_id": audit_id,
            "instance_id": instance_id,
            "sequence": sequence,
            "actor": actor,
            "roles": sorted(set(roles)),
            "action": action,
            "target_id": target_id,
            "outcome": outcome,
            "reason": reason,
            "request_digest": request_digest,
            "previous_digest": previous_digest,
            "occurred_at": occurred_at,
        }
    )


def _build_audit_record(
    *,
    instance_id: str,
    sequence: int,
    actor: str,
    roles: Sequence[str],
    action: str,
    target_id: str,
    outcome: str,
    reason: str,
    request_digest: Sha256Digest,
    previous_digest: Sha256Digest | None,
    occurred_at: str,
) -> AuditRecord:
    normalized_roles = sorted(set(roles))
    audit_id = deterministic_id(
        "audit", instance_id, str(sequence), actor, action, target_id, request_digest
    )
    digest = compute_audit_digest(
        audit_id=audit_id,
        instance_id=instance_id,
        sequence=sequence,
        actor=actor,
        roles=normalized_roles,
        action=action,
        target_id=target_id,
        outcome=outcome,
        reason=reason,
        request_digest=request_digest,
        previous_digest=previous_digest,
        occurred_at=occurred_at,
    )
    return AuditRecord(
        audit_id=audit_id,
        instance_id=instance_id,
        sequence=sequence,
        actor=actor,
        roles=normalized_roles,
        action=action,
        target_id=target_id,
        outcome=outcome,  # type: ignore[arg-type]
        reason=reason,
        request_digest=request_digest,
        previous_digest=previous_digest,
        record_digest=digest,
        occurred_at=occurred_at,
    )


def _select_duplicate_submission_id(
    existing: RunRecord, requested_id: str, used_ids: Collection[str]
) -> str:
    """Preserve a non-colliding caller ID or derive the shared duplicate ID."""
    if requested_id not in used_ids:
        return requested_id
    ordinal = 2
    while True:
        candidate = deterministic_id(
            "submission",
            existing.instance_id,
            existing.intent_id,
            existing.idempotency_key,
            str(ordinal),
        )
        if candidate not in used_ids:
            return candidate
        ordinal += 1


def verify_audit_chain(records: Sequence[AuditRecord]) -> bool:
    """Verify sequence continuity, previous-digest links, and record hashes."""
    previous: Sha256Digest | None = None
    for expected_seq, record in enumerate(records, start=1):
        if record.sequence != expected_seq:
            return False
        if record.previous_digest != previous:
            return False
        expected_digest = compute_audit_digest(
            audit_id=record.audit_id,
            instance_id=record.instance_id,
            sequence=record.sequence,
            actor=record.actor,
            roles=record.roles,
            action=record.action,
            target_id=record.target_id,
            outcome=record.outcome,
            reason=record.reason,
            request_digest=record.request_digest,
            previous_digest=record.previous_digest,
            occurred_at=record.occurred_at,
        )
        if expected_digest != record.record_digest:
            return False
        previous = record.record_digest
    return True


class OrchestrationStore(Protocol):
    """Transactional persistence boundary shared by SQL and in-memory stores."""

    async def insert_run(self, run: RunRecord, submission: RunSubmissionRecord) -> None:
        """Insert a new run and its original submission atomically."""
        ...

    async def get_or_create_run(
        self, run: RunRecord, submission: RunSubmissionRecord
    ) -> tuple[RunRecord, RunSubmissionRecord, bool]:
        """Atomically insert a run or link a duplicate submission by intent key."""
        ...

    async def get_run(self, instance_id: str, run_id: str) -> RunRecord | None:
        """Load one run scoped to ``instance_id``."""
        ...

    async def get_run_by_intent(
        self, instance_id: str, intent_id: str, idempotency_key: str
    ) -> RunRecord | None:
        """Look up a run by the FR-003-02 idempotency tuple."""
        ...

    async def list_runs(
        self, instance_id: str, *, non_terminal_only: bool = False
    ) -> list[RunRecord]:
        """List runs for one engagement instance."""
        ...

    async def add_submission(self, submission: RunSubmissionRecord) -> None:
        """Link an additional submission to an existing run."""
        ...

    async def list_submissions(
        self, instance_id: str, run_id: str
    ) -> list[RunSubmissionRecord]:
        """Return all submissions linked to ``run_id`` in insertion order."""
        ...

    async def save_run(
        self,
        run: RunRecord,
        *,
        expected_version: int,
        transition: RunTransitionRecord | None = None,
    ) -> RunRecord:
        """Persist a run update with optimistic concurrency and transition."""
        ...

    async def list_transitions(
        self, instance_id: str, run_id: str
    ) -> list[RunTransitionRecord]:
        """Return the ordered immutable transition history of ``run_id``."""
        ...

    async def get_effect_by_identity(
        self,
        instance_id: str,
        identity: IdempotencyIdentity,
        kind: SideEffectKind,
    ) -> SideEffectRecord | None:
        """Find an effect by its original ``IdempotencyIdentity`` and kind."""
        ...

    async def get_effect(
        self, instance_id: str, effect_id: str
    ) -> SideEffectRecord | None:
        """Load one ledger entry by ID."""
        ...

    async def insert_effect(self, effect: SideEffectRecord) -> SideEffectRecord:
        """Insert a pending ledger entry or return the existing identical one."""
        ...

    async def update_effect(
        self,
        effect: SideEffectRecord,
        *,
        expected_state: SideEffectState | None = None,
    ) -> SideEffectRecord:
        """Update a ledger entry with an optional compare-and-swap guard."""
        ...

    async def list_effects(
        self,
        instance_id: str,
        run_id: str | None = None,
        *,
        states: Collection[SideEffectState] = (),
    ) -> list[SideEffectRecord]:
        """List ledger entries for an instance, optionally filtered by run/state."""
        ...

    async def upsert_shard(self, shard: ShardState) -> ShardState:
        """Insert or update one shard record."""
        ...

    async def get_shard(
        self, instance_id: str, run_id: str, attempt: int, shard_id: str
    ) -> ShardState | None:
        """Load one shard by attempt lineage."""
        ...

    async def list_shards(
        self, instance_id: str, run_id: str | None = None
    ) -> list[ShardState]:
        """List shards for an instance or run."""
        ...

    async def upsert_credential(self, credential: CredentialRecord) -> CredentialRecord:
        """Insert or update an ephemeral credential record."""
        ...

    async def list_credentials(
        self,
        instance_id: str,
        run_id: str | None = None,
        *,
        active_only: bool = False,
    ) -> list[CredentialRecord]:
        """List credentials, optionally restricted to unrevoked entries."""
        ...

    async def upsert_wait(self, wait: WaitRecord) -> WaitRecord:
        """Insert or update a durable wait record."""
        ...

    async def list_waits(
        self, instance_id: str, run_id: str | None = None
    ) -> list[WaitRecord]:
        """List durable waits for an instance or run."""
        ...

    async def append_audit(
        self,
        *,
        instance_id: str,
        actor: str,
        roles: Sequence[str],
        action: str,
        target_id: str,
        outcome: str,
        reason: str,
        request_digest: Sha256Digest,
        occurred_at: str,
    ) -> AuditRecord:
        """Atomically append a hash-chained audit record."""
        ...

    async def list_audits(
        self, instance_id: str, target_id: str | None = None
    ) -> list[AuditRecord]:
        """Return the ordered audit trail for an instance or target."""
        ...


def _copy_run(run: RunRecord) -> RunRecord:
    return run.model_copy(deep=True)


def _copy_effect(effect: SideEffectRecord) -> SideEffectRecord:
    return effect.model_copy(deep=True)


def _copy_shard(shard: ShardState) -> ShardState:
    return shard.model_copy(deep=True)


class InMemoryOrchestrationStore:
    """Durable in-process store with transactional locking and deep-copy isolation.

    The store outlives workflow workers, so stopping and restarting a worker
    (or the Temporal test environment) resumes from the exact persisted run,
    transition, ledger, shard, credential, wait, and audit state.
    """

    def __init__(self) -> None:
        """Initialize empty per-instance tables protected by an async lock."""
        self._lock = asyncio.Lock()
        self._runs: dict[tuple[str, str], RunRecord] = {}
        self._run_by_intent: dict[tuple[str, str, str], str] = {}
        self._submissions: dict[tuple[str, str], list[RunSubmissionRecord]] = {}
        self._transitions: dict[tuple[str, str], list[RunTransitionRecord]] = {}
        self._effects: dict[tuple[str, str], SideEffectRecord] = {}
        self._shards: dict[tuple[str, str, int, str], ShardState] = {}
        self._credentials: dict[tuple[str, str], CredentialRecord] = {}
        self._waits: dict[tuple[str, str], WaitRecord] = {}
        self._audits: dict[str, list[AuditRecord]] = {}

    async def insert_run(self, run: RunRecord, submission: RunSubmissionRecord) -> None:
        """Insert a new run and its original submission atomically."""
        async with self._lock:
            key = (run.instance_id, run.run_id)
            if key in self._runs:
                existing = self._runs[key]
                if existing.input_digest != run.input_digest:
                    msg = "run_id reused with a different input digest"
                    raise IdempotencyConflictError(msg)
                return
            self._runs[key] = _copy_run(run)
            self._run_by_intent[
                (run.instance_id, run.intent_id, run.idempotency_key)
            ] = run.run_id
            self._submissions.setdefault(key, []).append(
                submission.model_copy(deep=True)
            )
            self._transitions.setdefault(key, [])

    async def get_or_create_run(
        self, run: RunRecord, submission: RunSubmissionRecord
    ) -> tuple[RunRecord, RunSubmissionRecord, bool]:
        """Atomically insert a run or link a duplicate submission by intent key."""
        intent_key = (run.instance_id, run.intent_id, run.idempotency_key)
        key = (run.instance_id, run.run_id)
        async with self._lock:
            existing_run_id = self._run_by_intent.get(intent_key)
            if existing_run_id is not None:
                existing = self._runs[(run.instance_id, existing_run_id)]
                if existing.input_digest != run.input_digest:
                    msg = "idempotency_key reused with a different RunSpec digest"
                    raise IdempotencyConflictError(msg)
                entries = self._submissions.setdefault(
                    (run.instance_id, existing_run_id), []
                )
                dup_id = _select_duplicate_submission_id(
                    existing,
                    submission.submission_id,
                    {e.submission_id for e in entries},
                )
                dup = submission.model_copy(
                    update={
                        "submission_id": dup_id,
                        "run_id": existing_run_id,
                        "is_duplicate": True,
                    },
                    deep=True,
                )
                entries.append(dup)
                return _copy_run(existing), dup.model_copy(deep=True), False
            if key in self._runs:
                msg = "run_id already bound to a different intent or idempotency key"
                raise IdempotencyConflictError(msg)
            self._runs[key] = _copy_run(run)
            self._run_by_intent[intent_key] = run.run_id
            self._submissions.setdefault(key, []).append(
                submission.model_copy(deep=True)
            )
            self._transitions.setdefault(key, [])
            return _copy_run(run), submission.model_copy(deep=True), True

    async def get_run(self, instance_id: str, run_id: str) -> RunRecord | None:
        """Load one run scoped to ``instance_id``."""
        async with self._lock:
            run = self._runs.get((instance_id, run_id))
            return _copy_run(run) if run is not None else None

    async def get_run_by_intent(
        self, instance_id: str, intent_id: str, idempotency_key: str
    ) -> RunRecord | None:
        """Look up a run by the FR-003-02 idempotency tuple."""
        async with self._lock:
            run_id = self._run_by_intent.get((instance_id, intent_id, idempotency_key))
            if run_id is None:
                return None
            return _copy_run(self._runs[(instance_id, run_id)])

    async def list_runs(
        self, instance_id: str, *, non_terminal_only: bool = False
    ) -> list[RunRecord]:
        """List runs for one engagement instance."""
        terminal = {
            RunState.PROPOSED,
            RunState.REJECTED,
            RunState.FAILED,
            RunState.CANCELLED,
            RunState.QUARANTINED,
        }
        async with self._lock:
            return [
                _copy_run(r)
                for r in self._runs.values()
                if r.instance_id == instance_id
                and (not non_terminal_only or r.state not in terminal)
            ]

    async def add_submission(self, submission: RunSubmissionRecord) -> None:
        """Link an additional submission to an existing run."""
        key = (submission.instance_id, submission.run_id)
        async with self._lock:
            if key not in self._runs:
                msg = f"unknown run {submission.run_id}"
                raise RunNotFoundError(msg)
            entries = self._submissions.setdefault(key, [])
            if any(e.submission_id == submission.submission_id for e in entries):
                return
            entries.append(submission.model_copy(deep=True))

    async def list_submissions(
        self, instance_id: str, run_id: str
    ) -> list[RunSubmissionRecord]:
        """Return all submissions linked to ``run_id`` in insertion order."""
        key = (instance_id, run_id)
        async with self._lock:
            if key not in self._runs:
                msg = f"unknown run {run_id}"
                raise RunNotFoundError(msg)
            return [s.model_copy(deep=True) for s in self._submissions.get(key, [])]

    async def save_run(
        self,
        run: RunRecord,
        *,
        expected_version: int,
        transition: RunTransitionRecord | None = None,
    ) -> RunRecord:
        """Persist a run update with optimistic concurrency and transition."""
        key = (run.instance_id, run.run_id)
        async with self._lock:
            current = self._runs.get(key)
            if current is None:
                msg = f"unknown run {run.run_id}"
                raise RunNotFoundError(msg)
            if current.version != expected_version:
                msg = (
                    f"run {run.run_id} version conflict: "
                    f"expected {expected_version}, found {current.version}"
                )
                raise InvalidTransitionError(msg, code="concurrent_run_update")
            if transition is not None:
                history = self._transitions.setdefault(key, [])
                if transition.sequence != len(history) + 1:
                    msg = "transition sequence does not match durable history"
                    raise InvalidTransitionError(msg, code="transition_gap")
                history.append(transition.model_copy(deep=True))
            updated = run.model_copy(
                update={"version": expected_version + 1}, deep=True
            )
            self._runs[key] = updated
            return _copy_run(updated)

    async def list_transitions(
        self, instance_id: str, run_id: str
    ) -> list[RunTransitionRecord]:
        """Return the ordered immutable transition history of ``run_id``."""
        async with self._lock:
            if (instance_id, run_id) not in self._runs:
                msg = f"unknown run {run_id}"
                raise RunNotFoundError(msg)
            return [
                t.model_copy(deep=True)
                for t in self._transitions.get((instance_id, run_id), [])
            ]

    async def get_effect_by_identity(
        self,
        instance_id: str,
        identity: IdempotencyIdentity,
        kind: SideEffectKind,
    ) -> SideEffectRecord | None:
        """Find an effect by its original ``IdempotencyIdentity`` and kind."""
        async with self._lock:
            for effect in self._effects.values():
                if (
                    effect.instance_id == instance_id
                    and effect.kind == kind
                    and effect.identity == identity
                ):
                    return _copy_effect(effect)
            return None

    async def get_effect(
        self, instance_id: str, effect_id: str
    ) -> SideEffectRecord | None:
        """Load one ledger entry by ID."""
        async with self._lock:
            effect = self._effects.get((instance_id, effect_id))
            return _copy_effect(effect) if effect is not None else None

    async def insert_effect(self, effect: SideEffectRecord) -> SideEffectRecord:
        """Insert a pending ledger entry or return the existing identical one."""
        key = (effect.instance_id, effect.effect_id)
        async with self._lock:
            for existing in self._effects.values():
                if (
                    existing.instance_id == effect.instance_id
                    and existing.identity == effect.identity
                    and existing.kind == effect.kind
                ):
                    if existing.request_sha256 != effect.request_sha256:
                        msg = "idempotency_key reused with a different request digest"
                        raise IdempotencyConflictError(msg)
                    return _copy_effect(existing)
            self._effects[key] = _copy_effect(effect)
            return _copy_effect(effect)

    async def update_effect(
        self,
        effect: SideEffectRecord,
        *,
        expected_state: SideEffectState | None = None,
    ) -> SideEffectRecord:
        """Update a ledger entry with an optional compare-and-swap guard."""
        key = (effect.instance_id, effect.effect_id)
        async with self._lock:
            current = self._effects.get(key)
            if current is None:
                msg = f"unknown side effect {effect.effect_id}"
                raise RunNotFoundError(msg, code="side_effect_not_found")
            if expected_state is not None and current.state != expected_state:
                msg = (
                    f"side effect {effect.effect_id} state is {current.state}, "
                    f"expected {expected_state}"
                )
                raise InvalidTransitionError(msg, code="effect_state_conflict")
            self._effects[key] = _copy_effect(effect)
            return _copy_effect(effect)

    async def list_effects(
        self,
        instance_id: str,
        run_id: str | None = None,
        *,
        states: Collection[SideEffectState] = (),
    ) -> list[SideEffectRecord]:
        """List ledger entries for an instance, optionally filtered by run/state."""
        async with self._lock:
            return [
                _copy_effect(e)
                for e in self._effects.values()
                if e.instance_id == instance_id
                and (run_id is None or e.run_id == run_id)
                and (not states or e.state in states)
            ]

    async def upsert_shard(self, shard: ShardState) -> ShardState:
        """Insert or update one shard record."""
        key = (shard.instance_id, shard.run_id, shard.attempt, shard.shard_id)
        async with self._lock:
            self._shards[key] = _copy_shard(shard)
            return _copy_shard(shard)

    async def get_shard(
        self, instance_id: str, run_id: str, attempt: int, shard_id: str
    ) -> ShardState | None:
        """Load one shard by attempt lineage."""
        async with self._lock:
            shard = self._shards.get((instance_id, run_id, attempt, shard_id))
            return _copy_shard(shard) if shard is not None else None

    async def list_shards(
        self, instance_id: str, run_id: str | None = None
    ) -> list[ShardState]:
        """List shards for an instance or run."""
        async with self._lock:
            return [
                _copy_shard(s)
                for s in self._shards.values()
                if s.instance_id == instance_id
                and (run_id is None or s.run_id == run_id)
            ]

    async def upsert_credential(self, credential: CredentialRecord) -> CredentialRecord:
        """Insert or update an ephemeral credential record."""
        key = (credential.instance_id, credential.credential_id)
        async with self._lock:
            self._credentials[key] = credential.model_copy(deep=True)
            return credential.model_copy(deep=True)

    async def list_credentials(
        self,
        instance_id: str,
        run_id: str | None = None,
        *,
        active_only: bool = False,
    ) -> list[CredentialRecord]:
        """List credentials, optionally restricted to unrevoked entries."""
        async with self._lock:
            return [
                c.model_copy(deep=True)
                for c in self._credentials.values()
                if c.instance_id == instance_id
                and (run_id is None or c.run_id == run_id)
                and (not active_only or c.revoked_at is None)
            ]

    async def upsert_wait(self, wait: WaitRecord) -> WaitRecord:
        """Insert or update a durable wait record."""
        key = (wait.instance_id, wait.wait_id)
        async with self._lock:
            self._waits[key] = wait.model_copy(deep=True)
            return wait.model_copy(deep=True)

    async def list_waits(
        self, instance_id: str, run_id: str | None = None
    ) -> list[WaitRecord]:
        """List durable waits for an instance or run."""
        async with self._lock:
            return [
                w.model_copy(deep=True)
                for w in self._waits.values()
                if w.instance_id == instance_id
                and (run_id is None or w.run_id == run_id)
            ]

    async def append_audit(
        self,
        *,
        instance_id: str,
        actor: str,
        roles: Sequence[str],
        action: str,
        target_id: str,
        outcome: str,
        reason: str,
        request_digest: Sha256Digest,
        occurred_at: str,
    ) -> AuditRecord:
        """Atomically append a hash-chained audit record."""
        async with self._lock:
            chain = self._audits.setdefault(instance_id, [])
            sequence = len(chain) + 1
            previous = chain[-1].record_digest if chain else None
            record = _build_audit_record(
                instance_id=instance_id,
                sequence=sequence,
                actor=actor,
                roles=roles,
                action=action,
                target_id=target_id,
                outcome=outcome,
                reason=reason,
                request_digest=request_digest,
                previous_digest=previous,
                occurred_at=occurred_at,
            )
            chain.append(record)
            return record.model_copy(deep=True)

    async def list_audits(
        self, instance_id: str, target_id: str | None = None
    ) -> list[AuditRecord]:
        """Return the ordered audit trail for an instance or target."""
        async with self._lock:
            return [
                a.model_copy(deep=True)
                for a in self._audits.get(instance_id, [])
                if target_id is None or a.target_id == target_id
            ]


def _run_from_row(row: OrchestrationRunRow) -> RunRecord:
    return RunRecord(
        instance_id=row.instance_id,
        run_id=row.run_id,
        intent_id=row.intent_id,
        event_id=row.event_id,
        idempotency_key=row.idempotency_key,
        state=RunState(row.state),
        policy_version=row.policy_version,
        input_digest=row.input_digest,
        run_spec=deepcopy(row.run_spec),
        created_by=row.created_by,
        causation_id=row.causation_id,
        created_at=row.created_at,
        updated_at=row.updated_at,
        version=row.version,
        attempt=row.attempt,
        dormant=row.dormant,
        dormant_reason=row.dormant_reason,
        cancel_requested=row.cancel_requested,
        cancellation_reason=row.cancellation_reason,
        cancelled_by=row.cancelled_by,
        cancel_persisted_at=row.cancel_persisted_at,
        cancel_persisted_monotonic=row.cancel_persisted_monotonic,
        cancel_observed_monotonic=row.cancel_observed_monotonic,
        cancel_term_grace_seconds=row.cancel_term_grace_seconds,
    )


def _apply_run_to_row(run: RunRecord, row: OrchestrationRunRow) -> None:
    row.intent_id = run.intent_id
    row.event_id = run.event_id
    row.idempotency_key = run.idempotency_key
    row.state = run.state.value
    row.policy_version = run.policy_version
    row.input_digest = run.input_digest
    row.run_spec = deepcopy(run.run_spec)
    row.created_by = run.created_by
    row.causation_id = run.causation_id
    row.updated_at = run.updated_at
    row.version = run.version
    row.attempt = run.attempt
    row.dormant = run.dormant
    row.dormant_reason = run.dormant_reason
    row.cancel_requested = run.cancel_requested
    row.cancellation_reason = run.cancellation_reason
    row.cancelled_by = run.cancelled_by
    row.cancel_persisted_at = run.cancel_persisted_at
    row.cancel_persisted_monotonic = run.cancel_persisted_monotonic
    row.cancel_observed_monotonic = run.cancel_observed_monotonic
    row.cancel_term_grace_seconds = run.cancel_term_grace_seconds


def _effect_from_row(row: OrchestrationSideEffectRow) -> SideEffectRecord:
    return SideEffectRecord(
        effect_id=row.effect_id,
        instance_id=row.instance_id,
        run_id=row.run_id,
        kind=SideEffectKind(row.kind),
        owner=EffectOwner(row.owner),
        activity_name=row.activity_name,
        strategy=IdempotencyStrategy(row.strategy),
        identity=IdempotencyIdentity.model_validate(row.identity),
        request_sha256=row.request_sha256,
        state=SideEffectState(row.state),
        attempt=row.attempt,
        previous_effect_id=row.previous_effect_id,
        provider_handle=row.provider_handle,
        result=deepcopy(row.result),
        error=AdapterError.model_validate(row.error) if row.error else None,
        lease_expires_at=row.lease_expires_at,
        created_at=row.created_at,
        updated_at=row.updated_at,
        reconciled_at=row.reconciled_at,
        reconcile_attempts=row.reconcile_attempts,
        history=[SideEffectState(s) for s in row.history],
    )


def _shard_from_row(row: OrchestrationShardRow) -> ShardState:
    return ShardState(
        shard_id=row.shard_id,
        instance_id=row.instance_id,
        run_id=row.run_id,
        attempt=row.attempt,
        ordinal=row.ordinal,
        total=row.total,
        idempotency_key=row.idempotency_key,
        phase=ShardPhase(row.phase),
        sandbox_vm_id=row.sandbox_vm_id,
        command_handle=row.command_handle,
        credential_id=row.credential_id,
        evidence_refs=list(row.evidence_refs),
        classification=(
            ShardStatus(row.classification) if row.classification else None
        ),
        failure_signature=row.failure_signature,
        repair_iteration=row.repair_iteration,
        cleanup_stats=dict(row.cleanup_stats or {}),
        provisioned_at=row.provisioned_at,
        updated_at=row.updated_at,
    )


def _credential_from_row(row: OrchestrationCredentialRow) -> CredentialRecord:
    return CredentialRecord(
        credential_id=row.credential_id,
        instance_id=row.instance_id,
        run_id=row.run_id,
        shard_id=row.shard_id,
        audience=row.audience,
        secret_ref=row.secret_ref,
        issued_at=row.issued_at,
        expires_at=row.expires_at,
        revoked_at=row.revoked_at,
    )


def _wait_from_row(row: OrchestrationWaitRow) -> WaitRecord:
    return WaitRecord(
        wait_id=row.wait_id,
        instance_id=row.instance_id,
        run_id=row.run_id,
        kind=WaitKind(row.kind),
        opened_at=row.opened_at,
        deadline_at=row.deadline_at,
        on_timeout=WaitTimeoutAction(row.on_timeout),
        resume_state=RunState(row.resume_state),
        resolved_at=row.resolved_at,
        resolution=row.resolution,
        decided_by=row.decided_by,
        resources_released=row.resources_released,
    )


def _submission_row(submission: RunSubmissionRecord) -> OrchestrationSubmissionRow:
    return OrchestrationSubmissionRow(
        submission_id=submission.submission_id,
        instance_id=submission.instance_id,
        intent_id=submission.intent_id,
        idempotency_key=submission.idempotency_key,
        run_id=submission.run_id,
        submitted_by=submission.submitted_by,
        request_sha256=submission.request_sha256,
        submitted_at=submission.submitted_at,
        is_duplicate=submission.is_duplicate,
    )


def _audit_from_row(row: OrchestrationAuditRow) -> AuditRecord:
    return AuditRecord(
        audit_id=row.audit_id,
        instance_id=row.instance_id,
        sequence=row.sequence,
        actor=row.actor,
        roles=list(row.roles),
        action=row.action,
        target_id=row.target_id,
        outcome=row.outcome,  # type: ignore[arg-type]
        reason=row.reason,
        request_digest=row.request_digest,
        previous_digest=row.previous_digest,
        record_digest=row.record_digest,
        occurred_at=row.occurred_at,
    )


class SqlAlchemyOrchestrationStore:
    """PostgreSQL-backed ``OrchestrationStore`` using SQLAlchemy 2.0 async sessions."""

    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        """Initialize with an ``async_sessionmaker`` bound to ``qaas_app``."""
        self._sessions = session_factory
        self._audit_lock = asyncio.Lock()

    @asynccontextmanager
    async def transaction(self) -> Any:
        """Open an ``AsyncSession`` transaction committing on success."""
        async with self._sessions() as session, session.begin():
            yield session

    async def insert_run(self, run: RunRecord, submission: RunSubmissionRecord) -> None:
        """Insert a new run and its original submission atomically."""
        try:
            async with self.transaction() as session:
                row = OrchestrationRunRow(
                    instance_id=run.instance_id,
                    run_id=run.run_id,
                    created_at=run.created_at,
                )
                _apply_run_to_row(run, row)
                session.add(row)
                session.add(_submission_row(submission))
                await session.flush()
        except IntegrityError as exc:
            existing = await self.get_run_by_intent(
                run.instance_id, run.intent_id, run.idempotency_key
            )
            if existing is not None:
                if existing.input_digest != run.input_digest:
                    msg = "idempotency_key reused with a different RunSpec digest"
                    raise IdempotencyConflictError(msg) from exc
                return
            same_id = await self.get_run(run.instance_id, run.run_id)
            if same_id is not None:
                msg = "run_id already bound to a different intent or idempotency key"
                raise IdempotencyConflictError(msg) from exc
            raise

    async def get_or_create_run(
        self, run: RunRecord, submission: RunSubmissionRecord
    ) -> tuple[RunRecord, RunSubmissionRecord, bool]:
        """Atomically insert a run or link a duplicate submission by intent key."""
        for attempt in range(4):
            try:
                async with self.transaction() as session:
                    row = OrchestrationRunRow(
                        instance_id=run.instance_id,
                        run_id=run.run_id,
                        created_at=run.created_at,
                    )
                    _apply_run_to_row(run, row)
                    session.add(row)
                    session.add(_submission_row(submission))
                    await session.flush()
                    return run, submission, True
            except IntegrityError:
                existing = await self.get_run_by_intent(
                    run.instance_id, run.intent_id, run.idempotency_key
                )
                if existing is not None:
                    if existing.input_digest != run.input_digest:
                        msg = "idempotency_key reused with a different RunSpec digest"
                        raise IdempotencyConflictError(msg) from None
                    dup = await self._append_duplicate_submission(existing, submission)
                    return existing, dup, False
                same_id = await self.get_run(run.instance_id, run.run_id)
                if same_id is not None:
                    msg = (
                        "run_id already bound to a different intent or idempotency key"
                    )
                    raise IdempotencyConflictError(msg) from None
                await asyncio.sleep(0.005 * (attempt + 1))
        msg = "could not serialize concurrent run submission"
        raise IdempotencyConflictError(
            msg, code="concurrent_submission_retry_exhausted"
        )

    async def _append_duplicate_submission(
        self, existing: RunRecord, submission: RunSubmissionRecord
    ) -> RunSubmissionRecord:
        for attempt in range(8):
            try:
                async with self.transaction() as session:
                    ids_stmt = select(OrchestrationSubmissionRow.submission_id).where(
                        OrchestrationSubmissionRow.instance_id == existing.instance_id,
                        OrchestrationSubmissionRow.run_id == existing.run_id,
                    )
                    used_ids = set((await session.execute(ids_stmt)).scalars().all())
                    dup_id = _select_duplicate_submission_id(
                        existing, submission.submission_id, used_ids
                    )
                    dup = submission.model_copy(
                        update={
                            "submission_id": dup_id,
                            "run_id": existing.run_id,
                            "is_duplicate": True,
                        }
                    )
                    session.add(_submission_row(dup))
                    await session.flush()
                    return dup
            except IntegrityError:
                if attempt == 7:
                    raise
                await asyncio.sleep(0.003 * (attempt + 1))
        msg = "could not allocate duplicate submission ID"
        raise IdempotencyConflictError(
            msg, code="concurrent_submission_retry_exhausted"
        )

    async def get_run(self, instance_id: str, run_id: str) -> RunRecord | None:
        """Load one run scoped to ``instance_id``."""
        async with self._sessions() as session:
            row = await session.get(OrchestrationRunRow, (instance_id, run_id))
            return _run_from_row(row) if row is not None else None

    async def get_run_by_intent(
        self, instance_id: str, intent_id: str, idempotency_key: str
    ) -> RunRecord | None:
        """Look up a run by the FR-003-02 idempotency tuple."""
        stmt = select(OrchestrationRunRow).where(
            OrchestrationRunRow.instance_id == instance_id,
            OrchestrationRunRow.intent_id == intent_id,
            OrchestrationRunRow.idempotency_key == idempotency_key,
        )
        async with self._sessions() as session:
            row = (await session.execute(stmt)).scalar_one_or_none()
            return _run_from_row(row) if row is not None else None

    async def list_runs(
        self, instance_id: str, *, non_terminal_only: bool = False
    ) -> list[RunRecord]:
        """List runs for one engagement instance."""
        stmt = select(OrchestrationRunRow).where(
            OrchestrationRunRow.instance_id == instance_id
        )
        if non_terminal_only:
            stmt = stmt.where(
                OrchestrationRunRow.state.not_in(
                    [
                        RunState.PROPOSED.value,
                        RunState.REJECTED.value,
                        RunState.FAILED.value,
                        RunState.CANCELLED.value,
                        RunState.QUARANTINED.value,
                    ]
                )
            )
        async with self._sessions() as session:
            rows = (await session.execute(stmt)).scalars().all()
            return [_run_from_row(r) for r in rows]

    async def add_submission(self, submission: RunSubmissionRecord) -> None:
        """Link an additional submission to an existing run."""
        try:
            async with self.transaction() as session:
                run = await session.get(
                    OrchestrationRunRow, (submission.instance_id, submission.run_id)
                )
                if run is None:
                    msg = f"unknown run {submission.run_id}"
                    raise RunNotFoundError(msg)
                session.add(_submission_row(submission))
                await session.flush()
        except IntegrityError:
            existing = await self.list_submissions(
                submission.instance_id, submission.run_id
            )
            if any(s.submission_id == submission.submission_id for s in existing):
                return
            raise

    async def list_submissions(
        self, instance_id: str, run_id: str
    ) -> list[RunSubmissionRecord]:
        """Return all submissions linked to ``run_id`` in deterministic order."""
        stmt = (
            select(OrchestrationSubmissionRow)
            .where(
                OrchestrationSubmissionRow.instance_id == instance_id,
                OrchestrationSubmissionRow.run_id == run_id,
            )
            .order_by(
                OrchestrationSubmissionRow.submitted_at,
                OrchestrationSubmissionRow.submission_id,
            )
        )
        async with self._sessions() as session:
            rows = (await session.execute(stmt)).scalars().all()
            return [
                RunSubmissionRecord(
                    submission_id=r.submission_id,
                    instance_id=r.instance_id,
                    intent_id=r.intent_id,
                    idempotency_key=r.idempotency_key,
                    run_id=r.run_id,
                    submitted_by=r.submitted_by,
                    request_sha256=r.request_sha256,
                    submitted_at=r.submitted_at,
                    is_duplicate=r.is_duplicate,
                )
                for r in rows
            ]

    async def save_run(
        self,
        run: RunRecord,
        *,
        expected_version: int,
        transition: RunTransitionRecord | None = None,
    ) -> RunRecord:
        """Persist a run update with optimistic concurrency and transition."""
        async with self.transaction() as session:
            row = await session.get(
                OrchestrationRunRow,
                (run.instance_id, run.run_id),
                with_for_update=True,
            )
            if row is None:
                msg = f"unknown run {run.run_id}"
                raise RunNotFoundError(msg)
            if row.version != expected_version:
                msg = f"run {run.run_id} concurrent version conflict"
                raise InvalidTransitionError(msg, code="concurrent_run_update")
            if transition is not None:
                session.add(
                    OrchestrationTransitionRow(
                        instance_id=transition.instance_id,
                        run_id=transition.run_id,
                        sequence=transition.sequence,
                        transition_id=transition.transition_id,
                        from_state=transition.from_state.value,
                        to_state=transition.to_state.value,
                        guard=transition.guard,
                        actor=transition.actor,
                        causation_id=transition.causation_id,
                        policy_version=transition.policy_version,
                        input_digest=transition.input_digest,
                        occurred_at=transition.occurred_at,
                    )
                )
            updated = run.model_copy(update={"version": expected_version + 1})
            _apply_run_to_row(updated, row)
            return updated

    async def list_transitions(
        self, instance_id: str, run_id: str
    ) -> list[RunTransitionRecord]:
        """Return the ordered immutable transition history of ``run_id``."""
        stmt = (
            select(OrchestrationTransitionRow)
            .where(
                OrchestrationTransitionRow.instance_id == instance_id,
                OrchestrationTransitionRow.run_id == run_id,
            )
            .order_by(OrchestrationTransitionRow.sequence)
        )
        async with self._sessions() as session:
            rows = (await session.execute(stmt)).scalars().all()
            return [
                RunTransitionRecord(
                    transition_id=r.transition_id,
                    instance_id=r.instance_id,
                    run_id=r.run_id,
                    sequence=r.sequence,
                    from_state=RunState(r.from_state),
                    to_state=RunState(r.to_state),
                    guard=r.guard,
                    actor=r.actor,
                    causation_id=r.causation_id,
                    policy_version=r.policy_version,
                    input_digest=r.input_digest,
                    occurred_at=r.occurred_at,
                )
                for r in rows
            ]

    async def get_effect_by_identity(
        self,
        instance_id: str,
        identity: IdempotencyIdentity,
        kind: SideEffectKind,
    ) -> SideEffectRecord | None:
        """Find an effect by its original ``IdempotencyIdentity`` and kind."""
        stmt = select(OrchestrationSideEffectRow).where(
            OrchestrationSideEffectRow.instance_id == instance_id,
            OrchestrationSideEffectRow.run_id == identity.run_id,
            OrchestrationSideEffectRow.attempt == identity.attempt,
            OrchestrationSideEffectRow.shard_key == (identity.shard_id or ""),
            OrchestrationSideEffectRow.kind == kind.value,
            OrchestrationSideEffectRow.idempotency_key == identity.idempotency_key,
        )
        async with self._sessions() as session:
            row = (await session.execute(stmt)).scalar_one_or_none()
            return _effect_from_row(row) if row is not None else None

    async def get_effect(
        self, instance_id: str, effect_id: str
    ) -> SideEffectRecord | None:
        """Load one ledger entry by ID."""
        async with self._sessions() as session:
            row = await session.get(
                OrchestrationSideEffectRow, (instance_id, effect_id)
            )
            return _effect_from_row(row) if row is not None else None

    async def insert_effect(self, effect: SideEffectRecord) -> SideEffectRecord:
        """Insert a pending ledger entry or return the existing identical one."""
        row = OrchestrationSideEffectRow(
            instance_id=effect.instance_id,
            effect_id=effect.effect_id,
            run_id=effect.run_id,
            kind=effect.kind.value,
            owner=effect.owner.value,
            activity_name=effect.activity_name,
            strategy=effect.strategy.value,
            attempt=effect.attempt,
            shard_key=effect.identity.shard_id or "",
            idempotency_key=effect.identity.idempotency_key,
            identity=effect.identity.model_dump(mode="json"),
            request_sha256=effect.request_sha256,
            state=effect.state.value,
            previous_effect_id=effect.previous_effect_id,
            provider_handle=effect.provider_handle,
            result=deepcopy(effect.result),
            error=(effect.error.model_dump(mode="json") if effect.error else None),
            lease_expires_at=effect.lease_expires_at,
            created_at=effect.created_at,
            updated_at=effect.updated_at,
            reconciled_at=effect.reconciled_at,
            reconcile_attempts=effect.reconcile_attempts,
            history=[s.value for s in effect.history],
        )
        async with self._sessions() as session:
            session.add(row)
            try:
                await session.commit()
            except IntegrityError as exc:
                await session.rollback()
                existing = await self.get_effect_by_identity(
                    effect.instance_id, effect.identity, effect.kind
                )
                if existing is None:
                    raise IdempotencyConflictError(
                        "duplicate side-effect insert"
                    ) from exc
                if existing.request_sha256 != effect.request_sha256:
                    msg = "idempotency_key reused with a different request digest"
                    raise IdempotencyConflictError(msg) from exc
                return existing
            return effect

    async def update_effect(
        self,
        effect: SideEffectRecord,
        *,
        expected_state: SideEffectState | None = None,
    ) -> SideEffectRecord:
        """Update a ledger entry with an optional compare-and-swap guard."""
        async with self.transaction() as session:
            row = await session.get(
                OrchestrationSideEffectRow,
                (effect.instance_id, effect.effect_id),
                with_for_update=True,
            )
            if row is None:
                msg = f"unknown side effect {effect.effect_id}"
                raise RunNotFoundError(msg, code="side_effect_not_found")
            if expected_state is not None and row.state != expected_state.value:
                msg = f"side effect state {row.state} != {expected_state.value}"
                raise InvalidTransitionError(msg, code="effect_state_conflict")
            row.state = effect.state.value
            row.provider_handle = effect.provider_handle
            row.result = deepcopy(effect.result)
            row.error = effect.error.model_dump(mode="json") if effect.error else None
            row.lease_expires_at = effect.lease_expires_at
            row.updated_at = effect.updated_at
            row.reconciled_at = effect.reconciled_at
            row.reconcile_attempts = effect.reconcile_attempts
            row.history = [s.value for s in effect.history]
            return effect

    async def list_effects(
        self,
        instance_id: str,
        run_id: str | None = None,
        *,
        states: Collection[SideEffectState] = (),
    ) -> list[SideEffectRecord]:
        """List ledger entries for an instance, optionally filtered by run/state."""
        stmt = select(OrchestrationSideEffectRow).where(
            OrchestrationSideEffectRow.instance_id == instance_id
        )
        if run_id is not None:
            stmt = stmt.where(OrchestrationSideEffectRow.run_id == run_id)
        if states:
            stmt = stmt.where(
                OrchestrationSideEffectRow.state.in_([s.value for s in states])
            )
        async with self._sessions() as session:
            rows = (await session.execute(stmt)).scalars().all()
            return [_effect_from_row(r) for r in rows]

    async def upsert_shard(self, shard: ShardState) -> ShardState:
        """Insert or update one shard record."""
        async with self.transaction() as session:
            row = await session.get(
                OrchestrationShardRow,
                (shard.instance_id, shard.run_id, shard.attempt, shard.shard_id),
            )
            if row is None:
                row = OrchestrationShardRow(
                    instance_id=shard.instance_id,
                    run_id=shard.run_id,
                    attempt=shard.attempt,
                    shard_id=shard.shard_id,
                    ordinal=shard.ordinal,
                    total=shard.total,
                    idempotency_key=shard.idempotency_key,
                    phase=shard.phase.value,
                    updated_at=shard.updated_at,
                )
                session.add(row)
            row.phase = shard.phase.value
            row.sandbox_vm_id = shard.sandbox_vm_id
            row.command_handle = shard.command_handle
            row.credential_id = shard.credential_id
            row.evidence_refs = list(shard.evidence_refs)
            row.classification = (
                shard.classification.value if shard.classification else None
            )
            row.failure_signature = shard.failure_signature
            row.repair_iteration = shard.repair_iteration
            row.cleanup_stats = dict(shard.cleanup_stats)
            row.provisioned_at = shard.provisioned_at
            row.updated_at = shard.updated_at
            return shard

    async def get_shard(
        self, instance_id: str, run_id: str, attempt: int, shard_id: str
    ) -> ShardState | None:
        """Load one shard by attempt lineage."""
        async with self._sessions() as session:
            row = await session.get(
                OrchestrationShardRow, (instance_id, run_id, attempt, shard_id)
            )
            return _shard_from_row(row) if row is not None else None

    async def list_shards(
        self, instance_id: str, run_id: str | None = None
    ) -> list[ShardState]:
        """List shards for an instance or run."""
        stmt = select(OrchestrationShardRow).where(
            OrchestrationShardRow.instance_id == instance_id
        )
        if run_id is not None:
            stmt = stmt.where(OrchestrationShardRow.run_id == run_id)
        async with self._sessions() as session:
            rows = (await session.execute(stmt)).scalars().all()
            return [_shard_from_row(r) for r in rows]

    async def upsert_credential(self, credential: CredentialRecord) -> CredentialRecord:
        """Insert or update an ephemeral credential record."""
        async with self.transaction() as session:
            row = await session.get(
                OrchestrationCredentialRow,
                (credential.credential_id, credential.instance_id),
            )
            if row is None:
                session.add(
                    OrchestrationCredentialRow(
                        credential_id=credential.credential_id,
                        instance_id=credential.instance_id,
                        run_id=credential.run_id,
                        shard_id=credential.shard_id,
                        audience=credential.audience,
                        secret_ref=credential.secret_ref,
                        issued_at=credential.issued_at,
                        expires_at=credential.expires_at,
                        revoked_at=credential.revoked_at,
                    )
                )
            else:
                row.revoked_at = credential.revoked_at
            return credential

    async def list_credentials(
        self,
        instance_id: str,
        run_id: str | None = None,
        *,
        active_only: bool = False,
    ) -> list[CredentialRecord]:
        """List credentials, optionally restricted to unrevoked entries."""
        stmt = select(OrchestrationCredentialRow).where(
            OrchestrationCredentialRow.instance_id == instance_id
        )
        if run_id is not None:
            stmt = stmt.where(OrchestrationCredentialRow.run_id == run_id)
        if active_only:
            stmt = stmt.where(OrchestrationCredentialRow.revoked_at.is_(None))
        async with self._sessions() as session:
            rows = (await session.execute(stmt)).scalars().all()
            return [_credential_from_row(r) for r in rows]

    async def upsert_wait(self, wait: WaitRecord) -> WaitRecord:
        """Insert or update a durable wait record."""
        async with self.transaction() as session:
            row = await session.get(OrchestrationWaitRow, wait.wait_id)
            if row is None:
                session.add(
                    OrchestrationWaitRow(
                        wait_id=wait.wait_id,
                        instance_id=wait.instance_id,
                        run_id=wait.run_id,
                        kind=wait.kind.value,
                        opened_at=wait.opened_at,
                        deadline_at=wait.deadline_at,
                        on_timeout=wait.on_timeout.value,
                        resume_state=wait.resume_state.value,
                        resolved_at=wait.resolved_at,
                        resolution=wait.resolution,
                        decided_by=wait.decided_by,
                        resources_released=wait.resources_released,
                    )
                )
            else:
                row.resolved_at = wait.resolved_at
                row.resolution = wait.resolution
                row.decided_by = wait.decided_by
                row.resources_released = wait.resources_released
            return wait

    async def list_waits(
        self, instance_id: str, run_id: str | None = None
    ) -> list[WaitRecord]:
        """List durable waits for an instance or run."""
        stmt = select(OrchestrationWaitRow).where(
            OrchestrationWaitRow.instance_id == instance_id
        )
        if run_id is not None:
            stmt = stmt.where(OrchestrationWaitRow.run_id == run_id)
        async with self._sessions() as session:
            rows = (await session.execute(stmt)).scalars().all()
            return [_wait_from_row(r) for r in rows]

    async def append_audit(
        self,
        *,
        instance_id: str,
        actor: str,
        roles: Sequence[str],
        action: str,
        target_id: str,
        outcome: str,
        reason: str,
        request_digest: Sha256Digest,
        occurred_at: str,
    ) -> AuditRecord:
        """Atomically append a hash-chained audit record.

        Serializes per-instance sequence allocation with a PostgreSQL advisory
        transaction lock (or in-process lock + bounded retry on SQLite/others)
        so concurrent appends never leak ``IntegrityError``.
        """
        async with self._audit_lock:
            for attempt in range(8):
                try:
                    async with self.transaction() as session:
                        bind = session.get_bind()
                        if bind.dialect.name == "postgresql":
                            await session.execute(
                                text("SELECT pg_advisory_xact_lock(hashtext(:iid))"),
                                {"iid": instance_id},
                            )
                        max_stmt = select(
                            func.max(OrchestrationAuditRow.sequence)
                        ).where(OrchestrationAuditRow.instance_id == instance_id)
                        max_seq = (await session.execute(max_stmt)).scalar_one()
                        sequence = int(max_seq or 0) + 1
                        last_stmt = (
                            select(OrchestrationAuditRow.record_digest)
                            .where(
                                OrchestrationAuditRow.instance_id == instance_id,
                                OrchestrationAuditRow.sequence == sequence - 1,
                            )
                            .limit(1)
                        )
                        previous = (
                            await session.execute(last_stmt)
                        ).scalar_one_or_none()
                        record = _build_audit_record(
                            instance_id=instance_id,
                            sequence=sequence,
                            actor=actor,
                            roles=roles,
                            action=action,
                            target_id=target_id,
                            outcome=outcome,
                            reason=reason,
                            request_digest=request_digest,
                            previous_digest=previous,
                            occurred_at=occurred_at,
                        )
                        session.add(
                            OrchestrationAuditRow(
                                instance_id=record.instance_id,
                                sequence=record.sequence,
                                audit_id=record.audit_id,
                                actor=record.actor,
                                roles=record.roles,
                                action=record.action,
                                target_id=record.target_id,
                                outcome=record.outcome,
                                reason=record.reason,
                                request_digest=record.request_digest,
                                previous_digest=record.previous_digest,
                                record_digest=record.record_digest,
                                occurred_at=record.occurred_at,
                            )
                        )
                        await session.flush()
                        return record
                except IntegrityError:
                    if attempt == 7:
                        raise
                    await asyncio.sleep(0.005 * (attempt + 1))
        msg = "unreachable audit append state"
        raise InvalidTransitionError(msg, code="audit_append_failed")

    async def list_audits(
        self, instance_id: str, target_id: str | None = None
    ) -> list[AuditRecord]:
        """Return the ordered audit trail for an instance or target."""
        stmt = (
            select(OrchestrationAuditRow)
            .where(OrchestrationAuditRow.instance_id == instance_id)
            .order_by(OrchestrationAuditRow.sequence)
        )
        if target_id is not None:
            stmt = stmt.where(OrchestrationAuditRow.target_id == target_id)
        async with self._sessions() as session:
            rows = (await session.execute(stmt)).scalars().all()
            return [_audit_from_row(r) for r in rows]


async def assert_instance_owned(
    store: OrchestrationStore, instance_id: str, run_id: str
) -> RunRecord:
    """Load a run scoped to ``instance_id`` without leaking foreign runs."""
    run = await store.get_run(instance_id, run_id)
    if run is None:
        msg = f"run {run_id} not found in instance {instance_id}"
        raise RunNotFoundError(msg)
    return run


__all__ = [
    "Base",
    "InMemoryOrchestrationStore",
    "OrchestrationAuditRow",
    "OrchestrationCredentialRow",
    "OrchestrationRunRow",
    "OrchestrationShardRow",
    "OrchestrationSideEffectRow",
    "OrchestrationStore",
    "OrchestrationSubmissionRow",
    "OrchestrationTransitionRow",
    "OrchestrationWaitRow",
    "SqlAlchemyOrchestrationStore",
    "assert_instance_owned",
    "build_async_engine",
    "build_session_factory",
    "compute_audit_digest",
    "verify_audit_chain",
]
