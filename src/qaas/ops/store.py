"""Instance-local ops projection store and read-only upstream projections.

The dedicated Alembic ``0006_operations`` revision is intentionally deferred to
a small follow-up PR after PRD-007's ``0005_knowledge`` merges (see ADR-012).
Until then, ``OpsBase.metadata`` uses only portable SQLAlchemy types so
``SqlAlchemyOpsStore.create_schema()`` can provision the ``ops_*`` tables on
instance-local PostgreSQL or FK-enabled SQLite without touching
``src/qaas/deployment/migrations/**``. Upstream ``orchestration_*``,
``evidence_*``, and ``events_*`` tables are read strictly read-only.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from copy import deepcopy
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol, cast, runtime_checkable

from sqlalchemy import (
    JSON,
    Float,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
    select,
    text,
    update,
)
from sqlalchemy.engine import URL, CursorResult, make_url
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.pool import StaticPool

from qaas.contracts.canonical import canonical_sha256
from qaas.contracts.common import Sha256Digest
from qaas.events.db import attach_events_dbapi, events_sidecar_target
from qaas.events.models import (
    EventDeadLetterRow,
    EventEnvelopeRow,
    EventOutboxRow,
    EventPollCheckpointRow,
    EventSourceStateRow,
)
from qaas.evidence.models import (
    EVIDENCE_SCHEMA,
    EvidenceArtifactRow,
    EvidenceBundleRow,
    EvidenceProposalRefRow,
    EvidenceUploadRow,
)
from qaas.orchestration.db import (
    SqlAlchemyOrchestrationStore,
    compute_audit_digest,
)
from qaas.orchestration.models import (
    AuditRecord,
    CredentialRecord,
    RunRecord,
    RunSubmissionRecord,
    RunTransitionRecord,
    ShardState,
    SideEffectRecord,
    WaitRecord,
    deterministic_id,
)

from .correlation import CorrelationContext, TelemetryGapRecord
from .records import (
    CapacityLease,
    CostRecord,
    InstanceControls,
    InvoiceRecord,
    ModelCallRecord,
    OperationalAlert,
    OutcomeClaim,
    QeWorkItem,
    ReviewDecisionRecord,
    RunbookExecution,
    TelemetryEnvelope,
    WarmPoolEntry,
)

OPS_SCHEMA_REVISION = "0006_operations_deferred"


def build_ops_async_engine(url: str | URL, **kwargs: Any) -> AsyncEngine:
    """Create an async engine with ``evidence`` and ``events`` visible on SQLite.

    PostgreSQL uses native schemas on ``qaas_app``. File-backed SQLite attaches
    the ``<resolved_main_db>.evidence`` and ``<resolved_main_db>.events``
    sidecars created by ``run_db_migrations`` and enforces
    ``PRAGMA foreign_keys=ON`` on every connection.
    """
    from sqlalchemy import event

    parsed = make_url(url) if isinstance(url, str) else url
    if parsed.drivername in ("sqlite", "sqlite+pysqlite"):
        parsed = parsed.set(drivername="sqlite+aiosqlite")
    elif parsed.drivername in ("postgres", "postgresql", "postgresql+psycopg2"):
        parsed = parsed.set(drivername="postgresql+asyncpg")
    engine_kwargs = dict(kwargs)
    evidence_target: str | None = None
    events_target: str | None = None
    if parsed.drivername.startswith("sqlite"):
        engine_kwargs.setdefault("pool_size", 2)
        engine_kwargs.setdefault("max_overflow", 0)
        engine_kwargs.setdefault(
            "connect_args", {"check_same_thread": False, "timeout": 15}
        )
        database = parsed.database
        if not database or database == ":memory:" or database.startswith("file:"):
            evidence_target = ":memory:"
            events_target = ":memory:"
            engine_kwargs.pop("pool_size", None)
            engine_kwargs.pop("max_overflow", None)
            engine_kwargs.setdefault("poolclass", StaticPool)
        else:
            base = str(Path(database).expanduser().resolve())
            evidence_target = base + ".evidence"
            events_target = events_sidecar_target(parsed)
    engine = create_async_engine(parsed, pool_pre_ping=True, **engine_kwargs)
    if evidence_target is not None:

        @event.listens_for(engine.sync_engine, "connect")
        def _on_connect(dbapi_conn: Any, _record: Any) -> None:
            cursor = dbapi_conn.cursor()
            try:
                cursor.execute("PRAGMA database_list")
                attached = {row[1] for row in cursor.fetchall()}
                if EVIDENCE_SCHEMA not in attached:
                    escaped = evidence_target.replace("'", "''")
                    cursor.execute(f"ATTACH DATABASE '{escaped}' AS {EVIDENCE_SCHEMA}")
            finally:
                cursor.close()
            if events_target is not None:
                attach_events_dbapi(dbapi_conn, events_target)

    return engine


class OpsBase(DeclarativeBase):
    """Declarative base for portable instance-local ``ops_*`` tables."""


class OpsIdentityLinkRow(OpsBase):
    """Persisted correlation identities for one run attempt."""

    __tablename__ = "ops_identity_links"
    __table_args__ = (
        Index("ix_ops_identity_links_event", "instance_id", "event_id"),
        Index("ix_ops_identity_links_proposal", "instance_id", "proposal_id"),
    )

    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    run_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    attempt: Mapped[int] = mapped_column(Integer, primary_key=True)
    event_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    intent_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    proposal_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    acceptance_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    evidence_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    context: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    updated_at: Mapped[str] = mapped_column(String(40), nullable=False)


class OpsModelCallRow(OpsBase):
    """Durable model-call or disabled-route usage record."""

    __tablename__ = "ops_model_calls"
    __table_args__ = (Index("ix_ops_model_calls_run", "instance_id", "run_id"),)

    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    call_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    run_id: Mapped[str] = mapped_column(String(64), nullable=False)
    attempt: Mapped[int] = mapped_column(Integer, nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    occurred_at: Mapped[str] = mapped_column(String(40), nullable=False)


class OpsTelemetryGapRow(OpsBase):
    """Explicit telemetry-gap record for incomplete terminal/model identities."""

    __tablename__ = "ops_telemetry_gaps"
    __table_args__ = (Index("ix_ops_telemetry_gaps_run", "instance_id", "run_id"),)

    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    gap_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    run_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    subject_kind: Mapped[str] = mapped_column(String(32), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    detected_at: Mapped[str] = mapped_column(String(40), nullable=False)


class OpsTelemetryOutboxRow(OpsBase):
    """Durable telemetry outbox surviving telemetry backend outages."""

    __tablename__ = "ops_telemetry_outbox"

    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    sequence: Mapped[int] = mapped_column(Integer, primary_key=True)
    signal_kind: Mapped[str] = mapped_column(String(16), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    recorded_at: Mapped[str] = mapped_column(String(40), nullable=False)


class OpsTelemetryStateRow(OpsBase):
    """Per-instance monotonic outbox sequence and unreported drop counter."""

    __tablename__ = "ops_telemetry_state"

    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    updated_at: Mapped[str] = mapped_column(String(40), nullable=False)


class OpsAlertRow(OpsBase):
    """Actionable operational/security alert."""

    __tablename__ = "ops_alerts"
    __table_args__ = (
        UniqueConstraint(
            "instance_id", "condition", "dedupe_key", name="uq_ops_alerts_dedupe"
        ),
        Index("ix_ops_alerts_status", "instance_id", "status"),
    )

    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    alert_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    condition: Mapped[str] = mapped_column(String(64), nullable=False)
    dedupe_key: Mapped[str] = mapped_column(String(256), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    runbook_id: Mapped[str] = mapped_column(String(128), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    opened_at: Mapped[str] = mapped_column(String(40), nullable=False)
    updated_at: Mapped[str] = mapped_column(String(40), nullable=False)


class OpsQeWorkItemRow(OpsBase):
    """Ordinary QE work item (never an operational page)."""

    __tablename__ = "ops_qe_work_items"
    __table_args__ = (Index("ix_ops_qe_work_items_run", "instance_id", "run_id"),)

    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    work_item_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    kind: Mapped[str] = mapped_column(String(48), nullable=False)
    run_id: Mapped[str] = mapped_column(String(64), nullable=False)
    proposal_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    created_at: Mapped[str] = mapped_column(String(40), nullable=False)


class OpsReviewDecisionRow(OpsBase):
    """Independent proposal review decision and latency."""

    __tablename__ = "ops_review_decisions"
    __table_args__ = (
        Index("ix_ops_review_decisions_proposal", "instance_id", "proposal_id"),
    )

    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    decision_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    proposal_id: Mapped[str] = mapped_column(String(64), nullable=False)
    run_id: Mapped[str] = mapped_column(String(64), nullable=False)
    reviewer_kind: Mapped[str] = mapped_column(String(16), nullable=False)
    decision: Mapped[str] = mapped_column(String(32), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    decided_at: Mapped[str] = mapped_column(String(40), nullable=False)


class OpsRunbookExecutionRow(OpsBase):
    """Audited runbook execution."""

    __tablename__ = "ops_runbook_executions"
    __table_args__ = (
        Index("ix_ops_runbook_executions_incident", "instance_id", "incident_id"),
    )

    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    execution_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    runbook_id: Mapped[str] = mapped_column(String(64), nullable=False)
    incident_id: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    started_at: Mapped[str] = mapped_column(String(40), nullable=False)


class OpsCapacityLeaseRow(OpsBase):
    """Durable per-instance, per-source, per-class capacity lease."""

    __tablename__ = "ops_capacity_leases"
    __table_args__ = (
        UniqueConstraint(
            "instance_id",
            "run_id",
            "attempt",
            "shard_id",
            name="uq_ops_capacity_leases_shard",
        ),
        Index("ix_ops_capacity_leases_state", "instance_id", "state"),
    )

    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    lease_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    source_id: Mapped[str] = mapped_column(String(128), nullable=False)
    capacity_class: Mapped[str] = mapped_column(String(32), nullable=False)
    run_id: Mapped[str] = mapped_column(String(64), nullable=False)
    attempt: Mapped[int] = mapped_column(Integer, nullable=False)
    shard_id: Mapped[str] = mapped_column(String(128), nullable=False)
    state: Mapped[str] = mapped_column(String(32), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    acquired_at: Mapped[str] = mapped_column(String(40), nullable=False)
    expires_at: Mapped[str] = mapped_column(String(40), nullable=False)


class OpsWarmPoolRow(OpsBase):
    """Warm-pool entry and reset provenance."""

    __tablename__ = "ops_warm_pool_entries"
    __table_args__ = (Index("ix_ops_warm_pool_state", "instance_id", "state"),)

    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    entry_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    capacity_class: Mapped[str] = mapped_column(String(32), nullable=False)
    state: Mapped[str] = mapped_column(String(32), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)


class OpsCostRecordRow(OpsBase):
    """Attributed engagement cost row."""

    __tablename__ = "ops_cost_records"
    __table_args__ = (
        Index("ix_ops_cost_records_task", "instance_id", "task_type", "category"),
        Index("ix_ops_cost_records_run", "instance_id", "run_id"),
    )

    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    cost_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    category: Mapped[str] = mapped_column(String(32), nullable=False)
    task_type: Mapped[str] = mapped_column(String(64), nullable=False)
    run_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    proposal_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    invoice_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    amount_usd: Mapped[float] = mapped_column(Float, nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    occurred_at: Mapped[str] = mapped_column(String(40), nullable=False)


class OpsInvoiceRow(OpsBase):
    """Provider or review invoice."""

    __tablename__ = "ops_invoices"

    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    invoice_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    category: Mapped[str] = mapped_column(String(32), nullable=False)
    amount_usd: Mapped[float] = mapped_column(Float, nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    period_start: Mapped[str] = mapped_column(String(40), nullable=False)
    period_end: Mapped[str] = mapped_column(String(40), nullable=False)


class OpsOutcomeClaimRow(OpsBase):
    """Labeled outcome claim with baseline and client assumptions."""

    __tablename__ = "ops_outcome_claims"
    __table_args__ = (Index("ix_ops_outcome_claims_label", "instance_id", "label"),)

    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    claim_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    label: Mapped[str] = mapped_column(String(32), nullable=False)
    metric: Mapped[str] = mapped_column(String(128), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    created_at: Mapped[str] = mapped_column(String(40), nullable=False)


class OpsInstanceControlRow(OpsBase):
    """Durable per-instance operational kill switches and lifecycle state."""

    __tablename__ = "ops_instance_controls"

    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    updated_at: Mapped[str] = mapped_column(String(40), nullable=False)


class OpsAuditRow(OpsBase):
    """Append-only hash-chained operational audit trail."""

    __tablename__ = "ops_audit"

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


@dataclass(frozen=True)
class ProjectionSnapshot:
    """Read-only snapshot of upstream PRD-003/005/006 instance tables."""

    runs: list[RunRecord] = field(default_factory=list)
    submissions: list[RunSubmissionRecord] = field(default_factory=list)
    transitions: list[RunTransitionRecord] = field(default_factory=list)
    effects: list[SideEffectRecord] = field(default_factory=list)
    shards: list[ShardState] = field(default_factory=list)
    credentials: list[CredentialRecord] = field(default_factory=list)
    waits: list[WaitRecord] = field(default_factory=list)
    bundles: list[dict[str, Any]] = field(default_factory=list)
    artifacts: list[dict[str, Any]] = field(default_factory=list)
    proposal_refs: list[dict[str, Any]] = field(default_factory=list)
    uploads: list[dict[str, Any]] = field(default_factory=list)
    events: list[dict[str, Any]] = field(default_factory=list)
    outbox: list[dict[str, Any]] = field(default_factory=list)
    dead_letters: list[dict[str, Any]] = field(default_factory=list)
    checkpoints: list[dict[str, Any]] = field(default_factory=list)
    source_states: list[dict[str, Any]] = field(default_factory=list)


@runtime_checkable
class OpsProjectionSource(Protocol):
    """Read-only source of upstream orchestration, evidence, and event rows."""

    async def load_projection(self, instance_id: str) -> ProjectionSnapshot:
        """Load upstream rows scoped strictly to ``instance_id``."""
        ...


class OpsStore(Protocol):
    """Persistence boundary for PRD-012 operations and economics projections."""

    async def create_schema(self) -> None:
        """Create ``ops_*`` tables when using a self-managed SQL engine."""
        ...

    async def save_identity_link(
        self, context: CorrelationContext, *, updated_at: str
    ) -> None:
        """Upsert the correlation context for one run attempt."""
        ...

    async def get_identity_link(
        self, instance_id: str, run_id: str, attempt: int | None = None
    ) -> CorrelationContext | None:
        """Load the correlation context for a run (latest attempt by default)."""
        ...

    async def list_identity_links(self, instance_id: str) -> list[CorrelationContext]:
        """List all correlation contexts for an instance."""
        ...

    async def save_model_call(self, record: ModelCallRecord) -> None:
        """Persist a model-call or disabled-route record idempotently."""
        ...

    async def list_model_calls(self, instance_id: str) -> list[ModelCallRecord]:
        """List model-call records for an instance."""
        ...

    async def save_telemetry_gap(self, gap: TelemetryGapRecord) -> None:
        """Persist an explicit telemetry-gap record idempotently."""
        ...

    async def list_telemetry_gaps(self, instance_id: str) -> list[TelemetryGapRecord]:
        """List telemetry-gap records for an instance."""
        ...

    async def enqueue_telemetry(
        self, envelopes: Sequence[TelemetryEnvelope], *, max_pending: int
    ) -> tuple[int, int]:
        """Atomically assign sequences, append to the bounded outbox, count drops."""
        ...

    async def list_telemetry_outbox(
        self, instance_id: str, *, limit: int = 500
    ) -> list[TelemetryEnvelope]:
        """List buffered telemetry envelopes in sequence order."""
        ...

    async def delete_telemetry_outbox(
        self, instance_id: str, sequences: Sequence[int]
    ) -> None:
        """Remove exported telemetry envelopes from the outbox."""
        ...

    async def drain_telemetry_dropped(self, instance_id: str) -> int:
        """Return and reset the unreported evicted-envelope count."""
        ...

    async def save_alert(self, alert: OperationalAlert) -> OperationalAlert:
        """Insert or update an alert keyed by ``(instance, condition, dedupe)``."""
        ...

    async def get_alert_by_dedupe(
        self, instance_id: str, condition: str, dedupe_key: str
    ) -> OperationalAlert | None:
        """Find an alert by its dedupe tuple."""
        ...

    async def list_alerts(
        self, instance_id: str, *, status: str | None = None
    ) -> list[OperationalAlert]:
        """List alerts for an instance, optionally filtered by status."""
        ...

    async def save_work_item(self, item: QeWorkItem) -> QeWorkItem:
        """Insert or return an existing QE work item."""
        ...

    async def list_work_items(self, instance_id: str) -> list[QeWorkItem]:
        """List ordinary QE work items for an instance."""
        ...

    async def save_review_decision(self, decision: ReviewDecisionRecord) -> None:
        """Persist an independent proposal review decision idempotently."""
        ...

    async def list_review_decisions(
        self, instance_id: str
    ) -> list[ReviewDecisionRecord]:
        """List review decisions for an instance."""
        ...

    async def save_runbook_execution(self, execution: RunbookExecution) -> None:
        """Insert or update a runbook execution."""
        ...

    async def list_runbook_executions(self, instance_id: str) -> list[RunbookExecution]:
        """List runbook executions for an instance."""
        ...

    async def save_capacity_lease(self, lease: CapacityLease) -> CapacityLease:
        """Insert or update a capacity lease idempotently by shard identity."""
        ...

    async def get_capacity_lease(
        self, instance_id: str, lease_id: str
    ) -> CapacityLease | None:
        """Load one capacity lease."""
        ...

    async def list_capacity_leases(
        self, instance_id: str | None = None, *, states: Sequence[str] = ()
    ) -> list[CapacityLease]:
        """List capacity leases across one or all instances in the workspace."""
        ...

    async def save_warm_pool_entry(self, entry: WarmPoolEntry) -> None:
        """Insert or update a warm-pool entry."""
        ...

    async def list_warm_pool_entries(
        self, instance_id: str, *, state: str | None = None
    ) -> list[WarmPoolEntry]:
        """List warm-pool entries for an instance."""
        ...

    def capacity_lock(self, instance_id: str | None = None) -> asyncio.Lock:
        """Return the store-shared workspace capacity/warm-pool lock."""
        ...

    @asynccontextmanager
    async def capacity_guard(self) -> AsyncIterator[None]:
        """Serialize workspace-wide capacity checks and lease mutations."""
        yield

    async def claim_warm_pool_entry(
        self, instance_id: str, entry_id: str
    ) -> WarmPoolEntry | None:
        """Atomically transition a ``ready`` warm entry to ``leased``."""
        ...

    async def save_cost_record(self, record: CostRecord) -> CostRecord:
        """Insert or return an identical cost record."""
        ...

    async def list_cost_records(self, instance_id: str) -> list[CostRecord]:
        """List attributed cost rows for an instance."""
        ...

    async def save_invoice(self, invoice: InvoiceRecord) -> InvoiceRecord:
        """Insert or return an identical invoice."""
        ...

    async def list_invoices(self, instance_id: str) -> list[InvoiceRecord]:
        """List invoices for an instance."""
        ...

    async def save_outcome_claim(self, claim: OutcomeClaim) -> OutcomeClaim:
        """Insert or return an identical outcome claim."""
        ...

    async def list_outcome_claims(self, instance_id: str) -> list[OutcomeClaim]:
        """List outcome claims for an instance."""
        ...

    async def get_instance_controls(self, instance_id: str) -> InstanceControls | None:
        """Load durable kill switches and lifecycle state for an instance."""
        ...

    async def save_instance_controls(self, controls: InstanceControls) -> None:
        """Persist durable kill switches and lifecycle state."""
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
        """Atomically append a hash-chained operational audit record."""
        ...

    async def list_audits(
        self, instance_id: str, target_id: str | None = None
    ) -> list[AuditRecord]:
        """Return the ordered operational audit chain."""
        ...


def build_audit_record(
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
    """Build a hash-chained ``AuditRecord`` shared by memory and SQL stores."""
    normalized_roles = sorted(set(roles))
    audit_id = deterministic_id(
        "ops-audit",
        instance_id,
        str(sequence),
        actor,
        action,
        target_id,
        request_digest,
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


def _check_instance(record_instance: str, expected: str) -> None:
    if record_instance != expected:
        msg = f"record instance {record_instance} != {expected}"
        raise ValueError(msg)


class InMemoryOpsStore:
    """Concurrency-safe in-memory ``OpsStore`` with deep-copy isolation."""

    def __init__(self, projection: ProjectionSnapshot | None = None) -> None:
        """Initialize empty tables and an optional upstream projection."""
        self._lock = asyncio.Lock()
        self._projection = projection or ProjectionSnapshot()
        self._identities: dict[tuple[str, str, int], CorrelationContext] = {}
        self._model_calls: dict[tuple[str, str], ModelCallRecord] = {}
        self._gaps: dict[tuple[str, str], TelemetryGapRecord] = {}
        self._outbox: dict[str, dict[int, TelemetryEnvelope]] = {}
        self._telemetry_state: dict[str, list[int]] = {}
        self._alerts: dict[tuple[str, str], OperationalAlert] = {}
        self._work_items: dict[tuple[str, str], QeWorkItem] = {}
        self._reviews: dict[tuple[str, str], ReviewDecisionRecord] = {}
        self._executions: dict[tuple[str, str], RunbookExecution] = {}
        self._leases: dict[tuple[str, str], CapacityLease] = {}
        self._lease_shards: dict[tuple[str, str, int, str], str] = {}
        self._warm: dict[tuple[str, str], WarmPoolEntry] = {}
        self._workspace_capacity_lock = asyncio.Lock()
        self._costs: dict[tuple[str, str], CostRecord] = {}
        self._invoices: dict[tuple[str, str], InvoiceRecord] = {}
        self._claims: dict[tuple[str, str], OutcomeClaim] = {}
        self._controls: dict[str, InstanceControls] = {}
        self._audits: dict[str, list[AuditRecord]] = {}

    async def create_schema(self) -> None:
        """No-op for the in-memory backend."""

    async def load_projection(self, instance_id: str) -> ProjectionSnapshot:
        """Return the configured upstream projection scoped to ``instance_id``."""
        async with self._lock:
            snap = self._projection
            return ProjectionSnapshot(
                runs=[r for r in snap.runs if r.instance_id == instance_id],
                submissions=[
                    s for s in snap.submissions if s.instance_id == instance_id
                ],
                transitions=[
                    t for t in snap.transitions if t.instance_id == instance_id
                ],
                effects=[e for e in snap.effects if e.instance_id == instance_id],
                shards=[s for s in snap.shards if s.instance_id == instance_id],
                credentials=[
                    c for c in snap.credentials if c.instance_id == instance_id
                ],
                waits=[w for w in snap.waits if w.instance_id == instance_id],
                bundles=[b for b in snap.bundles if b["instance_id"] == instance_id],
                artifacts=[
                    a for a in snap.artifacts if a["instance_id"] == instance_id
                ],
                proposal_refs=[
                    p for p in snap.proposal_refs if p["instance_id"] == instance_id
                ],
                uploads=[u for u in snap.uploads if u["instance_id"] == instance_id],
                events=[e for e in snap.events if e["instance_id"] == instance_id],
                outbox=[o for o in snap.outbox if o["instance_id"] == instance_id],
                dead_letters=[
                    d for d in snap.dead_letters if d["instance_id"] == instance_id
                ],
                checkpoints=[
                    c for c in snap.checkpoints if c["instance_id"] == instance_id
                ],
                source_states=[
                    s for s in snap.source_states if s["instance_id"] == instance_id
                ],
            )

    async def save_identity_link(
        self, context: CorrelationContext, *, updated_at: str
    ) -> None:
        """Upsert the correlation context for one run attempt."""
        if context.run_id is None or context.attempt is None:
            msg = "identity link requires run_id and attempt"
            raise ValueError(msg)
        key = (context.instance_id, context.run_id, context.attempt)
        async with self._lock:
            self._identities[key] = context.model_copy(deep=True)

    async def get_identity_link(
        self, instance_id: str, run_id: str, attempt: int | None = None
    ) -> CorrelationContext | None:
        """Load the correlation context for a run (latest attempt by default)."""
        async with self._lock:
            candidates = [
                (att, ctx)
                for (iid, rid, att), ctx in self._identities.items()
                if iid == instance_id
                and rid == run_id
                and (attempt is None or att == attempt)
            ]
            if not candidates:
                return None
            return max(candidates, key=lambda item: item[0])[1].model_copy(deep=True)

    async def list_identity_links(self, instance_id: str) -> list[CorrelationContext]:
        """List all correlation contexts for an instance."""
        async with self._lock:
            return [
                ctx.model_copy(deep=True)
                for (iid, _, _), ctx in sorted(self._identities.items())
                if iid == instance_id
            ]

    async def save_model_call(self, record: ModelCallRecord) -> None:
        """Persist a model-call or disabled-route record idempotently."""
        key = (record.instance_id, record.call_id)
        async with self._lock:
            self._model_calls.setdefault(key, record.model_copy(deep=True))

    async def list_model_calls(self, instance_id: str) -> list[ModelCallRecord]:
        """List model-call records for an instance."""
        async with self._lock:
            return [
                r.model_copy(deep=True)
                for (iid, _), r in sorted(self._model_calls.items())
                if iid == instance_id
            ]

    async def save_telemetry_gap(self, gap: TelemetryGapRecord) -> None:
        """Persist an explicit telemetry-gap record idempotently."""
        key = (gap.instance_id, gap.gap_id)
        async with self._lock:
            self._gaps.setdefault(key, gap.model_copy(deep=True))

    async def list_telemetry_gaps(self, instance_id: str) -> list[TelemetryGapRecord]:
        """List telemetry-gap records for an instance."""
        async with self._lock:
            return [
                g.model_copy(deep=True)
                for (iid, _), g in sorted(self._gaps.items())
                if iid == instance_id
            ]

    async def enqueue_telemetry(
        self, envelopes: Sequence[TelemetryEnvelope], *, max_pending: int
    ) -> tuple[int, int]:
        """Atomically assign sequences, append to the bounded outbox, count drops."""
        if not envelopes:
            return 0, 0
        instance_id = envelopes[0].instance_id
        for env in envelopes:
            _check_instance(env.instance_id, instance_id)
        async with self._lock:
            state = self._telemetry_state.setdefault(instance_id, [1, 0])
            box = self._outbox.setdefault(instance_id, {})
            for env in envelopes:
                seq = max(state[0], env.sequence) if env.sequence > 0 else state[0]
                state[0] = seq + 1
                env.sequence = seq
                box[seq] = env.model_copy(deep=True)
            dropped = 0
            while len(box) > max_pending:
                oldest = min(box)
                del box[oldest]
                dropped += 1
            state[1] += dropped
            return len(box), dropped

    async def list_telemetry_outbox(
        self, instance_id: str, *, limit: int = 500
    ) -> list[TelemetryEnvelope]:
        """List buffered telemetry envelopes in sequence order."""
        async with self._lock:
            box = self._outbox.get(instance_id, {})
            return [box[seq].model_copy(deep=True) for seq in sorted(box)[:limit]]

    async def delete_telemetry_outbox(
        self, instance_id: str, sequences: Sequence[int]
    ) -> None:
        """Remove exported telemetry envelopes from the outbox."""
        async with self._lock:
            box = self._outbox.get(instance_id, {})
            for seq in sequences:
                box.pop(seq, None)

    async def drain_telemetry_dropped(self, instance_id: str) -> int:
        """Return and reset the unreported evicted-envelope count."""
        async with self._lock:
            state = self._telemetry_state.setdefault(instance_id, [1, 0])
            dropped = state[1]
            state[1] = 0
            return dropped

    async def save_alert(self, alert: OperationalAlert) -> OperationalAlert:
        """Insert or update an alert keyed by ``(instance, condition, dedupe)``."""
        key = (alert.instance_id, alert.alert_id)
        async with self._lock:
            self._alerts[key] = alert.model_copy(deep=True)
            return alert.model_copy(deep=True)

    async def get_alert_by_dedupe(
        self, instance_id: str, condition: str, dedupe_key: str
    ) -> OperationalAlert | None:
        """Find an alert by its dedupe tuple."""
        async with self._lock:
            for alert in self._alerts.values():
                if (
                    alert.instance_id == instance_id
                    and alert.condition.value == condition
                    and alert.dedupe_key == dedupe_key
                ):
                    return alert.model_copy(deep=True)
            return None

    async def list_alerts(
        self, instance_id: str, *, status: str | None = None
    ) -> list[OperationalAlert]:
        """List alerts for an instance, optionally filtered by status."""
        async with self._lock:
            return [
                a.model_copy(deep=True)
                for (iid, _), a in sorted(self._alerts.items())
                if iid == instance_id and (status is None or a.status.value == status)
            ]

    async def save_work_item(self, item: QeWorkItem) -> QeWorkItem:
        """Insert or return an existing QE work item."""
        key = (item.instance_id, item.work_item_id)
        async with self._lock:
            existing = self._work_items.setdefault(key, item.model_copy(deep=True))
            return existing.model_copy(deep=True)

    async def list_work_items(self, instance_id: str) -> list[QeWorkItem]:
        """List ordinary QE work items for an instance."""
        async with self._lock:
            return [
                w.model_copy(deep=True)
                for (iid, _), w in sorted(self._work_items.items())
                if iid == instance_id
            ]

    async def save_review_decision(self, decision: ReviewDecisionRecord) -> None:
        """Persist an independent proposal review decision idempotently."""
        key = (decision.instance_id, decision.decision_id)
        async with self._lock:
            self._reviews.setdefault(key, decision.model_copy(deep=True))

    async def list_review_decisions(
        self, instance_id: str
    ) -> list[ReviewDecisionRecord]:
        """List review decisions for an instance."""
        async with self._lock:
            return [
                r.model_copy(deep=True)
                for (iid, _), r in sorted(self._reviews.items())
                if iid == instance_id
            ]

    async def save_runbook_execution(self, execution: RunbookExecution) -> None:
        """Insert or update a runbook execution."""
        key = (execution.instance_id, execution.execution_id)
        async with self._lock:
            self._executions[key] = execution.model_copy(deep=True)

    async def list_runbook_executions(self, instance_id: str) -> list[RunbookExecution]:
        """List runbook executions for an instance."""
        async with self._lock:
            return [
                e.model_copy(deep=True)
                for (iid, _), e in sorted(self._executions.items())
                if iid == instance_id
            ]

    async def save_capacity_lease(self, lease: CapacityLease) -> CapacityLease:
        """Insert or update a capacity lease idempotently by shard identity."""
        key = (lease.instance_id, lease.lease_id)
        shard_key = (lease.instance_id, lease.run_id, lease.attempt, lease.shard_id)
        async with self._lock:
            existing_id = self._lease_shards.get(shard_key)
            if existing_id is not None and existing_id != lease.lease_id:
                msg = "shard already bound to another capacity lease"
                raise ValueError(msg)
            self._lease_shards[shard_key] = lease.lease_id
            self._leases[key] = lease.model_copy(deep=True)
            return lease.model_copy(deep=True)

    async def get_capacity_lease(
        self, instance_id: str, lease_id: str
    ) -> CapacityLease | None:
        """Load one capacity lease."""
        async with self._lock:
            lease = self._leases.get((instance_id, lease_id))
            return lease.model_copy(deep=True) if lease else None

    async def list_capacity_leases(
        self, instance_id: str | None = None, *, states: Sequence[str] = ()
    ) -> list[CapacityLease]:
        """List capacity leases across one or all instances in the workspace."""
        wanted = set(states)
        async with self._lock:
            return [
                lease.model_copy(deep=True)
                for (iid, _), lease in sorted(self._leases.items())
                if (instance_id is None or iid == instance_id)
                and (not wanted or lease.state.value in wanted)
            ]

    async def save_warm_pool_entry(self, entry: WarmPoolEntry) -> None:
        """Insert or update a warm-pool entry."""
        key = (entry.instance_id, entry.entry_id)
        async with self._lock:
            self._warm[key] = entry.model_copy(deep=True)

    async def list_warm_pool_entries(
        self, instance_id: str, *, state: str | None = None
    ) -> list[WarmPoolEntry]:
        """List warm-pool entries for an instance."""
        async with self._lock:
            return [
                w.model_copy(deep=True)
                for (iid, _), w in sorted(self._warm.items())
                if iid == instance_id and (state is None or w.state == state)
            ]

    def capacity_lock(self, instance_id: str | None = None) -> asyncio.Lock:
        """Return the store-shared workspace capacity/warm-pool lock."""
        return self._workspace_capacity_lock

    @asynccontextmanager
    async def capacity_guard(self) -> AsyncIterator[None]:
        """Serialize workspace-wide capacity checks and lease mutations."""
        async with self._workspace_capacity_lock:
            yield

    async def claim_warm_pool_entry(
        self, instance_id: str, entry_id: str
    ) -> WarmPoolEntry | None:
        """Atomically transition a ``ready`` warm entry to ``leased``."""
        key = (instance_id, entry_id)
        async with self._lock:
            entry = self._warm.get(key)
            if entry is None or entry.state != "ready":
                return None
            leased = entry.model_copy(update={"state": "leased"})
            self._warm[key] = leased
            return leased.model_copy(deep=True)

    async def save_cost_record(self, record: CostRecord) -> CostRecord:
        """Insert or return an identical cost record."""
        key = (record.instance_id, record.cost_id)
        async with self._lock:
            existing = self._costs.setdefault(key, record.model_copy(deep=True))
            if existing.amount_usd != record.amount_usd:
                msg = "cost_id reused with a different amount"
                raise ValueError(msg)
            return existing.model_copy(deep=True)

    async def list_cost_records(self, instance_id: str) -> list[CostRecord]:
        """List attributed cost rows for an instance."""
        async with self._lock:
            return [
                c.model_copy(deep=True)
                for (iid, _), c in sorted(self._costs.items())
                if iid == instance_id
            ]

    async def save_invoice(self, invoice: InvoiceRecord) -> InvoiceRecord:
        """Insert or return an identical invoice."""
        key = (invoice.instance_id, invoice.invoice_id)
        async with self._lock:
            existing = self._invoices.setdefault(key, invoice.model_copy(deep=True))
            if existing.amount_usd != invoice.amount_usd:
                msg = "invoice_id reused with a different amount"
                raise ValueError(msg)
            return existing.model_copy(deep=True)

    async def list_invoices(self, instance_id: str) -> list[InvoiceRecord]:
        """List invoices for an instance."""
        async with self._lock:
            return [
                i.model_copy(deep=True)
                for (iid, _), i in sorted(self._invoices.items())
                if iid == instance_id
            ]

    async def save_outcome_claim(self, claim: OutcomeClaim) -> OutcomeClaim:
        """Insert or return an identical outcome claim."""
        key = (claim.instance_id, claim.claim_id)
        async with self._lock:
            existing = self._claims.setdefault(key, claim.model_copy(deep=True))
            return existing.model_copy(deep=True)

    async def list_outcome_claims(self, instance_id: str) -> list[OutcomeClaim]:
        """List outcome claims for an instance."""
        async with self._lock:
            return [
                c.model_copy(deep=True)
                for (iid, _), c in sorted(self._claims.items())
                if iid == instance_id
            ]

    async def get_instance_controls(self, instance_id: str) -> InstanceControls | None:
        """Load durable kill switches and lifecycle state for an instance."""
        async with self._lock:
            controls = self._controls.get(instance_id)
            return controls.model_copy(deep=True) if controls else None

    async def save_instance_controls(self, controls: InstanceControls) -> None:
        """Persist durable kill switches and lifecycle state."""
        async with self._lock:
            self._controls[controls.instance_id] = controls.model_copy(deep=True)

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
        """Atomically append a hash-chained operational audit record."""
        async with self._lock:
            chain = self._audits.setdefault(instance_id, [])
            sequence = len(chain) + 1
            previous = chain[-1].record_digest if chain else None
            record = build_audit_record(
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
        """Return the ordered operational audit chain."""
        async with self._lock:
            return [
                a.model_copy(deep=True)
                for a in self._audits.get(instance_id, [])
                if target_id is None or a.target_id == target_id
            ]


_SQL_WRITE_LOCKS: dict[str, asyncio.Lock] = {}
_SQL_CAPACITY_LOCKS: dict[str, asyncio.Lock] = {}


def _engine_key(session_factory: async_sessionmaker[AsyncSession]) -> str:
    bind = getattr(session_factory, "kw", {}).get("bind")
    url = getattr(bind, "url", None)
    return url.render_as_string(hide_password=True) if url is not None else "default"


def _engine_lock(session_factory: async_sessionmaker[AsyncSession]) -> asyncio.Lock:
    key = _engine_key(session_factory)
    lock = _SQL_WRITE_LOCKS.get(key)
    if lock is None:
        lock = asyncio.Lock()
        _SQL_WRITE_LOCKS[key] = lock
    return lock


def _audit_from_row(row: OpsAuditRow) -> AuditRecord:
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


class SqlAlchemyOpsStore:
    """SQLAlchemy 2.0 async ``OpsStore`` for PostgreSQL and FK-enabled SQLite."""

    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        """Initialize over an ``AsyncSession`` factory bound to ``qaas_app``."""
        self._sessions = session_factory
        self._engine_key = _engine_key(session_factory)
        self._write_lock = _engine_lock(session_factory)

    @asynccontextmanager
    async def transaction(self) -> Any:
        """Open an ``AsyncSession`` transaction committing on success."""
        async with self._write_lock, self._sessions.begin() as session:
            yield session

    async def create_schema(self) -> None:
        """Create ``ops_*`` tables on the bound engine (deferred 0006 seam)."""
        bind = getattr(self._sessions, "kw", {}).get("bind")
        if bind is None:
            msg = "session factory has no bound engine for create_schema"
            raise RuntimeError(msg)
        async with self._write_lock, bind.begin() as conn:
            await conn.run_sync(OpsBase.metadata.create_all)

    async def load_projection(self, instance_id: str) -> ProjectionSnapshot:
        """Load upstream ``orchestration_*``/``evidence_*``/``events_*`` rows."""
        return await OpsProjectionReader(self._sessions).load_projection(instance_id)

    async def _lock_instance(self, session: AsyncSession, instance_id: str) -> None:
        if session.get_bind().dialect.name == "postgresql":
            await session.execute(
                text("SELECT pg_advisory_xact_lock(hashtext(:iid))"),
                {"iid": instance_id},
            )

    async def save_identity_link(
        self, context: CorrelationContext, *, updated_at: str
    ) -> None:
        """Upsert the correlation context for one run attempt."""
        if context.run_id is None or context.attempt is None:
            msg = "identity link requires run_id and attempt"
            raise ValueError(msg)
        async with self.transaction() as session:
            row = await session.get(
                OpsIdentityLinkRow,
                (context.instance_id, context.run_id, context.attempt),
            )
            if row is None:
                row = OpsIdentityLinkRow(
                    instance_id=context.instance_id,
                    run_id=context.run_id,
                    attempt=context.attempt,
                )
                session.add(row)
            row.event_id = context.event_id
            row.intent_id = context.intent_id
            row.proposal_id = context.proposal_id
            row.acceptance_id = context.acceptance_id
            row.evidence_id = context.evidence_id
            row.context = context.model_dump(mode="json")
            row.updated_at = updated_at

    async def get_identity_link(
        self, instance_id: str, run_id: str, attempt: int | None = None
    ) -> CorrelationContext | None:
        """Load the correlation context for a run (latest attempt by default)."""
        stmt = select(OpsIdentityLinkRow).where(
            OpsIdentityLinkRow.instance_id == instance_id,
            OpsIdentityLinkRow.run_id == run_id,
        )
        if attempt is not None:
            stmt = stmt.where(OpsIdentityLinkRow.attempt == attempt)
        stmt = stmt.order_by(OpsIdentityLinkRow.attempt.desc()).limit(1)
        async with self._sessions() as session:
            row = (await session.execute(stmt)).scalars().first()
            return CorrelationContext.model_validate(row.context) if row else None

    async def list_identity_links(self, instance_id: str) -> list[CorrelationContext]:
        """List all correlation contexts for an instance."""
        stmt = (
            select(OpsIdentityLinkRow)
            .where(OpsIdentityLinkRow.instance_id == instance_id)
            .order_by(OpsIdentityLinkRow.run_id, OpsIdentityLinkRow.attempt)
        )
        async with self._sessions() as session:
            rows = (await session.execute(stmt)).scalars().all()
            return [CorrelationContext.model_validate(r.context) for r in rows]

    async def save_model_call(self, record: ModelCallRecord) -> None:
        """Persist a model-call or disabled-route record idempotently."""
        async with self.transaction() as session:
            existing = await session.get(
                OpsModelCallRow, (record.instance_id, record.call_id)
            )
            if existing is None:
                session.add(
                    OpsModelCallRow(
                        instance_id=record.instance_id,
                        call_id=record.call_id,
                        run_id=record.run_id,
                        attempt=record.attempt,
                        outcome=record.outcome,
                        payload=record.model_dump(mode="json"),
                        occurred_at=record.occurred_at,
                    )
                )

    async def list_model_calls(self, instance_id: str) -> list[ModelCallRecord]:
        """List model-call records for an instance."""
        stmt = (
            select(OpsModelCallRow)
            .where(OpsModelCallRow.instance_id == instance_id)
            .order_by(OpsModelCallRow.call_id)
        )
        async with self._sessions() as session:
            rows = (await session.execute(stmt)).scalars().all()
            return [ModelCallRecord.model_validate(r.payload) for r in rows]

    async def save_telemetry_gap(self, gap: TelemetryGapRecord) -> None:
        """Persist an explicit telemetry-gap record idempotently."""
        async with self.transaction() as session:
            existing = await session.get(
                OpsTelemetryGapRow, (gap.instance_id, gap.gap_id)
            )
            if existing is None:
                session.add(
                    OpsTelemetryGapRow(
                        instance_id=gap.instance_id,
                        gap_id=gap.gap_id,
                        run_id=gap.run_id,
                        subject_kind=gap.subject_kind,
                        payload=gap.model_dump(mode="json"),
                        detected_at=gap.detected_at,
                    )
                )

    async def list_telemetry_gaps(self, instance_id: str) -> list[TelemetryGapRecord]:
        """List telemetry-gap records for an instance."""
        stmt = (
            select(OpsTelemetryGapRow)
            .where(OpsTelemetryGapRow.instance_id == instance_id)
            .order_by(OpsTelemetryGapRow.gap_id)
        )
        async with self._sessions() as session:
            rows = (await session.execute(stmt)).scalars().all()
            return [TelemetryGapRecord.model_validate(r.payload) for r in rows]

    async def enqueue_telemetry(
        self, envelopes: Sequence[TelemetryEnvelope], *, max_pending: int
    ) -> tuple[int, int]:
        """Atomically assign sequences, append to the bounded outbox, count drops."""
        if not envelopes:
            return 0, 0
        instance_id = envelopes[0].instance_id
        for env in envelopes:
            _check_instance(env.instance_id, instance_id)
        async with self.transaction() as session:
            await self._lock_instance(session, instance_id)
            state = await session.get(OpsTelemetryStateRow, instance_id)
            if state is None:
                state = OpsTelemetryStateRow(
                    instance_id=instance_id,
                    payload={"next_sequence": 1, "dropped_pending": 0},
                    updated_at=envelopes[0].recorded_at,
                )
                session.add(state)
                await session.flush()
            next_seq = int(state.payload.get("next_sequence", 1))
            dropped_pending = int(state.payload.get("dropped_pending", 0))
            for env in envelopes:
                seq = max(next_seq, env.sequence) if env.sequence > 0 else next_seq
                next_seq = seq + 1
                env.sequence = seq
                existing = await session.get(OpsTelemetryOutboxRow, (instance_id, seq))
                if existing is None:
                    session.add(
                        OpsTelemetryOutboxRow(
                            instance_id=instance_id,
                            sequence=seq,
                            signal_kind=env.signal_kind.value,
                            payload=env.model_dump(mode="json"),
                            recorded_at=env.recorded_at,
                        )
                    )
            state.payload = {
                "next_sequence": next_seq,
                "dropped_pending": dropped_pending,
            }
            state.updated_at = envelopes[-1].recorded_at
            await session.flush()
            count_stmt = select(func.count(OpsTelemetryOutboxRow.sequence)).where(
                OpsTelemetryOutboxRow.instance_id == instance_id
            )
            total = int((await session.execute(count_stmt)).scalar_one())
            dropped = max(0, total - max_pending)
            if dropped:
                oldest_stmt = (
                    select(OpsTelemetryOutboxRow.sequence)
                    .where(OpsTelemetryOutboxRow.instance_id == instance_id)
                    .order_by(OpsTelemetryOutboxRow.sequence.asc())
                    .limit(dropped)
                )
                oldest = list((await session.execute(oldest_stmt)).scalars().all())
                for seq in oldest:
                    row = await session.get(OpsTelemetryOutboxRow, (instance_id, seq))
                    if row is not None:
                        await session.delete(row)
                total -= len(oldest)
                state.payload = {
                    "next_sequence": next_seq,
                    "dropped_pending": dropped_pending + len(oldest),
                }
            return total, dropped

    async def list_telemetry_outbox(
        self, instance_id: str, *, limit: int = 500
    ) -> list[TelemetryEnvelope]:
        """List buffered telemetry envelopes in sequence order."""
        stmt = (
            select(OpsTelemetryOutboxRow)
            .where(OpsTelemetryOutboxRow.instance_id == instance_id)
            .order_by(OpsTelemetryOutboxRow.sequence.asc())
            .limit(limit)
        )
        async with self._sessions() as session:
            rows = (await session.execute(stmt)).scalars().all()
            return [TelemetryEnvelope.model_validate(r.payload) for r in rows]

    async def delete_telemetry_outbox(
        self, instance_id: str, sequences: Sequence[int]
    ) -> None:
        """Remove exported telemetry envelopes from the outbox."""
        if not sequences:
            return
        async with self.transaction() as session:
            for seq in sequences:
                row = await session.get(OpsTelemetryOutboxRow, (instance_id, seq))
                if row is not None:
                    await session.delete(row)

    async def drain_telemetry_dropped(self, instance_id: str) -> int:
        """Return and reset the unreported evicted-envelope count."""
        async with self.transaction() as session:
            await self._lock_instance(session, instance_id)
            state = await session.get(OpsTelemetryStateRow, instance_id)
            if state is None:
                return 0
            dropped = int(state.payload.get("dropped_pending", 0))
            state.payload = {
                "next_sequence": int(state.payload.get("next_sequence", 1)),
                "dropped_pending": 0,
            }
            return dropped

    async def save_alert(self, alert: OperationalAlert) -> OperationalAlert:
        """Insert or update an alert keyed by ``(instance, condition, dedupe)``."""
        async with self.transaction() as session:
            row = await session.get(OpsAlertRow, (alert.instance_id, alert.alert_id))
            if row is None:
                row = OpsAlertRow(
                    instance_id=alert.instance_id,
                    alert_id=alert.alert_id,
                    condition=alert.condition.value,
                    dedupe_key=alert.dedupe_key,
                )
                session.add(row)
            row.status = alert.status.value
            row.runbook_id = alert.runbook_id
            row.payload = alert.model_dump(mode="json")
            row.opened_at = alert.opened_at
            row.updated_at = alert.updated_at
            return alert

    async def get_alert_by_dedupe(
        self, instance_id: str, condition: str, dedupe_key: str
    ) -> OperationalAlert | None:
        """Find an alert by its dedupe tuple."""
        stmt = select(OpsAlertRow).where(
            OpsAlertRow.instance_id == instance_id,
            OpsAlertRow.condition == condition,
            OpsAlertRow.dedupe_key == dedupe_key,
        )
        async with self._sessions() as session:
            row = (await session.execute(stmt)).scalars().first()
            return OperationalAlert.model_validate(row.payload) if row else None

    async def list_alerts(
        self, instance_id: str, *, status: str | None = None
    ) -> list[OperationalAlert]:
        """List alerts for an instance, optionally filtered by status."""
        stmt = select(OpsAlertRow).where(OpsAlertRow.instance_id == instance_id)
        if status is not None:
            stmt = stmt.where(OpsAlertRow.status == status)
        stmt = stmt.order_by(OpsAlertRow.opened_at, OpsAlertRow.alert_id)
        async with self._sessions() as session:
            rows = (await session.execute(stmt)).scalars().all()
            return [OperationalAlert.model_validate(r.payload) for r in rows]

    async def save_work_item(self, item: QeWorkItem) -> QeWorkItem:
        """Insert or return an existing QE work item."""
        async with self.transaction() as session:
            row = await session.get(
                OpsQeWorkItemRow, (item.instance_id, item.work_item_id)
            )
            if row is None:
                session.add(
                    OpsQeWorkItemRow(
                        instance_id=item.instance_id,
                        work_item_id=item.work_item_id,
                        kind=item.kind.value,
                        run_id=item.run_id,
                        proposal_id=item.proposal_id,
                        status=item.status,
                        payload=item.model_dump(mode="json"),
                        created_at=item.created_at,
                    )
                )
                return item
            return QeWorkItem.model_validate(row.payload)

    async def list_work_items(self, instance_id: str) -> list[QeWorkItem]:
        """List ordinary QE work items for an instance."""
        stmt = (
            select(OpsQeWorkItemRow)
            .where(OpsQeWorkItemRow.instance_id == instance_id)
            .order_by(OpsQeWorkItemRow.work_item_id)
        )
        async with self._sessions() as session:
            rows = (await session.execute(stmt)).scalars().all()
            return [QeWorkItem.model_validate(r.payload) for r in rows]

    async def save_review_decision(self, decision: ReviewDecisionRecord) -> None:
        """Persist an independent proposal review decision idempotently."""
        async with self.transaction() as session:
            existing = await session.get(
                OpsReviewDecisionRow, (decision.instance_id, decision.decision_id)
            )
            if existing is None:
                session.add(
                    OpsReviewDecisionRow(
                        instance_id=decision.instance_id,
                        decision_id=decision.decision_id,
                        proposal_id=decision.proposal_id,
                        run_id=decision.run_id,
                        reviewer_kind=decision.reviewer_kind,
                        decision=decision.decision,
                        payload=decision.model_dump(mode="json"),
                        decided_at=decision.decided_at,
                    )
                )

    async def list_review_decisions(
        self, instance_id: str
    ) -> list[ReviewDecisionRecord]:
        """List review decisions for an instance."""
        stmt = (
            select(OpsReviewDecisionRow)
            .where(OpsReviewDecisionRow.instance_id == instance_id)
            .order_by(OpsReviewDecisionRow.decided_at, OpsReviewDecisionRow.decision_id)
        )
        async with self._sessions() as session:
            rows = (await session.execute(stmt)).scalars().all()
            return [ReviewDecisionRecord.model_validate(r.payload) for r in rows]

    async def save_runbook_execution(self, execution: RunbookExecution) -> None:
        """Insert or update a runbook execution."""
        async with self.transaction() as session:
            row = await session.get(
                OpsRunbookExecutionRow,
                (execution.instance_id, execution.execution_id),
            )
            if row is None:
                row = OpsRunbookExecutionRow(
                    instance_id=execution.instance_id,
                    execution_id=execution.execution_id,
                    runbook_id=execution.runbook_id,
                    incident_id=execution.incident_id,
                    started_at=execution.started_at,
                )
                session.add(row)
            row.status = execution.status
            row.payload = execution.model_dump(mode="json")

    async def list_runbook_executions(self, instance_id: str) -> list[RunbookExecution]:
        """List runbook executions for an instance."""
        stmt = (
            select(OpsRunbookExecutionRow)
            .where(OpsRunbookExecutionRow.instance_id == instance_id)
            .order_by(
                OpsRunbookExecutionRow.started_at,
                OpsRunbookExecutionRow.execution_id,
            )
        )
        async with self._sessions() as session:
            rows = (await session.execute(stmt)).scalars().all()
            return [RunbookExecution.model_validate(r.payload) for r in rows]

    async def save_capacity_lease(self, lease: CapacityLease) -> CapacityLease:
        """Insert or update a capacity lease idempotently by shard identity."""
        try:
            async with self.transaction() as session:
                row = await session.get(
                    OpsCapacityLeaseRow, (lease.instance_id, lease.lease_id)
                )
                if row is None:
                    row = OpsCapacityLeaseRow(
                        instance_id=lease.instance_id,
                        lease_id=lease.lease_id,
                        run_id=lease.run_id,
                        attempt=lease.attempt,
                        shard_id=lease.shard_id,
                        acquired_at=lease.acquired_at,
                    )
                    session.add(row)
                row.source_id = lease.source_id
                row.capacity_class = lease.capacity_class.value
                row.state = lease.state.value
                row.payload = lease.model_dump(mode="json")
                row.expires_at = lease.expires_at
                return lease
        except IntegrityError as exc:
            existing = await self._find_lease_by_shard(lease)
            if existing is not None and existing.lease_id == lease.lease_id:
                return existing
            msg = "capacity lease conflicts with an existing shard lease"
            raise ValueError(msg) from exc

    async def _find_lease_by_shard(self, lease: CapacityLease) -> CapacityLease | None:
        stmt = select(OpsCapacityLeaseRow).where(
            OpsCapacityLeaseRow.instance_id == lease.instance_id,
            OpsCapacityLeaseRow.run_id == lease.run_id,
            OpsCapacityLeaseRow.attempt == lease.attempt,
            OpsCapacityLeaseRow.shard_id == lease.shard_id,
        )
        async with self._sessions() as session:
            row = (await session.execute(stmt)).scalars().first()
            return CapacityLease.model_validate(row.payload) if row else None

    async def get_capacity_lease(
        self, instance_id: str, lease_id: str
    ) -> CapacityLease | None:
        """Load one capacity lease."""
        async with self._sessions() as session:
            row = await session.get(OpsCapacityLeaseRow, (instance_id, lease_id))
            return CapacityLease.model_validate(row.payload) if row else None

    async def list_capacity_leases(
        self, instance_id: str | None = None, *, states: Sequence[str] = ()
    ) -> list[CapacityLease]:
        """List capacity leases across one or all instances in the workspace."""
        stmt = select(OpsCapacityLeaseRow)
        if instance_id is not None:
            stmt = stmt.where(OpsCapacityLeaseRow.instance_id == instance_id)
        if states:
            stmt = stmt.where(OpsCapacityLeaseRow.state.in_(list(states)))
        stmt = stmt.order_by(
            OpsCapacityLeaseRow.acquired_at, OpsCapacityLeaseRow.lease_id
        )
        async with self._sessions() as session:
            rows = (await session.execute(stmt)).scalars().all()
            return [CapacityLease.model_validate(r.payload) for r in rows]

    async def save_warm_pool_entry(self, entry: WarmPoolEntry) -> None:
        """Insert or update a warm-pool entry."""
        async with self.transaction() as session:
            row = await session.get(OpsWarmPoolRow, (entry.instance_id, entry.entry_id))
            if row is None:
                row = OpsWarmPoolRow(
                    instance_id=entry.instance_id,
                    entry_id=entry.entry_id,
                )
                session.add(row)
            row.capacity_class = entry.capacity_class.value
            row.state = entry.state
            row.payload = entry.model_dump(mode="json")

    async def list_warm_pool_entries(
        self, instance_id: str, *, state: str | None = None
    ) -> list[WarmPoolEntry]:
        """List warm-pool entries for an instance."""
        stmt = select(OpsWarmPoolRow).where(OpsWarmPoolRow.instance_id == instance_id)
        if state is not None:
            stmt = stmt.where(OpsWarmPoolRow.state == state)
        stmt = stmt.order_by(OpsWarmPoolRow.entry_id)
        async with self._sessions() as session:
            rows = (await session.execute(stmt)).scalars().all()
            return [WarmPoolEntry.model_validate(r.payload) for r in rows]

    def capacity_lock(self, instance_id: str | None = None) -> asyncio.Lock:
        """Return the engine-shared workspace capacity/warm-pool lock."""
        lock = _SQL_CAPACITY_LOCKS.get(self._engine_key)
        if lock is None:
            lock = asyncio.Lock()
            _SQL_CAPACITY_LOCKS[self._engine_key] = lock
        return lock

    @asynccontextmanager
    async def capacity_guard(self) -> AsyncIterator[None]:
        """Serialize workspace capacity checks in-process and across replicas."""
        async with self.capacity_lock():
            bind = getattr(self._sessions, "kw", {}).get("bind")
            if bind is not None and bind.dialect.name == "postgresql":
                async with self._sessions.begin() as session:
                    await self._lock_instance(
                        session, f"ops-capacity:{self._engine_key}"
                    )
                    yield
            else:
                yield

    async def claim_warm_pool_entry(
        self, instance_id: str, entry_id: str
    ) -> WarmPoolEntry | None:
        """Atomically transition a ``ready`` warm entry to ``leased``."""
        async with self.transaction() as session:
            row = await session.get(OpsWarmPoolRow, (instance_id, entry_id))
            if row is None or row.state != "ready":
                return None
            entry = WarmPoolEntry.model_validate(row.payload)
            leased = entry.model_copy(update={"state": "leased"})
            stmt = (
                update(OpsWarmPoolRow)
                .where(
                    OpsWarmPoolRow.instance_id == instance_id,
                    OpsWarmPoolRow.entry_id == entry_id,
                    OpsWarmPoolRow.state == "ready",
                )
                .values(
                    state="leased",
                    payload=leased.model_dump(mode="json"),
                )
            )
            result = cast("CursorResult[Any]", await session.execute(stmt))
            if result.rowcount != 1:
                return None
            return leased

    async def save_cost_record(self, record: CostRecord) -> CostRecord:
        """Insert or return an identical cost record."""
        async with self.transaction() as session:
            row = await session.get(
                OpsCostRecordRow, (record.instance_id, record.cost_id)
            )
            if row is None:
                session.add(
                    OpsCostRecordRow(
                        instance_id=record.instance_id,
                        cost_id=record.cost_id,
                        category=record.category.value,
                        task_type=record.task_type,
                        run_id=record.run_id,
                        proposal_id=record.proposal_id,
                        invoice_id=record.invoice_id,
                        amount_usd=record.amount_usd,
                        payload=record.model_dump(mode="json"),
                        occurred_at=record.occurred_at,
                    )
                )
                return record
            existing = CostRecord.model_validate(row.payload)
            if existing.amount_usd != record.amount_usd:
                msg = "cost_id reused with a different amount"
                raise ValueError(msg)
            return existing

    async def list_cost_records(self, instance_id: str) -> list[CostRecord]:
        """List attributed cost rows for an instance."""
        stmt = (
            select(OpsCostRecordRow)
            .where(OpsCostRecordRow.instance_id == instance_id)
            .order_by(OpsCostRecordRow.cost_id)
        )
        async with self._sessions() as session:
            rows = (await session.execute(stmt)).scalars().all()
            return [CostRecord.model_validate(r.payload) for r in rows]

    async def save_invoice(self, invoice: InvoiceRecord) -> InvoiceRecord:
        """Insert or return an identical invoice."""
        async with self.transaction() as session:
            row = await session.get(
                OpsInvoiceRow, (invoice.instance_id, invoice.invoice_id)
            )
            if row is None:
                session.add(
                    OpsInvoiceRow(
                        instance_id=invoice.instance_id,
                        invoice_id=invoice.invoice_id,
                        category=invoice.category.value,
                        amount_usd=invoice.amount_usd,
                        payload=invoice.model_dump(mode="json"),
                        period_start=invoice.period_start,
                        period_end=invoice.period_end,
                    )
                )
                return invoice
            existing = InvoiceRecord.model_validate(row.payload)
            if existing.amount_usd != invoice.amount_usd:
                msg = "invoice_id reused with a different amount"
                raise ValueError(msg)
            return existing

    async def list_invoices(self, instance_id: str) -> list[InvoiceRecord]:
        """List invoices for an instance."""
        stmt = (
            select(OpsInvoiceRow)
            .where(OpsInvoiceRow.instance_id == instance_id)
            .order_by(OpsInvoiceRow.invoice_id)
        )
        async with self._sessions() as session:
            rows = (await session.execute(stmt)).scalars().all()
            return [InvoiceRecord.model_validate(r.payload) for r in rows]

    async def save_outcome_claim(self, claim: OutcomeClaim) -> OutcomeClaim:
        """Insert or return an identical outcome claim."""
        async with self.transaction() as session:
            row = await session.get(
                OpsOutcomeClaimRow, (claim.instance_id, claim.claim_id)
            )
            if row is None:
                session.add(
                    OpsOutcomeClaimRow(
                        instance_id=claim.instance_id,
                        claim_id=claim.claim_id,
                        label=claim.label.value,
                        metric=claim.metric,
                        payload=claim.model_dump(mode="json"),
                        created_at=claim.created_at,
                    )
                )
                return claim
            existing = OutcomeClaim.model_validate(row.payload)
            if existing != claim:
                msg = "claim_id reused with different content"
                raise ValueError(msg)
            return existing

    async def list_outcome_claims(self, instance_id: str) -> list[OutcomeClaim]:
        """List outcome claims for an instance."""
        stmt = (
            select(OpsOutcomeClaimRow)
            .where(OpsOutcomeClaimRow.instance_id == instance_id)
            .order_by(OpsOutcomeClaimRow.claim_id)
        )
        async with self._sessions() as session:
            rows = (await session.execute(stmt)).scalars().all()
            return [OutcomeClaim.model_validate(r.payload) for r in rows]

    async def get_instance_controls(self, instance_id: str) -> InstanceControls | None:
        """Load durable kill switches and lifecycle state for an instance."""
        async with self._sessions() as session:
            row = await session.get(OpsInstanceControlRow, instance_id)
            return InstanceControls.model_validate(row.payload) if row else None

    async def save_instance_controls(self, controls: InstanceControls) -> None:
        """Persist durable kill switches and lifecycle state."""
        async with self.transaction() as session:
            row = await session.get(OpsInstanceControlRow, controls.instance_id)
            if row is None:
                row = OpsInstanceControlRow(
                    instance_id=controls.instance_id,
                    payload=controls.model_dump(mode="json"),
                    updated_at=controls.updated_at,
                )
                session.add(row)
            else:
                row.payload = controls.model_dump(mode="json")
                row.updated_at = controls.updated_at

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
        """Atomically append a hash-chained operational audit record."""
        for attempt in range(8):
            try:
                async with self.transaction() as session:
                    await self._lock_instance(session, instance_id)
                    max_seq = await session.scalar(
                        select(func.max(OpsAuditRow.sequence)).where(
                            OpsAuditRow.instance_id == instance_id
                        )
                    )
                    sequence = int(max_seq or 0) + 1
                    previous = (
                        await session.scalar(
                            select(OpsAuditRow.record_digest)
                            .where(
                                OpsAuditRow.instance_id == instance_id,
                                OpsAuditRow.sequence == sequence - 1,
                            )
                            .limit(1)
                        )
                        if sequence > 1
                        else None
                    )
                    record = build_audit_record(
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
                        OpsAuditRow(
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
        msg = "unreachable ops audit append state"
        raise RuntimeError(msg)

    async def list_audits(
        self, instance_id: str, target_id: str | None = None
    ) -> list[AuditRecord]:
        """Return the ordered operational audit chain."""
        stmt = (
            select(OpsAuditRow)
            .where(OpsAuditRow.instance_id == instance_id)
            .order_by(OpsAuditRow.sequence.asc())
        )
        if target_id is not None:
            stmt = stmt.where(OpsAuditRow.target_id == target_id)
        async with self._sessions() as session:
            rows = (await session.execute(stmt)).scalars().all()
            return [_audit_from_row(r) for r in rows]


def _iso_utc(value: Any) -> str:
    from datetime import UTC, datetime

    if isinstance(value, datetime):
        aware = (
            value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
        )
        return aware.isoformat().replace("+00:00", "Z")
    return str(value)


class OpsProjectionReader:
    """Read-only loader over upstream orchestration, evidence, and event tables."""

    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        """Initialize with the instance ``qaas_app`` session factory."""
        self._sessions = session_factory
        self._orch = SqlAlchemyOrchestrationStore(session_factory)

    async def load_projection(self, instance_id: str) -> ProjectionSnapshot:
        """Load all upstream rows owned by ``instance_id`` without mutating them."""
        runs = await self._orch.list_runs(instance_id)
        run_ids = [r.run_id for r in runs]
        submissions: list[RunSubmissionRecord] = []
        transitions: list[RunTransitionRecord] = []
        for rid in run_ids:
            submissions.extend(await self._orch.list_submissions(instance_id, rid))
            transitions.extend(await self._orch.list_transitions(instance_id, rid))
        effects = await self._orch.list_effects(instance_id)
        shards = await self._orch.list_shards(instance_id)
        credentials = await self._orch.list_credentials(instance_id)
        waits: list[WaitRecord] = []
        for rid in run_ids:
            waits.extend(await self._orch.list_waits(instance_id, rid))

        async with self._sessions() as session:
            bundles = [
                {
                    "evidence_id": r.evidence_id,
                    "instance_id": r.instance_id,
                    "run_id": r.run_id,
                    "attempt": r.attempt,
                    "status": r.status,
                    "bundle_sha256": r.bundle_sha256,
                    "document": deepcopy(r.document),
                    "completeness": deepcopy(r.completeness),
                    "started_at": _iso_utc(r.started_at),
                    "ended_at": _iso_utc(r.ended_at),
                    "finalized_at": _iso_utc(r.finalized_at),
                }
                for r in (
                    await session.execute(
                        select(EvidenceBundleRow).where(
                            EvidenceBundleRow.instance_id == instance_id
                        )
                    )
                )
                .scalars()
                .all()
            ]
            artifacts = [
                {
                    "artifact_id": r.artifact_id,
                    "instance_id": r.instance_id,
                    "run_id": r.run_id,
                    "attempt": r.attempt,
                    "evidence_id": r.evidence_id,
                    "shard_id": r.shard_id,
                    "artifact_type": r.artifact_type,
                    "uri": r.uri,
                    "storage_key": r.storage_key,
                    "size_bytes": r.size_bytes,
                    "digest": r.digest,
                    "status": r.status,
                    "sandbox_vm_id": r.sandbox_vm_id,
                }
                for r in (
                    await session.execute(
                        select(EvidenceArtifactRow).where(
                            EvidenceArtifactRow.instance_id == instance_id
                        )
                    )
                )
                .scalars()
                .all()
            ]
            proposal_refs = [
                {
                    "proposal_id": r.proposal_id,
                    "evidence_id": r.evidence_id,
                    "instance_id": r.instance_id,
                    "proposal_status": r.proposal_status,
                    "updated_at": _iso_utc(r.updated_at),
                }
                for r in (
                    await session.execute(
                        select(EvidenceProposalRefRow).where(
                            EvidenceProposalRefRow.instance_id == instance_id
                        )
                    )
                )
                .scalars()
                .all()
            ]
            uploads = [
                {
                    "upload_id": r.upload_id,
                    "instance_id": r.instance_id,
                    "run_id": r.run_id,
                    "attempt": r.attempt,
                    "shard_id": r.shard_id,
                    "state": r.state,
                    "retry_count": r.retry_count,
                    "error": deepcopy(r.error),
                }
                for r in (
                    await session.execute(
                        select(EvidenceUploadRow).where(
                            EvidenceUploadRow.instance_id == instance_id
                        )
                    )
                )
                .scalars()
                .all()
            ]
            events = [
                {
                    "event_id": r.event_id,
                    "instance_id": r.instance_id,
                    "source_connection": r.source_connection,
                    "event_type": r.event_type,
                    "repository_or_project": r.repository_or_project,
                    "status": r.status,
                    "received_at": r.received_at,
                    "created_at": r.created_at,
                }
                for r in (
                    await session.execute(
                        select(EventEnvelopeRow).where(
                            EventEnvelopeRow.instance_id == instance_id
                        )
                    )
                )
                .scalars()
                .all()
            ]
            outbox = [
                {
                    "outbox_id": r.outbox_id,
                    "instance_id": r.instance_id,
                    "event_id": r.event_id,
                    "intent_id": r.intent_id,
                    "run_id": r.run_id,
                    "status": r.status,
                    "attempts": r.attempts,
                    "max_attempts": r.max_attempts,
                    "last_error_code": r.last_error_code,
                    "created_at": r.created_at,
                    "dispatched_at": r.dispatched_at,
                }
                for r in (
                    await session.execute(
                        select(EventOutboxRow).where(
                            EventOutboxRow.instance_id == instance_id
                        )
                    )
                )
                .scalars()
                .all()
            ]
            dead_letters = [
                {
                    "dead_letter_id": r.dead_letter_id,
                    "instance_id": r.instance_id,
                    "event_id": r.event_id,
                    "source_connection": r.source_connection,
                    "reason_code": r.reason_code,
                    "retryable": r.retryable,
                    "replayed_at": r.replayed_at,
                    "created_at": r.created_at,
                }
                for r in (
                    await session.execute(
                        select(EventDeadLetterRow).where(
                            EventDeadLetterRow.instance_id == instance_id
                        )
                    )
                )
                .scalars()
                .all()
            ]
            checkpoints = [
                {
                    "connection_id": r.connection_id,
                    "instance_id": r.instance_id,
                    "high_watermark": r.high_watermark,
                    "in_flight": deepcopy(r.in_flight),
                    "version": r.version,
                    "updated_at": r.updated_at,
                }
                for r in (
                    await session.execute(
                        select(EventPollCheckpointRow).where(
                            EventPollCheckpointRow.instance_id == instance_id
                        )
                    )
                )
                .scalars()
                .all()
            ]
            source_states = [
                {
                    "connection_id": r.connection_id,
                    "instance_id": r.instance_id,
                    "enabled": r.enabled,
                    "reason": r.reason,
                    "updated_by": r.updated_by,
                    "updated_at": r.updated_at,
                }
                for r in (
                    await session.execute(
                        select(EventSourceStateRow).where(
                            EventSourceStateRow.instance_id == instance_id
                        )
                    )
                )
                .scalars()
                .all()
            ]
        return ProjectionSnapshot(
            runs=runs,
            submissions=submissions,
            transitions=transitions,
            effects=effects,
            shards=shards,
            credentials=credentials,
            waits=waits,
            bundles=bundles,
            artifacts=artifacts,
            proposal_refs=proposal_refs,
            uploads=uploads,
            events=events,
            outbox=outbox,
            dead_letters=dead_letters,
            checkpoints=checkpoints,
            source_states=source_states,
        )


def compute_projection_digest(snapshot: ProjectionSnapshot) -> Sha256Digest:
    """Compute a canonical digest over upstream rows for audit/reconciliation."""
    return canonical_sha256(
        {
            "runs": [r.model_dump(mode="json") for r in snapshot.runs],
            "bundles": snapshot.bundles,
            "artifacts": snapshot.artifacts,
            "proposal_refs": snapshot.proposal_refs,
        }
    )


__all__ = [
    "OPS_SCHEMA_REVISION",
    "InMemoryOpsStore",
    "OpsBase",
    "OpsProjectionReader",
    "OpsProjectionSource",
    "OpsStore",
    "ProjectionSnapshot",
    "SqlAlchemyOpsStore",
    "build_audit_record",
    "build_ops_async_engine",
    "compute_projection_digest",
]
