"""Per-engagement cost attribution and invoice reconciliation (FR-012-08).

Every cost record is bound to exactly one ``instance_id`` and one non-empty
``task_type``. Model costs in M0-M2 carry an explicit ``disabled``/``none``
route with ``0`` USD. Shared infrastructure, storage, network, and review
invoices are allocated explicitly and reconciled back to provider/review
invoices within a documented tolerance (NFR-012-02, AT-012-05).
"""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta

from pydantic import Field

from qaas.contracts.common import ContractModel, UtcTimestamp
from qaas.orchestration.models import (
    Clock,
    SystemClock,
    parse_iso,
    to_utc_iso,
)

from .errors import CrossInstanceOpsError, ReconciliationError
from .records import (
    CostCategory,
    CostRecord,
    CostSource,
    InvoiceRecord,
)
from .store import OpsProjectionSource, OpsStore, ProjectionSnapshot


class CostTolerance(ContractModel):
    """Documented reconciliation tolerances (NFR-012-02)."""

    amount_tolerance_usd: float = Field(default=0.01, ge=0, allow_inf_nan=False)
    ratio_tolerance: float = Field(default=1e-6, gt=0, allow_inf_nan=False)
    count_tolerance: int = Field(default=0, ge=0)


class InvoiceReconciliation(ContractModel):
    """Reconciliation of one invoice to its attributed cost rows."""

    invoice_id: str
    category: CostCategory
    invoice_amount_usd: float
    allocated_amount_usd: float
    residual_usd: float
    within_tolerance: bool


class CostReport(ContractModel):
    """Instance-scoped cost attribution and reconciliation report."""

    instance_id: str
    window_start: UtcTimestamp
    window_end: UtcTimestamp
    record_count: int = Field(ge=0)
    total_cost_usd: float = Field(ge=0)
    by_category: dict[str, float] = Field(default_factory=dict)
    by_task_type: dict[str, float] = Field(default_factory=dict)
    by_run: dict[str, float] = Field(default_factory=dict)
    by_proposal: dict[str, float] = Field(default_factory=dict)
    by_source: dict[str, float] = Field(default_factory=dict)
    model_cost_usd: float = Field(ge=0)
    model_route_labels: list[str] = Field(default_factory=list)
    invoice_reconciliations: list[InvoiceReconciliation] = Field(default_factory=list)
    uninvoiced_cost_usd: float = Field(ge=0)
    unattributed_cost_rows: list[str] = Field(default_factory=list)
    reconciled: bool


def _round_money(value: float) -> float:
    return round(value, 6)


class EconomicsEngine:
    """Attribute and reconcile engagement costs to one instance and task type."""

    def __init__(
        self,
        store: OpsStore,
        *,
        clock: Clock | None = None,
        tolerance: CostTolerance | None = None,
    ) -> None:
        """Initialize over an ops store with documented reconciliation tolerance."""
        self.store = store
        self.clock = clock or SystemClock()
        self.tolerance = tolerance or CostTolerance()

    async def record_cost(self, record: CostRecord) -> CostRecord:
        """Validate parent ownership and persist one attributed cost row."""
        projection = await self._load_projection(record.instance_id)
        if projection is not None and record.run_id is not None:
            known_runs = {r.run_id for r in projection.runs}
            if record.run_id not in known_runs:
                msg = (
                    f"cost row {record.cost_id} references unknown or foreign "
                    f"run {record.run_id}"
                )
                raise CrossInstanceOpsError(msg)
        invoices = await self.store.list_invoices(record.instance_id)
        if record.invoice_id is not None:
            invoice = next(
                (i for i in invoices if i.invoice_id == record.invoice_id), None
            )
            if invoice is None:
                msg = (
                    f"cost row {record.cost_id} references unknown "
                    f"invoice {record.invoice_id}"
                )
                raise ReconciliationError(msg)
            if invoice.category != record.category:
                msg = (
                    f"cost category {record.category} != "
                    f"invoice category {invoice.category}"
                )
                raise ReconciliationError(msg)
        return await self.store.save_cost_record(record)

    async def record_invoice(self, invoice: InvoiceRecord) -> InvoiceRecord:
        """Persist one provider or review invoice for an instance."""
        if parse_iso(invoice.period_end) < parse_iso(invoice.period_start):
            msg = "invoice period_end must be >= period_start"
            raise ValueError(msg)
        return await self.store.save_invoice(invoice)

    async def build_report(
        self, instance_id: str, *, window_hours: float = 720.0
    ) -> CostReport:
        """Build the per-instance and per-task-type cost reconciliation report."""
        now = self.clock.now_iso()
        start = to_utc_iso(parse_iso(now) - timedelta(hours=window_hours))
        all_costs = await self.store.list_cost_records(instance_id)
        all_invoices = await self.store.list_invoices(instance_id)
        projection = await self._load_projection(instance_id)
        known_runs = (
            {r.run_id for r in projection.runs} if projection is not None else None
        )

        costs = [
            c
            for c in all_costs
            if parse_iso(start) <= parse_iso(c.occurred_at) <= parse_iso(now)
        ]
        invoices = [
            i
            for i in all_invoices
            if parse_iso(i.period_start) <= parse_iso(now)
            and parse_iso(i.period_end) >= parse_iso(start)
        ]

        by_category: dict[str, float] = {c.value: 0.0 for c in CostCategory}
        by_task: dict[str, float] = defaultdict(float)
        by_run: dict[str, float] = defaultdict(float)
        by_proposal: dict[str, float] = defaultdict(float)
        by_source: dict[str, float] = {s.value: 0.0 for s in CostSource}
        by_invoice: dict[str, float] = defaultdict(float)
        route_labels: set[str] = set()
        model_cost = 0.0
        uninvoiced = 0.0
        unattributed: list[str] = []

        for cost in costs:
            if cost.instance_id != instance_id or not cost.task_type.strip():
                unattributed.append(cost.cost_id)
                continue
            if (
                known_runs is not None
                and cost.run_id is not None
                and cost.run_id not in known_runs
            ):
                unattributed.append(cost.cost_id)
                continue
            by_category[cost.category.value] += cost.amount_usd
            by_task[cost.task_type] += cost.amount_usd
            by_source[cost.source.value] += cost.amount_usd
            if cost.run_id is not None:
                by_run[cost.run_id] += cost.amount_usd
            if cost.proposal_id is not None:
                by_proposal[cost.proposal_id] += cost.amount_usd
            if cost.invoice_id is not None:
                by_invoice[cost.invoice_id] += cost.amount_usd
            else:
                uninvoiced += cost.amount_usd
            if cost.category == CostCategory.MODEL:
                model_cost += cost.amount_usd
                route_labels.add(cost.model_route.label())

        invoice_results: list[InvoiceReconciliation] = []
        for invoice in sorted(invoices, key=lambda i: i.invoice_id):
            allocated = by_invoice.get(invoice.invoice_id, 0.0)
            residual = round(invoice.amount_usd - allocated, 6)
            invoice_results.append(
                InvoiceReconciliation(
                    invoice_id=invoice.invoice_id,
                    category=invoice.category,
                    invoice_amount_usd=_round_money(invoice.amount_usd),
                    allocated_amount_usd=_round_money(allocated),
                    residual_usd=_round_money(residual),
                    within_tolerance=abs(residual)
                    <= self.tolerance.amount_tolerance_usd,
                )
            )

        reconciled = not unattributed and all(
            inv.within_tolerance for inv in invoice_results
        )
        return CostReport(
            instance_id=instance_id,
            window_start=start,
            window_end=now,
            record_count=len(costs),
            total_cost_usd=_round_money(sum(by_category.values())),
            by_category={k: _round_money(v) for k, v in sorted(by_category.items())},
            by_task_type={k: _round_money(v) for k, v in sorted(by_task.items())},
            by_run={k: _round_money(v) for k, v in sorted(by_run.items())},
            by_proposal={k: _round_money(v) for k, v in sorted(by_proposal.items())},
            by_source={k: _round_money(v) for k, v in sorted(by_source.items())},
            model_cost_usd=_round_money(model_cost),
            model_route_labels=sorted(route_labels),
            invoice_reconciliations=invoice_results,
            uninvoiced_cost_usd=_round_money(uninvoiced),
            unattributed_cost_rows=sorted(unattributed),
            reconciled=reconciled,
        )

    async def reconcile_report(self, report: CostReport) -> list[str]:
        """Recompute a cost report from raw rows and return any discrepancies."""
        fresh = await self.build_report(
            report.instance_id,
            window_hours=max(
                0.001,
                (
                    parse_iso(report.window_end) - parse_iso(report.window_start)
                ).total_seconds()
                / 3600.0,
            ),
        )
        discrepancies: list[str] = []
        if (
            abs(fresh.total_cost_usd - report.total_cost_usd)
            > self.tolerance.amount_tolerance_usd
        ):
            discrepancies.append(
                f"total_cost_usd {report.total_cost_usd} != {fresh.total_cost_usd}"
            )
        for field in (
            "by_category",
            "by_task_type",
            "by_run",
            "by_proposal",
            "by_source",
        ):
            left = getattr(report, field)
            right = getattr(fresh, field)
            for key in sorted(set(left) | set(right)):
                if (
                    abs(left.get(key, 0.0) - right.get(key, 0.0))
                    > self.tolerance.amount_tolerance_usd
                ):
                    discrepancies.append(
                        f"{field}[{key}] {left.get(key)} != {right.get(key)}"
                    )
        return discrepancies

    async def _load_projection(self, instance_id: str) -> ProjectionSnapshot | None:
        if isinstance(self.store, OpsProjectionSource):
            return await self.store.load_projection(instance_id)
        return None


__all__ = [
    "CostReport",
    "CostTolerance",
    "EconomicsEngine",
    "InvoiceReconciliation",
]
