"""Per-engagement cost attribution and invoice reconciliation (FR-012-08).

Every cost record is bound to exactly one ``instance_id`` and one non-empty
``task_type``. Model costs in M0-M2 carry an explicit ``disabled``/``none``
route with ``0`` USD. Shared infrastructure, storage, network, and review
invoices are allocated explicitly and reconciled back to provider/review
invoices within a documented tolerance (NFR-012-02, AT-012-05).
"""

from __future__ import annotations

import math
from collections import defaultdict
from datetime import timedelta

from pydantic import Field, field_validator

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
    invoice_amount_usd: float = Field(allow_inf_nan=False)
    allocated_amount_usd: float = Field(allow_inf_nan=False)
    residual_usd: float = Field(allow_inf_nan=False)
    within_tolerance: bool


class CostReport(ContractModel):
    """Instance-scoped cost attribution and reconciliation report."""

    instance_id: str
    window_start: UtcTimestamp
    window_end: UtcTimestamp
    record_count: int = Field(ge=0)
    total_cost_usd: float = Field(ge=0, allow_inf_nan=False)
    by_category: dict[str, float] = Field(default_factory=dict)
    by_task_type: dict[str, float] = Field(default_factory=dict)
    by_run: dict[str, float] = Field(default_factory=dict)
    by_proposal: dict[str, float] = Field(default_factory=dict)
    by_source: dict[str, float] = Field(default_factory=dict)
    model_cost_usd: float = Field(ge=0, allow_inf_nan=False)
    model_route_labels: list[str] = Field(default_factory=list)
    invoice_reconciliations: list[InvoiceReconciliation] = Field(default_factory=list)
    uninvoiced_cost_usd: float = Field(ge=0, allow_inf_nan=False)
    unattributed_cost_rows: list[str] = Field(default_factory=list)
    reconciled: bool

    @field_validator(
        "by_category",
        "by_task_type",
        "by_run",
        "by_proposal",
        "by_source",
    )
    @classmethod
    def _check_finite_map(cls, value: dict[str, float]) -> dict[str, float]:
        for key, item in value.items():
            if not math.isfinite(item):
                msg = f"cost report entry {key!r} must be finite"
                raise ValueError(msg)
        return value


def _round_money(value: float) -> float:
    if not math.isfinite(value):
        msg = f"cost amount overflowed to non-finite value {value!r}"
        raise ReconciliationError(msg)
    return round(value, 6)


def _finite_sum(values: list[float], label: str) -> float:
    try:
        total = math.fsum(values)
    except OverflowError as exc:
        msg = f"cost overflow: {label} exceeded finite float range"
        raise ReconciliationError(msg) from exc
    if not math.isfinite(total):
        msg = f"cost overflow: {label} is not finite"
        raise ReconciliationError(msg)
    return _round_money(total)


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
        if projection is not None:
            if record.run_id is not None:
                known_runs = {r.run_id for r in projection.runs}
                if record.run_id not in known_runs:
                    msg = (
                        f"cost row {record.cost_id} references unknown or foreign "
                        f"run {record.run_id}"
                    )
                    raise CrossInstanceOpsError(msg)
            if record.proposal_id is not None:
                refs = [
                    p
                    for p in projection.proposal_refs
                    if p["proposal_id"] == record.proposal_id
                ]
                if not refs:
                    msg = (
                        f"cost row {record.cost_id} references unknown or "
                        f"foreign proposal {record.proposal_id}"
                    )
                    raise CrossInstanceOpsError(msg)
                if record.run_id is not None:
                    bundle = next(
                        (
                            b
                            for b in projection.bundles
                            if b["evidence_id"] == refs[0]["evidence_id"]
                        ),
                        None,
                    )
                    if bundle is not None and bundle["run_id"] != record.run_id:
                        msg = (
                            f"proposal {record.proposal_id} does not belong "
                            f"to run {record.run_id}"
                        )
                        raise ReconciliationError(msg)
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
            if not (
                parse_iso(invoice.period_start)
                <= parse_iso(record.occurred_at)
                <= parse_iso(invoice.period_end)
            ):
                msg = (
                    f"cost occurred_at {record.occurred_at} is outside invoice "
                    f"period [{invoice.period_start}, {invoice.period_end}]"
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
        self,
        instance_id: str,
        *,
        window_hours: float = 720.0,
        window_start: str | None = None,
        window_end: str | None = None,
    ) -> CostReport:
        """Build the cost report anchored to explicit or trailing window bounds."""
        end = window_end or self.clock.now_iso()
        start = window_start or to_utc_iso(
            parse_iso(end) - timedelta(hours=window_hours)
        )
        if parse_iso(end) < parse_iso(start):
            msg = "window_end must be >= window_start"
            raise ValueError(msg)
        all_costs = await self.store.list_cost_records(instance_id)
        all_invoices = await self.store.list_invoices(instance_id)
        projection = await self._load_projection(instance_id)
        known_runs = (
            {r.run_id for r in projection.runs} if projection is not None else None
        )

        costs = [
            c
            for c in all_costs
            if parse_iso(start) <= parse_iso(c.occurred_at) <= parse_iso(end)
        ]
        invoices = [
            i
            for i in all_invoices
            if parse_iso(i.period_start) <= parse_iso(end)
            and parse_iso(i.period_end) >= parse_iso(start)
        ]

        cat_amounts: dict[str, list[float]] = {c.value: [] for c in CostCategory}
        task_amounts: dict[str, list[float]] = defaultdict(list)
        run_amounts: dict[str, list[float]] = defaultdict(list)
        proposal_amounts: dict[str, list[float]] = defaultdict(list)
        source_amounts: dict[str, list[float]] = {s.value: [] for s in CostSource}
        invoice_amounts: dict[str, list[float]] = defaultdict(list)
        route_labels: set[str] = set()
        model_amounts: list[float] = []
        uninvoiced_amounts: list[float] = []
        unattributed: list[str] = []

        for cost in costs:
            if (
                cost.instance_id != instance_id
                or not cost.task_type.strip()
                or not math.isfinite(cost.amount_usd)
            ):
                unattributed.append(cost.cost_id)
                continue
            if (
                known_runs is not None
                and cost.run_id is not None
                and cost.run_id not in known_runs
            ):
                unattributed.append(cost.cost_id)
                continue
            cat_amounts[cost.category.value].append(cost.amount_usd)
            task_amounts[cost.task_type].append(cost.amount_usd)
            source_amounts[cost.source.value].append(cost.amount_usd)
            if cost.run_id is not None:
                run_amounts[cost.run_id].append(cost.amount_usd)
            if cost.proposal_id is not None:
                proposal_amounts[cost.proposal_id].append(cost.amount_usd)
            if cost.invoice_id is not None:
                invoice_amounts[cost.invoice_id].append(cost.amount_usd)
            else:
                uninvoiced_amounts.append(cost.amount_usd)
            if cost.category == CostCategory.MODEL:
                model_amounts.append(cost.amount_usd)
                route_labels.add(cost.model_route.label())

        by_category = {
            k: _finite_sum(v, f"category {k}") for k, v in sorted(cat_amounts.items())
        }
        by_task = {
            k: _finite_sum(v, f"task {k}") for k, v in sorted(task_amounts.items())
        }
        by_run = {k: _finite_sum(v, f"run {k}") for k, v in sorted(run_amounts.items())}
        by_proposal = {
            k: _finite_sum(v, f"proposal {k}")
            for k, v in sorted(proposal_amounts.items())
        }
        by_source = {
            k: _finite_sum(v, f"source {k}") for k, v in sorted(source_amounts.items())
        }
        by_invoice = {
            k: _finite_sum(v, f"invoice {k}")
            for k, v in sorted(invoice_amounts.items())
        }

        invoice_results: list[InvoiceReconciliation] = []
        for invoice in sorted(invoices, key=lambda i: i.invoice_id):
            allocated = by_invoice.get(invoice.invoice_id, 0.0)
            residual = _round_money(invoice.amount_usd - allocated)
            invoice_results.append(
                InvoiceReconciliation(
                    invoice_id=invoice.invoice_id,
                    category=invoice.category,
                    invoice_amount_usd=_round_money(invoice.amount_usd),
                    allocated_amount_usd=_round_money(allocated),
                    residual_usd=residual,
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
            window_end=end,
            record_count=len(costs),
            total_cost_usd=_finite_sum(list(by_category.values()), "total_cost_usd"),
            by_category=by_category,
            by_task_type=by_task,
            by_run=by_run,
            by_proposal=by_proposal,
            by_source=by_source,
            model_cost_usd=_finite_sum(model_amounts, "model_cost_usd"),
            model_route_labels=sorted(route_labels),
            invoice_reconciliations=invoice_results,
            uninvoiced_cost_usd=_finite_sum(uninvoiced_amounts, "uninvoiced_cost_usd"),
            unattributed_cost_rows=sorted(unattributed),
            reconciled=reconciled,
        )

    async def reconcile_report(self, report: CostReport) -> list[str]:
        """Recompute a cost report over its exact window and return discrepancies."""
        fresh = await self.build_report(
            report.instance_id,
            window_start=report.window_start,
            window_end=report.window_end,
        )
        discrepancies: list[str] = []
        if report.record_count != fresh.record_count:
            discrepancies.append(
                f"record_count {report.record_count} != {fresh.record_count}"
            )
        if report.reconciled != fresh.reconciled:
            discrepancies.append(
                f"reconciled {report.reconciled} != {fresh.reconciled}"
            )
        for scalar in (
            "total_cost_usd",
            "model_cost_usd",
            "uninvoiced_cost_usd",
        ):
            left_val = getattr(report, scalar)
            right_val = getattr(fresh, scalar)
            if abs(left_val - right_val) > self.tolerance.amount_tolerance_usd:
                discrepancies.append(f"{scalar} {left_val} != {right_val}")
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
