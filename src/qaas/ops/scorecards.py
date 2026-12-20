"""QE practice and delivery outcome scorecards with explicit denominators.

Implements FR-012-09, FR-012-10, and NFR-012-02 (AT-012-05):

- Flake rate, proposal acceptance rate, and cost per accepted proposal carry
  explicit numerator/denominator counts and denominator definitions. Zero
  denominators yield ``value=None`` and ``status="insufficient_data"`` — never
  division by zero or fabricated ratios.
- Segments cover repository, task type, execution profile, model route, and
  autonomy level.
- Every outcome claim is labeled ``observed``, ``platform_contributed``, or
  ``estimated`` and retains its baseline, cohort, confounders, absolute counts,
  and client-owned assumptions.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from enum import StrEnum
from typing import Any

from pydantic import Field

from qaas.contracts.common import ContractModel, RunState, ShardStatus, UtcTimestamp
from qaas.evidence.models import ACCEPTED_PROPOSAL_STATUSES, ACTIVE_PROPOSAL_STATUSES
from qaas.orchestration.models import (
    Clock,
    SystemClock,
    parse_iso,
    to_utc_iso,
)

from .correlation import ModelRoute
from .economics import CostReport, CostTolerance, EconomicsEngine
from .errors import ReconciliationError
from .records import OutcomeClaim, RatioMetric
from .store import OpsProjectionSource, OpsStore, ProjectionSnapshot

FLAKE_DENOMINATOR_DEFINITION = (
    "terminal non-cancelled shard executions in the cohort (cancelled and "
    "infrastructure_failed excluded); numerator = non-infrastructure failed "
    "shard executions that passed on a later attempt of the same shard identity"
)
ACCEPTANCE_DENOMINATOR_DEFINITION = (
    "proposals with a terminal independent review outcome (accepted, promoted, "
    "or rejected) in the cohort; draft/validated/qualified pending proposals "
    "are excluded"
)
COST_PER_ACCEPTED_DENOMINATOR_DEFINITION = (
    "count of accepted or promoted proposals in the cohort; numerator = total "
    "attributed USD cost (infrastructure, execution, storage, network, model, "
    "consultant_review, client_review) for the cohort"
)
TERMINAL_RATE_DENOMINATOR_DEFINITION = (
    "all orchestration_runs created in the cohort window; numerator = runs in "
    "PROPOSED, REJECTED, FAILED, CANCELLED, or QUARANTINED"
)
COMPLETENESS_DENOMINATOR_DEFINITION = (
    "all evidence_bundles finalized in the cohort window; numerator = bundles "
    "with completeness.complete == true"
)

_NON_FLAKE_EXCLUDED = frozenset(
    {ShardStatus.CANCELLED, ShardStatus.INFRASTRUCTURE_FAILED}
)


class SegmentDimension(StrEnum):
    """Supported scorecard segmentation dimensions (FR-012-09)."""

    REPOSITORY = "repository"
    TASK = "task"
    PROFILE = "profile"
    MODEL = "model"
    AUTONOMY = "autonomy"


class SegmentTuple(ContractModel):
    """Composite cohort key for one engagement slice."""

    repository: str = Field(min_length=1)
    task_type: str = Field(min_length=1)
    profile: str = Field(min_length=1)
    model_route: str = Field(min_length=1)
    autonomy_level: str = Field(min_length=1)

    def dimension_value(self, dimension: SegmentDimension) -> str:
        """Return the segment value for one dimension."""
        return {
            SegmentDimension.REPOSITORY: self.repository,
            SegmentDimension.TASK: self.task_type,
            SegmentDimension.PROFILE: self.profile,
            SegmentDimension.MODEL: self.model_route,
            SegmentDimension.AUTONOMY: self.autonomy_level,
        }[dimension]


class SegmentScorecard(ContractModel):
    """Health, QE practice, and unit-cost metrics for one cohort."""

    segment: SegmentTuple
    total_runs: int = Field(ge=0)
    terminal_runs: int = Field(ge=0)
    terminal_state_rate: RatioMetric
    complete_bundles: int = Field(ge=0)
    total_bundles: int = Field(ge=0)
    artifact_completeness_rate: RatioMetric
    shard_executions: int = Field(ge=0)
    flaky_shard_executions: int = Field(ge=0)
    flake_rate: RatioMetric
    reviewed_proposals: int = Field(ge=0)
    accepted_proposals: int = Field(ge=0)
    rejected_proposals: int = Field(ge=0)
    acceptance_rate: RatioMetric
    total_cost_usd: float = Field(ge=0)
    cost_per_accepted_proposal: RatioMetric


class HealthSummary(ContractModel):
    """Instance-wide health totals reconciled to upstream records."""

    total_runs: int = Field(ge=0)
    terminal_runs: int = Field(ge=0)
    terminal_state_rate: RatioMetric
    total_bundles: int = Field(ge=0)
    complete_bundles: int = Field(ge=0)
    artifact_completeness_rate: RatioMetric
    shard_executions: int = Field(ge=0)
    flaky_shard_executions: int = Field(ge=0)
    reviewed_proposals: int = Field(ge=0)
    accepted_proposals: int = Field(ge=0)
    pending_proposals: int = Field(ge=0)
    mean_review_latency_seconds: float = Field(ge=0)


class ScorecardReconciliation(ContractModel):
    """NFR-012-02 reconciliation verdict with documented tolerances."""

    matched: bool
    discrepancies: list[str] = Field(default_factory=list)
    tolerance: CostTolerance


class ScorecardReport(ContractModel):
    """Versioned engagement scorecard export combining health, QE, and cost."""

    schema_version: str = "1.0.0"
    instance_id: str
    window_start: UtcTimestamp
    window_end: UtcTimestamp
    overall: SegmentScorecard
    by_repository: list[SegmentScorecard] = Field(default_factory=list)
    by_task: list[SegmentScorecard] = Field(default_factory=list)
    by_profile: list[SegmentScorecard] = Field(default_factory=list)
    by_model: list[SegmentScorecard] = Field(default_factory=list)
    by_autonomy: list[SegmentScorecard] = Field(default_factory=list)
    health: HealthSummary
    cost_report: CostReport
    claims: list[OutcomeClaim] = Field(default_factory=list)
    reconciliation: ScorecardReconciliation


class _ProposalFact(ContractModel):
    proposal_id: str
    run_id: str
    segment: SegmentTuple
    status: str
    proposed_at: str
    decided_at: str | None
    latency_seconds: float | None


class _RunFacts(ContractModel):
    runs: list[Any] = Field(default_factory=list)
    run_segments: dict[str, SegmentTuple] = Field(default_factory=dict)
    shards_by_run: dict[str, list[Any]] = Field(default_factory=dict)
    bundles_by_run: dict[str, list[dict[str, Any]]] = Field(default_factory=dict)
    proposals: list[_ProposalFact] = Field(default_factory=list)
    cost_by_run: dict[str, float] = Field(default_factory=dict)
    unassigned_cost_usd: float = 0.0


class ScorecardEngine:
    """Compute segmented QE/delivery scorecards and reconcile to raw records."""

    def __init__(
        self,
        store: OpsStore,
        *,
        economics: EconomicsEngine | None = None,
        clock: Clock | None = None,
        tolerance: CostTolerance | None = None,
    ) -> None:
        """Initialize over an ops store with shared reconciliation tolerances."""
        self.store = store
        self.tolerance = tolerance or CostTolerance()
        self.economics = economics or EconomicsEngine(
            store, clock=clock, tolerance=self.tolerance
        )
        self.clock = clock or SystemClock()

    async def record_claim(self, claim: OutcomeClaim) -> OutcomeClaim:
        """Validate and persist an outcome claim, checking observed counts."""
        if claim.label.value == "observed":
            projection = await self._load_projection(claim.instance_id)
            if projection is not None:
                facts = self._extract_facts(
                    projection,
                    await self.store.list_cost_records(claim.instance_id),
                    await self.store.list_review_decisions(claim.instance_id),
                    await self.store.list_identity_links(claim.instance_id),
                    await self.store.list_model_calls(claim.instance_id),
                )
                expected = self._observed_count(claim.metric, facts)
                if expected is not None and (
                    abs(expected - claim.absolute_numerator)
                    > self.tolerance.count_tolerance
                ):
                    msg = (
                        f"observed claim numerator {claim.absolute_numerator} "
                        f"does not match underlying records ({expected})"
                    )
                    raise ReconciliationError(msg)
        return await self.store.save_outcome_claim(claim)

    async def build_report(
        self, instance_id: str, *, window_hours: float = 720.0
    ) -> ScorecardReport:
        """Build the segmented scorecard report and run NFR-012-02 checks."""
        now = self.clock.now_iso()
        start = to_utc_iso(parse_iso(now) - timedelta(hours=window_hours))
        projection = await self._load_projection(instance_id)
        costs = await self.store.list_cost_records(instance_id)
        reviews = await self.store.list_review_decisions(instance_id)
        contexts = await self.store.list_identity_links(instance_id)
        calls = await self.store.list_model_calls(instance_id)
        claims = [
            c
            for c in await self.store.list_outcome_claims(instance_id)
            if parse_iso(start) <= parse_iso(c.created_at) <= parse_iso(now)
        ]

        facts = self._extract_facts(
            projection, costs, reviews, contexts, calls, start=start, end=now
        )
        overall = self._score_segment(
            SegmentTuple(
                repository="*",
                task_type="*",
                profile="*",
                model_route="*",
                autonomy_level="*",
            ),
            facts,
        )
        cost_report = await self.economics.build_report(
            instance_id, window_hours=window_hours
        )
        health = self._health_summary(facts)
        report = ScorecardReport(
            instance_id=instance_id,
            window_start=start,
            window_end=now,
            overall=overall,
            by_repository=self._segment_by(facts, SegmentDimension.REPOSITORY),
            by_task=self._segment_by(facts, SegmentDimension.TASK),
            by_profile=self._segment_by(facts, SegmentDimension.PROFILE),
            by_model=self._segment_by(facts, SegmentDimension.MODEL),
            by_autonomy=self._segment_by(facts, SegmentDimension.AUTONOMY),
            health=health,
            cost_report=cost_report,
            claims=claims,
            reconciliation=ScorecardReconciliation(
                matched=True, tolerance=self.tolerance
            ),
        )
        reconciliation = self.reconcile(report, facts, cost_report)
        return report.model_copy(update={"reconciliation": reconciliation})

    def _all_cards(self, report: ScorecardReport) -> list[SegmentScorecard]:
        return [
            report.overall,
            *report.by_repository,
            *report.by_task,
            *report.by_profile,
            *report.by_model,
            *report.by_autonomy,
        ]

    def reconcile(
        self,
        report: ScorecardReport,
        facts: _RunFacts,
        cost_report: CostReport,
    ) -> ScorecardReconciliation:
        """Reconcile scorecard totals against raw run/artifact/review/cost rows."""
        discrepancies: list[str] = []
        recomputed = self._score_segment(report.overall.segment, facts)
        if (
            abs(
                report.health.terminal_runs
                - len([r for r in facts.runs if r.state.value in _TERMINAL_VALUES])
            )
            > self.tolerance.count_tolerance
        ):
            discrepancies.append("health.terminal_runs mismatch")
        if report.health.total_runs != len(facts.runs):
            discrepancies.append(
                f"health.total_runs {report.health.total_runs} != {len(facts.runs)}"
            )
        if report.health.shard_executions != recomputed.shard_executions:
            discrepancies.append("health.shard_executions mismatch")
        if report.health.flaky_shard_executions != recomputed.flaky_shard_executions:
            discrepancies.append("health.flaky_shard_executions mismatch")
        if report.health.reviewed_proposals != recomputed.reviewed_proposals:
            discrepancies.append("health.reviewed_proposals mismatch")
        if report.health.accepted_proposals != recomputed.accepted_proposals:
            discrepancies.append("health.accepted_proposals mismatch")
        if (
            abs(report.cost_report.total_cost_usd - cost_report.total_cost_usd)
            > self.tolerance.amount_tolerance_usd
        ):
            discrepancies.append("cost_report.total_cost_usd mismatch")
        if not cost_report.reconciled:
            discrepancies.append(
                "cost_report failed invoice/attribution reconciliation"
            )
        for segment_card in self._all_cards(report):
            self._check_ratio(segment_card.flake_rate, discrepancies, "flake_rate")
            self._check_ratio(
                segment_card.acceptance_rate, discrepancies, "acceptance_rate"
            )
            self._check_ratio(
                segment_card.cost_per_accepted_proposal,
                discrepancies,
                "cost_per_accepted_proposal",
            )
        return ScorecardReconciliation(
            matched=not discrepancies,
            discrepancies=discrepancies,
            tolerance=self.tolerance,
        )

    async def assert_reconciled(self, report: ScorecardReport) -> None:
        """Recompute NFR-012-02 checks from raw records and fail on any drift."""
        projection = await self._load_projection(report.instance_id)
        facts = self._extract_facts(
            projection,
            await self.store.list_cost_records(report.instance_id),
            await self.store.list_review_decisions(report.instance_id),
            await self.store.list_identity_links(report.instance_id),
            await self.store.list_model_calls(report.instance_id),
            start=report.window_start,
            end=report.window_end,
        )
        reconciliation = self.reconcile(report, facts, report.cost_report)
        if not reconciliation.matched:
            msg = "scorecard reconciliation failed: " + "; ".join(
                reconciliation.discrepancies
            )
            raise ReconciliationError(msg)

    def _check_ratio(
        self, metric: RatioMetric, discrepancies: list[str], label: str
    ) -> None:
        if metric.denominator <= 0:
            if metric.value is not None or metric.status != "insufficient_data":
                discrepancies.append(f"{label} zero denominator must be null")
            return
        expected = metric.numerator / metric.denominator
        if (
            metric.value is None
            or abs(metric.value - expected) > self.tolerance.ratio_tolerance
        ):
            discrepancies.append(f"{label} ratio mismatch")

    def _extract_facts(
        self,
        projection: ProjectionSnapshot,
        costs: list[Any],
        reviews: list[Any],
        contexts: list[Any],
        calls: list[Any],
        *,
        start: str | None = None,
        end: str | None = None,
    ) -> _RunFacts:
        route_by_run: dict[str, str] = {}
        for ctx in contexts:
            if ctx.run_id:
                route_by_run[ctx.run_id] = ctx.model_route.label()
        for call in calls:
            route_by_run[call.run_id] = call.model_route.label()

        task_by_run: dict[str, str] = {}
        autonomy_by_run: dict[str, str] = {}
        cost_by_run: dict[str, float] = defaultdict(float)
        unassigned_cost = 0.0
        for cost in costs:
            if (
                start
                and end
                and not (
                    parse_iso(start) <= parse_iso(cost.occurred_at) <= parse_iso(end)
                )
            ):
                continue
            if cost.run_id:
                cost_by_run[cost.run_id] += cost.amount_usd
                task_by_run.setdefault(cost.run_id, cost.task_type)
                autonomy_by_run.setdefault(cost.run_id, cost.autonomy_level)
            else:
                unassigned_cost += cost.amount_usd

        runs = [
            r
            for r in projection.runs
            if (start is None or parse_iso(r.created_at) >= parse_iso(start))
            and (end is None or parse_iso(r.created_at) <= parse_iso(end))
        ]
        run_segments: dict[str, SegmentTuple] = {}
        for run in runs:
            spec = run.run_spec
            source = spec.get("source") or {}
            exec_profile = spec.get("execution_profile") or {}
            profile_label = str(exec_profile.get("profile_id", "unknown"))
            if exec_profile.get("version"):
                profile_label = f"{profile_label}@{exec_profile['version']}"
            autonomy = autonomy_by_run.get(
                run.run_id,
                str(
                    spec.get("autonomy_level")
                    or ("A2" if spec.get("authoring_profile") else "A1")
                ),
            )
            run_segments[run.run_id] = SegmentTuple(
                repository=str(source.get("repository", "unknown")),
                task_type=task_by_run.get(
                    run.run_id, str(spec.get("playbook", "unknown"))
                ),
                profile=profile_label,
                model_route=route_by_run.get(run.run_id, ModelRoute.disabled().label()),
                autonomy_level=autonomy,
            )

        shards_by_run: dict[str, list[Any]] = defaultdict(list)
        for shard in projection.shards:
            if shard.run_id in run_segments:
                shards_by_run[shard.run_id].append(shard)

        bundles_by_run: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for bundle in projection.bundles:
            if bundle["run_id"] in run_segments and (
                start is None or parse_iso(bundle["finalized_at"]) >= parse_iso(start)
            ):
                bundles_by_run[bundle["run_id"]].append(bundle)

        run_by_id = {r.run_id: r for r in runs}
        review_by_proposal = {r.proposal_id: r for r in reviews}
        transition_proposed: dict[str, str] = {}
        for tr in projection.transitions:
            if tr.to_state == RunState.PROPOSED:
                transition_proposed[tr.run_id] = tr.occurred_at

        proposals: list[_ProposalFact] = []
        seen_proposals: set[str] = set()
        for ref in projection.proposal_refs:
            if ref["proposal_id"] in seen_proposals:
                continue
            ref_bundle: dict[str, Any] | None = next(
                (
                    b
                    for b in projection.bundles
                    if b["evidence_id"] == ref["evidence_id"]
                ),
                None,
            )
            if ref_bundle is None or ref_bundle["run_id"] not in run_segments:
                continue
            seen_proposals.add(ref["proposal_id"])
            run_id = ref_bundle["run_id"]
            review = review_by_proposal.get(ref["proposal_id"])
            status = ref["proposal_status"]
            proposed_at = transition_proposed.get(run_id) or ref["updated_at"]
            decided_at = (
                review.decided_at
                if review
                else (
                    ref["updated_at"]
                    if status not in ACTIVE_PROPOSAL_STATUSES
                    else None
                )
            )
            if status in ACTIVE_PROPOSAL_STATUSES:
                status = "pending"
            latency = (
                max(
                    0.0,
                    (parse_iso(decided_at) - parse_iso(proposed_at)).total_seconds(),
                )
                if decided_at
                else None
            )
            proposals.append(
                _ProposalFact(
                    proposal_id=ref["proposal_id"],
                    run_id=run_id,
                    segment=run_segments[run_id],
                    status=status,
                    proposed_at=proposed_at,
                    decided_at=decided_at,
                    latency_seconds=latency,
                )
            )
        _ = run_by_id
        return _RunFacts(
            runs=runs,
            run_segments=run_segments,
            shards_by_run=dict(shards_by_run),
            bundles_by_run=dict(bundles_by_run),
            proposals=proposals,
            cost_by_run=dict(cost_by_run),
            unassigned_cost_usd=unassigned_cost,
        )

    def _health_summary(self, facts: _RunFacts) -> HealthSummary:
        card = self._score_segment(
            SegmentTuple(
                repository="*",
                task_type="*",
                profile="*",
                model_route="*",
                autonomy_level="*",
            ),
            facts,
        )
        latencies = [
            p.latency_seconds for p in facts.proposals if p.latency_seconds is not None
        ]
        pending = sum(1 for p in facts.proposals if p.status == "pending")
        return HealthSummary(
            total_runs=card.total_runs,
            terminal_runs=card.terminal_runs,
            terminal_state_rate=card.terminal_state_rate,
            total_bundles=card.total_bundles,
            complete_bundles=card.complete_bundles,
            artifact_completeness_rate=card.artifact_completeness_rate,
            shard_executions=card.shard_executions,
            flaky_shard_executions=card.flaky_shard_executions,
            reviewed_proposals=card.reviewed_proposals,
            accepted_proposals=card.accepted_proposals,
            pending_proposals=pending,
            mean_review_latency_seconds=(
                sum(latencies) / len(latencies) if latencies else 0.0
            ),
        )

    def _segment_by(
        self, facts: _RunFacts, dimension: SegmentDimension
    ) -> list[SegmentScorecard]:
        buckets: dict[str, _RunFacts] = {}
        for run in facts.runs:
            seg = facts.run_segments[run.run_id]
            value = seg.dimension_value(dimension)
            bucket = buckets.setdefault(value, _RunFacts())
            bucket.runs.append(run)
            bucket.run_segments[run.run_id] = seg
            if run.run_id in facts.shards_by_run:
                bucket.shards_by_run[run.run_id] = facts.shards_by_run[run.run_id]
            if run.run_id in facts.bundles_by_run:
                bucket.bundles_by_run[run.run_id] = facts.bundles_by_run[run.run_id]
            if run.run_id in facts.cost_by_run:
                bucket.cost_by_run[run.run_id] = facts.cost_by_run[run.run_id]
        for proposal in facts.proposals:
            value = proposal.segment.dimension_value(dimension)
            bucket = buckets.setdefault(value, _RunFacts())
            bucket.proposals.append(proposal)
        return [
            self._score_segment(
                SegmentTuple(
                    repository=(
                        value if dimension == SegmentDimension.REPOSITORY else "*"
                    ),
                    task_type=value if dimension == SegmentDimension.TASK else "*",
                    profile=value if dimension == SegmentDimension.PROFILE else "*",
                    model_route=value if dimension == SegmentDimension.MODEL else "*",
                    autonomy_level=(
                        value if dimension == SegmentDimension.AUTONOMY else "*"
                    ),
                ),
                buckets[value],
            )
            for value in sorted(buckets)
        ]

    def _score_segment(
        self, segment: SegmentTuple, facts: _RunFacts
    ) -> SegmentScorecard:
        runs = facts.runs
        run_ids = {r.run_id for r in runs}
        terminal = [r for r in runs if r.state.value in _TERMINAL_VALUES]
        bundles = [b for rid in run_ids for b in facts.bundles_by_run.get(rid, [])]
        complete_bundles = sum(
            1 for b in bundles if bool(b["completeness"].get("complete"))
        )
        shards = [s for rid in run_ids for s in facts.shards_by_run.get(rid, [])]
        eligible = [
            s
            for s in shards
            if s.classification not in _NON_FLAKE_EXCLUDED
            and s.classification is not None
        ]
        flaky = self._count_flakes(eligible)
        proposals = [p for p in facts.proposals if p.run_id in run_ids]
        reviewed = [p for p in proposals if p.status != "pending"]
        accepted = [p for p in reviewed if p.status in ACCEPTED_PROPOSAL_STATUSES]
        rejected = [p for p in reviewed if p.status == "rejected"]
        cost = sum(facts.cost_by_run.get(rid, 0.0) for rid in run_ids)
        if segment.repository == "*":
            cost += facts.unassigned_cost_usd

        return SegmentScorecard(
            segment=segment,
            total_runs=len(runs),
            terminal_runs=len(terminal),
            terminal_state_rate=RatioMetric.compute(
                numerator=len(terminal),
                denominator=len(runs),
                denominator_definition=TERMINAL_RATE_DENOMINATOR_DEFINITION,
            ),
            complete_bundles=complete_bundles,
            total_bundles=len(bundles),
            artifact_completeness_rate=RatioMetric.compute(
                numerator=complete_bundles,
                denominator=len(bundles),
                denominator_definition=COMPLETENESS_DENOMINATOR_DEFINITION,
            ),
            shard_executions=len(eligible),
            flaky_shard_executions=flaky,
            flake_rate=RatioMetric.compute(
                numerator=flaky,
                denominator=len(eligible),
                denominator_definition=FLAKE_DENOMINATOR_DEFINITION,
            ),
            reviewed_proposals=len(reviewed),
            accepted_proposals=len(accepted),
            rejected_proposals=len(rejected),
            acceptance_rate=RatioMetric.compute(
                numerator=len(accepted),
                denominator=len(reviewed),
                denominator_definition=ACCEPTANCE_DENOMINATOR_DEFINITION,
            ),
            total_cost_usd=round(cost, 6),
            cost_per_accepted_proposal=RatioMetric.compute(
                numerator=round(cost, 6),
                denominator=len(accepted),
                denominator_definition=COST_PER_ACCEPTED_DENOMINATOR_DEFINITION,
            ),
        )

    @staticmethod
    def _count_flakes(eligible: list[Any]) -> int:
        by_shard: dict[tuple[str, str], list[Any]] = defaultdict(list)
        flaky = 0
        for shard in eligible:
            if (shard.cleanup_stats or {}).get("flaky_count", 0) > 0:
                flaky += 1
            by_shard[(shard.run_id, shard.shard_id)].append(shard)
        for attempts in by_shard.values():
            attempts.sort(key=lambda s: s.attempt)
            failed_test = False
            for shard in attempts:
                if shard.classification == ShardStatus.FAILED:
                    failed_test = True
                elif shard.classification == ShardStatus.PASSED and failed_test:
                    flaky += 1
                    failed_test = False
        return flaky

    @staticmethod
    def _observed_count(metric: str, facts: _RunFacts) -> int | None:
        if metric in ("accepted_proposals", "accepted_proposal_count"):
            return sum(
                1 for p in facts.proposals if p.status in ACCEPTED_PROPOSAL_STATUSES
            )
        if metric in ("terminal_runs", "terminal_run_count"):
            return sum(1 for r in facts.runs if r.state.value in _TERMINAL_VALUES)
        if metric in ("flaky_shards", "flaky_shard_executions"):
            shards = [s for items in facts.shards_by_run.values() for s in items]
            return ScorecardEngine._count_flakes(shards)
        return None

    async def _load_projection(self, instance_id: str) -> ProjectionSnapshot:
        if isinstance(self.store, OpsProjectionSource):
            return await self.store.load_projection(instance_id)
        return ProjectionSnapshot()


_TERMINAL_VALUES = frozenset(
    {
        RunState.PROPOSED.value,
        RunState.REJECTED.value,
        RunState.FAILED.value,
        RunState.CANCELLED.value,
        RunState.QUARANTINED.value,
    }
)


__all__ = [
    "ACCEPTANCE_DENOMINATOR_DEFINITION",
    "COMPLETENESS_DENOMINATOR_DEFINITION",
    "COST_PER_ACCEPTED_DENOMINATOR_DEFINITION",
    "FLAKE_DENOMINATOR_DEFINITION",
    "TERMINAL_RATE_DENOMINATOR_DEFINITION",
    "HealthSummary",
    "ScorecardEngine",
    "ScorecardReconciliation",
    "ScorecardReport",
    "SegmentDimension",
    "SegmentScorecard",
    "SegmentTuple",
]
