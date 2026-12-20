"""Operational monitoring across health, evidence, queueing, and cost (FR-012-03)."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Awaitable, Callable
from datetime import timedelta

from pydantic import Field

from qaas.contracts.common import ContractModel, UtcTimestamp
from qaas.contracts.common import RunState as OrchRunState
from qaas.evidence.models import ACTIVE_PROPOSAL_STATUSES
from qaas.orchestration.models import (
    Clock,
    ShardPhase,
    SideEffectState,
    SystemClock,
    parse_iso,
    to_utc_iso,
)
from qaas.orchestration.ports import ActiveResources

from .records import CostCategory, RatioMetric
from .store import OpsProjectionSource, OpsStore, ProjectionSnapshot
from .telemetry import TERMINAL_RUN_STATES


class MonitoringThresholds(ContractModel):
    """Configurable, documented thresholds for actionable alerting."""

    queue_delay_seconds: float = Field(default=120.0, gt=0)
    dead_letter_backlog: int = Field(default=3, ge=1)
    dead_letter_age_seconds: float = Field(default=300.0, gt=0)
    connector_checkpoint_age_seconds: float = Field(default=600.0, gt=0)
    review_latency_seconds: float = Field(default=86400.0, gt=0)
    daily_cost_budget_usd: float = Field(default=25.0, ge=0)
    run_cost_budget_usd: float = Field(default=5.0, ge=0)
    stuck_cancellation_seconds: float = Field(default=60.0, gt=0)
    orphan_grace_seconds: float = Field(default=120.0, ge=0)
    cap_saturation_ratio: float = Field(default=0.9, gt=0, le=1.0)
    approved_config_digest: str | None = None
    observed_config_digest: str | None = None


class OperationalSnapshot(ContractModel):
    """Point-in-time operational and security health projection."""

    instance_id: str
    window_start: UtcTimestamp
    window_end: UtcTimestamp
    total_runs: int = Field(ge=0)
    terminal_runs: int = Field(ge=0)
    terminal_state_rate: RatioMetric
    runs_by_state: dict[str, int] = Field(default_factory=dict)
    total_bundles: int = Field(ge=0)
    complete_bundles: int = Field(ge=0)
    artifact_completeness_rate: RatioMetric
    missing_required_artifacts: int = Field(ge=0)
    evidence_ingestion_failures: int = Field(ge=0)
    queued_outbox: int = Field(ge=0)
    max_queue_delay_seconds: float = Field(ge=0)
    mean_queue_delay_seconds: float = Field(ge=0)
    duplicate_submissions: int = Field(ge=0)
    duplicate_side_effects_prevented: int = Field(ge=0)
    unreconciled_duplicate_effects: int = Field(ge=0)
    orphan_resources: int = Field(ge=0)
    orphan_resource_ids: list[str] = Field(default_factory=list)
    dead_letter_backlog: int = Field(ge=0)
    oldest_dead_letter_age_seconds: float = Field(ge=0)
    max_connector_checkpoint_age_seconds: float = Field(ge=0)
    stale_connectors: list[str] = Field(default_factory=list)
    reviewed_proposals: int = Field(ge=0)
    pending_reviews: int = Field(ge=0)
    max_review_latency_seconds: float = Field(ge=0)
    total_cost_usd: float = Field(ge=0)
    cost_by_category: dict[str, float] = Field(default_factory=dict)
    cost_by_task_type: dict[str, float] = Field(default_factory=dict)
    daily_budget_usd: float = Field(ge=0)
    max_run_cost_usd: float = Field(ge=0)
    unexpected_egress_count: int = Field(ge=0)
    railway_control_api_attempts: int = Field(ge=0)
    route_fallback_count: int = Field(ge=0)
    configuration_mismatch: bool = False
    active_sandboxes: int = Field(ge=0)
    workspace_sandbox_cap: int = Field(ge=1)
    instance_sandbox_ceiling: int = Field(ge=1)
    sandbox_cap_saturation: float = Field(ge=0)
    stuck_cancellations: list[str] = Field(default_factory=list)


def _in_window(timestamp: str, start: str, end: str) -> bool:
    return parse_iso(start) <= parse_iso(timestamp) <= parse_iso(end)


def _age_seconds(now: str, timestamp: str) -> float:
    return max(0.0, (parse_iso(now) - parse_iso(timestamp)).total_seconds())


def _find_orphans(
    snapshot: ProjectionSnapshot,
    active: ActiveResources,
    now: str,
) -> list[str]:
    terminal_or_dormant = {
        r.run_id: r.state in TERMINAL_RUN_STATES or r.dormant for r in snapshot.runs
    }
    tracked_vms = {
        s.sandbox_vm_id: s.run_id for s in snapshot.shards if s.sandbox_vm_id
    }
    tracked_cmds = {
        s.command_handle: s.run_id for s in snapshot.shards if s.command_handle
    }
    tracked_creds = {c.credential_id: c for c in snapshot.credentials}
    orphans: set[str] = set()
    for vm_id in active.sandbox_vm_ids:
        owner = tracked_vms.get(vm_id)
        if owner is None or terminal_or_dormant.get(owner, True):
            orphans.add(vm_id)
    for handle in active.command_handles:
        owner = tracked_cmds.get(handle)
        if owner is None or terminal_or_dormant.get(owner, True):
            orphans.add(handle)
    for cred_id in active.credential_ids:
        cred = tracked_creds.get(cred_id)
        if (
            cred is None
            or terminal_or_dormant.get(cred.run_id, True)
            or parse_iso(cred.expires_at) <= parse_iso(now)
        ):
            orphans.add(cred_id)
    return sorted(orphans)


class OperationalMonitor:
    """Compute FR-012-03 operational metrics from instance-local records."""

    def __init__(
        self,
        store: OpsStore,
        *,
        clock: Clock | None = None,
        thresholds: MonitoringThresholds | None = None,
        active_resources: Callable[[str], Awaitable[ActiveResources]] | None = None,
    ) -> None:
        """Initialize over an ops store and optional live-resource reader."""
        self.store = store
        self.clock = clock or SystemClock()
        self.thresholds = thresholds or MonitoringThresholds()
        self._active_resources = active_resources

    async def collect(
        self,
        instance_id: str,
        *,
        window_hours: float = 24.0,
        workspace_sandbox_cap: int = 50,
        instance_sandbox_ceiling: int = 40,
    ) -> OperationalSnapshot:
        """Collect the FR-012-03 metric snapshot for one engagement instance."""
        if not 1 <= instance_sandbox_ceiling < workspace_sandbox_cap:
            msg = "instance_sandbox_ceiling must be >=1 and below workspace cap"
            raise ValueError(msg)
        now = self.clock.now_iso()
        start = to_utc_iso(parse_iso(now) - timedelta(hours=window_hours))
        projection = await self._load_projection(instance_id)
        costs = await self.store.list_cost_records(instance_id)
        reviews = await self.store.list_review_decisions(instance_id)
        leases = await self.store.list_capacity_leases(instance_id, states=("active",))
        calls = await self.store.list_model_calls(instance_id)

        window_runs = [
            r for r in projection.runs if _in_window(r.created_at, start, now)
        ]
        runs_by_state = Counter(r.state.value for r in window_runs)
        terminal_runs = [r for r in window_runs if r.state in TERMINAL_RUN_STATES]
        terminal_rate = RatioMetric.compute(
            numerator=len(terminal_runs),
            denominator=len(window_runs),
            denominator_definition=(
                "all orchestration_runs created for the instance in the window"
            ),
        )

        bundles = [
            b for b in projection.bundles if _in_window(b["finalized_at"], start, now)
        ]
        complete_bundles = sum(
            1 for b in bundles if bool(b["completeness"].get("complete"))
        )
        completeness_rate = RatioMetric.compute(
            numerator=complete_bundles,
            denominator=len(bundles),
            denominator_definition=(
                "all evidence_bundles finalized for the instance in the window"
            ),
        )
        missing_artifacts = sum(
            len(b["completeness"].get("missing_required", [])) for b in bundles
        )
        failed_uploads = sum(
            1
            for u in projection.uploads
            if u["state"] in ("failed", "unknown", "cancelled")
        )
        failed_finalize = sum(
            1
            for e in projection.effects
            if e.kind.value == "artifact_finalize"
            and e.state in (SideEffectState.FAILED, SideEffectState.UNKNOWN)
        )
        ingestion_failures = failed_uploads + failed_finalize

        delays: list[float] = []
        queued_outbox = 0
        for entry in projection.outbox:
            if entry["status"] in ("pending", "in_flight"):
                queued_outbox += 1
                delays.append(_age_seconds(now, entry["created_at"]))
            elif entry["dispatched_at"]:
                delays.append(_age_seconds(entry["dispatched_at"], entry["created_at"]))
        max_delay = max(delays, default=0.0)
        mean_delay = sum(delays) / len(delays) if delays else 0.0

        duplicate_submissions = sum(1 for s in projection.submissions if s.is_duplicate)
        prevented = sum(
            1
            for e in projection.effects
            if e.result and e.result.get("duplicate") is True
        )
        effect_groups: dict[tuple[str, int, str, str, str], int] = defaultdict(int)
        for effect in projection.effects:
            if effect.state in (
                SideEffectState.SUCCEEDED,
                SideEffectState.RECONCILED,
            ):
                shard_key = effect.identity.shard_id or ""
                group = (
                    effect.run_id,
                    effect.attempt,
                    shard_key,
                    effect.kind.value,
                    effect.identity.idempotency_key,
                )
                effect_groups[group] += 1
        unreconciled_duplicates = sum(
            count - 1 for count in effect_groups.values() if count > 1
        )

        if self._active_resources is not None:
            active = await self._active_resources(instance_id)
        else:
            active = ActiveResources(
                sandbox_vm_ids=sorted(
                    {
                        s.sandbox_vm_id
                        for s in projection.shards
                        if s.sandbox_vm_id
                        and s.phase
                        in (
                            ShardPhase.PROVISIONING,
                            ShardPhase.RUNNING,
                            ShardPhase.TERMINATING,
                        )
                    }
                ),
                command_handles=[],
                credential_ids=sorted(
                    c.credential_id
                    for c in projection.credentials
                    if c.revoked_at is None
                ),
            )
        orphans = _find_orphans(projection, active, now)

        unreplayed = [d for d in projection.dead_letters if d["replayed_at"] is None]
        oldest_dl_age = max(
            (_age_seconds(now, d["created_at"]) for d in unreplayed), default=0.0
        )

        checkpoints = {c["connection_id"]: c for c in projection.checkpoints}
        enabled_sources = [
            s["connection_id"] for s in projection.source_states if s["enabled"]
        ]
        source_ids = set(enabled_sources)
        if not source_ids:
            source_ids = {e["source_connection"] for e in projection.events} | set(
                checkpoints
            )
        stale_connectors: list[str] = []
        max_cp_age = 0.0
        for conn_id in sorted(source_ids):
            cp = checkpoints.get(conn_id)
            age = (
                _age_seconds(now, cp["updated_at"])
                if cp is not None
                else window_hours * 3600.0
            )
            max_cp_age = max(max_cp_age, age)
            if age > self.thresholds.connector_checkpoint_age_seconds:
                stale_connectors.append(conn_id)

        decided = [r for r in reviews if _in_window(r.decided_at, start, now)]
        proposed_at_by_run: dict[str, str] = {}
        for tr in projection.transitions:
            if tr.to_state == OrchRunState.PROPOSED:
                proposed_at_by_run[tr.run_id] = tr.occurred_at
        review_latencies = [r.latency_seconds for r in decided]
        decided_proposals = {r.proposal_id for r in reviews}
        pending_reviews = 0
        for ref in projection.proposal_refs:
            if ref["proposal_status"] in ACTIVE_PROPOSAL_STATUSES:
                pending_reviews += 1
                run_id = next(
                    (
                        b["run_id"]
                        for b in projection.bundles
                        if b["evidence_id"] == ref["evidence_id"]
                    ),
                    None,
                )
                proposed_at = (
                    proposed_at_by_run.get(run_id) if run_id else None
                ) or ref["updated_at"]
                review_latencies.append(_age_seconds(now, proposed_at))
        for ref in projection.proposal_refs:
            if (
                ref["proposal_status"] not in ACTIVE_PROPOSAL_STATUSES
                and ref["proposal_id"] not in decided_proposals
            ):
                run_id = next(
                    (
                        b["run_id"]
                        for b in projection.bundles
                        if b["evidence_id"] == ref["evidence_id"]
                    ),
                    None,
                )
                proposed_at = proposed_at_by_run.get(run_id or "")
                if proposed_at:
                    review_latencies.append(
                        _age_seconds(ref["updated_at"], proposed_at)
                    )

        window_costs = [c for c in costs if _in_window(c.occurred_at, start, now)]
        cost_by_category: dict[str, float] = {c.value: 0.0 for c in CostCategory}
        cost_by_task: dict[str, float] = defaultdict(float)
        cost_by_run: dict[str, float] = defaultdict(float)
        for cost in window_costs:
            cost_by_category[cost.category.value] += cost.amount_usd
            cost_by_task[cost.task_type] += cost.amount_usd
            if cost.run_id is not None:
                cost_by_run[cost.run_id] += cost.amount_usd

        unexpected_egress = 0
        control_api_attempts = 0
        for shard in projection.shards:
            stats = shard.cleanup_stats or {}
            unexpected_egress += int(stats.get("egress_denials", 0) or 0)
            control_api_attempts += int(
                stats.get("railway_control_api_attempts", 0) or 0
            )
        for effect in projection.effects:
            code = effect.error.code if effect.error else ""
            if code in ("egress_violation", "unexpected_egress"):
                unexpected_egress += 1
            if code in ("provider_control_api_blocked", "railway_control_api_attempt"):
                control_api_attempts += 1
        route_fallbacks = sum(1 for c in calls if c.outcome == "fallback_blocked")

        config_mismatch = (
            self.thresholds.approved_config_digest is not None
            and self.thresholds.observed_config_digest is not None
            and self.thresholds.approved_config_digest
            != self.thresholds.observed_config_digest
        ) or any(
            r.run_spec.get("policy", {}).get("policy_version") is not None
            and r.run_spec["policy"]["policy_version"] != r.policy_version
            for r in window_runs
        )

        live_sandbox_keys = set(active.sandbox_vm_ids) | {
            lease.sandbox_id or f"lease:{lease.lease_id}" for lease in leases
        }
        active_sandboxes = len(live_sandbox_keys)
        saturation = active_sandboxes / float(instance_sandbox_ceiling)

        stuck_cancellations: list[str] = []
        for run in projection.runs:
            if not run.cancel_requested:
                continue
            requested_at = run.cancel_persisted_at or run.updated_at
            elapsed = _age_seconds(now, requested_at)
            unconfirmed = any(
                s.run_id == run.run_id
                and (s.cleanup_stats or {}).get("cleanup_unconfirmed") == 1
                for s in projection.shards
            )
            if (
                run.state != OrchRunState.CANCELLED or unconfirmed
            ) and elapsed > self.thresholds.stuck_cancellation_seconds:
                stuck_cancellations.append(run.run_id)

        return OperationalSnapshot(
            instance_id=instance_id,
            window_start=start,
            window_end=now,
            total_runs=len(window_runs),
            terminal_runs=len(terminal_runs),
            terminal_state_rate=terminal_rate,
            runs_by_state=dict(sorted(runs_by_state.items())),
            total_bundles=len(bundles),
            complete_bundles=complete_bundles,
            artifact_completeness_rate=completeness_rate,
            missing_required_artifacts=missing_artifacts,
            evidence_ingestion_failures=ingestion_failures,
            queued_outbox=queued_outbox,
            max_queue_delay_seconds=max_delay,
            mean_queue_delay_seconds=mean_delay,
            duplicate_submissions=duplicate_submissions,
            duplicate_side_effects_prevented=prevented,
            unreconciled_duplicate_effects=unreconciled_duplicates,
            orphan_resources=len(orphans),
            orphan_resource_ids=orphans,
            dead_letter_backlog=len(unreplayed),
            oldest_dead_letter_age_seconds=oldest_dl_age,
            max_connector_checkpoint_age_seconds=max_cp_age,
            stale_connectors=stale_connectors,
            reviewed_proposals=len(decided),
            pending_reviews=pending_reviews,
            max_review_latency_seconds=max(review_latencies, default=0.0),
            total_cost_usd=round(sum(cost_by_category.values()), 6),
            cost_by_category={
                k: round(v, 6) for k, v in sorted(cost_by_category.items())
            },
            cost_by_task_type={k: round(v, 6) for k, v in sorted(cost_by_task.items())},
            daily_budget_usd=self.thresholds.daily_cost_budget_usd,
            max_run_cost_usd=round(max(cost_by_run.values(), default=0.0), 6),
            unexpected_egress_count=unexpected_egress,
            railway_control_api_attempts=control_api_attempts,
            route_fallback_count=route_fallbacks,
            configuration_mismatch=config_mismatch,
            active_sandboxes=active_sandboxes,
            workspace_sandbox_cap=workspace_sandbox_cap,
            instance_sandbox_ceiling=instance_sandbox_ceiling,
            sandbox_cap_saturation=saturation,
            stuck_cancellations=sorted(set(stuck_cancellations)),
        )

    async def _load_projection(self, instance_id: str) -> ProjectionSnapshot:
        if isinstance(self.store, OpsProjectionSource):
            return await self.store.load_projection(instance_id)
        return ProjectionSnapshot()


__all__ = [
    "MonitoringThresholds",
    "OperationalMonitor",
    "OperationalSnapshot",
]
