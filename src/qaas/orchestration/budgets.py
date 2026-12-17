"""Pre-effect budget enforcement for durable runs (FR-003-07, FR-003-08)."""

from __future__ import annotations

from qaas.contracts.common import parse_utc_timestamp
from qaas.contracts.models import InstanceConfig, RunSpec
from qaas.orchestration.errors import BudgetExceededError, FailClosedError
from qaas.orchestration.models import (
    BudgetDecision,
    BudgetLimits,
    BudgetUsage,
    CampaignBudget,
    Clock,
    SideEffectKind,
    SystemClock,
    shift_iso,
)
from qaas.orchestration.telemetry import OrchestrationTelemetry

_CONCURRENCY_EFFECTS = frozenset(
    {
        SideEffectKind.SANDBOX_CREATE,
        SideEffectKind.COMMAND_START,
        SideEffectKind.TEST_EXECUTE,
    }
)

_MODEL_EFFECTS = frozenset({SideEffectKind.INFERENCE, SideEffectKind.PROPOSAL_WRITE})


class BudgetEnforcer:
    """Enforces deadline, iteration, token, spend, concurrency, and campaign caps."""

    def __init__(
        self,
        *,
        telemetry: OrchestrationTelemetry | None = None,
        clock: Clock | None = None,
    ) -> None:
        """Initialize with telemetry and an injectable clock."""
        self._telemetry = telemetry or OrchestrationTelemetry.noop()
        self._clock = clock or SystemClock()

    @staticmethod
    def limits_for_run(
        *,
        run_spec: RunSpec,
        instance_config: InstanceConfig,
        started_at: str,
        campaign: CampaignBudget | None = None,
    ) -> BudgetLimits:
        """Derive hard ceilings from ``RunSpec``, ``InstanceConfig``, and campaign."""
        resources = run_spec.resources
        if resources.deadline is not None:
            deadline_at = resources.deadline
        else:
            seconds = (
                resources.deadline_seconds
                or instance_config.execution_policy.timeout_seconds
            )
            deadline_at = shift_iso(started_at, seconds=seconds)

        inference_budgets = instance_config.inference_profile.budgets
        max_tokens = inference_budgets.max_tokens_per_run
        max_model_spend = min(
            resources.resolved_model_budget_usd,
            inference_budgets.max_spend_usd_per_day,
        )
        sandbox_cap = instance_config.execution_policy.quotas.max_concurrent_sandboxes
        return BudgetLimits(
            deadline_at=deadline_at,
            max_repair_iterations=resources.resolved_max_repair_iterations,
            max_tokens=max_tokens,
            max_model_spend_usd=max_model_spend,
            max_concurrent_shards=max(
                1, min(resources.resolved_shard_limit, sandbox_cap)
            ),
            max_instance_sandboxes=max(1, sandbox_cap),
            campaign=campaign,
        )

    def check(
        self,
        *,
        instance_id: str,
        run_id: str,
        limits: BudgetLimits,
        usage: BudgetUsage,
        kind: SideEffectKind,
        now: str | None = None,
    ) -> BudgetDecision:
        """Evaluate every budget dimension before a new external effect."""
        timestamp = now or self._clock.now_iso()
        exhausted: list[str] = []

        if parse_utc_timestamp(timestamp) >= parse_utc_timestamp(limits.deadline_at):
            exhausted.append("deadline")
        if usage.repair_iterations > limits.max_repair_iterations:
            exhausted.append("iteration")
        if usage.tokens_used + usage.requested_tokens > limits.max_tokens:
            exhausted.append("token")
        if (
            usage.model_spend_usd + usage.requested_model_spend_usd
            > limits.max_model_spend_usd
        ):
            exhausted.append("model_spend")
        if kind in _CONCURRENCY_EFFECTS:
            if (
                usage.active_shards + usage.requested_concurrency
                > limits.max_concurrent_shards
            ):
                exhausted.append("concurrency")
            new_sandboxes = 1 if kind == SideEffectKind.SANDBOX_CREATE else 0
            if (
                usage.active_instance_sandboxes + new_sandboxes
                > limits.max_instance_sandboxes
            ):
                exhausted.append("instance_sandbox_concurrency")
        if limits.campaign is not None:
            if (
                usage.campaign_runs + usage.requested_campaign_runs
                > limits.campaign.max_runs
            ):
                exhausted.append("campaign_runs")
            if (
                usage.campaign_spend_usd + usage.requested_model_spend_usd
                > limits.campaign.max_spend_usd
            ):
                exhausted.append("campaign_spend")

        allowed = not exhausted
        reason = (
            "within all configured budgets"
            if allowed
            else f"exhausted budgets: {', '.join(exhausted)}"
        )
        decision = BudgetDecision(
            allowed=allowed,
            reason=reason,
            exhausted=exhausted,
            checked_at=timestamp,
        )
        self._telemetry.record_budget_decision(
            instance_id=instance_id,
            run_id=run_id,
            allowed=allowed,
            reason=",".join(exhausted) or "allow",
        )
        return decision

    def enforce(
        self,
        *,
        instance_id: str,
        run_id: str,
        limits: BudgetLimits,
        usage: BudgetUsage,
        kind: SideEffectKind,
        now: str | None = None,
    ) -> BudgetDecision:
        """Enforce budgets, raising ``BudgetExceededError`` before side effects."""
        if kind in _MODEL_EFFECTS and (
            limits.max_tokens == 0 or limits.max_model_spend_usd == 0
        ):
            msg = f"{kind.value} requested while M0/M1 model budgets are zero"
            raise FailClosedError(msg)
        decision = self.check(
            instance_id=instance_id,
            run_id=run_id,
            limits=limits,
            usage=usage,
            kind=kind,
            now=now,
        )
        if not decision.allowed:
            raise BudgetExceededError(decision)
        return decision


__all__ = ["BudgetEnforcer"]
