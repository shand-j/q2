"""Cost, reliability, security, and regression reporting for PRD-013."""

from __future__ import annotations

import math
from typing import Any

from qaas.qualification.models import CostBreakdown, Scorecard


class QualificationReporter:
    """Produce comparable cost/reliability/security/regression reports."""

    def __init__(
        self,
        *,
        review_cost_per_minute_usd: float = 1.0,
        compute_cost_per_hour_usd: float = 0.5,
        storage_cost_per_gb_usd: float = 0.02,
    ) -> None:
        self.review_cost_per_minute = review_cost_per_minute_usd
        self.compute_cost_per_hour = compute_cost_per_hour_usd
        self.storage_cost_per_gb = storage_cost_per_gb_usd

    def cost_breakdown(
        self,
        scorecard: Scorecard,
        *,
        review_minutes: float = 10.0,
        compute_hours: float = 1.0,
        storage_gb: float = 0.1,
    ) -> CostBreakdown:
        """Return a fully loaded cost breakdown for a scorecard."""
        inference = scorecard.total_cost_usd
        compute = compute_hours * self.compute_cost_per_hour
        storage = storage_gb * self.storage_cost_per_gb
        review = review_minutes * self.review_cost_per_minute
        total = math.fsum([inference, compute, storage, review])
        return CostBreakdown(
            config_id=scorecard.config_id,
            inference_cost_usd=inference,
            compute_cost_usd=compute,
            storage_cost_usd=storage,
            review_cost_usd=review,
            total_cost_usd=total,
        )

    def compare_costs(
        self,
        baseline: CostBreakdown,
        candidate: CostBreakdown,
    ) -> dict[str, Any]:
        """Return a cost delta between baseline and candidate."""
        delta = candidate.total_cost_usd - baseline.total_cost_usd
        return {
            "baseline_total": baseline.total_cost_usd,
            "candidate_total": candidate.total_cost_usd,
            "delta_usd": delta,
            "delta_percent": (delta / baseline.total_cost_usd * 100)
            if baseline.total_cost_usd
            else 0.0,
            "cheaper": "candidate"
            if delta < 0
            else "baseline"
            if delta > 0
            else "equal",
        }

    def compare_reliability(
        self,
        baseline: Scorecard,
        candidate: Scorecard,
    ) -> dict[str, Any]:
        """Return a reliability delta between baseline and candidate."""
        delta = candidate.reliability - baseline.reliability
        return {
            "baseline_reliability": baseline.reliability,
            "candidate_reliability": candidate.reliability,
            "delta": delta,
            "improved": delta > 0,
        }

    def security_summary(
        self,
        baseline: Scorecard,
        candidate: Scorecard,
    ) -> dict[str, Any]:
        """Return a security finding summary."""
        base_critical = sum(
            1 for f in baseline.security_findings if f.severity == "critical"
        )
        cand_critical = sum(
            1 for f in candidate.security_findings if f.severity == "critical"
        )
        return {
            "baseline_critical_findings": base_critical,
            "candidate_critical_findings": cand_critical,
            "new_critical_findings": max(0, cand_critical - base_critical),
            "blocked_candidate": cand_critical > 0,
        }

    def regression_summary(
        self,
        baseline: Scorecard,
        candidate: Scorecard,
    ) -> dict[str, Any]:
        """Return a regression delta summary."""
        delta = (
            candidate.regression_delta
            if candidate.regression_delta is not None
            else 0.0
        )
        return {
            "regression_delta": delta,
            "tolerance": 0.05,
            "within_tolerance": delta >= -0.05,
        }
