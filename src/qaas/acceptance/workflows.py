"""Deterministic Temporal workflow for independent acceptance and publication."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

from temporalio import workflow
from temporalio.common import RetryPolicy


@dataclass
class AcceptanceWorkflowInput:
    """Deterministic input for the acceptance workflow."""

    proposal: dict[str, Any]
    instance_id: str
    run_id: str
    policy_version: str = "1.1.0"
    require_promotion: bool = False
    proposal_author_identities: set[str] = field(default_factory=set)
    publication_target: str | None = None
    publication_revision: str | None = None
    publication_paths: list[str] = field(default_factory=list)


@dataclass
class AcceptanceWorkflowOutput:
    """Output of the acceptance workflow."""

    record: dict[str, Any] | None = None
    published: dict[str, Any] | None = None
    error: str | None = None


@workflow.defn(name="qaas.acceptance")
class AcceptanceWorkflow:
    """Durable workflow that gates, reviews, and publishes one proposal."""

    def __init__(self) -> None:
        self._stage = "initialized"
        self._proposal_author_identities: set[str] = set()
        self._approval_decision: tuple[str, str, str] | None = None
        self._promotion_decision: tuple[str, str, str] | None = None

    @workflow.query(name="stage")
    def stage(self) -> str:
        """Return the current workflow stage."""
        return self._stage

    def _transient_retry_policy(self) -> RetryPolicy:
        return RetryPolicy(
            initial_interval=timedelta(seconds=1),
            maximum_interval=timedelta(seconds=10),
            backoff_coefficient=2.0,
            maximum_attempts=3,
            non_retryable_error_types=[
                "invalid_state_transition",
                "unauthorized_role",
                "scope_violation",
                "idempotency_conflict",
            ],
        )

    @workflow.run
    async def run(self, inp: AcceptanceWorkflowInput) -> AcceptanceWorkflowOutput:
        """Evaluate gates and await independent reviewer decisions."""
        self._proposal_author_identities = set(inp.proposal_author_identities)
        self._stage = "evaluating"
        record = await workflow.execute_activity(
            "acceptance.evaluate",
            args=[inp.proposal],
            start_to_close_timeout=timedelta(seconds=300),
            retry_policy=self._transient_retry_policy(),
        )

        state = record.get("state")
        if state == "rejected":
            self._stage = "rejected"
            return AcceptanceWorkflowOutput(record=record)
        if state in ("quarantined",):
            self._stage = "quarantined"
            return AcceptanceWorkflowOutput(record=record)

        # Wait for an independent approval signal before publication.
        self._stage = "awaiting_review"
        await workflow.wait_condition(
            lambda: self._approval_decision is not None,
            timeout=timedelta(hours=24),
        )
        if self._approval_decision is None:
            return AcceptanceWorkflowOutput(
                record=record, error="review approval timeout"
            )

        reviewer, decision, reason = self._approval_decision
        reviewed = await workflow.execute_activity(
            "acceptance.record_review",
            args=[
                {
                    "record_id": record["record_id"],
                    "reviewer_identity": reviewer,
                    "decision": decision,
                    "reason": reason,
                    "proposal_author_identities": list(inp.proposal_author_identities),
                }
            ],
            start_to_close_timeout=timedelta(seconds=60),
            retry_policy=self._transient_retry_policy(),
        )

        if reviewed.get("state") != "accepted":
            self._stage = reviewed.get("state", "decided")
            return AcceptanceWorkflowOutput(record=reviewed)

        if inp.require_promotion:
            self._stage = "awaiting_promotion"
            await workflow.wait_condition(
                lambda: self._promotion_decision is not None,
                timeout=timedelta(hours=24),
            )
            if self._promotion_decision is None:
                return AcceptanceWorkflowOutput(
                    record=reviewed, error="promotion approval timeout"
                )
            promoter, _p_decision, _p_reason = self._promotion_decision
            reviewed = await workflow.execute_activity(
                "acceptance.promote",
                args=[
                    {
                        "record_id": reviewed["record_id"],
                        "reviewer_identity": promoter,
                        "proposal_author_identities": list(
                            inp.proposal_author_identities
                        ),
                    }
                ],
                start_to_close_timeout=timedelta(seconds=60),
                retry_policy=self._transient_retry_policy(),
            )

        if reviewed.get("state") not in ("accepted", "promoted"):
            self._stage = reviewed.get("state", "decided")
            return AcceptanceWorkflowOutput(record=reviewed)

        published = await self._publish_if_configured(inp, reviewed)
        if published is None:
            self._stage = reviewed.get("state", "decided")
            return AcceptanceWorkflowOutput(record=reviewed)

        if published.get("error"):
            self._stage = "publication_failed"
            return AcceptanceWorkflowOutput(record=reviewed, error=published["error"])

        self._stage = "published"
        return AcceptanceWorkflowOutput(record=reviewed, published=published)

    async def _publish_if_configured(
        self, inp: AcceptanceWorkflowInput, record: dict[str, Any]
    ) -> dict[str, Any] | None:
        """Dispatch the ledger-backed publication activity when configured."""
        target = inp.publication_target
        revision = inp.publication_revision
        paths = inp.publication_paths
        if target is None or revision is None:
            return None
        if not paths:
            return {"error": "publication paths must not be empty"}
        result: dict[str, Any] = await workflow.execute_activity(
            "acceptance.publish",
            args=[
                {
                    "record": record,
                    "target": target,
                    "revision": revision,
                    "paths": paths,
                }
            ],
            start_to_close_timeout=timedelta(seconds=60),
            retry_policy=self._transient_retry_policy(),
        )
        return result

    @workflow.signal(name="review")
    def review(self, reviewer: str, decision: str, reason: str) -> None:
        """Record an independent review decision."""
        if self._approval_decision is not None:
            return
        if reviewer in self._proposal_author_identities:
            return
        self._approval_decision = (reviewer, decision, reason)

    @workflow.signal(name="promote")
    def promote(self, reviewer: str, decision: str, reason: str) -> None:
        """Record an independent promotion decision."""
        if self._promotion_decision is not None:
            return
        if reviewer in self._proposal_author_identities:
            return
        self._promotion_decision = (reviewer, decision, reason)


__all__ = ["AcceptanceWorkflow", "AcceptanceWorkflowInput", "AcceptanceWorkflowOutput"]
