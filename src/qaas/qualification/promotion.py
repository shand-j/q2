"""Canary and progressive blueprint promotion with rollback for PRD-013."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from qaas.contracts.common import Identifier
from qaas.evidence.specs import new_id, to_utc_iso
from qaas.qualification.errors import (
    InconclusiveError,
    QualificationError,
    ThresholdNotMetError,
    UnauthorizedApprovalError,
)
from qaas.qualification.models import (
    ApprovalRef,
    Comparison,
    PromotionRecord,
    RollbackRecord,
    Scorecard,
)
from qaas.qualification.ports import AuthorizerPort
from qaas.qualification.scoring import assert_qualified
from qaas.qualification.sign import compute_digest, sign_record


class CanaryPromoter:
    """Promotes one changed dimension through a scoped canary and rollback path."""

    def __init__(
        self,
        authorizer: AuthorizerPort,
        signing_secret: str,
        *,
        from_version: str,
        to_version: str,
        changed_dimension: Literal[
            "model", "runner", "profile", "sandbox", "policy", "prompt", "tool"
        ],
        cohort_scope: str,
    ) -> None:
        self.authorizer = authorizer
        self.signing_secret = signing_secret
        self.from_version = from_version
        self.to_version = to_version
        self.changed_dimension = changed_dimension
        self.cohort_scope = cohort_scope
        self.rollback_target = from_version

    async def canary_evaluate(
        self,
        candidate: Scorecard,
        baseline: Scorecard,
        comparison: Comparison,
        approval_refs: tuple[ApprovalRef, ...],
    ) -> PromotionRecord:
        """Approve and record a canary promotion, or raise fail-closed."""
        if not await self.authorizer.is_approved("promote", approval_refs):
            raise UnauthorizedApprovalError(
                f"promotion approvals invalid: {[r.approval_id for r in approval_refs]}"
            )
        for ref in approval_refs:
            ref.verify(self.signing_secret)
        assert_qualified(candidate)
        if (
            candidate.regression_delta is not None
            and candidate.regression_delta < -0.05
        ):
            raise ThresholdNotMetError("canary regression exceeds tolerance")
        if comparison.recommendation != "accept_candidate":
            raise InconclusiveError(
                "canary promotion requires accept_candidate recommendation"
            )
        record = PromotionRecord(
            record_id=new_id(),
            candidate_id=candidate.config_id,
            from_version=self.from_version,
            to_version=self.to_version,
            changed_dimension=self.changed_dimension,
            approval_refs=approval_refs,
            cohort_scope=self.cohort_scope,
            promoted_at=to_utc_iso(datetime.now(UTC)),
            deterministic_preserved=True,
            record_digest="sha256:" + "0" * 64,
        )
        record.record_digest = compute_digest(record)
        record.signature = sign_record(record, self.signing_secret)
        return record

    async def rollback(
        self,
        reason: str,
        approval_refs: tuple[ApprovalRef, ...],
        candidate_id: Identifier,
    ) -> RollbackRecord:
        """Record a rollback to the previous version."""
        if not await self.authorizer.is_approved("rollback", approval_refs):
            raise UnauthorizedApprovalError(
                f"rollback approvals invalid: {[r.approval_id for r in approval_refs]}"
            )
        for ref in approval_refs:
            ref.verify(self.signing_secret)
        record = RollbackRecord(
            record_id=new_id(),
            candidate_id=candidate_id,
            from_version=self.to_version,
            to_version=self.rollback_target,
            reason=reason,
            approval_refs=approval_refs,
            rolled_back_at=to_utc_iso(datetime.now(UTC)),
            deterministic_preserved=True,
            record_digest="sha256:" + "0" * 64,
        )
        record.record_digest = compute_digest(record)
        record.signature = sign_record(record, self.signing_secret)
        return record


class BlueprintPromotion:
    """State machine for progressive blueprint promotion with explicit approvals."""

    def __init__(
        self,
        promoter: CanaryPromoter,
        *,
        deterministic_execution_available: bool = True,
    ) -> None:
        self.promoter = promoter
        self.records: list[PromotionRecord | RollbackRecord] = []
        self.deterministic_execution_available = deterministic_execution_available

    async def propose(
        self,
        candidate: Scorecard,
        baseline: Scorecard,
        comparison: Comparison,
        approval_refs: tuple[ApprovalRef, ...],
    ) -> PromotionRecord:
        """Propose a canary promotion and record it."""
        record = await self.promoter.canary_evaluate(
            candidate, baseline, comparison, approval_refs
        )
        self.records.append(record)
        return record

    async def rollback(
        self,
        reason: str,
        approval_refs: tuple[ApprovalRef, ...],
        candidate_id: Identifier,
    ) -> RollbackRecord:
        """Rollback the last promotion and preserve deterministic execution."""
        if not self.deterministic_execution_available:
            raise QualificationError(
                "rollback would disable deterministic execution",
                code="deterministic_execution_lost",
            )
        record = await self.promoter.rollback(reason, approval_refs, candidate_id)
        self.records.append(record)
        return record

    def state(self) -> dict[str, Any]:
        """Return current promotion state."""
        return {
            "from_version": self.promoter.from_version,
            "to_version": self.promoter.to_version,
            "rollback_target": self.promoter.rollback_target,
            "deterministic_execution_available": self.deterministic_execution_available,
            "record_count": len(self.records),
        }
