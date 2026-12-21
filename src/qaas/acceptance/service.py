"""Independent acceptance service: evaluate, review, and decide."""

from __future__ import annotations

import hashlib
import uuid

from qaas.acceptance.gates import EvidenceStorePort, GateEvaluator, TestBackendPort
from qaas.acceptance.models import (
    AcceptanceProfile,
    AcceptanceRecord,
    AcceptanceState,
    GateKind,
    GateResult,
    GateStatus,
    RejectionClass,
    ReviewView,
)
from qaas.acceptance.reviewers import (
    IdentityError,
    ReviewerRegistry,
    SignatureService,
    now_iso,
)
from qaas.contracts.models import Proposal, ReviewerDecision


class AcceptanceError(ValueError):
    """Raised when an acceptance operation violates policy."""


class AcceptanceService:
    """Service facade for independent proposal acceptance."""

    def __init__(
        self,
        profile: AcceptanceProfile,
        reviewer_registry: ReviewerRegistry,
        evidence_store: EvidenceStorePort,
        test_backend: TestBackendPort,
        signature_service: SignatureService,
    ) -> None:
        self.profile = profile
        self.registry = reviewer_registry
        self.evaluator = GateEvaluator(profile, evidence_store, test_backend)
        self.signer = signature_service
        self._records: dict[str, AcceptanceRecord] = {}

    async def evaluate(self, proposal: Proposal) -> AcceptanceRecord:
        """Run independent gates and return a validated/qualified record."""
        if not self.registry.claim_pending_slot():
            msg = "review capacity exceeded; cannot accept proposal for evaluation"
            raise AcceptanceError(msg)

        try:
            gate_results = await self.evaluator.evaluate(proposal)
            state = self._derive_state(gate_results)
            rejection_class: RejectionClass | None = None
            rejection_reason: str | None = None
            if state == AcceptanceState.REJECTED:
                rejection_class, rejection_reason = self._primary_rejection(
                    gate_results
                )

            record = AcceptanceRecord(
                record_id=str(uuid.uuid4()),
                proposal_id=proposal.proposal_id,
                instance_id=proposal.instance_id,
                run_id=proposal.run_id,
                profile=self.profile,
                proposal_snapshot=proposal,
                gate_results=gate_results,
                reviewer_decisions=[],
                state=state,
                rejection_class=rejection_class,
                rejection_reason=rejection_reason,
                created_at=now_iso(),
            )
            self._records[record.record_id] = record
            return record
        finally:
            self.registry.release_pending_slot()

    def _derive_state(self, gate_results: list[GateResult]) -> AcceptanceState:
        spec_map = {g.gate_id: g for g in self.profile.gates}
        for result in gate_results:
            spec = spec_map.get(result.gate_id)
            if spec is None:
                continue
            if spec.mandatory and result.status == GateStatus.STALE:
                return AcceptanceState.REJECTED
            if spec.mandatory and result.status == GateStatus.QUARANTINED:
                return AcceptanceState.QUARANTINED
            if spec.mandatory and result.status == GateStatus.FAILED:
                return AcceptanceState.REJECTED
        all_mandatory_passed = all(
            any(
                r.gate_id == spec.gate_id
                and r.status in (GateStatus.PASSED, GateStatus.WAIVED)
                for r in gate_results
            )
            for spec in self.profile.gates
            if spec.mandatory
        )
        if not all_mandatory_passed:
            return AcceptanceState.VALIDATED
        return AcceptanceState.QUALIFIED

    def _primary_rejection(
        self, gate_results: list[GateResult]
    ) -> tuple[RejectionClass, str]:
        for result in gate_results:
            if result.status not in (
                GateStatus.FAILED,
                GateStatus.STALE,
                GateStatus.QUARANTINED,
            ):
                continue
            mapping: dict[GateKind, RejectionClass] = {
                GateKind.EVIDENCE_COMPLETENESS: RejectionClass.MISSING_EVIDENCE,
                GateKind.ASSERTION_QUALITY: RejectionClass.WEAK_ORACLE,
                GateKind.MUTATION: RejectionClass.WEAK_ORACLE,
                GateKind.MAINTAINABILITY: RejectionClass.MAINTENANCE,
                GateKind.STABILITY: RejectionClass.FLAKY,
                GateKind.SECURITY: RejectionClass.SECURITY,
            }
            reason = "; ".join(result.raw_output) or result.status.value
            return mapping.get(
                result.gate_id, RejectionClass.INCORRECT_BEHAVIOR
            ), reason
        return RejectionClass.UNKNOWN, "mandatory gate failed"

    async def record_review(
        self,
        record_id: str,
        reviewer_identity: str,
        decision: str,
        reason: str,
        proposal_author_identities: set[str],
    ) -> AcceptanceRecord:
        """Record an independent reviewer decision and transition state."""
        record = self._require(record_id)
        if record.state in (
            AcceptanceState.ACCEPTED,
            AcceptanceState.PROMOTED,
            AcceptanceState.REJECTED,
        ):
            msg = f"record {record_id} is already decided ({record.state})"
            raise AcceptanceError(msg)

        try:
            reviewer = self.registry.assert_can_decide(
                reviewer_identity, proposal_author_identities, decision
            )
        except IdentityError as exc:
            raise AcceptanceError(str(exc)) from exc

        decided_at = now_iso()
        signature = self.signer.sign(
            proposal_id=record.proposal_id,
            decision=decision,
            reason=reason,
            reviewer=reviewer,
            patch_digest=self._patch_digest(record.proposal_snapshot),
            context_bundle_sha256=record.proposal_snapshot.context_bundle_sha256,
            profile_id=self.profile.profile_id,
            profile_version=self.profile.version,
            decided_at=decided_at,
        )

        reviewer_decision = ReviewerDecision(
            reviewer=reviewer.identity,
            decision=decision,  # type: ignore[arg-type]
            reason=reason,
            decided_at=decided_at,
        )
        updated_decisions = [*record.reviewer_decisions, reviewer_decision]

        new_state = self._transition_after_review(record, decision, updated_decisions)
        updated_signatures = [*record.decision_signatures, signature]
        updated = record.model_copy(
            update={
                "reviewer_decisions": updated_decisions,
                "state": new_state,
                "decided_at": decided_at,
                "decision_signatures": updated_signatures,
            }
        )
        self._records[record_id] = updated
        return updated

    def _transition_after_review(
        self,
        record: AcceptanceRecord,
        decision: str,
        decisions: list[ReviewerDecision],
    ) -> AcceptanceState:
        if decision == "rejected":
            return AcceptanceState.REJECTED
        if decision == "changes_requested":
            return AcceptanceState.VALIDATED
        if record.state != AcceptanceState.QUALIFIED:
            return record.state
        if any(d.decision == "approved" for d in decisions):
            return AcceptanceState.ACCEPTED
        return record.state

    async def promote(
        self,
        record_id: str,
        reviewer_identity: str,
        proposal_author_identities: set[str],
    ) -> AcceptanceRecord:
        """Promote an accepted record after a second independent approver."""
        record = self._require(record_id)
        if record.state != AcceptanceState.ACCEPTED:
            msg = "only accepted records may be promoted"
            raise AcceptanceError(msg)

        if self.profile.require_two_approvers_for_promote:
            prior_approvers = {
                d.reviewer
                for d in record.reviewer_decisions
                if d.decision == "approved"
            }
            if reviewer_identity in prior_approvers:
                msg = "promotion requires a second independent approver"
                raise AcceptanceError(msg)

        try:
            reviewer = self.registry.assert_can_decide(
                reviewer_identity, proposal_author_identities, "approved"
            )
        except IdentityError as exc:
            raise AcceptanceError(str(exc)) from exc

        decided_at = now_iso()
        signature = self.signer.sign(
            proposal_id=record.proposal_id,
            decision="approved",
            reason="promoted after independent review",
            reviewer=reviewer,
            patch_digest=self._patch_digest(record.proposal_snapshot),
            context_bundle_sha256=record.proposal_snapshot.context_bundle_sha256,
            profile_id=self.profile.profile_id,
            profile_version=self.profile.version,
            decided_at=decided_at,
        )
        decision = ReviewerDecision(
            reviewer=reviewer.identity,
            decision="approved",
            reason="promoted after independent review",
            decided_at=decided_at,
        )
        updated = record.model_copy(
            update={
                "reviewer_decisions": [*record.reviewer_decisions, decision],
                "state": AcceptanceState.PROMOTED,
                "decided_at": decided_at,
                "decision_signatures": [*record.decision_signatures, signature],
            }
        )
        self._records[record_id] = updated
        return updated

    async def reject(
        self,
        record_id: str,
        reviewer_identity: str,
        reason: str,
        rejection_class: RejectionClass,
        proposal_author_identities: set[str],
    ) -> AcceptanceRecord:
        """Reject a record with a canonical rejection class."""
        record = await self.record_review(
            record_id,
            reviewer_identity,
            "rejected",
            reason,
            proposal_author_identities,
        )
        updated = record.model_copy(
            update={"rejection_class": rejection_class, "rejection_reason": reason}
        )
        self._records[record.record_id] = updated
        return updated

    def build_review_view(self, record_id: str) -> ReviewView:
        """Return a diff-centric review projection with raw evidence."""
        record = self._require(record_id)
        missing = [
            spec.gate_id
            for spec in self.profile.gates
            if spec.mandatory
            and not any(r.gate_id == spec.gate_id for r in record.gate_results)
        ]
        return ReviewView(
            proposal_id=record.proposal_id,
            status=record.state,
            patch_digest=self._patch_digest(record.proposal_snapshot),
            context_bundle_sha256=record.proposal_snapshot.context_bundle_sha256,
            profile=self.profile,
            gate_results=record.gate_results,
            reviewer_decisions=record.reviewer_decisions,
            uncertainty=record.proposal_snapshot.uncertainty,
            changed_files=record.proposal_snapshot.write_scope.allowed_paths,
            missing_gates=missing,
            limitations=[
                "coverage is diagnostic only",
                "mutation denominator must be documented",
            ],
            rejection_class=record.rejection_class,
        )

    def _require(self, record_id: str) -> AcceptanceRecord:
        record = self._records.get(record_id)
        if record is None:
            msg = f"unknown acceptance record: {record_id}"
            raise AcceptanceError(msg)
        return record

    @staticmethod
    def _patch_digest(proposal: Proposal) -> str:
        digest = hashlib.sha256(proposal.content_ref.encode("utf-8")).hexdigest()
        return f"sha256:{digest}"


__all__ = ["AcceptanceError", "AcceptanceService"]
