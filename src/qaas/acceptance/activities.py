"""Temporal activities for PRD-010 acceptance and publication."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from temporalio import activity

from qaas.acceptance.gates import EvidenceStorePort, TestBackendPort
from qaas.acceptance.models import (
    AcceptanceProfile,
    AcceptanceRecord,
    PublicationTarget,
)
from qaas.acceptance.publication import (
    IdempotencyConflictError,
    PublicationBackend,
    PublicationError,
    PublicationService,
    ScopeViolationError,
)
from qaas.acceptance.reviewers import ReviewerRegistry, SignatureService
from qaas.acceptance.service import AcceptanceService
from qaas.contracts.adapter_spi import AdapterError, IdempotencyIdentity
from qaas.contracts.canonical import canonical_sha256
from qaas.contracts.common import ErrorClass
from qaas.contracts.models import Proposal
from qaas.orchestration.errors import FailClosedError
from qaas.orchestration.ledger import SideEffectLedger
from qaas.orchestration.models import SideEffectKind, SideEffectState


@dataclass
class AcceptanceActivityDeps:
    """Dependencies for acceptance activities."""

    profile: AcceptanceProfile
    reviewer_registry: ReviewerRegistry
    evidence_store: EvidenceStorePort
    test_backend: TestBackendPort
    publication_backend: PublicationBackend
    ledger: SideEffectLedger
    signature_key: bytes


class AcceptanceActivities:
    """Policy-checked Temporal activities for proposal acceptance."""

    def __init__(self, deps: AcceptanceActivityDeps) -> None:
        self._deps = deps
        key = deps.signature_key
        if not key:
            msg = "acceptance activities require a configured signature key"
            raise FailClosedError(msg)
        self._service = AcceptanceService(
            profile=deps.profile,
            reviewer_registry=deps.reviewer_registry,
            evidence_store=deps.evidence_store,
            test_backend=deps.test_backend,
            signature_service=SignatureService(key),
        )
        self._publication = PublicationService(deps.publication_backend)

    @activity.defn(name="acceptance.evaluate")
    async def evaluate(self, proposal: dict[str, Any]) -> dict[str, Any]:
        """Run independent acceptance gates for a proposal."""
        status = proposal.get("status")
        if status != "draft":
            msg = f"acceptance can only evaluate draft proposals, got {status}"
            raise FailClosedError(msg)
        canonical = Proposal.model_validate(proposal)
        record = await self._service.evaluate(canonical)
        return record.model_dump(mode="json")

    @activity.defn(name="acceptance.record_review")
    async def record_review(self, request: dict[str, Any]) -> dict[str, Any]:
        """Record an independent reviewer decision."""
        record_id = request["record_id"]
        reviewer = request["reviewer_identity"]
        decision = request["decision"]
        reason = request["reason"]
        authors = set(request.get("proposal_author_identities", []))
        record = await self._service.record_review(
            record_id, reviewer, decision, reason, authors
        )
        return record.model_dump(mode="json")

    @activity.defn(name="acceptance.promote")
    async def promote(self, request: dict[str, Any]) -> dict[str, Any]:
        """Promote an accepted record after a second independent approver."""
        record_id = request["record_id"]
        reviewer = request["reviewer_identity"]
        authors = set(request.get("proposal_author_identities", []))
        record = await self._service.promote(record_id, reviewer, authors)
        return record.model_dump(mode="json")

    @activity.defn(name="acceptance.publish")
    async def publish(self, request: dict[str, Any]) -> dict[str, Any]:
        """Publish an accepted proposal through the side-effect ledger."""
        record = AcceptanceRecord.model_validate(request["record"])
        target = PublicationTarget(request["target"])
        revision = request["revision"]
        paths = request["paths"]

        identity = IdempotencyIdentity(
            instance_id=record.instance_id,
            run_id=record.run_id,
            idempotency_key=PublicationService.idempotency_key(
                record.proposal_id, target, revision
            ),
            attempt=request.get("attempt", 1),
        )
        request_digest = canonical_sha256(request)
        ledger_record, should_dispatch = await self._deps.ledger.begin(
            instance_id=record.instance_id,
            run_id=record.run_id,
            kind=SideEffectKind.PROPOSAL_WRITE,
            identity=identity,
            request_sha256=request_digest,
        )
        if not should_dispatch:
            return self._replay_result(ledger_record)

        try:
            published = await self._publication.publish(record, target, revision, paths)
            await self._deps.ledger.succeed(
                instance_id=record.instance_id,
                effect_id=ledger_record.effect_id,
                provider_handle=published.handle or "",
                result=published.model_dump(mode="json"),
            )
            return published.model_dump(mode="json")
        except Exception as exc:
            adapter_error = self._classify_publication_error(exc)
            await self._deps.ledger.fail(
                instance_id=record.instance_id,
                effect_id=ledger_record.effect_id,
                error=adapter_error,
            )
            raise

    def _replay_result(self, ledger_record: Any) -> dict[str, Any]:
        """Return a completed ledger result for idempotent replay."""
        state = ledger_record.state
        if state == SideEffectState.SUCCEEDED:
            result = ledger_record.result
            if isinstance(result, dict):
                return result
            msg = "completed ledger effect has no stored result"
            raise FailClosedError(msg)
        if state == SideEffectState.RECONCILED:
            result = ledger_record.result
            if isinstance(result, dict) and result.get("reconcile_applied") is True:
                return result
            msg = "reconciled effect did not apply; cannot replay"
            raise FailClosedError(msg)
        msg = f"effect {ledger_record.effect_id} is {state.value}; cannot dispatch"
        raise FailClosedError(msg)

    def _classify_publication_error(self, exc: Exception) -> AdapterError:
        """Map publication exceptions to the adapter error taxonomy."""
        if isinstance(exc, ScopeViolationError):
            return AdapterError(
                message=str(exc),
                error_class=ErrorClass.SECURITY_SIGNAL,
                code="scope_violation",
                retryable=False,
                outcome_unknown=False,
            )
        if isinstance(exc, IdempotencyConflictError):
            return AdapterError(
                message=str(exc),
                error_class=ErrorClass.SECURITY_SIGNAL,
                code="idempotency_conflict",
                retryable=False,
                outcome_unknown=False,
            )
        if isinstance(exc, PublicationError):
            return AdapterError(
                message=str(exc),
                error_class=ErrorClass.PRODUCT_FAILURE,
                code="publication_denied",
                retryable=False,
                outcome_unknown=False,
            )
        return AdapterError(
            message=str(exc),
            error_class=ErrorClass.UNKNOWN,
            code="publication_failed",
            retryable=True,
            outcome_unknown=True,
        )


__all__ = ["AcceptanceActivities", "AcceptanceActivityDeps"]
