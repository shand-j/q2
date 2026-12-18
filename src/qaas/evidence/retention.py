"""Artifact classification, retention windows, and legal/quarantine/proposal holds."""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta

from botocore.exceptions import BotoCoreError, ClientError
from pydantic import BaseModel, ConfigDict, Field

from qaas.evidence.errors import EvidenceNotFoundError, RetentionProtectedError
from qaas.evidence.models import (
    PROTECTED_PROPOSAL_STATUSES,
    ArtifactStatus,
    HoldScope,
    RetentionAction,
)
from qaas.evidence.specs import (
    EvidenceHold,
    ProposalEvidenceRef,
    RetentionDecision,
    StoredArtifact,
    utc_now,
)
from qaas.evidence.storage import ArtifactBlobStore
from qaas.evidence.store import EvidenceStore
from qaas.evidence.telemetry import DEFAULT_METRICS, EvidenceMetrics, trace_operation

_DURATION_RE = re.compile(r"^(\d+)([hdwmy])$")
_UNIT_DAYS = {"h": 1 / 24, "d": 1, "w": 7, "m": 30, "y": 365}


class RetentionPolicy(BaseModel):
    """Instance retention rules by classification and artifact category."""

    model_config = ConfigDict(extra="forbid")

    default_days: int = Field(default=90, ge=1)
    classification_days: dict[str, int] = Field(
        default_factory=lambda: {
            "synthetic": 90,
            "public": 90,
            "internal": 90,
            "confidential": 180,
            "restricted": 30,
        }
    )
    category_max_days: dict[str, int] = Field(
        default_factory=lambda: {
            "video": 14,
            "trace": 30,
            "screenshot": 60,
            "log": 60,
            "junit_xml": 180,
            "coverage": 90,
        }
    )
    quarantine_days: int = Field(default=30, ge=1)
    max_days: int = Field(default=365, ge=1)

    def retention_days(self, artifact: StoredArtifact) -> int:
        """Compute the effective retention window in days for an artifact."""
        if artifact.status == ArtifactStatus.QUARANTINED:
            return min(self.quarantine_days, self.max_days)
        requested = parse_retention_days(artifact.retention)
        if requested is None:
            requested = self.classification_days.get(
                artifact.classification.value, self.default_days
            )
        if artifact.artifact_type in self.category_max_days:
            requested = min(requested, self.category_max_days[artifact.artifact_type])
        return max(1, min(requested, self.max_days))


def parse_retention_days(value: str) -> int | None:
    """Parse compact retention strings such as ``90d``, ``12h``, ``4w``, or ``1y``."""
    match = _DURATION_RE.match(value.strip().lower())
    if not match:
        return None
    amount = int(match.group(1))
    days = amount * _UNIT_DAYS[match.group(2)]
    return max(1, int(days + 0.999999))


class RetentionReport(BaseModel):
    """Summary of one retention sweep for an instance."""

    model_config = ConfigDict(extra="forbid")

    instance_id: str
    evaluated_at: datetime
    decisions: list[RetentionDecision] = Field(default_factory=list)

    def count(self, action: RetentionAction) -> int:
        """Count decisions with the given action."""
        return sum(1 for item in self.decisions if item.action == action)


class RetentionEngine:
    """Applies instance retention while protecting held and proposal-linked evidence."""

    def __init__(
        self,
        store: EvidenceStore,
        blobs: ArtifactBlobStore,
        *,
        policy: RetentionPolicy | None = None,
        metrics: EvidenceMetrics = DEFAULT_METRICS,
    ) -> None:
        """Initialize the retention engine."""
        self.store = store
        self.blobs = blobs
        self.policy = policy or RetentionPolicy()
        self.metrics = metrics

    def evaluate(
        self,
        artifact: StoredArtifact,
        *,
        holds: list[EvidenceHold],
        proposals: list[ProposalEvidenceRef],
        now: datetime,
    ) -> RetentionDecision:
        """Decide whether an artifact is retained, protected, or deleted."""
        protecting_holds = [
            hold
            for hold in holds
            if hold.active
            and (
                (
                    hold.scope == HoldScope.ARTIFACT
                    and hold.target_id == artifact.artifact_id
                )
                or (
                    hold.scope == HoldScope.BUNDLE
                    and artifact.evidence_id is not None
                    and hold.target_id == artifact.evidence_id
                )
                or (hold.scope == HoldScope.RUN and hold.target_id == artifact.run_id)
            )
        ]
        if protecting_holds:
            hold_ids = sorted(hold.hold_id for hold in protecting_holds)
            return RetentionDecision(
                artifact_id=artifact.artifact_id,
                instance_id=artifact.instance_id,
                action=RetentionAction.PROTECTED_HOLD,
                reason=f"protected by active hold(s): {', '.join(hold_ids)}",
                policy=artifact.retention,
                evaluated_at=now,
            )

        protecting_proposals = [
            ref
            for ref in proposals
            if artifact.evidence_id is not None
            and ref.evidence_id == artifact.evidence_id
            and ref.proposal_status in PROTECTED_PROPOSAL_STATUSES
        ]
        if protecting_proposals:
            proposal_ids = sorted(ref.proposal_id for ref in protecting_proposals)
            return RetentionDecision(
                artifact_id=artifact.artifact_id,
                instance_id=artifact.instance_id,
                action=RetentionAction.PROTECTED_PROPOSAL,
                reason=(
                    "referenced by active/accepted proposal(s): "
                    + ", ".join(proposal_ids)
                ),
                policy=artifact.retention,
                evaluated_at=now,
            )

        days = self.policy.retention_days(artifact)
        expires_at = artifact.created_at.astimezone(UTC) + timedelta(days=days)
        if now.astimezone(UTC) < expires_at:
            return RetentionDecision(
                artifact_id=artifact.artifact_id,
                instance_id=artifact.instance_id,
                action=RetentionAction.RETAINED,
                reason=(
                    f"retention window ({days}d) expires at {expires_at.isoformat()}"
                ),
                policy=artifact.retention,
                evaluated_at=now,
            )
        return RetentionDecision(
            artifact_id=artifact.artifact_id,
            instance_id=artifact.instance_id,
            action=RetentionAction.DELETED,
            reason=f"retention window ({days}d) expired at {expires_at.isoformat()}",
            policy=artifact.retention,
            evaluated_at=now,
        )

    async def apply_retention(
        self, instance_id: str, *, now: datetime | None = None
    ) -> RetentionReport:
        """Evaluate and apply retention for all eligible artifacts in an instance."""
        evaluated_at = now or utc_now()
        holds = await self.store.list_holds(instance_id, active_only=True)
        proposals = await self.store.list_proposal_refs(instance_id)
        artifacts = await self.store.list_artifacts(instance_id)
        report = RetentionReport(instance_id=instance_id, evaluated_at=evaluated_at)
        for artifact in artifacts:
            if artifact.status in (ArtifactStatus.DELETED, ArtifactStatus.UPLOADING):
                continue
            with trace_operation(
                "evidence.retention.evaluate",
                attributes={
                    "qaas.instance_id": instance_id,
                    "qaas.artifact_id": artifact.artifact_id,
                    "qaas.digest": artifact.digest,
                },
            ):
                decision = self.evaluate(
                    artifact, holds=holds, proposals=proposals, now=evaluated_at
                )
                if decision.action == RetentionAction.DELETED:
                    decision = await self._delete_eligible(artifact, decision)
                await self.store.add_retention_decision(decision)
                report.decisions.append(decision)
                self.metrics.retention_actions.add(1, {"action": decision.action.value})
        return report

    async def _delete_eligible(
        self, artifact: StoredArtifact, decision: RetentionDecision
    ) -> RetentionDecision:
        try:
            await self.blobs.delete(artifact.storage_key)
        except (OSError, BotoCoreError, ClientError) as exc:
            self.metrics.deletion_backlog.add(1, {"reason": "backend_error"})
            if artifact.status != ArtifactStatus.PENDING_DELETION:
                await self.store.update_artifact_status(
                    artifact.instance_id,
                    artifact.artifact_id,
                    ArtifactStatus.PENDING_DELETION,
                )
            return decision.model_copy(
                update={
                    "action": RetentionAction.PENDING_DELETION,
                    "reason": (
                        f"physical deletion deferred for retry: {type(exc).__name__}"
                    ),
                }
            )
        await self.store.update_artifact_status(
            artifact.instance_id,
            artifact.artifact_id,
            ArtifactStatus.DELETED,
            deleted_at=decision.evaluated_at,
        )
        return decision

    async def delete_artifact(
        self,
        *,
        instance_id: str,
        artifact_id: str,
        permissions: frozenset[str],
        now: datetime | None = None,
    ) -> RetentionDecision:
        """Explicitly delete one artifact if retention-authorized and unprotected."""
        if "artifact:retention" not in permissions:
            msg = "missing artifact:retention permission"
            raise RetentionProtectedError(msg)
        artifact = await self.store.get_artifact(instance_id, artifact_id)
        if artifact is None or artifact.status == ArtifactStatus.DELETED:
            raise EvidenceNotFoundError(f"artifact {artifact_id} not found")
        evaluated_at = now or utc_now()
        holds = await self.store.list_holds(instance_id, active_only=True)
        proposals = await self.store.list_proposal_refs(instance_id)
        decision = self.evaluate(
            artifact, holds=holds, proposals=proposals, now=evaluated_at
        )
        if decision.action in (
            RetentionAction.PROTECTED_HOLD,
            RetentionAction.PROTECTED_PROPOSAL,
        ):
            await self.store.add_retention_decision(decision)
            self.metrics.retention_actions.add(1, {"action": decision.action.value})
            raise RetentionProtectedError(decision.reason)
        decision = decision.model_copy(
            update={
                "action": RetentionAction.DELETED,
                "reason": "explicit retention-authorized deletion",
            }
        )
        decision = await self._delete_eligible(artifact, decision)
        await self.store.add_retention_decision(decision)
        self.metrics.retention_actions.add(1, {"action": decision.action.value})
        return decision


__all__ = [
    "RetentionEngine",
    "RetentionPolicy",
    "RetentionReport",
    "parse_retention_days",
]
