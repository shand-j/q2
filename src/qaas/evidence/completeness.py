"""Deterministic completeness evaluation and qualification gate (INV-013, FR-005-04)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from qaas.contracts.common import DIGEST_RE, RunStatus, ShardStatus
from qaas.contracts.models import (
    Completeness,
    EvidenceBundle,
    ShardResult,
)
from qaas.evidence.errors import CompletenessViolationError
from qaas.evidence.models import ArtifactStatus
from qaas.evidence.specs import (
    RunEvidencePlan,
    ShardExecutionResult,
    StoredArtifact,
)

_SEVERITY_ORDER: tuple[RunStatus, ...] = (
    RunStatus.QUARANTINED,
    RunStatus.FAILED,
    RunStatus.INFRASTRUCTURE_FAILED,
    RunStatus.CANCELLED,
)


class CompletenessEvaluator:
    """Computes completeness solely from required shards and verified artifacts."""

    def materialize_shards(
        self,
        plan: RunEvidencePlan,
        results: Mapping[str, ShardExecutionResult],
        artifacts: Sequence[StoredArtifact],
    ) -> list[ShardResult]:
        """Return ``ShardResult`` entries for every required and reported shard."""
        ordered_ids = [
            req.shard_id
            for req in sorted(
                plan.shards, key=lambda item: (item.ordinal, item.shard_id)
            )
        ]
        extra_ids = sorted(set(results) - set(ordered_ids))
        shards: list[ShardResult] = []
        for shard_id in (*ordered_ids, *extra_ids):
            result = results.get(shard_id)
            if result is None:
                shards.append(
                    ShardResult(
                        shard_id=shard_id,
                        attempt=plan.attempt,
                        terminal_classification=ShardStatus.INCOMPLETE,
                        required_artifacts_present=False,
                        previous_attempt_id=None,
                    )
                )
                continue
            present = self._shard_artifacts_satisfied(plan, shard_id, artifacts)
            shards.append(
                ShardResult(
                    shard_id=shard_id,
                    attempt=result.attempt,
                    terminal_classification=result.terminal_classification,
                    required_artifacts_present=present,
                    previous_attempt_id=result.previous_attempt_id,
                )
            )
        return shards

    def evaluate(
        self,
        plan: RunEvidencePlan,
        results: Mapping[str, ShardExecutionResult],
        artifacts: Sequence[StoredArtifact],
    ) -> Completeness:
        """Evaluate required shards/artifacts and record every missing item."""
        missing: list[str] = []
        reasons: list[str] = []
        planned_ids = {req.shard_id for req in plan.shards}
        for extra_id in sorted(set(results) - planned_ids):
            missing.append(f"shard:{extra_id}:unplanned")
            reasons.append(
                f"shard '{extra_id}' reported a result but is not declared "
                "in the run plan"
            )
        for req_shard in sorted(
            plan.shards, key=lambda item: (item.ordinal, item.shard_id)
        ):
            shard_id = req_shard.shard_id
            result = results.get(shard_id)
            if result is None:
                missing.append(f"shard:{shard_id}:terminal_result")
                reasons.append(f"required shard '{shard_id}' has no terminal result")
            elif result.terminal_classification == ShardStatus.INCOMPLETE:
                missing.append(f"shard:{shard_id}:terminal_result")
                reasons.append(
                    f"required shard '{shard_id}' has no terminal classification"
                )
            elif (
                result.terminal_classification == ShardStatus.PASSED
                and result.exit_code is not None
                and result.exit_code != 0
            ):
                missing.append(f"shard:{shard_id}:exit_code")
                reasons.append(
                    f"required shard '{shard_id}' reported passed with non-zero "
                    f"exit_code={result.exit_code}"
                )

            for req_artifact in req_shard.required_artifacts:
                if not req_artifact.required:
                    continue
                candidates = [
                    art
                    for art in artifacts
                    if art.shard_id == shard_id
                    and art.artifact_type == req_artifact.artifact_type
                ]
                verified = [
                    art
                    for art in candidates
                    if art.status == ArtifactStatus.VERIFIED
                    and art.media_type in req_artifact.media_types
                    and art.size_bytes <= req_artifact.max_size_bytes
                    and bool(DIGEST_RE.match(art.digest))
                ]
                found = len(verified)
                if found >= req_artifact.min_count:
                    continue
                key = f"artifact:{shard_id}:{req_artifact.artifact_type}"
                if key not in missing:
                    missing.append(key)
                    reasons.append(
                        self._missing_artifact_reason(
                            shard_id,
                            req_artifact.artifact_type,
                            req_artifact.min_count,
                            found,
                            candidates,
                        )
                    )
        return Completeness(
            complete=not missing,
            missing_required=missing,
            reasons=reasons,
        )

    @staticmethod
    def _missing_artifact_reason(
        shard_id: str,
        artifact_type: str,
        min_count: int,
        found: int,
        candidates: Sequence[StoredArtifact],
    ) -> str:
        if not candidates:
            return (
                f"required artifact '{artifact_type}' for shard '{shard_id}' is absent "
                f"(need {min_count}, verified {found})"
            )
        statuses = sorted({art.status.value for art in candidates})
        if ArtifactStatus.QUARANTINED.value in statuses:
            return (
                f"required artifact '{artifact_type}' for shard '{shard_id}' is "
                f"quarantined or unverified (statuses={statuses})"
            )
        return (
            f"required artifact '{artifact_type}' for shard '{shard_id}' has "
            f"{found}/{min_count} verified matching artifacts (statuses={statuses})"
        )

    def _shard_artifacts_satisfied(
        self,
        plan: RunEvidencePlan,
        shard_id: str,
        artifacts: Sequence[StoredArtifact],
    ) -> bool:
        req_shard = next(
            (item for item in plan.shards if item.shard_id == shard_id), None
        )
        if req_shard is None:
            return False
        for req_artifact in req_shard.required_artifacts:
            if not req_artifact.required:
                continue
            count = sum(
                1
                for art in artifacts
                if art.shard_id == shard_id
                and art.artifact_type == req_artifact.artifact_type
                and art.status == ArtifactStatus.VERIFIED
                and art.media_type in req_artifact.media_types
                and art.size_bytes <= req_artifact.max_size_bytes
                and bool(DIGEST_RE.match(art.digest))
            )
            if count < req_artifact.min_count:
                return False
        return True

    def derive_status(
        self,
        *,
        requested_status: RunStatus,
        completeness: Completeness,
        shards: Sequence[ShardResult],
        has_quarantined_artifacts: bool = False,
    ) -> RunStatus:
        """Derive a terminal RunStatus that can never pass with missing evidence."""
        shard_statuses = {shard.terminal_classification for shard in shards}
        if not completeness.complete:
            if has_quarantined_artifacts or ShardStatus.QUARANTINED in shard_statuses:
                return RunStatus.QUARANTINED
            for candidate in (
                ShardStatus.QUARANTINED,
                ShardStatus.FAILED,
                ShardStatus.INFRASTRUCTURE_FAILED,
                ShardStatus.CANCELLED,
            ):
                if candidate in shard_statuses:
                    return RunStatus(candidate.value)
            return RunStatus.INCOMPLETE

        for run_candidate in _SEVERITY_ORDER:
            if ShardStatus(run_candidate.value) in shard_statuses:
                return run_candidate
        if requested_status == RunStatus.QUARANTINED:
            return RunStatus.QUARANTINED
        if requested_status in (
            RunStatus.FAILED,
            RunStatus.INFRASTRUCTURE_FAILED,
            RunStatus.CANCELLED,
        ):
            return requested_status
        return RunStatus.PASSED


def assert_passing_qualification(bundle: EvidenceBundle | Mapping[str, object]) -> None:
    """Enforce that only complete, verified, all-passed bundles qualify as passing.

    Args:
        bundle: Finalized canonical EvidenceBundle model or wire mapping.

    Raises:
        CompletenessViolationError: If the bundle is incomplete, has missing or
            unverified evidence, or has any non-passed shard.
    """
    model = (
        bundle
        if isinstance(bundle, EvidenceBundle)
        else EvidenceBundle.model_validate(bundle)
    )
    if model.status != RunStatus.PASSED:
        msg = f"bundle status {model.status.value} is not a passing qualification"
        raise CompletenessViolationError(msg)
    if not model.completeness.complete or model.completeness.missing_required:
        msg = "incomplete evidence cannot be used as a passing qualification"
        raise CompletenessViolationError(msg)
    for shard in model.shards:
        if (
            shard.terminal_classification != ShardStatus.PASSED
            or not shard.required_artifacts_present
        ):
            msg = f"shard {shard.shard_id} is not passed with verified artifacts"
            raise CompletenessViolationError(msg)
    for artifact in model.artifacts:
        if not DIGEST_RE.match(artifact.digest):
            msg = f"artifact {artifact.artifact_id} lacks a verified SHA-256 digest"
            raise CompletenessViolationError(msg)


__all__ = ["CompletenessEvaluator", "assert_passing_qualification"]
