"""EvidenceBundle registry, RunSpec lineage binding, and safe download mediation."""

from __future__ import annotations

import hashlib
from typing import Any

from pydantic import ValidationError

from qaas.contracts.canonical import canonical_sha256, run_spec_sha256
from qaas.contracts.common import (
    CONTRACT_VERSION,
    RunStatus,
    ShardStatus,
    parse_utc_timestamp,
)
from qaas.contracts.models import EvidenceBundle, Proposal
from qaas.contracts.validation import validate_contract
from qaas.evidence.completeness import (
    CompletenessEvaluator,
    assert_passing_qualification,
)
from qaas.evidence.errors import (
    CompletenessViolationError,
    CrossInstanceAccessError,
    DigestMismatchError,
    EvidenceError,
    EvidenceNotFoundError,
    QuarantinedArtifactError,
    UploadConflictError,
)
from qaas.evidence.models import (
    ArtifactStatus,
    DefectAction,
    DefectSeverity,
    DefectType,
    HoldScope,
    HoldType,
)
from qaas.evidence.safety import (
    DEFAULT_MAX_ARTIFACT_BYTES,
    SafetyPolicy,
    build_safe_download_headers,
)
from qaas.evidence.specs import (
    BundleRecord,
    EvidenceDefect,
    EvidenceHold,
    ProposalEvidenceRef,
    RunEvidencePlan,
    SafeDownload,
    ShardExecutionResult,
    new_id,
    utc_now,
)
from qaas.evidence.storage import ArtifactBlobStore
from qaas.evidence.store import EvidenceStore
from qaas.evidence.telemetry import DEFAULT_METRICS, EvidenceMetrics, trace_operation

READ_PERMISSION = "artifact:read"
QUARANTINE_READ_PERMISSION = "artifact:quarantine_read"
FINALIZE_PERMISSION = "evidence:finalize"


class EvidenceRegistry:
    """Creates run plans, records shard lineage, and finalizes immutable bundles."""

    def __init__(
        self,
        store: EvidenceStore,
        blobs: ArtifactBlobStore,
        *,
        evaluator: CompletenessEvaluator | None = None,
        safety_policy: SafetyPolicy | None = None,
        metrics: EvidenceMetrics = DEFAULT_METRICS,
    ) -> None:
        """Initialize the registry over an evidence store and blob backend."""
        self.store = store
        self.blobs = blobs
        self.evaluator = evaluator or CompletenessEvaluator()
        self.safety_policy = safety_policy or SafetyPolicy()
        self.metrics = metrics

    async def create_plan(
        self, plan: RunEvidencePlan, *, instance_id: str | None = None
    ) -> RunEvidencePlan:
        """Register a run attempt plan after verifying RunSpec digest and caller."""
        if instance_id is not None and plan.instance_id != instance_id:
            raise CrossInstanceAccessError("plan instance_id differs from caller")
        actual_digest = run_spec_sha256(plan.run_spec)
        if actual_digest != plan.run_spec_sha256:
            msg = (
                f"plan run_spec_sha256 {plan.run_spec_sha256} does not match "
                f"canonical RunSpec digest {actual_digest}"
            )
            raise DigestMismatchError(msg)
        if plan.run_spec.get("instance_id") != plan.instance_id:
            raise CrossInstanceAccessError("plan instance_id differs from RunSpec")
        if plan.run_spec.get("run_id") != plan.run_id:
            msg = "plan run_id differs from RunSpec"
            raise EvidenceError(msg, code="run_id_mismatch")
        await self.store.upsert_plan(plan)
        return plan

    async def record_shard_result(
        self,
        *,
        instance_id: str,
        run_id: str,
        attempt: int,
        result: ShardExecutionResult,
    ) -> None:
        """Record a terminal or incomplete shard outcome for a run attempt."""
        plan = await self._require_plan(instance_id, run_id, attempt)
        if attempt != plan.attempt or result.attempt != attempt:
            msg = "shard attempt does not match run plan attempt"
            raise EvidenceError(msg, code="attempt_mismatch")
        if result.shard_id not in {req.shard_id for req in plan.shards}:
            msg = f"shard '{result.shard_id}' is not declared in the run plan"
            raise EvidenceError(msg, code="unplanned_shard")
        if (
            result.terminal_classification == ShardStatus.PASSED
            and result.exit_code is not None
            and result.exit_code != 0
        ):
            msg = "passed shard result must have exit_code 0 or null"
            raise EvidenceError(msg, code="invalid_shard_result")
        with trace_operation(
            "evidence.shard.record",
            attributes={
                "qaas.instance_id": instance_id,
                "qaas.run_id": run_id,
                "qaas.attempt": attempt,
                "qaas.shard_id": result.shard_id,
            },
        ):
            await self.store.record_shard_result(instance_id, run_id, attempt, result)

    async def finalize_bundle(
        self,
        *,
        instance_id: str,
        run_id: str,
        attempt: int,
        ended_at: str,
        requested_status: RunStatus = RunStatus.PASSED,
    ) -> EvidenceBundle:
        """Finalize an immutable EvidenceBundle with deterministic completeness.

        Re-finalizing an already finalized attempt returns the original bundle.
        Requesting ``passed`` for an attempt whose finalized bundle is incomplete
        raises :class:`CompletenessViolationError`.
        """
        parse_utc_timestamp(ended_at)
        existing = await self.store.get_bundle_for_attempt(instance_id, run_id, attempt)
        if existing is not None:
            model = self._verify_record(existing)
            if requested_status == RunStatus.PASSED:
                await self.assert_passing(model)
            return model

        plan = await self._require_plan(instance_id, run_id, attempt)
        if run_spec_sha256(plan.run_spec) != plan.run_spec_sha256:
            msg = "stored RunSpec does not match bound run_spec_sha256"
            raise DigestMismatchError(msg)
        if parse_utc_timestamp(ended_at) < parse_utc_timestamp(plan.started_at):
            msg = "ended_at precedes plan started_at"
            raise EvidenceError(msg, code="invalid_timestamps")

        with trace_operation(
            "evidence.bundle.finalize",
            attributes={
                "qaas.instance_id": instance_id,
                "qaas.run_id": run_id,
                "qaas.attempt": attempt,
            },
        ):
            for snapshot_attempt in range(3):
                results_list = await self.store.list_shard_results(
                    instance_id, run_id, attempt
                )
                results = {item.shard_id: item for item in results_list}
                artifacts = await self.store.list_artifacts(
                    instance_id, run_id=run_id, attempt=attempt
                )
                shards = self.evaluator.materialize_shards(plan, results, artifacts)
                completeness = self.evaluator.evaluate(plan, results, artifacts)
                status = self.evaluator.derive_status(
                    requested_status=requested_status,
                    completeness=completeness,
                    shards=shards,
                    has_quarantined_artifacts=any(
                        item.status == ArtifactStatus.QUARANTINED for item in artifacts
                    ),
                )
                evidence_id = new_id()
                verified = sorted(
                    (
                        item
                        for item in artifacts
                        if item.status == ArtifactStatus.VERIFIED
                    ),
                    key=lambda item: (item.shard_id, item.artifact_id),
                )
                unsigned: dict[str, Any] = {
                    "schema_version": CONTRACT_VERSION,
                    "evidence_id": evidence_id,
                    "instance_id": plan.instance_id,
                    "run_id": plan.run_id,
                    "attempt": plan.attempt,
                    "run_spec_sha256": plan.run_spec_sha256,
                    "status": status.value,
                    "shards": [shard.model_dump(mode="json") for shard in shards],
                    "artifacts": [
                        item.to_manifest().model_dump(mode="json") for item in verified
                    ],
                    "environment": {
                        key: value
                        for key, value in plan.environment.model_dump(
                            mode="json"
                        ).items()
                        if not (key in _OPTIONAL_ENV_FIELDS and value is None)
                    },
                    "started_at": plan.started_at,
                    "ended_at": ended_at,
                    "completeness": completeness.model_dump(mode="json"),
                }
                try:
                    candidate = EvidenceBundle.model_validate(
                        {**unsigned, "bundle_sha256": "sha256:" + "0" * 64}
                    )
                    bundle_digest = compute_bundle_sha256(candidate)
                    document = bundle_to_wire(
                        candidate.model_copy(update={"bundle_sha256": bundle_digest})
                    )
                    validation = validate_contract("EvidenceBundle", document)
                    if not validation.valid:
                        msg = (
                            "EvidenceBundle failed contract validation: "
                            f"{validation.errors}"
                        )
                        raise EvidenceError(msg, code="bundle_contract_invalid")
                    model = EvidenceBundle.model_validate(document)
                except ValidationError as exc:
                    msg = "EvidenceBundle failed schema validation"
                    raise EvidenceError(msg, code="bundle_contract_invalid") from exc
                record = BundleRecord(
                    evidence_id=evidence_id,
                    instance_id=instance_id,
                    run_id=run_id,
                    attempt=attempt,
                    bundle=document,
                    finalized_at=utc_now(),
                )
                try:
                    await self.store.save_bundle(
                        record,
                        results_list,
                        artifact_ids=[item.artifact_id for item in verified],
                        check_verified_snapshot=True,
                    )
                except UploadConflictError as exc:
                    if exc.code == "bundle_artifacts_changed" and snapshot_attempt < 2:
                        continue
                    raise
                break
            for missing_key, reason in zip(
                completeness.missing_required, completeness.reasons, strict=True
            ):
                is_shard = missing_key.startswith("shard:")
                await self.store.add_defect(
                    EvidenceDefect(
                        instance_id=instance_id,
                        run_id=run_id,
                        attempt=attempt,
                        evidence_id=evidence_id,
                        shard_id=missing_key.split(":")[1],
                        defect_type=(
                            DefectType.MISSING_SHARD
                            if is_shard
                            else DefectType.MISSING_ARTIFACT
                        ),
                        severity=DefectSeverity.CRITICAL,
                        action=DefectAction.RECORDED_MISSING,
                        detail={
                            "missing_required": missing_key,
                            "reason": reason,
                            "requested_status": requested_status.value,
                        },
                        created_at=utc_now(),
                    )
                )
            self.metrics.completeness_decisions.add(
                1,
                {
                    "complete": str(completeness.complete).lower(),
                    "status": model.status.value,
                },
            )
            return model

    async def get_bundle(self, *, instance_id: str, evidence_id: str) -> EvidenceBundle:
        """Load a finalized bundle, verifying its canonical integrity digest."""
        record = await self.store.get_bundle(instance_id, evidence_id)
        if record is None:
            raise EvidenceNotFoundError(f"EvidenceBundle {evidence_id} not found")
        return self._verify_record(record)

    @staticmethod
    def _verify_record(record: BundleRecord) -> EvidenceBundle:
        model = EvidenceBundle.model_validate(record.bundle)
        expected = compute_bundle_sha256(model)
        if record.bundle.get("bundle_sha256") != expected:
            msg = f"EvidenceBundle {record.evidence_id} failed integrity verification"
            raise DigestMismatchError(msg)
        return model

    async def verify_artifact_digest(
        self, *, instance_id: str, artifact_id: str
    ) -> bool:
        """Stream stored bytes and verify SHA-256 parity with the manifest."""
        artifact = await self.store.get_artifact(instance_id, artifact_id)
        if artifact is None or artifact.status in (
            ArtifactStatus.DELETED,
            ArtifactStatus.PENDING_DELETION,
        ):
            self.metrics.broken_links.add(1, {"reason": "missing_manifest"})
            return False
        hasher = hashlib.sha256()
        size = 0
        try:
            async for chunk in self.blobs.iter_bytes(artifact.storage_key):
                hasher.update(chunk)
                size += len(chunk)
        except EvidenceNotFoundError:
            self.metrics.broken_links.add(1, {"reason": "missing_object"})
            return False
        matches = (
            size == artifact.size_bytes
            and f"sha256:{hasher.hexdigest()}" == artifact.digest
        )
        if not matches:
            self.metrics.broken_links.add(1, {"reason": "digest_mismatch"})
        return matches

    async def read_artifact(
        self,
        *,
        instance_id: str,
        artifact_id: str,
        permissions: frozenset[str],
        inline: bool = False,
        on_artifact_origin: bool = False,
    ) -> SafeDownload:
        """Read an artifact with safe separate-origin headers after digest checks.

        Args:
            instance_id: Owning engagement instance.
            artifact_id: Logical artifact identifier.
            permissions: Caller permissions; ``artifact:read`` is required and
                quarantined artifacts additionally require ``artifact:quarantine_read``.
            inline: Request inline rendering (honored only on the artifact origin).
            on_artifact_origin: True only when served from the separate artifact
                origin; control-plane reads always force ``attachment``.

        Returns:
            Verified bytes, media type, safe headers, and artifact-origin URL.

        Raises:
            CrossInstanceAccessError: If the caller lacks ``artifact:read``.
            QuarantinedArtifactError: If quarantined without quarantine permission.
            DigestMismatchError: If stored bytes no longer match the manifest digest.
        """
        if READ_PERMISSION not in permissions:
            raise CrossInstanceAccessError("missing artifact:read permission")
        artifact = await self.store.get_artifact(instance_id, artifact_id)
        if artifact is None:
            raise EvidenceNotFoundError(f"artifact {artifact_id} not found")
        if artifact.status == ArtifactStatus.QUARANTINED:
            if QUARANTINE_READ_PERMISSION not in permissions:
                raise QuarantinedArtifactError()
        elif artifact.status != ArtifactStatus.VERIFIED:
            raise EvidenceNotFoundError(
                f"artifact {artifact_id} is {artifact.status.value}"
            )

        data = await self.blobs.read_bytes(
            artifact.storage_key, max_bytes=DEFAULT_MAX_ARTIFACT_BYTES
        )
        actual = f"sha256:{hashlib.sha256(data).hexdigest()}"
        if actual != artifact.digest or len(data) != artifact.size_bytes:
            self.metrics.broken_links.add(1, {"reason": "read_digest_mismatch"})
            msg = f"artifact {artifact_id} failed SHA-256 verification on read"
            raise DigestMismatchError(msg)

        headers = build_safe_download_headers(
            filename=artifact.filename,
            media_type=artifact.media_type,
            disposition="inline" if inline else "attachment",
            on_artifact_origin=on_artifact_origin,
            policy=self.safety_policy,
        )
        url = (
            f"{self.safety_policy.artifact_origin.rstrip('/')}"
            f"/v1/artifacts/{artifact.artifact_id}/content"
        )
        return SafeDownload(
            artifact_id=artifact.artifact_id,
            content=data,
            media_type=artifact.media_type,
            headers=headers,
            url=url,
        )

    async def place_hold(
        self,
        *,
        instance_id: str,
        scope: HoldScope,
        target_id: str,
        hold_type: HoldType,
        reason: str,
        created_by: str,
    ) -> EvidenceHold:
        """Place a legal, quarantine, security, or proposal hold on evidence."""
        hold = EvidenceHold(
            instance_id=instance_id,
            scope=scope,
            target_id=target_id,
            hold_type=hold_type,
            reason=reason,
            created_by=created_by,
            created_at=utc_now(),
        )
        stored_hold = await self.store.put_hold(hold)
        if hold_type == HoldType.QUARANTINE and scope == HoldScope.ARTIFACT:
            artifact = await self.store.get_artifact(instance_id, target_id)
            if artifact is not None and artifact.status == ArtifactStatus.VERIFIED:
                await self.store.update_artifact_status(
                    instance_id, target_id, ArtifactStatus.QUARANTINED
                )
                if artifact.evidence_id is not None:
                    await self.store.add_defect(
                        EvidenceDefect(
                            instance_id=instance_id,
                            run_id=artifact.run_id,
                            attempt=artifact.attempt,
                            evidence_id=artifact.evidence_id,
                            artifact_id=artifact.artifact_id,
                            shard_id=artifact.shard_id or None,
                            defect_type=DefectType.HOLD_PLACED,
                            severity=DefectSeverity.CRITICAL,
                            action=DefectAction.QUARANTINED,
                            detail={
                                "hold_id": stored_hold.hold_id,
                                "hold_type": hold_type.value,
                                "reason": reason,
                                "qualification_revoked": True,
                            },
                            created_at=utc_now(),
                        )
                    )
        return stored_hold

    async def release_hold(
        self, *, instance_id: str, hold_id: str, released_by: str
    ) -> EvidenceHold:
        """Release an active hold with audit attribution."""
        released = await self.store.release_hold(
            instance_id, hold_id, released_by=released_by, released_at=utc_now()
        )
        if (
            released.scope == HoldScope.ARTIFACT
            and released.hold_type == HoldType.QUARANTINE
        ):
            active_holds = await self.store.list_holds(instance_id, active_only=True)
            still_held = any(
                item.scope == HoldScope.ARTIFACT
                and item.hold_type == HoldType.QUARANTINE
                and item.target_id == released.target_id
                for item in active_holds
            )
            if not still_held:
                artifact = await self.store.get_artifact(
                    instance_id, released.target_id
                )
                if (
                    artifact is not None
                    and artifact.status == ArtifactStatus.QUARANTINED
                    and artifact.quarantine_reason is None
                ):
                    await self.store.update_artifact_status(
                        instance_id, artifact.artifact_id, ArtifactStatus.VERIFIED
                    )
        return released

    async def link_proposal(self, proposal: Proposal) -> None:
        """Bind a Proposal's ``evidence_ids`` to protect them from deletion."""
        for evidence_id in proposal.evidence_ids:
            bundle = await self.store.get_bundle(proposal.instance_id, evidence_id)
            if bundle is None:
                raise CrossInstanceAccessError(
                    f"proposal {proposal.proposal_id} references foreign or missing "
                    f"bundle {evidence_id}"
                )
            await self.store.link_proposal(
                ProposalEvidenceRef(
                    proposal_id=proposal.proposal_id,
                    evidence_id=evidence_id,
                    instance_id=proposal.instance_id,
                    proposal_status=proposal.status,
                    updated_at=utc_now(),
                )
            )

    async def assert_passing(self, bundle: EvidenceBundle) -> None:
        """Gate qualification on immutable pass criteria plus live revocation state."""
        assert_passing_qualification(bundle)
        record = await self.store.get_bundle(bundle.instance_id, bundle.evidence_id)
        if record is None or record.instance_id != bundle.instance_id:
            raise CompletenessViolationError(
                "bundle is not a persisted finalized record for this instance"
            )
        stored_model = self._verify_record(record)
        if stored_model.model_dump(mode="json") != bundle.model_dump(mode="json"):
            raise CompletenessViolationError(
                "bundle differs from persisted immutable EvidenceBundle"
            )
        artifact_ids = {item.artifact_id for item in bundle.artifacts}
        for manifest in bundle.artifacts:
            live = await self.store.get_artifact(
                bundle.instance_id, manifest.artifact_id
            )
            if (
                live is None
                or live.status != ArtifactStatus.VERIFIED
                or live.evidence_id != bundle.evidence_id
            ):
                raise CompletenessViolationError(
                    f"artifact {manifest.artifact_id} live status revokes "
                    "passing qualification"
                )
        active_holds = await self.store.list_holds(bundle.instance_id, active_only=True)
        for hold in active_holds:
            if hold.hold_type != HoldType.QUARANTINE or not hold.active:
                continue
            if (
                (
                    hold.scope == HoldScope.BUNDLE
                    and hold.target_id == bundle.evidence_id
                )
                or (hold.scope == HoldScope.RUN and hold.target_id == bundle.run_id)
                or (hold.scope == HoldScope.ARTIFACT and hold.target_id in artifact_ids)
            ):
                raise CompletenessViolationError(
                    "active quarantine hold revokes passing qualification"
                )

    async def _require_plan(
        self, instance_id: str, run_id: str, attempt: int
    ) -> RunEvidencePlan:
        plan = await self.store.get_plan(instance_id, run_id, attempt)
        if plan is None:
            raise EvidenceNotFoundError(
                f"run evidence plan not found for run={run_id} attempt={attempt}"
            )
        return plan


_OPTIONAL_ENV_FIELDS = frozenset(
    {
        "sandbox_vm_id",
        "image_digest",
        "region",
        "resource_size",
        "network_mode",
        "node_pool",
    }
)


def bundle_to_wire(bundle: EvidenceBundle) -> dict[str, Any]:
    """Return the canonical EvidenceBundle wire mapping without unset optionals."""
    data = bundle.model_dump(mode="json")
    data["environment"] = {
        key: value
        for key, value in data["environment"].items()
        if not (key in _OPTIONAL_ENV_FIELDS and value is None)
    }
    return data


def compute_bundle_sha256(bundle: EvidenceBundle) -> str:
    """Compute the canonical SHA-256 over an EvidenceBundle excluding its digest."""
    unsigned = {
        key: value
        for key, value in bundle_to_wire(bundle).items()
        if key != "bundle_sha256"
    }
    return canonical_sha256(unsigned)


__all__ = [
    "FINALIZE_PERMISSION",
    "QUARANTINE_READ_PERMISSION",
    "READ_PERMISSION",
    "EvidenceRegistry",
    "bundle_to_wire",
    "compute_bundle_sha256",
]
