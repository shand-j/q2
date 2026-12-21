"""Same-engagement restore rehearsal and discrepancy detection (FR-014-03)."""

from __future__ import annotations

from typing import Any

from qaas.contracts.canonical import sha256_digest
from qaas.lifecycle.crypto import ExportEncryptionService
from qaas.lifecycle.errors import LifecycleNotAuthorizedError, RestoreVerificationError
from qaas.lifecycle.models import (
    ExportedClass,
    LifecycleExportManifest,
    ObjectStatus,
    RestoreVerification,
)
from qaas.lifecycle.ports import LifecyclePorts
from qaas.lifecycle.sign import verify_manifest
from qaas.orchestration.models import Clock, SystemClock


class LifecycleRestorer:
    """Restore a lifecycle export into a clean same-engagement environment."""

    def __init__(
        self,
        ports: LifecyclePorts,
        *,
        clock: Clock | None = None,
        signing_secret_hex: str | None = None,
        encryption_service: ExportEncryptionService | None = None,
    ) -> None:
        self.ports = ports
        self.clock = clock or SystemClock()
        self.signing_secret_hex = signing_secret_hex
        self.encryption_service = encryption_service

    async def verify_and_restore(
        self,
        manifest: LifecycleExportManifest,
        target_instance_id: str,
        actor: str,
        *,
        approval_ref: str | None = None,
    ) -> RestoreVerification:
        """Verify manifest integrity and restore into the target instance."""
        if not await self.ports.is_authorized(
            target_instance_id,
            actor,
            "lifecycle:restore",
            approval_ref=approval_ref,
        ):
            raise LifecycleNotAuthorizedError(
                f"actor {actor} is not authorized to restore {target_instance_id}"
            )

        if manifest.instance_id != target_instance_id:
            raise RestoreVerificationError(
                "cross-engagement restore refused: "
                f"{manifest.instance_id} -> {target_instance_id}"
            )

        if self.signing_secret_hex and manifest.signature:
            verify_manifest(manifest, self.signing_secret_hex, manifest.signature)

        if manifest.encryption and self.encryption_service:
            decrypted = self.encryption_service.decrypt(manifest.encryption)
            manifest = LifecycleExportManifest.model_validate_json(decrypted)

        missing: list[str] = []
        digest_mismatches: list[str] = []
        policy_mismatches: list[str] = []
        verified_counts: dict[str, int] = {}
        link_verifications = 0

        # Pre-load target state for relationship verification.
        target_links = await self.ports.knowledge.list_links(target_instance_id)
        target_runs = {
            r.run_id: r
            for r in await self.ports.orchestration.list_active_runs(target_instance_id)
        }
        target_proposals = {
            p.proposal_id: p
            for p in await self.ports.orchestration.list_proposals(target_instance_id)
        }
        target_evidence = set(
            await self.ports.evidence.list_evidence_ids(target_instance_id)
        )
        target_artifacts = {
            a.artifact_id: a
            for a in await self.ports.evidence.list_artifacts(target_instance_id)
        }
        target_playbooks = {
            p["playbook_id"]: p
            for p in await self.ports.consultant.list_playbooks(target_instance_id)
        }
        target_configs = {
            c.config_id: c
            for c in await self.ports.consultant.list_config_references(
                target_instance_id
            )
        }
        target_identities = {
            i.identity_id: i
            for i in await self.ports.consultant.list_identities(target_instance_id)
        }
        target_schedules = {
            s.schedule_id: s
            for s in await self.ports.deployment.list_schedules(target_instance_id)
        }
        target_checkpoint_ids = {
            c.get("connector_id", "")
            for c in await self.ports.knowledge.list_checkpoints(target_instance_id)
        }
        target_hold_ids = {
            h.get("hold_id", "")
            for h in await self.ports.evidence.list_holds(target_instance_id)
        }
        target_retention_ids = {
            d.get("decision_id", "")
            for d in await self.ports.evidence.list_retention_decisions(
                target_instance_id
            )
        }
        target_report_ids = {
            r.get("report_id", "")
            for r in await self.ports.evidence.list_reports(target_instance_id)
        }

        for obj in manifest.objects:
            verified_counts[obj.object_class.value] = (
                verified_counts.get(obj.object_class.value, 0) + 1
            )

            if obj.status in (ObjectStatus.OMITTED, ObjectStatus.REDACTED):
                # Omitted/redacted objects are tracked but not verified by digest.
                continue

            if obj.object_class == ExportedClass.KNOWLEDGE_RECORD:
                data = await self.ports.knowledge.get_record_bytes(
                    target_instance_id, obj.object_id
                )
                self._verify_bytes(
                    obj.object_id, data, obj.digest, missing, digest_mismatches
                )

            elif obj.object_class == ExportedClass.KNOWLEDGE_LINK:
                link_verifications += 1
                if not self._find_link(target_links, obj.object_id):
                    missing.append(obj.object_id)

            elif obj.object_class == ExportedClass.EVENT_ENVELOPE:
                data = await self.ports.events.get_event_bytes(
                    target_instance_id, obj.object_id
                )
                self._verify_bytes(
                    obj.object_id, data, obj.digest, missing, digest_mismatches
                )

            elif obj.object_class == ExportedClass.RUN_METADATA:
                if obj.object_id not in target_runs:
                    missing.append(obj.object_id)

            elif obj.object_class == ExportedClass.PROPOSAL_METADATA:
                if obj.object_id not in target_proposals:
                    missing.append(obj.object_id)

            elif obj.object_class == ExportedClass.EVIDENCE_BUNDLE:
                if obj.object_id not in target_evidence:
                    missing.append(obj.object_id)
                else:
                    data = await self.ports.evidence.get_evidence_bytes(
                        target_instance_id, obj.object_id
                    )
                    self._verify_bytes(
                        obj.object_id, data, obj.digest, missing, digest_mismatches
                    )

            elif obj.object_class == ExportedClass.ARTIFACT:
                artifact = target_artifacts.get(obj.object_id)
                if artifact is None:
                    missing.append(obj.object_id)
                elif artifact.digest != obj.digest:
                    digest_mismatches.append(obj.object_id)
                else:
                    data = await self.ports.evidence.get_artifact_bytes(
                        artifact.storage_key
                    )
                    self._verify_bytes(
                        obj.object_id, data, obj.digest, missing, digest_mismatches
                    )

            elif (
                obj.object_class == ExportedClass.REPORT
                and obj.object_id not in target_report_ids
            ):
                missing.append(obj.object_id)

            elif obj.object_class == ExportedClass.PLAYBOOK:
                if obj.object_id not in target_playbooks:
                    missing.append(obj.object_id)

            elif obj.object_class == ExportedClass.CONFIG_REFERENCE:
                if obj.object_id not in target_configs:
                    missing.append(obj.object_id)

            elif obj.object_class == ExportedClass.IDENTITY:
                if obj.object_id not in target_identities:
                    policy_mismatches.append(obj.object_id)

            elif obj.object_class == ExportedClass.SCHEDULE:
                if obj.object_id not in target_schedules:
                    missing.append(obj.object_id)

            elif (
                (
                    obj.object_class == ExportedClass.CHECKPOINT
                    and obj.object_id not in target_checkpoint_ids
                )
                or (
                    obj.object_class == ExportedClass.HOLD
                    and obj.object_id not in target_hold_ids
                )
                or (
                    obj.object_class == ExportedClass.RETENTION_DECISION
                    and obj.object_id not in target_retention_ids
                )
            ):
                missing.append(obj.object_id)

        # Verify dependency graph integrity.
        for src, dst in manifest.dependency_graph:
            if dst not in {o.object_id for o in manifest.objects}:
                policy_mismatches.append(f"dependency:{src}->{dst}")

        discrepancy_count = (
            len(missing) + len(digest_mismatches) + len(policy_mismatches)
        )
        status = "verified" if discrepancy_count == 0 else "failed"

        await self.ports.record_audit(
            target_instance_id,
            {
                "event": "lifecycle_restore_verified",
                "manifest_id": manifest.manifest_id,
                "actor": actor,
                "status": status,
                "discrepancy_count": discrepancy_count,
            },
        )

        return RestoreVerification(
            manifest_id=manifest.manifest_id,
            source_instance_id=manifest.instance_id,
            target_instance_id=target_instance_id,
            status=status,  # type: ignore[arg-type]
            verified_object_classes=verified_counts,
            missing_objects=missing,
            digest_mismatches=digest_mismatches,
            policy_mismatches=policy_mismatches,
            link_verifications=link_verifications,
            discrepancy_count=discrepancy_count,
        )

    @staticmethod
    def _verify_bytes(
        object_id: str,
        data: bytes,
        expected_digest: str,
        missing: list[str],
        digest_mismatches: list[str],
    ) -> None:
        """Verify content bytes or record explicit discrepancies."""
        if not data:
            missing.append(object_id)
        elif sha256_digest(data) != expected_digest:
            digest_mismatches.append(object_id)

    @staticmethod
    def _find_link(links: list[dict[str, Any]], object_id: str) -> bool:
        """Find a knowledge link by its synthetic object_id (link-<idx>)."""
        try:
            idx = int(object_id.removeprefix("link-"))
        except ValueError:
            return False
        return 0 <= idx < len(links)

    def raise_if_failed(self, result: RestoreVerification) -> None:
        """Raise if the restore rehearsal found blocking discrepancies."""
        if result.status != "verified":
            raise RestoreVerificationError(
                "restore rehearsal failed with "
                f"{result.discrepancy_count} discrepancy(s)",
                discrepancies=(
                    [f"missing: {m}" for m in result.missing_objects]
                    + [f"digest: {d}" for d in result.digest_mismatches]
                    + [f"policy: {p}" for p in result.policy_mismatches]
                ),
            )
