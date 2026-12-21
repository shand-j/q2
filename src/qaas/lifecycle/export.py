"""Engagement lifecycle export orchestrator (FR-014-01, FR-014-02)."""

from __future__ import annotations

import json
from typing import cast

from qaas.contracts.canonical import canonical_sha256, sha256_digest
from qaas.lifecycle.crypto import ExportEncryptionService
from qaas.lifecycle.errors import LifecycleNotAuthorizedError
from qaas.lifecycle.models import (
    ExportedClass,
    ExportedObject,
    LifecycleExportManifest,
    ObjectStatus,
    RedactionReason,
)
from qaas.lifecycle.ports import LifecyclePorts
from qaas.lifecycle.sign import compute_manifest_digest, sign_manifest
from qaas.orchestration.models import Clock, SystemClock, deterministic_id


class LifecycleExporter:
    """Orchestrate classified, signed, digest-pinned engagement exports."""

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

    async def export_instance(
        self,
        instance_id: str,
        actor: str,
        *,
        approval_ref: str | None = None,
        include_secrets: bool = False,
        encryption_key_ref: str | None = None,
    ) -> LifecycleExportManifest:
        """Export all object classes and produce a signed manifest."""
        if not await self.ports.is_authorized(
            instance_id, actor, "lifecycle:export", approval_ref=approval_ref
        ):
            raise LifecycleNotAuthorizedError(
                f"actor {actor} is not authorized to export {instance_id}"
            )

        objects: list[ExportedObject] = []
        redactions: list[RedactionReason] = []

        # Test locations
        for loc in await self._collect_test_locations(instance_id):
            objects.append(
                ExportedObject(
                    object_id=loc["location_id"],
                    object_class=ExportedClass.TEST_LOCATION,
                    digest=loc["digest"],
                    content_ref=loc["path"],
                    native_ref=loc["revision"],
                    classification="internal",
                )
            )

        # Knowledge records
        for record_id in await self.ports.knowledge.list_record_ids(instance_id):
            data = await self.ports.knowledge.get_record_bytes(instance_id, record_id)
            self._add_bytes_or_omit(
                objects,
                redactions,
                object_id=record_id,
                object_class=ExportedClass.KNOWLEDGE_RECORD,
                content=data,
                content_ref=f"knowledge://{record_id}",
                actor=actor,
            )

        # Knowledge links
        for idx, link in enumerate(await self.ports.knowledge.list_links(instance_id)):
            link_bytes = json.dumps(link, sort_keys=True).encode()
            objects.append(
                ExportedObject(
                    object_id=f"link-{idx}",
                    object_class=ExportedClass.KNOWLEDGE_LINK,
                    digest=sha256_digest(link_bytes),
                    content_ref=f"knowledge://link/{idx}",
                    classification="internal",
                )
            )

        # Events
        for event_id in await self.ports.events.list_event_ids(instance_id):
            data = await self.ports.events.get_event_bytes(instance_id, event_id)
            self._add_bytes_or_omit(
                objects,
                redactions,
                object_id=event_id,
                object_class=ExportedClass.EVENT_ENVELOPE,
                content=data,
                content_ref=f"events://{event_id}",
                actor=actor,
            )

        # Run metadata
        run_event_ids: dict[str, str | None] = {}
        for run in await self.ports.orchestration.list_active_runs(instance_id):
            run_event_ids[run.run_id] = run.event_id
            run_bytes = json.dumps(run.__dict__, sort_keys=True, default=str).encode()
            objects.append(
                ExportedObject(
                    object_id=run.run_id,
                    object_class=ExportedClass.RUN_METADATA,
                    digest=sha256_digest(run_bytes),
                    content_ref=f"runs://{run.run_id}",
                    classification="internal",
                )
            )

        # Proposal metadata
        proposal_run_ids: dict[str, str] = {}
        for proposal in await self.ports.orchestration.list_proposals(instance_id):
            proposal_run_ids[proposal.proposal_id] = proposal.run_id
            prop_bytes = json.dumps(
                proposal.__dict__, sort_keys=True, default=str
            ).encode()
            objects.append(
                ExportedObject(
                    object_id=proposal.proposal_id,
                    object_class=ExportedClass.PROPOSAL_METADATA,
                    digest=sha256_digest(prop_bytes),
                    content_ref=f"proposals://{proposal.proposal_id}",
                    classification="internal",
                )
            )

        # Evidence bundles
        for evidence_id in await self.ports.evidence.list_evidence_ids(instance_id):
            data = await self.ports.evidence.get_evidence_bytes(
                instance_id, evidence_id
            )
            self._add_bytes_or_omit(
                objects,
                redactions,
                object_id=evidence_id,
                object_class=ExportedClass.EVIDENCE_BUNDLE,
                content=data,
                content_ref=f"evidence://{evidence_id}",
                actor=actor,
            )

        # Artifacts
        for artifact in await self.ports.evidence.list_artifacts(instance_id):
            data = await self.ports.evidence.get_artifact_bytes(artifact.storage_key)
            if data:
                objects.append(
                    ExportedObject(
                        object_id=artifact.artifact_id,
                        object_class=ExportedClass.ARTIFACT,
                        digest=artifact.digest,
                        content_ref=artifact.storage_key,
                        classification="internal",
                    )
                )
            else:
                redactions.append(
                    RedactionReason(
                        object_id=artifact.artifact_id,
                        object_class=ExportedClass.ARTIFACT,
                        reason_code="artifact_bytes_missing",
                        reason_detail=(
                            "Artifact bytes were not available for export;"
                            " object omitted from manifest."
                        ),
                        authorized_by=actor,
                    )
                )
                objects.append(
                    ExportedObject(
                        object_id=artifact.artifact_id,
                        object_class=ExportedClass.ARTIFACT,
                        digest=sha256_digest(b""),
                        content_ref=artifact.storage_key,
                        classification="internal",
                        status=ObjectStatus.OMITTED,
                    )
                )

        # Reports
        for report in await self.ports.evidence.list_reports(instance_id):
            report_bytes = json.dumps(report, sort_keys=True).encode()
            objects.append(
                ExportedObject(
                    object_id=report["report_id"],
                    object_class=ExportedClass.REPORT,
                    digest=sha256_digest(report_bytes),
                    content_ref=f"reports://{report['report_id']}",
                    classification="internal",
                )
            )

        # Playbooks
        for playbook in await self.ports.consultant.list_playbooks(instance_id):
            pb_bytes = json.dumps(playbook, sort_keys=True).encode()
            objects.append(
                ExportedObject(
                    object_id=playbook["playbook_id"],
                    object_class=ExportedClass.PLAYBOOK,
                    digest=sha256_digest(pb_bytes),
                    content_ref=f"playbooks://{playbook['playbook_id']}",
                    classification="internal",
                )
            )

        # Config references
        for cfg in await self.ports.consultant.list_config_references(instance_id):
            cfg_bytes = json.dumps(
                {
                    "config_id": cfg.config_id,
                    "schema_version": cfg.schema_version,
                    "config_type": cfg.config_type,
                    "ref": cfg.ref,
                },
                sort_keys=True,
            ).encode()
            objects.append(
                ExportedObject(
                    object_id=cfg.config_id,
                    object_class=ExportedClass.CONFIG_REFERENCE,
                    digest=sha256_digest(cfg_bytes),
                    content_ref=cfg.ref,
                    classification="internal",
                )
            )

        # Identities (metadata only, never secret values)
        for identity in await self.ports.consultant.list_identities(instance_id):
            id_bytes = json.dumps(
                {
                    "identity_id": identity.identity_id,
                    "kind": identity.kind,
                    "owner": identity.owner,
                },
                sort_keys=True,
            ).encode()
            objects.append(
                ExportedObject(
                    object_id=identity.identity_id,
                    object_class=ExportedClass.IDENTITY,
                    digest=sha256_digest(id_bytes),
                    classification="confidential" if include_secrets else "internal",
                    status=ObjectStatus.REDACTED
                    if not include_secrets
                    else ObjectStatus.EXPORTED,
                )
            )
            if not include_secrets:
                redactions.append(
                    RedactionReason(
                        object_id=identity.identity_id,
                        object_class=ExportedClass.IDENTITY,
                        reason_code="secret_metadata_excluded",
                        reason_detail=(
                            "Identity secret values are excluded from lifecycle"
                            " exports; only metadata is retained."
                        ),
                        authorized_by=actor,
                    )
                )

        # Schedules
        for schedule in await self.ports.deployment.list_schedules(instance_id):
            sched_bytes = json.dumps(
                {
                    "schedule_id": schedule.schedule_id,
                    "enabled": schedule.enabled,
                    "kind": schedule.kind,
                },
                sort_keys=True,
            ).encode()
            objects.append(
                ExportedObject(
                    object_id=schedule.schedule_id,
                    object_class=ExportedClass.SCHEDULE,
                    digest=sha256_digest(sched_bytes),
                    classification="internal",
                )
            )

        # Checkpoints
        for checkpoint in await self.ports.knowledge.list_checkpoints(instance_id):
            cp_bytes = json.dumps(checkpoint, sort_keys=True).encode()
            objects.append(
                ExportedObject(
                    object_id=checkpoint.get(
                        "connector_id", f"checkpoint-{len(objects)}"
                    ),
                    object_class=ExportedClass.CHECKPOINT,
                    digest=sha256_digest(cp_bytes),
                    classification="internal",
                )
            )

        # Holds
        for hold in await self.ports.evidence.list_holds(instance_id):
            hold_bytes = json.dumps(hold, sort_keys=True).encode()
            objects.append(
                ExportedObject(
                    object_id=hold["hold_id"],
                    object_class=ExportedClass.HOLD,
                    digest=sha256_digest(hold_bytes),
                    classification="restricted",
                    hold_ids=(hold["hold_id"],),
                )
            )

        # Retention decisions
        for decision in await self.ports.evidence.list_retention_decisions(instance_id):
            dec_bytes = json.dumps(decision, sort_keys=True).encode()
            objects.append(
                ExportedObject(
                    object_id=decision["decision_id"],
                    object_class=ExportedClass.RETENTION_DECISION,
                    digest=sha256_digest(dec_bytes),
                    classification="restricted",
                )
            )

        # Build retention hold list and dependency graph.
        retention_holds: list[str] = []
        for hold in await self.ports.evidence.list_holds(instance_id):
            retention_holds.append(hold.get("hold_id", "unknown"))
        for decision in await self.ports.evidence.list_retention_decisions(instance_id):
            retention_holds.append(decision.get("decision_id", "unknown"))

        deps: list[tuple[str, str]] = []
        object_index = {obj.object_id: obj for obj in objects}
        for obj in objects:
            for dep in obj.dependencies:
                deps.append((obj.object_id, dep))
            # Derived: run -> event, proposal -> run, artifact -> evidence bundle
            if obj.object_class == ExportedClass.RUN_METADATA:
                linked_event_id = run_event_ids.get(obj.object_id)
                if linked_event_id and linked_event_id in object_index:
                    deps.append((obj.object_id, linked_event_id))
            elif obj.object_class == ExportedClass.PROPOSAL_METADATA:
                linked_run_id = proposal_run_ids.get(obj.object_id)
                if linked_run_id and linked_run_id in object_index:
                    deps.append((obj.object_id, linked_run_id))

        manifest_id = deterministic_id(
            "qaas-lifecycle-export-v1",
            instance_id,
            canonical_sha256(
                {
                    "objects": sorted(
                        (o.object_id, o.object_class.value, o.digest) for o in objects
                    )
                }
            ),
        )

        unsigned = LifecycleExportManifest(
            manifest_id=manifest_id,
            instance_id=instance_id,
            created_at=self.clock.now_iso(),
            created_by=actor,
            approved_by=actor if approval_ref else None,
            objects=tuple(objects),
            redactions=tuple(redactions),
            retention_holds=tuple(sorted(set(retention_holds))),
            dependency_graph=tuple(sorted(set(deps))),
            manifest_digest="sha256:" + "0" * 64,
        )
        manifest = unsigned.model_copy(
            update={"manifest_digest": compute_manifest_digest(unsigned)}
        )

        if self.signing_secret_hex:
            manifest = manifest.model_copy(
                update={"signature": sign_manifest(manifest, self.signing_secret_hex)}
            )

        if encryption_key_ref and self.encryption_service:
            # Encrypt the canonical manifest payload, store envelope on manifest.
            payload = json.dumps(
                manifest.model_dump(mode="json"), sort_keys=True
            ).encode()
            envelope = self.encryption_service.encrypt(payload, encryption_key_ref)
            manifest = manifest.model_copy(update={"encryption": envelope})

        await self.ports.record_audit(
            instance_id,
            {
                "event": "lifecycle_export_created",
                "manifest_id": manifest.manifest_id,
                "actor": actor,
                "object_count": len(manifest.objects),
                "redaction_count": len(manifest.redactions),
            },
        )

        return manifest

    @staticmethod
    def _add_bytes_or_omit(
        objects: list[ExportedObject],
        redactions: list[RedactionReason],
        *,
        object_id: str,
        object_class: ExportedClass,
        content: bytes,
        content_ref: str,
        actor: str,
        classification: str = "internal",
    ) -> None:
        """Add an exported object or record an omission if content is missing."""
        if content:
            objects.append(
                ExportedObject(
                    object_id=object_id,
                    object_class=object_class,
                    digest=sha256_digest(content),
                    content_ref=content_ref,
                    classification=classification,
                )
            )
        else:
            redactions.append(
                RedactionReason(
                    object_id=object_id,
                    object_class=object_class,
                    reason_code=f"{object_class.value}_bytes_missing",
                    reason_detail=(
                        f"{object_class.value} bytes were not available for export;"
                        " object omitted from manifest."
                    ),
                    authorized_by=actor,
                )
            )
            objects.append(
                ExportedObject(
                    object_id=object_id,
                    object_class=object_class,
                    digest=sha256_digest(b""),
                    content_ref=content_ref,
                    classification=classification,
                    status=ObjectStatus.OMITTED,
                )
            )

    async def _collect_test_locations(self, instance_id: str) -> list[dict[str, str]]:
        list_fn = getattr(self.ports.knowledge, "list_test_locations", None)
        if list_fn is not None:
            return cast(list[dict[str, str]], await list_fn(instance_id))
        return []
