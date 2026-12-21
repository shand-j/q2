"""Client-operated Railway handover package builder (FR-014-04, FR-014-09)."""

from __future__ import annotations

from qaas.contracts.canonical import canonical_sha256
from qaas.lifecycle.errors import ClosureNotCompleteError, LifecycleNotAuthorizedError
from qaas.lifecycle.models import HandoverPackage, SupportAccessTerm
from qaas.lifecycle.ports import LifecyclePorts
from qaas.lifecycle.sign import compute_manifest_digest, sign_manifest
from qaas.orchestration.models import Clock, SystemClock, deterministic_id

__all__ = ["HandoverPackage", "HandoverPackageBuilder"]


class HandoverPackageBuilder:
    """Build a client-operated continuation handover package."""

    def __init__(
        self,
        ports: LifecyclePorts,
        *,
        clock: Clock | None = None,
        signing_secret_hex: str | None = None,
    ) -> None:
        self.ports = ports
        self.clock = clock or SystemClock()
        self.signing_secret_hex = signing_secret_hex

    async def build_package(
        self,
        instance_id: str,
        actor: str,
        client_owner: str,
        *,
        approval_ref: str,
        support_access_terms: list[SupportAccessTerm] | None = None,
        backup_refs: list[str] | None = None,
        configuration_export_ref: str | None = None,
        smoke_test_command: str | None = None,
        rollback_command: str | None = None,
        upgrade_steps: list[str] | None = None,
        rollback_steps: list[str] | None = None,
        known_limitations: list[str] | None = None,
    ) -> HandoverPackage:
        """Build and sign a handover package for client-operated continuation."""
        if not await self.ports.is_authorized(
            instance_id, actor, "lifecycle:handover", approval_ref=approval_ref
        ):
            raise LifecycleNotAuthorizedError(
                f"actor {actor} is not authorized to hand over {instance_id}"
            )

        project_id = await self.ports.deployment.get_project_id(instance_id)
        runbooks = await self.ports.ops.list_runbooks(instance_id)
        identities = await self.ports.consultant.list_identities(instance_id)

        # Ownership matrix derived from backend data and parameters.
        ownership_matrix: dict[str, str] = {
            "source_connectors": client_owner,
            "inference_provider": client_owner,
            "artifact_bucket": client_owner,
            "database": client_owner,
            "consultant_identities": "revoked",
        }
        if project_id:
            ownership_matrix["railway_project"] = client_owner
            ownership_matrix["railway_workspace"] = client_owner
        else:
            ownership_matrix["railway_project"] = "export-only (no project ID)"
            ownership_matrix["railway_workspace"] = "export-only (no project ID)"
        for identity in identities:
            if identity.owner != "consultancy":
                ownership_matrix[f"identity:{identity.identity_id}"] = identity.owner

        # Credential ownership derived from identities and parameters.
        credential_ownership: dict[str, str] = {
            "source_tokens": client_owner,
            "model_provider_tokens": client_owner,
            "consultant_tokens": "revoked",
        }
        if project_id:
            credential_ownership["railway_token"] = client_owner
        else:
            credential_ownership["railway_token"] = "not applicable (export-only)"
        for identity in identities:
            key = f"identity_token:{identity.identity_id}"
            credential_ownership[key] = (
                "revoked" if identity.owner == "consultancy" else identity.owner
            )

        # Derive backup refs from actual backend storage refs; accept validated
        # caller-provided refs. Fail closed if no real backups exist.
        derived_refs: list[str] = []
        for artifact in await self.ports.evidence.list_artifacts(instance_id):
            if artifact.storage_key:
                derived_refs.append(artifact.storage_key)
        for config in await self.ports.consultant.list_config_references(instance_id):
            if config.ref:
                derived_refs.append(config.ref)
        for record_id in await self.ports.knowledge.list_record_ids(instance_id):
            derived_refs.append(f"knowledge://{instance_id}/{record_id}")
        for evidence_id in await self.ports.evidence.list_evidence_ids(instance_id):
            derived_refs.append(f"evidence://{instance_id}/{evidence_id}")

        caller_refs = list(backup_refs or [])
        if configuration_export_ref:
            caller_refs.append(configuration_export_ref)

        validated_refs = [
            ref.strip()
            for ref in derived_refs + caller_refs
            if isinstance(ref, str) and ref.strip() and "://" in ref.strip()
        ]
        if not validated_refs:
            raise ClosureNotCompleteError(
                "handover blocked: no real backup refs derived or provided",
                blockers=["missing_backup_refs"],
            )

        upgrade_process = "\n".join(
            upgrade_steps
            or [
                "1. Review saved deployment plan.",
                "2. Apply new pinned image digest.",
                "3. Run smoke tests.",
                "4. Promote after human review.",
            ]
        )
        rollback_process = "\n".join(
            rollback_steps
            or [
                "1. Restore prior pinned image digest.",
                "2. Rollback database via backup_ref.",
                "3. Re-run smoke tests.",
                "4. Notify client owner.",
            ]
        )
        limitations = (
            known_limitations
            if known_limitations is not None
            else [
                (
                    "Ownership transfer requires provider workspace support where API"
                    " permits."
                ),
                "Client must provision own inference provider tokens.",
            ]
        )
        if not project_id:
            limitations.append(
                "No Railway project ID is available; handover is export-only."
            )

        package_id = deterministic_id(
            "qaas-handover-package-v1",
            instance_id,
            canonical_sha256(
                {
                    "project_id": project_id or "export-only",
                    "approved_by": actor,
                    "client_owner": client_owner,
                }
            ),
        )

        unsigned = HandoverPackage(
            package_id=package_id,
            instance_id=instance_id,
            created_at=self.clock.now_iso(),
            approved_by=actor,
            ownership_matrix=ownership_matrix,
            runbooks=tuple(runbooks),
            backup_refs=tuple(sorted(set(validated_refs))),
            credential_ownership=credential_ownership,
            upgrade_process=upgrade_process,
            rollback_process=rollback_process,
            support_boundaries=(
                "Consultant support is time-bounded and revocable.",
                "No shared consultancy control plane is required.",
                "Client operates workspace and credentials.",
            ),
            known_limitations=tuple(limitations),
            support_access_terms=tuple(support_access_terms or []),
            configuration_export_ref=configuration_export_ref,
            smoke_test_command=smoke_test_command,
            rollback_command=rollback_command,
            package_digest="sha256:" + "0" * 64,
        )
        package = unsigned.model_copy(
            update={"package_digest": compute_manifest_digest(unsigned)}
        )

        if self.signing_secret_hex:
            package = package.model_copy(
                update={"signature": sign_manifest(package, self.signing_secret_hex)}
            )

        await self.ports.record_audit(
            instance_id,
            {
                "event": "lifecycle_handover_package_created",
                "package_id": package.package_id,
                "actor": actor,
                "client_owner": client_owner,
                "project_id": project_id,
            },
        )

        return package
