"""AT-014-03: client-operated Railway handover package."""

from __future__ import annotations

import pytest

from qaas.lifecycle.errors import ClosureNotCompleteError
from qaas.lifecycle.models import SupportAccessTerm
from qaas.lifecycle.sign import verify_manifest

pytestmark = pytest.mark.at("AT-014-03")


@pytest.mark.asyncio
async def test_handover_package_contains_ownership_runbooks_and_support_terms(
    handover_builder, seeded_instance, instance_id, actor, approval_ref, signing_secret
):
    support_term = SupportAccessTerm(
        access_kind="readonly_support",
        granted_to="consultant-alice",
        granted_by="client-bob",
        expires_at="2026-12-31T23:59:59Z",
        scope="read-only diagnostics and logs",
        approval_ref=approval_ref,
    )
    package = await handover_builder.build_package(
        instance_id,
        actor,
        client_owner="client-bob",
        approval_ref=approval_ref,
        support_access_terms=[support_term],
        configuration_export_ref="s3://exports/config.json",
        smoke_test_command="qaas-consultant smoke --instance-id " + instance_id,
        rollback_command="qaas-consultant rollback --instance-id " + instance_id,
    )

    assert package.instance_id == instance_id
    assert package.ownership_matrix["railway_project"] == "client-bob"
    assert package.credential_ownership["consultant_tokens"] == "revoked"
    assert package.runbooks
    assert package.backup_refs
    # Backup refs are derived from actual backend refs plus caller-provided ref.
    assert "s3://exports/config.json" in package.backup_refs
    assert any("artifacts/art-1" in ref for ref in package.backup_refs)
    assert any(ref.startswith("knowledge://") for ref in package.backup_refs)
    assert any(ref.startswith("evidence://") for ref in package.backup_refs)
    assert package.smoke_test_command is not None
    assert package.rollback_command is not None
    assert len(package.support_access_terms) == 1
    assert package.support_access_terms[0].expires_at == "2026-12-31T23:59:59Z"

    verify_manifest(package, signing_secret, package.signature)


@pytest.mark.asyncio
async def test_handover_export_only_fallback_without_project_id(
    handover_builder, seeded_instance, instance_id, actor, approval_ref
):
    seeded_instance.deployment.project_id = None
    package = await handover_builder.build_package(
        instance_id, actor, "client-bob", approval_ref=approval_ref
    )
    assert package.ownership_matrix["railway_project"] == "export-only (no project ID)"
    assert "export-only" in package.known_limitations[-1].lower()


@pytest.mark.asyncio
async def test_handover_fails_closed_when_no_real_backups_exist(
    handover_builder, backend, instance_id, actor, approval_ref
):
    backend.evidence.artifacts.clear()
    backend.evidence.blobs.clear()
    backend.consultant.configs.clear()
    backend.knowledge.records.clear()
    backend.evidence.evidence.clear()
    with pytest.raises(ClosureNotCompleteError) as exc_info:
        await handover_builder.build_package(
            instance_id, actor, "client-bob", approval_ref=approval_ref
        )
    assert "missing_backup_refs" in exc_info.value.blockers
