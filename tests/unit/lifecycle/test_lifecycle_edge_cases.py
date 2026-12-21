"""Edge and error-case tests for PRD-014 lifecycle services."""

from __future__ import annotations

import pytest

from qaas.lifecycle.closure import ClosureExecutor
from qaas.lifecycle.errors import ClosureNotCompleteError, RestoreVerificationError
from qaas.lifecycle.export import LifecycleExporter
from qaas.lifecycle.models import (
    ExportedClass,
    ObjectStatus,
    ResidualResource,
    ResourceKind,
)
from qaas.lifecycle.reconcile import ResourceReconciler


@pytest.mark.asyncio
async def test_export_records_omission_for_missing_evidence_bytes(
    exporter, seeded_instance, instance_id, actor, approval_ref
):
    seeded_instance.evidence.evidence["evid-missing"] = b""
    manifest = await exporter.export_instance(
        instance_id, actor, approval_ref=approval_ref
    )

    omitted = [o for o in manifest.objects if o.object_id == "evid-missing"]
    assert omitted
    assert omitted[0].status == ObjectStatus.OMITTED
    redaction = next(r for r in manifest.redactions if r.object_id == "evid-missing")
    assert redaction.object_class == ExportedClass.EVIDENCE_BUNDLE


@pytest.mark.asyncio
async def test_restore_detects_evidence_byte_tampering(
    exporter, restorer, seeded_instance, instance_id, actor, approval_ref
):
    manifest = await exporter.export_instance(
        instance_id, actor, approval_ref=approval_ref
    )
    # Tamper with the native evidence bytes in the target environment.
    seeded_instance.evidence.evidence["evid-1"] = b"tampered"

    result = await restorer.verify_and_restore(
        manifest, instance_id, actor, approval_ref=approval_ref
    )

    assert result.status == "failed"
    assert "evid-1" in result.digest_mismatches
    with pytest.raises(RestoreVerificationError):
        restorer.raise_if_failed(result)


@pytest.mark.asyncio
async def test_closure_fails_without_signing_secret(
    seeded_instance, instance_id, actor, approval_ref, inventory
):
    closure = ClosureExecutor(seeded_instance, signing_secret_hex=None)
    with pytest.raises(ClosureNotCompleteError) as exc_info:
        await closure.close(
            instance_id, actor, approval_ref=approval_ref, inventory=inventory
        )
    assert "missing_signing_secret" in exc_info.value.blockers


@pytest.mark.asyncio
async def test_reconciler_records_failed_deletions_truthfully(
    seeded_instance, instance_id, inventory
):
    seeded_instance.deployment.deletion_refusals.add(("service", "api"))
    reconciler = ResourceReconciler(seeded_instance)
    actions = await reconciler.reconcile(instance_id, inventory, "actor")

    api_action = next(a for a in actions if a.resource_id == "api")
    assert not api_action.success
    assert api_action.action == "discrepancy"


@pytest.mark.asyncio
async def test_export_with_sync_authorizer(seeded_instance, instance_id):
    backend = seeded_instance
    backend._authorizer = lambda *args, **kwargs: True
    exporter = LifecycleExporter(backend)
    manifest = await exporter.export_instance(
        instance_id, "actor-1", approval_ref="approval-1"
    )
    assert manifest.objects


@pytest.mark.asyncio
async def test_handover_uses_custom_backend_derived_data(
    handover_builder, seeded_instance, instance_id, actor, approval_ref
):
    package = await handover_builder.build_package(
        instance_id,
        actor,
        "client-bob",
        approval_ref=approval_ref,
        upgrade_steps=["step-a", "step-b"],
        rollback_steps=["rollback-a", "rollback-b"],
        known_limitations=["limitation-a"],
    )

    assert package.upgrade_process == "step-a\nstep-b"
    assert package.rollback_process == "rollback-a\nrollback-b"
    assert package.known_limitations == ("limitation-a",)
    assert package.ownership_matrix["railway_project"] == "client-bob"


@pytest.mark.asyncio
async def test_residual_sandbox_is_retained_through_reconciler(
    closure, seeded_instance, instance_id, actor, approval_ref, inventory
):
    residual = ResidualResource(
        resource_id="sandbox-1",
        resource_kind=ResourceKind.SANDBOX,
        owner="client-legal",
        reason="pending forensic review",
        retention_until="2027-12-31T23:59:59Z",
        follow_up_action="destroy after review",
        approved_by=actor,
    )
    report = await closure.close(
        instance_id,
        actor,
        approval_ref=approval_ref,
        inventory=inventory,
        approved_residuals=[residual],
    )

    assert report.can_pass()
    assert "sandbox-1" in seeded_instance.orchestration.sandboxes
    assert "sandbox:sandbox-1" not in report.deleted_resources


@pytest.mark.asyncio
async def test_reconciler_fails_on_workflow_deletion_refusal(
    seeded_instance, instance_id, inventory
):
    seeded_instance.orchestration.workflow_deletion_refusals.add("wf-1")
    reconciler = ResourceReconciler(seeded_instance)
    actions = await reconciler.reconcile(instance_id, inventory, "actor")

    wf_action = next(a for a in actions if a.resource_id == "wf-1")
    assert not wf_action.success
    assert wf_action.kind == ResourceKind.WORKFLOW


@pytest.mark.asyncio
async def test_restore_verifies_every_object_class(
    exporter, restorer, seeded_instance, instance_id, actor, approval_ref
):
    manifest = await exporter.export_instance(
        instance_id, actor, approval_ref=approval_ref
    )
    result = await restorer.verify_and_restore(
        manifest, instance_id, actor, approval_ref=approval_ref
    )
    assert result.status == "verified"
    for cls in ExportedClass:
        assert cls.value in result.verified_object_classes
