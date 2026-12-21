"""AT-014-05: orphan resource reconciliation and approved residuals."""

from __future__ import annotations

import pytest

from qaas.lifecycle.errors import ClosureNotCompleteError
from qaas.lifecycle.models import ResidualResource, ResourceKind

pytestmark = pytest.mark.at("AT-014-05")


@pytest.mark.asyncio
async def test_teardown_removes_all_orphan_resources(
    closure, seeded_instance, instance_id, actor, approval_ref, inventory
):
    report = await closure.close(
        instance_id,
        actor,
        approval_ref=approval_ref,
        inventory=inventory,
    )

    assert report.can_pass()
    assert not seeded_instance.deployment.services
    assert not seeded_instance.deployment.databases
    assert not seeded_instance.deployment.buckets
    assert not seeded_instance.deployment.volumes
    assert not seeded_instance.deployment.variables
    assert not seeded_instance.deployment.domains
    assert not seeded_instance.deployment.tokens
    assert not seeded_instance.deployment.deployments
    assert not seeded_instance.deployment.schedules
    assert not seeded_instance.orchestration.sandboxes

    deleted_kinds = {d.split(":")[0] for d in report.deleted_resources}
    assert "service" in deleted_kinds
    assert "database" in deleted_kinds
    assert "bucket" in deleted_kinds
    assert "sandbox" in deleted_kinds


@pytest.mark.asyncio
async def test_approved_residual_is_retained_and_explained(
    closure, seeded_instance, instance_id, actor, approval_ref, inventory
):
    residual = ResidualResource(
        resource_id="artifacts-bucket",
        resource_kind=ResourceKind.BUCKET,
        owner="client-legal",
        reason="legal hold on exported evidence",
        retention_until="2027-12-31T23:59:59Z",
        follow_up_action="delete after legal hold released",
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
    assert "artifacts-bucket" in {r.resource_id for r in report.residual_resources}
    assert "artifacts-bucket" in seeded_instance.deployment.buckets
    assert "bucket:artifacts-bucket" not in report.deleted_resources


@pytest.mark.asyncio
async def test_unexplained_residual_blocks_closure_report(
    closure, seeded_instance, instance_id, actor, approval_ref, inventory
):
    # Add an unplanned orphan that the provider refuses to delete
    seeded_instance.deployment.tokens.add("orphan-token")
    seeded_instance.deployment.deletion_refusals.add(("token", "orphan-token"))

    with pytest.raises(ClosureNotCompleteError) as exc_info:
        await closure.close(
            instance_id,
            actor,
            approval_ref=approval_ref,
            inventory=inventory,
        )

    assert any("orphan-token" in b for b in exc_info.value.blockers)
