"""AT-014-04: ordered closure, retention, revocation."""

from __future__ import annotations

import pytest

from qaas.lifecycle.models import ExportedClass, IdentityKind

pytestmark = pytest.mark.at("AT-014-04")


@pytest.mark.asyncio
async def test_closure_disables_work_revokes_identities_and_preserves_holds(
    closure, seeded_instance, instance_id, actor, approval_ref, inventory
):
    report = await closure.close(
        instance_id,
        actor,
        approval_ref=approval_ref,
        inventory=inventory,
    )

    assert report.can_pass()
    assert not seeded_instance.deployment.webhooks_enabled
    assert all(not s.enabled for s in seeded_instance.deployment.schedules.values())
    assert not seeded_instance.orchestration.runs
    assert not seeded_instance.orchestration.sandboxes
    assert not seeded_instance.orchestration.workflows
    assert not seeded_instance.consultant.identities

    kinds = {r.identity_kind for r in report.identities_revoked}
    assert IdentityKind.CONSULTANT in kinds
    assert IdentityKind.SOURCE in kinds
    assert IdentityKind.MODEL in kinds
    assert IdentityKind.RAILWAY in kinds

    # Held evidence remains referenced as typed RetentionDecision records.
    assert report.retention_decisions
    decision_ids = {d.decision_id for d in report.retention_decisions}
    assert "hold-1" in decision_ids
    hold = next(d for d in report.retention_decisions if d.decision_id == "hold-1")
    assert hold.object_class == ExportedClass.EVIDENCE_BUNDLE
    assert hold.object_id == "evid-1"
    assert hold.action == "retain"
    assert hold.authorized_by == actor
    assert hold.retention_until == "2027-06-30T23:59:59Z"


@pytest.mark.asyncio
async def test_closure_records_approved_retention_decisions(
    closure, seeded_instance, instance_id, actor, approval_ref, inventory
):
    report = await closure.close(
        instance_id,
        actor,
        approval_ref=approval_ref,
        inventory=inventory,
    )
    decision_ids = {d.decision_id for d in report.retention_decisions}
    assert "dec-1" in decision_ids
    decision = next(d for d in report.retention_decisions if d.decision_id == "dec-1")
    assert decision.object_class == ExportedClass.ARTIFACT
    assert decision.object_id == "art-1"
    assert decision.action == "retain"
    assert decision.authorized_by == actor
    assert decision.retention_until == "2028-01-01T00:00:00Z"
    assert report.closed_by == actor
    assert report.signature is not None
