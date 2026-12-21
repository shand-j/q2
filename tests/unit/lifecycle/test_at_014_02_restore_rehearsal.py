"""AT-014-02: same-engagement restore rehearsal."""

from __future__ import annotations

import pytest

from qaas.lifecycle.errors import RestoreVerificationError

pytestmark = pytest.mark.at("AT-014-02")


@pytest.mark.asyncio
async def test_restore_verifies_all_required_links_and_objects(
    exporter, restorer, seeded_instance, instance_id, actor, approval_ref
):
    manifest = await exporter.export_instance(
        instance_id, actor, approval_ref=approval_ref
    )
    result = await restorer.verify_and_restore(
        manifest, instance_id, actor, approval_ref=approval_ref
    )

    assert result.status == "verified"
    assert result.discrepancy_count == 0
    assert result.link_verifications > 0
    assert all(
        count > 0
        for cls, count in result.verified_object_classes.items()
        if cls in {"knowledge_record", "artifact", "event_envelope", "run_metadata"}
    )


@pytest.mark.asyncio
async def test_restore_blocks_on_cross_engagement(
    exporter, restorer, seeded_instance, instance_id, actor, approval_ref
):
    manifest = await exporter.export_instance(
        instance_id, actor, approval_ref=approval_ref
    )
    with pytest.raises(RestoreVerificationError):
        await restorer.verify_and_restore(
            manifest,
            "0193e1f0-0000-7abc-8def-0123456789ab",
            actor,
            approval_ref=approval_ref,
        )


@pytest.mark.asyncio
async def test_restore_detects_missing_object(
    exporter, restorer, seeded_instance, instance_id, actor, approval_ref
):
    manifest = await exporter.export_instance(
        instance_id, actor, approval_ref=approval_ref
    )
    # Remove an event from the target environment
    del seeded_instance.events.events["evt-1"]

    result = await restorer.verify_and_restore(
        manifest, instance_id, actor, approval_ref=approval_ref
    )

    assert result.status == "failed"
    assert "evt-1" in result.missing_objects
    with pytest.raises(RestoreVerificationError):
        restorer.raise_if_failed(result)
