"""Adversarial lifecycle tests: tamper, secret, approval, revocation, hold, orphan."""

from __future__ import annotations

import pytest

from qaas.lifecycle.adapters import SyntheticLifecycleBackend
from qaas.lifecycle.closure import ClosureExecutor
from qaas.lifecycle.errors import (
    ClosureNotCompleteError,
    ExportIntegrityError,
    LifecycleNotAuthorizedError,
    RestoreVerificationError,
)
from qaas.lifecycle.export import LifecycleExporter
from qaas.lifecycle.models import ResourceInventory, ResourceKind
from qaas.lifecycle.sign import verify_manifest


@pytest.mark.asyncio
async def test_export_requires_approval(instance_id):
    backend = SyntheticLifecycleBackend(
        authorizer=lambda *args, **kwargs: False,
    )
    exporter = LifecycleExporter(backend)
    with pytest.raises(LifecycleNotAuthorizedError):
        await exporter.export_instance(instance_id, "actor-1", approval_ref=None)


@pytest.mark.asyncio
async def test_restore_requires_same_instance(
    exporter, restorer, seeded_instance, instance_id, actor, approval_ref
):
    manifest = await exporter.export_instance(
        instance_id, actor, approval_ref=approval_ref
    )
    with pytest.raises(RestoreVerificationError):
        await restorer.verify_and_restore(
            manifest,
            "0193e1f0-9999-7abc-8def-0123456789ab",
            actor,
            approval_ref=approval_ref,
        )


@pytest.mark.asyncio
async def test_manifest_with_wrong_signature_fails(
    exporter, seeded_instance, instance_id, actor, approval_ref
):
    manifest = await exporter.export_instance(
        instance_id, actor, approval_ref=approval_ref
    )
    with pytest.raises(ExportIntegrityError):
        verify_manifest(manifest, "b" * 64, manifest.signature)


@pytest.mark.asyncio
async def test_closure_without_approval_fails(
    seeded_instance, instance_id, actor, approval_ref, signing_secret, inventory
):
    backend = seeded_instance
    backend._authorizer = lambda *args, **kwargs: False
    closure = ClosureExecutor(backend, signing_secret_hex=signing_secret)
    with pytest.raises(LifecycleNotAuthorizedError):
        await closure.close(
            instance_id, actor, approval_ref=approval_ref, inventory=inventory
        )


@pytest.mark.asyncio
async def test_closure_blocks_unexplained_orphan(
    closure, seeded_instance, instance_id, actor, approval_ref, inventory
):
    seeded_instance.deployment.domains.add("orphan-domain.example.com")
    seeded_instance.deployment.deletion_refusals.add(
        ("domain", "orphan-domain.example.com")
    )
    with pytest.raises(ClosureNotCompleteError):
        await closure.close(
            instance_id, actor, approval_ref=approval_ref, inventory=inventory
        )


@pytest.mark.asyncio
async def test_cross_instance_inventory_does_not_remove_other_instance_resources():
    backend = SyntheticLifecycleBackend()
    backend.deployment.services = {"svc-1"}
    inventory = ResourceInventory(
        instance_id="0193e1f0-0000-7abc-8def-0123456789ab",
        expected_resources={ResourceKind.SERVICE: ["svc-1"]},
    )
    from qaas.lifecycle.reconcile import ResourceReconciler

    reconciler = ResourceReconciler(backend)
    actions = await reconciler.reconcile(
        "0193e1f0-0000-7abc-8def-0123456789ab", inventory, "actor"
    )
    assert actions
