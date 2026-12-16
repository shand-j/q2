"""Signed resource inventory with 100% stateful/privileged coverage (FR-002-07)."""

from __future__ import annotations

from qaas.contracts.canonical import canonical_json, canonical_sha256
from qaas.deployment.backend import RailwayBackend
from qaas.deployment.errors import InventorySignatureError
from qaas.deployment.models import (
    InventoryResource,
    RenderedInstance,
    ResourceKind,
    SignedInventory,
)
from qaas.deployment.plan import utc_now_iso
from qaas.deployment.secrets import SigningContext

ALL_INVENTORY_KINDS: frozenset[ResourceKind] = frozenset(ResourceKind)


def build_inventory(
    rendered: RenderedInstance,
    backend: RailwayBackend,
    *,
    plan_digest: str,
    signing: SigningContext,
    now: str | None = None,
) -> SignedInventory:
    """Reconcile live Railway resources into a signed inventory (NFR-002-02).

    Args:
        rendered: Rendered instance blueprint specification.
        backend: Railway backend to inspect read-only.
        plan_digest: Saved plan digest that produced the live state.
        signing: Instance-scoped HMAC signing context.
        now: Optional deterministic timestamp override.

    Returns:
        Signed inventory covering services, databases, buckets, volumes,
        variables, domains, tokens, schedules, sandboxes, checkpoints,
        deployments, and identities.

    Raises:
        InventorySignatureError: If any blueprint-managed stateful or privileged
            resource is missing from live state.
    """
    live = backend.list_resources(
        rendered.workspace, rendered.project, rendered.environment
    )
    deployments = backend.list_deployments(
        rendered.workspace, rendered.project, rendered.environment
    )
    spec_by_address = {s.address: s for s in rendered.resources}

    items: list[InventoryResource] = []
    for record in live:
        spec = spec_by_address.get(record.address)
        stateful = spec.stateful if spec else record.stateful
        privileged = spec.privileged if spec else record.privileged
        items.append(
            InventoryResource(
                resource_id=f"{rendered.instance_id}:{record.address}",
                address=record.address,
                kind=record.kind,
                name=record.name,
                instance_id=rendered.instance_id,
                project=rendered.project,
                environment=rendered.environment,
                stateful=stateful,
                privileged=privileged,
                provider_id=record.provider_id,
                digest=canonical_sha256(
                    {
                        "address": record.address,
                        "spec_digest": record.spec_digest,
                        "provider_id": record.provider_id,
                    }
                ),
            )
        )
    for dep in deployments:
        if dep.status.value == "REMOVED":
            continue
        address = f"deployment.{dep.service}/{dep.deployment_id}"
        items.append(
            InventoryResource(
                resource_id=f"{rendered.instance_id}:{address}",
                address=address,
                kind=ResourceKind.DEPLOYMENT,
                name=f"{dep.service}:{dep.deployment_id}",
                instance_id=rendered.instance_id,
                project=rendered.project,
                environment=rendered.environment,
                stateful=False,
                privileged=False,
                provider_id=dep.deployment_id,
                digest=canonical_sha256(dep.model_dump(mode="json")),
            )
        )

    items.sort(key=lambda i: i.address)
    covered_addresses = {i.address for i in items}
    required = [s for s in rendered.resources if s.stateful or s.privileged]
    missing = [s.address for s in required if s.address not in covered_addresses]
    if missing:
        msg = f"inventory missing stateful/privileged resources: {', '.join(missing)}"
        raise InventorySignatureError(msg)

    signed_at = now or utc_now_iso()
    unsigned_payload = {
        "instance_id": rendered.instance_id,
        "workspace": rendered.workspace,
        "project": rendered.project,
        "environment": rendered.environment,
        "blueprint_version": rendered.blueprint_version,
        "rendered_config_digest": rendered.config_digest,
        "plan_digest": plan_digest,
        "resources": [i.model_dump(mode="json") for i in items],
        "stateful_privileged_total": len(required),
        "stateful_privileged_covered": len(required),
        "coverage_complete": True,
        "signed_at": signed_at,
    }
    signature = signing.sign(canonical_json(unsigned_payload))
    return SignedInventory(
        instance_id=rendered.instance_id,
        workspace=rendered.workspace,
        project=rendered.project,
        environment=rendered.environment,
        blueprint_version=rendered.blueprint_version,
        rendered_config_digest=rendered.config_digest,
        plan_digest=plan_digest,
        resources=items,
        stateful_privileged_total=len(required),
        stateful_privileged_covered=len(required),
        coverage_complete=True,
        signed_at=signed_at,
        signature=signature,
    )


def verify_inventory(inventory: SignedInventory, signing: SigningContext) -> bool:
    """Verify inventory HMAC signature, coverage counts, and resource digests."""
    if not inventory.coverage_complete:
        return False
    if inventory.stateful_privileged_covered != inventory.stateful_privileged_total:
        return False
    unsigned = inventory.model_dump(mode="json", exclude={"signature"})
    if not signing.verify(canonical_json(unsigned), inventory.signature):
        return False
    return all(
        item.instance_id == inventory.instance_id
        and item.project == inventory.project
        and item.digest.startswith("sha256:")
        for item in inventory.resources
    )
