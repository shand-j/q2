"""Desired-empty reconciliation across blueprint-managed resources (FR-014-07)."""

from __future__ import annotations

from typing import Any

from qaas.lifecycle.errors import OrphanResourceError
from qaas.lifecycle.models import ResourceAction, ResourceInventory, ResourceKind
from qaas.lifecycle.ports import LifecyclePorts, TeardownAction


class ResourceReconciler:
    """Reconcile live resources against a desired-empty inventory."""

    def __init__(self, ports: LifecyclePorts) -> None:
        self.ports = ports

    async def reconcile(
        self,
        instance_id: str,
        inventory: ResourceInventory,
        actor: str,
    ) -> list[TeardownAction]:
        """Delete all resources not covered by approved residuals or holds."""
        actions: list[TeardownAction] = []
        residual_ids = {r.resource_id for r in inventory.approved_residuals}
        residual_map = {r.resource_id: r for r in inventory.approved_residuals}

        async def _delete_if_present(kind: ResourceKind, live_ids: list[str]) -> None:
            for resource_id in live_ids:
                if resource_id in residual_ids:
                    residual = residual_map[resource_id]
                    actions.append(
                        TeardownAction(
                            resource_id=resource_id,
                            kind=kind,
                            action=ResourceAction.RETAINED_HOLD.value,
                            success=True,
                            detail=(
                                f"resource retained as approved residual:"
                                f" {residual.reason}"
                            ),
                        )
                    )
                    continue
                success = await self.ports.deployment.delete_resource(
                    instance_id, kind, resource_id
                )
                actions.append(
                    TeardownAction(
                        resource_id=resource_id,
                        kind=kind,
                        action=(
                            ResourceAction.DELETED.value
                            if success
                            else ResourceAction.DISCREPANCY.value
                        ),
                        success=success,
                        detail="deleted" if success else "delete failed or refused",
                    )
                )

        await _delete_if_present(
            ResourceKind.SERVICE, await self.ports.deployment.list_services(instance_id)
        )
        await _delete_if_present(
            ResourceKind.DATABASE,
            await self.ports.deployment.list_databases(instance_id),
        )
        await _delete_if_present(
            ResourceKind.BUCKET, await self.ports.deployment.list_buckets(instance_id)
        )
        await _delete_if_present(
            ResourceKind.VOLUME, await self.ports.deployment.list_volumes(instance_id)
        )
        await _delete_if_present(
            ResourceKind.VARIABLE,
            await self.ports.deployment.list_variables(instance_id),
        )
        await _delete_if_present(
            ResourceKind.DOMAIN, await self.ports.deployment.list_domains(instance_id)
        )
        await _delete_if_present(
            ResourceKind.TOKEN, await self.ports.deployment.list_tokens(instance_id)
        )
        await _delete_if_present(
            ResourceKind.DEPLOYMENT,
            await self.ports.deployment.list_deployments(instance_id),
        )

        for schedule in await self.ports.deployment.list_schedules(instance_id):
            if schedule.schedule_id in residual_ids:
                residual = residual_map[schedule.schedule_id]
                actions.append(
                    TeardownAction(
                        resource_id=schedule.schedule_id,
                        kind=ResourceKind.SCHEDULE,
                        action=ResourceAction.RETAINED_HOLD.value,
                        success=True,
                        detail=(
                            f"schedule retained as approved residual: {residual.reason}"
                        ),
                    )
                )
                continue
            success = await self.ports.deployment.delete_resource(
                instance_id, ResourceKind.SCHEDULE, schedule.schedule_id
            )
            actions.append(
                TeardownAction(
                    resource_id=schedule.schedule_id,
                    kind=ResourceKind.SCHEDULE,
                    action=(
                        ResourceAction.DELETED.value
                        if success
                        else ResourceAction.DISCREPANCY.value
                    ),
                    success=success,
                    detail="schedule deleted"
                    if success
                    else "delete failed or refused",
                )
            )

        # Sandboxes are reconciled through the orchestration port.
        for sandbox_id in await self.ports.orchestration.list_sandboxes(instance_id):
            if sandbox_id in residual_ids:
                residual = residual_map[sandbox_id]
                actions.append(
                    TeardownAction(
                        resource_id=sandbox_id,
                        kind=ResourceKind.SANDBOX,
                        action=ResourceAction.RETAINED_HOLD.value,
                        success=True,
                        detail=(
                            f"sandbox retained as approved residual: {residual.reason}"
                        ),
                    )
                )
                continue
            success = await self.ports.orchestration.destroy_sandbox(
                instance_id, sandbox_id
            )
            actions.append(
                TeardownAction(
                    resource_id=sandbox_id,
                    kind=ResourceKind.SANDBOX,
                    action=(
                        ResourceAction.DELETED.value
                        if success
                        else ResourceAction.DISCREPANCY.value
                    ),
                    success=success,
                    detail="sandbox destroyed"
                    if success
                    else "destroy failed or refused",
                )
            )

        # Workflows are reconciled through terminate/cancel calls.
        for workflow_id in await self.ports.orchestration.list_workflows(instance_id):
            if workflow_id in residual_ids:
                residual = residual_map[workflow_id]
                actions.append(
                    TeardownAction(
                        resource_id=workflow_id,
                        kind=ResourceKind.WORKFLOW,
                        action=ResourceAction.RETAINED_HOLD.value,
                        success=True,
                        detail=(
                            f"workflow retained as approved residual: {residual.reason}"
                        ),
                    )
                )
                continue
            terminated = await self.ports.orchestration.terminate_workflow(
                instance_id, workflow_id
            )
            success = terminated or await self.ports.orchestration.cancel_workflow(
                instance_id, workflow_id
            )
            actions.append(
                TeardownAction(
                    resource_id=workflow_id,
                    kind=ResourceKind.WORKFLOW,
                    action=(
                        ResourceAction.DELETED.value
                        if success
                        else ResourceAction.DISCREPANCY.value
                    ),
                    success=success,
                    detail="workflow terminated/cancelled"
                    if success
                    else "workflow termination and cancellation both failed",
                )
            )

        # Identities are reconciled through the consultant port.
        for identity in await self.ports.consultant.list_identities(instance_id):
            if identity.identity_id in residual_ids:
                residual = residual_map[identity.identity_id]
                actions.append(
                    TeardownAction(
                        resource_id=identity.identity_id,
                        kind=ResourceKind.IDENTITY,
                        action=ResourceAction.RETAINED_HOLD.value,
                        success=True,
                        detail=(
                            f"identity retained as approved residual: {residual.reason}"
                        ),
                    )
                )
                continue
            success = await self.ports.consultant.revoke_identity(
                instance_id, identity.identity_id
            )
            actions.append(
                TeardownAction(
                    resource_id=identity.identity_id,
                    kind=ResourceKind.IDENTITY,
                    action=(
                        ResourceAction.DELETED.value
                        if success
                        else ResourceAction.DISCREPANCY.value
                    ),
                    success=success,
                    detail="identity revoked"
                    if success
                    else "identity revocation failed",
                )
            )

        await self.ports.record_audit(
            instance_id,
            {
                "event": "lifecycle_resource_reconcile",
                "actor": actor,
                "actions": len(actions),
            },
        )

        return actions

    async def find_unexplained_residuals(
        self, instance_id: str, inventory: ResourceInventory
    ) -> list[str]:
        """Return live resource IDs that are not in desired-empty or approved residuals.

        Args:
            instance_id: Engagement instance to inspect.
            inventory: Desired-empty inventory with approved residuals.

        Returns:
            List of "kind:resource_id" strings still present and unexplained.
        """
        residual_ids = {r.resource_id for r in inventory.approved_residuals}
        unexplained: list[str] = []

        async def _scan(kind: ResourceKind, list_fn: Any) -> None:
            for resource_id in await list_fn(instance_id):
                if resource_id not in residual_ids:
                    unexplained.append(f"{kind.value}:{resource_id}")

        await _scan(ResourceKind.SERVICE, self.ports.deployment.list_services)
        await _scan(ResourceKind.DATABASE, self.ports.deployment.list_databases)
        await _scan(ResourceKind.BUCKET, self.ports.deployment.list_buckets)
        await _scan(ResourceKind.VOLUME, self.ports.deployment.list_volumes)
        await _scan(ResourceKind.VARIABLE, self.ports.deployment.list_variables)
        await _scan(ResourceKind.DOMAIN, self.ports.deployment.list_domains)
        await _scan(ResourceKind.TOKEN, self.ports.deployment.list_tokens)
        await _scan(ResourceKind.DEPLOYMENT, self.ports.deployment.list_deployments)
        for schedule in await self.ports.deployment.list_schedules(instance_id):
            if schedule.schedule_id not in residual_ids:
                unexplained.append(f"schedule:{schedule.schedule_id}")
        for sandbox_id in await self.ports.orchestration.list_sandboxes(instance_id):
            if sandbox_id not in residual_ids:
                unexplained.append(f"sandbox:{sandbox_id}")
        for workflow_id in await self.ports.orchestration.list_workflows(instance_id):
            if workflow_id not in residual_ids:
                unexplained.append(f"workflow:{workflow_id}")
        for identity in await self.ports.consultant.list_identities(instance_id):
            if identity.identity_id not in residual_ids:
                unexplained.append(f"identity:{identity.identity_id}")

        return unexplained

    def raise_if_residuals(self, instance_id: str, unexplained: list[str]) -> None:
        """Fail closed if any unexplained residuals remain."""
        if unexplained:
            raise OrphanResourceError(
                f"teardown found {len(unexplained)} unexplained residual(s)",
                residuals=unexplained,
            )
