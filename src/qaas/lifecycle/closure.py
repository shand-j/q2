"""Ordered closure, revocation, retention, and signed closure report (FR-014-05..08)."""

from __future__ import annotations

from qaas.contracts.canonical import canonical_sha256
from qaas.contracts.common import Identifier
from qaas.lifecycle.errors import ClosureNotCompleteError, LifecycleNotAuthorizedError
from qaas.lifecycle.models import (
    ClosureReport,
    ExportedClass,
    IdentityKind,
    IdentityRevocation,
    ResidualResource,
    ResourceAction,
    ResourceInventory,
    ResourceKind,
    RetentionDecision,
)
from qaas.lifecycle.ports import LifecyclePorts, TeardownAction
from qaas.lifecycle.reconcile import ResourceReconciler
from qaas.lifecycle.sign import compute_manifest_digest, sign_manifest
from qaas.orchestration.models import Clock, SystemClock, deterministic_id

__all__ = ["ClosureExecutor", "ClosureReport"]


class ClosureExecutor:
    """Execute ordered engagement closure and emit a signed closure report."""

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
        self.reconciler = ResourceReconciler(ports)

    async def close(
        self,
        instance_id: str,
        actor: str,
        *,
        approval_ref: str,
        export_manifest_id: Identifier | None = None,
        handover_package_id: Identifier | None = None,
        inventory: ResourceInventory | None = None,
        approved_residuals: list[ResidualResource] | None = None,
    ) -> ClosureReport:
        """Execute ordered closure and return a signed closure report."""
        if not self.signing_secret_hex:
            raise ClosureNotCompleteError(
                "closure signing secret is required",
                blockers=["missing_signing_secret"],
            )

        if not await self.ports.is_authorized(
            instance_id, actor, "lifecycle:close", approval_ref=approval_ref
        ):
            raise LifecycleNotAuthorizedError(
                f"actor {actor} is not authorized to close {instance_id}"
            )

        # 1. Disable webhooks and schedules; stop new work.
        await self.ports.deployment.disable_webhooks(instance_id)
        for schedule in await self.ports.deployment.list_schedules(instance_id):
            await self.ports.deployment.disable_schedule(
                instance_id, schedule.schedule_id
            )

        # 2. Stop active work: cancel active runs.
        for run in await self.ports.orchestration.list_active_runs(instance_id):
            await self.ports.orchestration.cancel_run(instance_id, run.run_id)

        # 3. Apply retention/hold policy before deletion.
        now = self.clock.now_iso()
        retention_decisions: list[RetentionDecision] = []
        for hold in await self.ports.evidence.list_holds(instance_id):
            hold_id = hold.get("hold_id", "unknown")
            retention_decisions.append(
                RetentionDecision(
                    decision_id=hold_id,
                    object_class=self._resolve_class(
                        hold.get("object_class"), ExportedClass.EVIDENCE_BUNDLE
                    ),
                    object_id=hold.get("object_id", hold_id),
                    action="retain",
                    hold_type=hold.get("hold_type"),
                    authorized_by=actor,
                    authorized_at=now,
                    retention_until=hold.get("retention_until"),
                    reason=hold.get("reason", "retention hold"),
                )
            )
        for decision in await self.ports.evidence.list_retention_decisions(instance_id):
            decision_id = decision.get("decision_id", "unknown")
            retention_decisions.append(
                RetentionDecision(
                    decision_id=decision_id,
                    object_class=self._resolve_class(
                        decision.get("object_class"), ExportedClass.EVIDENCE_BUNDLE
                    ),
                    object_id=decision.get("object_id", decision_id),
                    action=decision.get("action", "retain"),
                    hold_type=None,
                    authorized_by=actor,
                    authorized_at=now,
                    retention_until=decision.get("retention_until"),
                    reason=decision.get("reason", "retention decision"),
                )
            )

        # 4. Reconcile resources against desired-empty inventory.
        #    Sandboxes, workflows, and identities are destroyed/revoked here,
        #    respecting approved residuals and recording failures truthfully.
        deleted_resources: list[str] = []
        revocations: list[IdentityRevocation] = []
        failed_actions: list[TeardownAction] = []
        residuals = approved_residuals or []
        identity_map = {
            i.identity_id: i
            for i in await self.ports.consultant.list_identities(instance_id)
        }
        if inventory is not None:
            inventory = inventory.model_copy(
                update={"approved_residuals": tuple(residuals)}
            )
            actions = await self.reconciler.reconcile(instance_id, inventory, actor)
            for action in actions:
                if action.kind == ResourceKind.IDENTITY and action.success:
                    identity = identity_map.get(action.resource_id)
                    revocations.append(
                        IdentityRevocation(
                            identity_id=action.resource_id,
                            identity_kind=self._resolve_identity_kind(
                                identity.kind if identity else "consultant"
                            ),
                            revoked_at=self.clock.now_iso(),
                            revoked_by=actor,
                            reason="engagement closure",
                        )
                    )
                elif action.success and action.action == ResourceAction.DELETED.value:
                    deleted_resources.append(
                        f"{action.kind.value}:{action.resource_id}"
                    )
                elif not action.success:
                    failed_actions.append(action)

        # Any failed deletion/revocation is a discrepancy unless it was an
        # already-empty resource (e.g., idempotent delete of missing resource).
        true_failures = [
            a for a in failed_actions if a.action != ResourceAction.ALREADY_EMPTY.value
        ]
        if true_failures:
            blockers = [
                f"{a.kind.value}:{a.resource_id} {a.detail}" for a in true_failures
            ]
            await self.ports.record_audit(
                instance_id,
                {
                    "event": "lifecycle_closure_blocked",
                    "actor": actor,
                    "blockers": blockers,
                },
            )
            raise ClosureNotCompleteError(
                "closure blocked by failed resource actions", blockers=blockers
            )

        # 5. Discover unexplained residuals.
        unexplained: list[str] = []
        if inventory is not None:
            unexplained = await self.reconciler.find_unexplained_residuals(
                instance_id, inventory
            )

        if unexplained:
            await self.ports.record_audit(
                instance_id,
                {
                    "event": "lifecycle_closure_blocked",
                    "actor": actor,
                    "unexplained_residuals": unexplained,
                },
            )
            raise ClosureNotCompleteError(
                "closure blocked by unexplained residuals",
                blockers=unexplained,
            )

        # 6. Build and sign closure report.
        report_id = deterministic_id(
            "qaas-closure-report-v1",
            instance_id,
            canonical_sha256(
                {
                    "actor": actor,
                    "revocations": len(revocations),
                    "deleted": len(deleted_resources),
                }
            ),
        )
        unsigned = ClosureReport(
            report_id=report_id,
            instance_id=instance_id,
            closed_at=self.clock.now_iso(),
            closed_by=actor,
            export_manifest_id=export_manifest_id,
            handover_package_id=handover_package_id,
            identities_revoked=tuple(revocations),
            retention_decisions=tuple(retention_decisions),
            deleted_resources=tuple(deleted_resources),
            residual_resources=tuple(residuals),
            approval_chain=(approval_ref,),
            report_digest="sha256:" + "0" * 64,
        )
        report = unsigned.model_copy(
            update={"report_digest": compute_manifest_digest(unsigned)}
        )

        report = report.model_copy(
            update={"signature": sign_manifest(report, self.signing_secret_hex)}
        )

        await self.ports.record_audit(
            instance_id,
            {
                "event": "lifecycle_closure_report_created",
                "report_id": report.report_id,
                "actor": actor,
                "can_pass": report.can_pass(),
            },
        )

        return report

    @staticmethod
    def _resolve_identity_kind(kind: str) -> IdentityKind:
        """Map an identity kind string to the canonical enum."""
        try:
            return IdentityKind(kind)
        except ValueError:
            return IdentityKind.CONSULTANT

    @staticmethod
    def _resolve_class(
        value: str | None, default: ExportedClass | ResourceKind
    ) -> ExportedClass | ResourceKind:
        """Map a serialized object class/resource kind to the canonical enum."""
        if value is None:
            return default
        for enum_cls in (ExportedClass, ResourceKind):
            try:
                return enum_cls(value)
            except ValueError:
                continue
        return default
