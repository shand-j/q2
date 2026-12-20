"""Actionable operational alerting and non-paging QE work items (FR-012-04).

Ordinary product test failures and rejected proposals create inspectable
:class:`QeWorkItem` records only. Operational/security conditions produce
deduplicated :class:`OperationalAlert` records, each bound to a versioned,
registered runbook and an immutable hash-chained audit entry (AT-012-02).
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Protocol

from pydantic import Field

from qaas.contracts.canonical import canonical_sha256
from qaas.contracts.common import ContractModel, Identifier, SemVer
from qaas.orchestration.models import Clock, SystemClock

from .correlation import CorrelationContext
from .errors import AlertPolicyError
from .monitoring import MonitoringThresholds, OperationalSnapshot
from .records import (
    ActionableCondition,
    AlertSeverity,
    AlertStatus,
    OperationalAlert,
    OpsRole,
    QeWorkItem,
    QeWorkItemKind,
    new_ops_id,
)
from .store import OpsStore
from .telemetry import TelemetrySanitizer


class QeOutcome(ContractModel):
    """Ordinary QE outcome that must never trigger an operational page."""

    kind: QeWorkItemKind
    run_id: Identifier
    proposal_id: Identifier | None = None
    summary: str = Field(min_length=1, max_length=1024)
    evidence_refs: list[str] = Field(default_factory=list)


class AlertRule(ContractModel):
    """Mapping from an actionable condition to a versioned runbook."""

    condition: ActionableCondition
    runbook_id: str = Field(pattern=r"^RB-012-[a-z0-9-]+$")
    runbook_version: SemVer = "1.0.0"
    severity: AlertSeverity
    title: str = Field(min_length=1, max_length=256)

    @property
    def versioned_runbook_id(self) -> str:
        """Return ``RB-012-... @vX.Y.Z`` without whitespace."""
        return f"{self.runbook_id}@v{self.runbook_version}"


DEFAULT_ALERT_RULES: dict[ActionableCondition, AlertRule] = {
    ActionableCondition.WORKFLOW_BACKLOG: AlertRule(
        condition=ActionableCondition.WORKFLOW_BACKLOG,
        runbook_id="RB-012-stuck-runs",
        severity=AlertSeverity.SEV2,
        title="Durable workflow/outbox queue delay exceeded",
    ),
    ActionableCondition.EVIDENCE_INGESTION_FAILURE: AlertRule(
        condition=ActionableCondition.EVIDENCE_INGESTION_FAILURE,
        runbook_id="RB-012-storage-outage",
        severity=AlertSeverity.SEV2,
        title="Evidence ingestion or artifact finalization failing",
    ),
    ActionableCondition.UNEXPECTED_EGRESS: AlertRule(
        condition=ActionableCondition.UNEXPECTED_EGRESS,
        runbook_id="RB-012-node-isolation",
        severity=AlertSeverity.SEV1,
        title="Unexpected sandbox egress attempt detected",
    ),
    ActionableCondition.RAILWAY_CONTROL_API_ATTEMPT: AlertRule(
        condition=ActionableCondition.RAILWAY_CONTROL_API_ATTEMPT,
        runbook_id="RB-012-node-isolation",
        severity=AlertSeverity.SEV1,
        title="Sandbox attempted provider control-plane access",
    ),
    ActionableCondition.ROUTE_FALLBACK: AlertRule(
        condition=ActionableCondition.ROUTE_FALLBACK,
        runbook_id="RB-012-authoring-disablement",
        severity=AlertSeverity.SEV1,
        title="Undeclared model route fallback blocked",
    ),
    ActionableCondition.CONFIGURATION_MISMATCH: AlertRule(
        condition=ActionableCondition.CONFIGURATION_MISMATCH,
        runbook_id="RB-012-rollback",
        severity=AlertSeverity.SEV2,
        title="Live configuration or policy digest mismatch",
    ),
    ActionableCondition.RUNAWAY_SPEND: AlertRule(
        condition=ActionableCondition.RUNAWAY_SPEND,
        runbook_id="RB-012-authoring-disablement",
        severity=AlertSeverity.SEV2,
        title="Engagement or run spend exceeded approved budget",
    ),
    ActionableCondition.STUCK_CANCELLATION: AlertRule(
        condition=ActionableCondition.STUCK_CANCELLATION,
        runbook_id="RB-012-stuck-runs",
        severity=AlertSeverity.SEV2,
        title="Run cancellation or cleanup failed to converge",
    ),
    ActionableCondition.DEAD_LETTER_BACKLOG: AlertRule(
        condition=ActionableCondition.DEAD_LETTER_BACKLOG,
        runbook_id="RB-012-connector-recovery",
        severity=AlertSeverity.SEV2,
        title="Unreplayed dead-letter backlog exceeded threshold",
    ),
    ActionableCondition.CONNECTOR_CHECKPOINT_STALE: AlertRule(
        condition=ActionableCondition.CONNECTOR_CHECKPOINT_STALE,
        runbook_id="RB-012-connector-recovery",
        severity=AlertSeverity.SEV2,
        title="Connector polling checkpoint is stale",
    ),
    ActionableCondition.SANDBOX_CAP_SATURATION: AlertRule(
        condition=ActionableCondition.SANDBOX_CAP_SATURATION,
        runbook_id="RB-012-stuck-runs",
        severity=AlertSeverity.SEV2,
        title="Sandbox concurrency approaching workspace ceiling",
    ),
    ActionableCondition.DUPLICATE_SIDE_EFFECT: AlertRule(
        condition=ActionableCondition.DUPLICATE_SIDE_EFFECT,
        runbook_id="RB-012-stuck-runs",
        severity=AlertSeverity.SEV1,
        title="Duplicate external side effect detected",
    ),
    ActionableCondition.ORPHAN_RESOURCE_LEAK: AlertRule(
        condition=ActionableCondition.ORPHAN_RESOURCE_LEAK,
        runbook_id="RB-012-teardown",
        severity=AlertSeverity.SEV2,
        title="Orphan sandbox, command, or credential not reclaimed",
    ),
    ActionableCondition.STORAGE_OUTAGE: AlertRule(
        condition=ActionableCondition.STORAGE_OUTAGE,
        runbook_id="RB-012-storage-outage",
        severity=AlertSeverity.SEV1,
        title="Instance PostgreSQL or evidence bucket unavailable",
    ),
}


class RunbookCatalog(Protocol):
    """Read-only lookup for versioned runbook definitions."""

    def get(self, runbook_id: str, version: str) -> AnyRunbook | None:
        """Return the registered runbook matching ``runbook_id@version``."""
        ...


class AnyRunbook(Protocol):
    """Structural type of a registered runbook definition."""

    @property
    def versioned_id(self) -> str:
        """Return the versioned runbook identifier."""
        ...


class AlertEvaluationResult(ContractModel):
    """Alerts opened/updated/resolved and QE work items created."""

    instance_id: str
    opened_or_updated: list[OperationalAlert] = Field(default_factory=list)
    resolved: list[OperationalAlert] = Field(default_factory=list)
    work_items: list[QeWorkItem] = Field(default_factory=list)


_ACK_ROLES = frozenset(
    {OpsRole.OPS_RESPONDER, OpsRole.SECURITY_RESPONDER, OpsRole.INCIDENT_COMMANDER}
)


def _request_digest(*parts: object) -> str:
    return canonical_sha256({"parts": [str(p) for p in parts]})


class OperationalAlerter:
    """Evaluate operational conditions into pages and QE outcomes into work."""

    def __init__(
        self,
        store: OpsStore,
        *,
        runbooks: RunbookCatalog,
        clock: Clock | None = None,
        thresholds: MonitoringThresholds | None = None,
        rules: dict[ActionableCondition, AlertRule] | None = None,
        sanitizer: TelemetrySanitizer | None = None,
    ) -> None:
        """Initialize and verify every alert rule resolves to a known runbook."""
        self.store = store
        self.runbooks = runbooks
        self.clock = clock or SystemClock()
        self.thresholds = thresholds or MonitoringThresholds()
        self.rules = dict(rules or DEFAULT_ALERT_RULES)
        self.sanitizer = sanitizer or TelemetrySanitizer()
        for condition, rule in self.rules.items():
            if rule.condition != condition:
                msg = f"alert rule key {condition} mismatches {rule.condition}"
                raise AlertPolicyError(msg)
            if runbooks.get(rule.runbook_id, rule.runbook_version) is None:
                msg = (
                    f"alert rule references unknown runbook {rule.versioned_runbook_id}"
                )
                raise AlertPolicyError(msg)

    async def evaluate(
        self,
        snapshot: OperationalSnapshot,
        *,
        qe_outcomes: Sequence[QeOutcome] = (),
    ) -> AlertEvaluationResult:
        """Evaluate one snapshot and optional ordinary QE outcomes."""
        instance_id = snapshot.instance_id
        now = self.clock.now_iso()
        work_items: list[QeWorkItem] = []
        for outcome in qe_outcomes:
            item = await self._record_qe_outcome(instance_id, outcome, now)
            work_items.append(item)

        candidates = self._condition_candidates(snapshot)
        touched: set[tuple[ActionableCondition, str]] = set()
        opened_or_updated: list[OperationalAlert] = []
        resolved: list[OperationalAlert] = []

        for condition, dedupe_key, value, threshold, detail, run_id in candidates:
            if condition not in self.rules:
                continue
            touched.add((condition, dedupe_key))
            alert = await self._fire(
                instance_id,
                condition,
                dedupe_key=dedupe_key,
                metric_value=value,
                threshold=threshold,
                detail=detail,
                run_id=run_id,
                now=now,
            )
            opened_or_updated.append(alert)

        for rule in self.rules.values():
            existing = await self.store.list_alerts(instance_id)
            for alert in existing:
                key = (alert.condition, alert.dedupe_key)
                if alert.condition != rule.condition or key in touched:
                    continue
                if alert.status in (AlertStatus.FIRING, AlertStatus.ACKNOWLEDGED):
                    closed = alert.model_copy(
                        update={
                            "status": AlertStatus.RESOLVED,
                            "resolved_at": now,
                            "updated_at": now,
                        }
                    )
                    await self.store.save_alert(closed)
                    await self.store.append_audit(
                        instance_id=instance_id,
                        actor="ops_monitor",
                        roles=["ops_monitor"],
                        action="alert.resolved",
                        target_id=closed.alert_id,
                        outcome="succeeded",
                        reason=f"condition {closed.condition.value} cleared",
                        request_digest=_request_digest(
                            closed.alert_id, "resolved", now
                        ),
                        occurred_at=now,
                    )
                    resolved.append(closed)

        return AlertEvaluationResult(
            instance_id=instance_id,
            opened_or_updated=opened_or_updated,
            resolved=resolved,
            work_items=work_items,
        )

    async def _record_qe_outcome(
        self, instance_id: str, outcome: QeOutcome, now: str
    ) -> QeWorkItem:
        work_item_id = new_ops_id(
            "qe-work-item",
            instance_id,
            outcome.kind.value,
            outcome.run_id,
            outcome.proposal_id or "",
        )
        item = QeWorkItem(
            work_item_id=work_item_id,
            instance_id=instance_id,
            kind=outcome.kind,
            run_id=outcome.run_id,
            proposal_id=outcome.proposal_id,
            title=(
                f"{outcome.kind.value.replace('_', ' ').title()} "
                f"on {outcome.run_id[:8]}"
            ),
            detail=self.sanitizer.scrub_text(outcome.summary),
            evidence_refs=list(outcome.evidence_refs),
            created_at=now,
        )
        saved = await self.store.save_work_item(item)
        await self.store.append_audit(
            instance_id=instance_id,
            actor="qe_outcome_router",
            roles=["qe_outcome_router"],
            action="qe_work_item.recorded",
            target_id=saved.work_item_id,
            outcome="succeeded",
            reason=f"ordinary QE outcome {outcome.kind.value} recorded without page",
            request_digest=_request_digest(saved.work_item_id, outcome.kind.value),
            occurred_at=now,
        )
        return saved

    def _condition_candidates(
        self, snapshot: OperationalSnapshot
    ) -> list[tuple[ActionableCondition, str, float, float, str, str | None]]:
        th = self.thresholds
        found: list[tuple[ActionableCondition, str, float, float, str, str | None]] = []
        if (
            snapshot.queued_outbox > 0
            and snapshot.max_queue_delay_seconds > th.queue_delay_seconds
        ):
            found.append(
                (
                    ActionableCondition.WORKFLOW_BACKLOG,
                    "outbox",
                    snapshot.max_queue_delay_seconds,
                    th.queue_delay_seconds,
                    f"{snapshot.queued_outbox} queued outbox entries; "
                    f"max delay {snapshot.max_queue_delay_seconds:.1f}s",
                    None,
                )
            )
        if snapshot.evidence_ingestion_failures > 0:
            found.append(
                (
                    ActionableCondition.EVIDENCE_INGESTION_FAILURE,
                    "evidence-ingestion",
                    float(snapshot.evidence_ingestion_failures),
                    0.0,
                    f"{snapshot.evidence_ingestion_failures} failed/unknown "
                    "uploads or artifact finalizations",
                    None,
                )
            )
        if snapshot.unexpected_egress_count > 0:
            found.append(
                (
                    ActionableCondition.UNEXPECTED_EGRESS,
                    "egress",
                    float(snapshot.unexpected_egress_count),
                    0.0,
                    (
                        f"{snapshot.unexpected_egress_count} denied "
                        "unexpected egress events"
                    ),
                    None,
                )
            )
        if snapshot.railway_control_api_attempts > 0:
            found.append(
                (
                    ActionableCondition.RAILWAY_CONTROL_API_ATTEMPT,
                    "control-api",
                    float(snapshot.railway_control_api_attempts),
                    0.0,
                    (
                        f"{snapshot.railway_control_api_attempts} "
                        "provider control API attempts"
                    ),
                    None,
                )
            )
        if snapshot.route_fallback_count > 0:
            found.append(
                (
                    ActionableCondition.ROUTE_FALLBACK,
                    "model-route",
                    float(snapshot.route_fallback_count),
                    0.0,
                    (
                        f"{snapshot.route_fallback_count} "
                        "undeclared route fallbacks blocked"
                    ),
                    None,
                )
            )
        if snapshot.configuration_mismatch:
            found.append(
                (
                    ActionableCondition.CONFIGURATION_MISMATCH,
                    "config",
                    1.0,
                    0.0,
                    "observed configuration/policy digest differs from approved digest",
                    None,
                )
            )
        if (
            snapshot.total_cost_usd > th.daily_cost_budget_usd
            or snapshot.max_run_cost_usd > th.run_cost_budget_usd
        ):
            found.append(
                (
                    ActionableCondition.RUNAWAY_SPEND,
                    "spend",
                    max(snapshot.total_cost_usd, snapshot.max_run_cost_usd),
                    min(th.daily_cost_budget_usd, th.run_cost_budget_usd),
                    f"window spend ${snapshot.total_cost_usd:.4f} "
                    f"(budget ${th.daily_cost_budget_usd:.2f}); "
                    f"max run ${snapshot.max_run_cost_usd:.4f} "
                    f"(budget ${th.run_cost_budget_usd:.2f})",
                    None,
                )
            )
        for run_id in snapshot.stuck_cancellations:
            found.append(
                (
                    ActionableCondition.STUCK_CANCELLATION,
                    f"stuck-cancel:{run_id}",
                    th.stuck_cancellation_seconds + 1.0,
                    th.stuck_cancellation_seconds,
                    f"run {run_id} cancellation/cleanup unconfirmed past deadline",
                    run_id,
                )
            )
        if snapshot.dead_letter_backlog >= th.dead_letter_backlog or (
            snapshot.dead_letter_backlog > 0
            and snapshot.oldest_dead_letter_age_seconds > th.dead_letter_age_seconds
        ):
            found.append(
                (
                    ActionableCondition.DEAD_LETTER_BACKLOG,
                    "dlq",
                    float(snapshot.dead_letter_backlog),
                    float(th.dead_letter_backlog),
                    f"{snapshot.dead_letter_backlog} unreplayed dead letters; "
                    f"oldest {snapshot.oldest_dead_letter_age_seconds:.1f}s",
                    None,
                )
            )
        for conn_id in snapshot.stale_connectors:
            found.append(
                (
                    ActionableCondition.CONNECTOR_CHECKPOINT_STALE,
                    f"connector:{conn_id}",
                    snapshot.max_connector_checkpoint_age_seconds,
                    th.connector_checkpoint_age_seconds,
                    f"connector {conn_id} checkpoint age "
                    f"{snapshot.max_connector_checkpoint_age_seconds:.1f}s",
                    None,
                )
            )
        if snapshot.sandbox_cap_saturation >= th.cap_saturation_ratio:
            found.append(
                (
                    ActionableCondition.SANDBOX_CAP_SATURATION,
                    "sandbox-cap",
                    snapshot.sandbox_cap_saturation,
                    th.cap_saturation_ratio,
                    f"{snapshot.active_sandboxes} active sandboxes "
                    f"(instance ceiling {snapshot.instance_sandbox_ceiling}, "
                    f"workspace cap {snapshot.workspace_sandbox_cap})",
                    None,
                )
            )
        if snapshot.unreconciled_duplicate_effects > 0:
            found.append(
                (
                    ActionableCondition.DUPLICATE_SIDE_EFFECT,
                    "duplicate-effects",
                    float(snapshot.unreconciled_duplicate_effects),
                    0.0,
                    f"{snapshot.unreconciled_duplicate_effects} unreconciled "
                    "duplicate external effects",
                    None,
                )
            )
        if snapshot.orphan_resources > 0:
            found.append(
                (
                    ActionableCondition.ORPHAN_RESOURCE_LEAK,
                    "orphans",
                    float(snapshot.orphan_resources),
                    0.0,
                    f"{snapshot.orphan_resources} orphan resources: "
                    + ", ".join(snapshot.orphan_resource_ids[:8]),
                    None,
                )
            )
        return found

    async def _fire(
        self,
        instance_id: str,
        condition: ActionableCondition,
        *,
        dedupe_key: str,
        metric_value: float,
        threshold: float,
        detail: str,
        run_id: str | None,
        now: str,
    ) -> OperationalAlert:
        rule = self.rules[condition]
        existing = await self.store.get_alert_by_dedupe(
            instance_id, condition.value, dedupe_key
        )
        clean_detail = self.sanitizer.scrub_text(detail)
        correlation = (
            CorrelationContext(instance_id=instance_id, run_id=run_id)
            if run_id is not None
            else None
        )
        if existing is not None:
            if existing.status == AlertStatus.RESOLVED:
                reopened = existing.model_copy(
                    update={
                        "status": AlertStatus.FIRING,
                        "resolved_at": None,
                        "acknowledged_by": None,
                        "metric_value": metric_value,
                        "threshold": threshold,
                        "detail": clean_detail,
                        "opened_at": now,
                        "updated_at": now,
                    }
                )
                await self.store.save_alert(reopened)
                await self.store.append_audit(
                    instance_id=instance_id,
                    actor="ops_monitor",
                    roles=["ops_monitor"],
                    action="alert.opened",
                    target_id=reopened.alert_id,
                    outcome="succeeded",
                    reason=(
                        f"{condition.value} recurred after resolution -> "
                        f"{rule.versioned_runbook_id}"
                    ),
                    request_digest=_request_digest(
                        reopened.alert_id, "reopened", metric_value, now
                    ),
                    occurred_at=now,
                )
                return reopened
            updated = existing.model_copy(
                update={
                    "metric_value": metric_value,
                    "threshold": threshold,
                    "detail": clean_detail,
                    "updated_at": now,
                }
            )
            await self.store.save_alert(updated)
            return updated
        alert_id = new_ops_id("alert", instance_id, condition.value, dedupe_key)
        alert = OperationalAlert(
            alert_id=alert_id,
            instance_id=instance_id,
            condition=condition,
            dedupe_key=dedupe_key,
            severity=rule.severity,
            status=AlertStatus.FIRING,
            runbook_id=rule.versioned_runbook_id,
            title=rule.title,
            detail=clean_detail,
            metric_value=metric_value,
            threshold=threshold,
            correlation=correlation,
            opened_at=now,
            updated_at=now,
        )
        await self.store.save_alert(alert)
        await self.store.append_audit(
            instance_id=instance_id,
            actor="ops_monitor",
            roles=["ops_monitor"],
            action="alert.opened",
            target_id=alert_id,
            outcome="succeeded",
            reason=f"{condition.value} -> {rule.versioned_runbook_id}",
            request_digest=_request_digest(alert_id, metric_value, threshold),
            occurred_at=now,
        )
        return alert

    async def acknowledge(
        self,
        instance_id: str,
        alert_id: str,
        *,
        actor: str,
        roles: Sequence[OpsRole],
        reason: str = "operator acknowledged alert",
    ) -> OperationalAlert:
        """Acknowledge a firing alert using a least-privilege responder role."""
        now = self.clock.now_iso()
        request_digest = _request_digest(alert_id, actor, "acknowledge")
        if not _ACK_ROLES.intersection(roles):
            await self.store.append_audit(
                instance_id=instance_id,
                actor=actor,
                roles=[r.value for r in roles],
                action="alert.acknowledge",
                target_id=alert_id,
                outcome="denied",
                reason=(
                    "missing ops_responder, security_responder, or incident_commander"
                ),
                request_digest=request_digest,
                occurred_at=now,
            )
            msg = "actor lacks a least-privilege alert responder role"
            raise AlertPolicyError(msg)
        target = next(
            (
                a
                for a in await self.store.list_alerts(instance_id)
                if a.alert_id == alert_id
            ),
            None,
        )
        if target is None:
            msg = f"unknown alert {alert_id} in instance {instance_id}"
            raise AlertPolicyError(msg)
        if target.status == AlertStatus.RESOLVED:
            return target
        updated = target.model_copy(
            update={
                "status": AlertStatus.ACKNOWLEDGED,
                "acknowledged_by": actor,
                "updated_at": now,
            }
        )
        await self.store.save_alert(updated)
        await self.store.append_audit(
            instance_id=instance_id,
            actor=actor,
            roles=[r.value for r in roles],
            action="alert.acknowledge",
            target_id=alert_id,
            outcome="succeeded",
            reason=self.sanitizer.scrub_text(reason),
            request_digest=request_digest,
            occurred_at=now,
        )
        return updated


__all__ = [
    "DEFAULT_ALERT_RULES",
    "AlertEvaluationResult",
    "AlertRule",
    "OperationalAlerter",
    "QeOutcome",
    "RunbookCatalog",
]
