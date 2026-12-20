"""R2 red regression tests: runbook authz/atomicity, fail-closed handlers, alerts."""

from __future__ import annotations

from typing import Any

import pytest

from qaas.contracts.canonical import canonical_sha256
from qaas.contracts.common import RunState
from qaas.ops.alerts import AlertRule, OperationalAlerter
from qaas.ops.errors import (
    RunbookApprovalError,
    RunbookAuthorizationError,
    RunbookError,
)
from qaas.ops.monitoring import OperationalSnapshot
from qaas.ops.records import (
    ActionableCondition,
    AlertSeverity,
    AlertStatus,
    OpsRole,
    RatioMetric,
    RunbookAction,
)
from qaas.ops.runbooks import (
    ActionResult,
    InstanceOpsController,
    RunbookExecutor,
    RunbookRegistry,
)
from qaas.ops.telemetry import IndependentEvidenceReader
from qaas.orchestration.db import verify_audit_chain

from .conftest import OpsRig
from .ops_helpers import (
    make_run_spec,
    persist_complete_evidence,
    persist_run,
    persist_shard,
    seed_dead_letter,
)

SEC = [OpsRole.SECURITY_RESPONDER]
OPS = [OpsRole.OPS_RESPONDER]
REL = [OpsRole.RELEASE_MANAGER]
IC = [OpsRole.INCIDENT_COMMANDER]


def _controller(ops_rig: OpsRig, **kwargs: Any) -> InstanceOpsController:
    reader = IndependentEvidenceReader(
        ops_rig.orch_store, ops_rig.evidence_store, ops_rig.blobs
    )
    return InstanceOpsController(
        ops_rig.ops_store,
        ops_rig.orch_store,
        ops_rig.evidence_store,
        ops_rig.provider,
        clock=ops_rig.clock,
        telemetry=ops_rig.telemetry,
        evidence_reader=reader,
        **kwargs,
    )


@pytest.mark.at("AT-012-03")
@pytest.mark.parametrize(
    "operator,approver",
    [
        ("sec@example.invalid", "sec@example.invalid "),
        ("sec@example.invalid", " sec@example.invalid"),
        ("Sec@Example.Invalid", "sec@example.invalid"),
        ("sec@example.invalid", "   "),
    ],
)
async def test_r2_self_approval_variants_denied(
    ops_rig: OpsRig, operator: str, approver: str
) -> None:
    executor = RunbookExecutor(
        ops_rig.ops_store, _controller(ops_rig), clock=ops_rig.clock
    )
    run = await persist_run(
        ops_rig,
        make_run_spec(ops_rig.run_spec_template),
        final_state=RunState.PROPOSED,
    )
    with pytest.raises(RunbookApprovalError):
        await executor.execute(
            instance_id=ops_rig.instance_id,
            runbook_id="RB-012-node-isolation",
            incident_id="INC-SELF",
            operator=operator,
            operator_roles=SEC + OPS,
            approver=approver,
            approver_roles=IC,
            params={
                "node_id": "worker-1",
                "sandbox_id": "sbx-1",
                "run_id": run.run_id,
            },
        )
    controls = await ops_rig.ops_store.get_instance_controls(ops_rig.instance_id)
    assert controls is None or "worker-1" not in controls.isolated_nodes


@pytest.mark.at("AT-012-03")
async def test_r2_preflight_step_authz_no_partial_side_effects(
    ops_rig: OpsRig,
) -> None:
    executor = RunbookExecutor(
        ops_rig.ops_store, _controller(ops_rig), clock=ops_rig.clock
    )
    with pytest.raises(RunbookAuthorizationError):
        await executor.execute(
            instance_id=ops_rig.instance_id,
            runbook_id="RB-012-authoring-disablement",
            incident_id="INC-PARTIAL",
            operator="sec-only@example.invalid",
            operator_roles=SEC,
        )
    controls = await ops_rig.ops_store.get_instance_controls(ops_rig.instance_id)
    assert controls is None or controls.authoring_disabled is False
    executions = await ops_rig.ops_store.list_runbook_executions(
        ops_rig.instance_id
    )
    assert len(executions) == 1
    assert executions[0].status == "denied"
    assert executions[0].step_results == []


@pytest.mark.at("AT-012-03")
async def test_r2_verify_exception_marks_failed_and_audits(ops_rig: OpsRig) -> None:
    class _RaiseVerify:
        async def execute(self, *a: Any, **k: Any) -> ActionResult:
            return ActionResult(ok=True, detail="applied")

        async def verify(self, *a: Any, **k: Any) -> ActionResult:
            raise RuntimeError("probe backend lost during verification")

    executor = RunbookExecutor(ops_rig.ops_store, _RaiseVerify(), clock=ops_rig.clock)
    with pytest.raises(RuntimeError, match="probe backend lost"):
        await executor.execute(
            instance_id=ops_rig.instance_id,
            runbook_id="RB-012-storage-outage",
            incident_id="INC-RAISE",
            operator="ops@example.invalid",
            operator_roles=OPS,
        )
    ex = (
        await ops_rig.ops_store.list_runbook_executions(ops_rig.instance_id)
    )[-1]
    assert ex.status == "failed"
    assert ex.recovery_verified is False
    audits = await ops_rig.ops_store.list_audits(ops_rig.instance_id)
    assert verify_audit_chain(audits) is True
    assert any(
        a.outcome == "failed" and a.target_id == ex.execution_id for a in audits
    )


@pytest.mark.at("AT-012-03")
async def test_r2_restore_without_handler_fails_closed(ops_rig: OpsRig) -> None:
    run = await persist_run(
        ops_rig,
        make_run_spec(ops_rig.run_spec_template),
        final_state=RunState.PROPOSED,
    )
    await persist_shard(ops_rig, run)
    bundle, _ = await persist_complete_evidence(ops_rig, run)
    executor = RunbookExecutor(
        ops_rig.ops_store, _controller(ops_rig), clock=ops_rig.clock
    )
    with pytest.raises(RunbookError, match="restore"):
        await executor.execute(
            instance_id=ops_rig.instance_id,
            runbook_id="RB-012-restore",
            incident_id="INC-NO-RESTORE",
            operator="rel@example.invalid",
            operator_roles=REL,
            approver="ic@example.invalid",
            approver_roles=IC,
            params={"run_id": run.run_id, "evidence_id": bundle.evidence_id},
        )
    controls = await ops_rig.ops_store.get_instance_controls(ops_rig.instance_id)
    assert controls is None or controls.restored_evidence_id is None


@pytest.mark.at("AT-012-03")
async def test_r2_rollback_unknown_target_without_handler_fails_closed(
    ops_rig: OpsRig,
) -> None:
    executor = RunbookExecutor(
        ops_rig.ops_store, _controller(ops_rig), clock=ops_rig.clock
    )
    with pytest.raises(RunbookError, match="rollback"):
        await executor.execute(
            instance_id=ops_rig.instance_id,
            runbook_id="RB-012-rollback",
            incident_id="INC-NO-ROLLBACK",
            operator="rel@example.invalid",
            operator_roles=REL,
            approver="ic@example.invalid",
            approver_roles=IC,
            params={"target_deployment_id": "dep-DOES-NOT-EXIST"},
        )
    controls = await ops_rig.ops_store.get_instance_controls(ops_rig.instance_id)
    assert controls is None or controls.active_deployment_id is None


@pytest.mark.at("AT-012-03")
async def test_r2_replay_without_handler_does_not_claim_success(
    ops_rig: OpsRig,
) -> None:
    await seed_dead_letter(ops_rig)
    controller = _controller(ops_rig)
    res = await controller.execute(
        RunbookAction.REPLAY_DEAD_LETTERS,
        instance_id=ops_rig.instance_id,
        incident_id="INC-DLQ",
        operator="ops@example.invalid",
        params={},
    )
    assert res.ok is False
    assert "replayed 1" not in res.detail


@pytest.mark.at("AT-012-03")
async def test_r2_destructive_params_bound_in_audit_digest(ops_rig: OpsRig) -> None:
    executor = RunbookExecutor(
        ops_rig.ops_store, _controller(ops_rig), clock=ops_rig.clock
    )
    ex = await executor.execute(
        instance_id=ops_rig.instance_id,
        runbook_id="RB-012-teardown",
        incident_id="INC-DIGEST",
        operator="rel@example.invalid",
        operator_roles=REL,
        approver="ic@example.invalid",
        approver_roles=IC,
        params={"token_refs": ["secret://railway/custom-prod-token"]},
    )
    audits = await ops_rig.ops_store.list_audits(
        ops_rig.instance_id, ex.execution_id
    )
    step_audits = [
        a for a in audits if a.action == "runbook.step.revoke_instance_tokens"
    ]
    assert len(step_audits) == 1
    unbound = canonical_sha256(
        {"parts": [ex.execution_id, "revoke-instance-tokens", "True", "[]"]}
    )
    assert step_audits[0].request_digest != unbound


def _snapshot(ops_rig: OpsRig, *, ingestion_failures: int) -> OperationalSnapshot:
    return OperationalSnapshot(
        instance_id=ops_rig.instance_id,
        window_start="2026-12-20T11:00:00Z",
        window_end=ops_rig.clock.now_iso(),
        total_runs=1,
        terminal_runs=0,
        terminal_state_rate=RatioMetric.compute(
            numerator=0, denominator=1, denominator_definition="runs"
        ),
        total_bundles=0,
        complete_bundles=0,
        artifact_completeness_rate=RatioMetric.compute(
            numerator=0, denominator=0, denominator_definition="bundles"
        ),
        missing_required_artifacts=0,
        evidence_ingestion_failures=ingestion_failures,
        queued_outbox=0,
        max_queue_delay_seconds=0.0,
        mean_queue_delay_seconds=0.0,
        duplicate_submissions=0,
        duplicate_side_effects_prevented=0,
        unreconciled_duplicate_effects=0,
        orphan_resources=0,
        dead_letter_backlog=0,
        oldest_dead_letter_age_seconds=0.0,
        max_connector_checkpoint_age_seconds=0.0,
        stale_connectors=[],
        reviewed_proposals=0,
        pending_reviews=0,
        max_review_latency_seconds=0.0,
        total_cost_usd=0.0,
        daily_budget_usd=25.0,
        max_run_cost_usd=0.0,
        unexpected_egress_count=0,
        railway_control_api_attempts=0,
        route_fallback_count=0,
        active_sandboxes=0,
        workspace_sandbox_cap=50,
        instance_sandbox_ceiling=40,
        sandbox_cap_saturation=0.0,
    )


@pytest.mark.at("AT-012-02")
async def test_r2_resolved_alert_refires_on_recurrence(ops_rig: OpsRig) -> None:
    alerter = OperationalAlerter(
        ops_rig.ops_store,
        runbooks=RunbookRegistry.default(),
        clock=ops_rig.clock,
    )
    firing = _snapshot(ops_rig, ingestion_failures=1)
    first = await alerter.evaluate(firing)
    assert len(first.opened_or_updated) == 1
    cleared = await alerter.evaluate(_snapshot(ops_rig, ingestion_failures=0))
    assert len(cleared.resolved) == 1
    recurred = await alerter.evaluate(firing)
    assert len(recurred.opened_or_updated) == 1
    reopened = recurred.opened_or_updated[0]
    assert reopened.status == AlertStatus.FIRING
    assert reopened.resolved_at is None


@pytest.mark.at("AT-012-02")
async def test_r2_partial_alert_rules_no_keyerror(ops_rig: OpsRig) -> None:
    subset = {
        ActionableCondition.WORKFLOW_BACKLOG: AlertRule(
            condition=ActionableCondition.WORKFLOW_BACKLOG,
            runbook_id="RB-012-stuck-runs",
            severity=AlertSeverity.SEV2,
            title="backlog",
        )
    }
    alerter = OperationalAlerter(
        ops_rig.ops_store,
        runbooks=RunbookRegistry.default(),
        clock=ops_rig.clock,
        rules=subset,
    )
    snap = _snapshot(ops_rig, ingestion_failures=1).model_copy(
        update={"unexpected_egress_count": 1}
    )
    res = await alerter.evaluate(snap)
    assert res.opened_or_updated == []
