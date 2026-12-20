"""AT-012-02: FR-012-03 monitoring and FR-012-04 actionable alerting."""

from __future__ import annotations

import pytest

from qaas.contracts.common import (
    RunState,
    RunStatus,
    ShardStatus,
    parse_utc_timestamp,
)
from qaas.evidence.models import EvidenceUploadRow
from qaas.ops.alerts import OperationalAlerter, QeOutcome
from qaas.ops.capacity import (
    CapacityClass,
    CapacityManager,
    CapacityPoolConfig,
    CapacityRequest,
)
from qaas.ops.correlation import CorrelationContext, ModelRoute, ModelRouteMode
from qaas.ops.errors import AlertPolicyError
from qaas.ops.monitoring import (
    MonitoringThresholds,
    OperationalMonitor,
    OperationalSnapshot,
)
from qaas.ops.records import (
    ActionableCondition,
    AlertStatus,
    CostCategory,
    CostRecord,
    CostSource,
    OpsRole,
    QeWorkItemKind,
    ReviewDecisionRecord,
)
from qaas.ops.runbooks import RunbookRegistry
from qaas.orchestration.db import OrchestrationRunRow
from qaas.orchestration.models import ShardPhase

from .conftest import OpsRig
from .ops_helpers import (
    link_proposal,
    make_run_spec,
    persist_complete_evidence,
    persist_run,
    persist_shard,
    seed_dead_letter,
    seed_event_outbox,
)


@pytest.mark.at("AT-012-02")
async def test_at_012_02_qe_work_items_vs_actionable_alerts(ops_rig: OpsRig) -> None:
    """Given ordinary test failures, rejected proposals, a dead-letter backlog,
    unexpected egress, route fallback, runaway spend, and stuck cancellation;
    when monitoring evaluates each condition; then ordinary QE outcomes create
    work items while actionable conditions produce alerts with runbook links.
    """
    rig = ops_rig
    th = MonitoringThresholds(
        queue_delay_seconds=120.0,
        dead_letter_backlog=3,
        connector_checkpoint_age_seconds=600.0,
        daily_cost_budget_usd=25.0,
        run_cost_budget_usd=10.0,
        stuck_cancellation_seconds=60.0,
        cap_saturation_ratio=0.9,
    )

    # Ordinary QE failure + rejected proposal (must NEVER page).
    qe_spec = make_run_spec(rig.run_spec_template)
    qe_run = await persist_run(rig, qe_spec, final_state=RunState.REJECTED)
    await persist_shard(
        rig,
        qe_run,
        classification=ShardStatus.FAILED,
        vm_id="sbx-qe-fail",
        cleanup_stats={"egress_denials": 0, "cleanup_unconfirmed": 0},
    )
    qe_bundle, _ = await persist_complete_evidence(rig, qe_run, status=RunStatus.FAILED)
    rejected_pid = await link_proposal(rig, qe_run, qe_bundle, status="rejected")
    await rig.ops_store.save_review_decision(
        ReviewDecisionRecord(
            decision_id="aaaaaaaa-0002-4000-8000-000000000002",
            instance_id=rig.instance_id,
            proposal_id=rejected_pid,
            run_id=qe_run.run_id,
            reviewer="consultant.synthetic@example.invalid",
            reviewer_kind="consultant",
            decision="rejected",
            proposed_at=qe_run.updated_at,
            decided_at=rig.clock.now_iso(),
            latency_seconds=30.0,
            reason="product assertion defect reproduced; rejected candidate",
        )
    )

    # Healthy accepted run for completeness/review latency baseline.
    ok_spec = make_run_spec(rig.run_spec_template)
    ok_run = await persist_run(rig, ok_spec, final_state=RunState.PROPOSED)
    await persist_shard(rig, ok_run, vm_id="sbx-ok")
    ok_bundle, _ = await persist_complete_evidence(rig, ok_run)
    ok_pid = await link_proposal(rig, ok_run, ok_bundle, status="accepted")
    await rig.ops_store.save_review_decision(
        ReviewDecisionRecord(
            decision_id="aaaaaaaa-0003-4000-8000-000000000003",
            instance_id=rig.instance_id,
            proposal_id=ok_pid,
            run_id=ok_run.run_id,
            reviewer="client.owner@example.invalid",
            reviewer_kind="client",
            decision="approved",
            proposed_at=ok_run.updated_at,
            decided_at=rig.clock.now_iso(),
            latency_seconds=45.0,
            reason="accepted",
        )
    )

    # Actionable: dead-letter backlog + stale connector checkpoint.
    for _ in range(4):
        await seed_dead_letter(rig)
    rig.clock.advance(900.0)

    # Actionable: unexpected egress.
    egress_spec = make_run_spec(rig.run_spec_template)
    egress_run = await persist_run(rig, egress_spec, final_state=RunState.QUARANTINED)
    await persist_shard(
        rig,
        egress_run,
        phase=ShardPhase.RUNNING,
        classification=ShardStatus.QUARANTINED,
        vm_id="sbx-egress",
        cleanup_stats={"egress_denials": 3, "cleanup_unconfirmed": 0},
    )

    # Actionable: undeclared route fallback.
    fallback_ctx = CorrelationContext.from_run_spec(egress_spec).with_updates(
        model_route=ModelRoute(
            mode=ModelRouteMode.CONSULTANCY,
            provider="public-llm",
            model="synthetic-model",
            route_id="route-undeclared",
        )
    )
    await rig.telemetry.record_model_call(fallback_ctx, outcome="fallback_blocked")

    # Actionable: runaway spend.
    await rig.ops_store.save_cost_record(
        CostRecord(
            cost_id="bbbbbbbb-0001-4000-8000-000000000001",
            instance_id=rig.instance_id,
            category=CostCategory.EXECUTION,
            task_type="load",
            run_id=qe_run.run_id,
            repository="synthetic-org/ledger-service",
            profile="k6",
            autonomy_level="A1",
            quantity=5000.0,
            unit="vm_second",
            unit_price_usd=0.01,
            amount_usd=50.0,
            source=CostSource.OBSERVED,
            occurred_at=rig.clock.now_iso(),
        )
    )

    # Actionable: stuck cancellation.
    stuck_spec = make_run_spec(rig.run_spec_template)
    stuck_run = await persist_run(rig, stuck_spec, final_state=RunState.EXECUTING)
    stuck_run = await rig.orch_store.save_run(
        stuck_run.model_copy(
            update={
                "cancel_requested": True,
                "cancel_persisted_at": rig.clock.now_iso(),
            }
        ),
        expected_version=stuck_run.version,
    )
    await persist_shard(
        rig,
        stuck_run,
        phase=ShardPhase.TERMINATING,
        classification=ShardStatus.INCOMPLETE,
        vm_id="sbx-stuck",
        cleanup_stats={"cleanup_unconfirmed": 1},
    )
    rig.clock.advance(120.0)

    # Actionable: workflow backlog (pending outbox older than 120s).
    await seed_event_outbox(rig, ok_run, status="pending", queue_age_seconds=300.0)

    # Actionable: evidence ingestion failure (failed upload).
    async with rig.session_factory.begin() as session:
        session.add(
            EvidenceUploadRow(
                upload_id="upl-failed-001",
                instance_id=rig.instance_id,
                run_id=qe_run.run_id,
                attempt=1,
                shard_id="shard-unit",
                idempotency_key="upl-failed-001",
                artifact_id="cccccccc-0001-4000-8000-000000000099",
                artifact_type="log",
                filename="unit.log",
                media_type="text/plain",
                expected_size_bytes=100,
                expected_digest="sha256:" + "0" * 64,
                classification="synthetic",
                retention="90d",
                bytes_received=10,
                part_count=1,
                state="failed",
                provider_handle="upl-failed-001",
                created_at=parse_utc_timestamp(rig.clock.now_iso()),
                updated_at=parse_utc_timestamp(rig.clock.now_iso()),
            )
        )

    # Actionable: configuration mismatch (policy version drift).
    drift_spec = make_run_spec(rig.run_spec_template)
    drift_run = await persist_run(rig, drift_spec, final_state=RunState.PROPOSED)
    async with rig.session_factory.begin() as session:
        orm = await session.get(
            OrchestrationRunRow, (rig.instance_id, drift_run.run_id)
        )
        assert orm is not None
        orm.policy_version = "1.0.0"

    # Actionable: sandbox cap saturation (4 active of 4 ceiling < 10 workspace cap).
    cap_cfg = CapacityPoolConfig(
        workspace_sandbox_cap=10,
        reserved_headroom=2,
        instance_max_sandboxes=4,
        class_quotas={CapacityClass.UNIT_API: 4},
    )
    cap_mgr = CapacityManager(rig.ops_store, cap_cfg, clock=rig.clock)
    for idx in range(4):
        await cap_mgr.acquire(
            CapacityRequest(
                instance_id=rig.instance_id,
                source_id="src-repo-alpha",
                capacity_class=CapacityClass.UNIT_API,
                run_id=qe_run.run_id,
                attempt=1,
                shard_id=f"cap-shard-{idx}",
            )
        )

    monitor = OperationalMonitor(rig.ops_store, clock=rig.clock, thresholds=th)
    snapshot = await monitor.collect(
        rig.instance_id,
        workspace_sandbox_cap=10,
        instance_sandbox_ceiling=4,
    )

    # FR-012-03 signals are populated with explicit denominators.
    assert snapshot.terminal_runs >= 4
    assert snapshot.terminal_state_rate.denominator == snapshot.total_runs
    assert snapshot.artifact_completeness_rate.denominator == snapshot.total_bundles
    assert snapshot.queued_outbox >= 1
    assert snapshot.max_queue_delay_seconds > 120.0
    assert snapshot.duplicate_submissions >= 0
    assert snapshot.dead_letter_backlog == 4
    assert snapshot.max_connector_checkpoint_age_seconds > 600.0
    assert snapshot.max_review_latency_seconds >= 30.0
    assert snapshot.total_cost_usd == 50.0
    assert snapshot.unexpected_egress_count == 3
    assert snapshot.route_fallback_count == 1
    assert snapshot.configuration_mismatch is True
    assert snapshot.sandbox_cap_saturation >= 0.9
    assert stuck_run.run_id in snapshot.stuck_cancellations

    alerter = OperationalAlerter(
        rig.ops_store,
        runbooks=RunbookRegistry.default(),
        clock=rig.clock,
        thresholds=th,
    )
    result = await alerter.evaluate(
        snapshot,
        qe_outcomes=[
            QeOutcome(
                kind=QeWorkItemKind.PRODUCT_TEST_FAILURE,
                run_id=qe_run.run_id,
                summary="AssertionError: expected 200 got 500 for synthetic user",
                evidence_refs=[qe_bundle.evidence_id],
            ),
            QeOutcome(
                kind=QeWorkItemKind.REJECTED_PROPOSAL,
                run_id=qe_run.run_id,
                proposal_id=rejected_pid,
                summary="proposal rejected by independent reviewer",
                evidence_refs=[rejected_pid],
            ),
        ],
    )

    # Ordinary QE outcomes create inspectable work items, never pages.
    assert {w.kind for w in result.work_items} == {
        QeWorkItemKind.PRODUCT_TEST_FAILURE,
        QeWorkItemKind.REJECTED_PROPOSAL,
    }
    stored_items = await rig.ops_store.list_work_items(rig.instance_id)
    assert len(stored_items) == 2
    paged_conditions = {a.condition for a in result.opened_or_updated}
    expected_conditions = {
        ActionableCondition.WORKFLOW_BACKLOG,
        ActionableCondition.EVIDENCE_INGESTION_FAILURE,
        ActionableCondition.UNEXPECTED_EGRESS,
        ActionableCondition.ROUTE_FALLBACK,
        ActionableCondition.CONFIGURATION_MISMATCH,
        ActionableCondition.RUNAWAY_SPEND,
        ActionableCondition.STUCK_CANCELLATION,
        ActionableCondition.DEAD_LETTER_BACKLOG,
        ActionableCondition.SANDBOX_CAP_SATURATION,
    }
    assert expected_conditions.issubset(paged_conditions)
    registry = RunbookRegistry.default()
    for alert in result.opened_or_updated:
        rb_id, _, version = alert.runbook_id.partition("@v")
        assert registry.get(rb_id, version) is not None
        assert alert.runbook_id.startswith("RB-012-")

    # Re-evaluating the same snapshot deduplicates pages.
    first_ids = {a.alert_id for a in result.opened_or_updated}
    again = await alerter.evaluate(snapshot)
    assert {a.alert_id for a in again.opened_or_updated} == first_ids
    assert again.resolved == []

    # Least-privilege acknowledgement.
    target_alert = result.opened_or_updated[0]
    with pytest.raises(AlertPolicyError):
        await alerter.acknowledge(
            rig.instance_id,
            target_alert.alert_id,
            actor="viewer@example.invalid",
            roles=[],
        )
    acked = await alerter.acknowledge(
        rig.instance_id,
        target_alert.alert_id,
        actor="ops.synthetic@example.invalid",
        roles=[OpsRole.OPS_RESPONDER],
    )
    assert acked.status == AlertStatus.ACKNOWLEDGED

    # Clear drift and reclaim the quarantined VM so all conditions clear.
    async with rig.session_factory.begin() as session:
        orm = await session.get(
            OrchestrationRunRow, (rig.instance_id, drift_run.run_id)
        )
        assert orm is not None
        orm.policy_version = "1.1.0"
    healthy = await monitor.collect(
        rig.instance_id,
        workspace_sandbox_cap=50,
        instance_sandbox_ceiling=40,
    )
    cleared = OperationalSnapshot.model_validate(
        {
            **healthy.model_dump(),
            "queued_outbox": 0,
            "max_queue_delay_seconds": 0.0,
            "dead_letter_backlog": 0,
            "oldest_dead_letter_age_seconds": 0.0,
            "stale_connectors": [],
            "unexpected_egress_count": 0,
            "route_fallback_count": 0,
            "configuration_mismatch": False,
            "total_cost_usd": 0.0,
            "max_run_cost_usd": 0.0,
            "stuck_cancellations": [],
            "sandbox_cap_saturation": 0.0,
            "evidence_ingestion_failures": 0,
            "orphan_resources": 0,
            "orphan_resource_ids": [],
        }
    )
    resolved_result = await alerter.evaluate(cleared)
    assert {a.alert_id for a in resolved_result.resolved} == first_ids
    assert all(a.status == AlertStatus.RESOLVED for a in resolved_result.resolved)
    audits = await rig.ops_store.list_audits(rig.instance_id)
    assert any(a.outcome == "denied" for a in audits)
