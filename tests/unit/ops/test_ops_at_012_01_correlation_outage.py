"""AT-012-01: identity correlation, NFR-012-01 coverage, and backend outage."""

from __future__ import annotations

import pytest

from qaas.contracts.common import RunState, ShardStatus
from qaas.ops.correlation import CorrelationContext, ModelRoute
from qaas.ops.records import ReviewDecisionRecord
from qaas.ops.telemetry import IndependentEvidenceReader, identity_chain_from_context
from qaas.orchestration.errors import RunNotFoundError

from .conftest import FOREIGN_INSTANCE_ID, OpsRig
from .ops_helpers import (
    link_proposal,
    make_run_spec,
    persist_complete_evidence,
    persist_run,
    persist_shard,
    seed_event_outbox,
)

EVENT_ID = "33333333-3333-4333-8333-333333333333"
INTENT_ID = "44444444-4444-4444-8444-444444444444"
RUN_ID = "55555555-5555-4555-8555-555555555555"
FOREIGN_EVENT_ID = "66666666-6666-4666-8666-666666666666"
FOREIGN_RUN_ID = "77777777-7777-4777-8777-777777777777"


@pytest.mark.at("AT-012-01")
async def test_at_012_01_correlation_chain_and_backend_outage(ops_rig: OpsRig) -> None:
    """Given an event-triggered run with model call, sandbox, shards, artifacts,
    and proposal; when telemetry is inspected and the backend goes unavailable;
    then the full identity chain is queryable and original results/artifacts
    remain independently accessible (FR-012-01, FR-012-02, NFR-012-01, INV-005).
    """
    rig = ops_rig
    spec = make_run_spec(
        rig.run_spec_template,
        run_id=RUN_ID,
        intent_id=INTENT_ID,
        event_id=EVENT_ID,
    )
    run = await persist_run(rig, spec, final_state=RunState.PROPOSED)
    await seed_event_outbox(rig, run)
    await persist_shard(
        rig,
        run,
        shard_id="shard-unit",
        ordinal=1,
        total=2,
        vm_id="sbx-unit-001",
        classification=ShardStatus.PASSED,
    )
    await persist_shard(
        rig,
        run,
        shard_id="shard-browser",
        ordinal=2,
        total=2,
        vm_id="sbx-browser-001",
        classification=ShardStatus.PASSED,
    )
    bundle, artifacts = await persist_complete_evidence(
        rig, run, shard_ids=("shard-unit", "shard-browser")
    )
    proposal_id = await link_proposal(rig, run, bundle, status="accepted")
    decision_id = "aaaaaaaa-0001-4000-8000-000000000001"
    await rig.ops_store.save_review_decision(
        ReviewDecisionRecord(
            decision_id=decision_id,
            instance_id=rig.instance_id,
            proposal_id=proposal_id,
            run_id=run.run_id,
            reviewer="client.owner@example.invalid",
            reviewer_kind="client",
            decision="approved",
            proposed_at=run.updated_at,
            decided_at=rig.clock.now_iso(),
            latency_seconds=12.0,
            reason="independent acceptance gates passed",
        )
    )

    route = ModelRoute.disabled()
    context = CorrelationContext.from_run_spec(spec, attempt=1, model_route=route)
    context = context.with_updates(
        sandbox_id="sbx-unit-001",
        shard_id="shard-unit",
        artifact_id=artifacts[0].artifact_id,
        evidence_id=bundle.evidence_id,
        proposal_id=proposal_id,
        acceptance_id=decision_id,
    )
    await rig.telemetry.record_model_call(context, outcome="disabled")
    await rig.telemetry.record_span(
        "qaas.orchestration.execute_shard",
        context,
        {"qaas.run_state": "EXECUTING", "qaas.ordinal": 1},
    )
    missing = await rig.telemetry.record_terminal_run(
        context, terminal_state="PROPOSED"
    )
    assert missing == []
    flushed = await rig.telemetry.flush(rig.instance_id)
    assert flushed.backend_available is True
    assert flushed.exported >= 2
    assert flushed.buffered == 0

    # When: telemetry is inspected before the outage.
    view = await rig.telemetry.inspect_run(rig.instance_id, run.run_id)
    assert view.backend_available is True
    assert view.context == context
    assert len(view.model_calls) == 1
    assert view.model_calls[0].model_route.is_disabled
    assert view.model_calls[0].cost_usd == 0.0
    exported_by_name = {e.name: e for e in view.exported}
    span_attrs = exported_by_name["qaas.orchestration.execute_shard"].attributes
    assert span_attrs["qaas.instance_id"] == rig.instance_id
    assert span_attrs["qaas.event_id"] == EVENT_ID
    assert span_attrs["qaas.intent_id"] == INTENT_ID
    assert span_attrs["qaas.workflow_id"] == f"qaas-run-{rig.instance_id}-{RUN_ID}"
    assert span_attrs["qaas.run_id"] == RUN_ID
    assert span_attrs["qaas.attempt"] == 1
    assert span_attrs["qaas.sandbox_id"] == "sbx-unit-001"
    assert span_attrs["qaas.shard_id"] == "shard-unit"
    assert span_attrs["qaas.proposal_id"] == proposal_id
    assert span_attrs["qaas.artifact_id"] == artifacts[0].artifact_id
    assert span_attrs["qaas.acceptance_id"] == decision_id
    assert span_attrs["qaas.model_route"] == "disabled:none:none"

    chain = identity_chain_from_context(
        context,
        terminal_state="PROPOSED",
        artifact_ids=[a.artifact_id for a in artifacts],
        sandbox_ids=["sbx-unit-001", "sbx-browser-001"],
        shard_ids=["shard-unit", "shard-browser"],
    )
    assert chain.event_id == EVENT_ID
    assert chain.intent_id == INTENT_ID
    assert chain.run_id == RUN_ID
    assert chain.proposal_ids == [proposal_id]
    assert chain.acceptance_id == decision_id
    assert len(chain.artifact_ids) == 4

    # NFR-012-01: a second terminal run missing acceptance_id gets an explicit gap.
    gap_run_id = "88888888-8888-4888-8888-888888888888"
    gap_spec = make_run_spec(
        rig.run_spec_template,
        run_id=gap_run_id,
        event_id=FOREIGN_EVENT_ID,
    )
    gap_run = await persist_run(rig, gap_spec, final_state=RunState.REJECTED)
    gap_ctx = CorrelationContext.from_run_spec(gap_spec)
    gap_missing = await rig.telemetry.record_terminal_run(
        gap_ctx, terminal_state="REJECTED"
    )
    assert gap_missing == ["acceptance_id"]
    assert gap_run.state == RunState.REJECTED
    gaps = await rig.ops_store.list_telemetry_gaps(rig.instance_id)
    assert len(gaps) == 1
    assert gaps[0].subject_id == f"{gap_run_id}:1"
    assert gaps[0].missing_fields == ["acceptance_id"]

    coverage = await rig.telemetry.verify_correlation_coverage(rig.instance_id)
    assert coverage.compliant is True
    assert coverage.terminal_runs == 2
    assert coverage.covered_terminal_runs == 2
    assert coverage.model_calls == 1
    assert coverage.covered_model_calls == 1

    # When: the telemetry backend becomes unavailable.
    rig.telemetry_backend.set_available(False)
    pre_outage_buffered = len(
        await rig.ops_store.list_telemetry_outbox(rig.instance_id)
    )
    await rig.telemetry.record_log(
        "qaas.ops.run.completed", context, {"qaas.outcome": "PROPOSED"}
    )
    outage_flush = await rig.telemetry.flush(rig.instance_id)
    assert outage_flush.backend_available is False
    assert outage_flush.exported == 0
    assert outage_flush.buffered == pre_outage_buffered + 1

    # Then: identity chain is still queryable from the instance-local ops store.
    outage_view = await rig.telemetry.inspect_run(rig.instance_id, run.run_id)
    assert outage_view.backend_available is False
    assert outage_view.context == context
    assert len(outage_view.buffered) == 1
    durable_ctx = await rig.ops_store.get_identity_link(rig.instance_id, RUN_ID)
    assert durable_ctx == context

    # Then: original run results and artifact bytes remain independently readable.
    reader = IndependentEvidenceReader(rig.orch_store, rig.evidence_store, rig.blobs)
    result = await reader.read_run(rig.instance_id, RUN_ID, attempt=1)
    assert result.run["state"] == "PROPOSED"
    assert result.bundle is not None
    assert result.bundle["evidence_id"] == bundle.evidence_id
    assert result.bundle["status"] == "passed"
    assert result.bundle["completeness"]["complete"] is True
    assert len(result.artifacts) == 4
    assert all(result.artifact_bytes_verified.values())

    with pytest.raises(RunNotFoundError):
        await reader.read_run(FOREIGN_INSTANCE_ID, RUN_ID, attempt=1)

    # Recovery: buffered telemetry drains once the backend returns.
    rig.telemetry_backend.set_available(True)
    recovered = await rig.telemetry.flush(rig.instance_id)
    assert recovered.backend_available is True
    assert recovered.exported == outage_flush.buffered
    assert recovered.buffered == 0
