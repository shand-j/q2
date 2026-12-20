"""R2 red regression tests: NFR-012-02 reconciliation, shared costs, finite math."""

from __future__ import annotations

from typing import Any
from uuid import uuid4

import pytest
from pydantic import ValidationError

from qaas.contracts.common import RunState
from qaas.ops.correlation import CorrelationContext
from qaas.ops.economics import EconomicsEngine
from qaas.ops.errors import CrossInstanceOpsError, ReconciliationError
from qaas.ops.records import (
    AttributionLabel,
    BaselineRecord,
    ClientAssumption,
    CostCategory,
    CostRecord,
    CostSource,
    InvoiceRecord,
    OutcomeClaim,
    ReviewDecisionRecord,
)
from qaas.ops.scorecards import ScorecardEngine

from .conftest import OpsRig
from .ops_helpers import (
    link_proposal,
    make_run_spec,
    persist_complete_evidence,
    persist_run,
    persist_shard,
)


def _cost(
    ops_rig: OpsRig,
    amount: float,
    *,
    run_id: str | None = None,
    task_type: str = "unit",
    repository: str = "synthetic-org/ledger-service",
    profile: str = "unit-python",
    invoice_id: str | None = None,
    proposal_id: str | None = None,
    occurred_at: str | None = None,
) -> CostRecord:
    return CostRecord(
        cost_id=str(uuid4()),
        instance_id=ops_rig.instance_id,
        category=CostCategory.EXECUTION,
        task_type=task_type,
        run_id=run_id,
        proposal_id=proposal_id,
        repository=repository,
        profile=profile,
        autonomy_level="A1",
        quantity=amount,
        unit="usd",
        unit_price_usd=1.0,
        amount_usd=amount,
        source=CostSource.OBSERVED,
        invoice_id=invoice_id,
        occurred_at=occurred_at or ops_rig.clock.now_iso(),
    )


async def _seed_run(
    ops_rig: OpsRig,
    repo: str,
    playbook: str,
    *,
    accepted: bool = True,
) -> tuple[Any, str]:
    spec = make_run_spec(ops_rig.run_spec_template, repository=repo, playbook=playbook)
    run = await persist_run(ops_rig, spec, final_state=RunState.PROPOSED)
    await persist_shard(ops_rig, run)
    bundle, _ = await persist_complete_evidence(ops_rig, run)
    pid = await link_proposal(
        ops_rig, run, bundle, status="accepted" if accepted else "rejected"
    )
    await ops_rig.ops_store.save_review_decision(
        ReviewDecisionRecord(
            decision_id=str(uuid4()),
            instance_id=ops_rig.instance_id,
            proposal_id=pid,
            run_id=run.run_id,
            reviewer="client@example.invalid",
            reviewer_kind="client",
            decision="approved" if accepted else "rejected",
            proposed_at=run.updated_at,
            decided_at=ops_rig.clock.now_iso(),
            latency_seconds=30.0,
            reason="reviewed",
        )
    )
    await ops_rig.telemetry.save_identity_link(CorrelationContext.from_run_spec(spec))
    return run, pid


@pytest.mark.at("AT-012-05")
async def test_r2_assert_reconciled_detects_all_tamper_vectors(
    ops_rig: OpsRig,
) -> None:
    econ = EconomicsEngine(ops_rig.ops_store, clock=ops_rig.clock)
    sc = ScorecardEngine(ops_rig.ops_store, economics=econ, clock=ops_rig.clock)
    r1, _ = await _seed_run(ops_rig, "synthetic-org/ledger-service", "unit")
    r2, _ = await _seed_run(
        ops_rig, "synthetic-org/checkout-web", "browser_e2e", accepted=False
    )
    await econ.record_cost(_cost(ops_rig, 12.0, run_id=r1.run_id))
    await econ.record_cost(
        _cost(ops_rig, 8.0, run_id=r2.run_id, task_type="browser_e2e")
    )
    report = await sc.build_report(ops_rig.instance_id)
    await sc.assert_reconciled(report)

    tampers = [
        report.model_copy(
            update={
                "cost_report": report.cost_report.model_copy(
                    update={"total_cost_usd": report.cost_report.total_cost_usd + 500.0}
                )
            }
        ),
        report.model_copy(
            update={
                "overall": report.overall.model_copy(update={"total_cost_usd": 99999.0})
            }
        ),
        report.model_copy(
            update={
                "overall": report.overall.model_copy(
                    update={
                        "cost_per_accepted_proposal": (
                            report.overall.cost_per_accepted_proposal.model_copy(
                                update={"numerator": 9999.0, "value": 9999.0}
                            )
                        )
                    }
                )
            }
        ),
        report.model_copy(
            update={
                "health": report.health.model_copy(
                    update={"complete_bundles": 999, "total_bundles": 999}
                )
            }
        ),
        report.model_copy(
            update={
                "overall": report.overall.model_copy(update={"accepted_proposals": 99})
            }
        ),
        report.model_copy(
            update={
                "by_task": [
                    report.by_task[0].model_copy(update={"accepted_proposals": 99}),
                    *report.by_task[1:],
                ]
            }
        ),
    ]
    for tampered in tampers:
        with pytest.raises(ReconciliationError, match="reconciliation"):
            await sc.assert_reconciled(tampered)


@pytest.mark.at("AT-012-05")
async def test_r2_shared_costs_conserve_segment_sums(ops_rig: OpsRig) -> None:
    econ = EconomicsEngine(ops_rig.ops_store, clock=ops_rig.clock)
    sc = ScorecardEngine(ops_rig.ops_store, economics=econ, clock=ops_rig.clock)
    r1, _ = await _seed_run(ops_rig, "synthetic-org/ledger-service", "unit")
    r2, _ = await _seed_run(ops_rig, "synthetic-org/checkout-web", "browser_e2e")
    await econ.record_cost(_cost(ops_rig, 10.0, run_id=r1.run_id, task_type="unit"))
    await econ.record_cost(
        _cost(ops_rig, 20.0, run_id=r2.run_id, task_type="browser_e2e")
    )
    await econ.record_cost(
        _cost(ops_rig, 60.0, run_id=None, task_type="control").model_copy(
            update={
                "category": CostCategory.INFRASTRUCTURE,
                "source": CostSource.ALLOCATED,
                "allocation_basis": "shared control plane",
            }
        )
    )
    report = await sc.build_report(ops_rig.instance_id)
    await sc.assert_reconciled(report)
    assert report.overall.total_cost_usd == pytest.approx(90.0)
    for cards in (
        report.by_repository,
        report.by_task,
        report.by_profile,
        report.by_model,
        report.by_autonomy,
    ):
        assert round(sum(c.total_cost_usd for c in cards), 6) == pytest.approx(90.0)


@pytest.mark.at("AT-012-05")
async def test_r2_overflow_cost_rejected(ops_rig: OpsRig) -> None:
    econ = EconomicsEngine(ops_rig.ops_store, clock=ops_rig.clock)
    for _ in range(2):
        await econ.record_cost(_cost(ops_rig, 1e308))
    with pytest.raises(ReconciliationError, match=r"finite|overflow"):
        await econ.build_report(ops_rig.instance_id)
    with pytest.raises(ValidationError):
        _cost(ops_rig, 1e308).model_validate(
            {
                **_cost(ops_rig, 1e308).model_dump(),
                "unit_price_usd": 1e308,
            }
        )


@pytest.mark.at("AT-012-05")
async def test_r2_unknown_proposal_and_outside_invoice_period_rejected(
    ops_rig: OpsRig,
) -> None:
    econ = EconomicsEngine(ops_rig.ops_store, clock=ops_rig.clock)
    with pytest.raises((CrossInstanceOpsError, ReconciliationError, ValueError)):
        await econ.record_cost(_cost(ops_rig, 5.0, proposal_id=str(uuid4())))

    inv_id = str(uuid4())
    await econ.record_invoice(
        InvoiceRecord(
            invoice_id=inv_id,
            instance_id=ops_rig.instance_id,
            provider="railway",
            category=CostCategory.EXECUTION,
            period_start="2026-11-01T00:00:00Z",
            period_end="2026-11-30T23:59:59Z",
            amount_usd=10.0,
            external_ref="po-nov",
        )
    )
    with pytest.raises((ReconciliationError, ValueError), match="period"):
        await econ.record_cost(
            _cost(
                ops_rig,
                10.0,
                invoice_id=inv_id,
                occurred_at="2026-12-20T12:00:00Z",
            )
        )


@pytest.mark.at("AT-012-05")
def test_r2_estimated_claim_requires_confounders(ops_rig: OpsRig) -> None:
    with pytest.raises(ValidationError):
        OutcomeClaim(
            claim_id=str(uuid4()),
            instance_id=ops_rig.instance_id,
            label=AttributionLabel.ESTIMATED,
            metric="accepted_proposals",
            statement="Estimated 10 accepted",
            absolute_numerator=2,
            baseline=BaselineRecord(
                metric="accepted_proposals",
                value=0.2,
                window_start="2026-11-01T00:00:00Z",
                window_end="2026-12-01T00:00:00Z",
                cohort="pre-platform",
                source="client Jira",
                sample_size=20,
            ),
            cohort="pilot",
            client_assumptions=[
                ClientAssumption(
                    assumption_id="CA-1",
                    description="Comparable staffing",
                    owner="client.lead@example.invalid",
                    approved_by="client.cto@example.invalid",
                    approved_at="2026-12-19T00:00:00Z",
                )
            ],
            estimation_method="linear extrapolation",
            evidence_refs=["ev-1"],
            created_at=ops_rig.clock.now_iso(),
        )


@pytest.mark.at("AT-012-05")
async def test_r2_save_outcome_claim_conflict_consistent(ops_rig: OpsRig) -> None:
    claim = OutcomeClaim(
        claim_id=str(uuid4()),
        instance_id=ops_rig.instance_id,
        label=AttributionLabel.OBSERVED,
        metric="accepted_proposals",
        statement="2 accepted",
        absolute_numerator=2,
        absolute_denominator=3,
        baseline=BaselineRecord(
            metric="accepted_proposals",
            value=0.2,
            window_start="2026-11-01T00:00:00Z",
            window_end="2026-12-01T00:00:00Z",
            cohort="pre-platform",
            source="client Jira",
            sample_size=20,
        ),
        cohort="pilot",
        evidence_refs=["ev-1"],
        created_at=ops_rig.clock.now_iso(),
    )
    await ops_rig.ops_store.save_outcome_claim(claim)
    with pytest.raises(ValueError, match="claim_id"):
        await ops_rig.ops_store.save_outcome_claim(
            claim.model_copy(update={"statement": "DIFFERENT"})
        )


@pytest.mark.at("AT-012-05")
async def test_r2_reconcile_report_uses_report_window_not_fresh_now(
    ops_rig: OpsRig,
) -> None:
    econ = EconomicsEngine(ops_rig.ops_store, clock=ops_rig.clock)
    await econ.record_cost(_cost(ops_rig, 7.5))
    report = await econ.build_report(ops_rig.instance_id)
    ops_rig.clock.advance(40 * 24 * 3600)
    assert await econ.reconcile_report(report) == []
