"""AT-012-05: cost attribution, explicit denominators, and outcome claims."""

from __future__ import annotations

from typing import Any, Literal

import pytest
from pydantic import ValidationError

from qaas.contracts.common import RunState, ShardStatus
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
    new_ops_id,
)
from qaas.ops.scorecards import (
    ACCEPTANCE_DENOMINATOR_DEFINITION,
    COST_PER_ACCEPTED_DENOMINATOR_DEFINITION,
    FLAKE_DENOMINATOR_DEFINITION,
    ScorecardEngine,
)
from qaas.ops.store import InMemoryOpsStore
from qaas.orchestration.models import ShardPhase

from .conftest import FOREIGN_INSTANCE_ID, OpsRig
from .ops_helpers import (
    link_proposal,
    make_run_spec,
    persist_complete_evidence,
    persist_run,
    persist_shard,
)


def _baseline(metric: str, value: float = 0.25) -> BaselineRecord:
    return BaselineRecord(
        metric=metric,
        value=value,
        window_start="2026-11-01T00:00:00Z",
        window_end="2026-12-01T00:00:00Z",
        cohort="pre-platform manual QE on synthetic-org/ledger-service",
        source="client-tracked Jira + CI export",
        sample_size=40,
    )


def _assumption() -> ClientAssumption:
    return ClientAssumption(
        assumption_id="CA-012-01",
        description=(
            "Client confirms reviewer staffing and release calendar were "
            "comparable between baseline and pilot windows."
        ),
        owner="client.qe.lead@example.invalid",
        approved_by="client.cto@example.invalid",
        approved_at="2026-12-19T00:00:00Z",
    )


@pytest.mark.at("AT-012-05")
async def test_at_012_05_economics_and_outcome_attribution(ops_rig: OpsRig) -> None:
    """Given synthetic model, compute, storage, network, consultant,
    client-review, accepted-proposal, and outcome records; when cost and
    scorecard reports are generated; then totals reconcile, formula
    denominators are explicit, and observed, contributed, and estimated claims
    retain their baseline and assumptions (FR-012-08..10, NFR-012-02, INV-001).
    """
    rig = ops_rig
    economics = EconomicsEngine(rig.ops_store, clock=rig.clock)
    scorecards = ScorecardEngine(rig.ops_store, economics=economics, clock=rig.clock)

    # Run 1: ledger-service / unit / accepted.
    spec1 = make_run_spec(
        rig.run_spec_template,
        repository="synthetic-org/ledger-service",
        playbook="deterministic-unit",
        profile_id="unit-python",
    )
    run1 = await persist_run(rig, spec1, final_state=RunState.PROPOSED)
    await persist_shard(rig, run1, vm_id="sbx-r1")
    bundle1, _ = await persist_complete_evidence(rig, run1)
    prop1 = await link_proposal(rig, run1, bundle1, status="accepted")

    # Run 2: ledger-service / unit / flaky shard (attempt 1 failed ->
    # attempt 2 passed) / rejected.
    spec2 = make_run_spec(
        rig.run_spec_template,
        repository="synthetic-org/ledger-service",
        playbook="deterministic-unit",
        profile_id="unit-python",
    )
    run2 = await persist_run(rig, spec2, final_state=RunState.PROPOSED)
    await persist_shard(
        rig,
        run2,
        attempt=1,
        phase=ShardPhase.INCOMPLETE,
        classification=ShardStatus.FAILED,
        vm_id="sbx-r2-a1",
        cleanup_stats={"test_failure": 1, "cleanup_unconfirmed": 0},
    )
    run2_att2 = run2.model_copy(update={"attempt": 2})
    await persist_shard(
        rig,
        run2_att2,
        attempt=2,
        classification=ShardStatus.PASSED,
        vm_id="sbx-r2-a2",
    )
    bundle2, _ = await persist_complete_evidence(rig, run2)
    prop2 = await link_proposal(rig, run2, bundle2, status="rejected")

    # Run 3: checkout-web / browser_e2e / accepted.
    spec3 = make_run_spec(
        rig.run_spec_template,
        repository="synthetic-org/checkout-web",
        playbook="browser-e2e",
        profile_id="browser-playwright",
    )
    run3 = await persist_run(rig, spec3, final_state=RunState.PROPOSED)
    await persist_shard(rig, run3, vm_id="sbx-r3")
    bundle3, _ = await persist_complete_evidence(rig, run3)
    prop3 = await link_proposal(rig, run3, bundle3, status="accepted")

    # Run 4: in-flight run (no accepted proposal; contributes estimated cost).
    spec4 = make_run_spec(
        rig.run_spec_template,
        repository="synthetic-org/ledger-service",
        playbook="deterministic-unit",
        profile_id="unit-python",
    )
    run4 = await persist_run(rig, spec4, final_state=RunState.EXECUTING)
    await persist_shard(
        rig,
        run4,
        phase=ShardPhase.RUNNING,
        classification=None,
        vm_id="sbx-r4",
    )

    for run in (run1, run2, run3, run4):
        await rig.telemetry.save_identity_link(
            CorrelationContext.from_run_spec(run.run_spec)
        )
        await rig.telemetry.record_model_call(
            CorrelationContext.from_run_spec(run.run_spec), outcome="disabled"
        )

    decisions: list[tuple[str, Any, Literal["approved", "rejected"], str]] = [
        (prop1, run1, "approved", "accepted"),
        (prop2, run2, "rejected", "rejected"),
        (prop3, run3, "approved", "accepted"),
    ]
    for idx, (prop, run, decision, status) in enumerate(decisions, start=1):
        await rig.ops_store.save_review_decision(
            ReviewDecisionRecord(
                decision_id=new_ops_id("review", prop),
                instance_id=rig.instance_id,
                proposal_id=prop,
                run_id=run.run_id,
                reviewer="client.owner@example.invalid",
                reviewer_kind="client",
                decision=decision,
                proposed_at=run.updated_at,
                decided_at=rig.clock.now_iso(),
                latency_seconds=60.0 * idx,
                reason=f"proposal {status}",
            )
        )

    # Invoices: total $83.00 across all seven categories.
    invoices = [
        ("inv-compute", "railway", CostCategory.EXECUTION, 12.00),
        ("inv-infra", "railway", CostCategory.INFRASTRUCTURE, 8.00),
        ("inv-bucket", "railway", CostCategory.STORAGE, 2.00),
        ("inv-egress", "railway", CostCategory.NETWORK, 1.00),
        ("inv-model", "railway", CostCategory.MODEL, 0.00),
        ("inv-consultant", "consultancy", CostCategory.CONSULTANT_REVIEW, 40.00),
        ("inv-client", "client", CostCategory.CLIENT_REVIEW, 20.00),
    ]
    for inv_id, provider, category, amount in invoices:
        await economics.record_invoice(
            InvoiceRecord(
                invoice_id=new_ops_id("invoice", inv_id),
                instance_id=rig.instance_id,
                provider=provider,
                category=category,
                period_start="2026-12-01T00:00:00Z",
                period_end="2026-12-31T00:00:00Z",
                amount_usd=amount,
                external_ref=f"po-{inv_id}",
            )
        )

    def _cost(
        cid: str,
        category: CostCategory,
        task: str,
        amount: float,
        *,
        run_id: str | None,
        invoice_id: str | None,
        source: CostSource = CostSource.OBSERVED,
        proposal_id: str | None = None,
        basis: str | None = None,
    ) -> CostRecord:
        return CostRecord(
            cost_id=new_ops_id("cost", cid),
            instance_id=rig.instance_id,
            category=category,
            task_type=task,
            run_id=run_id,
            proposal_id=proposal_id,
            repository="synthetic-org/ledger-service",
            profile="unit-python",
            autonomy_level="A1",
            quantity=amount,
            unit="usd",
            unit_price_usd=1.0,
            amount_usd=amount,
            source=source,
            allocation_basis=basis,
            invoice_id=new_ops_id("invoice", invoice_id) if invoice_id else None,
            occurred_at=rig.clock.now_iso(),
        )

    cost_rows = [
        _cost(
            "c-model-1",
            CostCategory.MODEL,
            "unit",
            0.0,
            run_id=run1.run_id,
            invoice_id="inv-model",
        ),
        _cost(
            "c-exec-1",
            CostCategory.EXECUTION,
            "unit",
            6.0,
            run_id=run1.run_id,
            invoice_id="inv-compute",
        ),
        _cost(
            "c-exec-2",
            CostCategory.EXECUTION,
            "unit",
            4.0,
            run_id=run2.run_id,
            invoice_id="inv-compute",
        ),
        _cost(
            "c-exec-3",
            CostCategory.EXECUTION,
            "browser_e2e",
            2.0,
            run_id=run3.run_id,
            invoice_id="inv-compute",
        ),
        _cost(
            "c-infra-1",
            CostCategory.INFRASTRUCTURE,
            "unit",
            5.0,
            run_id=None,
            invoice_id="inv-infra",
            source=CostSource.ALLOCATED,
            basis="50/50 control-plane CPU split",
        ),
        _cost(
            "c-infra-2",
            CostCategory.INFRASTRUCTURE,
            "browser_e2e",
            3.0,
            run_id=None,
            invoice_id="inv-infra",
            source=CostSource.ALLOCATED,
            basis="50/50 control-plane CPU split",
        ),
        _cost(
            "c-store-1",
            CostCategory.STORAGE,
            "unit",
            1.5,
            run_id=None,
            invoice_id="inv-bucket",
            source=CostSource.ALLOCATED,
            basis="artifact bytes share",
        ),
        _cost(
            "c-store-2",
            CostCategory.STORAGE,
            "browser_e2e",
            0.5,
            run_id=None,
            invoice_id="inv-bucket",
            source=CostSource.ALLOCATED,
            basis="artifact bytes share",
        ),
        _cost(
            "c-net-1",
            CostCategory.NETWORK,
            "unit",
            0.75,
            run_id=run1.run_id,
            invoice_id="inv-egress",
            source=CostSource.ALLOCATED,
            basis="egress GB share",
        ),
        _cost(
            "c-net-2",
            CostCategory.NETWORK,
            "browser_e2e",
            0.25,
            run_id=run3.run_id,
            invoice_id="inv-egress",
            source=CostSource.ALLOCATED,
            basis="egress GB share",
        ),
        _cost(
            "c-cons-1",
            CostCategory.CONSULTANT_REVIEW,
            "unit",
            20.0,
            run_id=run1.run_id,
            invoice_id="inv-consultant",
            proposal_id=prop1,
        ),
        _cost(
            "c-cons-2",
            CostCategory.CONSULTANT_REVIEW,
            "unit",
            10.0,
            run_id=run2.run_id,
            invoice_id="inv-consultant",
            proposal_id=prop2,
        ),
        _cost(
            "c-cons-3",
            CostCategory.CONSULTANT_REVIEW,
            "browser_e2e",
            10.0,
            run_id=run3.run_id,
            invoice_id="inv-consultant",
            proposal_id=prop3,
        ),
        _cost(
            "c-cli-1",
            CostCategory.CLIENT_REVIEW,
            "unit",
            10.0,
            run_id=run1.run_id,
            invoice_id="inv-client",
            proposal_id=prop1,
        ),
        _cost(
            "c-cli-2",
            CostCategory.CLIENT_REVIEW,
            "unit",
            5.0,
            run_id=run2.run_id,
            invoice_id="inv-client",
            proposal_id=prop2,
        ),
        _cost(
            "c-cli-3",
            CostCategory.CLIENT_REVIEW,
            "browser_e2e",
            5.0,
            run_id=run3.run_id,
            invoice_id="inv-client",
            proposal_id=prop3,
        ),
        _cost(
            "c-est-1",
            CostCategory.STORAGE,
            "unit",
            1.5,
            run_id=run4.run_id,
            invoice_id=None,
            source=CostSource.ESTIMATED,
            basis="in-flight broker staged volume estimate",
        ),
    ]
    for row in cost_rows:
        await economics.record_cost(row)

    # Outcome claims: observed, platform_contributed, estimated.
    await scorecards.record_claim(
        OutcomeClaim(
            claim_id="eeeeeeee-0001-4000-8000-000000000001",
            instance_id=rig.instance_id,
            label=AttributionLabel.OBSERVED,
            metric="accepted_proposals",
            statement="2 of 3 reviewed proposals were accepted in the pilot window.",
            absolute_numerator=2,
            absolute_denominator=3,
            baseline=_baseline("accepted_proposals"),
            cohort="pilot window 2026-12-01..2026-12-20",
            evidence_refs=[prop1, prop3],
            created_at=rig.clock.now_iso(),
        )
    )
    await scorecards.record_claim(
        OutcomeClaim(
            claim_id="eeeeeeee-0002-4000-8000-000000000002",
            instance_id=rig.instance_id,
            label=AttributionLabel.PLATFORM_CONTRIBUTED,
            metric="accepted_proposals",
            statement=(
                "Deterministic sharding and evidence bundles contributed to "
                "faster review turnaround alongside client process changes."
            ),
            absolute_numerator=2,
            absolute_denominator=3,
            baseline=_baseline("accepted_proposals"),
            cohort="pilot window 2026-12-01..2026-12-20",
            confounders=[
                "client added a dedicated QE reviewer in week 2",
                "pull request size decreased versus baseline",
            ],
            client_assumptions=[_assumption()],
            contribution_rationale=(
                "Correlated evidence reduced manual reproduction time; causal "
                "uplift is not claimed beyond the client-approved rationale."
            ),
            evidence_refs=[prop1, prop3],
            created_at=rig.clock.now_iso(),
        )
    )
    await scorecards.record_claim(
        OutcomeClaim(
            claim_id="eeeeeeee-0003-4000-8000-000000000003",
            instance_id=rig.instance_id,
            label=AttributionLabel.ESTIMATED,
            metric="accepted_proposals",
            statement="Estimated 8 accepted proposals per 30-day quarter run-rate.",
            absolute_numerator=2,
            absolute_denominator=3,
            baseline=_baseline("accepted_proposals"),
            cohort="pilot window 2026-12-01..2026-12-20",
            confounders=["short 20-day pilot window"],
            client_assumptions=[_assumption()],
            estimation_method="linear extrapolation of 2 acceptances per 7.5 days",
            evidence_refs=[prop1, prop3],
            created_at=rig.clock.now_iso(),
        )
    )

    # When: cost and scorecard reports are generated.
    cost_report = await economics.build_report(rig.instance_id)
    report = await scorecards.build_report(rig.instance_id)
    await scorecards.assert_reconciled(report)

    # Then: totals reconcile across categories, tasks, runs, and invoices.
    assert cost_report.reconciled is True
    assert cost_report.total_cost_usd == pytest.approx(84.50)
    assert cost_report.by_category["model"] == 0.0
    assert cost_report.model_route_labels == ["disabled:none:none"]
    assert cost_report.by_task_type["unit"] == pytest.approx(63.75)
    assert cost_report.by_task_type["browser_e2e"] == pytest.approx(20.75)
    assert all(inv.within_tolerance for inv in cost_report.invoice_reconciliations)
    assert all(
        abs(inv.residual_usd) <= 0.01 for inv in cost_report.invoice_reconciliations
    )
    assert report.reconciliation.matched is True
    assert report.health.total_runs == 4
    assert report.health.terminal_runs == 3
    assert report.health.accepted_proposals == 2
    assert report.health.reviewed_proposals == 3

    # Explicit formula denominators (FR-012-09).
    overall = report.overall
    assert overall.flake_rate.numerator == 1
    assert overall.flake_rate.denominator == 4
    assert overall.flake_rate.value == pytest.approx(0.25)
    assert overall.flake_rate.denominator_definition == FLAKE_DENOMINATOR_DEFINITION

    assert overall.acceptance_rate.numerator == 2
    assert overall.acceptance_rate.denominator == 3
    assert overall.acceptance_rate.value == pytest.approx(2 / 3)
    assert (
        overall.acceptance_rate.denominator_definition
        == ACCEPTANCE_DENOMINATOR_DEFINITION
    )

    assert overall.cost_per_accepted_proposal.numerator == pytest.approx(84.50)
    assert overall.cost_per_accepted_proposal.denominator == 2
    assert overall.cost_per_accepted_proposal.value == pytest.approx(42.25)
    assert (
        overall.cost_per_accepted_proposal.denominator_definition
        == COST_PER_ACCEPTED_DENOMINATOR_DEFINITION
    )

    # Segmentation by repository, task, profile, model, and autonomy.
    assert {s.segment.repository for s in report.by_repository} == {
        "synthetic-org/checkout-web",
        "synthetic-org/ledger-service",
    }
    assert {s.segment.task_type for s in report.by_task} == {"unit", "browser_e2e"}
    assert {s.segment.profile for s in report.by_profile} == {
        "unit-python@1.0.0",
        "browser-playwright@1.0.0",
    }
    assert [s.segment.model_route for s in report.by_model] == ["disabled:none:none"]
    assert [s.segment.autonomy_level for s in report.by_autonomy] == ["A1"]

    # Zero-denominator cohort -> explicit null / insufficient_data, never 0 or inf.
    ledger_seg = next(
        s
        for s in report.by_repository
        if s.segment.repository == "synthetic-org/ledger-service"
    )
    assert ledger_seg.accepted_proposals == 1
    empty_store_report = await ScorecardEngine(
        InMemoryOpsStore(), clock=rig.clock
    ).build_report(rig.instance_id)
    assert empty_store_report.overall.flake_rate.value is None
    assert empty_store_report.overall.flake_rate.status == "insufficient_data"
    assert empty_store_report.overall.acceptance_rate.value is None
    assert empty_store_report.overall.acceptance_rate.status == "insufficient_data"
    assert empty_store_report.overall.cost_per_accepted_proposal.value is None
    assert (
        empty_store_report.overall.cost_per_accepted_proposal.status
        == "insufficient_data"
    )
    assert ledger_seg.total_runs == 3

    # Outcome claims retain baselines, cohorts, confounders, counts, and assumptions.
    assert {c.label for c in report.claims} == {
        AttributionLabel.OBSERVED,
        AttributionLabel.PLATFORM_CONTRIBUTED,
        AttributionLabel.ESTIMATED,
    }
    for claim in report.claims:
        assert claim.baseline.metric == "accepted_proposals"
        assert claim.absolute_numerator == 2
        assert claim.absolute_denominator == 3
        assert claim.evidence_refs
    contributed = next(
        c for c in report.claims if c.label == AttributionLabel.PLATFORM_CONTRIBUTED
    )
    assert len(contributed.confounders) == 2
    assert contributed.client_assumptions[0].assumption_id == "CA-012-01"

    # Invalid claims and fabricated observed counts fail closed.
    with pytest.raises(ValidationError):
        OutcomeClaim(
            claim_id="eeeeeeee-0004-4000-8000-000000000004",
            instance_id=rig.instance_id,
            label=AttributionLabel.PLATFORM_CONTRIBUTED,
            metric="accepted_proposals",
            statement="Causal uplift without confounders or assumptions.",
            absolute_numerator=2,
            baseline=_baseline("accepted_proposals"),
            cohort="pilot",
            evidence_refs=[prop1],
            created_at=rig.clock.now_iso(),
        )
    with pytest.raises(ReconciliationError):
        await scorecards.record_claim(
            OutcomeClaim(
                claim_id="eeeeeeee-0005-4000-8000-000000000005",
                instance_id=rig.instance_id,
                label=AttributionLabel.OBSERVED,
                metric="accepted_proposals",
                statement="Fabricated count of 99 accepted proposals.",
                absolute_numerator=99,
                baseline=_baseline("accepted_proposals"),
                cohort="pilot",
                evidence_refs=[prop1],
                created_at=rig.clock.now_iso(),
            )
        )

    # INV-001: foreign run attribution and cross-instance reads are rejected.
    with pytest.raises(CrossInstanceOpsError):
        await economics.record_cost(
            _cost(
                "c-foreign",
                CostCategory.EXECUTION,
                "unit",
                1.0,
                run_id=run1.run_id,
                invoice_id="inv-compute",
            ).model_copy(update={"instance_id": FOREIGN_INSTANCE_ID})
        )
    foreign_report = await economics.build_report(FOREIGN_INSTANCE_ID)
    assert foreign_report.total_cost_usd == 0.0
    assert foreign_report.record_count == 0

    # NFR-012-02: tampered health or unreconciled invoice is detected.
    tampered = report.model_copy(
        update={"health": report.health.model_copy(update={"terminal_runs": 99})}
    )
    facts = scorecards._extract_facts(
        await rig.ops_store.load_projection(rig.instance_id),
        await rig.ops_store.list_cost_records(rig.instance_id),
        await rig.ops_store.list_review_decisions(rig.instance_id),
        await rig.ops_store.list_identity_links(rig.instance_id),
        await rig.ops_store.list_model_calls(rig.instance_id),
    )
    rec = scorecards.reconcile(tampered, facts, cost_report)
    assert rec.matched is False
    with pytest.raises(ReconciliationError):
        await scorecards.assert_reconciled(tampered)
