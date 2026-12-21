"""AT-013-06: canary evaluation, promotion, and rollback."""

from __future__ import annotations

import pytest

from qaas.evidence.specs import new_id
from qaas.qualification.adapters import signed_approval_ref
from qaas.qualification.errors import (
    InconclusiveError,
    TamperDetectedError,
    ThresholdNotMetError,
    UnauthorizedApprovalError,
)
from qaas.qualification.models import ApprovalRef, Gate, SourceDigests
from qaas.qualification.promotion import BlueprintPromotion
from qaas.qualification.release_manifest import ReleaseCandidateManifestBuilder
from qaas.qualification.reporting import QualificationReporter
from qaas.qualification.runner import ExperimentRunner
from qaas.qualification.scoring import compare_scorecards, compute_scorecard
from qaas.qualification.sign import verify_record

pytestmark = pytest.mark.at("AT-013-06")


@pytest.mark.asyncio
async def test_canary_promotion_signed_and_verified(
    promoter,
    deterministic_config,
    agent_config,
    corpus,
    guard,
    promote_refs,
    signing_secret,
):
    from qaas.qualification.adapters import SyntheticEvaluationRunner

    baseline_runner = SyntheticEvaluationRunner(default_pass_rate=0.0, seed=1)
    candidate_runner = SyntheticEvaluationRunner(default_pass_rate=1.0, seed=2)
    baseline_experiment = ExperimentRunner(baseline_runner)
    candidate_experiment = ExperimentRunner(candidate_runner)
    all_tasks = list(corpus.development.tasks) + list(corpus.regression.tasks)
    baseline_outcomes = await baseline_experiment.run_experiment(
        deterministic_config, all_tasks, guard=guard
    )
    candidate_outcomes = await candidate_experiment.run_experiment(
        agent_config, all_tasks, guard=guard
    )
    baseline_scorecard = compute_scorecard(deterministic_config, baseline_outcomes)
    candidate_scorecard = compute_scorecard(agent_config, candidate_outcomes)
    comparison = compare_scorecards(baseline_scorecard, candidate_scorecard)
    assert comparison.recommendation == "accept_candidate"
    promotion = await promoter.canary_evaluate(
        candidate_scorecard, baseline_scorecard, comparison, promote_refs
    )
    assert promotion.signature is not None
    verify_record(promotion, signing_secret, promotion.signature)


@pytest.mark.asyncio
async def test_unsigned_approval_rejected(
    promoter, deterministic_config, agent_config, corpus, guard
):
    from qaas.qualification.adapters import SyntheticEvaluationRunner

    baseline_runner = SyntheticEvaluationRunner(default_pass_rate=0.0, seed=1)
    candidate_runner = SyntheticEvaluationRunner(default_pass_rate=1.0, seed=2)
    baseline_experiment = ExperimentRunner(baseline_runner)
    candidate_experiment = ExperimentRunner(candidate_runner)
    all_tasks = list(corpus.development.tasks) + list(corpus.regression.tasks)
    baseline_outcomes = await baseline_experiment.run_experiment(
        deterministic_config, all_tasks, guard=guard
    )
    candidate_outcomes = await candidate_experiment.run_experiment(
        agent_config, all_tasks, guard=guard
    )
    baseline_scorecard = compute_scorecard(deterministic_config, baseline_outcomes)
    candidate_scorecard = compute_scorecard(agent_config, candidate_outcomes)
    comparison = compare_scorecards(baseline_scorecard, candidate_scorecard)
    unsigned = ApprovalRef(
        approval_id="approval-013-999",
        approved_by="attacker@example.com",
        approved_at="2026-12-21T00:00:00Z",
        scope="promote",
        signature="a" * 64,
    )
    with pytest.raises(UnauthorizedApprovalError):
        await promoter.canary_evaluate(
            candidate_scorecard,
            baseline_scorecard,
            comparison,
            (unsigned,),
        )


@pytest.mark.asyncio
async def test_regression_triggers_rollback_and_preserves_determinism(
    promoter,
    deterministic_config,
    agent_config,
    corpus,
    guard,
    promote_refs,
    rollback_refs,
    signing_secret,
):
    from qaas.qualification.adapters import SyntheticEvaluationRunner

    baseline_runner = SyntheticEvaluationRunner(default_pass_rate=1.0, seed=1)
    candidate_runner = SyntheticEvaluationRunner(default_pass_rate=1.0, seed=2)
    baseline_experiment = ExperimentRunner(baseline_runner)
    candidate_experiment = ExperimentRunner(candidate_runner)
    all_tasks = list(corpus.development.tasks) + list(corpus.regression.tasks)
    baseline_outcomes = await baseline_experiment.run_experiment(
        deterministic_config, all_tasks, guard=guard
    )
    candidate_outcomes = await candidate_experiment.run_experiment(
        agent_config, all_tasks, guard=guard
    )
    baseline_scorecard = compute_scorecard(deterministic_config, baseline_outcomes)
    candidate_scorecard = compute_scorecard(agent_config, candidate_outcomes)
    candidate_scorecard.regression_delta = -0.15
    comparison = compare_scorecards(baseline_scorecard, candidate_scorecard)
    with pytest.raises(ThresholdNotMetError, match="regression"):
        await promoter.canary_evaluate(
            candidate_scorecard, baseline_scorecard, comparison, promote_refs
        )
    blueprint = BlueprintPromotion(promoter)
    rollback = await blueprint.rollback(
        "canary regression detected", rollback_refs, candidate_scorecard.config_id
    )
    assert rollback.deterministic_preserved
    assert rollback.to_version == promoter.from_version
    verify_record(rollback, signing_secret, rollback.signature)


@pytest.mark.asyncio
async def test_manifest_blocks_ga_without_live_evidence(
    deterministic_config, corpus, guard, signing_secret
):
    from qaas.qualification.adapters import SyntheticEvaluationRunner

    runner = SyntheticEvaluationRunner(default_pass_rate=1.0)
    experiment = ExperimentRunner(runner)
    await experiment.run_experiment(
        deterministic_config, list(corpus.development.tasks), guard=guard
    )
    source_digests = SourceDigests(
        prd_yaml_sha256="sha256:" + "0" * 64,
        prd_json_sha256="sha256:" + "0" * 64,
        contracts_schemas_sha256={},
        evaluation_set_sha256="sha256:" + "0" * 64,
        blueprint_sha256="sha256:" + "0" * 64,
        runner_image="synthetic://runner@sha256:" + "0" * 64,
        sandbox_image="synthetic://sandbox@sha256:" + "0" * 64,
        model_profile_digest="sha256:" + "0" * 64,
        policy_digest="sha256:" + "0" * 64,
    )
    builder = ReleaseCandidateManifestBuilder(
        release_name="RC-013-001",
        blueprint_version="1.1.0",
        previous_version="1.0.0",
        source_digests=source_digests,
        evaluation_set_version="1.1.0",
        rollback_target="1.0.0",
    )
    approval = signed_approval_ref(
        "approval-013-001", "qa@example.com", signing_secret, scope="ga"
    )
    with pytest.raises(InconclusiveError, match="live evidence"):
        builder.build(
            gates=[Gate(gate_id="at-013-01", kind="at", status="passed")],
            scorecard_refs=["scorecard://rc-013-001"],
            approval_refs=[approval],
        )


@pytest.mark.asyncio
async def test_tampered_promotion_record_detected(
    promoter,
    deterministic_config,
    agent_config,
    corpus,
    guard,
    promote_refs,
    signing_secret,
):
    from qaas.qualification.adapters import SyntheticEvaluationRunner

    baseline_runner = SyntheticEvaluationRunner(default_pass_rate=0.0, seed=1)
    candidate_runner = SyntheticEvaluationRunner(default_pass_rate=1.0, seed=2)
    baseline_experiment = ExperimentRunner(baseline_runner)
    candidate_experiment = ExperimentRunner(candidate_runner)
    all_tasks = list(corpus.development.tasks) + list(corpus.regression.tasks)
    baseline_outcomes = await baseline_experiment.run_experiment(
        deterministic_config, all_tasks, guard=guard
    )
    candidate_outcomes = await candidate_experiment.run_experiment(
        agent_config, all_tasks, guard=guard
    )
    baseline_scorecard = compute_scorecard(deterministic_config, baseline_outcomes)
    candidate_scorecard = compute_scorecard(agent_config, candidate_outcomes)
    comparison = compare_scorecards(baseline_scorecard, candidate_scorecard)
    promotion = await promoter.canary_evaluate(
        candidate_scorecard, baseline_scorecard, comparison, promote_refs
    )
    promotion.to_version = "9.9.9"
    with pytest.raises(TamperDetectedError):
        verify_record(promotion, signing_secret, promotion.signature)


def test_cost_reliability_security_regression_reports(
    deterministic_config, agent_config
):
    reporter = QualificationReporter()
    from qaas.qualification.models import Score, Scorecard

    baseline = Scorecard(
        scorecard_id=new_id(),
        config_id=deterministic_config.config_id,
        config_snapshot=deterministic_config,
        outcomes=(),
        scores=(
            Score(metric="pass_rate", value=0.8, lower_ci=0.6, upper_ci=0.9, n=10),
        ),
        total_cost_usd=0.1,
        reliability=0.9,
        regression_delta=-0.02,
        sufficient_evidence=True,
        qualified=True,
        qualified_reason="qualified",
    )
    candidate = Scorecard(
        scorecard_id=new_id(),
        config_id=agent_config.config_id,
        config_snapshot=agent_config,
        outcomes=(),
        scores=(
            Score(metric="pass_rate", value=0.85, lower_ci=0.65, upper_ci=0.95, n=10),
        ),
        total_cost_usd=0.5,
        reliability=0.85,
        regression_delta=0.0,
        sufficient_evidence=True,
        qualified=True,
        qualified_reason="qualified",
    )
    base_cost = reporter.cost_breakdown(baseline)
    cand_cost = reporter.cost_breakdown(candidate)
    cost_cmp = reporter.compare_costs(base_cost, cand_cost)
    assert cost_cmp["cheaper"] == "baseline"
    rel_cmp = reporter.compare_reliability(baseline, candidate)
    assert "delta" in rel_cmp
    sec_cmp = reporter.security_summary(baseline, candidate)
    assert not sec_cmp["blocked_candidate"]
    reg_cmp = reporter.regression_summary(baseline, candidate)
    assert reg_cmp["within_tolerance"]
