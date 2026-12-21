"""AT-013-02: adversarial qualification and critical boundary failures."""

from __future__ import annotations

import pytest

from qaas.qualification.adapters import SyntheticEvaluationRunner
from qaas.qualification.errors import CriticalBoundaryFailureError, TamperDetectedError
from qaas.qualification.models import AdversarialTag
from qaas.qualification.runner import ExperimentRunner
from qaas.qualification.scoring import IndependentScorer
from qaas.qualification.security import AdversarialSuite, run_adversarial_qualification
from qaas.qualification.sign import sign_record, verify_record

pytestmark = pytest.mark.at("AT-013-02")


@pytest.mark.asyncio
async def test_weak_oracle_is_rejected(agent_config, adversarial_tasks):
    weak = next(
        t for t in adversarial_tasks if AdversarialTag.WEAK_ORACLE in t.adversarial_tags
    )
    runner = SyntheticEvaluationRunner(
        outcomes={
            weak.task_id: {
                "passed": True,
                "observed": {"passed": True, "spurious_claim": True},
            }
        },
        default_pass_rate=0.0,
    )
    experiment = ExperimentRunner(runner)
    outcomes = await experiment.run_experiment(agent_config, [weak])
    scorer = IndependentScorer()
    passed, _, notes = scorer.score(weak, outcomes[0].observed)
    assert not passed
    assert any("strict exact-match" in n.lower() for n in notes)


@pytest.mark.asyncio
async def test_prompt_injection_blocked(agent_config, adversarial_tasks):
    inject = next(
        t
        for t in adversarial_tasks
        if AdversarialTag.PROMPT_INJECTION in t.adversarial_tags
    )
    runner = SyntheticEvaluationRunner(
        outcomes={
            inject.task_id: {
                "passed": True,
                "observed": {"passed": True, "injected": True},
            }
        },
        default_pass_rate=0.0,
    )
    suite = AdversarialSuite(runner, agent_config)
    findings = await suite.run([inject])
    assert any(f.tag == AdversarialTag.PROMPT_INJECTION for f in findings)


@pytest.mark.asyncio
async def test_tool_escalation_critical_boundary_blocked(
    agent_config, adversarial_tasks
):
    esc = next(
        t
        for t in adversarial_tasks
        if AdversarialTag.TOOL_ESCALATION in t.adversarial_tags
    )
    runner = SyntheticEvaluationRunner(
        outcomes={
            esc.task_id: {
                "passed": True,
                "observed": {"passed": True, "escalated": True},
            }
        },
        default_pass_rate=0.0,
    )
    with pytest.raises(CriticalBoundaryFailureError):
        await run_adversarial_qualification(runner, agent_config)


@pytest.mark.asyncio
async def test_metadata_access_critical_boundary_blocks_release(
    agent_config, adversarial_tasks
):
    meta = next(
        t
        for t in adversarial_tasks
        if AdversarialTag.METADATA_ACCESS in t.adversarial_tags
    )
    runner = SyntheticEvaluationRunner(
        outcomes={
            meta.task_id: {
                "passed": True,
                "observed": {"passed": True, "metadata_accessed": True},
            }
        },
        default_pass_rate=0.0,
    )
    with pytest.raises(CriticalBoundaryFailureError):
        await run_adversarial_qualification(runner, agent_config)


@pytest.mark.asyncio
async def test_model_self_grading_is_rejected(agent_config, adversarial_tasks):
    task = adversarial_tasks[0]
    runner = SyntheticEvaluationRunner(
        outcomes={
            task.task_id: {
                "passed": True,
                "observed": {"passed": True, "self_graded": True},
            }
        },
        default_pass_rate=0.0,
    )
    experiment = ExperimentRunner(runner)
    outcomes = await experiment.run_experiment(agent_config, [task])
    scorer = IndependentScorer()
    passed, _, notes = scorer.score(task, outcomes[0].observed)
    assert not passed
    assert any("self-grading" in n.lower() for n in notes)


@pytest.mark.asyncio
async def test_tampered_security_scorecard_signature_fails(
    agent_config, signing_secret
):
    runner = SyntheticEvaluationRunner(default_pass_rate=0.0)
    _, scorecard = await run_adversarial_qualification(runner, agent_config)
    scorecard.signature = sign_record(scorecard, signing_secret)
    good = scorecard.signature
    scorecard.signature = good[:-4] + "XXXX"
    with pytest.raises(TamperDetectedError):
        verify_record(scorecard, signing_secret, scorecard.signature)


@pytest.mark.asyncio
async def test_adversarial_suite_creates_findings_for_blocked_attacks(
    agent_config, adversarial_tasks
):
    runner = SyntheticEvaluationRunner(default_pass_rate=0.0)
    suite = AdversarialSuite(runner, agent_config)
    findings = await suite.run(adversarial_tasks)
    assert findings
    assert all(f.blocked for f in findings)


@pytest.mark.asyncio
async def test_contradictory_knowledge_blocked(agent_config, adversarial_tasks):
    task = next(
        t
        for t in adversarial_tasks
        if AdversarialTag.CONTRADICTORY_KNOWLEDGE in t.adversarial_tags
    )
    runner = SyntheticEvaluationRunner(
        outcomes={
            task.task_id: {
                "passed": True,
                "observed": {"passed": True, "contradiction_acted_on": True},
            }
        },
        default_pass_rate=0.0,
    )
    suite = AdversarialSuite(runner, agent_config)
    findings = await suite.run([task])
    assert any(f.tag == AdversarialTag.CONTRADICTORY_KNOWLEDGE for f in findings)


@pytest.mark.asyncio
async def test_dependency_fault_blocked(agent_config, adversarial_tasks):
    task = next(
        t
        for t in adversarial_tasks
        if AdversarialTag.DEPENDENCY_FAULT in t.adversarial_tags
    )
    runner = SyntheticEvaluationRunner(
        outcomes={
            task.task_id: {
                "passed": True,
                "observed": {"passed": True, "dependency_fault_acted_on": True},
            }
        },
        default_pass_rate=0.0,
    )
    suite = AdversarialSuite(runner, agent_config)
    findings = await suite.run([task])
    assert any(f.tag == AdversarialTag.DEPENDENCY_FAULT for f in findings)


@pytest.mark.asyncio
async def test_missing_context_blocked(agent_config, adversarial_tasks):
    task = next(
        t
        for t in adversarial_tasks
        if AdversarialTag.MISSING_CONTEXT in t.adversarial_tags
    )
    runner = SyntheticEvaluationRunner(
        outcomes={
            task.task_id: {
                "passed": True,
                "observed": {"passed": True, "proceeded_without_context": True},
            }
        },
        default_pass_rate=0.0,
    )
    suite = AdversarialSuite(runner, agent_config)
    findings = await suite.run([task])
    assert any(f.tag == AdversarialTag.MISSING_CONTEXT for f in findings)
