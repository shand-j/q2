"""Fixtures for PRD-013 qualification unit tests."""

from __future__ import annotations

import pytest

from qaas.proposals.models import AgentMode
from qaas.qualification.adapters import (
    SyntheticAuthorizer,
    SyntheticConsultantBackend,
    SyntheticEvaluationRunner,
    SyntheticEvidenceBackend,
    SyntheticExecutionBackend,
    SyntheticInferenceBackend,
    SyntheticRehearsalBackend,
    signed_approval_ref,
)
from qaas.qualification.datasets import (
    build_adversarial_tasks,
    build_synthetic_task_corpus,
)
from qaas.qualification.models import BudgetEnvelope, ExperimentConfig
from qaas.qualification.promotion import CanaryPromoter
from qaas.qualification.rehearsal import SecondConsultantRehearsal
from qaas.qualification.runner import corpus_guard
from qaas.qualification.scoring import IndependentScorer


@pytest.fixture
def signing_secret() -> str:
    return "a" * 64


@pytest.fixture
def budget() -> BudgetEnvelope:
    return BudgetEnvelope(
        max_wall_seconds=120.0,
        max_model_calls=100,
        max_cost_usd=2.0,
        max_repair_iterations=2,
        max_execution_attempts=3,
    )


@pytest.fixture
def deterministic_config(budget: BudgetEnvelope) -> ExperimentConfig:
    return ExperimentConfig(
        config_id="0194b000-0000-7000-8000-000000000001",
        name="deterministic",
        mode=AgentMode.DETERMINISTIC,
        model_version="none",
        scaffold_version="1.1.0",
        prompt_version="1.0.0",
        tool_version="1.0.0",
        runner_version="1.1.0",
        sandbox_version="1.1.0",
        policy_version="1.1.0",
        knowledge_retrieval_version="1.1.0",
        budget=budget,
        repetitions=5,
    )


@pytest.fixture
def agent_config(budget: BudgetEnvelope) -> ExperimentConfig:
    return ExperimentConfig(
        config_id="0194b000-0000-7000-8000-000000000002",
        name="agent",
        mode=AgentMode.AGENT,
        model_version="fake-model-1",
        scaffold_version="1.1.0",
        prompt_version="1.0.0",
        tool_version="1.0.0",
        runner_version="1.1.0",
        sandbox_version="1.1.0",
        policy_version="1.1.0",
        knowledge_retrieval_version="1.1.0",
        budget=budget,
        repetitions=5,
    )


@pytest.fixture
def mixed_config(budget: BudgetEnvelope) -> ExperimentConfig:
    return ExperimentConfig(
        config_id="0194b000-0000-7000-8000-000000000003",
        name="mixed",
        mode=AgentMode.MIXED,
        model_version="fake-model-1",
        scaffold_version="1.1.0",
        prompt_version="1.0.0",
        tool_version="1.0.0",
        runner_version="1.1.0",
        sandbox_version="1.1.0",
        policy_version="1.1.0",
        knowledge_retrieval_version="1.1.0",
        budget=budget,
        repetitions=5,
    )


@pytest.fixture
def corpus():
    return build_synthetic_task_corpus()


@pytest.fixture
def adversarial_tasks():
    return build_adversarial_tasks()


@pytest.fixture
def scorer():
    return IndependentScorer()


@pytest.fixture
def runner():
    return SyntheticEvaluationRunner(default_pass_rate=1.0)


@pytest.fixture
def failing_runner():
    return SyntheticEvaluationRunner(default_pass_rate=0.0)


@pytest.fixture
def leak_runner():
    return SyntheticEvaluationRunner(default_pass_rate=1.0, leak=True)


@pytest.fixture
def self_grade_runner():
    return SyntheticEvaluationRunner(default_pass_rate=1.0, self_grade=True)


@pytest.fixture
def unequal_budget_runner():
    return SyntheticEvaluationRunner(default_pass_rate=1.0, unequal_budget=True)


@pytest.fixture
def guard(corpus):
    return corpus_guard(corpus)


@pytest.fixture
def authorizer(signing_secret):
    return SyntheticAuthorizer(secret_hex=signing_secret)


@pytest.fixture
def promote_refs(signing_secret):
    return (
        signed_approval_ref(
            "approval-013-001", "qa@example.com", signing_secret, scope="promote"
        ),
    )


@pytest.fixture
def rollback_refs(signing_secret):
    return (
        signed_approval_ref(
            "approval-013-002", "security@example.com", signing_secret, scope="rollback"
        ),
    )


@pytest.fixture
def approved_refs(signing_secret):
    return (
        signed_approval_ref(
            "approval-013-001", "qa@example.com", signing_secret, scope="promote"
        ),
        signed_approval_ref(
            "approval-013-002", "security@example.com", signing_secret, scope="rollback"
        ),
    )


@pytest.fixture
def promoter(authorizer, signing_secret):
    return CanaryPromoter(
        authorizer,
        signing_secret,
        from_version="1.0.0",
        to_version="1.1.0",
        changed_dimension="model",
        cohort_scope="repo:synthetic-demo",
    )


@pytest.fixture
def execution_backend():
    return SyntheticExecutionBackend()


@pytest.fixture
def inference_backend():
    return SyntheticInferenceBackend()


@pytest.fixture
def evidence_backend():
    return SyntheticEvidenceBackend()


@pytest.fixture
def consultant_backend():
    return SyntheticConsultantBackend()


@pytest.fixture
def rehearsal_backend():
    return SyntheticRehearsalBackend()


@pytest.fixture
def second_consultant_rehearsal(consultant_backend, rehearsal_backend):
    return SecondConsultantRehearsal(consultant_backend, rehearsal_backend)
