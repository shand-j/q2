"""Shared fixtures for PRD-009 proposal agent tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from qaas.contracts.common import DataClassification
from qaas.inference import (
    BudgetCeilings,
    BudgetScope,
    InferenceAdapter,
    InMemoryBudgetStore,
    InMemoryTelemetrySink,
    ModelRoute,
    ProfileActivation,
    RateCard,
)
from qaas.inference.models import InferenceProfile
from qaas.inference.transports import FakeTransport
from qaas.proposals import (
    AuthoringProfile,
    FailureClassifier,
    InferenceAdapterPort,
    InMemoryEvidencePort,
    InMemoryExecutionPort,
    Language,
    ProposalAgentFactory,
    ScaffoldGenerator,
    Task,
    TaskContext,
    TaskKind,
    ToolKind,
)
from qaas.proposals.parsers import ConventionParser


@pytest.fixture
def authoring_profile() -> AuthoringProfile:
    return AuthoringProfile(
        profile_version="2026-12-20-v1",
        agent_authoring=False,
        allowed_languages=[Language.PYTHON, Language.JAVA],
        allowed_tool_kinds=[
            ToolKind.READ,
            ToolKind.WRITE_TEST,
            ToolKind.SHELL,
            ToolKind.DIFF,
            ToolKind.RUN_TEST,
        ],
        max_model_calls=8,
        max_repair_iterations=2,
        max_execution_attempts=3,
        max_candidates=3,
        max_diff_lines=200,
        max_actions=50,
        max_wall_seconds=600.0,
        repeated_signature_threshold=2,
        require_human_review=True,
        allowed_hosts=["app.synthetic.internal"],
    )


@pytest.fixture
def changed_code_task(tmp_path: Path) -> Task:
    source = tmp_path / "src" / "calc.py"
    source.parent.mkdir(parents=True, exist_ok=True)
    source.write_text(
        "def add(a, b):\n    return a + b\n",
        encoding="utf-8",
    )
    return Task(
        task_id="11111111-1111-4111-8111-111111111111",
        kind=TaskKind.CHANGED_CODE_TEST,
        source="event_envelope",
        summary="Add regression test for calc.add",
        description="Cover the changed add function with a unit test.",
        target_path=str(source),
        oracle_available=True,
        context_completeness=0.8,
        user_value=5,
        risk=2,
        isolation_cost=2,
        review_burden=2,
        context=TaskContext(
            source_revision="cd1141d" + "0" * 33,
            changed_files=[str(source)],
            test_commands=["pytest tests/test_calc.py"],
        ),
    )


@pytest.fixture
def exploratory_task() -> Task:
    return Task(
        task_id="22222222-2222-4222-8222-222222222222",
        kind=TaskKind.EXPLORATORY,
        source="objective",
        summary="Explore synthetic login flow",
        description="Bounded exploration of the synthetic login journey.",
        target_path="https://app.synthetic.internal/login",
        oracle_available=False,
        context_completeness=0.6,
        user_value=4,
        risk=2,
        isolation_cost=3,
        review_burden=3,
        forbidden_actions=["submit real credentials", "access production"],
    )


@pytest.fixture
def inference_adapter() -> InferenceAdapter:
    chat_route = ModelRoute(
        provider="openai",
        endpoint="https://api.openai.example.com/v1/chat/completions",
        model="gpt-4o-mini",
        credential_ref="secret://openai/chat-api-key",
        residency="us-east-1",
        allowed_data_classes=[
            DataClassification.SYNTHETIC,
            DataClassification.INTERNAL,
        ],
        timeout_seconds=5.0,
        max_retries=0,
        structured_output_enabled=True,
        rate_card=RateCard(
            input_token_cost_usd=5e-7,
            output_token_cost_usd=2e-6,
        ),
    )
    embedding_route = ModelRoute(
        provider="openai",
        endpoint="https://api.openai.example.com/v1/embeddings",
        model="text-embedding-3-small",
        credential_ref="secret://openai/embedding-api-key",
        residency="us-east-1",
        allowed_data_classes=[
            DataClassification.SYNTHETIC,
            DataClassification.INTERNAL,
        ],
        timeout_seconds=5.0,
        max_retries=0,
        embedding_dimensions=3,
        rate_card=RateCard(embedding_token_cost_usd=2e-7),
    )
    profile = InferenceProfile(
        profile_version="2026-12-20-v1",
        enabled=True,
        residency="us-east-1",
        chat_route=chat_route,
        embedding_route=embedding_route,
        fallback_policy="fail_closed",
        allowed_data_classes=[
            DataClassification.SYNTHETIC,
            DataClassification.INTERNAL,
        ],
        budgets={
            BudgetScope.TASK: BudgetCeilings(max_tokens=10000, max_cost_usd=1.0),
            BudgetScope.RUN: BudgetCeilings(max_tokens=50000, max_cost_usd=5.0),
            BudgetScope.INSTANCE_DAY: BudgetCeilings(
                max_tokens=500000, max_cost_usd=50.0
            ),
            BudgetScope.CAMPAIGN: BudgetCeilings(
                max_tokens=5000000, max_cost_usd=500.0
            ),
        },
    )
    return InferenceAdapter(
        instance_id="inst-009-test",
        activation=ProfileActivation(active=profile),
        transport=FakeTransport(
            content={"body": "def test_synthetic():\n    pass\n"},
        ),
        budget_store=InMemoryBudgetStore(),
        telemetry=InMemoryTelemetrySink(),
    )


@pytest.fixture
def agent_factory(
    inference_adapter: InferenceAdapter,
    tmp_path: Path,
) -> ProposalAgentFactory:
    execution_port = InMemoryExecutionPort(
        outcomes={
            "pytest tests/test_calc.py": {
                "exit_code": 0,
                "stdout": "1 passed",
                "stderr": "",
            }
        }
    )
    return ProposalAgentFactory(
        inference_port=InferenceAdapterPort(inference_adapter),
        execution_port=execution_port,
        evidence_port=InMemoryEvidencePort(),
    )


@pytest.fixture
def passing_execution_port() -> InMemoryExecutionPort:
    return InMemoryExecutionPort(
        outcomes={
            "pytest tests/test_calc.py": {
                "exit_code": 0,
                "stdout": "1 passed",
                "stderr": "",
            }
        }
    )


@pytest.fixture
def failing_execution_port() -> InMemoryExecutionPort:
    return InMemoryExecutionPort(
        outcomes={
            "pytest tests/test_calc.py": {
                "exit_code": 1,
                "stdout": "",
                "stderr": "AssertionError: expected 2, got 3",
            }
        }
    )


@pytest.fixture
def environment_outage_port() -> InMemoryExecutionPort:
    return InMemoryExecutionPort(
        outcomes={
            "pytest tests/test_calc.py": {
                "exit_code": 1,
                "stdout": "",
                "stderr": "Connection refused to test database",
            }
        }
    )


@pytest.fixture
def scaffold_generator(tmp_path: Path) -> ScaffoldGenerator:
    return ScaffoldGenerator(ConventionParser(tmp_path))


@pytest.fixture
def failure_classifier() -> FailureClassifier:
    return FailureClassifier()
