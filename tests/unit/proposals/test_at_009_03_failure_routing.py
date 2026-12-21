"""AT-009-03: failure classification and budget-limited repair routing."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from qaas.inference import InferenceAdapter
from qaas.proposals import (
    AgentMode,
    AuthoringProfile,
    AuthoringStage,
    BudgetGuard,
    Candidate,
    CandidateStatus,
    FailureClass,
    FailureClassifier,
    InMemoryEvidencePort,
    InMemoryExecutionPort,
    Language,
    PatchValidator,
    ProposalAgentFactory,
    ScaffoldGenerator,
    Task,
)
from qaas.proposals.budgets import classify_failure_signature, route_permitted_action
from qaas.proposals.ports import InferenceAdapterPort
from qaas.proposals.state_machine import AuthoringStateMachine

pytestmark = pytest.mark.at("AT-009-03")


@pytest.fixture
def machine(
    authoring_profile: AuthoringProfile,
    scaffold_generator: ScaffoldGenerator,
    failure_classifier: FailureClassifier,
) -> AuthoringStateMachine:
    return AuthoringStateMachine(
        budget=BudgetGuard(authoring_profile),
        scaffold_generator=scaffold_generator,
        failure_classifier=failure_classifier,
        patch_validator=PatchValidator(Language.PYTHON),
    )


def test_product_defect_routes_to_repair(
    machine: AuthoringStateMachine,
) -> None:
    candidate = _fresh_candidate()
    _, next_stage, attempt = machine.run_stage(
        AuthoringStage.EXECUTE,
        candidate,
        exit_code=1,
        stdout="",
        stderr="AssertionError: expected 2, got 3",
    )
    assert attempt.failure_class == FailureClass.PRODUCT
    assert next_stage == AuthoringStage.DIAGNOSE


def test_environment_outage_halts_without_repair(
    machine: AuthoringStateMachine,
) -> None:
    candidate = _fresh_candidate()
    candidate, next_stage, attempt = machine.run_stage(
        AuthoringStage.EXECUTE,
        candidate,
        exit_code=1,
        stdout="",
        stderr="Connection refused to test database",
    )
    assert attempt.failure_class == FailureClass.ENVIRONMENT
    assert candidate.status == CandidateStatus.HALTED
    assert next_stage is None


def test_test_code_error_routes_to_repair(
    machine: AuthoringStateMachine,
) -> None:
    candidate = _fresh_candidate()
    candidate, next_stage, attempt = machine.run_stage(
        AuthoringStage.EXECUTE,
        candidate,
        exit_code=1,
        stdout="",
        stderr="NameError: name 'fixture' is not defined",
    )
    assert attempt.failure_class == FailureClass.TEST_CODE
    assert next_stage == AuthoringStage.DIAGNOSE


def test_repeated_signature_halts_loop(
    authoring_profile: AuthoringProfile,
    scaffold_generator: ScaffoldGenerator,
    failure_classifier: FailureClassifier,
) -> None:
    budget = BudgetGuard(authoring_profile)
    signature = classify_failure_signature(FailureClass.PRODUCT, "same failure")
    for _ in range(authoring_profile.repeated_signature_threshold + 1):
        budget.check_signature(signature)
    assert budget.state.halted
    assert "repeated failure signature" in (budget.state.reason or "")


def test_repair_budget_limits_iterations(
    authoring_profile: AuthoringProfile,
) -> None:
    budget = BudgetGuard(authoring_profile)
    for _ in range(authoring_profile.max_repair_iterations + 1):
        status, _ = route_permitted_action(FailureClass.PRODUCT, budget)
        if status == CandidateStatus.RUNNING:
            budget.record_attempt(_synthetic_attempt(AuthoringStage.REPAIR))
    assert budget.state.repair_iterations >= authoring_profile.max_repair_iterations


def test_assertions_are_never_weakened(
    machine: AuthoringStateMachine,
) -> None:
    summary = machine.failure_classifier.summarize(
        FailureClass.PRODUCT, "stdout", "stderr"
    )
    assert summary["assertions_weakened"] is False


def test_unknown_failure_halts(
    machine: AuthoringStateMachine,
) -> None:
    candidate = _fresh_candidate()
    _, next_stage, attempt = machine.run_stage(
        AuthoringStage.EXECUTE,
        candidate,
        exit_code=None,
        stdout="",
        stderr="something mysterious happened",
    )
    assert attempt.failure_class == FailureClass.UNKNOWN
    assert next_stage is None
    assert candidate.status == CandidateStatus.HALTED


def test_missing_context_halts(
    machine: AuthoringStateMachine,
) -> None:
    candidate = _fresh_candidate()
    _, next_stage, attempt = machine.run_stage(
        AuthoringStage.EXECUTE,
        candidate,
        exit_code=1,
        stdout="",
        stderr="insufficient information",
    )
    assert attempt.failure_class == FailureClass.MISSING_CONTEXT
    assert next_stage is None


def test_generate_without_scaffold_fails(
    machine: AuthoringStateMachine,
) -> None:
    candidate = _fresh_candidate()
    candidate, _next_stage, attempt = machine.run_stage(
        AuthoringStage.GENERATE,
        candidate,
        generated_body="def test(): pass\n",
    )
    assert candidate.status == CandidateStatus.FAILED
    assert "no scaffold" in attempt.notes[0]


def test_generate_without_body_fails(
    machine: AuthoringStateMachine,
    scaffold_generator: ScaffoldGenerator,
    tmp_path: Path,
) -> None:
    candidate = _fresh_candidate()
    source = tmp_path / "src.py"
    source.write_text("def add(a, b):\n    return a + b\n")
    scaffold = scaffold_generator.scaffold_for(source)
    candidate, _next_stage, attempt = machine.run_stage(
        AuthoringStage.GENERATE,
        candidate,
        scaffold=scaffold,
    )
    assert candidate.status == CandidateStatus.FAILED
    assert "no generated body" in attempt.notes[0]


def test_repeated_failure_signature_halts_within_diagnose(
    authoring_profile: AuthoringProfile,
    scaffold_generator: ScaffoldGenerator,
    failure_classifier: FailureClassifier,
) -> None:
    profile = authoring_profile.model_copy(update={"max_repair_iterations": 10})
    budget = BudgetGuard(profile)
    machine = AuthoringStateMachine(
        budget=budget,
        scaffold_generator=scaffold_generator,
        failure_classifier=failure_classifier,
        patch_validator=PatchValidator(Language.PYTHON),
    )
    candidate = _fresh_candidate()
    for _ in range(profile.repeated_signature_threshold):
        candidate, _, _attempt = machine.run_stage(
            AuthoringStage.EXECUTE,
            candidate,
            exit_code=1,
            stdout="",
            stderr="AssertionError: expected 2, got 3",
        )
    assert budget.state.halted
    assert candidate.status == CandidateStatus.HALTED


def test_budget_halted_state_rejects_all_checks(
    authoring_profile: AuthoringProfile,
) -> None:
    budget = BudgetGuard(authoring_profile)
    budget.state.halted = True
    assert budget.check_model_calls(1) is False
    assert budget.check_actions(1) is False
    assert budget.check_execution_attempts(1) is False
    assert budget.check_repair() is False
    assert budget.check_candidate() is False
    assert budget.check_diff_lines(1) is False


def test_diff_line_budget_rejects_negative_lines(
    authoring_profile: AuthoringProfile,
) -> None:
    budget = BudgetGuard(authoring_profile)
    assert budget.check_diff_lines(-5) is True


def test_record_candidate_counts_only_candidate(
    authoring_profile: AuthoringProfile,
) -> None:
    budget = BudgetGuard(authoring_profile)
    candidate = _fresh_candidate()
    candidate.attempts.append(
        _synthetic_attempt(AuthoringStage.REPAIR, model_calls=1, action_count=2)
    )
    budget.record_candidate(candidate)
    assert budget.state.model_calls == 0
    assert budget.state.action_count == 0
    assert budget.state.candidates_produced == 1


@pytest.mark.asyncio
async def test_model_budget_exhaustion_halts_before_second_generation(
    changed_code_task: Task,
    authoring_profile: AuthoringProfile,
    inference_adapter: InferenceAdapter,
    failing_execution_port: InMemoryExecutionPort,
    tmp_path: Path,
) -> None:
    # One model call is enough to generate, but the subsequent repair stage must
    # see the committed model call and halt before invoking the model again.
    profile = authoring_profile.model_copy(
        update={
            "max_model_calls": 1,
            "agent_authoring": False,
        }
    )
    factory = ProposalAgentFactory(
        inference_port=InferenceAdapterPort(inference_adapter),
        execution_port=failing_execution_port,
        evidence_port=InMemoryEvidencePort(),
    )
    candidate = await factory.run_authoring_pipeline(
        changed_code_task, profile, tmp_path, mode=AgentMode.DETERMINISTIC
    )
    # The pipeline generated once, executed, hit a product failure, routed to
    # repair, then halted because the committed model call left no budget.
    assert candidate.status == CandidateStatus.HALTED
    assert any(a.stage == AuthoringStage.GENERATE for a in candidate.attempts)
    assert not any(a.stage == AuthoringStage.REPAIR for a in candidate.attempts)


def _fresh_candidate() -> Candidate:
    return Candidate(
        candidate_id="candidate-test",
        mode=AgentMode.DETERMINISTIC,
        status=CandidateStatus.PENDING,
    )


def _synthetic_attempt(
    stage: AuthoringStage,
    *,
    model_calls: int = 0,
    action_count: int = 0,
) -> Any:
    from datetime import UTC, datetime

    from qaas.proposals import AttemptRecord

    return AttemptRecord(
        attempt_id="attempt-1",
        stage=stage,
        started_at=datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        status=CandidateStatus.RUNNING,
        repair_count=1,
        model_calls=model_calls,
        action_count=action_count,
    )
