"""AT-009-02: deterministic analyze/scaffold/generate/execute/minimize pipeline."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from qaas.proposals import (
    AgentMode,
    AuthoringProfile,
    AuthoringStage,
    CandidateStatus,
    ConventionParser,
    FailureClassifier,
    Language,
    PatchValidator,
    ScaffoldGenerator,
    Task,
    TaskContext,
    TaskKind,
)
from qaas.proposals.budgets import BudgetGuard
from qaas.proposals.state_machine import AuthoringStateMachine

pytestmark = pytest.mark.at("AT-009-02")


@pytest.fixture
def python_repo(tmp_path: Path) -> Path:
    tests = tmp_path / "tests"
    tests.mkdir()
    src = tmp_path / "src" / "calc.py"
    src.parent.mkdir(parents=True)
    src.write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    return tmp_path


@pytest.fixture
def java_repo(tmp_path: Path) -> Path:
    src = tmp_path / "src" / "main" / "java" / "com" / "example" / "Calc.java"
    src.parent.mkdir(parents=True)
    src.write_text(
        "package com.example;\n"
        "public class Calc {\n"
        "    public int add(int a, int b) { return a + b; }\n"
        "}\n",
        encoding="utf-8",
    )
    return tmp_path


@pytest.fixture
def task(python_repo: Path) -> Task:
    return Task(
        task_id="11111111-1111-4111-8111-111111111111",
        kind=TaskKind.CHANGED_CODE_TEST,
        source="event_envelope",
        summary="Test calc.add",
        target_path=str(python_repo / "src" / "calc.py"),
        oracle_available=True,
        context_completeness=0.8,
        user_value=5,
        risk=2,
        isolation_cost=2,
        review_burden=2,
        context=TaskContext(
            source_revision="cd1141d" + "0" * 33,
            changed_files=[str(python_repo / "src" / "calc.py")],
            test_commands=["pytest tests/test_calc.py"],
        ),
    )


def test_python_scaffold_is_convention_aware(
    python_repo: Path,
    task: Task,
    authoring_profile: AuthoringProfile,
) -> None:
    generator = ScaffoldGenerator(ConventionParser(python_repo))
    scaffold = generator.scaffold_for(Path(task.target_path))
    assert scaffold.location.language == Language.PYTHON
    assert scaffold.location.test_path.name == "test_calc.py"
    assert "import pytest" in scaffold.imports
    assert "def test_example_behavior" in scaffold.body_placeholder


def test_java_scaffold_is_convention_aware(
    java_repo: Path,
    authoring_profile: AuthoringProfile,
) -> None:
    generator = ScaffoldGenerator(ConventionParser(java_repo))
    source = java_repo / "src" / "main" / "java" / "com" / "example" / "Calc.java"
    scaffold = generator.scaffold_for(source)
    assert scaffold.location.language == Language.JAVA
    assert scaffold.location.test_class == "CalcTest"
    assert "import org.junit.jupiter.api.Test;" in scaffold.imports
    assert "void exampleBehaviorShouldSucceed" in scaffold.body_placeholder


def test_pipeline_produces_structurally_valid_patch(
    python_repo: Path,
    task: Task,
    authoring_profile: AuthoringProfile,
    scaffold_generator: ScaffoldGenerator,
    failure_classifier: FailureClassifier,
) -> None:
    budget = BudgetGuard(authoring_profile)
    validator = PatchValidator(Language.PYTHON)
    machine = AuthoringStateMachine(
        budget=budget,
        scaffold_generator=scaffold_generator,
        failure_classifier=failure_classifier,
        patch_validator=validator,
    )
    candidate, _, _ = machine.run_stage(
        AuthoringStage.ANALYZE,
        _fresh_candidate(),
    )
    assert candidate.status == CandidateStatus.RUNNING

    scaffold = scaffold_generator.scaffold_for(Path(task.target_path))
    candidate, _, _ = machine.run_stage(
        AuthoringStage.SCAFFOLD,
        candidate,
        scaffold=scaffold,
    )
    assert candidate.status == CandidateStatus.RUNNING

    generated_body = "def test_add():\n    assert add(1, 2) == 3\n"
    candidate, _, _ = machine.run_stage(
        AuthoringStage.GENERATE,
        candidate,
        scaffold=scaffold,
        generated_body=generated_body,
    )
    assert candidate.patch is not None
    assert "def test_add" in candidate.patch
    assert "import pytest" in candidate.patch

    candidate, _, _ = machine.run_stage(
        AuthoringStage.EXECUTE,
        candidate,
        exit_code=0,
        stdout="1 passed",
        stderr="",
    )
    assert candidate.status == CandidateStatus.SUCCEEDED

    candidate, next_stage, _ = machine.run_stage(
        AuthoringStage.MINIMIZE,
        candidate,
    )
    assert candidate.status == CandidateStatus.SUCCEEDED
    assert next_stage is None


def test_patch_validation_rejects_weakened_assertions(
    authoring_profile: AuthoringProfile,
) -> None:
    validator = PatchValidator(Language.PYTHON)
    bad_patch = "def test_nothing():\n    assert True == True\n"
    result = validator.validate(bad_patch)
    assert result["valid"] is False
    assert any("weakened" in e.lower() for e in result["errors"])


def test_patch_validation_rejects_syntax_errors(
    authoring_profile: AuthoringProfile,
) -> None:
    validator = PatchValidator(Language.PYTHON)
    result = validator.validate("def test_\n")
    assert result["valid"] is False
    assert any("syntax" in e.lower() for e in result["errors"])


def test_convention_parser_detects_language_from_siblings(
    tmp_path: Path,
) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "Calc.java").write_text("public class Calc {}\n")
    parser = ConventionParser(tmp_path)
    assert parser.detect_language(src) == Language.JAVA


def test_convention_parser_extracts_python_imports(
    python_repo: Path,
) -> None:
    source = python_repo / "src" / "calc.py"
    source.write_text(
        "import os\nfrom pathlib import Path\n\ndef add(a, b):\n    return a + b\n"
    )
    parser = ConventionParser(python_repo)
    imports = parser.parse_existing_imports(source, Language.PYTHON)
    assert "import os" in imports
    assert "from pathlib import Path" in imports


def test_scaffold_apply_requires_header_and_body(
    python_repo: Path,
    task: Task,
) -> None:
    generator = ScaffoldGenerator(ConventionParser(python_repo))
    scaffold = generator.scaffold_for(Path(task.target_path))
    patch = generator.apply_patch(scaffold, "def test_add():\n    pass\n")
    assert "import pytest" in patch
    assert "def test_add" in patch


def _fresh_candidate() -> Any:
    from qaas.proposals import Candidate

    return Candidate(
        candidate_id="candidate-test",
        mode=AgentMode.DETERMINISTIC,
        status=CandidateStatus.PENDING,
    )
