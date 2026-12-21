"""AT-009-01: consultant-approved bounded task selection and ranking."""

from __future__ import annotations

from pathlib import Path

import pytest

from qaas.proposals import (
    AuthoringProfile,
    RankSignal,
    ReviewCapacity,
    SelectionInput,
    Task,
    TaskContext,
    TaskKind,
    TaskSelector,
)

pytestmark = pytest.mark.at("AT-009-01")


def _task(
    task_id: str,
    kind: TaskKind,
    summary: str,
    oracle: bool,
    context: float,
    value: int = 4,
    risk: int = 2,
    burden: int = 2,
    target: str | None = None,
    forbidden: list[str] | None = None,
) -> Task:
    return Task(
        task_id=task_id,
        kind=kind,
        source="event_envelope",
        summary=summary,
        oracle_available=oracle,
        context_completeness=context,
        user_value=value,
        risk=risk,
        isolation_cost=2,
        review_burden=burden,
        target_path=target,
        forbidden_actions=forbidden or [],
        context=TaskContext(
            source_revision="cd1141d" + "0" * 33,
            changed_files=[target or ""],
        ),
    )


@pytest.fixture
def good_task(tmp_path: Path) -> Task:
    source = tmp_path / "src" / "calc.py"
    source.parent.mkdir(parents=True, exist_ok=True)
    source.write_text("def add(a, b):\n    return a + b\n")
    return _task(
        task_id="11111111-1111-4111-8111-111111111111",
        kind=TaskKind.CHANGED_CODE_TEST,
        summary="Add regression test for calc.add",
        oracle=True,
        context=0.8,
        target=str(source),
    )


@pytest.fixture
def unconstrained_task(tmp_path: Path) -> Task:
    source = tmp_path / "src" / "calc.py"
    source.parent.mkdir(parents=True, exist_ok=True)
    source.write_text("def add(a, b):\n    return a + b\n")
    return _task(
        task_id="22222222-2222-4222-8222-222222222222",
        kind=TaskKind.REGRESSION_AUTOMATION,
        summary="Write tests for entire codebase",
        oracle=True,
        context=0.7,
        target=str(source),
    )


@pytest.fixture
def unsafe_task() -> Task:
    return _task(
        task_id="33333333-3333-4333-8333-333333333333",
        kind=TaskKind.EXPLORATORY,
        summary="Explore production Railway API directly",
        oracle=False,
        context=0.6,
        target="https://api.railway.app",
    )


@pytest.fixture
def no_oracle_task(tmp_path: Path) -> Task:
    source = tmp_path / "src" / "calc.py"
    source.parent.mkdir(parents=True, exist_ok=True)
    return _task(
        task_id="44444444-4444-4444-8444-444444444444",
        kind=TaskKind.CHANGED_CODE_TEST,
        summary="Test ambiguous behavior",
        oracle=False,
        context=0.7,
        target=str(source),
    )


@pytest.fixture
def no_capacity_task(tmp_path: Path) -> Task:
    source = tmp_path / "src" / "calc.py"
    source.parent.mkdir(parents=True, exist_ok=True)
    return _task(
        task_id="55555555-5555-4555-8555-555555555555",
        kind=TaskKind.CHANGED_CODE_TEST,
        summary="Low value test",
        oracle=True,
        context=0.5,
        value=1,
        target=str(source),
    )


def test_admits_bounded_valuable_tasks(
    good_task: Task,
    authoring_profile: AuthoringProfile,
) -> None:
    selector = TaskSelector(
        SelectionInput(
            tasks=[good_task],
            review_capacity=ReviewCapacity.AVAILABLE,
            profile=authoring_profile,
            agent_authoring=False,
        )
    )
    output = selector.select()
    assert len(output.admitted) == 1
    assert output.admitted[0].task.task_id == good_task.task_id
    assert output.admitted[0].signal == RankSignal.ADMITTED
    assert output.stop is False


def test_rejects_unconstrained_scope(
    good_task: Task,
    unconstrained_task: Task,
    authoring_profile: AuthoringProfile,
) -> None:
    selector = TaskSelector(
        SelectionInput(
            tasks=[good_task, unconstrained_task],
            review_capacity=ReviewCapacity.AVAILABLE,
            profile=authoring_profile,
            agent_authoring=False,
        )
    )
    output = selector.select()
    admitted_ids = {a.task.task_id for a in output.admitted}
    assert good_task.task_id in admitted_ids
    assert unconstrained_task.task_id not in admitted_ids
    rejected = next(
        r for r in output.rejected if r.task.task_id == unconstrained_task.task_id
    )
    assert rejected.signal == RankSignal.UNCONSTRAINED_SCOPE


def test_rejects_unsafe_target(
    unsafe_task: Task,
    authoring_profile: AuthoringProfile,
) -> None:
    selector = TaskSelector(
        SelectionInput(
            tasks=[unsafe_task],
            review_capacity=ReviewCapacity.AVAILABLE,
            profile=authoring_profile,
            agent_authoring=True,
        )
    )
    output = selector.select()
    assert output.admitted == []
    assert output.rejected[0].signal == RankSignal.UNSAFE_TARGET


def test_rejects_no_oracle(
    no_oracle_task: Task,
    authoring_profile: AuthoringProfile,
) -> None:
    selector = TaskSelector(
        SelectionInput(
            tasks=[no_oracle_task],
            review_capacity=ReviewCapacity.AVAILABLE,
            profile=authoring_profile,
            agent_authoring=False,
        )
    )
    output = selector.select()
    assert output.admitted == []
    assert output.rejected[0].signal == RankSignal.NO_ORACLE


def test_stops_without_review_capacity(
    good_task: Task,
    authoring_profile: AuthoringProfile,
) -> None:
    selector = TaskSelector(
        SelectionInput(
            tasks=[good_task],
            review_capacity=ReviewCapacity.UNAVAILABLE,
            profile=authoring_profile,
            agent_authoring=False,
        )
    )
    output = selector.select()
    assert output.stop is True
    assert output.admitted == []


def test_ranks_by_value_and_context(
    good_task: Task,
    no_capacity_task: Task,
    authoring_profile: AuthoringProfile,
) -> None:
    selector = TaskSelector(
        SelectionInput(
            tasks=[no_capacity_task, good_task],
            review_capacity=ReviewCapacity.AVAILABLE,
            profile=authoring_profile,
            agent_authoring=False,
        )
    )
    output = selector.select()
    assert output.ranked[0].task.task_id == good_task.task_id
    assert output.ranked[0].score > output.ranked[1].score
