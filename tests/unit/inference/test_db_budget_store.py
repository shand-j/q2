"""Regression tests for the SQLAlchemy-backed inference budget store."""

from __future__ import annotations

import pytest

from qaas.inference.budget import BudgetSnapshot
from qaas.inference.db import (
    InferenceBase,
    SqlAlchemyBudgetStore,
    build_inference_async_engine,
    build_inference_session_factory,
)
from qaas.inference.errors import BudgetExceededError
from qaas.inference.models import BudgetCeilings, BudgetScope


@pytest.fixture
async def sqlalchemy_store() -> SqlAlchemyBudgetStore:
    engine = build_inference_async_engine("sqlite+aiosqlite://")
    async with engine.begin() as conn:
        await conn.run_sync(InferenceBase.metadata.create_all)
    session_factory = build_inference_session_factory(engine)
    store = SqlAlchemyBudgetStore(session_factory)
    yield store
    await engine.dispose()


@pytest.mark.asyncio
async def test_reserve_and_snapshot(
    sqlalchemy_store: SqlAlchemyBudgetStore,
) -> None:
    snap = await sqlalchemy_store.reserve(
        BudgetScope.RUN,
        "run-1",
        tokens=10,
        cost_usd=0.001,
        time_seconds=0.5,
        ceilings=BudgetCeilings(max_tokens=100, max_cost_usd=1.0),
    )
    assert isinstance(snap, BudgetSnapshot)
    assert snap.reserved_tokens == 10
    assert snap.reserved_cost_usd == 0.001

    read = await sqlalchemy_store.snapshot(BudgetScope.RUN, "run-1")
    assert read.reserved_tokens == 10


@pytest.mark.asyncio
async def test_reserve_multi_rolls_back_on_denial(
    sqlalchemy_store: SqlAlchemyBudgetStore,
) -> None:
    reservations = [
        (
            BudgetScope.TASK,
            "task-1",
            BudgetCeilings(max_cost_usd=1.0),
            0,
            0.5,
            0.0,
        ),
        (
            BudgetScope.RUN,
            "run-1",
            BudgetCeilings(max_cost_usd=0.1),
            0,
            0.2,
            0.0,
        ),
        (
            BudgetScope.RUN,
            "run-1",
            BudgetCeilings(max_cost_usd=0.1),
            0,
            0.5,
            0.0,
        ),
    ]
    with pytest.raises(BudgetExceededError):
        await sqlalchemy_store.reserve_multi(reservations)

    task_snap = await sqlalchemy_store.snapshot(BudgetScope.TASK, "task-1")
    assert task_snap.reserved_cost_usd == 0.0
    run_snap = await sqlalchemy_store.snapshot(BudgetScope.RUN, "run-1")
    assert run_snap.reserved_cost_usd == 0.0


@pytest.mark.asyncio
async def test_reconcile_commits_actual_usage(
    sqlalchemy_store: SqlAlchemyBudgetStore,
) -> None:
    await sqlalchemy_store.reserve(
        BudgetScope.RUN,
        "run-1",
        tokens=10,
        cost_usd=0.001,
        time_seconds=0.5,
        ceilings=BudgetCeilings(max_tokens=100, max_cost_usd=1.0),
    )
    snap = await sqlalchemy_store.reconcile(
        BudgetScope.RUN,
        "run-1",
        reserved_tokens=10,
        reserved_cost_usd=0.001,
        reserved_time_seconds=0.5,
        actual_tokens=8,
        actual_cost_usd=0.0008,
        actual_time_seconds=0.3,
        ceilings=BudgetCeilings(max_tokens=100, max_cost_usd=1.0),
    )
    assert snap.reserved_tokens == 0
    assert snap.used_tokens == 8
    assert snap.used_cost_usd == 0.0008


@pytest.mark.asyncio
async def test_reconcile_fail_closed_on_overrun(
    sqlalchemy_store: SqlAlchemyBudgetStore,
) -> None:
    await sqlalchemy_store.reserve(
        BudgetScope.RUN,
        "run-1",
        tokens=10,
        cost_usd=0.001,
        time_seconds=0.5,
        ceilings=BudgetCeilings(max_tokens=100, max_cost_usd=0.001),
    )
    with pytest.raises(BudgetExceededError):
        await sqlalchemy_store.reconcile(
            BudgetScope.RUN,
            "run-1",
            reserved_tokens=10,
            reserved_cost_usd=0.001,
            reserved_time_seconds=0.5,
            actual_tokens=100,
            actual_cost_usd=0.01,
            actual_time_seconds=0.5,
            ceilings=BudgetCeilings(max_tokens=100, max_cost_usd=0.001),
        )


@pytest.mark.asyncio
async def test_release_rolls_back_reservation(
    sqlalchemy_store: SqlAlchemyBudgetStore,
) -> None:
    await sqlalchemy_store.reserve(
        BudgetScope.TASK,
        "task-1",
        tokens=10,
        cost_usd=0.001,
        time_seconds=0.5,
        ceilings=BudgetCeilings(max_tokens=100),
    )
    snap = await sqlalchemy_store.release(
        BudgetScope.TASK,
        "task-1",
        reserved_tokens=10,
        reserved_cost_usd=0.001,
        reserved_time_seconds=0.5,
    )
    assert snap.reserved_tokens == 0
    assert snap.used_tokens == 0
