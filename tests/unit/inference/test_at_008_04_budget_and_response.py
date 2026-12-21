"""AT-008-04: budget enforcement, retry bounds, and response classification."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from qaas.inference import (
    BudgetScope,
    EmbeddingRequest,
    FakeTransport,
    FinishClass,
    InferenceAdapter,
    InMemoryBudgetStore,
    InMemoryTelemetrySink,
    ProfileActivation,
    StructuredOutputRequest,
)
from qaas.inference.errors import BudgetExceededError, InferenceError

pytestmark = pytest.mark.at("AT-008-04")


@pytest.mark.asyncio
async def test_budget_exceeded_blocks_additional_call(
    activation: ProfileActivation, structured_request: dict[str, Any]
) -> None:
    profile = activation.active
    assert profile is not None
    profile.budgets[BudgetScope.RUN] = profile.budgets[BudgetScope.RUN].model_copy(
        update={"max_cost_usd": 0.0005}
    )
    transport = FakeTransport(cost_usd=0.001)
    adapter = InferenceAdapter(
        instance_id="inst-008-test",
        activation=activation,
        transport=transport,
        budget_store=InMemoryBudgetStore(),
        telemetry=InMemoryTelemetrySink(),
    )
    with pytest.raises(BudgetExceededError):
        await adapter.complete_structured(StructuredOutputRequest(**structured_request))


@pytest.mark.asyncio
async def test_partial_reservation_is_rolled_back(
    activation: ProfileActivation, structured_request: dict[str, Any]
) -> None:
    profile = activation.active
    assert profile is not None
    profile.budgets[BudgetScope.RUN] = profile.budgets[BudgetScope.RUN].model_copy(
        update={"max_cost_usd": 0.0005}
    )
    adapter = InferenceAdapter(
        instance_id="inst-008-test",
        activation=activation,
        budget_store=InMemoryBudgetStore(),
        telemetry=InMemoryTelemetrySink(),
    )
    with pytest.raises(BudgetExceededError):
        await adapter.complete_structured(StructuredOutputRequest(**structured_request))
    task_snap = await adapter.budget_store.snapshot(BudgetScope.TASK, "task-1")
    assert task_snap.reserved_tokens == 0
    assert task_snap.reserved_cost_usd == 0.0


@pytest.mark.asyncio
async def test_retry_stops_at_max_retries(
    activation: ProfileActivation, structured_request: dict[str, Any]
) -> None:
    transport = FakeTransport(
        finish_class=FinishClass.THROTTLE,
        retryable=True,
        error_message="rate limited",
    )
    adapter = InferenceAdapter(
        instance_id="inst-008-test",
        activation=activation,
        transport=transport,
    )
    with pytest.raises(InferenceError) as exc_info:
        await adapter.complete_structured(StructuredOutputRequest(**structured_request))
    assert exc_info.value.finish_class == "throttle"
    record = adapter.telemetry.records[-1]
    assert record.retry_count == 2
    assert record.finish_class == FinishClass.THROTTLE


@pytest.mark.asyncio
async def test_malformed_response_classified_non_retryable(
    activation: ProfileActivation, structured_request: dict[str, Any]
) -> None:
    transport = FakeTransport(
        finish_class=FinishClass.MALFORMED_RESPONSE,
        retryable=False,
        error_message="bad json",
    )
    adapter = InferenceAdapter(
        instance_id="inst-008-test",
        activation=activation,
        transport=transport,
    )
    with pytest.raises(InferenceError) as exc_info:
        await adapter.complete_structured(StructuredOutputRequest(**structured_request))
    assert exc_info.value.finish_class == "malformed_response"
    assert not exc_info.value.retryable


@pytest.mark.asyncio
async def test_successful_retry_then_success(
    activation: ProfileActivation, structured_request: dict[str, Any]
) -> None:
    transport = FakeTransport(
        finish_class=FinishClass.THROTTLE,
        retryable=True,
        succeed_after_attempts=3,
    )
    adapter = InferenceAdapter(
        instance_id="inst-008-test",
        activation=activation,
        transport=transport,
    )
    result = await adapter.complete_structured(
        StructuredOutputRequest(**structured_request)
    )
    assert result.finish_class.value == "success"
    assert result.retry_count == 2
    assert transport._attempts == 3


@pytest.mark.asyncio
async def test_concurrent_budget_exhaustion_only_allows_one_call(
    activation: ProfileActivation, structured_request: dict[str, Any]
) -> None:
    profile = activation.active
    assert profile is not None
    profile.budgets[BudgetScope.RUN] = profile.budgets[BudgetScope.RUN].model_copy(
        update={"max_cost_usd": 0.0015}
    )
    transport = FakeTransport(cost_usd=0.001)
    adapter = InferenceAdapter(
        instance_id="inst-008-test",
        activation=activation,
        transport=transport,
        budget_store=InMemoryBudgetStore(),
        telemetry=InMemoryTelemetrySink(),
    )

    async def call() -> bool:
        try:
            await adapter.complete_structured(
                StructuredOutputRequest(**structured_request)
            )
            return True
        except BudgetExceededError:
            return False

    results = await asyncio.gather(call(), call(), call())
    assert sum(results) == 1


@pytest.mark.asyncio
async def test_structured_output_is_bounded(
    adapter: InferenceAdapter, structured_request: dict[str, Any]
) -> None:
    structured_request["max_output_tokens"] = 10
    result = await adapter.complete_structured(
        StructuredOutputRequest(**structured_request)
    )
    assert result.output_tokens <= 20


@pytest.mark.asyncio
async def test_embedding_budget_enforced(
    activation: ProfileActivation, embedding_request: dict[str, Any]
) -> None:
    profile = activation.active
    assert profile is not None
    profile.budgets[BudgetScope.TASK] = profile.budgets[BudgetScope.TASK].model_copy(
        update={"max_tokens": 1}
    )
    adapter = InferenceAdapter(
        instance_id="inst-008-test",
        activation=activation,
    )
    with pytest.raises(BudgetExceededError):
        await adapter.embed(EmbeddingRequest(**embedding_request))


@pytest.mark.asyncio
async def test_actual_usage_reconcile_with_nonzero_cost(
    activation: ProfileActivation, structured_request: dict[str, Any]
) -> None:
    transport = FakeTransport(
        input_tokens=10,
        output_tokens=5,
        cost_usd=0.002,
    )
    adapter = InferenceAdapter(
        instance_id="inst-008-test",
        activation=activation,
        transport=transport,
    )
    await adapter.complete_structured(StructuredOutputRequest(**structured_request))
    run_snap = await adapter.budget_store.snapshot(BudgetScope.RUN, "run-1")
    assert run_snap.used_cost_usd == 0.002
    assert run_snap.used_tokens == 15


@pytest.mark.asyncio
async def test_actual_usage_fail_closed_when_exceeds_budget(
    activation: ProfileActivation, structured_request: dict[str, Any]
) -> None:
    profile = activation.active
    assert profile is not None
    profile.budgets[BudgetScope.RUN] = profile.budgets[BudgetScope.RUN].model_copy(
        update={"max_cost_usd": 0.0005}
    )
    transport = FakeTransport(cost_usd=0.001)
    adapter = InferenceAdapter(
        instance_id="inst-008-test",
        activation=activation,
        transport=transport,
        budget_store=InMemoryBudgetStore(),
        telemetry=InMemoryTelemetrySink(),
    )
    with pytest.raises(BudgetExceededError):
        await adapter.complete_structured(StructuredOutputRequest(**structured_request))
