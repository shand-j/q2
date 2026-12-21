"""Shared fixtures for PRD-008 inference tests."""

from __future__ import annotations

from typing import Any

import pytest

from qaas.contracts.common import DataClassification
from qaas.inference import (
    BudgetCeilings,
    BudgetScope,
    CredentialResolver,
    InferenceAdapter,
    InMemoryBudgetStore,
    InMemoryTelemetrySink,
    ModelRoute,
    ProfileActivation,
    RateCard,
)
from qaas.inference.models import InferenceProfile


class FakeCredentialResolver(CredentialResolver):
    """Test credential resolver that resolves known synthetic references."""

    def __init__(self, available_refs: set[str] | None = None) -> None:
        self.available_refs = available_refs or set()

    async def resolve(self, ref: str) -> str | None:
        if ref in self.available_refs:
            return "synthetic-secret"
        return None

    async def can_resolve(self, ref: str) -> bool:
        return ref in self.available_refs


@pytest.fixture
def chat_route() -> ModelRoute:
    return ModelRoute(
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
        max_retries=2,
        structured_output_enabled=True,
        rate_card=RateCard(
            input_token_cost_usd=5e-7,
            output_token_cost_usd=2e-6,
        ),
    )


@pytest.fixture
def embedding_route() -> ModelRoute:
    return ModelRoute(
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
        max_retries=2,
        embedding_dimensions=3,
        rate_card=RateCard(
            embedding_token_cost_usd=2e-7,
        ),
    )


@pytest.fixture
def inference_profile(
    chat_route: ModelRoute, embedding_route: ModelRoute
) -> InferenceProfile:
    return InferenceProfile(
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


@pytest.fixture
def activation(inference_profile: InferenceProfile) -> ProfileActivation:
    return ProfileActivation(active=inference_profile)


@pytest.fixture
def credential_resolver() -> FakeCredentialResolver:
    return FakeCredentialResolver(
        {
            "secret://openai/chat-api-key",
            "secret://openai/embedding-api-key",
        }
    )


@pytest.fixture
def adapter(
    activation: ProfileActivation,
    credential_resolver: FakeCredentialResolver,
) -> InferenceAdapter:
    return InferenceAdapter(
        instance_id="inst-008-test",
        activation=activation,
        budget_store=InMemoryBudgetStore(),
        telemetry=InMemoryTelemetrySink(),
        credential_resolver=credential_resolver,
    )


@pytest.fixture
def structured_request() -> dict[str, Any]:
    return {
        "task_id": "task-1",
        "run_id": "run-1",
        "task_type": "authoring",
        "context_bundle_digest": "sha256:" + "a" * 64,
        "data_class": DataClassification.SYNTHETIC,
        "output_schema": {
            "type": "object",
            "properties": {"answer": {"type": "string"}},
            "required": ["answer"],
        },
        "messages": [{"role": "user", "content": "hello"}],
        "estimated_input_tokens": 10,
        "estimated_cost_usd": 0.001,
        "estimated_time_seconds": 0.5,
    }


@pytest.fixture
def embedding_request() -> dict[str, Any]:
    return {
        "task_id": "task-1",
        "run_id": "run-1",
        "task_type": "retrieval",
        "context_bundle_digest": "sha256:" + "b" * 64,
        "data_class": DataClassification.SYNTHETIC,
        "texts": ["hello world"],
        "estimated_input_tokens": 5,
        "estimated_cost_usd": 0.0001,
        "estimated_time_seconds": 0.1,
    }
