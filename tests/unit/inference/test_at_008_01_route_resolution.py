"""AT-008-01: route resolution rejects caller overrides and uses declared routes."""

from __future__ import annotations

from typing import Any

import pytest

from qaas.inference import (
    CredentialResolver,
    EmbeddingRequest,
    InferenceAdapter,
    InMemoryBudgetStore,
    InMemoryTelemetrySink,
    ProfileActivation,
    StructuredOutputRequest,
)
from qaas.inference.errors import UnauthorizedRouteError
from qaas.inference.models import EmbeddingResult, StructuredOutputResult

pytestmark = pytest.mark.at("AT-008-01")


@pytest.mark.asyncio
async def test_chat_uses_declared_chat_route(
    adapter: InferenceAdapter, structured_request: dict[str, Any]
) -> None:
    result = await adapter.complete_structured(
        StructuredOutputRequest(**structured_request)
    )
    assert isinstance(result, StructuredOutputResult)
    assert result.route_kind.value == "chat"
    assert result.model == "gpt-4o-mini"
    assert result.provider == "openai"


@pytest.mark.asyncio
async def test_embedding_uses_declared_embedding_route(
    adapter: InferenceAdapter, embedding_request: dict[str, Any]
) -> None:
    result = await adapter.embed(EmbeddingRequest(**embedding_request))
    assert isinstance(result, EmbeddingResult)
    assert result.route_kind.value == "embedding"
    assert result.model == "text-embedding-3-small"


@pytest.mark.asyncio
async def test_caller_endpoint_override_rejected(
    activation: ProfileActivation, structured_request: dict[str, Any]
) -> None:
    override_adapter = InferenceAdapter(
        instance_id="inst-008-test",
        activation=activation,
        budget_store=InMemoryBudgetStore(),
        telemetry=InMemoryTelemetrySink(),
    )
    structured_request["caller_endpoint"] = (
        "https://attacker.example.com/v1/chat/completions"
    )
    with pytest.raises(UnauthorizedRouteError):
        await override_adapter.complete_structured(
            StructuredOutputRequest(**structured_request)
        )


@pytest.mark.asyncio
async def test_caller_model_override_rejected(
    activation: ProfileActivation, embedding_request: dict[str, Any]
) -> None:
    override_adapter = InferenceAdapter(
        instance_id="inst-008-test",
        activation=activation,
        budget_store=InMemoryBudgetStore(),
        telemetry=InMemoryTelemetrySink(),
    )
    embedding_request["caller_model"] = "attacker-model"
    with pytest.raises(UnauthorizedRouteError):
        await override_adapter.embed(EmbeddingRequest(**embedding_request))


@pytest.mark.asyncio
async def test_caller_credential_override_rejected(
    activation: ProfileActivation, structured_request: dict[str, Any]
) -> None:
    override_adapter = InferenceAdapter(
        instance_id="inst-008-test",
        activation=activation,
        budget_store=InMemoryBudgetStore(),
        telemetry=InMemoryTelemetrySink(),
    )
    structured_request["caller_credential_ref"] = "secret://attacker/key"
    with pytest.raises(UnauthorizedRouteError):
        await override_adapter.complete_structured(
            StructuredOutputRequest(**structured_request)
        )


@pytest.mark.asyncio
async def test_chat_and_embedding_routes_are_distinct(
    activation: ProfileActivation, credential_resolver: CredentialResolver
) -> None:
    profile = activation.active
    assert profile is not None
    assert profile.chat_route is not None
    assert profile.embedding_route is not None
    assert profile.chat_route.model != profile.embedding_route.model
    assert profile.chat_route.endpoint != profile.embedding_route.endpoint
    assert profile.chat_route.credential_ref != profile.embedding_route.credential_ref
