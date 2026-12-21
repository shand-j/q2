"""AT-008-03: data-class enforcement and complete lineage without raw prompts."""

from __future__ import annotations

from typing import Any

import pytest

from qaas.contracts.common import DataClassification
from qaas.inference import (
    EmbeddingRequest,
    InferenceAdapter,
    ProfileActivation,
    StructuredOutputRequest,
)
from qaas.inference.errors import DataClassDeniedError
from qaas.inference.models import InferenceProfile

pytestmark = pytest.mark.at("AT-008-03")


@pytest.mark.asyncio
async def test_forbidden_data_class_denied(
    adapter: InferenceAdapter, structured_request: dict[str, Any]
) -> None:
    structured_request["data_class"] = DataClassification.RESTRICTED
    with pytest.raises(DataClassDeniedError):
        await adapter.complete_structured(StructuredOutputRequest(**structured_request))


@pytest.mark.asyncio
async def test_allowed_data_class_accepted(
    adapter: InferenceAdapter, structured_request: dict[str, Any]
) -> None:
    structured_request["data_class"] = DataClassification.INTERNAL
    result = await adapter.complete_structured(
        StructuredOutputRequest(**structured_request)
    )
    assert result.finish_class.value == "success"


@pytest.mark.asyncio
async def test_data_class_intersection_enforced(
    inference_profile: InferenceProfile, structured_request: dict[str, Any]
) -> None:
    profile = inference_profile.model_copy(
        update={"allowed_data_classes": [DataClassification.PUBLIC]}
    )
    activation = ProfileActivation(active=profile)
    adapter = InferenceAdapter(instance_id="inst-008-test", activation=activation)
    structured_request["data_class"] = DataClassification.PUBLIC
    with pytest.raises(DataClassDeniedError):
        await adapter.complete_structured(StructuredOutputRequest(**structured_request))


@pytest.mark.asyncio
async def test_telemetry_contains_route_and_budget_lineage(
    adapter: InferenceAdapter, structured_request: dict[str, Any]
) -> None:
    request = StructuredOutputRequest(**structured_request)
    await adapter.complete_structured(request)
    record = adapter.telemetry.records[-1]
    assert record.instance_id == "inst-008-test"
    assert record.task_id == request.task_id
    assert record.run_id == request.run_id
    assert record.task_type == request.task_type
    assert record.route_kind.value == "chat"
    assert record.resolved_provider == "openai"
    assert record.resolved_model == "gpt-4o-mini"
    assert record.profile_version == "2026-12-20-v1"
    assert record.context_bundle_digest == request.context_bundle_digest
    assert record.data_class == request.data_class.value
    assert record.input_tokens >= 0
    assert record.cost_usd >= 0.0
    assert record.latency_seconds >= 0.0
    assert (
        record.resolved_endpoint == "https://api.openai.example.com/v1/chat/completions"
    )


@pytest.mark.asyncio
async def test_telemetry_does_not_contain_raw_prompt(
    adapter: InferenceAdapter, structured_request: dict[str, Any]
) -> None:
    await adapter.complete_structured(StructuredOutputRequest(**structured_request))
    record = adapter.telemetry.records[-1]
    record_dict = record.as_dict()
    values = " ".join(str(v) for v in record_dict.values() if v is not None)
    assert "hello" not in values
    assert "user" not in values


@pytest.mark.asyncio
async def test_embedding_data_class_enforced(
    adapter: InferenceAdapter, embedding_request: dict[str, Any]
) -> None:
    embedding_request["data_class"] = DataClassification.CONFIDENTIAL
    with pytest.raises(DataClassDeniedError):
        await adapter.embed(EmbeddingRequest(**embedding_request))


@pytest.mark.asyncio
async def test_endpoint_userinfo_rejected(
    inference_profile: InferenceProfile, structured_request: dict[str, Any]
) -> None:
    chat_route = inference_profile.chat_route
    assert chat_route is not None
    bad_route = chat_route.model_copy(
        update={"endpoint": "https://user:pass@api.example.com/v1/chat"}
    )
    profile = inference_profile.model_copy(update={"chat_route": bad_route})
    activation = ProfileActivation(active=profile)
    adapter = InferenceAdapter(instance_id="inst-008-test", activation=activation)
    with pytest.raises(ValueError):
        await adapter.complete_structured(StructuredOutputRequest(**structured_request))
