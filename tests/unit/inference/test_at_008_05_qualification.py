"""AT-008-05: route qualification, activation, rollback, and adapter equivalence."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import httpx
import pytest

from qaas.inference import (
    InferenceAdapter,
    LiteLLMCompatibleTransport,
    ProfileActivation,
    StructuredOutputRequest,
)
from qaas.inference.models import (
    InferenceProfile,
)

pytestmark = pytest.mark.at("AT-008-05")


@pytest.mark.asyncio
async def test_candidate_requires_qualification_before_activation(
    inference_profile: InferenceProfile,
) -> None:
    activation = ProfileActivation(active=inference_profile)
    candidate = inference_profile.model_copy(
        update={"profile_version": "2026-12-20-v2"}
    )
    activation.propose_candidate(candidate)
    with pytest.raises(RuntimeError, match="qualification"):
        activation.activate_candidate()


@pytest.mark.asyncio
async def test_rollback_restores_prior_profile(
    inference_profile: InferenceProfile,
) -> None:
    activation = ProfileActivation(active=inference_profile)
    candidate = inference_profile.model_copy(
        update={"profile_version": "2026-12-20-v2"}
    )
    activation.propose_candidate(candidate)
    activation.mark_qualification_passed("qual-suite-008-05")
    activation.activate_candidate()
    assert activation.active is not None
    assert activation.active.profile_version == "2026-12-20-v2"
    restored = activation.rollback()
    assert restored is not None
    assert restored.profile_version == "2026-12-20-v1"
    assert activation.candidate is None


@pytest.mark.asyncio
async def test_adapter_equivalence_between_fake_and_litellm_shapes(
    inference_profile: InferenceProfile, structured_request: dict[str, Any]
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        assert body["model"] == "gpt-4o-mini"
        assert "messages" in body
        assert body["max_tokens"] == 2048
        response_body = {
            "choices": [
                {
                    "message": {
                        "content": json.dumps({"answer": "ok"}),
                        "role": "assistant",
                    }
                }
            ],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5},
        }
        return httpx.Response(200, json=response_body)

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    litellm_transport = LiteLLMCompatibleTransport(client=client)
    activation = ProfileActivation(active=inference_profile)
    adapter = InferenceAdapter(
        instance_id="inst-008-test",
        activation=activation,
        transport=litellm_transport,
    )
    result = await adapter.complete_structured(
        StructuredOutputRequest(**structured_request)
    )
    assert result.content == {"answer": "ok"}
    assert result.input_tokens == 10
    assert result.output_tokens == 5
    assert result.cost_usd > 0.0
    await litellm_transport.close()


@pytest.mark.asyncio
async def test_qualification_suite_must_pass_before_activation(
    inference_profile: InferenceProfile,
) -> None:
    activation = ProfileActivation(active=inference_profile)
    candidate = inference_profile.model_copy(
        update={"profile_version": "2026-12-20-v2"}
    )
    activation.propose_candidate(candidate)
    activation.mark_qualification_passed("qual-suite-008-05")
    activated = activation.activate_candidate()
    assert activated.profile_version == "2026-12-20-v2"
    assert activated.qualification_ref == "qual-suite-008-05"


@pytest.mark.asyncio
async def test_profile_snapshot_is_stable_during_call(
    inference_profile: InferenceProfile, structured_request: dict[str, Any]
) -> None:
    activation = ProfileActivation(active=inference_profile)
    adapter = InferenceAdapter(
        instance_id="inst-008-test",
        activation=activation,
    )
    call_task = asyncio.create_task(
        adapter.complete_structured(StructuredOutputRequest(**structured_request))
    )
    await asyncio.sleep(0)
    activation.active = inference_profile.model_copy(
        update={"profile_version": "mid-call-v9"}
    )
    result = await call_task
    assert result.profile_version == "2026-12-20-v1"
