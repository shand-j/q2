"""Additional focused tests for the PRD-008 inference adapter API surface."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import httpx
import pytest

from qaas.inference import (
    BudgetCeilings,
    CredentialResolver,
    EmbeddingRequest,
    FakeTransport,
    FinishClass,
    InferenceAdapter,
    InMemoryBudgetStore,
    InMemoryTelemetrySink,
    LiteLLMCompatibleTransport,
    ProfileActivation,
    StructuredOutputRequest,
    Transport,
)
from qaas.inference.errors import (
    BudgetExceededError,
    InferenceError,
    RouteDisabledError,
)
from qaas.inference.models import BudgetScope, InferenceProfile
from qaas.inference.transports import TransportRequest


@pytest.mark.asyncio
async def test_no_active_profile_raises_route_disabled(
    structured_request: dict[str, Any],
) -> None:
    activation = ProfileActivation(active=None)
    adapter = InferenceAdapter(instance_id="inst-008-test", activation=activation)
    with pytest.raises(RouteDisabledError):
        await adapter.complete_structured(StructuredOutputRequest(**structured_request))


@pytest.mark.asyncio
async def test_missing_chat_route_raises_route_disabled(
    inference_profile: InferenceProfile, structured_request: dict[str, Any]
) -> None:
    profile = inference_profile.model_copy(update={"chat_route": None})
    activation = ProfileActivation(active=profile)
    adapter = InferenceAdapter(instance_id="inst-008-test", activation=activation)
    with pytest.raises(RouteDisabledError):
        await adapter.complete_structured(StructuredOutputRequest(**structured_request))


@pytest.mark.asyncio
async def test_missing_embedding_route_raises_route_disabled(
    inference_profile: InferenceProfile, embedding_request: dict[str, Any]
) -> None:
    profile = inference_profile.model_copy(update={"embedding_route": None})
    activation = ProfileActivation(active=profile)
    adapter = InferenceAdapter(instance_id="inst-008-test", activation=activation)
    with pytest.raises(RouteDisabledError):
        await adapter.embed(EmbeddingRequest(**embedding_request))


@pytest.mark.asyncio
async def test_structured_output_disabled_raises(
    inference_profile: InferenceProfile, structured_request: dict[str, Any]
) -> None:
    chat_route = inference_profile.chat_route
    assert chat_route is not None
    disabled_route = chat_route.model_copy(update={"structured_output_enabled": False})
    profile = inference_profile.model_copy(update={"chat_route": disabled_route})
    activation = ProfileActivation(active=profile)
    adapter = InferenceAdapter(instance_id="inst-008-test", activation=activation)
    with pytest.raises(InferenceError):
        await adapter.complete_structured(StructuredOutputRequest(**structured_request))


@pytest.mark.asyncio
async def test_health_reports_chat_and_embedding(
    inference_profile: InferenceProfile,
) -> None:
    activation = ProfileActivation(active=inference_profile)
    adapter = InferenceAdapter(instance_id="inst-008-test", activation=activation)
    health = await adapter.health()
    assert len(health) == 2
    assert all(h.healthy for h in health)


@pytest.mark.asyncio
async def test_health_authorization_reflects_credential_resolver(
    inference_profile: InferenceProfile,
) -> None:
    activation = ProfileActivation(active=inference_profile)
    adapter_without_resolver = InferenceAdapter(
        instance_id="inst-008-test", activation=activation
    )
    health = await adapter_without_resolver.health()
    assert all(not h.authorized for h in health)

    class AllowAllResolver(CredentialResolver):
        async def resolve(self, ref: str) -> str | None:
            return "synthetic-secret"

        async def can_resolve(self, ref: str) -> bool:
            return True

    adapter_with_resolver = InferenceAdapter(
        instance_id="inst-008-test",
        activation=activation,
        credential_resolver=AllowAllResolver(),
    )
    health = await adapter_with_resolver.health()
    assert all(h.authorized for h in health)


@pytest.mark.asyncio
async def test_health_without_profile_returns_empty() -> None:
    activation = ProfileActivation(active=None)
    adapter = InferenceAdapter(instance_id="inst-008-test", activation=activation)
    assert await adapter.health() == []


@pytest.mark.asyncio
async def test_usage_returns_real_scopes(
    inference_profile: InferenceProfile, structured_request: dict[str, Any]
) -> None:
    activation = ProfileActivation(active=inference_profile)
    adapter = InferenceAdapter(instance_id="inst-008-test", activation=activation)
    request = StructuredOutputRequest(**structured_request)
    await adapter.complete_structured(request)
    usage = await adapter.usage(request.task_id, request.run_id)
    assert usage["instance_id"] == "inst-008-test"
    assert usage["task_id"] == request.task_id
    assert usage["run_id"] == request.run_id
    assert usage["call_count"] == 1
    assert set(usage["budgets"].keys()) == {
        BudgetScope.TASK.value,
        BudgetScope.RUN.value,
        BudgetScope.INSTANCE_DAY.value,
        BudgetScope.CAMPAIGN.value,
    }


@pytest.mark.asyncio
async def test_revoke_removed_from_public_api(
    inference_profile: InferenceProfile,
) -> None:
    activation = ProfileActivation(active=inference_profile)
    adapter = InferenceAdapter(instance_id="inst-008-test", activation=activation)
    assert not hasattr(adapter, "revoke")


@pytest.mark.asyncio
async def test_route_budget_is_respected(
    inference_profile: InferenceProfile, structured_request: dict[str, Any]
) -> None:
    chat_route = inference_profile.chat_route
    assert chat_route is not None
    restricted_route = chat_route.model_copy(
        update={"route_budget": BudgetCeilings(max_cost_usd=0.0005)}
    )
    profile = inference_profile.model_copy(update={"chat_route": restricted_route})
    activation = ProfileActivation(active=profile)
    adapter = InferenceAdapter(instance_id="inst-008-test", activation=activation)
    with pytest.raises(BudgetExceededError):
        await adapter.complete_structured(StructuredOutputRequest(**structured_request))


@pytest.mark.asyncio
async def test_content_rejection_classified(
    inference_profile: InferenceProfile, structured_request: dict[str, Any]
) -> None:
    transport = FakeTransport(
        finish_class=FinishClass.CONTENT_REJECTION,
        retryable=False,
        error_message="content policy violation",
    )
    activation = ProfileActivation(active=inference_profile)
    adapter = InferenceAdapter(
        instance_id="inst-008-test",
        activation=activation,
        transport=transport,
    )
    with pytest.raises(InferenceError) as exc_info:
        await adapter.complete_structured(StructuredOutputRequest(**structured_request))
    assert exc_info.value.finish_class == "content_rejection"


@pytest.mark.asyncio
async def test_embedding_success(
    inference_profile: InferenceProfile, embedding_request: dict[str, Any]
) -> None:
    activation = ProfileActivation(active=inference_profile)
    adapter = InferenceAdapter(instance_id="inst-008-test", activation=activation)
    result = await adapter.embed(EmbeddingRequest(**embedding_request))
    assert result.vectors is not None
    assert len(result.vectors) == 1


@pytest.mark.asyncio
async def test_unexpected_exception_reconciles_and_emits_lineage(
    activation: ProfileActivation, structured_request: dict[str, Any]
) -> None:
    class BrokenTransport:
        async def call(self, _request: object) -> object:
            raise RuntimeError("transport exploded")

    adapter = InferenceAdapter(
        instance_id="inst-008-test",
        activation=activation,
        transport=BrokenTransport(),  # type: ignore[arg-type]
    )
    with pytest.raises(RuntimeError, match="transport exploded"):
        await adapter.complete_structured(StructuredOutputRequest(**structured_request))
    record = adapter.telemetry.records[-1]
    assert record.finish_class == FinishClass.PROVIDER_FAILURE
    run_snap = await adapter.budget_store.snapshot(BudgetScope.RUN, "run-1")
    assert run_snap.reserved_tokens == 0


@pytest.mark.asyncio
async def test_schema_validation_failure_classified_non_retryable(
    inference_profile: InferenceProfile, structured_request: dict[str, Any]
) -> None:
    transport = FakeTransport(content={"wrong": "shape"})
    activation = ProfileActivation(active=inference_profile)
    adapter = InferenceAdapter(
        instance_id="inst-008-test",
        activation=activation,
        transport=transport,
    )
    with pytest.raises(InferenceError) as exc_info:
        await adapter.complete_structured(StructuredOutputRequest(**structured_request))
    assert exc_info.value.finish_class == "malformed_response"
    assert not exc_info.value.retryable
    record = adapter.telemetry.records[-1]
    assert record.finish_class == FinishClass.MALFORMED_RESPONSE


def test_sanitize_endpoint_strips_query_and_fragment() -> None:
    from qaas.inference.models import sanitize_endpoint

    assert (
        sanitize_endpoint("https://api.example.com/v1/chat?key=secret#frag")
        == "https://api.example.com/v1/chat"
    )


def test_endpoint_query_and_fragment_rejected(
    inference_profile: InferenceProfile,
) -> None:
    chat_route = inference_profile.chat_route
    assert chat_route is not None
    with pytest.raises(ValueError, match="query or fragment"):
        chat_route.model_validate(
            {
                **chat_route.model_dump(),
                "endpoint": "https://api.example.com/v1/chat?key=secret#frag",
            }
        )


def test_endpoint_userinfo_rejected(inference_profile: InferenceProfile) -> None:
    chat_route = inference_profile.chat_route
    assert chat_route is not None
    with pytest.raises(ValueError, match="userinfo"):
        chat_route.model_validate(
            {
                **chat_route.model_dump(),
                "endpoint": "https://user:pass@api.example.com/v1/chat",
            }
        )


class _CancellingTransport(Transport):
    async def call(self, _request: TransportRequest) -> Any:
        raise asyncio.CancelledError("simulated cancellation")


@pytest.mark.asyncio
async def test_cancellation_releases_reservation_and_emits_lineage(
    activation: ProfileActivation, structured_request: dict[str, Any]
) -> None:
    budget_store = InMemoryBudgetStore()
    adapter = InferenceAdapter(
        instance_id="inst-008-test",
        activation=activation,
        transport=_CancellingTransport(),
        budget_store=budget_store,
        telemetry=InMemoryTelemetrySink(),
    )
    with pytest.raises(asyncio.CancelledError, match="simulated cancellation"):
        await adapter.complete_structured(StructuredOutputRequest(**structured_request))
    run_snap = await budget_store.snapshot(BudgetScope.RUN, "run-1")
    assert run_snap.reserved_tokens == 0
    assert run_snap.used_tokens == 0
    record = adapter.telemetry.records[-1]
    assert record.finish_class == FinishClass.PROVIDER_FAILURE


class _BrokenReconcileBudgetStore(InMemoryBudgetStore):
    def __init__(self) -> None:
        super().__init__()
        self.releases: list[tuple[BudgetScope, str]] = []

    async def reconcile(self, *args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("reconcile exploded")

    async def release(self, scope: BudgetScope, scope_key: str, **kwargs: Any) -> Any:
        self.releases.append((scope, scope_key))
        return await super().release(scope, scope_key, **kwargs)


@pytest.mark.asyncio
async def test_reconcile_failure_releases_reservation_and_emits_lineage(
    activation: ProfileActivation, structured_request: dict[str, Any]
) -> None:
    budget_store = _BrokenReconcileBudgetStore()
    adapter = InferenceAdapter(
        instance_id="inst-008-test",
        activation=activation,
        budget_store=budget_store,
        telemetry=InMemoryTelemetrySink(),
    )
    with pytest.raises(InferenceError) as exc_info:
        await adapter.complete_structured(StructuredOutputRequest(**structured_request))
    assert exc_info.value.finish_class == "provider_failure"
    assert len(budget_store.releases) == len(BudgetScope)
    record = adapter.telemetry.records[-1]
    assert record.finish_class == FinishClass.PROVIDER_FAILURE


@pytest.mark.asyncio
async def test_litellm_transport_sends_authorization_header_and_redacts_secret(
    inference_profile: InferenceProfile, structured_request: dict[str, Any]
) -> None:
    secret = "synthetic-secret"

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("Authorization") == f"Bearer {secret}"
        body = json.loads(request.content)
        assert secret not in json.dumps(body)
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
    transport = LiteLLMCompatibleTransport(client=client)
    activation = ProfileActivation(active=inference_profile)

    class _FixedResolver(CredentialResolver):
        async def resolve(self, ref: str) -> str | None:
            return secret

        async def can_resolve(self, ref: str) -> bool:
            return True

    adapter = InferenceAdapter(
        instance_id="inst-008-test",
        activation=activation,
        transport=transport,
        credential_resolver=_FixedResolver(),
    )
    result = await adapter.complete_structured(
        StructuredOutputRequest(**structured_request)
    )
    assert result.content == {"answer": "ok"}
    record = adapter.telemetry.records[-1]
    assert record.resolved_provider == "openai"
    assert secret not in record.as_dict().values()
    assert "?" not in record.resolved_endpoint
    await transport.close()


class _FailingResolver(CredentialResolver):
    async def resolve(self, ref: str) -> str | None:
        raise RuntimeError("credential store unavailable")

    async def can_resolve(self, ref: str) -> bool:
        return True


@pytest.mark.asyncio
async def test_credential_failure_does_not_reserve_budget(
    activation: ProfileActivation, structured_request: dict[str, Any]
) -> None:
    budget_store = InMemoryBudgetStore()
    adapter = InferenceAdapter(
        instance_id="inst-008-test",
        activation=activation,
        budget_store=budget_store,
        credential_resolver=_FailingResolver(),
    )
    with pytest.raises(RuntimeError, match="credential store unavailable"):
        await adapter.complete_structured(StructuredOutputRequest(**structured_request))
    run_snap = await budget_store.snapshot(BudgetScope.RUN, "run-1")
    assert run_snap.reserved_tokens == 0
    assert run_snap.used_tokens == 0
