"""Replaceable inference transports, including a LiteLLM-compatible shape."""

from __future__ import annotations

import asyncio
import json
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

import httpx

from qaas.inference.models import FinishClass, ModelRoute, RouteKind, sanitize_endpoint


@dataclass
class TransportRequest:
    """Normalized request handed to a transport."""

    route_kind: RouteKind
    route: ModelRoute
    messages: list[dict[str, Any]] = field(default_factory=list)
    schema: dict[str, Any] | None = None
    max_output_tokens: int = 2048
    texts: list[str] = field(default_factory=list)
    timeout_seconds: float = 30.0
    credential: str | None = None


@dataclass
class TransportResponse:
    """Normalized response returned by a transport."""

    finish_class: FinishClass
    content: dict[str, Any] | None = None
    vectors: list[list[float]] | None = None
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    latency_seconds: float = 0.0
    retryable: bool = False
    error_message: str | None = None
    attempt_count: int = 0


class Transport(ABC):
    """Abstract inference transport; implementations are swappable."""

    @abstractmethod
    async def call(self, request: TransportRequest) -> TransportResponse:
        """Execute one inference call and return a normalized outcome."""


class FakeTransport(Transport):
    """Deterministic fake transport for tests and qualification."""

    def __init__(
        self,
        *,
        finish_class: FinishClass = FinishClass.SUCCESS,
        content: dict[str, Any] | None = None,
        vectors: list[list[float]] | None = None,
        input_tokens: int = 10,
        output_tokens: int = 20,
        cost_usd: float = 0.001,
        latency_seconds: float = 0.1,
        retryable: bool = False,
        error_message: str | None = None,
        succeed_after_attempts: int | None = None,
    ) -> None:
        self.finish_class = finish_class
        self.content = content or {"answer": "ok"}
        self.vectors = vectors or [[0.1, 0.2, 0.3]]
        self.input_tokens = input_tokens
        self.output_tokens = output_tokens
        self.cost_usd = cost_usd
        self.latency_seconds = latency_seconds
        self.retryable = retryable
        self.error_message = error_message
        self._attempts = 0
        self.succeed_after_attempts = succeed_after_attempts

    async def call(self, request: TransportRequest) -> TransportResponse:
        """Return a deterministic fake response."""
        self._attempts += 1
        await asyncio.sleep(0)
        failing = self.finish_class != FinishClass.SUCCESS and (
            self.succeed_after_attempts is None
            or self._attempts < self.succeed_after_attempts
        )
        if failing:
            return TransportResponse(
                finish_class=self.finish_class,
                input_tokens=self.input_tokens,
                output_tokens=self.output_tokens,
                cost_usd=self.cost_usd,
                latency_seconds=self.latency_seconds,
                retryable=self.retryable,
                error_message=self.error_message,
                attempt_count=self._attempts,
            )
        if request.route_kind == RouteKind.EMBEDDING:
            count = max(1, len(request.texts))
            return TransportResponse(
                finish_class=FinishClass.SUCCESS,
                vectors=self.vectors[: len(request.texts)] or self.vectors,
                input_tokens=self.input_tokens * count,
                output_tokens=0,
                cost_usd=self.cost_usd * count,
                latency_seconds=self.latency_seconds,
                attempt_count=self._attempts,
            )
        return TransportResponse(
            finish_class=FinishClass.SUCCESS,
            content=self.content,
            input_tokens=self.input_tokens,
            output_tokens=self.output_tokens,
            cost_usd=self.cost_usd,
            latency_seconds=self.latency_seconds,
            attempt_count=self._attempts,
        )


class LiteLLMCompatibleTransport(Transport):
    """Transport that speaks the LiteLLM Proxy request/response shape.

    No ``litellm`` package is required; the transport uses ``httpx`` and
    normalizes responses so the adapter semantics stay identical.
    """

    def __init__(self, client: httpx.AsyncClient | None = None) -> None:
        self._client = client or httpx.AsyncClient(timeout=httpx.Timeout(30.0))
        self._owned_client = client is None

    async def call(self, request: TransportRequest) -> TransportResponse:
        """Dispatch a LiteLLM-shaped request and normalize the response."""
        if request.route_kind == RouteKind.EMBEDDING:
            return await self._embed(request)
        return await self._chat(request)

    @staticmethod
    def _compute_cost(
        route: ModelRoute,
        route_kind: RouteKind,
        input_tokens: int,
        output_tokens: int,
    ) -> float:
        rate = route.rate_card
        if rate is None:
            return 0.0
        if route_kind == RouteKind.EMBEDDING:
            return input_tokens * rate.embedding_token_cost_usd
        return (
            input_tokens * rate.input_token_cost_usd
            + output_tokens * rate.output_token_cost_usd
        )

    @staticmethod
    def _request_headers(request: TransportRequest) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if request.credential is not None:
            headers["Authorization"] = f"Bearer {request.credential}"
        return headers

    @staticmethod
    def _request_endpoint(route: ModelRoute) -> str:
        return sanitize_endpoint(str(route.endpoint))

    async def _chat(self, request: TransportRequest) -> TransportResponse:
        route = request.route
        payload: dict[str, Any] = {
            "model": route.model,
            "messages": request.messages,
            "max_tokens": request.max_output_tokens,
        }
        if request.schema is not None:
            payload["response_format"] = {
                "type": "json_schema",
                "json_schema": {
                    "name": "bounded_output",
                    "schema": request.schema,
                    "strict": True,
                },
            }
        started = time.monotonic()
        try:
            response = await self._client.post(
                self._request_endpoint(route),
                json=payload,
                headers=self._request_headers(request),
                timeout=request.timeout_seconds,
            )
        except httpx.TimeoutException as exc:
            return TransportResponse(
                finish_class=FinishClass.TIMEOUT,
                retryable=True,
                error_message=str(exc),
            )
        except httpx.RequestError as exc:
            return TransportResponse(
                finish_class=FinishClass.PROVIDER_FAILURE,
                retryable=True,
                error_message=f"{type(exc).__name__}: {exc}",
            )
        if response.status_code == 429:
            return TransportResponse(
                finish_class=FinishClass.THROTTLE,
                retryable=True,
                error_message=f"rate limited: {response.status_code}",
            )
        if response.status_code >= 500:
            return TransportResponse(
                finish_class=FinishClass.PROVIDER_FAILURE,
                retryable=True,
                error_message=f"server error: {response.status_code}",
            )
        if response.status_code >= 400:
            return TransportResponse(
                finish_class=FinishClass.CONTENT_REJECTION,
                retryable=False,
                error_message=f"client error: {response.status_code}",
            )
        try:
            body = response.json()
        except json.JSONDecodeError as exc:
            return TransportResponse(
                finish_class=FinishClass.MALFORMED_RESPONSE,
                retryable=False,
                error_message=str(exc),
            )
        choices = body.get("choices") or []
        if not choices:
            return TransportResponse(
                finish_class=FinishClass.MALFORMED_RESPONSE,
                retryable=False,
                error_message="missing choices",
            )
        message = choices[0].get("message", {})
        raw_content = message.get("content", "{}")
        try:
            content = (
                json.loads(raw_content) if isinstance(raw_content, str) else raw_content
            )
        except json.JSONDecodeError as exc:
            return TransportResponse(
                finish_class=FinishClass.MALFORMED_RESPONSE,
                retryable=False,
                error_message=str(exc),
            )
        usage = body.get("usage", {})
        input_tokens = int(usage.get("prompt_tokens", 0))
        output_tokens = int(usage.get("completion_tokens", 0))
        return TransportResponse(
            finish_class=FinishClass.SUCCESS,
            content=content,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cost_usd=self._compute_cost(
                route, RouteKind.CHAT, input_tokens, output_tokens
            ),
            latency_seconds=time.monotonic() - started,
        )

    async def _embed(self, request: TransportRequest) -> TransportResponse:
        route = request.route
        payload: dict[str, Any] = {
            "model": route.model,
            "input": request.texts,
        }
        started = time.monotonic()
        try:
            response = await self._client.post(
                self._request_endpoint(route),
                json=payload,
                headers=self._request_headers(request),
                timeout=request.timeout_seconds,
            )
        except httpx.TimeoutException as exc:
            return TransportResponse(
                finish_class=FinishClass.TIMEOUT,
                retryable=True,
                error_message=str(exc),
            )
        except httpx.RequestError as exc:
            return TransportResponse(
                finish_class=FinishClass.PROVIDER_FAILURE,
                retryable=True,
                error_message=f"{type(exc).__name__}: {exc}",
            )
        if response.status_code == 429:
            return TransportResponse(
                finish_class=FinishClass.THROTTLE,
                retryable=True,
                error_message=f"rate limited: {response.status_code}",
            )
        if response.status_code >= 500:
            return TransportResponse(
                finish_class=FinishClass.PROVIDER_FAILURE,
                retryable=True,
                error_message=f"server error: {response.status_code}",
            )
        if response.status_code >= 400:
            return TransportResponse(
                finish_class=FinishClass.CONTENT_REJECTION,
                retryable=False,
                error_message=f"client error: {response.status_code}",
            )
        try:
            body = response.json()
        except json.JSONDecodeError as exc:
            return TransportResponse(
                finish_class=FinishClass.MALFORMED_RESPONSE,
                retryable=False,
                error_message=str(exc),
            )
        data = body.get("data") or []
        vectors = [item.get("embedding", []) for item in data]
        usage = body.get("usage", {})
        input_tokens = int(usage.get("prompt_tokens", 0))
        return TransportResponse(
            finish_class=FinishClass.SUCCESS,
            vectors=vectors,
            input_tokens=input_tokens,
            output_tokens=0,
            cost_usd=self._compute_cost(route, RouteKind.EMBEDDING, input_tokens, 0),
            latency_seconds=time.monotonic() - started,
        )

    async def close(self) -> None:
        """Close the transport if it owns the HTTP client."""
        if self._owned_client:
            await self._client.aclose()

    async def health(self, route: ModelRoute) -> dict[str, Any]:
        """Probe the route health endpoint."""
        health_endpoint = (
            str(route.endpoint)
            .replace("/chat/completions", "/health")
            .replace("/embeddings", "/health")
        )
        try:
            response = await self._client.get(
                health_endpoint,
                timeout=5.0,
            )
            return {"reachable": True, "status_code": response.status_code}
        except httpx.HTTPError as exc:
            return {"reachable": False, "error": str(exc)}
