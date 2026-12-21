"""Thin, replaceable per-instance inference adapter."""

from __future__ import annotations

import asyncio
import random
from abc import ABC, abstractmethod
from datetime import date
from typing import Any

import jsonschema

from qaas.contracts.common import ErrorClass
from qaas.inference.budget import BudgetSnapshot, BudgetStore, InMemoryBudgetStore
from qaas.inference.errors import (
    BudgetExceededError,
    DataClassDeniedError,
    InferenceError,
    ProviderError,
    ResidencyDeniedError,
    RouteDisabledError,
    SchemaValidationError,
    UnauthorizedRouteError,
)
from qaas.inference.models import (
    BudgetCeilings,
    BudgetScope,
    EmbeddingRequest,
    EmbeddingResult,
    FinishClass,
    HealthStatus,
    InferenceProfile,
    ModelRoute,
    RouteKind,
    StructuredOutputRequest,
    StructuredOutputResult,
    sanitize_endpoint,
)
from qaas.inference.qualification import ProfileActivation
from qaas.inference.telemetry import (
    InferenceCallRecord,
    InMemoryTelemetrySink,
    _new_record_id,
)
from qaas.inference.transports import (
    FakeTransport,
    Transport,
    TransportRequest,
    TransportResponse,
)

BACKOFF_CAP_SECONDS = 8.0


class CredentialResolver(ABC):
    """Protocol for resolving and checking secret references."""

    @abstractmethod
    async def resolve(self, ref: str) -> str | None:
        """Return the secret value for a reference, or None if unavailable."""

    @abstractmethod
    async def can_resolve(self, ref: str) -> bool:
        """Return True when the reference can be resolved right now."""


class InferenceAdapter:
    """Adapter enforcing profile-owned routes, budgets, kill switches, and lineage."""

    def __init__(
        self,
        instance_id: str,
        activation: ProfileActivation,
        *,
        transport: Transport | None = None,
        budget_store: BudgetStore | None = None,
        telemetry: InMemoryTelemetrySink | None = None,
        credential_resolver: CredentialResolver | None = None,
        campaign_id: str = "default",
        backoff_base_seconds: float = 0.0,
    ) -> None:
        self.instance_id = instance_id
        self.activation = activation
        self.transport = transport or FakeTransport()
        self.budget_store = budget_store or InMemoryBudgetStore()
        self.telemetry = telemetry or InMemoryTelemetrySink()
        self.credential_resolver = credential_resolver
        self.campaign_id = campaign_id
        self.backoff_base_seconds = backoff_base_seconds

    def _snapshot_profile(self) -> InferenceProfile:
        """Return a stable snapshot of the active profile for one call."""
        profile = self.activation.active
        if profile is None:
            raise RouteDisabledError("no active inference profile")
        if not profile.enabled:
            raise RouteDisabledError("inference profile is disabled")
        return profile

    def _resolve_route(
        self, route_kind: RouteKind, profile: InferenceProfile
    ) -> ModelRoute:
        route = (
            profile.chat_route
            if route_kind == RouteKind.CHAT
            else profile.embedding_route
        )
        if route is None:
            raise RouteDisabledError(f"{route_kind.value} route is not configured")
        return route

    @staticmethod
    def _check_kill_switches(task_type: str, profile: InferenceProfile) -> None:
        if profile.kill_switches.instance:
            raise RouteDisabledError("instance inference kill switch is active")
        if task_type in profile.kill_switches.task_types:
            raise RouteDisabledError(f"task-type kill switch is active for {task_type}")

    @staticmethod
    def _check_data_class(
        route: ModelRoute, data_class: str, profile: InferenceProfile
    ) -> None:
        profile_allowed = {dc.value for dc in profile.allowed_data_classes}
        route_allowed = {dc.value for dc in route.allowed_data_classes}
        allowed = profile_allowed & route_allowed if profile_allowed else route_allowed
        if data_class not in allowed:
            raise DataClassDeniedError(
                f"data class {data_class} is not allowed for route {route.model}"
            )

    @staticmethod
    def _check_residency(route: ModelRoute, profile: InferenceProfile) -> None:
        if route.residency != profile.residency:
            raise ResidencyDeniedError(
                f"route residency {route.residency} does not match "
                f"instance residency {profile.residency}"
            )

    @staticmethod
    def _reject_caller_overrides(
        request: StructuredOutputRequest | EmbeddingRequest,
    ) -> None:
        if (
            request.caller_endpoint is not None
            or request.caller_model is not None
            or request.caller_credential_ref is not None
        ):
            raise UnauthorizedRouteError

    def _scope_keys(self, task_id: str, run_id: str) -> dict[BudgetScope, str]:
        today = date.today().isoformat()
        return {
            BudgetScope.TASK: task_id,
            BudgetScope.RUN: run_id,
            BudgetScope.INSTANCE_DAY: f"{self.instance_id}:{today}",
            BudgetScope.CAMPAIGN: f"{self.instance_id}:{self.campaign_id}",
        }

    def _merge_ceilings(
        self, profile_ceilings: BudgetCeilings | None, route_ceilings: BudgetCeilings
    ) -> BudgetCeilings:
        if profile_ceilings is None:
            return route_ceilings
        return BudgetCeilings(
            max_tokens=_min_int_optional(
                profile_ceilings.max_tokens, route_ceilings.max_tokens
            ),
            max_cost_usd=_min_float_optional(
                profile_ceilings.max_cost_usd, route_ceilings.max_cost_usd
            ),
            max_time_seconds=_min_float_optional(
                profile_ceilings.max_time_seconds, route_ceilings.max_time_seconds
            ),
        )

    async def _reserve_budgets(
        self,
        route: ModelRoute,
        profile: InferenceProfile,
        scope_keys: dict[BudgetScope, str],
        *,
        tokens: int,
        cost_usd: float,
        time_seconds: float,
    ) -> list[BudgetSnapshot]:
        reservations: list[
            tuple[BudgetScope, str, BudgetCeilings | None, int, float, float]
        ] = []
        for scope, scope_key in scope_keys.items():
            ceilings = profile.budgets.get(scope)
            if route.route_budget is not None:
                ceilings = self._merge_ceilings(ceilings, route.route_budget)
            reservations.append(
                (scope, scope_key, ceilings, tokens, cost_usd, time_seconds)
            )
        return await self.budget_store.reserve_multi(reservations)

    async def _reconcile_budgets(
        self,
        route: ModelRoute,
        profile: InferenceProfile,
        scope_keys: dict[BudgetScope, str],
        *,
        reserved_tokens: int,
        reserved_cost_usd: float,
        reserved_time_seconds: float,
        actual_tokens: int,
        actual_cost_usd: float,
        actual_time_seconds: float,
    ) -> list[BudgetSnapshot]:
        snapshots: list[BudgetSnapshot] = []
        for scope, scope_key in scope_keys.items():
            ceilings = profile.budgets.get(scope)
            if route.route_budget is not None:
                ceilings = self._merge_ceilings(ceilings, route.route_budget)
            snap = await self.budget_store.reconcile(
                scope,
                scope_key,
                reserved_tokens=reserved_tokens,
                reserved_cost_usd=reserved_cost_usd,
                reserved_time_seconds=reserved_time_seconds,
                actual_tokens=actual_tokens,
                actual_cost_usd=actual_cost_usd,
                actual_time_seconds=actual_time_seconds,
                ceilings=ceilings,
            )
            snapshots.append(snap)
        return snapshots

    async def _release_budgets(
        self,
        scope_keys: dict[BudgetScope, str],
        *,
        reserved_tokens: int,
        reserved_cost_usd: float,
        reserved_time_seconds: float,
    ) -> None:
        for scope, scope_key in scope_keys.items():
            await self.budget_store.release(
                scope,
                scope_key,
                reserved_tokens=reserved_tokens,
                reserved_cost_usd=reserved_cost_usd,
                reserved_time_seconds=reserved_time_seconds,
            )

    def _compute_reserve_amounts(
        self, request: StructuredOutputRequest | EmbeddingRequest
    ) -> tuple[int, float, float]:
        if isinstance(request, StructuredOutputRequest):
            tokens = request.estimated_input_tokens + request.max_output_tokens
        else:
            tokens = request.estimated_input_tokens
        return tokens, request.estimated_cost_usd, request.estimated_time_seconds

    async def _execute_with_retries(
        self,
        route: ModelRoute,
        transport_request: TransportRequest,
    ) -> tuple[TransportResponse, int]:
        last_response: TransportResponse | None = None
        attempt = 0
        for attempt in range(route.max_retries + 1):
            response = await self.transport.call(transport_request)
            last_response = response
            if response.finish_class == FinishClass.SUCCESS:
                return response, attempt
            if not response.retryable:
                break
            if attempt < route.max_retries and self.backoff_base_seconds > 0:
                delay = min(
                    self.backoff_base_seconds * (2**attempt),
                    BACKOFF_CAP_SECONDS,
                )
                jitter = random.uniform(0, delay * 0.2)
                await asyncio.sleep(delay + jitter)
        if last_response is None:
            raise ProviderError("no response from transport")
        finish_class = last_response.finish_class
        if finish_class == FinishClass.SUCCESS:
            return last_response, attempt
        if finish_class == FinishClass.THROTTLE:
            exc = ProviderError(
                last_response.error_message or "provider throttled",
                retryable=True,
                finish_class=FinishClass.THROTTLE.value,
            )
            exc.attempt_count = attempt
            raise exc
        if finish_class == FinishClass.TIMEOUT:
            exc = ProviderError(
                last_response.error_message or "provider timeout",
                retryable=True,
                finish_class=FinishClass.TIMEOUT.value,
            )
            exc.attempt_count = attempt
            raise exc
        if finish_class == FinishClass.MALFORMED_RESPONSE:
            exc = ProviderError(
                last_response.error_message or "malformed response",
                retryable=False,
                finish_class=FinishClass.MALFORMED_RESPONSE.value,
            )
            exc.attempt_count = attempt
            raise exc
        if finish_class == FinishClass.CONTENT_REJECTION:
            exc = ProviderError(
                last_response.error_message or "content rejected",
                retryable=False,
                finish_class=FinishClass.CONTENT_REJECTION.value,
            )
            exc.attempt_count = attempt
            raise exc
        exc = ProviderError(
            last_response.error_message or "provider failure",
            retryable=last_response.retryable,
            finish_class=finish_class.value,
        )
        exc.attempt_count = attempt
        raise exc

    def _failure_response(
        self,
        request: StructuredOutputRequest | EmbeddingRequest,
        finish_class: FinishClass,
    ) -> TransportResponse:
        if isinstance(request, StructuredOutputRequest):
            return TransportResponse(
                finish_class=finish_class,
                content=None,
                input_tokens=request.estimated_input_tokens,
                output_tokens=0,
                cost_usd=0.0,
                latency_seconds=0.0,
                retryable=False,
            )
        return TransportResponse(
            finish_class=finish_class,
            input_tokens=request.estimated_input_tokens,
            cost_usd=0.0,
            latency_seconds=0.0,
            retryable=False,
        )

    async def _run_call(
        self,
        route_kind: RouteKind,
        request: StructuredOutputRequest | EmbeddingRequest,
    ) -> tuple[
        TransportResponse, int, str, FinishClass, InferenceProfile, BaseException | None
    ]:
        """Reserve budget, execute, reconcile, and return result metadata."""
        profile = self._snapshot_profile()
        route = self._resolve_route(route_kind, profile)
        self._reject_caller_overrides(request)
        self._check_kill_switches(request.task_type, profile)
        self._check_data_class(route, request.data_class.value, profile)
        self._check_residency(route, profile)

        if route_kind == RouteKind.CHAT and not route.structured_output_enabled:
            raise ProviderError("structured output is not enabled for this route")

        scope_keys = self._scope_keys(request.task_id, request.run_id)
        reserve_tokens, reserve_cost, reserve_time = self._compute_reserve_amounts(
            request
        )
        transport_request = TransportRequest(
            route_kind=route_kind,
            route=route,
            messages=getattr(request, "messages", []),
            schema=getattr(request, "output_schema", None),
            max_output_tokens=getattr(request, "max_output_tokens", 2048),
            texts=getattr(request, "texts", []),
            timeout_seconds=route.timeout_seconds,
        )
        if self.credential_resolver is not None:
            transport_request.credential = await self.credential_resolver.resolve(
                route.credential_ref
            )

        await self._reserve_budgets(
            route,
            profile,
            scope_keys,
            tokens=reserve_tokens,
            cost_usd=reserve_cost,
            time_seconds=reserve_time,
        )
        finish_class = FinishClass.SUCCESS
        attempt_count = 0
        response: TransportResponse | None = None
        error_message: str | None = None
        unexpected_error: BaseException | None = None

        try:
            response, attempt_count = await self._execute_with_retries(
                route, transport_request
            )
            if (
                route_kind == RouteKind.CHAT
                and isinstance(request, StructuredOutputRequest)
                and response.content is not None
            ):
                jsonschema.validate(
                    instance=response.content, schema=request.output_schema
                )
        except ProviderError as exc:
            finish_class = FinishClass(exc.finish_class or "provider_failure")
            error_message = str(exc)
            attempt_count = getattr(exc, "attempt_count", 0)
            response = self._failure_response(request, finish_class)
        except jsonschema.ValidationError as exc:
            finish_class = FinishClass.MALFORMED_RESPONSE
            error_message = f"schema validation failed: {exc.message}"
            response = self._failure_response(request, finish_class)
            unexpected_error = SchemaValidationError(error_message)
        except BudgetExceededError as exc:
            finish_class = FinishClass.BUDGET_EXCEEDED
            error_message = str(exc)
            response = self._failure_response(request, finish_class)
        except BaseException as exc:
            finish_class = FinishClass.PROVIDER_FAILURE
            error_message = f"unexpected inference error: {exc}"
            unexpected_error = exc
            # Leave response None for cancellation so the finally block releases
            # the reservation instead of committing usage.
            if not isinstance(exc, asyncio.CancelledError):
                response = self._failure_response(request, finish_class)
        finally:
            if response is None:
                # No usable response (e.g. cancellation before we set one).
                # Release the whole reservation; do not commit usage.
                try:
                    await self._release_budgets(
                        scope_keys,
                        reserved_tokens=reserve_tokens,
                        reserved_cost_usd=reserve_cost,
                        reserved_time_seconds=reserve_time,
                    )
                except Exception as exc:
                    if unexpected_error is None:
                        unexpected_error = exc
                    error_message = (error_message or "") + f"; release failed: {exc}"
            else:
                actual_tokens = response.input_tokens + response.output_tokens
                try:
                    await self._reconcile_budgets(
                        route,
                        profile,
                        scope_keys,
                        reserved_tokens=reserve_tokens,
                        reserved_cost_usd=reserve_cost,
                        reserved_time_seconds=reserve_time,
                        actual_tokens=actual_tokens,
                        actual_cost_usd=response.cost_usd,
                        actual_time_seconds=response.latency_seconds,
                    )
                except BudgetExceededError as exc:
                    finish_class = FinishClass.BUDGET_EXCEEDED
                    error_message = str(exc)
                    unexpected_error = unexpected_error or exc
                    try:
                        await self._release_budgets(
                            scope_keys,
                            reserved_tokens=reserve_tokens,
                            reserved_cost_usd=reserve_cost,
                            reserved_time_seconds=reserve_time,
                        )
                    except Exception as release_exc:
                        error_message = (
                            f"{error_message}; release failed: {release_exc}"
                        )
                except Exception as exc:
                    finish_class = FinishClass.PROVIDER_FAILURE
                    error_message = error_message or f"reconcile failed: {exc}"
                    # Do not store reconcile errors as unexpected errors; the
                    # public methods will raise a normal InferenceError instead.
                    try:
                        await self._release_budgets(
                            scope_keys,
                            reserved_tokens=reserve_tokens,
                            reserved_cost_usd=reserve_cost,
                            reserved_time_seconds=reserve_time,
                        )
                    except Exception as release_exc:
                        error_message = (
                            f"{error_message}; release failed: {release_exc}"
                        )

        if response is None:
            response = self._failure_response(request, finish_class)

        return (
            response,
            attempt_count,
            error_message or "",
            finish_class,
            profile,
            unexpected_error,
        )

    async def complete_structured(
        self, request: StructuredOutputRequest
    ) -> StructuredOutputResult:
        """Run a bounded structured chat completion through the profile route."""
        (
            response,
            attempt_count,
            error_message,
            finish_class,
            profile,
            unexpected_error,
        ) = await self._run_call(RouteKind.CHAT, request)

        route = self._resolve_route(RouteKind.CHAT, profile)
        record_id = _new_record_id()
        record = InferenceCallRecord(
            record_id=record_id,
            instance_id=self.instance_id,
            task_id=request.task_id,
            run_id=request.run_id,
            task_type=request.task_type,
            route_kind=RouteKind.CHAT,
            requested_model=route.model,
            resolved_model=route.model,
            resolved_provider=route.provider,
            resolved_endpoint=sanitize_endpoint(route.endpoint),
            profile_version=profile.profile_version,
            context_bundle_digest=request.context_bundle_digest,
            data_class=request.data_class.value,
            input_tokens=response.input_tokens,
            output_tokens=response.output_tokens,
            cost_usd=response.cost_usd,
            latency_seconds=response.latency_seconds,
            finish_class=finish_class,
            retry_count=attempt_count,
            error_code=finish_class.value
            if finish_class != FinishClass.SUCCESS
            else None,
        )
        await self.telemetry.emit(record)

        if unexpected_error is not None and not isinstance(
            unexpected_error,
            (ProviderError, BudgetExceededError, SchemaValidationError),
        ):
            raise unexpected_error
        if finish_class != FinishClass.SUCCESS:
            raise InferenceError(
                error_message or f"inference failed: {finish_class.value}",
                code=finish_class.value,
                error_class=_finish_class_to_error_class(finish_class),
                retryable=False,
                finish_class=finish_class.value,
            )

        return StructuredOutputResult(
            content=response.content,
            finish_class=finish_class,
            provider=route.provider,
            model=route.model,
            route_kind=RouteKind.CHAT,
            input_tokens=response.input_tokens,
            output_tokens=response.output_tokens,
            cost_usd=response.cost_usd,
            latency_seconds=response.latency_seconds,
            retry_count=attempt_count,
            record_id=record_id,
            profile_version=profile.profile_version,
        )

    async def embed(self, request: EmbeddingRequest) -> EmbeddingResult:
        """Run an embedding request through the profile embedding route."""
        (
            response,
            attempt_count,
            error_message,
            finish_class,
            profile,
            unexpected_error,
        ) = await self._run_call(RouteKind.EMBEDDING, request)

        route = self._resolve_route(RouteKind.EMBEDDING, profile)
        record_id = _new_record_id()
        record = InferenceCallRecord(
            record_id=record_id,
            instance_id=self.instance_id,
            task_id=request.task_id,
            run_id=request.run_id,
            task_type=request.task_type,
            route_kind=RouteKind.EMBEDDING,
            requested_model=route.model,
            resolved_model=route.model,
            resolved_provider=route.provider,
            resolved_endpoint=sanitize_endpoint(route.endpoint),
            profile_version=profile.profile_version,
            context_bundle_digest=request.context_bundle_digest,
            data_class=request.data_class.value,
            input_tokens=response.input_tokens,
            output_tokens=0,
            cost_usd=response.cost_usd,
            latency_seconds=response.latency_seconds,
            finish_class=finish_class,
            retry_count=attempt_count,
            error_code=finish_class.value
            if finish_class != FinishClass.SUCCESS
            else None,
        )
        await self.telemetry.emit(record)

        if unexpected_error is not None and not isinstance(
            unexpected_error, (ProviderError, BudgetExceededError)
        ):
            raise unexpected_error
        if finish_class != FinishClass.SUCCESS:
            raise InferenceError(
                error_message or f"inference failed: {finish_class.value}",
                code=finish_class.value,
                error_class=_finish_class_to_error_class(finish_class),
                retryable=False,
                finish_class=finish_class.value,
            )

        return EmbeddingResult(
            vectors=response.vectors,
            finish_class=finish_class,
            provider=route.provider,
            model=route.model,
            route_kind=RouteKind.EMBEDDING,
            input_tokens=response.input_tokens,
            cost_usd=response.cost_usd,
            latency_seconds=response.latency_seconds,
            retry_count=attempt_count,
            record_id=record_id,
            profile_version=profile.profile_version,
        )

    async def health(self) -> list[HealthStatus]:
        """Return health status for each configured route."""
        profile = self.activation.active
        if profile is None:
            return []
        results: list[HealthStatus] = []
        for route_kind, route in (
            (RouteKind.CHAT, profile.chat_route),
            (RouteKind.EMBEDDING, profile.embedding_route),
        ):
            if route is None:
                results.append(
                    HealthStatus(
                        route_kind=route_kind,
                        healthy=False,
                        reachable=False,
                        authorized=False,
                        reason="route not configured",
                    )
                )
                continue
            if not profile.enabled:
                results.append(
                    HealthStatus(
                        route_kind=route_kind,
                        healthy=False,
                        reachable=False,
                        authorized=False,
                        reason="profile disabled",
                    )
                )
                continue
            authorized = False
            if self.credential_resolver is not None:
                authorized = await self.credential_resolver.can_resolve(
                    route.credential_ref
                )
            results.append(
                HealthStatus(
                    route_kind=route_kind,
                    healthy=True,
                    reachable=True,
                    authorized=authorized,
                    reason=None,
                )
            )
        return results

    async def usage(self, task_id: str, run_id: str) -> dict[str, Any]:
        """Return current budget snapshots and call count for real scopes."""
        profile = self.activation.active
        scope_keys = self._scope_keys(task_id, run_id)
        snapshots = {}
        for scope, scope_key in scope_keys.items():
            snapshots[scope.value] = (
                await self.budget_store.snapshot(scope, scope_key)
            ).__dict__
        return {
            "instance_id": self.instance_id,
            "profile_version": profile.profile_version if profile else None,
            "task_id": task_id,
            "run_id": run_id,
            "budgets": snapshots,
            "call_count": len(self.telemetry.records),
        }


def _min_int_optional(a: int | None, b: int | None) -> int | None:
    if a is None:
        return b
    if b is None:
        return a
    return min(a, b)


def _min_float_optional(a: float | None, b: float | None) -> float | None:
    if a is None:
        return b
    if b is None:
        return a
    return min(a, b)


def _finish_class_to_error_class(finish_class: FinishClass) -> ErrorClass:
    mapping = {
        FinishClass.THROTTLE: ErrorClass.PROVIDER_THROTTLE,
        FinishClass.MALFORMED_RESPONSE: ErrorClass.MALFORMED_RESPONSE,
        FinishClass.TIMEOUT: ErrorClass.INFRASTRUCTURE_FAILURE,
        FinishClass.PROVIDER_FAILURE: ErrorClass.INFRASTRUCTURE_FAILURE,
        FinishClass.CONTENT_REJECTION: ErrorClass.PRODUCT_FAILURE,
        FinishClass.KILLED: ErrorClass.SECURITY_SIGNAL,
        FinishClass.BUDGET_EXCEEDED: ErrorClass.PRODUCT_FAILURE,
        FinishClass.SECURITY_DENIAL: ErrorClass.SECURITY_SIGNAL,
    }
    return mapping.get(finish_class, ErrorClass.UNKNOWN)
