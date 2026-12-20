"""Mountable FastAPI router for PRD-006 webhook gateway, replay, and DLQ APIs."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Coroutine
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request, Response, status
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from pydantic import Field

from qaas.contracts.common import ContractModel
from qaas.events.errors import (
    EventAuthenticationError,
    EventNotFoundError,
    EventRateLimitedError,
    EventsError,
)
from qaas.events.models import EventStatus
from qaas.events.normalize import ManualEventInput, ScheduleTriggerInput
from qaas.events.redaction import DEFAULT_REDACTOR, GatewayRedactor
from qaas.events.service import EventGatewayService
from qaas.events.store import AcceptResult, EventStatusView
from qaas.orchestration.api import (
    Authenticator,
    CallerContext,
    UnauthenticatedError,
)

AuthenticateDep = Callable[[Request], Awaitable[CallerContext]]


def bearer_authenticate(authenticator: Authenticator) -> AuthenticateDep:
    """Adapt a PRD-003 ``Authenticator`` into the events router auth dependency."""

    async def _authenticate(request: Request) -> CallerContext:
        try:
            return await authenticator.authenticate(
                request.headers.get("authorization")
            )
        except UnauthenticatedError as exc:
            raise EventAuthenticationError(str(exc)) from None

    return _authenticate


class ReplayRequest(ContractModel):
    """Authenticated consultant replay request body."""

    reason: str = Field(
        default="consultant policy-corrected replay", min_length=1, max_length=512
    )


class KillSwitchRequest(ContractModel):
    """Source kill-switch toggle request body."""

    enabled: bool
    reason: str = Field(min_length=1, max_length=512)


async def _caller_from_state(request: Request) -> CallerContext:
    caller: CallerContext | None = getattr(request.state, "events_caller", None)
    if caller is None:
        raise EventAuthenticationError("missing authenticated caller context")
    return caller


CallerDep = Annotated[CallerContext, Depends(_caller_from_state)]


def _error_response(
    exc: Exception, *, redactor: GatewayRedactor = DEFAULT_REDACTOR
) -> JSONResponse:
    if isinstance(exc, EventsError):
        code = exc.code
        status_code = exc.status_code
        message = redactor.redact(str(exc))
    else:
        code = "internal_error"
        status_code = status.HTTP_500_INTERNAL_SERVER_ERROR
        message = "internal event gateway error"
    headers: dict[str, str] = {}
    if isinstance(exc, EventRateLimitedError):
        headers["Retry-After"] = str(max(1, int(exc.retry_after_seconds + 0.999)))
    return JSONResponse(
        status_code=status_code,
        content={"error": {"code": code, "message": message[:512]}},
        headers=headers,
    )


class EventsRoute(APIRoute):
    """Route class enforcing consultant auth on non-webhook endpoints."""

    def __init__(
        self,
        path: str,
        endpoint: Callable[..., Any],
        *,
        authenticate: AuthenticateDep,
        redactor: GatewayRedactor = DEFAULT_REDACTOR,
        **kwargs: Any,
    ) -> None:
        """Bind the injected authenticator to each route."""
        self._authenticate = authenticate
        self._redactor = redactor
        super().__init__(path, endpoint, **kwargs)

    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        """Authenticate consultant/API routes and translate ``EventsError``."""
        original = super().get_route_handler()
        is_webhook = self.path.endswith("/webhooks/{connection_id}")

        async def _handler(request: Request) -> Response:
            try:
                if not is_webhook:
                    request.state.events_caller = await self._authenticate(request)
                return await original(request)
            except UnauthenticatedError as exc:
                return _error_response(
                    EventAuthenticationError(str(exc)), redactor=self._redactor
                )
            except EventsError as exc:
                return _error_response(exc, redactor=self._redactor)

        return _handler


def create_events_router(
    service: EventGatewayService,
    *,
    authenticate: AuthenticateDep,
) -> APIRouter:
    """Build the instance-scoped ``/v1/events`` router for ``EventGatewayService``.

    Mount seam in the control plane (without editing PRD-003/005 routers)::

        app.include_router(
            create_events_router(
                events_service,
                authenticate=bearer_authenticate(authenticator),
            )
        )
    """
    router = APIRouter(
        prefix="/v1/events",
        tags=["events"],
        route_class=_route_class_for(authenticate, service.redactor),
    )

    @router.post(
        "/webhooks/{connection_id}",
        status_code=status.HTTP_202_ACCEPTED,
        response_model=AcceptResult,
    )
    async def receive_webhook(connection_id: str, request: Request) -> AcceptResult:
        return await service.handle_webhook(connection_id, request)

    @router.post(
        "/manual",
        status_code=status.HTTP_202_ACCEPTED,
        response_model=AcceptResult,
    )
    async def submit_manual(body: ManualEventInput, caller: CallerDep) -> AcceptResult:
        return await service.submit_manual(caller, body)

    @router.post(
        "/schedules/{schedule_id}/trigger",
        status_code=status.HTTP_202_ACCEPTED,
        response_model=AcceptResult,
    )
    async def trigger_schedule(
        schedule_id: str,
        caller: CallerDep,
        body: ScheduleTriggerInput | None = None,
    ) -> AcceptResult:
        return await service.trigger_schedule(
            caller, schedule_id, body or ScheduleTriggerInput()
        )

    @router.post(
        "/{event_id}/replay",
        status_code=status.HTTP_202_ACCEPTED,
    )
    async def replay_event(
        event_id: str, caller: CallerDep, body: ReplayRequest | None = None
    ) -> dict[str, Any]:
        replay = body or ReplayRequest()
        result = await service.replay_event(caller, event_id, reason=replay.reason)
        return result.model_dump(mode="json")

    @router.get("/dead-letters")
    async def list_dead_letters(
        caller: CallerDep,
        limit: Annotated[int, Query(ge=1, le=500)] = 100,
    ) -> list[dict[str, Any]]:
        service.authorize_consultant(caller, write=False)
        records = await service.store.list_dead_letters(
            service.instance_id, limit=limit
        )
        return [r.model_dump(mode="json") for r in records]

    @router.get("")
    async def list_events(
        caller: CallerDep,
        event_status: Annotated[EventStatus | None, Query(alias="status")] = None,
        limit: Annotated[int, Query(ge=1, le=500)] = 100,
    ) -> list[EventStatusView]:
        service.authorize_consultant(caller, write=False)
        return await service.store.list_events(
            service.instance_id, status=event_status, limit=limit
        )

    @router.get("/{event_id}")
    async def get_event(event_id: str, caller: CallerDep) -> EventStatusView:
        service.authorize_consultant(caller, write=False)
        view = await service.store.get_event(service.instance_id, event_id)
        if view is None:
            msg = f"event not found in this instance: {event_id}"
            raise EventNotFoundError(msg)
        return view

    @router.get("/{event_id}/audit")
    async def get_event_audit(event_id: str, caller: CallerDep) -> list[dict[str, Any]]:
        entries = await service.list_audits_for_event(caller, event_id)
        return [e.model_dump(mode="json") for e in entries]

    @router.post("/sources/{connection_id}/kill-switch")
    async def set_kill_switch(
        connection_id: str, body: KillSwitchRequest, caller: CallerDep
    ) -> dict[str, Any]:
        state = await service.set_source_enabled(
            caller,
            connection_id,
            enabled=body.enabled,
            reason=body.reason,
        )
        return state.model_dump(mode="json")

    return router


def _route_class_for(
    authenticate: AuthenticateDep, redactor: GatewayRedactor
) -> type[APIRoute]:
    class _BoundEventsRoute(EventsRoute):
        def __init__(
            self, path: str, endpoint: Callable[..., Any], **kwargs: Any
        ) -> None:
            super().__init__(
                path,
                endpoint,
                authenticate=authenticate,
                redactor=redactor,
                **kwargs,
            )

    return _BoundEventsRoute


__all__ = [
    "AuthenticateDep",
    "CallerDep",
    "EventsRoute",
    "KillSwitchRequest",
    "ReplayRequest",
    "bearer_authenticate",
    "create_events_router",
]
