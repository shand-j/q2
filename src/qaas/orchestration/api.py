"""Authenticated, instance-scoped FastAPI router for durable orchestration.

Implements the SPI paths from ``contracts/adapter-spi/v1/openapi.json`` plus
``approve`` and ``replay``. Every caller is authenticated, scoped to one
engagement instance, authorized by role, and recorded in an immutable
hash-chained audit log. Agents and inference fail closed in M0/M1.
"""

from __future__ import annotations

import base64
import binascii
import json
import time
from dataclasses import dataclass
from typing import Any, Protocol

from fastapi import APIRouter, FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import Field, ValidationError

from qaas.contracts.adapter_spi import (
    CancelRequest,
    MajorVersionRejectedError,
    ReconcileRequest,
    StartRequest,
    StatusRequest,
    check_adapter_version,
)
from qaas.contracts.canonical import canonical_sha256
from qaas.contracts.common import CONTRACT_VERSION, ContractModel, Identifier
from qaas.deployment.secrets import SigningContext
from qaas.orchestration.errors import (
    BudgetExceededError,
    CrossInstanceAccessError,
    EffectNotFoundError,
    FailClosedError,
    IdempotencyConflictError,
    InvalidPayloadError,
    InvalidTransitionError,
    OrchestrationError,
    RunNotFoundError,
    UnauthorizedRoleError,
    UnknownOutcomeError,
)
from qaas.orchestration.service import TemporalOrchestrationService


class UnauthenticatedError(OrchestrationError):
    """Raised when a bearer token is missing, malformed, expired, or invalid."""

    code = "unauthenticated"


class CallerContext(ContractModel):
    """Authenticated caller identity scoped to exactly one engagement instance."""

    subject: str = Field(min_length=1)
    instance_id: Identifier
    roles: list[str] = Field(min_length=1)
    policy_version: str = "1.1.0"


class Authenticator(Protocol):
    """Verifies an ``Authorization`` header into an instance-scoped caller."""

    async def authenticate(self, authorization: str | None) -> CallerContext:
        """Authenticate the bearer token or raise ``UnauthenticatedError``."""
        ...


@dataclass(frozen=True)
class TokenClaims:
    """Signed orchestration bearer token claims."""

    sub: str
    instance_id: str
    roles: tuple[str, ...]
    exp: int


class HmacBearerAuthenticator:
    """Verifies instance-scoped ``qaas1.<payload>.<hmac>`` bearer tokens."""

    def __init__(
        self,
        signing: SigningContext,
        *,
        expected_instance_id: str,
        clock: Any | None = None,
    ) -> None:
        """Initialize with the instance HMAC key and expected instance ID."""
        self._signing = signing
        self._expected_instance_id = expected_instance_id
        self._clock = clock or time.time

    @staticmethod
    def issue_token(signing: SigningContext, claims: TokenClaims) -> str:
        """Issue a signed token (used by control-plane login and tests)."""
        payload = json.dumps(
            {
                "sub": claims.sub,
                "instance_id": claims.instance_id,
                "roles": list(claims.roles),
                "exp": claims.exp,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        encoded = base64.urlsafe_b64encode(payload).rstrip(b"=").decode("ascii")
        signature = signing.sign(encoded)
        return f"qaas1.{encoded}.{signature}"

    async def authenticate(self, authorization: str | None) -> CallerContext:
        """Verify signature, expiry, and instance ownership."""
        if not authorization or not authorization.startswith("Bearer qaas1."):
            msg = "missing or malformed orchestration bearer token"
            raise UnauthenticatedError(msg)
        token = authorization.removeprefix("Bearer ").strip()
        parts = token.split(".")
        if len(parts) != 3:
            msg = "malformed token structure"
            raise UnauthenticatedError(msg)
        _, encoded, signature = parts
        if not self._signing.verify(encoded, signature):
            msg = "invalid token signature"
            raise UnauthenticatedError(msg)
        try:
            padded = encoded + "=" * (-len(encoded) % 4)
            raw = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")))
            claims = TokenClaims(
                sub=str(raw["sub"]),
                instance_id=str(raw["instance_id"]),
                roles=tuple(str(r) for r in raw["roles"]),
                exp=int(raw["exp"]),
            )
        except (ValueError, KeyError, TypeError, binascii.Error) as exc:
            msg = "invalid token payload"
            raise UnauthenticatedError(msg) from exc
        if claims.exp <= int(self._clock()):
            msg = "token expired"
            raise UnauthenticatedError(msg)
        if claims.instance_id != self._expected_instance_id:
            msg = "token is scoped to a different engagement instance"
            raise CrossInstanceAccessError(msg)
        try:
            return CallerContext(
                subject=claims.sub,
                instance_id=claims.instance_id,
                roles=list(claims.roles),
            )
        except ValidationError as exc:
            msg = "token claims missing subject or roles"
            raise UnauthenticatedError(msg) from exc


class StaticTokenAuthenticator:
    """Deterministic offline authenticator mapping opaque tokens to callers."""

    def __init__(self, tokens: dict[str, CallerContext]) -> None:
        """Initialize with a token-to-caller mapping."""
        self._tokens = dict(tokens)

    async def authenticate(self, authorization: str | None) -> CallerContext:
        """Resolve the bearer token or fail closed."""
        if not authorization or not authorization.startswith("Bearer "):
            msg = "missing bearer token"
            raise UnauthenticatedError(msg)
        token = authorization.removeprefix("Bearer ").strip()
        caller = self._tokens.get(token)
        if caller is None:
            msg = "unknown bearer token"
            raise UnauthenticatedError(msg)
        return caller


_START_ROLES = frozenset({"consultant_launcher", "temporal_worker"})
_READ_ROLES = frozenset(
    {"consultant_launcher", "human_reviewer", "temporal_worker", "policy_service"}
)
_CANCEL_ROLES = frozenset({"consultant_launcher", "human_reviewer", "temporal_worker"})
_APPROVE_ROLES = frozenset({"human_reviewer"})
_REPLAY_ROLES = frozenset({"consultant_launcher", "human_reviewer", "temporal_worker"})


def _authorize(caller: CallerContext, allowed: frozenset[str], *, action: str) -> None:
    if not set(caller.roles) & allowed:
        msg = f"caller {caller.subject} lacks role for {action}"
        raise UnauthorizedRoleError(msg)


def _check_reviewer_scope(
    service: TemporalOrchestrationService, caller: CallerContext
) -> None:
    reviewers = service.instance_config.reviewers
    if not reviewers:
        msg = "no reviewers configured for this instance; approval fails closed"
        raise UnauthorizedRoleError(msg)
    for reviewer in reviewers:
        if caller.subject in (reviewer.identity, reviewer.reviewer_id):
            if {"proposal:review", "run:approve"} & set(reviewer.scopes):
                return
            break
    msg = f"caller {caller.subject} is not an authorized reviewer for this instance"
    raise UnauthorizedRoleError(msg)


def _status_for_error(exc: Exception) -> int:
    if isinstance(exc, UnauthenticatedError):
        return 401
    if isinstance(
        exc, (CrossInstanceAccessError, UnauthorizedRoleError, FailClosedError)
    ):
        return 403
    if isinstance(exc, (RunNotFoundError, EffectNotFoundError)):
        return 404
    if isinstance(
        exc,
        (
            IdempotencyConflictError,
            InvalidTransitionError,
            BudgetExceededError,
            UnknownOutcomeError,
        ),
    ):
        return 409
    if isinstance(
        exc, (ValidationError, MajorVersionRejectedError, InvalidPayloadError)
    ):
        return 422
    if isinstance(exc, OrchestrationError):
        return 400
    return 500


def _error_response(exc: Exception) -> JSONResponse:
    status = _status_for_error(exc)
    code = (
        "contract_validation_failed"
        if isinstance(exc, ValidationError)
        else getattr(exc, "code", "internal_error")
    )
    return JSONResponse(
        status_code=status,
        content={"error": {"code": code, "message": str(exc)[:512]}},
    )


def build_orchestration_router(
    service: TemporalOrchestrationService,
    authenticator: Authenticator,
) -> APIRouter:
    """Build the authenticated ``/orchestration`` router for one instance."""
    router = APIRouter()

    async def _audit_error(
        caller: CallerContext,
        action: str,
        target_id: str,
        exc: Exception,
        raw: Any,
    ) -> None:
        status = _status_for_error(exc)
        await service.store.append_audit(
            instance_id=service.instance_id,
            actor=caller.subject,
            roles=caller.roles,
            action=action,
            target_id=target_id,
            outcome="denied" if status < 500 else "failed",
            reason=str(getattr(exc, "code", type(exc).__name__)),
            request_digest=canonical_sha256(
                {"action": action, "target_id": target_id, "request": raw}
            ),
            occurred_at=service.clock.now_iso(),
        )

    async def _caller(
        request: Request, action: str, target_id: str, allowed: frozenset[str]
    ) -> tuple[CallerContext | None, JSONResponse | None]:
        authenticated: CallerContext | None = None
        try:
            caller = await authenticator.authenticate(
                request.headers.get("authorization")
            )
            authenticated = caller
            if caller.instance_id != service.instance_id:
                msg = "caller instance does not match this control plane"
                raise CrossInstanceAccessError(msg)
            _authorize(caller, allowed, action=action)
            if action in ("run.approve", "run.reject"):
                _check_reviewer_scope(service, caller)
            return caller, None
        except Exception as exc:
            request_digest = canonical_sha256(
                {"action": action, "target_id": target_id, "denied": True}
            )
            await service.store.append_audit(
                instance_id=service.instance_id,
                actor=authenticated.subject if authenticated else "unauthenticated",
                roles=authenticated.roles if authenticated else [],
                action=action,
                target_id=target_id,
                outcome="denied",
                reason=str(getattr(exc, "code", type(exc).__name__)),
                request_digest=request_digest,
                occurred_at=service.clock.now_iso(),
            )
            return None, _error_response(exc)

    @router.post("/orchestration/start")
    async def start(request: Request) -> JSONResponse:
        """Idempotently start a deterministic run (FR-003-02)."""
        raw = await request.json()
        target = str(raw.get("payload", {}).get("run_spec", {}).get("run_id", "new"))
        caller, denied = await _caller(request, "run.start", target, _START_ROLES)
        if denied is not None:
            return denied
        assert caller is not None
        try:
            body = StartRequest.model_validate(raw)
            check_adapter_version(body.contract_version)
            if body.identity.instance_id != caller.instance_id:
                raise CrossInstanceAccessError("identity crosses instance boundary")
            result = await service.start(body, submitted_by=caller.subject)
            await service.store.append_audit(
                instance_id=service.instance_id,
                actor=caller.subject,
                roles=caller.roles,
                action="run.start",
                target_id=result.identity.run_id,
                outcome="allowed",
                reason=f"state={result.state}",
                request_digest=canonical_sha256(body.model_dump(mode="json")),
                occurred_at=service.clock.now_iso(),
            )
            return JSONResponse(content=result.model_dump(mode="json"))
        except Exception as exc:
            await _audit_error(caller, "run.start", target, exc, raw)
            return _error_response(exc)

    @router.post("/orchestration/status")
    async def status(request: Request) -> JSONResponse:
        """Query durable run status scoped to the caller's instance."""
        raw = await request.json()
        target = str(raw.get("identity", {}).get("run_id", "unknown"))
        caller, denied = await _caller(request, "run.status", target, _READ_ROLES)
        if denied is not None:
            return denied
        assert caller is not None
        try:
            body = StatusRequest.model_validate(raw)
            check_adapter_version(body.contract_version)
            if body.identity.instance_id != caller.instance_id:
                raise CrossInstanceAccessError("identity crosses instance boundary")
            result = await service.status(body)
            return JSONResponse(content=result.model_dump(mode="json"))
        except Exception as exc:
            await _audit_error(caller, "run.status", target, exc, raw)
            return _error_response(exc)

    @router.post("/orchestration/cancel")
    async def cancel(request: Request) -> JSONResponse:
        """Persist authorized cancellation and terminate active work (FR-003-06)."""
        raw = await request.json()
        target = str(raw.get("identity", {}).get("run_id", "unknown"))
        caller, denied = await _caller(request, "run.cancel", target, _CANCEL_ROLES)
        if denied is not None:
            return denied
        assert caller is not None
        try:
            body = CancelRequest.model_validate(raw)
            check_adapter_version(body.contract_version)
            if body.identity.instance_id != caller.instance_id:
                raise CrossInstanceAccessError("identity crosses instance boundary")
            result = await service.cancel(
                body, requested_by=caller.subject, roles=caller.roles
            )
            await service.store.append_audit(
                instance_id=service.instance_id,
                actor=caller.subject,
                roles=caller.roles,
                action="run.cancel",
                target_id=body.identity.run_id,
                outcome="allowed",
                reason=body.reason,
                request_digest=canonical_sha256(body.model_dump(mode="json")),
                occurred_at=service.clock.now_iso(),
            )
            return JSONResponse(content=result.model_dump(mode="json"))
        except Exception as exc:
            await _audit_error(caller, "run.cancel", target, exc, raw)
            return _error_response(exc)

    @router.post("/orchestration/reconcile")
    async def reconcile(request: Request) -> JSONResponse:
        """Reconcile unknown outcomes by original idempotency identity."""
        raw = await request.json()
        target = str(raw.get("identity", {}).get("run_id", "unknown"))
        caller, denied = await _caller(request, "run.reconcile", target, _START_ROLES)
        if denied is not None:
            return denied
        assert caller is not None
        try:
            body = ReconcileRequest.model_validate(raw)
            check_adapter_version(body.contract_version)
            if body.identity.instance_id != caller.instance_id:
                raise CrossInstanceAccessError("identity crosses instance boundary")
            result = await service.reconcile(body)
            await service.store.append_audit(
                instance_id=service.instance_id,
                actor=caller.subject,
                roles=caller.roles,
                action="run.reconcile",
                target_id=body.identity.run_id,
                outcome="allowed",
                reason=body.reason,
                request_digest=canonical_sha256(body.model_dump(mode="json")),
                occurred_at=service.clock.now_iso(),
            )
            return JSONResponse(content=result.model_dump(mode="json"))
        except Exception as exc:
            await _audit_error(caller, "run.reconcile", target, exc, raw)
            return _error_response(exc)

    @router.post("/orchestration/approve")
    async def approve(request: Request) -> JSONResponse:
        """Approve or reject a run waiting in WAITING_APPROVAL."""
        raw = await request.json()
        target = str(raw.get("run_id", "unknown"))
        decision = str(raw.get("decision", "approved"))
        action = "run.approve" if decision == "approved" else "run.reject"
        caller, denied = await _caller(request, action, target, _APPROVE_ROLES)
        if denied is not None:
            return denied
        assert caller is not None
        try:
            run = await service.approve(
                run_id=target,
                approver=caller.subject,
                approved=decision == "approved",
                reason=str(raw.get("reason", decision)),
                roles=caller.roles,
            )
            return JSONResponse(
                content={"run_id": run.run_id, "state": run.state.value}
            )
        except Exception as exc:
            await _audit_error(caller, action, target, exc, raw)
            return _error_response(exc)

    @router.post("/orchestration/replay")
    async def replay(request: Request) -> JSONResponse:
        """Replay a dormant run in a new attempt (terminal runs rejected)."""
        raw = await request.json()
        target = str(raw.get("run_id", "unknown"))
        caller, denied = await _caller(request, "run.replay", target, _REPLAY_ROLES)
        if denied is not None:
            return denied
        assert caller is not None
        try:
            run = await service.replay(
                run_id=target,
                caller=caller.subject,
                causation_id=str(raw.get("causation_id", "api-replay")),
                roles=caller.roles,
            )
            return JSONResponse(
                content={
                    "run_id": run.run_id,
                    "state": run.state.value,
                    "dormant": run.dormant,
                }
            )
        except Exception as exc:
            await _audit_error(caller, "run.replay", target, exc, raw)
            return _error_response(exc)

    @router.get("/orchestration/runs/{run_id}")
    async def get_run(run_id: str, request: Request) -> JSONResponse:
        """Fetch a run header scoped to the caller's instance."""
        caller, denied = await _caller(request, "run.status", run_id, _READ_ROLES)
        if denied is not None:
            return denied
        assert caller is not None
        try:
            run = await service.store.get_run(service.instance_id, run_id)
            if run is None:
                raise RunNotFoundError(f"run {run_id} not found")
            return JSONResponse(content=run.model_dump(mode="json"))
        except Exception as exc:
            await _audit_error(caller, "run.status", run_id, exc, {"run_id": run_id})
            return _error_response(exc)

    @router.get("/orchestration/runs/{run_id}/submissions")
    async def list_submissions(run_id: str, request: Request) -> JSONResponse:
        """List all original and duplicate submissions linked to a run."""
        caller, denied = await _caller(request, "run.status", run_id, _READ_ROLES)
        if denied is not None:
            return denied
        assert caller is not None
        try:
            subs = await service.store.list_submissions(service.instance_id, run_id)
            return JSONResponse(content=[s.model_dump(mode="json") for s in subs])
        except Exception as exc:
            return _error_response(exc)

    @router.get("/orchestration/runs/{run_id}/transitions")
    async def list_transitions(run_id: str, request: Request) -> JSONResponse:
        """List the immutable guarded transition history of a run."""
        caller, denied = await _caller(request, "run.status", run_id, _READ_ROLES)
        if denied is not None:
            return denied
        assert caller is not None
        try:
            history = await service.state.history(service.instance_id, run_id)
            return JSONResponse(content=[t.model_dump(mode="json") for t in history])
        except Exception as exc:
            return _error_response(exc)

    @router.get("/orchestration/runs/{run_id}/audit")
    async def list_audit(run_id: str, request: Request) -> JSONResponse:
        """List immutable hash-chained audit records for a run."""
        caller, denied = await _caller(request, "run.status", run_id, _READ_ROLES)
        if denied is not None:
            return denied
        assert caller is not None
        try:
            records = await service.store.list_audits(service.instance_id, run_id)
            return JSONResponse(content=[a.model_dump(mode="json") for a in records])
        except Exception as exc:
            return _error_response(exc)

    @router.get("/health")
    async def health(contract_version: str = "") -> JSONResponse:
        """Return SPI health enforcing the required ``contract_version``."""
        if not contract_version:
            return JSONResponse(
                status_code=422,
                content={
                    "error": {
                        "code": "missing_contract_version",
                        "message": "query parameter contract_version is required",
                    }
                },
            )
        try:
            check_adapter_version(contract_version)
        except MajorVersionRejectedError as exc:
            return _error_response(exc)
        result = await service.health(contract_version)
        return JSONResponse(
            status_code=200 if result.healthy else 503,
            content=result.model_dump(mode="json"),
        )

    @router.get("/healthz")
    async def healthz() -> JSONResponse:
        """Parameterless Railway liveness probe alias."""
        result = await service.health(CONTRACT_VERSION)
        return JSONResponse(
            status_code=200 if result.healthy else 503,
            content=result.model_dump(mode="json"),
        )

    return router


def create_app(
    service: TemporalOrchestrationService,
    authenticator: Authenticator,
) -> FastAPI:
    """Create a FastAPI application hosting the orchestration router."""
    app = FastAPI(title="QaaS Durable Orchestration API", version="1.1.0")
    app.include_router(build_orchestration_router(service, authenticator))
    return app


__all__ = [
    "Authenticator",
    "CallerContext",
    "HmacBearerAuthenticator",
    "StaticTokenAuthenticator",
    "TokenClaims",
    "UnauthenticatedError",
    "build_orchestration_router",
    "create_app",
]
