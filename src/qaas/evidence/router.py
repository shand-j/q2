"""Mountable FastAPI router factory for the PRD-005 authenticated evidence API.

PRD-003 mounts ``build_evidence_router(service, authenticate=...)`` into the
control-plane FastAPI app. Authentication and instance resolution are injected
so client-supplied instance IDs are never trusted without verification.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Coroutine
from pathlib import Path
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request, Response, status
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from pydantic import BaseModel, ConfigDict, Field

from qaas.contracts.adapter_spi import Deadline, IdempotencyIdentity
from qaas.contracts.common import Identifier, RunStatus
from qaas.evidence.errors import (
    ArtifactTooLargeError,
    CrossInstanceAccessError,
    DigestMismatchError,
    EvidenceError,
    EvidenceImmutableError,
    EvidenceNotFoundError,
    ExportIntegrityError,
    ExportRootNotConfiguredError,
    HostileArtifactError,
    QuarantinedArtifactError,
    RetentionProtectedError,
    UnsupportedMediaTypeError,
    UploadConflictError,
    UploadNotFoundError,
    UploadStateError,
)
from qaas.evidence.export_restore import ExportManifest, RestoreReport
from qaas.evidence.models import HoldScope, HoldType
from qaas.evidence.registry import FINALIZE_PERMISSION
from qaas.evidence.retention import RetentionReport
from qaas.evidence.safety import redact_diagnostic
from qaas.evidence.service import (
    BUNDLE_READ_PERMISSION,
    PLAN_PERMISSION,
    RESTORE_PERMISSION,
    RETENTION_PERMISSION,
    WRITE_PERMISSION,
    EvidenceService,
)
from qaas.evidence.specs import RunEvidencePlan, ShardExecutionResult, StoredArtifact


class Principal(BaseModel):
    """Authenticated caller identity and granted evidence permissions."""

    model_config = ConfigDict(extra="forbid")

    subject: str = Field(min_length=1)
    instance_id: Identifier
    permissions: frozenset[str] = Field(default_factory=frozenset)


class StartUploadRequest(BaseModel):
    """Request body for starting or resuming an artifact upload."""

    model_config = ConfigDict(extra="forbid")

    identity: IdempotencyIdentity
    payload: dict[str, Any] = Field(default_factory=dict)


class FinalizeRunRequest(BaseModel):
    """Request body for finalizing a run attempt's EvidenceBundle."""

    model_config = ConfigDict(extra="forbid")

    ended_at: str
    requested_status: RunStatus = RunStatus.PASSED


class HoldRequest(BaseModel):
    """Request body for placing a legal, quarantine, security, or proposal hold."""

    model_config = ConfigDict(extra="forbid")

    scope: HoldScope
    target_id: str = Field(min_length=1)
    hold_type: HoldType
    reason: str = Field(min_length=1)


class ExportRequest(BaseModel):
    """Request body for exporting bundles to a controlled handover path."""

    model_config = ConfigDict(extra="forbid")

    evidence_ids: list[Identifier] = Field(min_length=1)
    destination: str = Field(min_length=1)
    include_quarantined: bool = False


class RestoreRequest(BaseModel):
    """Request body for restoring a portable export."""

    model_config = ConfigDict(extra="forbid")

    source: str = Field(min_length=1)
    target_instance_id: Identifier | None = None


AuthenticateDep = Callable[[Request], Awaitable[Principal]]


async def _principal_from_state(request: Request) -> Principal:
    principal: Principal | None = getattr(request.state, "evidence_principal", None)
    if principal is None:
        raise CrossInstanceAccessError("unauthenticated evidence request")
    return principal


PrincipalDep = Annotated[Principal, Depends(_principal_from_state)]


class EvidenceRoute(APIRoute):
    """Route class authenticating callers and mapping EvidenceError responses."""

    def __init__(
        self,
        path: str,
        endpoint: Callable[..., Any],
        *,
        authenticate: AuthenticateDep,
        max_chunk_bytes: int | None = None,
        **kwargs: Any,
    ) -> None:
        """Bind the router's injected authenticator to each route."""
        self._authenticate = authenticate
        self._max_chunk_bytes = max_chunk_bytes
        super().__init__(path, endpoint, **kwargs)

    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        """Authenticate the request and translate EvidenceError to HTTP."""
        original = super().get_route_handler()

        async def _handler(request: Request) -> Response:
            try:
                request.state.evidence_principal = await self._authenticate(request)
                if self._max_chunk_bytes is not None:
                    raw_length = request.headers.get("content-length")
                    if raw_length is not None:
                        try:
                            declared = int(raw_length)
                        except ValueError:
                            declared = -1
                        if declared < 0 or declared > self._max_chunk_bytes:
                            raise ArtifactTooLargeError(
                                "upload chunk exceeds maximum chunk size"
                            )
                return await original(request)
            except EvidenceError as exc:
                return _error_response(exc)

        return _handler


async def _read_bounded_chunk_body(request: Request, max_chunk_bytes: int) -> bytes:
    """Stream an upload body with an early byte cap, including chunked bodies."""
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > max_chunk_bytes:
            raise ArtifactTooLargeError("upload chunk exceeds maximum chunk size")
        chunks.append(chunk)
    return b"".join(chunks)


def _error_response(exc: EvidenceError) -> JSONResponse:
    code = status.HTTP_400_BAD_REQUEST
    if isinstance(exc, (EvidenceNotFoundError, UploadNotFoundError)):
        code = status.HTTP_404_NOT_FOUND
    elif isinstance(exc, ArtifactTooLargeError):
        code = status.HTTP_413_CONTENT_TOO_LARGE
    elif isinstance(exc, UnsupportedMediaTypeError):
        code = status.HTTP_415_UNSUPPORTED_MEDIA_TYPE
    elif isinstance(
        exc,
        (
            CrossInstanceAccessError,
            QuarantinedArtifactError,
            RetentionProtectedError,
            HostileArtifactError,
            DigestMismatchError,
            ExportIntegrityError,
            ExportRootNotConfiguredError,
        ),
    ):
        code = status.HTTP_403_FORBIDDEN
    elif isinstance(
        exc, (UploadConflictError, UploadStateError, EvidenceImmutableError)
    ):
        code = status.HTTP_409_CONFLICT
    return JSONResponse(
        status_code=code,
        content={
            "error": {
                "code": exc.code,
                "message": redact_diagnostic(str(exc)),
                "error_class": exc.error_class.value,
                "retryable": exc.retryable,
            }
        },
    )


def build_evidence_router(
    service: EvidenceService,
    *,
    authenticate: AuthenticateDep,
    export_root: Path | str | None = None,
) -> APIRouter:
    """Build the evidence API router with injected authentication and authorization.

    Export and restore endpoints fail closed unless ``export_root`` (here or on
    ``service``) or ``QAAS_EXPORT_ROOT`` is configured.
    """

    class _BoundEvidenceRoute(EvidenceRoute):
        def __init__(
            self, path: str, endpoint: Callable[..., Any], **kwargs: Any
        ) -> None:
            chunk_limit = (
                service.uploads.policy.max_chunk_bytes
                if path.endswith("/chunks")
                else None
            )
            super().__init__(
                path,
                endpoint,
                authenticate=authenticate,
                max_chunk_bytes=chunk_limit,
                **kwargs,
            )

    router = APIRouter(
        prefix="/v1/evidence",
        tags=["evidence"],
        route_class=_BoundEvidenceRoute,
    )

    def _require(actor: Principal, permission: str) -> None:
        if permission not in actor.permissions:
            msg = f"missing required permission: {permission}"
            raise CrossInstanceAccessError(msg)

    @router.post("/plans", status_code=status.HTTP_201_CREATED)
    async def create_plan(plan: RunEvidencePlan, actor: PrincipalDep) -> dict[str, Any]:
        """Create a run evidence plan bound to the actor's instance."""
        _require(actor, PLAN_PERMISSION)
        if plan.instance_id != actor.instance_id:
            raise CrossInstanceAccessError("plan instance differs from principal")
        created = await service.create_plan(
            plan, instance_id=actor.instance_id, permissions=actor.permissions
        )
        return created.model_dump(mode="json")

    @router.post(
        "/plans/{run_id}/{attempt}/shards", status_code=status.HTTP_204_NO_CONTENT
    )
    async def record_shard(
        run_id: Identifier,
        attempt: int,
        result: ShardExecutionResult,
        actor: PrincipalDep,
    ) -> Response:
        """Record a terminal shard classification."""
        _require(actor, PLAN_PERMISSION)
        await service.record_shard_result(
            instance_id=actor.instance_id,
            run_id=run_id,
            attempt=attempt,
            result=result,
            permissions=actor.permissions,
        )
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @router.post("/plans/{run_id}/{attempt}/finalize")
    async def finalize_run(
        run_id: Identifier,
        attempt: int,
        body: FinalizeRunRequest,
        actor: PrincipalDep,
    ) -> dict[str, Any]:
        """Finalize the EvidenceBundle for a run attempt."""
        _require(actor, FINALIZE_PERMISSION)
        bundle = await service.finalize_run(
            instance_id=actor.instance_id,
            run_id=run_id,
            attempt=attempt,
            ended_at=body.ended_at,
            requested_status=body.requested_status,
            permissions=actor.permissions,
        )
        return bundle.model_dump(mode="json")

    @router.get("/bundles/{evidence_id}")
    async def get_bundle(
        evidence_id: Identifier, actor: PrincipalDep
    ) -> dict[str, Any]:
        """Fetch a finalized EvidenceBundle."""
        _require(actor, BUNDLE_READ_PERMISSION)
        bundle = await service.get_bundle(
            instance_id=actor.instance_id,
            evidence_id=evidence_id,
            permissions=actor.permissions,
        )
        return bundle.model_dump(mode="json")

    @router.post("/bundles/{evidence_id}/allure")
    async def project_allure(
        evidence_id: Identifier, actor: PrincipalDep
    ) -> dict[str, Any]:
        """Build or return the replaceable Allure per-run projection."""
        _require(actor, BUNDLE_READ_PERMISSION)
        result = await service.project_allure(
            instance_id=actor.instance_id,
            evidence_id=evidence_id,
            permissions=actor.permissions,
        )
        return result.model_dump(mode="json")

    @router.post("/uploads/start", status_code=status.HTTP_202_ACCEPTED)
    async def start_upload(
        body: StartUploadRequest,
        actor: PrincipalDep,
    ) -> dict[str, Any]:
        """Start or resume an idempotent artifact upload."""
        _require(actor, WRITE_PERMISSION)
        result = await service.start_upload(
            instance_id=actor.instance_id,
            identity=body.identity,
            deadline=Deadline(timeout_seconds=300),
            payload=body.payload,
            permissions=actor.permissions,
        )
        return result.model_dump(mode="json")

    @router.put("/uploads/{upload_id}/chunks")
    async def write_chunk(
        upload_id: str,
        request: Request,
        actor: PrincipalDep,
        offset: Annotated[int, Query(ge=0)] = 0,
    ) -> dict[str, Any]:
        """Append a contiguous chunk to an in-progress upload."""
        data = await _read_bounded_chunk_body(
            request, service.uploads.policy.max_chunk_bytes
        )
        progress = await service.write_chunk(
            instance_id=actor.instance_id,
            upload_id=upload_id,
            offset=offset,
            data=data,
            permissions=actor.permissions,
        )
        return progress.model_dump(mode="json")

    @router.post("/uploads/{upload_id}/finalize")
    async def finalize_upload(upload_id: str, actor: PrincipalDep) -> dict[str, Any]:
        """Verify, sanitize, and finalize one logical artifact."""
        artifact: StoredArtifact = await service.finalize_upload(
            instance_id=actor.instance_id,
            upload_id=upload_id,
            permissions=actor.permissions,
        )
        return artifact.model_dump(mode="json")

    @router.get("/artifacts/{artifact_id}")
    async def read_artifact(
        artifact_id: Identifier,
        actor: PrincipalDep,
        inline: Annotated[bool, Query()] = False,
    ) -> Response:
        """Download a verified artifact with separate-origin safe headers."""
        download = await service.read_artifact(
            instance_id=actor.instance_id,
            artifact_id=artifact_id,
            permissions=actor.permissions,
            inline=inline,
        )
        return Response(content=download.content, headers=download.headers)

    @router.post("/holds", status_code=status.HTTP_201_CREATED)
    async def place_hold(body: HoldRequest, actor: PrincipalDep) -> dict[str, Any]:
        """Place a legal, quarantine, security, or proposal hold."""
        _require(actor, RETENTION_PERMISSION)
        hold = await service.registry.place_hold(
            instance_id=actor.instance_id,
            scope=body.scope,
            target_id=body.target_id,
            hold_type=body.hold_type,
            reason=body.reason,
            created_by=actor.subject,
        )
        return hold.model_dump(mode="json")

    @router.post("/retention/run")
    async def run_retention(
        actor: PrincipalDep,
    ) -> RetentionReport:
        """Evaluate and apply retention for the instance."""
        _require(actor, RETENTION_PERMISSION)
        return await service.run_retention(
            instance_id=actor.instance_id, permissions=actor.permissions
        )

    @router.post("/exports", status_code=status.HTTP_201_CREATED)
    async def export_bundles(
        body: ExportRequest, actor: PrincipalDep
    ) -> ExportManifest:
        """Export bundles and original objects independently of Allure."""
        return await service.export_bundles(
            instance_id=actor.instance_id,
            evidence_ids=body.evidence_ids,
            destination=Path(body.destination),
            permissions=actor.permissions,
            include_quarantined=body.include_quarantined,
            export_root=export_root,
        )

    @router.post("/restores")
    async def restore_export(
        body: RestoreRequest, actor: PrincipalDep
    ) -> RestoreReport:
        """Restore and verify a portable export into the caller's instance."""
        _require(actor, RESTORE_PERMISSION)
        if (
            body.target_instance_id is not None
            and body.target_instance_id != actor.instance_id
        ):
            raise CrossInstanceAccessError(
                "target_instance_id differs from principal instance"
            )
        return await service.restore_export(
            source=Path(body.source),
            permissions=actor.permissions,
            instance_id=actor.instance_id,
            target_instance_id=body.target_instance_id,
            export_root=export_root,
        )

    return router


__all__ = [
    "AuthenticateDep",
    "EvidenceRoute",
    "Principal",
    "PrincipalDep",
    "build_evidence_router",
]
