"""Uvicorn entrypoint (``qaas.api.main:app``) for the orchestration control API.

Evidence API least-privilege role mapping (``/v1/evidence/*``; strictly aligned
with ``governance/action-matrix.yaml`` and ``orchestration/api.py``):

- Read-only (``viewer``, ``human_reviewer``, ``consultant_launcher``):
  ``evidence:read``, ``artifact:read``. Human launchers and reviewers can read
  bundles and verified artifacts but can never author plans, upload artifacts,
  record shard results, or finalize bundles over HTTP.
- Bundle-read only (``policy_service``): ``evidence:read`` only (matrix grants
  only ``egress.approve_destination``; no raw artifact byte download).
- Internal worker authoring (``temporal_worker``): read permissions plus
  ``evidence:write``, ``artifact:write``, ``artifact:finalize``,
  ``evidence:finalize`` (matching matrix ``artifact.upload``). Never receives
  retention, holds, export, or restore permissions.
- Fail-closed empty set (HTTP 403): ``sandbox_broker``, ``sandbox_runner``
  (matrix runner upload uses destination-scoped short-lived S3 URLs, not the
  control-plane HTTP upload API), ``acceptance_service``, ``knowledge_steward``,
  ``proposal_agent``, unbacked public aliases ``operator``/``admin``, and any
  unknown role. ``admin`` holds no retention/export/restore privilege in
  ``action-matrix.yaml`` or ``orchestration/api.py``, so it is never granted
  ``artifact:retention``, ``evidence:export``, or ``evidence:restore``.
- ``Principal.instance_id`` always comes from the authenticated token and is
  additionally checked against the control plane's instance ID.
"""

from __future__ import annotations

import json
import logging
import os
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncEngine
from temporalio.client import Client

from qaas.api.config import (
    RuntimeSettings,
    build_evidence_runtime_for_settings,
    build_orchestration_service,
    load_authenticator,
    load_runtime_settings,
    redact_log_text,
    redacted_runtime_summary,
    resolve_task_queue,
    temporal_client_options,
)
from qaas.documentation import DocumentationLibrary, build_documentation_router
from qaas.evidence.errors import CrossInstanceAccessError as EvidenceAccessDeniedError
from qaas.evidence.registry import FINALIZE_PERMISSION, READ_PERMISSION
from qaas.evidence.router import (
    AuthenticateDep,
    build_evidence_router,
)
from qaas.evidence.router import Principal as EvidencePrincipal
from qaas.evidence.service import (
    BUNDLE_READ_PERMISSION,
    FINALIZE_ARTIFACT_PERMISSION,
    PLAN_PERMISSION,
    WRITE_PERMISSION,
    EvidenceService,
)
from qaas.orchestration.api import Authenticator, UnauthenticatedError
from qaas.orchestration.api import create_app as create_orchestration_app
from qaas.orchestration.db import build_async_engine
from qaas.orchestration.errors import (
    CrossInstanceAccessError,
    OrchestrationError,
    UnauthorizedRoleError,
)
from qaas.orchestration.evidence_bridge import (
    EVIDENCE_MODE_DISABLED,
    EVIDENCE_MODE_REQUIRED,
    EvidenceRuntime,
    resolve_evidence_mode,
)
from qaas.orchestration.ports import EffectProvider
from qaas.orchestration.service import (
    TemporalClientWorkflowStarter,
    TemporalOrchestrationService,
    WorkflowStarter,
)
from qaas.orchestration.telemetry import OrchestrationTelemetry, configure_from_env

logger = logging.getLogger("qaas.api.main")

TemporalClientFactory = Callable[..., Awaitable[Any]]

_VIEWER_EVIDENCE_PERMISSIONS = frozenset({BUNDLE_READ_PERMISSION, READ_PERMISSION})
_BUNDLE_READ_EVIDENCE_PERMISSIONS = frozenset({BUNDLE_READ_PERMISSION})
_WORKER_EVIDENCE_PERMISSIONS = _VIEWER_EVIDENCE_PERMISSIONS | frozenset(
    {
        PLAN_PERMISSION,
        WRITE_PERMISSION,
        FINALIZE_ARTIFACT_PERMISSION,
        FINALIZE_PERMISSION,
    }
)

EVIDENCE_ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "viewer": _VIEWER_EVIDENCE_PERMISSIONS,
    "human_reviewer": _VIEWER_EVIDENCE_PERMISSIONS,
    "consultant_launcher": _VIEWER_EVIDENCE_PERMISSIONS,
    "policy_service": _BUNDLE_READ_EVIDENCE_PERMISSIONS,
    "temporal_worker": _WORKER_EVIDENCE_PERMISSIONS,
}
DOCUMENTATION_ROLES = frozenset(
    {
        "viewer",
        "human_reviewer",
        "consultant_launcher",
        "ops_responder",
        "security_responder",
        "release_manager",
        "incident_commander",
    }
)


def evidence_permissions_for_roles(roles: Sequence[str]) -> frozenset[str]:
    """Map caller roles to least-privilege evidence permissions by allowlist."""
    granted: frozenset[str] = frozenset()
    for role in roles:
        granted = granted | EVIDENCE_ROLE_PERMISSIONS.get(role, frozenset())
    return granted


def _build_evidence_authenticate(
    authenticator: Authenticator,
    *,
    expected_instance_id: str | None,
) -> AuthenticateDep:
    """Adapt orchestration ``Authenticator`` to evidence router ``Principal``."""

    async def _authenticate(request: Request) -> EvidencePrincipal:
        try:
            caller = await authenticator.authenticate(
                request.headers.get("authorization")
            )
        except UnauthenticatedError:
            raise HTTPException(status_code=401, detail="unauthenticated") from None
        except (CrossInstanceAccessError, UnauthorizedRoleError):
            raise EvidenceAccessDeniedError(
                "caller scope does not match this control plane"
            ) from None
        except OrchestrationError as exc:
            raise HTTPException(status_code=401, detail="unauthenticated") from exc

        if (
            expected_instance_id is not None
            and caller.instance_id != expected_instance_id
        ):
            raise EvidenceAccessDeniedError(
                "caller instance does not match control plane instance"
            )
        return EvidencePrincipal(
            subject=caller.subject,
            instance_id=caller.instance_id,
            permissions=evidence_permissions_for_roles(caller.roles),
        )

    return _authenticate


def _build_documentation_authenticate(
    authenticator: Authenticator,
    *,
    expected_instance_id: str,
) -> Callable[[Request], Awaitable[Any]]:
    """Require a same-instance bearer token with a documentation reader role."""

    async def _authenticate(request: Request) -> Any:
        try:
            caller = await authenticator.authenticate(
                request.headers.get("authorization")
            )
        except UnauthenticatedError:
            raise HTTPException(status_code=401, detail="unauthenticated") from None
        except (CrossInstanceAccessError, UnauthorizedRoleError):
            raise HTTPException(
                status_code=403, detail="documentation access denied"
            ) from None
        except OrchestrationError as exc:
            raise HTTPException(status_code=401, detail="unauthenticated") from exc
        if caller.instance_id != expected_instance_id:
            raise HTTPException(status_code=403, detail="documentation access denied")
        if not set(caller.roles) & DOCUMENTATION_ROLES:
            raise HTTPException(status_code=403, detail="documentation access denied")
        return caller

    return _authenticate


def _install_documentation(
    app: FastAPI,
    *,
    authenticator: Authenticator,
    expected_instance_id: str | None,
    documentation_root: str | None,
) -> None:
    if getattr(app.state, "_documentation_router_mounted", False):
        return
    if not expected_instance_id:
        raise ValueError("documentation requires an explicit control-plane instance ID")
    library = DocumentationLibrary(documentation_root)
    app.state.documentation_library = library
    app.include_router(
        build_documentation_router(
            library,
            instance_id=expected_instance_id,
            authenticate=_build_documentation_authenticate(
                authenticator,
                expected_instance_id=expected_instance_id,
            ),
        )
    )
    app.state._documentation_router_mounted = True
    app.openapi_schema = None


def _install_healthz_with_evidence(app: FastAPI, evidence_mode: str) -> None:
    """Add ``evidence_mode`` to ``/healthz`` JSON responses via middleware.

    Works regardless of FastAPI lazy ``_IncludedRouter`` route nesting and
    leaves ``/health`` SPI ``HealthResult`` payloads untouched.
    """
    if getattr(app.state, "_evidence_mode_middleware_installed", False):
        return
    app.state._evidence_mode_middleware_installed = True

    def _chunk_bytes(chunk: Any) -> bytes:
        return chunk.encode("utf-8") if isinstance(chunk, str) else bytes(chunk)

    async def _healthz_evidence_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        response = await call_next(request)
        body_iterator = getattr(response, "body_iterator", None)
        if (
            request.method == "GET"
            and request.url.path == "/healthz"
            and body_iterator is not None
        ):
            chunks = [_chunk_bytes(chunk) async for chunk in body_iterator]
            raw_body = b"".join(chunks)
            try:
                data = json.loads(raw_body.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                return Response(
                    content=raw_body,
                    status_code=response.status_code,
                    media_type=response.media_type,
                )
            if isinstance(data, dict):
                data["evidence_mode"] = evidence_mode
                return JSONResponse(
                    status_code=response.status_code,
                    content=data,
                )
            return Response(
                content=raw_body,
                status_code=response.status_code,
                media_type=response.media_type,
            )
        return response

    app.middleware("http")(_healthz_evidence_middleware)


def _install_evidence_and_health(
    app: FastAPI,
    *,
    authenticator: Authenticator,
    evidence_service: EvidenceService | None,
    evidence_mode: str,
    expected_instance_id: str | None,
) -> None:
    app.state.evidence_mode = evidence_mode
    app.state.evidence_service = evidence_service
    _install_healthz_with_evidence(app, evidence_mode)
    if evidence_service is not None and not getattr(
        app.state, "_evidence_router_mounted", False
    ):
        evidence_router = build_evidence_router(
            evidence_service,
            authenticate=_build_evidence_authenticate(
                authenticator,
                expected_instance_id=expected_instance_id,
            ),
            export_root=evidence_service.export_root,
        )
        # build_evidence_router already carries prefix="/v1/evidence"; passing
        # prefix="/v1/evidence" again would mount at /v1/evidence/v1/evidence/*.
        app.include_router(evidence_router)
        app.state._evidence_router_mounted = True
        app.openapi_schema = None


def _emit_log(
    level: int, event: str, *, secrets: tuple[str, ...] = (), **fields: Any
) -> None:
    payload = json.dumps({"event": event, **fields}, sort_keys=True, default=str)
    logger.log(level, "%s", redact_log_text(payload, secrets))


def _attach_lifespan(
    app: FastAPI,
    *,
    settings: RuntimeSettings | None,
    env: Mapping[str, str],
    engine: AsyncEngine | None,
    dispose_engine: bool,
    service: TemporalOrchestrationService,
    manage_workflow_starter: bool,
    temporal_client: Any | None,
    temporal_client_factory: TemporalClientFactory,
    evidence_runtime: EvidenceRuntime | None = None,
) -> None:
    previous_lifespan = app.router.lifespan_context

    @asynccontextmanager
    async def lifespan(lifespan_app: FastAPI) -> AsyncIterator[Any]:
        async with previous_lifespan(lifespan_app) as state:
            try:
                if manage_workflow_starter:
                    client = temporal_client or await temporal_client_factory(
                        **temporal_client_options(env, lazy=True)
                    )
                    service.workflow_starter = TemporalClientWorkflowStarter(
                        client,
                        task_queue=resolve_task_queue(env),
                    )
                if settings is not None:
                    _emit_log(
                        logging.INFO,
                        "control_api_started",
                        secrets=settings.secret_values,
                        **redacted_runtime_summary(settings, env),
                    )
                yield state
            finally:
                if evidence_runtime is not None:
                    await evidence_runtime.aclose()
                if dispose_engine and engine is not None:
                    await engine.dispose()
                aclose = getattr(service.provider, "aclose", None)
                if callable(aclose):
                    await aclose()
                if settings is not None:
                    _emit_log(
                        logging.INFO,
                        "control_api_stopped",
                        secrets=settings.secret_values,
                        instance_id=settings.instance_id,
                    )

    app.router.lifespan_context = lifespan


def create_app_from_env(
    env: Mapping[str, str] | None = None,
    *,
    service: TemporalOrchestrationService | None = None,
    authenticator: Authenticator | None = None,
    engine: AsyncEngine | None = None,
    provider: EffectProvider | None = None,
    workflow_starter: WorkflowStarter | None = None,
    temporal_client: Any | None = None,
    temporal_client_factory: TemporalClientFactory = Client.connect,
    telemetry: OrchestrationTelemetry | None = None,
    evidence_service: EvidenceService | None = None,
    evidence_mode: str | None = None,
    documentation_root: str | None = None,
) -> FastAPI:
    """Build the control-plane FastAPI app from fail-closed environment config.

    When ``QAAS_EVIDENCE_MODE=required`` (or ``evidence_service`` is injected),
    mounts ``EvidenceService`` router under ``/v1/evidence`` and reports
    ``evidence_mode`` on ``/healthz``. In ``required`` mode construction is pure
    config/object wiring (no startup DB DDL, S3, broker, or Temporal network I/O).

    Raises:
        ConfigValidationError: If required configuration is missing or unsafe.
    """
    source = dict(os.environ if env is None else env)
    settings = load_runtime_settings(source)
    if evidence_mode is not None:
        validated_mode = resolve_evidence_mode({"QAAS_EVIDENCE_MODE": evidence_mode})
        settings = RuntimeSettings(
            instance_config=settings.instance_config,
            database_url=settings.database_url,
            environment=settings.environment,
            test_mode=settings.test_mode,
            evidence_mode=validated_mode,
        )
    resolved_engine = engine or build_async_engine(settings.database_url)
    resolved_service = service or build_orchestration_service(
        settings,
        engine=resolved_engine,
        env=source,
        provider=provider,
        workflow_starter=workflow_starter,
        telemetry=telemetry or configure_from_env(source),
    )
    resolved_authenticator = authenticator or load_authenticator(settings, source)

    owned_evidence_runtime: EvidenceRuntime | None = (
        getattr(resolved_service, "evidence_runtime", None) if service is None else None
    )
    resolved_evidence_service = evidence_service or getattr(
        resolved_service, "evidence_service", None
    )
    if (
        settings.evidence_mode == EVIDENCE_MODE_REQUIRED
        and evidence_service is None
        and resolved_evidence_service is None
    ):
        runtime = build_evidence_runtime_for_settings(
            settings,
            engine=resolved_engine,
            env=source,
            provider=resolved_service.provider,
        )
        if runtime is not None:
            owned_evidence_runtime = runtime
            resolved_evidence_service = runtime.service
            resolved_service.evidence_runtime = runtime
            resolved_service.evidence_service = runtime.service
            resolved_service.set_evidence_recorder(runtime.recorder)

    app = create_orchestration_app(resolved_service, resolved_authenticator)
    _install_evidence_and_health(
        app,
        authenticator=resolved_authenticator,
        evidence_service=resolved_evidence_service,
        evidence_mode=settings.evidence_mode,
        expected_instance_id=settings.instance_id,
    )
    _install_documentation(
        app,
        authenticator=resolved_authenticator,
        expected_instance_id=settings.instance_id,
        documentation_root=documentation_root or source.get("QAAS_DOCS_ROOT"),
    )
    _attach_lifespan(
        app,
        settings=settings,
        env=source,
        engine=resolved_engine,
        dispose_engine=engine is None,
        service=resolved_service,
        manage_workflow_starter=workflow_starter is None,
        temporal_client=temporal_client,
        temporal_client_factory=temporal_client_factory,
        evidence_runtime=owned_evidence_runtime,
    )
    return app


def create_app(
    service: TemporalOrchestrationService | None = None,
    authenticator: Authenticator | None = None,
    *,
    evidence_service: EvidenceService | None = None,
    evidence_mode: str | None = None,
    documentation_root: str | None = None,
    **kwargs: Any,
) -> FastAPI:
    """Create the ASGI app, either from injected dependencies or environment.

    With both ``service`` and ``authenticator`` supplied, no environment
    validation is performed (pure dependency-injection seam for tests); when
    ``evidence_service`` is supplied there the evidence router is mounted too.
    Otherwise configuration is loaded fail-closed from ``os.environ``.
    """
    if service is not None and authenticator is not None:
        mode = (
            resolve_evidence_mode({"QAAS_EVIDENCE_MODE": evidence_mode})
            if evidence_mode is not None
            else (
                EVIDENCE_MODE_REQUIRED
                if evidence_service is not None
                else EVIDENCE_MODE_DISABLED
            )
        )
        app = create_orchestration_app(service, authenticator)
        expected_id = getattr(service, "instance_id", None)
        _install_evidence_and_health(
            app,
            authenticator=authenticator,
            evidence_service=evidence_service,
            evidence_mode=mode,
            expected_instance_id=(
                expected_id if isinstance(expected_id, str) else None
            ),
        )
        _install_documentation(
            app,
            authenticator=authenticator,
            expected_instance_id=expected_id if isinstance(expected_id, str) else None,
            documentation_root=documentation_root,
        )
        return app
    return create_app_from_env(
        service=service,
        authenticator=authenticator,
        evidence_service=evidence_service,
        evidence_mode=evidence_mode,
        documentation_root=documentation_root,
        **kwargs,
    )


app = create_app()

__all__ = [
    "DOCUMENTATION_ROLES",
    "EVIDENCE_ROLE_PERMISSIONS",
    "app",
    "create_app",
    "create_app_from_env",
    "evidence_permissions_for_roles",
]
