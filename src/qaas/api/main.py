"""Uvicorn entrypoint (``qaas.api.main:app``) for the orchestration control API."""

from __future__ import annotations

import json
import logging
import os
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncEngine
from temporalio.client import Client

from qaas.api.config import (
    RuntimeSettings,
    build_orchestration_service,
    load_authenticator,
    load_runtime_settings,
    redact_log_text,
    redacted_runtime_summary,
    resolve_task_queue,
    temporal_client_options,
)
from qaas.orchestration.api import Authenticator
from qaas.orchestration.api import create_app as create_orchestration_app
from qaas.orchestration.db import build_async_engine
from qaas.orchestration.ports import EffectProvider
from qaas.orchestration.service import (
    TemporalClientWorkflowStarter,
    TemporalOrchestrationService,
    WorkflowStarter,
)
from qaas.orchestration.telemetry import OrchestrationTelemetry, configure_from_env

logger = logging.getLogger("qaas.api.main")

TemporalClientFactory = Callable[..., Awaitable[Any]]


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
) -> FastAPI:
    """Build the control-plane FastAPI app from fail-closed environment config.

    Args:
        env: Environment mapping (defaults to ``os.environ``).
        service: Optional pre-built orchestration service override.
        authenticator: Optional pre-built authenticator override.
        engine: Optional async SQLAlchemy engine override.
        provider: Optional ``EffectProvider`` override.
        workflow_starter: Optional workflow starter; when omitted, a Temporal
            client workflow starter is installed during ASGI lifespan startup.
        temporal_client: Optional connected/lazy Temporal client override.
        temporal_client_factory: Factory used to construct the Temporal client.
        telemetry: Optional telemetry override (defaults to env-configured OTLP).

    Returns:
        FastAPI application exposing ``/orchestration/*``, ``/health``, and
        ``/healthz`` with no secret material in health responses or logs.

    Raises:
        ConfigValidationError: If required configuration is missing or unsafe.
    """
    source = dict(os.environ if env is None else env)
    settings = load_runtime_settings(source)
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
    app = create_orchestration_app(resolved_service, resolved_authenticator)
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
    )
    return app


def create_app(
    service: TemporalOrchestrationService | None = None,
    authenticator: Authenticator | None = None,
    **kwargs: Any,
) -> FastAPI:
    """Create the ASGI app, either from injected dependencies or environment.

    With both ``service`` and ``authenticator`` supplied, no environment
    validation is performed (pure dependency-injection seam for tests).
    Otherwise configuration is loaded fail-closed from ``os.environ``.
    """
    if service is not None and authenticator is not None:
        return create_orchestration_app(service, authenticator)
    return create_app_from_env(service=service, authenticator=authenticator, **kwargs)


app = create_app()

__all__ = ["app", "create_app", "create_app_from_env"]
