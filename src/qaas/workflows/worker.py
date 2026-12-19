"""Temporal worker entrypoint (``python -m qaas.workflows.worker``).

Constructs the PostgreSQL-backed ``SqlAlchemyOrchestrationStore``,
``TemporalOrchestrationService``, ``OrchestrationActivities``, and
``temporalio.worker.Worker`` on the configured task queue, failing closed on
invalid M0/M1 configuration and shutting down gracefully on SIGTERM/SIGINT.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import signal
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from sqlalchemy.ext.asyncio import AsyncEngine
from temporalio.client import Client
from temporalio.worker import Worker

from qaas.api.config import (
    RuntimeSettings,
    build_evidence_runtime_for_settings,
    build_orchestration_service,
    load_broker_provider_config,
    load_runtime_settings,
    redact_log_text,
    redacted_runtime_summary,
    resolve_task_queue,
    temporal_client_options,
)
from qaas.deployment.errors import ConfigValidationError, MissingScopedTokenError
from qaas.orchestration.db import build_async_engine
from qaas.orchestration.evidence_bridge import (
    EVIDENCE_MODE_REQUIRED,
    EvidenceRuntime,
)
from qaas.orchestration.ports import EffectProvider
from qaas.orchestration.service import (
    TemporalClientWorkflowStarter,
    TemporalOrchestrationService,
)
from qaas.orchestration.temporal_activities import OrchestrationActivities
from qaas.orchestration.temporal_workflows import (
    DeterministicRunWorkflow,
    OrphanReconcilerWorkflow,
)

logger = logging.getLogger("qaas.workflows.worker")

DEFAULT_CONNECT_TIMEOUT = timedelta(seconds=10)

TemporalClientFactory = Callable[..., Awaitable[Any]]
WorkerFactory = Callable[..., Any]


@dataclass
class WorkerRuntime:
    """Constructed worker dependencies for one engagement instance."""

    settings: RuntimeSettings
    engine: AsyncEngine
    dispose_engine: bool
    service: TemporalOrchestrationService
    client: Any
    worker: Any
    task_queue: str
    evidence_runtime: EvidenceRuntime | None = None


def orchestration_activity_handlers(
    activities: OrchestrationActivities,
) -> list[Callable[..., Any]]:
    """Return every policy-checked activity registered on the Temporal worker."""
    return [
        activities.policy_check,
        activities.check_capacity,
        activities.open_wait,
        activities.resolve_wait,
        activities.provision_shard,
        activities.execute_shard,
        activities.mark_executing,
        activities.finalize_run,
        activities.cancel_run_work,
        activities.reconcile_orphans,
        activities.notify_run,
        activities.inference,
        activities.proposal_write,
    ]


def _emit_log(
    level: int, event: str, *, secrets: tuple[str, ...] = (), **fields: Any
) -> None:
    payload = json.dumps({"event": event, **fields}, sort_keys=True, default=str)
    logger.log(level, "%s", redact_log_text(payload, secrets))


async def build_worker_runtime(
    env: Mapping[str, str] | None = None,
    *,
    client: Any | None = None,
    provider: EffectProvider | None = None,
    engine: AsyncEngine | None = None,
    temporal_client_factory: TemporalClientFactory = Client.connect,
    worker_factory: WorkerFactory = Worker,
) -> WorkerRuntime:
    """Validate config and construct the store, service, activities, and worker.

    Configuration is validated before any network connection is attempted.
    When no ``client`` is injected, Temporal is connected eagerly so an
    unreachable server or invalid TLS/namespace config fails startup fast.
    """
    source = dict(os.environ if env is None else env)
    settings = load_runtime_settings(source)
    if provider is None:
        # Validate broker URL/token reference before opening engine or Temporal
        # connections so bad broker config exits 2 (worker_startup_refused).
        load_broker_provider_config(settings, source)
    resolved_engine = engine or build_async_engine(settings.database_url)
    task_queue = resolve_task_queue(source)
    evidence_runtime: EvidenceRuntime | None = None
    try:
        if settings.evidence_mode == EVIDENCE_MODE_REQUIRED:
            # Build evidence runtime (S3 client with explicit creds, SQL store,
            # recorder) before Temporal connect so bad S3/export config fails
            # closed fast without opening Temporal connections.
            evidence_runtime = build_evidence_runtime_for_settings(
                settings,
                engine=resolved_engine,
                env=source,
                provider=provider,
            )
        resolved_client = (
            client
            if client is not None
            else await temporal_client_factory(
                **temporal_client_options(source, lazy=False),
                connect_timeout=DEFAULT_CONNECT_TIMEOUT,
            )
        )
        service = build_orchestration_service(
            settings,
            engine=resolved_engine,
            env=source,
            provider=provider,
            workflow_starter=TemporalClientWorkflowStarter(
                resolved_client,
                task_queue=task_queue,
            ),
            evidence_runtime=evidence_runtime,
        )
        worker = worker_factory(
            resolved_client,
            task_queue=task_queue,
            workflows=[DeterministicRunWorkflow, OrphanReconcilerWorkflow],
            activities=orchestration_activity_handlers(service.activities),
        )
    except BaseException:
        if evidence_runtime is not None:
            await evidence_runtime.aclose()
        if engine is None:
            await resolved_engine.dispose()
        raise
    return WorkerRuntime(
        settings=settings,
        engine=resolved_engine,
        dispose_engine=engine is None,
        service=service,
        client=resolved_client,
        worker=worker,
        task_queue=task_queue,
        evidence_runtime=evidence_runtime,
    )


async def run_worker(
    env: Mapping[str, str] | None = None,
    *,
    client: Any | None = None,
    provider: EffectProvider | None = None,
    engine: AsyncEngine | None = None,
    stop_event: asyncio.Event | None = None,
    install_signal_handlers: bool = True,
    temporal_client_factory: TemporalClientFactory = Client.connect,
    worker_factory: WorkerFactory = Worker,
) -> None:
    """Run the Temporal worker until SIGTERM/SIGINT or a fatal worker error.

    On shutdown, ``worker.shutdown()`` is awaited before disposing the async
    SQLAlchemy engine. Activities cancelled by worker shutdown preserve broker
    executions and durable handles so replacement workers reattach by original
    identity; explicit run cancellation still triggers TERM/KILL cleanup.
    """
    source = dict(os.environ if env is None else env)
    runtime = await build_worker_runtime(
        source,
        client=client,
        provider=provider,
        engine=engine,
        temporal_client_factory=temporal_client_factory,
        worker_factory=worker_factory,
    )
    secrets = runtime.settings.secret_values
    instance_id = runtime.settings.instance_id
    stop = stop_event or asyncio.Event()
    loop = asyncio.get_running_loop()
    installed_signals: list[signal.Signals] = []

    def _request_shutdown(sig: signal.Signals) -> None:
        if not stop.is_set():
            _emit_log(
                logging.INFO,
                "worker_shutdown_signal_received",
                secrets=secrets,
                instance_id=instance_id,
                signal=sig.name,
            )
            stop.set()

    if install_signal_handlers:
        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                loop.add_signal_handler(sig, _request_shutdown, sig)
                installed_signals.append(sig)
            except (NotImplementedError, RuntimeError) as exc:
                _emit_log(
                    logging.WARNING,
                    "worker_signal_handler_unavailable",
                    secrets=secrets,
                    instance_id=instance_id,
                    signal=sig.name,
                    reason=type(exc).__name__,
                )

    run_task = asyncio.create_task(runtime.worker.run())
    stop_task = asyncio.create_task(stop.wait())
    shutdown_initiated = False
    try:
        _emit_log(
            logging.INFO,
            "worker_started",
            secrets=secrets,
            **redacted_runtime_summary(runtime.settings, source),
        )
        done, _ = await asyncio.wait(
            {run_task, stop_task}, return_when=asyncio.FIRST_COMPLETED
        )
        if stop_task in done:
            shutdown_initiated = True
            await runtime.worker.shutdown()
        await run_task
    finally:
        stop_task.cancel()
        if not run_task.done() and not shutdown_initiated:
            await runtime.worker.shutdown()
        for sig in installed_signals:
            loop.remove_signal_handler(sig)
        if runtime.evidence_runtime is not None:
            await runtime.evidence_runtime.aclose()
        if runtime.dispose_engine:
            await runtime.engine.dispose()
        aclose = getattr(runtime.service.provider, "aclose", None)
        if callable(aclose):
            await aclose()
        _emit_log(
            logging.INFO,
            "worker_stopped",
            secrets=secrets,
            instance_id=instance_id,
        )


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning a non-zero exit code on fail-closed refusal."""
    del argv
    if not logging.getLogger().handlers:
        logging.basicConfig(level=logging.INFO, format="%(message)s")
    try:
        asyncio.run(run_worker())
    except (ConfigValidationError, MissingScopedTokenError) as exc:
        _emit_log(
            logging.ERROR,
            "worker_startup_refused",
            code=exc.code,
            error=str(exc),
        )
        return 2
    except KeyboardInterrupt:
        return 0
    except Exception as exc:
        _emit_log(
            logging.ERROR,
            "worker_failed",
            code=str(getattr(exc, "code", type(exc).__name__)),
            error=str(exc),
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
