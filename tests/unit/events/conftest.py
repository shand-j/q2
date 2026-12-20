"""Shared FK-enabled SQLite + Temporal harness for PRD-006 acceptance tests."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import time
from contextlib import suppress
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from temporalio.client import WorkflowHandle
from temporalio.testing import WorkflowEnvironment
from temporalio.worker import Worker

from qaas.contracts.canonical import canonical_json
from qaas.contracts.models import InstanceConfig
from qaas.deployment.migrations import run_db_migrations
from qaas.events.config import EventPolicyBundle, build_default_policy_bundle
from qaas.events.db import build_events_async_engine
from qaas.events.providers import EventSourceConnection, MappingSecretResolver
from qaas.events.router import bearer_authenticate, create_events_router
from qaas.events.service import EventGatewayService
from qaas.events.store import EventsStore
from qaas.events.telemetry import EventsTelemetry
from qaas.orchestration.api import CallerContext, StaticTokenAuthenticator
from qaas.orchestration.db import (
    SqlAlchemyOrchestrationStore,
    build_session_factory,
)
from qaas.orchestration.models import shift_iso, to_utc_iso
from qaas.orchestration.ports import DeterministicFakeProvider
from qaas.orchestration.service import (
    LocalWorkflowStarter,
    TemporalClientWorkflowStarter,
    TemporalOrchestrationService,
)
from qaas.orchestration.temporal_workflows import DeterministicRunWorkflow

REPO_ROOT = Path(__file__).resolve().parents[3]
VALID_FIXTURES = REPO_ROOT / "tests" / "fixtures" / "contracts" / "valid"

INSTANCE_ID = "11111111-1111-4111-8111-111111111111"
FOREIGN_INSTANCE_ID = "22222222-2222-4222-8222-222222222222"
REVISION_1 = "9f3c2a1b4d5e6f708192a3b4c5d6e7f8091a2b3c"
REVISION_2 = "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d"
REVISION_3 = "2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e"

GITHUB_SECRET = "synthetic-github-webhook-secret-v1"
GENERIC_SECRET = "synthetic-generic-hmac-secret-v1"
INCIDENT_TOKEN = "synthetic-incident-bearer-token-v1"
CDEVENTS_SECRET = "synthetic-cdevents-secret-v1"

SECRETS = {
    "secret://instance/github-webhook": GITHUB_SECRET,
    "secret://instance/deploy-hmac": GENERIC_SECRET,
    "secret://instance/incident-bearer": INCIDENT_TOKEN,
    "secret://instance/schedule-token": "synthetic-schedule-secret-v1",
    "secret://instance/cdevents-hmac": CDEVENTS_SECRET,
}

TASK_QUEUE = "qaas-events-at006"


class FakeClock:
    """Controllable UTC clock with real monotonic latency measurement."""

    def __init__(self, start: str = "2026-12-19T12:00:00Z") -> None:
        self.base_iso = start
        self.offset = 0.0
        self._mono_origin = time.monotonic()

    def now_iso(self) -> str:
        return shift_iso(self.base_iso, seconds=self.offset)

    def monotonic(self) -> float:
        return (time.monotonic() - self._mono_origin) + self.offset

    def advance(self, seconds: float) -> None:
        self.offset += seconds


def github_signature(body: bytes, secret: str = GITHUB_SECRET) -> str:
    mac = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return "sha256=" + mac


def github_headers(
    event: str,
    delivery_id: str | None,
    body: bytes,
    *,
    timestamp: str | None = None,
    secret: str = GITHUB_SECRET,
    content_type: str = "application/json",
) -> dict[str, str]:
    headers = {
        "content-type": content_type,
        "x-github-event": event,
        "x-hub-signature-256": github_signature(body, secret),
    }
    if delivery_id is not None:
        headers["x-github-delivery"] = delivery_id
    if timestamp is not None:
        headers["x-hub-timestamp"] = timestamp
    return headers


def generic_headers(
    body: bytes,
    *,
    delivery_id: str | None,
    timestamp: str,
    event_type: str | None = None,
    secret: str = GENERIC_SECRET,
) -> dict[str, str]:
    headers = {
        "content-type": "application/json",
        "x-qaas-signature-256": github_signature(body, secret),
        "x-qaas-timestamp": timestamp,
    }
    if delivery_id is not None:
        headers["x-qaas-delivery"] = delivery_id
    if event_type is not None:
        headers["x-qaas-event"] = event_type
    return headers


def pr_payload(
    *,
    action: str = "opened",
    number: int = 42,
    revision: str = REVISION_1,
    updated_at: str = "2026-12-19T11:59:00Z",
    title: str = "Synthetic deterministic change",
) -> dict[str, Any]:
    return {
        "action": action,
        "number": number,
        "repository": {
            "full_name": "synthetic-org/ledger-service",
            "name": "ledger-service",
            "private": True,
        },
        "pull_request": {
            "head": {"sha": revision, "ref": f"feature/pr-{number}"},
            "base": {"ref": "main"},
            "created_at": "2026-12-19T11:00:00Z",
            "updated_at": updated_at,
            "title": title,
        },
        "sender": {"login": "synthetic-bot"},
    }


def deployment_payload(
    *,
    deployment_id: str = "dep-1001",
    revision: str = REVISION_1,
    environment: str = "ephemeral-nonprod",
    state: str = "success",
    updated_at: str = "2026-12-19T11:59:00Z",
) -> dict[str, Any]:
    return {
        "event_type": (
            "deployment.completed" if state == "success" else "deployment.failed"
        ),
        "repository": "synthetic-org/ledger-service",
        "observed_at": updated_at,
        "subject": {
            "deployment": deployment_id,
            "revision": revision,
            "environment": environment,
        },
        "status": state,
    }


def incident_payload(
    *,
    incident_id: str = "inc-501",
    revision: str = REVISION_1,
    event_type: str = "incident.opened",
    observed_at: str = "2026-12-19T11:59:00Z",
) -> dict[str, Any]:
    return {
        "event_type": event_type,
        "repository": "synthetic-org/ledger-service",
        "observed_at": observed_at,
        "subject": {"incident": incident_id, "revision": revision},
        "status": "open" if event_type == "incident.opened" else "resolved",
    }


def ci_payload(
    *,
    revision: str = REVISION_1,
    pipeline: str = "unit-tests",
    status: str = "failure",
    observed_at: str = "2026-12-19T11:59:00Z",
) -> dict[str, Any]:
    return {
        "event_type": "ci.failed" if status == "failure" else "ci.completed",
        "repository": "synthetic-org/ledger-service",
        "observed_at": observed_at,
        "subject": {"revision": revision, "pipeline": pipeline},
        "status": status,
    }


def load_instance_config_dict() -> dict[str, Any]:
    raw = json.loads(
        (VALID_FIXTURES / "instance-config.json").read_text(encoding="utf-8")
    )
    raw["feature_flags"]["event_activation"] = True
    raw["feature_flags"]["ingestion"] = True
    raw["sources"] = [
        {
            "source_id": "src-repo-alpha",
            "kind": "source_control",
            "instance_id": INSTANCE_ID,
            "project": "synthetic-engagement-alpha",
            "repository_or_project": "synthetic-org/ledger-service",
            "endpoint": "https://github.com/synthetic-org/ledger-service",
            "secret_ref": "secret://instance/github-webhook",
            "allowed_events": [
                "pull_request.opened",
                "pull_request.synchronize",
                "pull_request.reopened",
                "pull_request.closed",
                "ci.completed",
                "ci.failed",
                "push",
                "manual.requested",
            ],
            "allowed_actions": ["run_deterministic_tests"],
        },
        {
            "source_id": "src-deploy",
            "kind": "deployment",
            "instance_id": INSTANCE_ID,
            "project": "synthetic-engagement-alpha",
            "repository_or_project": "synthetic-org/ledger-service",
            "endpoint": "https://hooks.synthetic.example/deploy",
            "secret_ref": "secret://instance/deploy-hmac",
            "allowed_events": ["deployment.completed", "deployment.failed"],
            "allowed_actions": ["run_deterministic_tests"],
        },
        {
            "source_id": "src-incident",
            "kind": "incident",
            "instance_id": INSTANCE_ID,
            "project": "synthetic-engagement-alpha",
            "repository_or_project": "synthetic-org/ledger-service",
            "endpoint": "https://hooks.synthetic.example/incident-bearer",
            "secret_ref": "secret://instance/incident-bearer",
            "allowed_events": [
                "incident.opened",
                "incident.updated",
                "incident.resolved",
            ],
            "allowed_actions": ["run_deterministic_tests"],
        },
        {
            "source_id": "src-schedule",
            "kind": "schedule",
            "instance_id": INSTANCE_ID,
            "project": "synthetic-engagement-alpha",
            "repository_or_project": "synthetic-org/ledger-service",
            "secret_ref": "secret://instance/schedule-token",
            "allowed_events": ["schedule.triggered"],
            "allowed_actions": ["run_deterministic_tests"],
        },
        {
            "source_id": "src-cdevents",
            "kind": "ci",
            "instance_id": INSTANCE_ID,
            "project": "synthetic-engagement-alpha",
            "repository_or_project": "synthetic-org/ledger-service",
            "endpoint": "https://hooks.synthetic.example/cdevents",
            "secret_ref": "secret://instance/cdevents-hmac",
            "allowed_events": [
                "pull_request.opened",
                "pull_request.synchronize",
                "ci.completed",
                "ci.failed",
                "deployment.completed",
                "incident.opened",
                "push",
            ],
            "allowed_actions": ["run_deterministic_tests"],
        },
        {
            "source_id": "src-polled",
            "kind": "ci",
            "instance_id": INSTANCE_ID,
            "project": "synthetic-engagement-alpha",
            "repository_or_project": "synthetic-org/ledger-service",
            "endpoint": "poll://synthetic-ci",
            "secret_ref": "secret://instance/deploy-hmac",
            "allowed_events": ["ci.completed", "ci.failed"],
            "allowed_actions": ["run_deterministic_tests"],
        },
    ]
    return raw


@dataclass
class GatewayRig:
    engine: AsyncEngine
    session_factory: async_sessionmaker[AsyncSession]
    instance_config: InstanceConfig
    policy_bundle: EventPolicyBundle
    connections: dict[str, EventSourceConnection]
    orch_store: SqlAlchemyOrchestrationStore
    store: EventsStore
    provider: DeterministicFakeProvider
    orchestrator: TemporalOrchestrationService
    gateway: EventGatewayService
    clock: FakeClock
    telemetry: EventsTelemetry
    app: Any
    client: httpx.AsyncClient
    base_spec: dict[str, Any]

    @property
    def instance_id(self) -> str:
        return INSTANCE_ID

    def auth_headers(self, token: str = "consultant-token") -> dict[str, str]:
        return {"Authorization": f"Bearer {token}"}


def _cgroup_free_pids() -> int | None:
    try:
        current = int(Path("/sys/fs/cgroup/pids.current").read_text().strip())
        maximum = int(Path("/sys/fs/cgroup/pids.max").read_text().strip())
    except (OSError, ValueError):
        return None
    return max(0, maximum - current)


async def _wait_for_pid_headroom(min_free: int = 40, *, timeout: float = 45.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        free = _cgroup_free_pids()
        if free is None or free >= min_free:
            return
        await asyncio.sleep(1.0)


async def _start_temporal_server() -> WorkflowEnvironment:
    await _wait_for_pid_headroom()
    previous_opts = os.environ.get("JAVA_TOOL_OPTIONS")
    os.environ["JAVA_TOOL_OPTIONS"] = (
        f"{previous_opts or ''} -XX:ActiveProcessorCount=1 "
        "-Dio.netty.eventLoopThreads=2"
    ).strip()
    last_exc: Exception | None = None
    try:
        for attempt in range(5):
            try:
                return await WorkflowEnvironment.start_time_skipping()
            except Exception as exc:
                last_exc = exc
                await asyncio.sleep(0.5 * (attempt + 1))
    finally:
        if previous_opts is None:
            os.environ.pop("JAVA_TOOL_OPTIONS", None)
        else:
            os.environ["JAVA_TOOL_OPTIONS"] = previous_opts
    msg = f"Temporal test server failed to start: {last_exc}"
    raise RuntimeError(msg)


@pytest.fixture
async def temporal_env() -> Any:
    env = await _start_temporal_server()
    try:
        yield env
    finally:
        with suppress(Exception):
            await asyncio.wait_for(env.shutdown(), timeout=8.0)


@pytest.fixture
def fake_clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def auth_callers() -> dict[str, CallerContext]:
    return {
        "consultant-token": CallerContext(
            subject="consultant.synthetic@example.invalid",
            instance_id=INSTANCE_ID,
            roles=["consultant_launcher", "human_reviewer"],
        ),
        "launcher-token": CallerContext(
            subject="launcher@example.invalid",
            instance_id=INSTANCE_ID,
            roles=["consultant_launcher"],
        ),
        "viewer-token": CallerContext(
            subject="viewer@example.invalid",
            instance_id=INSTANCE_ID,
            roles=["viewer"],
        ),
        "runner-token": CallerContext(
            subject="sandbox-runner",
            instance_id=INSTANCE_ID,
            roles=["sandbox_runner"],
        ),
        "worker-token": CallerContext(
            subject="temporal-worker",
            instance_id=INSTANCE_ID,
            roles=["temporal_worker"],
        ),
        "foreign-token": CallerContext(
            subject="attacker@foreign.invalid",
            instance_id=FOREIGN_INSTANCE_ID,
            roles=["consultant_launcher", "human_reviewer"],
        ),
    }


@pytest.fixture
async def rig(
    tmp_path: Path,
    fake_clock: FakeClock,
    auth_callers: dict[str, CallerContext],
) -> Any:
    main_db = tmp_path / "qaas_app.sqlite"
    db_url = f"sqlite:///{main_db}"
    assert run_db_migrations(database_url=db_url) == []
    engine = build_events_async_engine(db_url)
    session_factory = build_session_factory(engine)

    async with engine.connect() as conn:
        fk = await conn.scalar(text("PRAGMA foreign_keys"))
        assert int(fk or 0) == 1
        version = await conn.scalar(text("SELECT version_num FROM alembic_version"))
        assert version == "0005_knowledge"

    raw_config = load_instance_config_dict()
    instance_config = InstanceConfig.model_validate(raw_config)
    from qaas.events.providers import connections_from_instance_config

    connections = connections_from_instance_config(instance_config)
    policy_bundle = build_default_policy_bundle(instance_config, connections)
    orch_store = SqlAlchemyOrchestrationStore(session_factory)
    provider = DeterministicFakeProvider()
    orchestrator = TemporalOrchestrationService(
        instance_config=instance_config,
        store=orch_store,
        provider=provider,
        clock=fake_clock,
    )
    orchestrator.workflow_starter = LocalWorkflowStarter()
    gateway = EventGatewayService(
        instance_config=instance_config,
        orchestrator=orchestrator,
        session_factory=session_factory,
        policy_bundle=policy_bundle,
        connections=connections,
        secret_resolver=MappingSecretResolver(SECRETS),
        telemetry=EventsTelemetry.recording(),
        clock=fake_clock,
    )
    authenticator = StaticTokenAuthenticator(auth_callers)
    from fastapi import FastAPI

    app = FastAPI()
    app.include_router(
        create_events_router(gateway, authenticate=bearer_authenticate(authenticator))
    )
    client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://qaas-events.test",
    )
    base_spec = json.loads(
        (VALID_FIXTURES / "run-spec.json").read_text(encoding="utf-8")
    )
    built = GatewayRig(
        engine=engine,
        session_factory=session_factory,
        instance_config=instance_config,
        policy_bundle=policy_bundle,
        connections=connections,
        orch_store=orch_store,
        store=gateway.store,
        provider=provider,
        orchestrator=orchestrator,
        gateway=gateway,
        clock=fake_clock,
        telemetry=gateway.telemetry,
        app=app,
        client=client,
        base_spec=base_spec,
    )
    try:
        yield built
    finally:
        await client.aclose()
        await engine.dispose()


class TemporalWorkerController:
    """Starts, stops, and restarts a real Temporal worker for ``rig``."""

    def __init__(self, rig: GatewayRig, temporal_env: WorkflowEnvironment) -> None:
        self.rig = rig
        self.env = temporal_env
        self._worker: Worker | None = None

    async def start(self) -> None:
        if self._worker is not None:
            return
        from concurrent.futures import ThreadPoolExecutor

        await _wait_for_pid_headroom(min_free=20, timeout=30.0)
        acts = self.rig.orchestrator.activities
        last_exc: Exception | None = None
        for attempt in range(3):
            try:
                self._worker = self._build_worker(acts, ThreadPoolExecutor)
                await self._worker.__aenter__()
                return
            except Exception as exc:
                last_exc = exc
                self._worker = None
                await asyncio.sleep(1.0 * (attempt + 1))
        msg = f"Temporal worker failed to start: {last_exc}"
        raise RuntimeError(msg)

    def _build_worker(self, acts: Any, executor_cls: Any) -> Worker:
        return Worker(
            self.env.client,
            task_queue=TASK_QUEUE,
            workflows=[DeterministicRunWorkflow],
            activities=[
                acts.policy_check,
                acts.check_capacity,
                acts.open_wait,
                acts.resolve_wait,
                acts.provision_shard,
                acts.execute_shard,
                acts.mark_executing,
                acts.finalize_run,
                acts.cancel_run_work,
                acts.reconcile_orphans,
                acts.notify_run,
                acts.inference,
                acts.proposal_write,
            ],
            max_cached_workflows=0,
            max_concurrent_workflow_tasks=2,
            max_concurrent_activities=2,
            max_concurrent_local_activities=1,
            max_concurrent_nexus_tasks=1,
            max_concurrent_workflow_task_polls=1,
            max_concurrent_activity_task_polls=1,
            workflow_task_executor=executor_cls(
                max_workers=2, thread_name_prefix="qaas-events-wf"
            ),
            activity_executor=executor_cls(
                max_workers=2, thread_name_prefix="qaas-events-act"
            ),
        )

    async def stop(self) -> None:
        if self._worker is not None:
            worker, self._worker = self._worker, None
            with suppress(Exception):
                await asyncio.wait_for(worker.__aexit__(None, None, None), timeout=5.0)

    async def restart(self) -> None:
        await self.stop()
        await self.start()

    def handle(self, run_id: str) -> WorkflowHandle[Any, Any]:
        return self.env.client.get_workflow_handle(
            f"qaas-run-{self.rig.instance_id}-{run_id}"
        )

    async def wait_for_run_state(
        self, run_id: str, state: str, *, timeout: float = 10.0
    ) -> dict[str, Any]:
        handle = self.handle(run_id)
        deadline = time.monotonic() + timeout
        last: dict[str, Any] = {}
        terminal = {"PROPOSED", "FAILED", "CANCELLED", "REJECTED", "QUARANTINED"}
        while time.monotonic() < deadline:
            try:
                last = await asyncio.wait_for(handle.query("snapshot"), timeout=2.0)
            except TimeoutError:
                await asyncio.sleep(0.05)
                continue
            if str(last.get("stage", "")).upper() == state.upper():
                if state.upper() in terminal:
                    result = await asyncio.wait_for(handle.result(), timeout=5.0)
                    assert result.get("state") == state.upper(), result
                    return result
                return last
            await asyncio.sleep(0.02)
        raise AssertionError(f"run {run_id} did not reach {state!r}: {last}")

    async def close(self) -> None:
        await self.stop()


@pytest.fixture
async def temporal_rig(
    rig: GatewayRig, temporal_env: WorkflowEnvironment
) -> GatewayRig:
    rig.orchestrator.workflow_starter = TemporalClientWorkflowStarter(
        temporal_env.client, task_queue=TASK_QUEUE, task_timeout_seconds=1.0
    )
    return rig


@pytest.fixture
async def workers(temporal_rig: GatewayRig, temporal_env: WorkflowEnvironment) -> Any:
    controller = TemporalWorkerController(temporal_rig, temporal_env)
    try:
        yield controller
    finally:
        await controller.close()


def make_config_override(**kwargs: Any) -> dict[str, Any]:
    cfg = load_instance_config_dict()
    cfg.update(kwargs)
    return cfg


def clone_bundle(bundle: EventPolicyBundle, **updates: Any) -> EventPolicyBundle:
    return bundle.model_copy(update=deepcopy(updates))


def utc_now() -> str:
    from datetime import UTC, datetime

    return to_utc_iso(datetime.now(UTC))


def canonical_bytes(payload: dict[str, Any]) -> bytes:
    return canonical_json(payload).encode("utf-8")
