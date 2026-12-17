"""Shared fixtures for PRD-003 orchestration unit and acceptance tests."""

from __future__ import annotations

import asyncio
import json
import time
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from temporalio.client import WorkflowHandle
from temporalio.testing import WorkflowEnvironment
from temporalio.worker import Worker

from qaas.contracts.common import CONTRACT_VERSION
from qaas.contracts.models import InstanceConfig, RunSpec
from qaas.orchestration.api import CallerContext, StaticTokenAuthenticator, create_app
from qaas.orchestration.db import InMemoryOrchestrationStore
from qaas.orchestration.models import shift_iso, to_utc_iso
from qaas.orchestration.ports import DeterministicFakeProvider
from qaas.orchestration.service import (
    TemporalClientWorkflowStarter,
    TemporalOrchestrationService,
    workflow_id_for,
)
from qaas.orchestration.telemetry import OrchestrationTelemetry
from qaas.orchestration.temporal_workflows import (
    DeterministicRunWorkflow,
    OrphanReconcilerWorkflow,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
VALID_FIXTURES = REPO_ROOT / "tests" / "fixtures" / "contracts" / "valid"

TASK_QUEUE = "qaas-orchestration-test"


class FakeClock:
    """Controllable UTC clock with real monotonic readings for latency checks."""

    def __init__(self, start: str = "2026-12-17T00:00:00Z") -> None:
        self.base_iso = start
        self.offset = 0.0
        self._mono_origin = time.monotonic()

    def now_iso(self) -> str:
        return shift_iso(self.base_iso, seconds=self.offset)

    def monotonic(self) -> float:
        return (time.monotonic() - self._mono_origin) + self.offset

    def advance(self, seconds: float) -> None:
        self.offset += seconds


def load_json_fixture(name: str) -> dict[str, Any]:
    return json.loads((VALID_FIXTURES / name).read_text(encoding="utf-8"))


def make_run_spec(
    base: dict[str, Any],
    *,
    run_id: str,
    intent_id: str | None = None,
    shard_limit: int = 1,
    deadline_seconds: int = 1800,
    max_repair_iterations: int = 0,
    idempotency_key: str | None = None,
) -> dict[str, Any]:
    spec = deepcopy(base)
    spec["run_id"] = run_id
    spec["intent_id"] = intent_id or run_id
    spec["idempotency_key"] = (
        idempotency_key or f"{spec['instance_id']}:{spec['intent_id']}:unit-v1"
    )
    spec["resources"] = {
        "deadline_seconds": deadline_seconds,
        "max_concurrent_shards": shard_limit,
        "max_repair_iterations": max_repair_iterations,
        "model_budget_usd": 0,
    }
    return spec


def make_start_payload(
    spec: dict[str, Any],
    *,
    attempt: int = 1,
) -> dict[str, Any]:
    """Build a strictly canonical SPI ``StartRequest`` payload."""
    from qaas.contracts.canonical import run_spec_sha256

    validated = RunSpec.model_validate(spec)
    return {
        "contract_version": CONTRACT_VERSION,
        "identity": {
            "instance_id": validated.instance_id,
            "run_id": validated.run_id,
            "attempt": attempt,
            "idempotency_key": validated.idempotency_key,
            "request_sha256": run_spec_sha256(validated),
        },
        "deadline": {"timeout_seconds": 300},
        "payload": {
            "intent_id": validated.intent_id,
            "run_spec": spec,
        },
    }


@dataclass
class OrchestrationRig:
    service: TemporalOrchestrationService
    store: InMemoryOrchestrationStore
    provider: DeterministicFakeProvider
    telemetry: OrchestrationTelemetry
    clock: FakeClock
    instance_config: InstanceConfig
    base_spec: dict[str, Any]

    def spec(self, **kwargs: Any) -> dict[str, Any]:
        return make_run_spec(self.base_spec, **kwargs)

    def configure_options(
        self, playbook: str = "deterministic-unit", **kwargs: Any
    ) -> None:
        from qaas.orchestration.models import RunExecutionOptions

        self.service.profile_options[playbook] = RunExecutionOptions(**kwargs)


@pytest.fixture
def instance_config() -> InstanceConfig:
    return InstanceConfig.model_validate(load_json_fixture("instance-config.json"))


@pytest.fixture
def base_run_spec() -> dict[str, Any]:
    return load_json_fixture("run-spec.json")


@pytest.fixture
def fake_clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def rig(
    instance_config: InstanceConfig,
    base_run_spec: dict[str, Any],
    fake_clock: FakeClock,
) -> OrchestrationRig:
    store = InMemoryOrchestrationStore()
    provider = DeterministicFakeProvider()
    telemetry = OrchestrationTelemetry.recording()
    service = TemporalOrchestrationService(
        instance_config=instance_config,
        store=store,
        provider=provider,
        telemetry=telemetry,
        clock=fake_clock,
    )
    return OrchestrationRig(
        service=service,
        store=store,
        provider=provider,
        telemetry=telemetry,
        clock=fake_clock,
        instance_config=instance_config,
        base_spec=base_run_spec,
    )


@pytest.fixture
def auth_tokens(instance_config: InstanceConfig) -> dict[str, CallerContext]:
    iid = instance_config.instance_id
    return {
        "consultant-token": CallerContext(
            subject="consultant.synthetic@example.invalid",
            instance_id=iid,
            roles=["consultant_launcher", "human_reviewer"],
        ),
        "launcher-only-token": CallerContext(
            subject="launcher@example.invalid",
            instance_id=iid,
            roles=["consultant_launcher"],
        ),
        "worker-token": CallerContext(
            subject="temporal-worker",
            instance_id=iid,
            roles=["temporal_worker"],
        ),
        "foreign-token": CallerContext(
            subject="attacker@foreign.invalid",
            instance_id="22222222-2222-4222-8222-222222222222",
            roles=["consultant_launcher", "human_reviewer"],
        ),
    }


@pytest.fixture
def api_client(rig: OrchestrationRig, auth_tokens: dict[str, CallerContext]) -> Any:
    import httpx

    app = create_app(rig.service, StaticTokenAuthenticator(auth_tokens))
    transport = httpx.ASGITransport(app=app)
    return httpx.AsyncClient(
        transport=transport, base_url="http://qaas-orchestration.test"
    )


class TemporalHarness:
    """Manages a real time-skipping Temporal server and restartable workers."""

    def __init__(
        self, env: WorkflowEnvironment, rig: OrchestrationRig, *, task_queue: str
    ) -> None:
        self.env = env
        self.rig = rig
        self.task_queue = task_queue
        rig.service.workflow_starter = TemporalClientWorkflowStarter(
            env.client, task_queue=task_queue, task_timeout_seconds=1.0
        )
        self._worker: Worker | None = None

    def _activities(self) -> list[Any]:
        acts = self.rig.service.activities
        return [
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
        ]

    async def start_worker(self) -> Worker:
        worker = Worker(
            self.env.client,
            task_queue=self.task_queue,
            workflows=[DeterministicRunWorkflow, OrphanReconcilerWorkflow],
            activities=self._activities(),
            max_cached_workflows=0,
        )
        await worker.__aenter__()
        self._worker = worker
        return worker

    async def stop_worker(self) -> None:
        if self._worker is not None:
            await self._worker.__aexit__(None, None, None)
            self._worker = None

    async def restart_worker(self) -> Worker:
        await self.stop_worker()
        return await self.start_worker()

    async def start_run(
        self,
        spec: dict[str, Any],
        *,
        attempt: int = 1,
        options: dict[str, Any] | None = None,
    ) -> WorkflowHandle[Any, Any]:
        from qaas.contracts.adapter_spi import StartRequest

        if options is not None:
            self.rig.configure_options(**options)
        payload = make_start_payload(spec, attempt=attempt)
        result = await self.rig.service.start(StartRequest.model_validate(payload))
        assert result.state == "accepted"
        return self.env.client.get_workflow_handle(
            workflow_id_for(self.rig.service.instance_id, spec["run_id"])
        )

    async def wait_for_stage(
        self,
        handle: WorkflowHandle[Any, Any],
        stage: str,
        *,
        timeout: float = 8.0,
    ) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        last: dict[str, Any] = {}
        while time.monotonic() < deadline:
            last = await handle.query("snapshot")
            if last.get("stage") == stage:
                return last
            await asyncio.sleep(0.02)
        raise AssertionError(f"workflow did not reach stage {stage!r}: {last}")

    async def wait_for_shard_phase(
        self,
        run_id: str,
        *,
        active_count: int,
        timeout: float = 8.0,
    ) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            shards = await self.rig.store.list_shards(
                self.rig.service.instance_id, run_id
            )
            running = [s for s in shards if s.sandbox_vm_id is not None]
            if len(running) >= active_count:
                return
            await asyncio.sleep(0.02)
        raise AssertionError(f"run {run_id} did not reach {active_count} active shards")

    async def close(self) -> None:
        await self.stop_worker()


@pytest.fixture
async def temporal_env() -> Any:
    env = await WorkflowEnvironment.start_time_skipping()
    try:
        yield env
    finally:
        await env.shutdown()


@pytest.fixture
async def harness(temporal_env: WorkflowEnvironment, rig: OrchestrationRig) -> Any:
    h = TemporalHarness(temporal_env, rig, task_queue=TASK_QUEUE)
    try:
        yield h
    finally:
        await h.close()


def iso_now() -> str:
    from datetime import UTC, datetime

    return to_utc_iso(datetime.now(UTC))
