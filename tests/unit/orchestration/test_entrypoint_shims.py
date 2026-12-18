"""Unit and local end-to-end tests for the PRD-003 API and worker shims."""

from __future__ import annotations

import asyncio
import json
import os
import selectors
import signal
import socket
import subprocess
import sys
import time
import uuid
from copy import deepcopy
from pathlib import Path
from typing import Any, ClassVar

import httpx
import pytest
from fastapi.testclient import TestClient
from temporalio import activity
from temporalio.testing import WorkflowEnvironment

from qaas.api.config import (
    DEFAULT_TASK_QUEUE,
    RuntimeConfigError,
    RuntimeSettings,
    build_orchestration_service,
    load_authenticator,
    load_runtime_settings,
    redact_log_text,
    resolve_task_queue,
)
from qaas.api.providers import UnavailableEffectProvider
from qaas.contracts.adapter_spi import IdempotencyIdentity
from qaas.contracts.models import InstanceConfig
from qaas.deployment.errors import (
    ConfigValidationError,
    CrossEngagementError,
    MissingScopedTokenError,
    PlaintextSecretError,
)
from qaas.deployment.migrations import run_db_migrations
from qaas.deployment.secrets import SigningContext
from qaas.orchestration.api import (
    CallerContext,
    HmacBearerAuthenticator,
    StaticTokenAuthenticator,
    TokenClaims,
)
from qaas.orchestration.db import SqlAlchemyOrchestrationStore
from qaas.orchestration.models import SideEffectKind
from qaas.orchestration.service import TemporalClientWorkflowStarter
from qaas.orchestration.temporal_workflows import (
    DeterministicRunWorkflow,
    OrphanReconcilerWorkflow,
)
from qaas.workflows import worker as worker_module

from .conftest import OrchestrationRig, make_start_payload

REPO_ROOT = Path(__file__).resolve().parents[3]
INSTANCE_FIXTURE = (
    REPO_ROOT / "tests" / "fixtures" / "contracts" / "valid" / "instance-config.json"
)
SYNTHETIC_HMAC_HEX = "ab" * 32
STRONG_HMAC_HEX = "0123456789abcdeffedcba9876543210a5a5a5a5a5a5a5a50123456789abcdef"

EXPECTED_ACTIVITY_NAMES = {
    "orchestration.policy_check",
    "orchestration.check_capacity",
    "orchestration.open_wait",
    "orchestration.resolve_wait",
    "orchestration.provision_shard",
    "orchestration.execute_shard",
    "orchestration.mark_executing",
    "orchestration.finalize_run",
    "orchestration.cancel_run_work",
    "orchestration.reconcile_orphans",
    "orchestration.notify_run",
    "orchestration.inference",
    "orchestration.proposal_write",
}


def _instance_dict() -> dict[str, Any]:
    return json.loads(INSTANCE_FIXTURE.read_text(encoding="utf-8"))


def _base_env(tmp_path: Path, *, test_mode: bool = True) -> dict[str, str]:
    env = {
        "QAAS_INSTANCE_ID": "11111111-1111-4111-8111-111111111111",
        "QAAS_ENVIRONMENT": "validation",
        "QAAS_INSTANCE_CONFIG_JSON": json.dumps(_instance_dict()),
        "QAAS_DATABASE_URL": f"sqlite+aiosqlite:///{tmp_path / 'qaas_app.sqlite'}",
        "QAAS_INVENTORY_HMAC_KEY": SYNTHETIC_HMAC_HEX,
        "AGENT_AUTHORING": "false",
        "EVENT_ACTIVATION": "false",
        "INGESTION": "false",
        "INFERENCE_ENABLED": "false",
        "QAAS_INFERENCE_FALLBACK_POLICY": "fail_closed",
        "QAAS_DETERMINISTIC_EXECUTION": "true",
    }
    if test_mode:
        env["QAAS_ENV"] = "test"
    return env


def _import_api_main(monkeypatch: pytest.MonkeyPatch, env: dict[str, str]) -> Any:
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    import qaas.api.main as api_main

    return api_main


class _FakeTemporalClient:
    def __init__(self) -> None:
        self.started: list[tuple[str, str]] = []

    async def start_workflow(
        self, workflow: Any, inp: Any, *, id: str, task_queue: str, **kwargs: Any
    ) -> None:
        self.started.append((id, task_queue))

    def get_workflow_handle(self, workflow_id: str) -> Any:
        raise AssertionError(f"unexpected workflow handle request: {workflow_id}")


class _RecordingWorker:
    instances: ClassVar[list[_RecordingWorker]] = []

    def __init__(self, client: Any, **kwargs: Any) -> None:
        self.client = client
        self.kwargs = kwargs
        self.run_started = asyncio.Event()
        self.shutdown_calls = 0
        self._shutdown = asyncio.Event()
        _RecordingWorker.instances.append(self)

    async def run(self) -> None:
        self.run_started.set()
        await self._shutdown.wait()

    async def shutdown(self) -> None:
        self.shutdown_calls += 1
        self._shutdown.set()


# ---------------------------------------------------------------------------
# Fail-closed configuration validation
# ---------------------------------------------------------------------------


def test_load_runtime_settings_requires_database_url(tmp_path: Path) -> None:
    env = _base_env(tmp_path)
    del env["QAAS_DATABASE_URL"]
    with pytest.raises(RuntimeConfigError, match="missing database URL"):
        load_runtime_settings(env)


def test_load_runtime_settings_requires_instance_config(tmp_path: Path) -> None:
    env = _base_env(tmp_path)
    del env["QAAS_INSTANCE_CONFIG_JSON"]
    with pytest.raises(RuntimeConfigError, match="missing InstanceConfig"):
        load_runtime_settings(env)


def test_load_runtime_settings_rejects_invalid_config_sources(tmp_path: Path) -> None:
    env = _base_env(tmp_path)
    env["QAAS_INSTANCE_CONFIG_JSON"] = "{not-json"
    with pytest.raises(RuntimeConfigError, match="not valid JSON"):
        load_runtime_settings(env)

    env = _base_env(tmp_path)
    env["QAAS_INSTANCE_CONFIG_PATH"] = str(tmp_path / "also-set.json")
    with pytest.raises(RuntimeConfigError, match="set only one of"):
        load_runtime_settings(env)

    env = _base_env(tmp_path)
    del env["QAAS_INSTANCE_CONFIG_JSON"]
    env["QAAS_INSTANCE_CONFIG_PATH"] = str(tmp_path / "missing.json")
    with pytest.raises(RuntimeConfigError, match="cannot read InstanceConfig"):
        load_runtime_settings(env)


def test_load_runtime_settings_loads_instance_config_from_path(tmp_path: Path) -> None:
    env = _base_env(tmp_path)
    config_path = tmp_path / "instance.json"
    config_path.write_text(json.dumps(_instance_dict()), encoding="utf-8")
    del env["QAAS_INSTANCE_CONFIG_JSON"]
    env["QAAS_INSTANCE_CONFIG_PATH"] = str(config_path)
    settings = load_runtime_settings(env)
    assert settings.instance_id == "11111111-1111-4111-8111-111111111111"
    assert settings.test_mode is True


def test_load_runtime_settings_rejects_plaintext_and_cross_instance_secrets(
    tmp_path: Path,
) -> None:
    plaintext = _instance_dict()
    plaintext["sources"][0]["token"] = "literal-token-value"
    env = _base_env(tmp_path)
    env["QAAS_INSTANCE_CONFIG_JSON"] = json.dumps(plaintext)
    with pytest.raises(PlaintextSecretError, match="plaintext credential"):
        load_runtime_settings(env)

    bad_ref = _instance_dict()
    bad_ref["sources"][0]["secret_ref"] = "literal-token-value"
    env = _base_env(tmp_path)
    env["QAAS_INSTANCE_CONFIG_JSON"] = json.dumps(bad_ref)
    with pytest.raises(ConfigValidationError, match="secret_ref"):
        load_runtime_settings(env)

    cross = _instance_dict()
    cross["sources"][0]["secret_ref"] = (
        "secret://22222222-2222-4222-8222-222222222222/token"
    )
    env = _base_env(tmp_path)
    env["QAAS_INSTANCE_CONFIG_JSON"] = json.dumps(cross)
    with pytest.raises(CrossEngagementError, match="cross-engagement"):
        load_runtime_settings(env)

    env = _base_env(tmp_path)
    env["QAAS_INSTANCE_ID"] = "22222222-2222-4222-8222-222222222222"
    with pytest.raises(CrossEngagementError, match="does not match"):
        load_runtime_settings(env)


@pytest.mark.parametrize("flag", ["AGENT_AUTHORING", "EVENT_ACTIVATION", "INGESTION"])
def test_load_runtime_settings_rejects_disabled_flag_escalation(
    tmp_path: Path, flag: str
) -> None:
    env = _base_env(tmp_path)
    env[flag] = "true"
    with pytest.raises(RuntimeConfigError, match=f"{flag} must be false"):
        load_runtime_settings(env)


def test_load_runtime_settings_rejects_agent_authoring_in_config(
    tmp_path: Path,
) -> None:
    raw = _instance_dict()
    raw["feature_flags"]["agent_authoring"] = True
    env = _base_env(tmp_path)
    env["QAAS_INSTANCE_CONFIG_JSON"] = json.dumps(raw)
    with pytest.raises(ConfigValidationError, match="agent_authoring"):
        load_runtime_settings(env)


def test_load_runtime_settings_rejects_enabled_inference(tmp_path: Path) -> None:
    env = _base_env(tmp_path)
    env["INFERENCE_ENABLED"] = "true"
    with pytest.raises(RuntimeConfigError, match="INFERENCE_ENABLED must be false"):
        load_runtime_settings(env)

    raw = _instance_dict()
    raw["inference_profile"]["enabled"] = True
    raw["inference_profile"]["chat_route"] = {
        "provider": "synthetic",
        "endpoint": "https://inference.synthetic.example/v1",
        "model": "synthetic-model",
        "secret_ref": "secret://railway/inference-key",
        "residency": "us-west1",
    }
    env = _base_env(tmp_path)
    env["QAAS_INSTANCE_CONFIG_JSON"] = json.dumps(raw)
    with pytest.raises(RuntimeConfigError, match="inference must be disabled"):
        load_runtime_settings(env)

    env = _base_env(tmp_path)
    env["QAAS_INFERENCE_FALLBACK_POLICY"] = "consultancy_shared"
    with pytest.raises(RuntimeConfigError, match="fail_closed"):
        load_runtime_settings(env)


def test_database_url_normalization_and_password_redaction(tmp_path: Path) -> None:
    env = _base_env(tmp_path, test_mode=False)
    env.pop("QAAS_INVENTORY_HMAC_KEY")
    env["QAAS_DATABASE_URL"] = (
        "postgresql://qaas:super-secret-pw@postgres.railway.internal:5432/qaas_app"
    )
    settings = load_runtime_settings(env)
    assert settings.database_url.drivername == "postgresql+asyncpg"
    redacted = settings.redacted_database_url()
    assert "super-secret-pw" not in redacted
    assert "[REDACTED]" in redacted or "***" in redacted
    assert "super-secret-pw" not in redact_log_text(
        f"driver failed for {env['QAAS_DATABASE_URL']}", settings.secret_values
    )

    env["QAAS_DATABASE_NAME"] = "qaas_evidence"
    with pytest.raises(RuntimeConfigError, match="does not match QAAS_DATABASE_NAME"):
        load_runtime_settings(env)


def test_database_url_rejects_sqlite_outside_test_mode_and_unknown_driver(
    tmp_path: Path,
) -> None:
    env = _base_env(tmp_path, test_mode=False)
    with pytest.raises(RuntimeConfigError, match="SQLite database URLs require"):
        load_runtime_settings(env)

    env["QAAS_DATABASE_URL"] = "mysql://qaas:pw@localhost/qaas_app"
    with pytest.raises(RuntimeConfigError, match="unsupported database driver"):
        load_runtime_settings(env)

    env["QAAS_DATABASE_URL"] = "postgresql://user:pw@host:notaport/qaas_app"
    with pytest.raises(RuntimeConfigError, match="invalid database URL") as exc_info:
        load_runtime_settings(env)
    assert "pw" not in str(exc_info.value)


def test_pg_env_builds_asyncpg_url_and_requires_credentials(tmp_path: Path) -> None:
    env = _base_env(tmp_path, test_mode=False)
    del env["QAAS_DATABASE_URL"]
    with pytest.raises(RuntimeConfigError, match="missing database URL"):
        load_runtime_settings(env)

    env["PGHOST"] = "postgres.railway.internal"
    with pytest.raises(RuntimeConfigError, match="PGUSER and PGPASSWORD"):
        load_runtime_settings(env)

    env["PGUSER"] = "qaas"
    env["PGPASSWORD"] = "synthetic-pg-password"
    settings = load_runtime_settings(env)
    assert settings.database_url.drivername == "postgresql+asyncpg"
    assert settings.database_url.database == "qaas_app"
    assert "synthetic-pg-password" not in settings.redacted_database_url()


def test_load_authenticator_enforces_env_ref_and_key_strength(tmp_path: Path) -> None:
    env = _base_env(tmp_path)
    settings = load_runtime_settings(env)

    missing = dict(env)
    del missing["QAAS_INVENTORY_HMAC_KEY"]
    with pytest.raises(MissingScopedTokenError, match="missing or not 32-byte hex"):
        load_authenticator(settings, missing)

    weak = dict(env, QAAS_INVENTORY_HMAC_KEY="too-short")
    with pytest.raises(MissingScopedTokenError, match="32-byte hex"):
        load_authenticator(settings, weak)

    plaintext = dict(env, QAAS_HMAC_SECRET="plaintext-hmac-secret")
    with pytest.raises(PlaintextSecretError, match="never plaintext"):
        load_authenticator(settings, plaintext)

    prod_env = _base_env(tmp_path, test_mode=False)
    prod_env["QAAS_DATABASE_URL"] = (
        "postgresql://qaas:pw@postgres.railway.internal:5432/qaas_app"
    )
    prod_settings = load_runtime_settings(prod_env)
    prod_env["QAAS_INVENTORY_HMAC_KEY"] = "00" * 32
    with pytest.raises(RuntimeConfigError, match="too weak"):
        load_authenticator(prod_settings, prod_env)

    prod_env["QAAS_INVENTORY_HMAC_KEY"] = STRONG_HMAC_HEX
    auth = load_authenticator(prod_settings, prod_env)
    assert isinstance(auth, HmacBearerAuthenticator)

    refs_env = dict(env)
    del refs_env["QAAS_INVENTORY_HMAC_KEY"]
    refs_env["QAAS_SECRET_REFS_JSON"] = json.dumps(
        {"inventory_hmac_key": "env-ref://CUSTOM_HMAC"}
    )
    refs_env["CUSTOM_HMAC"] = SYNTHETIC_HMAC_HEX
    assert isinstance(load_authenticator(settings, refs_env), HmacBearerAuthenticator)


# ---------------------------------------------------------------------------
# API shim wiring
# ---------------------------------------------------------------------------


def test_create_app_with_injected_fakes_serves_health_and_authenticated_routes(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    rig: OrchestrationRig,
    auth_tokens: dict[str, CallerContext],
) -> None:
    api_main = _import_api_main(monkeypatch, _base_env(tmp_path))
    app = api_main.create_app(
        service=rig.service, authenticator=StaticTokenAuthenticator(auth_tokens)
    )
    headers = {"Authorization": "Bearer consultant-token"}
    with TestClient(app) as client:
        healthz = client.get("/healthz")
        assert healthz.status_code == 200
        body = healthz.json()
        assert body["healthy"] is True
        assert body["contract_version"] == "1.1.0"
        assert SYNTHETIC_HMAC_HEX not in healthz.text

        assert client.get("/health").status_code == 422
        assert (
            client.get("/health", params={"contract_version": "1.1.0"}).status_code
            == 200
        )
        assert (
            client.get("/health", params={"contract_version": "9.0.0"}).status_code
            == 422
        )

        run_id = str(uuid.uuid4())
        spec = rig.spec(run_id=run_id, shard_limit=1)
        payload = make_start_payload(spec)
        assert client.post("/orchestration/start", json=payload).status_code == 401
        started = client.post("/orchestration/start", json=payload, headers=headers)
        assert started.status_code == 200
        assert started.json()["state"] == "accepted"

        fetched = client.get(f"/orchestration/runs/{run_id}", headers=headers)
        assert fetched.status_code == 200
        assert fetched.json()["run_id"] == run_id
        assert (
            client.get(
                f"/orchestration/runs/{run_id}",
                headers={"Authorization": "Bearer foreign-token"},
            ).status_code
            == 403
        )


def test_create_app_from_env_wires_sql_store_hmac_and_temporal_lifespan(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    instance_config: InstanceConfig,
) -> None:
    env = _base_env(tmp_path)
    db_path = tmp_path / "qaas_app.sqlite"
    run_db_migrations(database_url=f"sqlite:///{db_path}")
    fake_client = _FakeTemporalClient()
    api_main = _import_api_main(monkeypatch, env)
    settings = load_runtime_settings(env)
    service = build_orchestration_service(settings)

    app = api_main.create_app_from_env(
        env, service=service, temporal_client=fake_client
    )
    signing = SigningContext(
        key_id="synthetic-test", key_hex=SYNTHETIC_HMAC_HEX, test_only=True
    )
    token = HmacBearerAuthenticator.issue_token(
        signing,
        TokenClaims(
            sub="consultant.synthetic@example.invalid",
            instance_id=instance_config.instance_id,
            roles=("consultant_launcher",),
            exp=int(time.time()) + 3600,
        ),
    )
    headers = {"Authorization": f"Bearer {token}"}
    assert not isinstance(service.workflow_starter, TemporalClientWorkflowStarter)
    with TestClient(app) as client:
        assert isinstance(service.workflow_starter, TemporalClientWorkflowStarter)
        healthz = client.get("/healthz")
        assert healthz.status_code == 200
        assert healthz.json()["healthy"] is True

        run_id = str(uuid.uuid4())
        base_spec = json.loads(
            (REPO_ROOT / "tests/fixtures/contracts/valid/run-spec.json").read_text(
                encoding="utf-8"
            )
        )
        response = client.post(
            "/orchestration/start",
            json=make_start_payload(
                {
                    **base_spec,
                    "run_id": run_id,
                    "intent_id": run_id,
                    "idempotency_key": f"{instance_config.instance_id}:{run_id}:v1",
                    "resources": {
                        "deadline_seconds": 600,
                        "max_concurrent_shards": 1,
                        "max_repair_iterations": 0,
                        "model_budget_usd": 0,
                    },
                }
            ),
            headers=headers,
        )
        assert response.status_code == 200, response.text
        assert response.json()["state"] == "accepted"
        assert fake_client.started == [
            (f"qaas-run-{instance_config.instance_id}-{run_id}", DEFAULT_TASK_QUEUE)
        ]


def test_api_module_import_and_uvicorn_refuse_bad_startup_env(tmp_path: Path) -> None:
    base = _base_env(tmp_path, test_mode=False)
    cases = []
    missing_db = dict(base)
    missing_db.pop("QAAS_DATABASE_URL")
    cases.append(missing_db)

    weak_key = dict(base, QAAS_INFERENCE_FALLBACK_POLICY="fail_closed")
    weak_key["QAAS_INVENTORY_HMAC_KEY"] = "00" * 32
    cases.append(weak_key)

    agent_on = dict(base, AGENT_AUTHORING="true")
    cases.append(agent_on)

    for env in cases:
        proc = subprocess.run(
            [sys.executable, "-c", "import qaas.api.main"],
            cwd=REPO_ROOT,
            env={**os.environ, **env},
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        assert proc.returncode != 0
        assert "Traceback" in proc.stderr
        assert SYNTHETIC_HMAC_HEX not in proc.stderr


def test_uvicorn_control_api_serves_healthz_over_http(tmp_path: Path) -> None:
    env = _base_env(tmp_path)
    db_file = tmp_path / "qaas_app.sqlite"
    run_db_migrations(database_url=f"sqlite:///{db_file}")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]

    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "qaas.api.main:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--log-level",
            "info",
        ],
        cwd=REPO_ROOT,
        env={**os.environ, **env},
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        url = f"http://127.0.0.1:{port}/healthz"
        deadline = time.monotonic() + 20
        last_error = ""
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                out, err = proc.communicate()
                raise AssertionError(f"uvicorn exited early: {out}\n{err}")
            try:
                response = httpx.get(url, timeout=1.0)
                if response.status_code == 200:
                    assert response.json()["healthy"] is True
                    assert SYNTHETIC_HMAC_HEX not in response.text
                    break
            except httpx.HTTPError as exc:
                last_error = str(exc)
            time.sleep(0.1)
        else:
            raise AssertionError(f"uvicorn did not become healthy: {last_error}")
        proc.send_signal(signal.SIGTERM)
        out, err = proc.communicate(timeout=15)
        assert proc.returncode in (0, -signal.SIGTERM), f"{out}\n{err}"
        assert "Application shutdown complete." in err
        assert SYNTHETIC_HMAC_HEX not in err
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)


# ---------------------------------------------------------------------------
# Provider and worker shim wiring
# ---------------------------------------------------------------------------


async def test_unavailable_effect_provider_never_fakes_or_releases_unknowns() -> None:
    provider = UnavailableEffectProvider()
    identity = IdempotencyIdentity(
        instance_id="11111111-1111-4111-8111-111111111111",
        run_id=str(uuid.uuid4()),
        attempt=1,
        idempotency_key="synthetic-idempotency-key-1",
    )
    created = await provider.provision_sandbox(
        identity=identity, run_spec={}, shard_id="shard-1"
    )
    assert created.state == "failed"
    assert created.error is not None
    assert created.error.retryable is False
    assert created.error.outcome_unknown is False

    queried = await provider.query_by_identity(
        identity=identity, kind=SideEffectKind.SANDBOX_CREATE
    )
    assert queried.state == "unknown"
    assert queried.error is not None
    assert queried.error.outcome_unknown is True

    active = await provider.list_active_resources(
        instance_id="11111111-1111-4111-8111-111111111111"
    )
    assert active.sandbox_vm_ids == []
    assert (
        await provider.wait_command_stopped(
            command_handle="cmd-1", timeout_seconds=0.01
        )
        is False
    )


async def test_build_worker_runtime_registers_workflows_and_all_activities(
    tmp_path: Path,
) -> None:
    _RecordingWorker.instances.clear()
    env = _base_env(tmp_path)
    env["TEMPORAL_TASK_QUEUE"] = "qaas-deterministic"
    fake_client = _FakeTemporalClient()

    runtime = await worker_module.build_worker_runtime(
        env,
        client=fake_client,
        worker_factory=_RecordingWorker,
    )
    try:
        assert isinstance(runtime.service.store, SqlAlchemyOrchestrationStore)
        assert isinstance(
            runtime.service.workflow_starter, TemporalClientWorkflowStarter
        )
        assert runtime.task_queue == "qaas-deterministic"
        assert resolve_task_queue({}) == DEFAULT_TASK_QUEUE

        worker = _RecordingWorker.instances[-1]
        assert worker.kwargs["task_queue"] == "qaas-deterministic"
        assert set(worker.kwargs["workflows"]) == {
            DeterministicRunWorkflow,
            OrphanReconcilerWorkflow,
        }
        registered = {
            activity._Definition.from_callable(fn).name
            for fn in worker.kwargs["activities"]
        }
        assert registered == EXPECTED_ACTIVITY_NAMES
        assert len(worker.kwargs["activities"]) == len(EXPECTED_ACTIVITY_NAMES)
    finally:
        await runtime.engine.dispose()


async def test_run_worker_shuts_down_cleanly_on_signal_event(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    _RecordingWorker.instances.clear()
    env = _base_env(tmp_path)
    stop = asyncio.Event()
    with caplog.at_level("INFO", logger="qaas.workflows.worker"):
        task = asyncio.create_task(
            worker_module.run_worker(
                env,
                client=_FakeTemporalClient(),
                stop_event=stop,
                install_signal_handlers=False,
                worker_factory=_RecordingWorker,
            )
        )

        async def _wait_for_worker() -> _RecordingWorker:
            while not _RecordingWorker.instances:
                await asyncio.sleep(0.01)
            return _RecordingWorker.instances[-1]

        worker = await asyncio.wait_for(_wait_for_worker(), timeout=5)
        await asyncio.wait_for(worker.run_started.wait(), timeout=5)
        stop.set()
        await asyncio.wait_for(task, timeout=5)

    assert worker.shutdown_calls >= 1
    events = [
        json.loads(record.message)
        for record in caplog.records
        if record.message.startswith("{")
    ]
    names = [e["event"] for e in events]
    assert "worker_started" in names
    assert "worker_stopped" in names
    assert SYNTHETIC_HMAC_HEX not in caplog.text


async def test_run_worker_with_real_temporal_worker_shuts_down_cleanly(
    tmp_path: Path, temporal_env: WorkflowEnvironment
) -> None:
    env = _base_env(tmp_path)
    stop = asyncio.Event()
    task = asyncio.create_task(
        worker_module.run_worker(
            env,
            client=temporal_env.client,
            stop_event=stop,
            install_signal_handlers=False,
        )
    )
    await asyncio.sleep(0.2)
    assert not task.done()
    stop.set()
    await asyncio.wait_for(task, timeout=10)


async def test_build_worker_runtime_fails_closed_before_temporal_connect(
    tmp_path: Path,
) -> None:
    env = _base_env(tmp_path)
    env["AGENT_AUTHORING"] = "true"
    connect_calls: list[dict[str, Any]] = []

    async def _spy_connect(**kwargs: Any) -> Any:
        connect_calls.append(kwargs)
        raise AssertionError("must not connect on invalid config")

    with pytest.raises(RuntimeConfigError, match="AGENT_AUTHORING"):
        await worker_module.build_worker_runtime(
            env, temporal_client_factory=_spy_connect
        )
    assert connect_calls == []


async def test_worker_subprocess_handles_os_sigterm_gracefully(tmp_path: Path) -> None:
    env = _base_env(tmp_path)
    script = """
import asyncio
from qaas.workflows import worker as w

w.logging.basicConfig(level=w.logging.INFO, format="%(message)s")

class StubWorker:
    def __init__(self, client, **kwargs):
        self._stop = asyncio.Event()
    async def run(self):
        print("WORKER_READY", flush=True)
        await self._stop.wait()
    async def shutdown(self):
        self._stop.set()

async def _run():
    try:
        await w.run_worker(client=object(), worker_factory=StubWorker)
    except w.ConfigValidationError as exc:
        w._emit_log(w.logging.ERROR, "worker_startup_refused", error=str(exc))
        return 2
    return 0

raise SystemExit(asyncio.run(_run()))
"""
    proc = subprocess.Popen(
        [sys.executable, "-c", script],
        cwd=REPO_ROOT,
        env={**os.environ, **env},
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stdout is not None
        with selectors.DefaultSelector() as selector:
            selector.register(proc.stdout, selectors.EVENT_READ)
            ready = selector.select(timeout=15)
        assert ready, "worker subprocess did not signal readiness"
        line = proc.stdout.readline()
        if "WORKER_READY" not in line:
            _, early_err = proc.communicate(timeout=5)
            raise AssertionError(f"worker not ready: {line!r}\n{early_err}")
        proc.send_signal(signal.SIGTERM)
        out, err = proc.communicate(timeout=15)
        assert proc.returncode == 0, f"{out}\n{err}"
        assert '"event": "worker_shutdown_signal_received"' in err
        assert '"event": "worker_stopped"' in err
        assert SYNTHETIC_HMAC_HEX not in err
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)


def test_worker_main_exit_codes_and_redaction(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    bad_env = _base_env(tmp_path)
    del bad_env["QAAS_DATABASE_URL"]
    for key, value in bad_env.items():
        monkeypatch.setenv(key, value)
    monkeypatch.delenv("QAAS_DATABASE_URL", raising=False)
    with caplog.at_level("ERROR", logger="qaas.workflows.worker"):
        assert worker_module.main() == 2
    assert "worker_startup_refused" in caplog.text

    async def _boom(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError(
            "connect failed for postgresql://qaas:leaked-password@db.internal/qaas_app"
        )

    monkeypatch.setattr(worker_module, "run_worker", _boom)
    caplog.clear()
    with caplog.at_level("ERROR", logger="qaas.workflows.worker"):
        assert worker_module.main() == 1
    assert "worker_failed" in caplog.text
    assert "leaked-password" not in caplog.text


def test_build_orchestration_service_uses_fail_closed_provider_in_prod(
    tmp_path: Path,
) -> None:
    prod_env = _base_env(tmp_path, test_mode=False)
    prod_env["QAAS_DATABASE_URL"] = (
        "postgresql://qaas:pw@postgres.railway.internal:5432/qaas_app"
    )
    settings: RuntimeSettings = load_runtime_settings(prod_env)
    service = build_orchestration_service(settings)
    assert isinstance(service.provider, UnavailableEffectProvider)
    assert service.instance_config == InstanceConfig.model_validate(
        deepcopy(_instance_dict())
    )
    assert CallerContext(
        subject="synthetic", instance_id=settings.instance_id, roles=["human_reviewer"]
    )
