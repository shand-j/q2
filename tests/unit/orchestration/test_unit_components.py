"""Unit tests for SQL store, HMAC auth, state/ledger edges, telemetry, and SPI."""

from __future__ import annotations

import time
import uuid
from contextlib import asynccontextmanager
from typing import Any
from unittest.mock import patch

import pytest
from sqlalchemy.dialects import postgresql
from sqlalchemy.schema import CreateTable

from qaas.contracts.adapter_spi import (
    IdempotencyIdentity,
    ReconcileRequest,
    StatusRequest,
)
from qaas.contracts.canonical import canonical_sha256
from qaas.contracts.common import CONTRACT_VERSION, ErrorClass, RunState
from qaas.contracts.models import RunSpec
from qaas.deployment.secrets import SigningContext
from qaas.orchestration import (
    InMemoryOrchestrationStore,
    SideEffectLedger,
    build_async_engine,
    build_session_factory,
)
from qaas.orchestration.api import (
    HmacBearerAuthenticator,
    TokenClaims,
    UnauthenticatedError,
    create_app,
)
from qaas.orchestration.db import (
    Base,
    OrchestrationRunRow,
    OrchestrationSideEffectRow,
    SqlAlchemyOrchestrationStore,
)
from qaas.orchestration.errors import (
    IdempotencyConflictError,
    InvalidTransitionError,
)
from qaas.orchestration.models import (
    CredentialRecord,
    RunTransitionRecord,
    ShardPhase,
    ShardState,
    SideEffectKind,
    SideEffectState,
    SystemClock,
    WaitKind,
    WaitRecord,
    WaitTimeoutAction,
)
from qaas.orchestration.retry import deterministic_backoff
from qaas.orchestration.service import LocalWorkflowStarter, workflow_id_for
from qaas.orchestration.telemetry import OrchestrationTelemetry, configure_from_env
from qaas.orchestration.temporal_workflows import OrphanReconcilerWorkflow

from .conftest import TemporalHarness, make_start_payload


class _FakeResult:
    def __init__(self, rows: list[Any]) -> None:
        self._rows = rows

    def scalar_one_or_none(self) -> Any | None:
        return self._rows[0] if self._rows else None

    def scalars(self) -> _FakeResult:
        return self

    def all(self) -> list[Any]:
        return list(self._rows)


class _FakeAsyncSession:
    """Minimal in-memory ``AsyncSession`` double for SQL store unit tests."""

    def __init__(self) -> None:
        self.tables: dict[type[Any], dict[Any, Any]] = {}
        self.committed = 0
        self.rolled_back = 0
        self.fail_next_commit: Exception | None = None

    async def __aenter__(self) -> _FakeAsyncSession:
        return self

    async def __aexit__(self, *_exc: object) -> None:
        return None

    @asynccontextmanager
    async def begin(self) -> Any:
        try:
            yield self
            await self.commit()
        except Exception:
            await self.rollback()
            raise

    async def get(
        self, model: type[Any], pk: Any, *, with_for_update: bool = False
    ) -> Any | None:
        key = pk if isinstance(pk, tuple) else (pk,)
        return self.tables.get(model, {}).get(key)

    def add(self, row: Any) -> None:
        model = type(row)
        table = self.tables.setdefault(model, {})
        pk_cols = [c.name for c in model.__table__.primary_key.columns]
        key = tuple(getattr(row, c) for c in pk_cols)
        if self.fail_next_commit is not None and model in (
            OrchestrationSideEffectRow,
            OrchestrationRunRow,
        ):
            raise self.fail_next_commit
        table[key] = row

    async def execute(self, stmt: Any) -> _FakeResult:
        model = stmt.column_descriptions[0]["type"]
        rows = list(self.tables.get(model, {}).values())
        for crit in stmt._where_criteria:
            left = crit.left.name
            rendered = str(crit).upper()
            if " IS NULL" in rendered:
                rows = [r for r in rows if getattr(r, left) is None]
                continue
            right = getattr(crit.right, "value", None)
            if isinstance(right, list):
                if "NOT IN" in rendered:
                    rows = [r for r in rows if getattr(r, left) not in right]
                else:
                    rows = [r for r in rows if getattr(r, left) in right]
            else:
                rows = [r for r in rows if getattr(r, left) == right]
        return _FakeResult(rows)

    async def commit(self) -> None:
        if self.fail_next_commit is not None:
            exc = self.fail_next_commit
            self.fail_next_commit = None
            raise exc
        self.committed += 1

    async def rollback(self) -> None:
        self.rolled_back += 1


def _sample_run(instance_id: str, run_id: str) -> tuple[Any, Any]:
    from qaas.orchestration.models import RunRecord, RunSubmissionRecord

    digest = canonical_sha256({"run_id": run_id})
    run = RunRecord(
        instance_id=instance_id,
        run_id=run_id,
        intent_id=str(uuid.uuid4()),
        idempotency_key=f"{instance_id}:{run_id}:key",
        state=RunState.REQUESTED,
        policy_version="1.1.0",
        input_digest=digest,
        run_spec={"run_id": run_id},
        created_by="tester",
        causation_id="unit-test",
        created_at="2026-12-17T00:00:00Z",
        updated_at="2026-12-17T00:00:00Z",
    )
    sub = RunSubmissionRecord(
        submission_id=str(uuid.uuid4()),
        instance_id=instance_id,
        intent_id=run.intent_id,
        idempotency_key=run.idempotency_key,
        run_id=run_id,
        submitted_by="tester",
        request_sha256=digest,
        submitted_at=run.created_at,
        is_duplicate=False,
    )
    return run, sub


async def test_postgresql_ddl_and_sqlalchemy_store_crud() -> None:
    for table in Base.metadata.sorted_tables:
        ddl = str(CreateTable(table).compile(dialect=postgresql.dialect()))
        assert "CREATE TABLE" in ddl
    assert "orchestration_side_effects" in Base.metadata.tables
    assert "orchestration_transitions" in Base.metadata.tables

    engine = build_async_engine(
        "postgresql+asyncpg://qaas:synthetic@localhost/qaas_app"
    )
    factory = build_session_factory(engine)
    assert factory is not None
    await engine.dispose()

    session = _FakeAsyncSession()
    store = SqlAlchemyOrchestrationStore(lambda: session)  # type: ignore[arg-type]
    iid = "11111111-1111-4111-8111-111111111111"
    run_id = str(uuid.uuid4())
    run, sub = _sample_run(iid, run_id)

    await store.insert_run(run, sub)
    loaded = await store.get_run(iid, run_id)
    assert loaded is not None and loaded.state == RunState.REQUESTED
    by_intent = await store.get_run_by_intent(iid, run.intent_id, run.idempotency_key)
    assert by_intent is not None and by_intent.run_id == run_id
    assert len(await store.list_runs(iid, non_terminal_only=True)) == 1

    transition = RunTransitionRecord(
        transition_id=str(uuid.uuid4()),
        instance_id=iid,
        run_id=run_id,
        sequence=1,
        from_state=RunState.REQUESTED,
        to_state=RunState.POLICY_CHECKED,
        guard="policy_admitted",
        actor="policy_service",
        causation_id="c1",
        policy_version="1.1.0",
        input_digest=run.input_digest,
        occurred_at=run.created_at,
    )
    updated = run.model_copy(update={"state": RunState.POLICY_CHECKED})
    saved = await store.save_run(updated, expected_version=1, transition=transition)
    assert saved.version == 2
    with pytest.raises(InvalidTransitionError):
        await store.save_run(updated, expected_version=1)
    assert len(await store.list_transitions(iid, run_id)) == 1

    sub2 = sub.model_copy(
        update={"submission_id": str(uuid.uuid4()), "is_duplicate": True}
    )
    await store.add_submission(sub2)
    assert len(await store.list_submissions(iid, run_id)) == 2

    identity = IdempotencyIdentity(
        instance_id=iid,
        run_id=run_id,
        attempt=1,
        shard_id="shard-1",
        idempotency_key="idem-key-0001",
        request_sha256=run.input_digest,
    )
    from qaas.orchestration.models import (
        EffectOwner,
        IdempotencyStrategy,
        SideEffectRecord,
    )

    effect = SideEffectRecord(
        effect_id=str(uuid.uuid4()),
        instance_id=iid,
        run_id=run_id,
        kind=SideEffectKind.SANDBOX_CREATE,
        owner=EffectOwner.TEMPORAL,
        activity_name="orchestration.provision_shard",
        strategy=IdempotencyStrategy.QUERY_BEFORE_CREATE,
        identity=identity,
        request_sha256=run.input_digest,
        state=SideEffectState.PENDING,
        attempt=1,
        created_at=run.created_at,
        updated_at=run.created_at,
        history=[SideEffectState.PENDING],
    )
    await store.insert_effect(effect)
    assert (await store.get_effect(iid, effect.effect_id)) is not None
    assert (
        await store.get_effect_by_identity(iid, identity, SideEffectKind.SANDBOX_CREATE)
    ) is not None
    in_flight = effect.model_copy(update={"state": SideEffectState.IN_FLIGHT})
    await store.update_effect(in_flight, expected_state=SideEffectState.PENDING)
    assert (
        len(await store.list_effects(iid, run_id, states=(SideEffectState.IN_FLIGHT,)))
        == 1
    )

    shard = ShardState(
        shard_id="shard-1",
        instance_id=iid,
        run_id=run_id,
        attempt=1,
        ordinal=0,
        total=1,
        idempotency_key="idem-key-0001",
        phase=ShardPhase.PROVISIONING,
        updated_at=run.created_at,
    )
    await store.upsert_shard(shard)
    assert (await store.get_shard(iid, run_id, 1, "shard-1")) is not None
    assert len(await store.list_shards(iid, run_id)) == 1

    cred = CredentialRecord(
        credential_id=str(uuid.uuid4()),
        instance_id=iid,
        run_id=run_id,
        shard_id="shard-1",
        audience="artifact-upload",
        secret_ref="env-ref://QAAS_EPHEMERAL_TEST",
        issued_at=run.created_at,
        expires_at="2026-12-17T00:15:00Z",
    )
    await store.upsert_credential(cred)
    await store.upsert_credential(
        cred.model_copy(update={"revoked_at": run.created_at})
    )
    assert len(await store.list_credentials(iid, run_id, active_only=True)) == 0

    wait = WaitRecord(
        wait_id=str(uuid.uuid4()),
        instance_id=iid,
        run_id=run_id,
        kind=WaitKind.APPROVAL,
        opened_at=run.created_at,
        deadline_at="2026-12-17T00:05:00Z",
        on_timeout=WaitTimeoutAction.REJECT,
        resume_state=RunState.PROVISIONING,
    )
    await store.upsert_wait(wait)
    await store.upsert_wait(wait.model_copy(update={"resolved_at": run.created_at}))
    assert len(await store.list_waits(iid, run_id)) == 1

    audit1 = await store.append_audit(
        instance_id=iid,
        actor="tester",
        roles=["consultant_launcher"],
        action="run.start",
        target_id=run_id,
        outcome="allowed",
        reason="ok",
        request_digest=run.input_digest,
        occurred_at=run.created_at,
    )
    audit2 = await store.append_audit(
        instance_id=iid,
        actor="tester",
        roles=["consultant_launcher"],
        action="run.cancel",
        target_id=run_id,
        outcome="allowed",
        reason="stop",
        request_digest=run.input_digest,
        occurred_at=run.created_at,
    )
    assert audit1.sequence == 1 and audit2.sequence == 2
    assert audit2.previous_digest == audit1.record_digest
    assert len(await store.list_audits(iid, run_id)) == 2


@pytest.mark.at("AT-003-01")
async def test_inmemory_store_version_conflict_and_digest_guard() -> None:
    store = InMemoryOrchestrationStore()
    iid = "11111111-1111-4111-8111-111111111111"
    run_id = str(uuid.uuid4())
    run, sub = _sample_run(iid, run_id)
    await store.insert_run(run, sub)
    with pytest.raises(IdempotencyConflictError):
        await store.insert_run(
            run.model_copy(update={"input_digest": canonical_sha256({"x": 1})}), sub
        )
    with pytest.raises(InvalidTransitionError):
        await store.save_run(run, expected_version=99)
    assert await store.get_run("22222222-2222-4222-8222-222222222222", run_id) is None


@pytest.mark.at("AT-003-05")
async def test_hmac_bearer_authenticator_and_api_edges(rig: Any) -> None:
    import httpx

    signing = SigningContext(key_id="test-hmac", key_hex="ab" * 32, test_only=True)
    iid = rig.service.instance_id
    now = int(time.time())
    auth = HmacBearerAuthenticator(signing, expected_instance_id=iid)

    valid = HmacBearerAuthenticator.issue_token(
        signing,
        TokenClaims(
            sub="consultant.synthetic@example.invalid",
            instance_id=iid,
            roles=("consultant_launcher", "human_reviewer"),
            exp=now + 300,
        ),
    )
    caller = await auth.authenticate(f"Bearer {valid}")
    assert caller.instance_id == iid

    expired = HmacBearerAuthenticator.issue_token(
        signing,
        TokenClaims(
            sub="consultant.synthetic@example.invalid",
            instance_id=iid,
            roles=("consultant_launcher",),
            exp=now - 10,
        ),
    )
    with pytest.raises(UnauthenticatedError):
        await auth.authenticate(f"Bearer {expired}")
    with pytest.raises(UnauthenticatedError):
        await auth.authenticate(f"Bearer {valid[:-2]}00")
    with pytest.raises(UnauthenticatedError):
        await auth.authenticate("Basic abc")
    with pytest.raises(UnauthenticatedError):
        await auth.authenticate("Bearer qaas1.not-base64!!!.deadbeef")

    foreign = HmacBearerAuthenticator.issue_token(
        signing,
        TokenClaims(
            sub="other@example.invalid",
            instance_id="22222222-2222-4222-8222-222222222222",
            roles=("consultant_launcher",),
            exp=now + 300,
        ),
    )
    from qaas.orchestration.errors import CrossInstanceAccessError

    with pytest.raises(CrossInstanceAccessError):
        await auth.authenticate(f"Bearer {foreign}")

    app = create_app(rig.service, auth)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://t"
    ) as client:
        health = await client.get("/healthz")
        assert health.status_code == 200
        assert health.json()["healthy"] is True

        run_id = str(uuid.uuid4())
        spec = rig.spec(run_id=run_id, shard_limit=1)
        bad_major = make_start_payload(spec)
        bad_major["contract_version"] = "2.0.0"
        rejected = await client.post(
            "/orchestration/start",
            json=bad_major,
            headers={"Authorization": f"Bearer {valid}"},
        )
        assert rejected.status_code == 422

        agents = make_start_payload(spec, agent_authoring=True)
        denied = await client.post(
            "/orchestration/start",
            json=agents,
            headers={"Authorization": f"Bearer {valid}"},
        )
        assert denied.status_code == 403

        ok = await client.post(
            "/orchestration/start",
            json=make_start_payload(spec),
            headers={"Authorization": f"Bearer {valid}"},
        )
        assert ok.status_code == 200

        status = await client.post(
            "/orchestration/status",
            json={
                "contract_version": CONTRACT_VERSION,
                "identity": {
                    "instance_id": iid,
                    "run_id": run_id,
                    "attempt": 1,
                    "idempotency_key": spec["idempotency_key"],
                },
            },
            headers={"Authorization": f"Bearer {valid}"},
        )
        assert status.status_code == 200
        assert status.json()["state"] == "running"

        run_resp = await client.get(
            f"/orchestration/runs/{run_id}",
            headers={"Authorization": f"Bearer {valid}"},
        )
        assert run_resp.status_code == 200
        hist_resp = await client.get(
            f"/orchestration/runs/{run_id}/transitions",
            headers={"Authorization": f"Bearer {valid}"},
        )
        assert hist_resp.status_code == 200
        audit_resp = await client.get(
            f"/orchestration/runs/{run_id}/audit",
            headers={"Authorization": f"Bearer {valid}"},
        )
        assert audit_resp.status_code == 200
        missing = await client.get(
            f"/orchestration/runs/{uuid.uuid4()}",
            headers={"Authorization": f"Bearer {valid}"},
        )
        assert missing.status_code == 404

        premature_approve = await client.post(
            "/orchestration/approve",
            json={"run_id": run_id, "decision": "approved"},
            headers={"Authorization": f"Bearer {valid}"},
        )
        assert premature_approve.status_code == 409

        bad_replay = await client.post(
            "/orchestration/replay",
            json={"run_id": run_id},
            headers={"Authorization": f"Bearer {valid}"},
        )
        assert bad_replay.status_code == 409


@pytest.mark.at("AT-003-01")
async def test_state_machine_guards_and_idempotent_replay(rig: Any) -> None:
    run_id = str(uuid.uuid4())
    spec = rig.spec(run_id=run_id, shard_limit=1)
    run, _ = await rig.service.state.submit_intent(
        instance_id=spec["instance_id"],
        intent_id=spec["intent_id"],
        run_spec=RunSpec.model_validate(spec),
        submitted_by="tester",
        causation_id="c1",
        policy_version="1.1.0",
    )
    with pytest.raises(InvalidTransitionError):
        await rig.service.state.transition(
            instance_id=spec["instance_id"],
            run_id=run_id,
            to_state=RunState.EXECUTING,
            actor="temporal",
            causation_id="skip",
            policy_version="1.1.0",
        )
    with pytest.raises(InvalidTransitionError):
        await rig.service.state.transition(
            instance_id=spec["instance_id"],
            run_id=run_id,
            to_state=RunState.POLICY_CHECKED,
            actor="temporal",
            causation_id="wrong-actor",
            policy_version="1.1.0",
        )
    first = await rig.service.state.transition(
        instance_id=spec["instance_id"],
        run_id=run_id,
        to_state=RunState.POLICY_CHECKED,
        actor="policy_service",
        causation_id="c1:policy",
        policy_version="1.1.0",
    )
    replayed = await rig.service.state.transition(
        instance_id=spec["instance_id"],
        run_id=run_id,
        to_state=RunState.POLICY_CHECKED,
        actor="policy_service",
        causation_id="c1:policy",
        policy_version="1.1.0",
    )
    assert first.transition_id == replayed.transition_id
    assert len(await rig.service.state.history(spec["instance_id"], run_id)) == 1
    assert run.version == 1


@pytest.mark.at("AT-003-02")
async def test_ledger_lease_expiry_and_compensation_guards(rig: Any) -> None:
    run_id = str(uuid.uuid4())
    identity = IdempotencyIdentity(
        instance_id=rig.service.instance_id,
        run_id=run_id,
        attempt=1,
        idempotency_key="lease-test-key-0001",
        request_sha256=canonical_sha256({"a": 1}),
    )
    ledger: SideEffectLedger = rig.service.ledger
    first, dispatch1 = await ledger.begin(
        instance_id=rig.service.instance_id,
        run_id=run_id,
        kind=SideEffectKind.SANDBOX_CREATE,
        identity=identity,
        request_sha256=identity.request_sha256 or "",
        now="2026-12-17T00:00:00Z",
    )
    assert dispatch1 is True
    second, dispatch2 = await ledger.begin(
        instance_id=rig.service.instance_id,
        run_id=run_id,
        kind=SideEffectKind.SANDBOX_CREATE,
        identity=identity,
        request_sha256=identity.request_sha256 or "",
        now="2026-12-17T00:00:30Z",
    )
    assert dispatch2 is False
    assert second.effect_id == first.effect_id

    third, dispatch3 = await ledger.begin(
        instance_id=rig.service.instance_id,
        run_id=run_id,
        kind=SideEffectKind.SANDBOX_CREATE,
        identity=identity,
        request_sha256=identity.request_sha256 or "",
        now="2026-12-17T00:02:00Z",
    )
    assert dispatch3 is True
    assert third.effect_id == first.effect_id

    with pytest.raises(IdempotencyConflictError):
        await ledger.begin(
            instance_id=rig.service.instance_id,
            run_id=run_id,
            kind=SideEffectKind.SANDBOX_CREATE,
            identity=identity,
            request_sha256=canonical_sha256({"a": 2}),
            now="2026-12-17T00:02:01Z",
        )

    from qaas.contracts.adapter_spi import AdapterError

    await ledger.fail(
        instance_id=rig.service.instance_id,
        effect_id=first.effect_id,
        error=AdapterError(
            error_class=ErrorClass.PRODUCT_FAILURE,
            code="failed",
            message="not applied",
            retryable=False,
            outcome_unknown=False,
        ),
    )
    with pytest.raises(InvalidTransitionError):
        await ledger.begin(
            instance_id=rig.service.instance_id,
            run_id=run_id,
            kind=SideEffectKind.SANDBOX_CREATE,
            identity=identity,
            request_sha256=identity.request_sha256 or "",
        )


@pytest.mark.at("AT-003-03")
def test_deterministic_backoff_and_telemetry_config() -> None:
    values = [deterministic_backoff(attempt, seed="k") for attempt in range(1, 10)]
    for attempt, value in enumerate(values, start=1):
        expected_base = min(30.0, 2.0 ** (attempt - 1))
        assert 0.5 * expected_base <= value <= 1.5 * expected_base
    assert deterministic_backoff(3, seed="k") == deterministic_backoff(3, seed="k")

    assert isinstance(configure_from_env({}), OrchestrationTelemetry)
    with (
        patch(
            "opentelemetry.exporter.otlp.proto.grpc.trace_exporter.OTLPSpanExporter"
        ) as span_exp,
        patch(
            "opentelemetry.exporter.otlp.proto.grpc.metric_exporter.OTLPMetricExporter"
        ) as metric_exp,
        patch("opentelemetry.sdk.trace.export.BatchSpanProcessor"),
        patch("opentelemetry.sdk.metrics.export.PeriodicExportingMetricReader"),
    ):
        configured = configure_from_env(
            {"OTEL_EXPORTER_OTLP_ENDPOINT": "http://otel-collector:4317"}
        )
        assert configured.sink is None
        assert span_exp.called and metric_exp.called

    clock = SystemClock()
    assert clock.now_iso().endswith("Z")
    assert clock.monotonic() > 0


@pytest.mark.at("AT-003-05")
async def test_orphan_reconciler_workflow_runs_sweeps(
    harness: TemporalHarness,
) -> None:
    await harness.start_worker()
    handle = await harness.env.client.start_workflow(
        OrphanReconcilerWorkflow.run,
        args=[harness.rig.service.instance_id, 1],
        id=f"reconciler-{uuid.uuid4()}",
        task_queue=harness.task_queue,
    )
    for _ in range(100):
        if await handle.query("sweeps") >= 2:
            break
        await harness.env.sleep(1)
        import asyncio

        await asyncio.sleep(0.01)
    assert await handle.query("sweeps") >= 2
    await handle.cancel()
    from temporalio.client import WorkflowFailureError

    with pytest.raises(WorkflowFailureError):
        await handle.result()


@pytest.mark.at("AT-003-02")
async def test_spi_health_status_and_missing_reconcile(rig: Any) -> None:
    from qaas.contracts.adapter_spi import MajorVersionRejectedError

    health = await rig.service.health()
    assert health.healthy is True
    with pytest.raises(MajorVersionRejectedError):
        await rig.service.health("2.0.0")

    missing_id = IdempotencyIdentity(
        instance_id=rig.service.instance_id,
        run_id=str(uuid.uuid4()),
        attempt=1,
        idempotency_key="missing-run-key-0001",
    )
    status = await rig.service.status(
        StatusRequest(contract_version=CONTRACT_VERSION, identity=missing_id)
    )
    assert status.state == "unknown"

    rec = await rig.service.reconcile(
        ReconcileRequest(
            contract_version=CONTRACT_VERSION,
            identity=missing_id,
            reason="not_found",
        )
    )
    assert rec.state == "unknown"

    local = LocalWorkflowStarter()
    assert await local.query("wf-missing", "snapshot") is None
    await local.signal("wf-missing", "cancel", "reason")
    assert local.signals == [("wf-missing", "cancel", ("reason",))]
    assert workflow_id_for("inst", "run").startswith("qaas-run-inst-run")


@pytest.mark.at("AT-003-01")
async def test_state_concurrent_replay_and_cross_instance_submit(rig: Any) -> None:
    from qaas.orchestration.errors import CrossInstanceAccessError

    spec = rig.spec(run_id=str(uuid.uuid4()), shard_limit=1)
    with pytest.raises(CrossInstanceAccessError):
        await rig.service.state.submit_intent(
            instance_id="22222222-2222-4222-8222-222222222222",
            intent_id=spec["intent_id"],
            run_spec=RunSpec.model_validate(spec),
            submitted_by="tester",
            causation_id="c1",
            policy_version="1.1.0",
        )
    with pytest.raises(CrossInstanceAccessError):
        await rig.service.state.submit_intent(
            instance_id=spec["instance_id"],
            intent_id=str(uuid.uuid4()),
            run_spec=RunSpec.model_validate(spec),
            submitted_by="tester",
            causation_id="c1",
            policy_version="1.1.0",
        )

    run, _ = await rig.service.state.submit_intent(
        instance_id=spec["instance_id"],
        intent_id=spec["intent_id"],
        run_spec=RunSpec.model_validate(spec),
        submitted_by="tester",
        causation_id="c1",
        policy_version="1.1.0",
    )
    committed = RunTransitionRecord(
        transition_id=str(uuid.uuid4()),
        instance_id=spec["instance_id"],
        run_id=run.run_id,
        sequence=1,
        from_state=RunState.REQUESTED,
        to_state=RunState.POLICY_CHECKED,
        guard="policy_admitted",
        actor="policy_service",
        causation_id="c1:policy",
        policy_version="1.1.0",
        input_digest=run.input_digest,
        occurred_at=run.created_at,
    )
    await rig.store.save_run(
        run.model_copy(update={"state": RunState.POLICY_CHECKED}),
        expected_version=1,
        transition=committed,
    )

    # Simulate a stale worker that read REQUESTED before another worker committed.
    original_get = rig.store.get_run
    original_list = rig.store.list_transitions
    get_calls = 0
    list_calls = 0

    async def stale_get(*args: Any, **kwargs: Any) -> Any:
        nonlocal get_calls
        get_calls += 1
        return run if get_calls == 1 else await original_get(*args, **kwargs)

    async def empty_then_real(*args: Any, **kwargs: Any) -> Any:
        nonlocal list_calls
        list_calls += 1
        return [] if list_calls == 1 else await original_list(*args, **kwargs)

    rig.store.get_run = stale_get  # type: ignore[method-assign]
    rig.store.list_transitions = empty_then_real  # type: ignore[method-assign]
    replayed = await rig.service.state.transition(
        instance_id=spec["instance_id"],
        run_id=run.run_id,
        to_state=RunState.POLICY_CHECKED,
        actor="policy_service",
        causation_id="c1:policy",
        policy_version="1.1.0",
    )
    assert replayed.transition_id == committed.transition_id
    rig.store.get_run = original_get  # type: ignore[method-assign]
    rig.store.list_transitions = original_list  # type: ignore[method-assign]

    cancelled = await rig.service.state.request_cancel(
        instance_id=spec["instance_id"],
        run_id=run.run_id,
        requested_by="tester",
        reason="done",
        causation_id="cancel-1",
        policy_version="1.1.0",
    )
    again = await rig.service.state.request_cancel(
        instance_id=spec["instance_id"],
        run_id=run.run_id,
        requested_by="tester",
        reason="done",
        causation_id="cancel-1",
        policy_version="1.1.0",
    )
    assert cancelled.state == RunState.CANCELLED
    assert again.version == cancelled.version


@pytest.mark.at("AT-003-02")
async def test_reconciler_adopts_credentials_and_sweeps_dormant_capacity(
    rig: Any,
) -> None:
    from qaas.contracts.adapter_spi import AdapterError
    from qaas.orchestration.errors import EffectNotFoundError

    iid = rig.service.instance_id
    run_id = str(uuid.uuid4())
    spec = rig.spec(run_id=run_id, shard_limit=1)
    run, _ = await rig.service.state.submit_intent(
        instance_id=iid,
        intent_id=spec["intent_id"],
        run_spec=RunSpec.model_validate(spec),
        submitted_by="tester",
        causation_id="c1",
        policy_version="1.1.0",
    )
    shard_id = "shard-001-abcdef123456"
    await rig.store.upsert_shard(
        ShardState(
            shard_id=shard_id,
            instance_id=iid,
            run_id=run_id,
            attempt=1,
            ordinal=0,
            total=1,
            idempotency_key="idem-cred-0001",
            phase=ShardPhase.PROVISIONING,
            updated_at=run.created_at,
        )
    )
    identity = IdempotencyIdentity(
        instance_id=iid,
        run_id=run_id,
        attempt=1,
        shard_id=shard_id,
        idempotency_key="idem-cred-0001:cred",
        request_sha256=run.input_digest,
    )
    rig.provider.timeout_once.add(SideEffectKind.CREDENTIAL_ISSUE)
    record, dispatch = await rig.service.ledger.begin(
        instance_id=iid,
        run_id=run_id,
        kind=SideEffectKind.CREDENTIAL_ISSUE,
        identity=identity,
        request_sha256=run.input_digest,
    )
    assert dispatch is True
    outcome = await rig.provider.issue_credentials(
        identity=identity,
        shard_id=shard_id,
        audience="artifact-upload",
        ttl_seconds=900,
    )
    assert outcome.state == "unknown"
    await rig.service.ledger.mark_unknown(
        instance_id=iid,
        effect_id=record.effect_id,
        error=outcome.error
        or AdapterError(
            error_class=ErrorClass.UNKNOWN,
            code="timeout",
            message="timeout",
            retryable=False,
            outcome_unknown=True,
        ),
    )
    resolved = await rig.service.reconciler.reconcile_effect(
        instance_id=iid, effect_id=record.effect_id
    )
    assert resolved.state == SideEffectState.RECONCILED
    updated_shard = await rig.store.get_shard(iid, run_id, 1, shard_id)
    assert updated_shard is not None and updated_shard.credential_id is not None
    assert len(await rig.store.list_credentials(iid, run_id)) == 1

    # Live lease is respected by passive reconciliation.
    live_id = IdempotencyIdentity(
        instance_id=iid,
        run_id=run_id,
        attempt=1,
        idempotency_key="idem-live-lease-0001",
        request_sha256=run.input_digest,
    )
    live_rec, _ = await rig.service.ledger.begin(
        instance_id=iid,
        run_id=run_id,
        kind=SideEffectKind.SANDBOX_CREATE,
        identity=live_id,
        request_sha256=run.input_digest,
        now="2099-01-01T00:00:00Z",
    )
    untouched = await rig.service.reconciler.reconcile_effect(
        instance_id=iid, effect_id=live_rec.effect_id
    )
    assert untouched.state == SideEffectState.IN_FLIGHT
    with pytest.raises(EffectNotFoundError):
        await rig.service.reconciler.reconcile_effect(
            instance_id=iid, effect_id=str(uuid.uuid4())
        )

    # Expired capacity wait sweeps to dormant.
    cap_run_id = str(uuid.uuid4())
    cap_spec = rig.spec(run_id=cap_run_id, shard_limit=1)
    _cap_run, _ = await rig.service.state.submit_intent(
        instance_id=iid,
        intent_id=cap_spec["intent_id"],
        run_spec=RunSpec.model_validate(cap_spec),
        submitted_by="tester",
        causation_id="cap-1",
        policy_version="1.1.0",
    )
    await rig.service.activities.policy_check(cap_run_id)
    for idx in range(8):
        rig.provider.sandboxes[f"vm-cap-{idx}"] = {
            "instance_id": iid,
            "run_id": cap_run_id,
            "shard_id": f"s-{idx}",
            "destroyed": False,
        }
    assert await rig.service.activities.check_capacity(cap_run_id, 1) is False
    await rig.service.activities.open_wait(
        cap_run_id, "capacity", 5, "dormant", "PROVISIONING"
    )
    rig.clock.advance(10)
    report = await rig.service.reconciler.sweep(instance_id=iid)
    assert report.stuck_runs_recovered == 1
    parked = await rig.store.get_run(iid, cap_run_id)
    assert parked is not None and parked.dormant is True
    assert parked.state == RunState.WAITING_CAPACITY
