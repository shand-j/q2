"""Regression tests for PR #41 peer + QA review findings (round 2).

Covers Peer B1-B5 / non-blocking items and QA B1-B9 / non-blocking items using
real Temporal time-skipping workers and a real async SQLite SQLAlchemy engine.
"""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from pathlib import Path
from typing import Any
from unittest.mock import patch

import aiosqlite
import pytest
from jsonschema import Draft202012Validator
from pydantic import ValidationError
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012
from temporalio.exceptions import ApplicationError

from qaas.contracts.adapter_spi import (
    CancelRequest,
    IdempotencyIdentity,
    StartRequest,
    StatusRequest,
)
from qaas.contracts.canonical import canonical_sha256
from qaas.contracts.common import (
    CONTRACT_VERSION,
    ErrorClass,
    RunState,
    ShardStatus,
)
from qaas.contracts.models import InstanceConfig
from qaas.deployment.secrets import SigningContext
from qaas.orchestration.api import (
    CallerContext,
    HmacBearerAuthenticator,
    StaticTokenAuthenticator,
    TokenClaims,
    create_app,
)
from qaas.orchestration.db import (
    Base,
    InMemoryOrchestrationStore,
    SqlAlchemyOrchestrationStore,
    build_async_engine,
    build_session_factory,
    verify_audit_chain,
)
from qaas.orchestration.errors import (
    BudgetExceededError,
    CrossInstanceAccessError,
    IdempotencyConflictError,
    InvalidPayloadError,
    InvalidTransitionError,
)
from qaas.orchestration.models import (
    BudgetLimits,
    BudgetUsage,
    RetryAction,
    RunExecutionOptions,
    ShardPhase,
    SideEffectKind,
    SideEffectState,
)
from qaas.orchestration.ports import failed_outcome, unknown_timeout_outcome
from qaas.orchestration.retry import FailureSignatureGuard, deterministic_backoff
from qaas.orchestration.telemetry import configure_from_env

from .conftest import REPO_ROOT, TemporalHarness, make_start_payload


def _spi_start_validator(repo_root: Path = REPO_ROOT) -> Draft202012Validator:
    spi_dir = repo_root / "contracts" / "adapter-spi" / "v1"
    v1_dir = repo_root / "contracts" / "v1"
    registry = Registry()
    for path, uri in (
        (
            spi_dir / "orchestration-adapter.json",
            "https://factory.internal/schemas/qaas/adapter-spi/v1/orchestration-adapter.json",
        ),
        (
            spi_dir / "common.json",
            "https://factory.internal/schemas/qaas/adapter-spi/v1/common.json",
        ),
        (
            v1_dir / "run-spec.json",
            "https://factory.internal/schemas/qaas/v1/run-spec.json",
        ),
        (
            v1_dir / "common.json",
            "https://factory.internal/schemas/qaas/v1/common.json",
        ),
    ):
        registry = registry.with_resource(
            uri,
            Resource.from_contents(
                json.loads(path.read_text(encoding="utf-8")),
                default_specification=DRAFT202012,
            ),
        )
    wrapper = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://factory.internal/schemas/qaas/adapter-spi/v1/orchestration-start-request.json",
        "$ref": "orchestration-adapter.json#/properties/start",
    }
    registry = registry.with_resource(
        wrapper["$id"],
        Resource.from_contents(wrapper, default_specification=DRAFT202012),
    )
    return Draft202012Validator(wrapper, registry=registry)


# ---------------------------------------------------------------------------
# Peer Finding 5 (Lead directive): SPI start payload schema conformance
# ---------------------------------------------------------------------------


@pytest.mark.at("AT-003-01")
async def test_start_payload_strictly_conforms_to_spi_schema(
    harness: TemporalHarness,
    api_client: Any,
) -> None:
    validator = _spi_start_validator()
    run_id = str(uuid.uuid4())
    spec = harness.rig.spec(run_id=run_id, shard_limit=1)
    canonical = make_start_payload(spec)

    assert list(validator.iter_errors(canonical)) == []
    accepted = await harness.rig.service.start(StartRequest.model_validate(canonical))
    assert accepted.state == "accepted"

    for extra_key, extra_val in (
        ("require_approval", True),
        ("submission_id", str(uuid.uuid4())),
        ("shard_count", 4),
        ("max_concurrent_shards", 2),
        ("approval_timeout_seconds", 5),
        ("causation_id", "spoofed"),
        ("submitted_by", "spoofed"),
        ("agent_authoring", False),
    ):
        bad = make_start_payload(spec)
        bad["payload"][extra_key] = extra_val
        errors = list(validator.iter_errors(bad))
        assert errors, f"schema must reject extra payload key {extra_key}"
        with pytest.raises(
            (InvalidPayloadError, InvalidTransitionError, ValidationError)
        ):
            await harness.rig.service.start(StartRequest.model_validate(bad))
        http_resp = await api_client.post(
            "/orchestration/start",
            json=bad,
            headers={"Authorization": "Bearer consultant-token"},
        )
        assert http_resp.status_code == 422, extra_key

    # Server-side profile options drive approval without non-canonical payload keys.
    approval_run_id = str(uuid.uuid4())
    approval_spec = harness.rig.spec(run_id=approval_run_id, shard_limit=1)
    harness.rig.service.profile_options["deterministic-unit"] = RunExecutionOptions(
        require_approval=True, approval_timeout_seconds=60
    )
    await harness.start_worker()
    handle = await harness.start_run(approval_spec)
    await harness.wait_for_stage(handle, "waiting_approval")
    await asyncio.sleep(0.2)
    creates_while_waiting = harness.rig.provider.sandbox_create_calls
    await asyncio.sleep(0.1)
    assert harness.rig.provider.sandbox_create_calls == creates_while_waiting
    owners = await harness.rig.provider.list_resource_owners(
        instance_id=spec["instance_id"]
    )
    assert approval_run_id not in owners.values()
    await harness.rig.service.approve(
        run_id=approval_run_id, approver="consultant.synthetic@example.invalid"
    )
    assert (await handle.result())["state"] == RunState.PROPOSED.value


# ---------------------------------------------------------------------------
# QA B1: TTL reconciler must not kill healthy long-running runs; cleanup digests
# ---------------------------------------------------------------------------


@pytest.mark.at("AT-003-05")
async def test_ttl_sweep_does_not_kill_healthy_long_running_run(
    harness: TemporalHarness,
) -> None:
    run_id = str(uuid.uuid4())
    spec = harness.rig.spec(run_id=run_id, shard_limit=1, deadline_seconds=1800)
    provider = harness.rig.provider
    entered = asyncio.Event()
    release = asyncio.Event()

    async def gate(_shard_id: str) -> None:
        entered.set()
        await release.wait()

    provider.before_execute_hook = gate
    await harness.start_worker()
    handle = await harness.start_run(spec)
    await asyncio.wait_for(entered.wait(), timeout=8.0)

    # Advance 301s (> 300s default TTL), still well within the 1800s run deadline
    # and the 900s credential TTL.
    harness.rig.clock.advance(301)
    report = await harness.rig.service.reconciler.sweep(
        instance_id=spec["instance_id"], ttl_seconds=300
    )
    assert report.orphan_sandboxes_destroyed == 0
    assert report.orphan_credentials_revoked == 0
    assert provider.sandbox_destroy_calls == 0
    assert provider.credential_revoke_calls == 0
    active = await provider.list_active_resources(instance_id=spec["instance_id"])
    assert len(active.sandbox_vm_ids) == 1
    assert len(active.credential_ids) == 1

    release.set()
    result = await handle.result()
    assert result["state"] == RunState.PROPOSED.value
    assert provider.sandbox_create_calls == 1
    assert provider.sandbox_destroy_calls == 1
    assert provider.credential_revoke_calls == 1


# ---------------------------------------------------------------------------
# QA B2: Expired IN_FLIGHT lease must reconcile by original identity first
# ---------------------------------------------------------------------------


@pytest.mark.at("AT-003-02")
async def test_expired_inflight_lease_reconciles_before_any_redispatch(
    harness: TemporalHarness,
) -> None:
    run_id = str(uuid.uuid4())
    spec = harness.rig.spec(run_id=run_id, shard_limit=1)
    provider = harness.rig.provider
    original = provider.provision_sandbox
    crashed = asyncio.Event()

    async def crash_after_apply(
        *, identity: Any, run_spec: dict[str, Any], shard_id: str
    ) -> Any:
        outcome = await original(
            identity=identity, run_spec=run_spec, shard_id=shard_id
        )
        if not crashed.is_set():
            crashed.set()
            raise ApplicationError(
                "crash after apply", type=ErrorClass.INFRASTRUCTURE_FAILURE.value
            )
        return outcome

    provider.provision_sandbox = crash_after_apply  # type: ignore[method-assign]
    await harness.start_worker()
    handle = await harness.start_run(spec)
    await asyncio.wait_for(crashed.wait(), timeout=8.0)

    # Expire the 60s ledger lease while attempt 1 is in retry backoff.
    harness.rig.clock.advance(120)
    result = await handle.result()
    assert result["state"] == RunState.PROPOSED.value
    assert provider.query_calls >= 1, "must query original identity after lease expiry"
    assert provider.sandbox_create_calls == 1, (
        "must not create a second VM after lease expiry"
    )
    assert len(provider.sandboxes) == 1
    active = await provider.list_active_resources(instance_id=spec["instance_id"])
    assert active.sandbox_vm_ids == []


# ---------------------------------------------------------------------------
# QA B3: Concurrent start TOCTOU race (in-memory + real async SQLite SQL store)
# ---------------------------------------------------------------------------


@pytest.mark.at("AT-003-01")
async def test_concurrent_identical_starts_all_succeed_with_single_run(
    rig: Any,
) -> None:
    run_id = str(uuid.uuid4())
    spec = rig.spec(run_id=run_id, shard_limit=1)
    requests = [
        StartRequest.model_validate(make_start_payload(spec)) for _ in range(10)
    ]
    results = await asyncio.gather(
        *(rig.service.start(r) for r in requests), return_exceptions=True
    )
    errors = [r for r in results if isinstance(r, BaseException)]
    assert errors == [], f"identical concurrent starts must not fail: {errors}"
    assert {r.identity.run_id for r in results} == {run_id}  # type: ignore[union-attr]
    runs = await rig.store.list_runs(spec["instance_id"])
    assert len(runs) == 1
    subs = await rig.store.list_submissions(spec["instance_id"], run_id)
    assert len(subs) == 10
    assert len({s.submission_id for s in subs}) == 10


@pytest.mark.at("AT-003-01")
async def test_concurrent_conflicting_starts_persist_exactly_one_run(rig: Any) -> None:
    intent_id = str(uuid.uuid4())
    key = f"{rig.service.instance_id}:{intent_id}:shared-key"
    spec_a = rig.spec(
        run_id=str(uuid.uuid4()),
        intent_id=intent_id,
        idempotency_key=key,
        shard_limit=1,
    )
    spec_b = rig.spec(
        run_id=str(uuid.uuid4()),
        intent_id=intent_id,
        idempotency_key=key,
        shard_limit=2,
    )

    results = await asyncio.gather(
        rig.service.start(StartRequest.model_validate(make_start_payload(spec_a))),
        rig.service.start(StartRequest.model_validate(make_start_payload(spec_b))),
        return_exceptions=True,
    )
    successes = [r for r in results if not isinstance(r, BaseException)]
    conflicts = [r for r in results if isinstance(r, IdempotencyConflictError)]
    assert len(successes) == 1
    assert len(conflicts) == 1
    runs = await rig.store.list_runs(spec_a["instance_id"])
    assert len(runs) == 1


@pytest.mark.at("AT-003-01")
@pytest.mark.at("AT-003-05")
async def test_real_sqlite_sqlalchemy_store_concurrency_and_rollback(
    rig: Any, tmp_path: Path
) -> None:
    engine = build_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'qaas_app.sqlite'}")
    async with engine.connect() as conn:
        raw = await conn.get_raw_connection()
        assert isinstance(raw.driver_connection, aiosqlite.Connection)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    store = SqlAlchemyOrchestrationStore(build_session_factory(engine))
    rig.service.store = store
    rig.service.state._store = store
    rig.service.ledger._store = store
    rig.service.reconciler._store = store

    run_id = str(uuid.uuid4())
    spec = rig.spec(run_id=run_id, shard_limit=1)
    reqs = [StartRequest.model_validate(make_start_payload(spec)) for _ in range(5)]
    results = await asyncio.gather(
        *(rig.service.start(r) for r in reqs), return_exceptions=True
    )
    errors = [r for r in results if isinstance(r, BaseException)]
    assert errors == [], f"real SQL concurrent identical starts failed: {errors}"
    assert len(await store.list_runs(spec["instance_id"])) == 1
    assert len(await store.list_submissions(spec["instance_id"], run_id)) == 5

    audits = await asyncio.gather(
        *(
            store.append_audit(
                instance_id=spec["instance_id"],
                actor="tester",
                roles=["consultant_launcher"],
                action="run.start",
                target_id=run_id,
                outcome="allowed",
                reason=f"concurrent-{i}",
                request_digest=canonical_sha256({"i": i}),
                occurred_at="2026-12-17T00:00:00Z",
            )
            for i in range(6)
        )
    )
    chain = await store.list_audits(spec["instance_id"])
    assert len(chain) >= 6
    assert verify_audit_chain(chain) is True
    assert len(audits) == 6

    # Conflicting concurrent digest on real SQL maps to IdempotencyConflictError.
    intent_id = str(uuid.uuid4())
    key = f"{spec['instance_id']}:{intent_id}:sql-race"
    s1 = rig.spec(
        run_id=str(uuid.uuid4()),
        intent_id=intent_id,
        idempotency_key=key,
        shard_limit=1,
    )
    s2 = rig.spec(
        run_id=str(uuid.uuid4()),
        intent_id=intent_id,
        idempotency_key=key,
        shard_limit=2,
    )
    conflict_results = await asyncio.gather(
        rig.service.start(StartRequest.model_validate(make_start_payload(s1))),
        rig.service.start(StartRequest.model_validate(make_start_payload(s2))),
        return_exceptions=True,
    )
    assert sum(isinstance(r, IdempotencyConflictError) for r in conflict_results) == 1
    assert not any(
        isinstance(r, BaseException) and not isinstance(r, IdempotencyConflictError)
        for r in conflict_results
    )

    # Mid-transition failure rolls back atomically on real SQL.
    before = await store.get_run(spec["instance_id"], run_id)
    assert before is not None
    from sqlalchemy.exc import IntegrityError

    from qaas.orchestration.models import RunTransitionRecord

    seed_transition = RunTransitionRecord(
        transition_id=str(uuid.uuid4()),
        instance_id=spec["instance_id"],
        run_id=run_id,
        sequence=1,
        from_state=RunState.REQUESTED,
        to_state=RunState.POLICY_CHECKED,
        guard="policy_admitted",
        actor="policy_service",
        causation_id="seed-1",
        policy_version="1.1.0",
        input_digest=before.input_digest,
        occurred_at="2026-12-17T00:00:00Z",
    )
    seeded = await store.save_run(
        before.model_copy(update={"state": RunState.POLICY_CHECKED}),
        expected_version=before.version,
        transition=seed_transition,
    )
    bad_transition = seed_transition.model_copy(
        update={
            "transition_id": str(uuid.uuid4()),
            "from_state": RunState.POLICY_CHECKED,
            "to_state": RunState.CANCELLED,
        }
    )
    with pytest.raises(IntegrityError):
        await store.save_run(
            seeded.model_copy(update={"state": RunState.CANCELLED}),
            expected_version=seeded.version,
            transition=bad_transition,
        )
    after = await store.get_run(spec["instance_id"], run_id)
    assert after is not None
    assert after.state == RunState.POLICY_CHECKED
    assert after.version == seeded.version
    await engine.dispose()


# ---------------------------------------------------------------------------
# QA B4 + Peer 1: Quarantine halts remaining shards; command_start failures
# ---------------------------------------------------------------------------


@pytest.mark.at("AT-003-03")
@pytest.mark.at("AT-003-05")
async def test_security_signal_halts_remaining_shards_and_cleans_up(
    harness: TemporalHarness,
) -> None:
    run_id = str(uuid.uuid4())
    spec = harness.rig.spec(run_id=run_id, shard_limit=5)
    provider = harness.rig.provider
    provider.security_signal_all = True

    await harness.start_worker()
    handle = await harness.start_run(spec, options={"max_concurrent_shards": 1})
    result = await handle.result()
    assert result["state"] == RunState.QUARANTINED.value
    assert provider.sandbox_create_calls == 1, (
        "quarantine must halt remaining shard scheduling"
    )
    assert provider.test_execute_calls == 1
    assert provider.artifact_finalize_calls == 0, (
        "never finalize artifacts on quarantine"
    )
    assert provider.sandbox_destroy_calls == 1
    assert provider.credential_revoke_calls == 1
    active = await provider.list_active_resources(instance_id=spec["instance_id"])
    assert active.sandbox_vm_ids == []
    assert active.credential_ids == []


@pytest.mark.at("AT-003-03")
@pytest.mark.at("AT-003-05")
@pytest.mark.parametrize(
    ("mode", "expected_state"),
    [
        ("security", RunState.QUARANTINED),
        ("product", RunState.REJECTED),
        ("unknown", RunState.REJECTED),
    ],
)
async def test_command_start_failures_classify_quarantine_and_cleanup(
    harness: TemporalHarness,
    mode: str,
    expected_state: RunState,
) -> None:
    run_id = str(uuid.uuid4())
    spec = harness.rig.spec(run_id=run_id, shard_limit=1)
    provider = harness.rig.provider
    original = provider.start_command

    async def failing_start(
        *, identity: Any, sandbox_vm_id: str, command: str, term_grace_seconds: int
    ) -> Any:
        if mode == "security":
            return failed_outcome(
                ErrorClass.SECURITY_SIGNAL, "forbidden_command", "command policy denied"
            )
        if mode == "product":
            return failed_outcome(
                ErrorClass.PRODUCT_FAILURE, "spawn_defect", "product defect on spawn"
            )
        await original(
            identity=identity,
            sandbox_vm_id=sandbox_vm_id,
            command=command,
            term_grace_seconds=term_grace_seconds,
        )
        return unknown_timeout_outcome("cmd-timeout")

    provider.start_command = failing_start  # type: ignore[method-assign]
    await harness.start_worker()
    handle = await harness.start_run(spec)
    result = await handle.result()
    assert result["state"] == expected_state.value
    assert provider.artifact_finalize_calls == 0 if mode == "security" else True

    shards = await harness.rig.store.list_shards(spec["instance_id"], run_id)
    assert len(shards) == 1
    assert shards[0].phase != ShardPhase.RUNNING, "shard must not be stranded RUNNING"
    active = await provider.list_active_resources(instance_id=spec["instance_id"])
    assert active.sandbox_vm_ids == []
    assert active.credential_ids == []


# ---------------------------------------------------------------------------
# QA B5 + Peer 3: Replay semantics for terminal FAILED vs dormant runs
# ---------------------------------------------------------------------------


@pytest.mark.at("AT-003-01")
async def test_replay_terminal_failed_run_rejected_without_side_effects(
    harness: TemporalHarness,
    api_client: Any,
) -> None:
    from .test_at_003_04_durable_wait import _fill_instance_sandboxes

    await _fill_instance_sandboxes(harness, 8)
    run_id = str(uuid.uuid4())
    spec = harness.rig.spec(run_id=run_id, shard_limit=1, deadline_seconds=60)
    handle = await harness.start_run(
        spec,
        options={"capacity_timeout_seconds": 1, "capacity_on_timeout": "reject"},
    )
    await harness.start_worker()
    assert (await handle.result())["state"] == RunState.FAILED.value
    creates_after_fail = harness.rig.provider.sandbox_create_calls

    with pytest.raises(InvalidTransitionError):
        await harness.rig.service.replay(
            run_id=run_id,
            caller="consultant.synthetic@example.invalid",
            causation_id="r1",
        )
    resp = await api_client.post(
        "/orchestration/replay",
        json={"run_id": run_id},
        headers={"Authorization": "Bearer consultant-token"},
    )
    assert resp.status_code == 409
    assert harness.rig.provider.sandbox_create_calls == creates_after_fail
    run = await harness.rig.store.get_run(spec["instance_id"], run_id)
    assert run is not None and run.state == RunState.FAILED
    audits = await harness.rig.store.list_audits(spec["instance_id"], run_id)
    replay_audits = [a for a in audits if a.action == "run.replay"]
    assert replay_audits and all(a.outcome == "denied" for a in replay_audits)


@pytest.mark.at("AT-003-04")
async def test_replay_dormant_capacity_uses_new_attempt_lineage(
    harness: TemporalHarness,
) -> None:
    from .test_at_003_04_durable_wait import _fill_instance_sandboxes

    busy = await _fill_instance_sandboxes(harness, 8)
    run_id = str(uuid.uuid4())
    spec = harness.rig.spec(run_id=run_id, shard_limit=1)
    await harness.start_worker()
    handle = await harness.start_run(
        spec,
        options={"capacity_timeout_seconds": 2, "capacity_on_timeout": "dormant"},
    )
    await harness.wait_for_stage(handle, "waiting_capacity")
    assert (await handle.result())["state"] == "DORMANT"

    for vm in busy:
        harness.rig.provider.sandboxes[vm]["destroyed"] = True
    import httpx

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(
            app=create_app(
                harness.rig.service,
                StaticTokenAuthenticator(
                    {
                        "consultant-token": CallerContext(
                            subject="consultant.synthetic@example.invalid",
                            instance_id=spec["instance_id"],
                            roles=["consultant_launcher", "human_reviewer"],
                        )
                    }
                ),
            )
        ),
        base_url="http://t",
    ) as client:
        resp = await client.post(
            "/orchestration/replay",
            json={"run_id": run_id, "causation_id": "resume-cap"},
            headers={"Authorization": "Bearer consultant-token"},
        )
        assert resp.status_code == 200
    resumed = harness.env.client.get_workflow_handle(handle.id)
    assert (await resumed.result())["state"] == RunState.PROPOSED.value
    run = await harness.rig.store.get_run(spec["instance_id"], run_id)
    assert run is not None and run.attempt == 2
    shards = await harness.rig.store.list_shards(spec["instance_id"], run_id)
    assert {s.attempt for s in shards} == {2}
    audits = await harness.rig.store.list_audits(spec["instance_id"], run_id)
    replay_audit = [a for a in audits if a.action == "run.replay"][-1]
    assert set(replay_audit.roles) == {"consultant_launcher", "human_reviewer"}


# ---------------------------------------------------------------------------
# QA B6: TERM -> KILL grace period honored + propagated through Temporal cancel
# ---------------------------------------------------------------------------


@pytest.mark.at("AT-003-05")
async def test_term_to_kill_respects_grace_period(harness: TemporalHarness) -> None:
    run_id = str(uuid.uuid4())
    spec = harness.rig.spec(run_id=run_id, shard_limit=1)
    provider = harness.rig.provider
    provider.ignore_term = True
    entered = asyncio.Event()
    release = asyncio.Event()

    async def gate(_s: str) -> None:
        entered.set()
        await release.wait()

    provider.before_execute_hook = gate
    await harness.start_worker()
    handle = await harness.start_run(spec)
    await asyncio.wait_for(entered.wait(), timeout=8.0)

    start = time.monotonic()
    await harness.rig.service.cancel(
        CancelRequest(
            contract_version=CONTRACT_VERSION,
            identity=IdempotencyIdentity(
                instance_id=spec["instance_id"],
                run_id=run_id,
                attempt=1,
                idempotency_key=spec["idempotency_key"],
            ),
            reason="grace_test",
            term_grace_seconds=1,
        )
    )
    release.set()
    await handle.result()
    term_idx = next(
        i for i, c in enumerate(provider.command_signal_log) if c[1] == "TERM"
    )
    kill_idx = next(
        i for i, c in enumerate(provider.command_signal_log) if c[1] == "KILL"
    )
    gap = (
        provider.command_signal_log[kill_idx][2]
        - provider.command_signal_log[term_idx][2]
    )
    assert gap >= 0.95, f"TERM->KILL gap {gap}s must honor term_grace_seconds=1"
    assert time.monotonic() - start >= 0.95


@pytest.mark.at("AT-003-05")
async def test_command_stopping_during_grace_avoids_kill(
    harness: TemporalHarness,
) -> None:
    run_id = str(uuid.uuid4())
    spec = harness.rig.spec(run_id=run_id, shard_limit=1)
    provider = harness.rig.provider
    provider.ignore_term = True
    provider.stop_during_grace_seconds = 0.05
    entered = asyncio.Event()
    release = asyncio.Event()

    async def gate(_s: str) -> None:
        entered.set()
        await release.wait()

    provider.before_execute_hook = gate
    await harness.start_worker()
    handle = await harness.start_run(spec)
    await asyncio.wait_for(entered.wait(), timeout=8.0)
    await harness.rig.service.cancel(
        CancelRequest(
            contract_version=CONTRACT_VERSION,
            identity=IdempotencyIdentity(
                instance_id=spec["instance_id"],
                run_id=run_id,
                attempt=1,
                idempotency_key=spec["idempotency_key"],
            ),
            reason="grace_stop",
            term_grace_seconds=1,
        )
    )
    release.set()
    await handle.result()
    assert provider.term_signals == 1
    assert provider.kill_signals == 0, (
        "KILL must not be sent if command exits during grace"
    )


# ---------------------------------------------------------------------------
# QA B7: test_execute timeout cleanup + expired deadline at check_capacity
# ---------------------------------------------------------------------------


@pytest.mark.at("AT-003-02")
@pytest.mark.at("AT-003-05")
async def test_test_execute_timeout_releases_vm_and_closes_shard(
    harness: TemporalHarness,
) -> None:
    run_id = str(uuid.uuid4())
    spec = harness.rig.spec(run_id=run_id, shard_limit=1)
    provider = harness.rig.provider
    provider.timeout_once.add(SideEffectKind.TEST_EXECUTE)

    await harness.start_worker()
    handle = await harness.start_run(spec)
    result = await handle.result()
    assert result["state"] == RunState.REJECTED.value
    shards = await harness.rig.store.list_shards(spec["instance_id"], run_id)
    assert len(shards) == 1
    assert shards[0].phase != ShardPhase.RUNNING
    assert shards[0].classification is not None
    active = await provider.list_active_resources(instance_id=spec["instance_id"])
    assert active.sandbox_vm_ids == [], "test timeout must not strand live VM"
    assert active.credential_ids == []


@pytest.mark.at("AT-003-04")
async def test_expired_deadline_at_check_capacity_never_opens_wait(
    harness: TemporalHarness,
    api_client: Any,
) -> None:
    run_id = str(uuid.uuid4())
    spec = harness.rig.spec(run_id=run_id, shard_limit=1, deadline_seconds=10)
    handle = await harness.start_run(spec)
    harness.rig.clock.advance(60)
    await harness.start_worker()
    result = await asyncio.wait_for(handle.result(), timeout=5.0)
    assert result["state"] == RunState.FAILED.value
    snap = await handle.query("snapshot")
    assert snap["stage"] != "waiting_capacity"
    waits = await harness.rig.store.list_waits(spec["instance_id"], run_id)
    assert waits == []
    cancel_resp = await api_client.post(
        "/orchestration/cancel",
        json={
            "contract_version": CONTRACT_VERSION,
            "identity": {
                "instance_id": spec["instance_id"],
                "run_id": run_id,
                "attempt": 1,
                "idempotency_key": spec["idempotency_key"],
            },
            "reason": "late_cancel",
            "term_grace_seconds": 0,
        },
        headers={"Authorization": "Bearer consultant-token"},
    )
    assert cancel_resp.status_code in (200, 409)


# ---------------------------------------------------------------------------
# QA B8: Audit gaps, spoofed actor hint, hash-chain binding, caller roles
# ---------------------------------------------------------------------------


@pytest.mark.at("AT-003-05")
async def test_audit_records_service_failures_and_ignores_spoofed_hint(
    rig: Any,
    api_client: Any,
    auth_tokens: Any,
) -> None:
    run_id = str(uuid.uuid4())
    spec = rig.spec(run_id=run_id, shard_limit=1)
    ok = await api_client.post(
        "/orchestration/start",
        json=make_start_payload(spec),
        headers={"Authorization": "Bearer consultant-token"},
    )
    assert ok.status_code == 200

    # 409 idempotency conflict on /start
    other = rig.spec(
        run_id=str(uuid.uuid4()),
        intent_id=spec["intent_id"],
        idempotency_key=spec["idempotency_key"],
        shard_limit=2,
    )
    conflict = await api_client.post(
        "/orchestration/start",
        json=make_start_payload(other),
        headers={"Authorization": "Bearer consultant-token"},
    )
    assert conflict.status_code == 409

    # 404 on /cancel for missing run
    missing_id = str(uuid.uuid4())
    missing_cancel = await api_client.post(
        "/orchestration/cancel",
        json={
            "contract_version": CONTRACT_VERSION,
            "identity": {
                "instance_id": spec["instance_id"],
                "run_id": missing_id,
                "attempt": 1,
                "idempotency_key": spec["idempotency_key"],
            },
            "reason": "missing",
            "term_grace_seconds": 0,
        },
        headers={"Authorization": "Bearer consultant-token"},
    )
    assert missing_cancel.status_code == 404

    # 409 on /approve when not waiting
    bad_approve = await api_client.post(
        "/orchestration/approve",
        json={"run_id": run_id, "decision": "approved"},
        headers={"Authorization": "Bearer consultant-token"},
    )
    assert bad_approve.status_code == 409

    # 401 with spoofed x-caller-hint
    spoof = await api_client.post(
        "/orchestration/cancel",
        json={
            "contract_version": CONTRACT_VERSION,
            "identity": {
                "instance_id": spec["instance_id"],
                "run_id": run_id,
                "attempt": 1,
                "idempotency_key": spec["idempotency_key"],
            },
            "reason": "anon",
            "term_grace_seconds": 0,
        },
        headers={"x-caller-hint": "spoofed-admin"},
    )
    assert spoof.status_code == 401

    audits = await rig.store.list_audits(spec["instance_id"])
    assert verify_audit_chain(audits) is True
    assert any(a.action == "run.start" and a.outcome == "denied" for a in audits)
    assert any(
        a.action == "run.cancel" and a.target_id == missing_id and a.outcome == "denied"
        for a in audits
    )
    assert any(
        a.action in ("approve", "run.approve") and a.outcome == "denied" for a in audits
    )
    assert all(a.actor != "spoofed-admin" for a in audits)
    unauth_records = [
        a for a in audits if a.outcome == "denied" and "unauthenticated" in a.actor
    ]
    assert unauth_records

    # Tampering with roles breaks chain verification.
    tampered = audits[0].model_copy(update={"roles": ["temporal_worker"]})
    assert verify_audit_chain([tampered, *audits[1:]]) is False


# ---------------------------------------------------------------------------
# QA B9: /health contract_version, malformed HMAC claims, empty reviewers
# ---------------------------------------------------------------------------


@pytest.mark.at("AT-003-05")
async def test_health_contract_version_and_malformed_claims_and_reviewers(
    rig: Any,
    instance_config: InstanceConfig,
) -> None:
    import httpx

    signing = SigningContext(key_id="k1", key_hex="cd" * 32, test_only=True)
    iid = rig.service.instance_id
    now = int(time.time())
    auth = HmacBearerAuthenticator(signing, expected_instance_id=iid)
    app = create_app(rig.service, auth)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://t"
    ) as client:
        assert (await client.get("/health")).status_code == 422
        assert (
            await client.get("/health", params={"contract_version": "2.0.0"})
        ).status_code == 422
        ok = await client.get("/health", params={"contract_version": CONTRACT_VERSION})
        assert ok.status_code == 200
        assert ok.json()["healthy"] is True
        assert (await client.get("/healthz")).status_code == 200

        for bad_claims in (
            TokenClaims(
                sub="", instance_id=iid, roles=("consultant_launcher",), exp=now + 60
            ),
            TokenClaims(sub="user", instance_id=iid, roles=(), exp=now + 60),
        ):
            tok = HmacBearerAuthenticator.issue_token(signing, bad_claims)
            resp = await client.post(
                "/orchestration/status",
                json={},
                headers={"Authorization": f"Bearer {tok}"},
            )
            assert resp.status_code == 401, bad_claims

    # Empty reviewers list must fail closed on approve.
    no_rev_cfg = instance_config.model_copy(update={"reviewers": []})
    svc = type(rig.service)(
        instance_config=no_rev_cfg,
        store=InMemoryOrchestrationStore(),
        provider=rig.provider,
    )
    tokens = {
        "rev": CallerContext(
            subject="anyone@example.invalid", instance_id=iid, roles=["human_reviewer"]
        )
    }
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(
            app=create_app(svc, StaticTokenAuthenticator(tokens))
        ),
        base_url="http://t",
    ) as client:
        resp = await client.post(
            "/orchestration/approve",
            json={"run_id": str(uuid.uuid4()), "decision": "approved"},
            headers={"Authorization": "Bearer rev"},
        )
        assert resp.status_code == 403


# ---------------------------------------------------------------------------
# Peer Finding 2: Cancel idempotency after workflow close and on DORMANT runs
# ---------------------------------------------------------------------------


@pytest.mark.at("AT-003-05")
async def test_duplicate_cancel_after_workflow_close_is_idempotent(
    harness: TemporalHarness,
    api_client: Any,
) -> None:
    run_id = str(uuid.uuid4())
    spec = harness.rig.spec(run_id=run_id, shard_limit=1)
    body = {
        "contract_version": CONTRACT_VERSION,
        "identity": {
            "instance_id": spec["instance_id"],
            "run_id": run_id,
            "attempt": 1,
            "idempotency_key": spec["idempotency_key"],
        },
        "reason": "stop",
        "term_grace_seconds": 0,
    }
    await harness.start_worker()
    handle = await harness.start_run(spec)
    await harness.wait_for_stage(handle, "executing")
    first = await api_client.post(
        "/orchestration/cancel",
        json=body,
        headers={"Authorization": "Bearer consultant-token"},
    )
    assert first.status_code == 200
    assert (await handle.result())["state"] == RunState.CANCELLED.value

    second = await api_client.post(
        "/orchestration/cancel",
        json=body,
        headers={"Authorization": "Bearer consultant-token"},
    )
    assert second.status_code == 200
    assert second.json()["state"] == "cancelled"


@pytest.mark.at("AT-003-05")
async def test_cancel_dormant_run_succeeds_and_cleans_up(
    harness: TemporalHarness,
    api_client: Any,
) -> None:
    run_id = str(uuid.uuid4())
    spec = harness.rig.spec(run_id=run_id, shard_limit=1)
    await harness.start_worker()
    handle = await harness.start_run(
        spec,
        options={
            "require_approval": True,
            "approval_timeout_seconds": 2,
            "approval_on_timeout": "dormant",
        },
    )
    await harness.wait_for_stage(handle, "waiting_approval")
    assert (await handle.result())["state"] == "DORMANT"

    body = {
        "contract_version": CONTRACT_VERSION,
        "identity": {
            "instance_id": spec["instance_id"],
            "run_id": run_id,
            "attempt": 1,
            "idempotency_key": spec["idempotency_key"],
        },
        "reason": "cancel_dormant",
        "term_grace_seconds": 0,
    }
    resp = await api_client.post(
        "/orchestration/cancel",
        json=body,
        headers={"Authorization": "Bearer consultant-token"},
    )
    assert resp.status_code == 200
    run = await harness.rig.store.get_run(spec["instance_id"], run_id)
    assert run is not None and run.state == RunState.CANCELLED and run.cancel_requested
    again = await api_client.post(
        "/orchestration/cancel",
        json=body,
        headers={"Authorization": "Bearer consultant-token"},
    )
    assert again.status_code == 200


# ---------------------------------------------------------------------------
# Non-blocking items (QA NB1-NB5, Peer NB1-NB5)
# ---------------------------------------------------------------------------


@pytest.mark.at("AT-003-05")
async def test_orphans_remaining_excludes_healthy_active_resources(
    harness: TemporalHarness,
) -> None:
    run_id = str(uuid.uuid4())
    spec = harness.rig.spec(run_id=run_id, shard_limit=1)
    entered = asyncio.Event()
    release = asyncio.Event()

    async def gate(_s: str) -> None:
        entered.set()
        await release.wait()

    harness.rig.provider.before_execute_hook = gate
    await harness.start_worker()
    handle = await harness.start_run(spec)
    await asyncio.wait_for(entered.wait(), timeout=8.0)
    report = await harness.rig.service.reconciler.sweep(instance_id=spec["instance_id"])
    assert report.orphans_remaining == 0
    release.set()
    assert (await handle.result())["state"] == RunState.PROPOSED.value


@pytest.mark.at("AT-003-03")
async def test_retry_edge_cases_attempt_source_and_metric(
    harness: TemporalHarness,
) -> None:
    retry = harness.rig.service.retry
    zero = retry.classify(
        error_class=ErrorClass.PROVIDER_THROTTLE, attempt=1, max_attempts=0
    )
    assert zero.retryable is False
    assert zero.action == RetryAction.CLASSIFY_NO_RETRY
    assert 0 < deterministic_backoff(10**9) <= 30.0

    # Run-level attempt=3 must not disable inline retries on activity attempt 1.
    run_id = str(uuid.uuid4())
    spec = harness.rig.spec(run_id=run_id, shard_limit=1)
    harness.rig.provider.throttle_remaining[SideEffectKind.SANDBOX_CREATE] = 1
    await harness.start_worker()
    handle = await harness.start_run(spec, attempt=3)
    assert (await handle.result())["state"] == RunState.PROPOSED.value
    assert harness.rig.provider.sandbox_create_calls == 1
    assert harness.rig.telemetry.sink is not None
    assert (
        harness.rig.telemetry.sink.total("qaas.orchestration.retry_amplification") >= 1
    )


@pytest.mark.at("AT-003-03")
def test_failure_signature_normalizes_bare_hex_shard_ids() -> None:
    sig_a = FailureSignatureGuard.normalize_signature(
        error_class=ErrorClass.TEST_FAILURE,
        code="compile_error",
        detail="shard-001-cdc5a72e780a failed at 0xdeadbeef line 42",
    )
    sig_b = FailureSignatureGuard.normalize_signature(
        error_class=ErrorClass.TEST_FAILURE,
        code="compile_error",
        detail="shard-002-9a1b2c3d4e5f failed at 0xcafebabe line 99",
    )
    assert sig_a == sig_b


@pytest.mark.at("AT-003-03")
def test_nonfinite_budgets_rejected(rig: Any) -> None:
    with pytest.raises(ValidationError):
        BudgetLimits(
            deadline_at="2026-12-17T01:00:00Z",
            max_repair_iterations=0,
            max_tokens=0,
            max_model_spend_usd=float("inf"),
            max_concurrent_shards=1,
            max_instance_sandboxes=1,
        )
    with pytest.raises(ValidationError):
        BudgetUsage(model_spend_usd=float("inf"))
    with pytest.raises(ValidationError):
        BudgetUsage(requested_model_spend_usd=float("nan"))
    with pytest.raises(BudgetExceededError):
        limits = BudgetLimits(
            deadline_at="2026-12-17T01:00:00Z",
            max_repair_iterations=0,
            max_tokens=0,
            max_model_spend_usd=0.01,
            max_concurrent_shards=1,
            max_instance_sandboxes=1,
        )
        rig.service.budgets.enforce(
            instance_id=rig.service.instance_id,
            run_id=str(uuid.uuid4()),
            limits=limits,
            usage=BudgetUsage(model_spend_usd=1e308, requested_model_spend_usd=1e308),
            kind=SideEffectKind.SANDBOX_CREATE,
            now="2026-12-17T00:00:00Z",
        )


@pytest.mark.at("AT-003-01")
async def test_direct_spi_status_rejects_cross_instance_identity(rig: Any) -> None:
    foreign = IdempotencyIdentity(
        instance_id="22222222-2222-4222-8222-222222222222",
        run_id=str(uuid.uuid4()),
        attempt=1,
        idempotency_key="foreign-key-0001",
    )
    with pytest.raises(CrossInstanceAccessError):
        await rig.service.status(
            StatusRequest(contract_version=CONTRACT_VERSION, identity=foreign)
        )


def test_configure_from_env_https_enables_tls() -> None:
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
        configure_from_env({"OTEL_EXPORTER_OTLP_ENDPOINT": "https://otel.example:4317"})
        assert span_exp.call_args.kwargs.get("insecure") is False
        assert metric_exp.call_args.kwargs.get("insecure") is False


# ---------------------------------------------------------------------------
# Round-3 delta review regressions (R2-B1, R2-B2, NB-R2-1/2/3)
# ---------------------------------------------------------------------------


@pytest.mark.at("AT-003-02")
@pytest.mark.at("AT-003-05")
async def test_r2b1_multi_shard_reconcile_waits_for_siblings_and_finalize(
    harness: TemporalHarness,
) -> None:
    run_id = str(uuid.uuid4())
    spec = harness.rig.spec(run_id=run_id, shard_limit=2)
    provider = harness.rig.provider
    provider.timeout_once.add(SideEffectKind.TEST_EXECUTE)

    shard2_entered = asyncio.Event()
    release_shard2 = asyncio.Event()

    async def gate(shard_id: str) -> None:
        if shard_id.startswith("shard-002"):
            shard2_entered.set()
            await release_shard2.wait()

    provider.before_execute_hook = gate
    await harness.start_worker()
    handle = await harness.start_run(spec)
    await asyncio.wait_for(shard2_entered.wait(), timeout=8.0)

    # Shard 1 timed out post-apply (provider applied 'passed'); shard 2 is RUNNING.
    async def _unknown_test_effects() -> list[Any]:
        return [
            e
            for e in await harness.rig.service.ledger.list_effects(
                spec["instance_id"], run_id, states=(SideEffectState.UNKNOWN,)
            )
            if e.kind == SideEffectKind.TEST_EXECUTE
        ]

    for _ in range(200):
        unknown_effects = await _unknown_test_effects()
        if len(unknown_effects) == 1:
            break
        await asyncio.sleep(0.02)
    assert len(unknown_effects) == 1
    resolved = await harness.rig.service.reconciler.reconcile_effect(
        instance_id=spec["instance_id"], effect_id=unknown_effects[0].effect_id
    )
    assert resolved.state == SideEffectState.RECONCILED

    run_mid = await harness.rig.store.get_run(spec["instance_id"], run_id)
    assert run_mid is not None
    assert run_mid.state == RunState.EXECUTING, (
        "single-shard reconcile must not promote multi-shard run before siblings finish"
    )
    shards_mid = {
        s.ordinal: s
        for s in await harness.rig.store.list_shards(spec["instance_id"], run_id)
    }
    assert shards_mid[1].classification == ShardStatus.PASSED
    assert shards_mid[2].phase == ShardPhase.RUNNING
    assert provider.artifact_finalize_calls == 0

    # Background sweep must not promote or reap shard 2's live VM mid-run.
    await harness.rig.service.reconciler.sweep(instance_id=spec["instance_id"])
    run_sweep = await harness.rig.store.get_run(spec["instance_id"], run_id)
    assert run_sweep is not None and run_sweep.state == RunState.EXECUTING
    active = await provider.list_active_resources(instance_id=spec["instance_id"])
    assert shards_mid[2].sandbox_vm_id in active.sandbox_vm_ids
    assert provider.artifact_finalize_calls == 0

    # Once sibling shard 2 finishes, the workflow join finalizes artifacts and proposes.
    release_shard2.set()
    result = await handle.result()
    assert result["state"] == RunState.PROPOSED.value
    assert provider.artifact_finalize_calls == 1
    effects = await harness.rig.service.ledger.list_effects(spec["instance_id"], run_id)
    assert any(e.kind == SideEffectKind.ARTIFACT_FINALIZE for e in effects)


@pytest.mark.at("AT-003-02")
@pytest.mark.at("AT-003-03")
async def test_r2b1_reconcile_with_failed_sibling_never_promotes_to_proposed(
    harness: TemporalHarness,
) -> None:
    run_id = str(uuid.uuid4())
    spec = harness.rig.spec(run_id=run_id, shard_limit=2)
    provider = harness.rig.provider
    provider.timeout_once.add(SideEffectKind.TEST_EXECUTE)
    shard2_entered = asyncio.Event()
    release_shard2 = asyncio.Event()

    async def gate(shard_id: str) -> None:
        if shard_id.startswith("shard-002"):
            shard2_entered.set()
            await release_shard2.wait()

    provider.before_execute_hook = gate
    await harness.start_worker()
    handle = await harness.start_run(spec)
    await asyncio.wait_for(shard2_entered.wait(), timeout=8.0)

    unknown_effect = None
    for _ in range(200):
        matches = [
            e
            for e in await harness.rig.service.ledger.list_effects(
                spec["instance_id"], run_id, states=(SideEffectState.UNKNOWN,)
            )
            if e.kind == SideEffectKind.TEST_EXECUTE
        ]
        if matches:
            unknown_effect = matches[0]
            break
        await asyncio.sleep(0.02)
    assert unknown_effect is not None
    await harness.rig.service.reconciler.reconcile_effect(
        instance_id=spec["instance_id"], effect_id=unknown_effect.effect_id
    )
    run_mid = await harness.rig.store.get_run(spec["instance_id"], run_id)
    assert run_mid is not None and run_mid.state == RunState.EXECUTING

    provider.product_failure_all = True
    release_shard2.set()
    result = await handle.result()
    assert result["state"] == RunState.REJECTED.value
    assert provider.artifact_finalize_calls == 1


@pytest.mark.at("AT-003-05")
@pytest.mark.parametrize("caller_grace", [2, 12])
async def test_r2b2_active_shard_cancel_honors_caller_grace_not_stale_default(
    harness: TemporalHarness, caller_grace: int
) -> None:
    run_id = str(uuid.uuid4())
    spec = harness.rig.spec(run_id=run_id, shard_limit=1)
    provider = harness.rig.provider
    provider.ignore_term = True
    entered = asyncio.Event()
    release = asyncio.Event()

    async def gate(_s: str) -> None:
        entered.set()
        await release.wait()

    provider.before_execute_hook = gate
    await harness.start_worker()
    handle = await harness.start_run(spec)
    await asyncio.wait_for(entered.wait(), timeout=8.0)

    await harness.rig.service.cancel(
        CancelRequest(
            contract_version=CONTRACT_VERSION,
            identity=IdempotencyIdentity(
                instance_id=spec["instance_id"],
                run_id=run_id,
                attempt=1,
                idempotency_key=spec["idempotency_key"],
            ),
            reason=f"caller_grace_{caller_grace}",
            term_grace_seconds=caller_grace,
        )
    )
    release.set()
    result = await handle.result()
    assert result["state"] == RunState.CANCELLED.value

    signals = [
        entry for entry in provider.command_signal_log if entry[1] in ("TERM", "KILL")
    ]
    assert [s[1] for s in signals] == ["TERM", "KILL"]
    gap = signals[1][2] - signals[0][2]
    assert gap >= caller_grace - 0.1, (
        f"caller grace={caller_grace}s must not KILL early (gap={gap:.3f}s)"
    )
    if caller_grace < 10:
        assert gap < 5.0, (
            f"caller grace={caller_grace}s must not wait 10s default (gap={gap:.3f}s)"
        )
    assert result["cancellation"]["propagation_ms"] < 2_000


@pytest.mark.at("AT-003-03")
@pytest.mark.at("AT-003-05")
@pytest.mark.parametrize("source", ["command_start", "test_execute"])
async def test_r2b2_security_signal_preserves_quarantined_shard_classification(
    harness: TemporalHarness, source: str
) -> None:
    run_id = str(uuid.uuid4())
    spec = harness.rig.spec(run_id=run_id, shard_limit=1)
    provider = harness.rig.provider
    if source == "command_start":
        provider.start_command_outcomes.append(
            failed_outcome(
                ErrorClass.SECURITY_SIGNAL, "denied", "command security signal"
            )
        )
    else:
        provider.security_signal_all = True

    await harness.start_worker()
    handle = await harness.start_run(spec)
    result = await handle.result()
    assert result["state"] == RunState.QUARANTINED.value
    shards = await harness.rig.store.list_shards(spec["instance_id"], run_id)
    assert len(shards) == 1
    assert shards[0].classification == ShardStatus.QUARANTINED, (
        f"{source} security signal must keep QUARANTINED shard classification"
    )
    assert shards[0].phase == ShardPhase.COMPLETED
    assert provider.artifact_finalize_calls == 0
    assert provider.sandbox_destroy_calls == 1
    assert provider.credential_revoke_calls == 1


@pytest.mark.at("AT-003-05")
async def test_nb_r3_single_cancel_audit_row_and_duplicate_roles_chain(
    harness: TemporalHarness,
    api_client: Any,
) -> None:
    run_id = str(uuid.uuid4())
    spec = harness.rig.spec(run_id=run_id, shard_limit=1)
    entered = asyncio.Event()
    release = asyncio.Event()

    async def gate(_s: str) -> None:
        entered.set()
        await release.wait()

    harness.rig.provider.before_execute_hook = gate
    await harness.start_worker()
    handle = await harness.start_run(spec)
    await asyncio.wait_for(entered.wait(), timeout=8.0)

    resp = await api_client.post(
        "/orchestration/cancel",
        json={
            "contract_version": CONTRACT_VERSION,
            "identity": {
                "instance_id": spec["instance_id"],
                "run_id": run_id,
                "attempt": 1,
                "idempotency_key": spec["idempotency_key"],
            },
            "reason": "single_audit",
            "term_grace_seconds": 0,
        },
        headers={"Authorization": "Bearer consultant-token"},
    )
    assert resp.status_code == 200
    release.set()
    await handle.result()

    audits = await harness.rig.store.list_audits(spec["instance_id"], run_id)
    cancel_rows = [a for a in audits if a.action == "run.cancel"]
    assert len(cancel_rows) == 1, (
        f"expected one run.cancel audit row, got {cancel_rows}"
    )
    assert verify_audit_chain(audits) is True

    dup = await harness.rig.store.append_audit(
        instance_id=spec["instance_id"],
        actor="consultant.synthetic@example.invalid",
        roles=["human_reviewer", "human_reviewer", "consultant_launcher"],
        action="run.review",
        target_id=run_id,
        outcome="allowed",
        reason="duplicate roles input",
        request_digest=canonical_sha256({"review": 1}),
        occurred_at=harness.rig.clock.now_iso(),
    )
    assert dup.roles == ["consultant_launcher", "human_reviewer"]
    assert (
        verify_audit_chain(await harness.rig.store.list_audits(spec["instance_id"]))
        is True
    )


@pytest.mark.at("AT-003-04")
async def test_nb_r3_evaluating_approval_wait_resumes_to_proposed(rig: Any) -> None:
    run_id = str(uuid.uuid4())
    spec = rig.spec(run_id=run_id, shard_limit=1)
    from qaas.contracts.models import RunSpec

    await rig.service.state.submit_intent(
        instance_id=spec["instance_id"],
        intent_id=spec["intent_id"],
        run_spec=RunSpec.model_validate(spec),
        submitted_by="tester",
        causation_id="eval-wait",
        policy_version="1.1.0",
    )
    await rig.service.activities.policy_check(run_id)
    assert await rig.service.activities.check_capacity(run_id, 1) == "granted"
    provisioned = await rig.service.activities.provision_shard(run_id, 1, 1, 1)
    await rig.service.activities.mark_executing(run_id, 1)
    await rig.service.activities.execute_shard(run_id, 1, provisioned["shard_id"])
    await rig.service.state.transition(
        instance_id=spec["instance_id"],
        run_id=run_id,
        to_state=RunState.EVALUATING,
        actor="temporal",
        causation_id="shards-done",
        policy_version="1.1.0",
    )

    wait_id = await rig.service.activities.open_wait(
        run_id, "approval", 60, "reject", "PROPOSED"
    )
    assert wait_id
    history = await rig.service.state.history(spec["instance_id"], run_id)
    assert history[-1].from_state == RunState.EVALUATING
    assert history[-1].to_state == RunState.WAITING_APPROVAL
    assert history[-1].actor == "acceptance_service"

    resolved = await rig.service.activities.resolve_wait(
        run_id, "approval", "approved", "consultant.synthetic@example.invalid", False
    )
    assert resolved == RunState.PROPOSED.value
    history = await rig.service.state.history(spec["instance_id"], run_id)
    assert history[-1].from_state == RunState.WAITING_APPROVAL
    assert history[-1].to_state == RunState.PROPOSED
    assert history[-1].actor == "proposal_publisher"
