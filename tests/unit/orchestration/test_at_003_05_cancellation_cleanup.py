"""AT-003-05: authorized cancellation, TERM/KILL cleanup, and TTL backstop."""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

import pytest

from qaas.contracts.adapter_spi import CancelRequest, IdempotencyIdentity
from qaas.contracts.common import CONTRACT_VERSION, RunState, ShardStatus
from qaas.orchestration.errors import CrossInstanceAccessError, RunNotFoundError
from qaas.orchestration.models import ShardPhase

from .conftest import TemporalHarness


@pytest.mark.at("AT-003-05")
async def test_cancellation_stops_shards_terminates_work_and_leaves_zero_orphans(
    harness: TemporalHarness,
    api_client: Any,
) -> None:
    run_id = str(uuid.uuid4())
    spec = harness.rig.spec(run_id=run_id, shard_limit=6)
    provider = harness.rig.provider

    two_completed = asyncio.Event()
    two_active_blocked = asyncio.Event()
    release_blocked = asyncio.Event()
    blocked_shards: set[str] = set()

    async def gate_shard(shard_id: str) -> None:
        ordinal = int(shard_id.split("-")[1])
        if ordinal >= 3:
            blocked_shards.add(shard_id)
            if len(blocked_shards) >= 2:
                two_active_blocked.set()
            await release_blocked.wait()

    provider.before_execute_hook = gate_shard
    provider.ignore_term_shards.add("stubborn")

    original_execute = provider.execute_tests

    async def stubborn_execute(
        *, identity: Any, sandbox_vm_id: str, shard_id: str
    ) -> Any:
        if shard_id.startswith("shard-004"):
            provider.ignore_term_shards.add(shard_id)
        return await original_execute(
            identity=identity, sandbox_vm_id=sandbox_vm_id, shard_id=shard_id
        )

    provider.execute_tests = stubborn_execute  # type: ignore[method-assign]

    await harness.start_worker()
    handle = await harness.start_run(spec, options={"max_concurrent_shards": 2})

    deadline = asyncio.get_running_loop().time() + 8.0
    while asyncio.get_running_loop().time() < deadline:
        snap = await handle.query("snapshot")
        if snap["completed_shards"] >= 2:
            two_completed.set()
        if two_completed.is_set() and two_active_blocked.is_set():
            break
        await asyncio.sleep(0.02)
    assert two_completed.is_set() and two_active_blocked.is_set()

    snap_before = await handle.query("snapshot")
    assert snap_before["started_shards"] <= 4

    cancelled = await api_client.post(
        "/orchestration/cancel",
        json={
            "contract_version": CONTRACT_VERSION,
            "identity": {
                "instance_id": spec["instance_id"],
                "run_id": run_id,
                "attempt": 1,
                "idempotency_key": spec["idempotency_key"],
            },
            "reason": "consultant_cancelled",
            "term_grace_seconds": 2,
        },
        headers={"Authorization": "Bearer consultant-token"},
    )
    assert cancelled.status_code == 200
    assert cancelled.json()["state"] == "cancelled"
    creates_at_persist = provider.sandbox_create_calls

    term_deadline = asyncio.get_running_loop().time() + 5.0
    while (
        provider.term_signals < 2 and asyncio.get_running_loop().time() < term_deadline
    ):
        await asyncio.sleep(0.02)
    release_blocked.set()
    result = await handle.result()
    assert result["state"] == RunState.CANCELLED.value

    summary = result["cancellation"]
    # NFR-003-02: cancellation prevents new shard scheduling within 10 seconds.
    assert summary["propagation_ms"] < 10_000
    assert provider.sandbox_create_calls == creates_at_persist
    assert summary["queued_shards_stopped"] >= 2
    assert summary["active_shards_terminated"] == 2, summary

    # Active work received TERM, and the stubborn shard escalated to KILL.
    assert provider.term_signals >= 2
    assert provider.kill_signals >= 1

    # All 4 created VMs destroyed and all 4 ephemeral credentials revoked.
    assert provider.sandbox_create_calls == 4
    assert provider.sandbox_destroy_calls == 4
    assert provider.credential_issue_calls == 4
    assert provider.credential_revoke_calls == 4
    assert summary["vms_destroyed"] == 2
    assert summary["credentials_revoked"] == 2

    shards = await harness.rig.store.list_shards(spec["instance_id"], run_id)
    by_ordinal = {s.ordinal: s for s in shards}
    assert by_ordinal[0].phase == ShardPhase.COMPLETED
    assert by_ordinal[0].classification == ShardStatus.PASSED
    assert len(by_ordinal[0].evidence_refs) == 3
    assert any("stdout.partial.log" in r for r in by_ordinal[0].evidence_refs)
    assert by_ordinal[1].classification == ShardStatus.PASSED

    for ordinal in (2, 3):
        active_shard = by_ordinal[ordinal]
        assert active_shard.phase in (ShardPhase.INCOMPLETE, ShardPhase.CANCELLED)
        assert active_shard.classification in (
            ShardStatus.INCOMPLETE,
            ShardStatus.CANCELLED,
        )
        assert any("stdout.partial.log" in ref for ref in active_shard.evidence_refs)
        assert active_shard.shard_id in summary["incomplete_shards"]

    # Preserve an orphan VM and credential past TTL, then reconcile to zero.
    orphan_cred = "11111111-1111-4111-8111-111111111199"
    provider.sandboxes["vm-orphan-ttl"] = {
        "instance_id": spec["instance_id"],
        "run_id": run_id,
        "shard_id": "shard-099-orphan",
        "destroyed": False,
    }
    provider.credentials[orphan_cred] = {
        "instance_id": spec["instance_id"],
        "run_id": run_id,
        "shard_id": "shard-099-orphan",
        "audience": "artifact-upload",
        "ttl_seconds": 1,
        "revoked": False,
    }
    harness.rig.clock.advance(10)
    report = await harness.rig.service.reconciler.sweep(
        instance_id=spec["instance_id"], ttl_seconds=1
    )
    assert report.orphans_remaining == 0
    assert provider.sandboxes["vm-orphan-ttl"]["destroyed"] is True
    assert provider.credentials[orphan_cred]["revoked"] is True
    assert harness.rig.telemetry.sink is not None
    assert (
        harness.rig.telemetry.sink.total("qaas.orchestration.cancellation_propagation")
        >= 0
    )


@pytest.mark.at("AT-003-05")
async def test_unauthorized_and_cross_instance_cancellation_rejected(
    harness: TemporalHarness,
    api_client: Any,
    auth_tokens: Any,
) -> None:
    import httpx

    from qaas.orchestration.api import (
        CallerContext,
        StaticTokenAuthenticator,
        create_app,
    )

    run_id = str(uuid.uuid4())
    spec = harness.rig.spec(run_id=run_id, shard_limit=1)
    from qaas.contracts.adapter_spi import StartRequest

    from .conftest import make_start_payload

    await harness.rig.service.start(
        StartRequest.model_validate(make_start_payload(spec))
    )

    cancel_body = {
        "contract_version": CONTRACT_VERSION,
        "identity": {
            "instance_id": spec["instance_id"],
            "run_id": run_id,
            "attempt": 1,
            "idempotency_key": spec["idempotency_key"],
        },
        "reason": "unauthorized_attempt",
        "term_grace_seconds": 0,
    }

    unauth = await api_client.post("/orchestration/cancel", json=cancel_body)
    assert unauth.status_code == 401

    foreign = await api_client.post(
        "/orchestration/cancel",
        json=cancel_body,
        headers={"Authorization": "Bearer foreign-token"},
    )
    assert foreign.status_code == 403

    tokens = dict(auth_tokens)
    tokens["readonly-token"] = CallerContext(
        subject="auditor@example.invalid",
        instance_id=spec["instance_id"],
        roles=["policy_service"],
    )
    readonly_client = httpx.AsyncClient(
        transport=httpx.ASGITransport(
            app=create_app(harness.rig.service, StaticTokenAuthenticator(tokens))
        ),
        base_url="http://qaas-orchestration.test",
    )
    async with readonly_client:
        wrong_role = await readonly_client.post(
            "/orchestration/cancel",
            json=cancel_body,
            headers={"Authorization": "Bearer readonly-token"},
        )
        assert wrong_role.status_code == 403

    run = await harness.rig.store.get_run(spec["instance_id"], run_id)
    assert run is not None
    assert run.cancel_requested is False
    assert run.state == RunState.REQUESTED

    foreign_identity = IdempotencyIdentity(
        instance_id="22222222-2222-4222-8222-222222222222",
        run_id=run_id,
        attempt=1,
        idempotency_key=spec["idempotency_key"],
    )
    with pytest.raises(CrossInstanceAccessError):
        await harness.rig.service.cancel(
            CancelRequest(
                contract_version=CONTRACT_VERSION,
                identity=foreign_identity,
                reason="cross_instance",
                term_grace_seconds=0,
            )
        )
    with pytest.raises(RunNotFoundError):
        await harness.rig.service.cancel(
            CancelRequest(
                contract_version=CONTRACT_VERSION,
                identity=foreign_identity.model_copy(
                    update={
                        "instance_id": spec["instance_id"],
                        "run_id": str(uuid.uuid4()),
                    }
                ),
                reason="missing_run",
                term_grace_seconds=0,
            )
        )

    audits = await harness.rig.store.list_audits(spec["instance_id"], run_id)
    assert any(a.outcome == "denied" and a.action == "run.cancel" for a in audits)
    previous = None
    for entry in await harness.rig.store.list_audits(spec["instance_id"]):
        assert entry.previous_digest == previous
        previous = entry.record_digest
