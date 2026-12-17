"""AT-003-01: duplicate intent submission and worker restart resilience."""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

import pytest
from temporalio.exceptions import ApplicationError

from qaas.contracts.adapter_spi import StartRequest
from qaas.contracts.common import ErrorClass, RunState
from qaas.orchestration.errors import IdempotencyConflictError
from qaas.orchestration.models import SideEffectKind, SideEffectState, deterministic_id
from qaas.orchestration.ports import EffectOutcome

from .conftest import TemporalHarness, make_start_payload


@pytest.mark.at("AT-003-01")
async def test_duplicate_intent_and_worker_restart_during_approval_wait(
    harness: TemporalHarness,
    api_client: Any,
) -> None:
    run_id = str(uuid.uuid4())
    spec = harness.rig.spec(run_id=run_id, shard_limit=1)
    sub_original = deterministic_id("submission", "original")
    sub_duplicate = deterministic_id("submission", "duplicate")
    sub_after_restart = deterministic_id("submission", "after-restart")
    payload = make_start_payload(
        spec, submission_id=sub_original, require_approval=True
    )

    first = await api_client.post(
        "/orchestration/start",
        json=payload,
        headers={"Authorization": "Bearer consultant-token"},
    )
    duplicate_payload = make_start_payload(
        spec, submission_id=sub_duplicate, require_approval=True
    )
    second = await api_client.post(
        "/orchestration/start",
        json=duplicate_payload,
        headers={"Authorization": "Bearer consultant-token"},
    )
    assert first.status_code == 200
    assert second.status_code == 200
    assert first.json()["state"] == "accepted"
    assert second.json()["state"] == "accepted"
    assert first.json()["identity"]["run_id"] == run_id
    assert second.json()["identity"]["run_id"] == run_id

    handle = harness.env.client.get_workflow_handle(
        f"qaas-run-{spec['instance_id']}-{run_id}"
    )
    await harness.start_worker()
    await harness.wait_for_stage(handle, "waiting_approval")

    # Worker restarts while suspended in the durable approval wait.
    await harness.restart_worker()

    third = await api_client.post(
        "/orchestration/start",
        json=make_start_payload(spec, submission_id=sub_after_restart),
        headers={"Authorization": "Bearer consultant-token"},
    )
    assert third.status_code == 200
    assert third.json()["identity"]["run_id"] == run_id

    approved = await api_client.post(
        "/orchestration/approve",
        json={"run_id": run_id, "decision": "approved", "reason": "reviewed"},
        headers={"Authorization": "Bearer consultant-token"},
    )
    assert approved.status_code == 200
    result = await handle.result()
    assert result["state"] == RunState.PROPOSED.value

    submissions = (
        await api_client.get(
            f"/orchestration/runs/{run_id}/submissions",
            headers={"Authorization": "Bearer consultant-token"},
        )
    ).json()
    assert {s["submission_id"] for s in submissions} == {
        sub_original,
        sub_duplicate,
        sub_after_restart,
    }
    assert {s["run_id"] for s in submissions} == {run_id}
    assert [s["is_duplicate"] for s in submissions] == [False, True, True]

    history = (
        await api_client.get(
            f"/orchestration/runs/{run_id}/transitions",
            headers={"Authorization": "Bearer consultant-token"},
        )
    ).json()
    transitions = [(t["from_state"], t["to_state"], t["actor"]) for t in history]
    assert transitions == [
        ("REQUESTED", "POLICY_CHECKED", "policy_service"),
        ("POLICY_CHECKED", "PROVISIONING", "temporal"),
        ("PROVISIONING", "WAITING_APPROVAL", "temporal"),
        ("WAITING_APPROVAL", "PROVISIONING", "authenticated_approver"),
        ("PROVISIONING", "EXECUTING", "temporal"),
        ("EXECUTING", "EVALUATING", "temporal"),
        ("EVALUATING", "PROPOSED", "proposal_publisher"),
    ]
    assert [t["sequence"] for t in history] == list(range(1, len(history) + 1))
    assert all(t["input_digest"] == history[0]["input_digest"] for t in history)
    assert all(t["policy_version"] == "1.1.0" for t in history)

    provider = harness.rig.provider
    assert provider.sandbox_create_calls == 1
    assert provider.command_start_calls == 1
    assert provider.test_execute_calls == 1
    assert provider.artifact_finalize_calls == 1
    assert provider.notify_calls == 1

    effects = await harness.rig.service.ledger.list_effects(spec["instance_id"], run_id)
    assert {e.kind for e in effects} == {
        SideEffectKind.SANDBOX_CREATE,
        SideEffectKind.CREDENTIAL_ISSUE,
        SideEffectKind.COMMAND_START,
        SideEffectKind.TEST_EXECUTE,
        SideEffectKind.CREDENTIAL_REVOKE,
        SideEffectKind.SANDBOX_DESTROY,
        SideEffectKind.ARTIFACT_FINALIZE,
        SideEffectKind.NOTIFICATION,
    }
    assert all(
        e.state
        in (
            SideEffectState.SUCCEEDED,
            SideEffectState.COMPENSATED,
            SideEffectState.RECONCILED,
        )
        for e in effects
    )
    assert harness.rig.telemetry.sink is not None
    assert (
        harness.rig.telemetry.sink.total("qaas.orchestration.duplicate_submissions")
        == 2
    )


@pytest.mark.at("AT-003-01")
async def test_worker_restart_mid_test_dispatch_produces_no_duplicate_side_effect(
    harness: TemporalHarness,
) -> None:
    run_id = str(uuid.uuid4())
    spec = harness.rig.spec(run_id=run_id, shard_limit=2)
    provider = harness.rig.provider

    original_provision = provider.provision_sandbox
    crashed = asyncio.Event()

    async def crash_after_apply(
        *, identity: Any, run_spec: dict[str, Any], shard_id: str
    ) -> EffectOutcome:
        outcome = await original_provision(
            identity=identity, run_spec=run_spec, shard_id=shard_id
        )
        if (
            identity.shard_id is not None
            and identity.shard_id.startswith("shard-002")
            and not crashed.is_set()
        ):
            crashed.set()
            # Simulate a hard worker crash after Railway applied VM creation but
            # before ledger.succeed committed: ledger stays IN_FLIGHT.
            raise ApplicationError(
                "simulated worker crash after provider apply",
                type=ErrorClass.INFRASTRUCTURE_FAILURE.value,
            )
        return outcome

    provider.provision_sandbox = crash_after_apply  # type: ignore[method-assign]

    await harness.start_worker()
    handle = await harness.start_run(spec)
    await asyncio.wait_for(crashed.wait(), timeout=8.0)
    # Attempt 1 failed after apply; attempt 2 is in 1s Temporal backoff.
    # Restart the worker during that window so worker 2 resumes and reconciles.
    await harness.restart_worker()

    result = await handle.result()
    assert result["state"] == RunState.PROPOSED.value
    assert crashed.is_set()

    # Exactly one VM per shard despite the crash after apply + worker restart.
    assert provider.sandbox_create_calls == 2
    assert provider.command_start_calls == 2
    assert provider.test_execute_calls == 2
    assert provider.artifact_finalize_calls == 1
    assert len(provider.sandboxes) == 2

    effects = await harness.rig.service.ledger.list_effects(spec["instance_id"], run_id)
    creates = [e for e in effects if e.kind == SideEffectKind.SANDBOX_CREATE]
    assert len(creates) == 2
    assert all(
        e.state in (SideEffectState.COMPENSATED, SideEffectState.RECONCILED)
        for e in creates
    )
    assert any(
        SideEffectState.RECONCILED in e.history and e.reconcile_attempts == 1
        for e in creates
    )

    history = await harness.rig.service.state.history(spec["instance_id"], run_id)
    assert [(t.from_state, t.to_state) for t in history] == [
        (RunState.REQUESTED, RunState.POLICY_CHECKED),
        (RunState.POLICY_CHECKED, RunState.PROVISIONING),
        (RunState.PROVISIONING, RunState.EXECUTING),
        (RunState.EXECUTING, RunState.EVALUATING),
        (RunState.EVALUATING, RunState.PROPOSED),
    ]


@pytest.mark.at("AT-003-01")
async def test_idempotency_key_reuse_with_different_digest_fails_closed(
    harness: TemporalHarness,
) -> None:
    run_id = str(uuid.uuid4())
    spec = harness.rig.spec(run_id=run_id, shard_limit=1)
    first = make_start_payload(spec)
    await harness.rig.service.start(StartRequest.model_validate(first))

    changed = harness.rig.spec(
        run_id=str(uuid.uuid4()),
        intent_id=spec["intent_id"],
        idempotency_key=spec["idempotency_key"],
        shard_limit=2,
    )
    with pytest.raises(IdempotencyConflictError):
        await harness.rig.service.start(
            StartRequest.model_validate(make_start_payload(changed))
        )

    runs = await harness.rig.store.list_runs(spec["instance_id"])
    assert len(runs) == 1
    history = await harness.rig.service.state.history(spec["instance_id"], run_id)
    assert history == []
