"""AT-003-04: durable approval and capacity waits across worker restarts."""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

import pytest

from qaas.contracts.common import RunState
from qaas.orchestration.models import WaitKind

from .conftest import TemporalHarness


async def _fill_instance_sandboxes(harness: TemporalHarness, count: int) -> list[str]:
    provider = harness.rig.provider
    created: list[str] = []
    for idx in range(count):
        vm_id = f"vm-busy-{idx:03d}"
        provider.sandboxes[vm_id] = {
            "instance_id": harness.rig.service.instance_id,
            "run_id": "33333333-3333-4333-8333-333333333333",
            "shard_id": f"busy-shard-{idx}",
            "destroyed": False,
        }
        created.append(vm_id)
    return created


@pytest.mark.at("AT-003-04")
async def test_approval_wait_survives_worker_restart_without_holding_resources(
    harness: TemporalHarness,
    api_client: Any,
) -> None:
    run_id = str(uuid.uuid4())
    spec = harness.rig.spec(run_id=run_id, shard_limit=1)
    provider = harness.rig.provider

    await harness.start_worker()
    handle = await harness.start_run(spec, options={"require_approval": True})
    await harness.wait_for_stage(handle, "waiting_approval")

    run = await harness.rig.store.get_run(spec["instance_id"], run_id)
    assert run is not None and run.state == RunState.WAITING_APPROVAL
    active = await provider.list_active_resources(
        instance_id=harness.rig.service.instance_id
    )
    assert active.sandbox_vm_ids == []
    assert active.credential_ids == []
    assert provider.sandbox_create_calls == 0

    waits = await harness.rig.store.list_waits(spec["instance_id"], run_id)
    assert len(waits) == 1
    assert waits[0].kind == WaitKind.APPROVAL
    assert waits[0].resources_released is True
    assert waits[0].resolved_at is None

    # Shut down all workers entirely; the approval wait is held by Temporal.
    await harness.stop_worker()
    await asyncio.sleep(0.1)
    assert harness._worker is None

    await harness.start_worker()
    approved = await api_client.post(
        "/orchestration/approve",
        json={"run_id": run_id, "decision": "approved", "reason": "lgtm"},
        headers={"Authorization": "Bearer consultant-token"},
    )
    assert approved.status_code == 200
    result = await handle.result()
    assert result["state"] == RunState.PROPOSED.value
    assert provider.sandbox_create_calls == 1

    history = await harness.rig.service.state.history(spec["instance_id"], run_id)
    assert [(t.from_state, t.to_state, t.guard) for t in history[:4]] == [
        (RunState.REQUESTED, RunState.POLICY_CHECKED, "policy_admitted"),
        (RunState.POLICY_CHECKED, RunState.PROVISIONING, "capacity_available"),
        (RunState.PROVISIONING, RunState.WAITING_APPROVAL, "approval_required"),
        (
            RunState.WAITING_APPROVAL,
            RunState.PROVISIONING,
            "approved_resume_provisioning",
        ),
    ]


@pytest.mark.at("AT-003-04")
@pytest.mark.parametrize(
    ("on_timeout", "expected_stage", "expected_state", "expected_dormant"),
    [
        ("reject", "REJECTED", RunState.REJECTED, False),
        ("dormant", "DORMANT", RunState.WAITING_APPROVAL, True),
    ],
)
async def test_approval_wait_deadline_follows_configured_reject_or_dormant_path(
    harness: TemporalHarness,
    api_client: Any,
    on_timeout: str,
    expected_stage: str,
    expected_state: RunState,
    expected_dormant: bool,
) -> None:
    run_id = str(uuid.uuid4())
    spec = harness.rig.spec(run_id=run_id, shard_limit=1)

    await harness.start_worker()
    handle = await harness.start_run(
        spec,
        options={
            "require_approval": True,
            "approval_timeout_seconds": 2,
            "approval_on_timeout": on_timeout,
        },
    )
    await harness.wait_for_stage(handle, "waiting_approval")
    await harness.restart_worker()

    result = await handle.result()
    assert result["state"] == expected_stage

    run = await harness.rig.store.get_run(spec["instance_id"], run_id)
    assert run is not None
    assert run.state == expected_state
    assert run.dormant is expected_dormant
    assert harness.rig.provider.sandbox_create_calls == 0

    history = await harness.rig.service.state.history(spec["instance_id"], run_id)
    if not expected_dormant:
        assert history[-1].to_state == RunState.REJECTED
        assert history[-1].guard == "approval_denied_or_expired"
    else:
        assert run.dormant_reason == "approval_deadline_exceeded"
        replayed = await api_client.post(
            "/orchestration/replay",
            json={"run_id": run_id, "causation_id": "resume-after-dormant"},
            headers={"Authorization": "Bearer consultant-token"},
        )
        assert replayed.status_code == 200
        assert replayed.json()["dormant"] is False
        await harness.wait_for_stage(handle, "waiting_approval")
        await harness.rig.service.approve(
            run_id=run_id, approver="consultant.synthetic@example.invalid"
        )
        # A fresh workflow execution was started by replay; await its result.
        resumed_handle = harness.env.client.get_workflow_handle(handle.id)
        final = await resumed_handle.result()
        assert final["state"] == RunState.PROPOSED.value


@pytest.mark.at("AT-003-04")
async def test_capacity_wait_survives_restart_and_expires_to_failed_or_dormant(
    harness: TemporalHarness,
) -> None:
    busy_vms = await _fill_instance_sandboxes(harness, 8)
    provider = harness.rig.provider

    # Capacity wait expiring to FAILED (reject path).
    reject_run_id = str(uuid.uuid4())
    reject_spec = harness.rig.spec(run_id=reject_run_id, shard_limit=1)
    await harness.start_worker()
    reject_handle = await harness.start_run(
        reject_spec,
        options={
            "capacity_timeout_seconds": 2,
            "capacity_on_timeout": "reject",
        },
    )
    await harness.wait_for_stage(reject_handle, "waiting_capacity")
    await harness.restart_worker()
    assert (await reject_handle.result())["state"] == RunState.FAILED.value
    reject_history = await harness.rig.service.state.history(
        harness.rig.service.instance_id, reject_run_id
    )
    assert reject_history[-1].guard == "capacity_deadline_exceeded"

    # Capacity wait expiring to DORMANT, then replayed once capacity frees.
    dormant_run_id = str(uuid.uuid4())
    dormant_spec = harness.rig.spec(run_id=dormant_run_id, shard_limit=1)
    dormant_handle = await harness.start_run(
        dormant_spec,
        options={
            "capacity_timeout_seconds": 2,
            "capacity_on_timeout": "dormant",
        },
    )
    await harness.wait_for_stage(dormant_handle, "waiting_capacity")
    await harness.restart_worker()
    assert (await dormant_handle.result())["state"] == "DORMANT"

    dormant_run = await harness.rig.store.get_run(
        harness.rig.service.instance_id, dormant_run_id
    )
    assert dormant_run is not None and dormant_run.dormant is True
    assert dormant_run.state == RunState.WAITING_CAPACITY

    for vm_id in busy_vms:
        provider.sandboxes[vm_id]["destroyed"] = True

    await harness.rig.service.replay(
        run_id=dormant_run_id,
        caller="consultant.synthetic@example.invalid",
        causation_id="capacity-freed-replay",
    )
    resumed = harness.env.client.get_workflow_handle(dormant_handle.id)
    final = await resumed.result()
    assert final["state"] == RunState.PROPOSED.value
    assert provider.sandbox_create_calls == 1

    # Neither waiting run ever leaked a sandbox VM.
    active = await provider.list_active_resources(
        instance_id=harness.rig.service.instance_id
    )
    assert active.sandbox_vm_ids == []


@pytest.mark.at("AT-003-04")
async def test_reconciler_backstop_recovers_stuck_expired_wait(
    harness: TemporalHarness,
) -> None:
    run_id = str(uuid.uuid4())
    spec = harness.rig.spec(run_id=run_id, shard_limit=1)
    from qaas.contracts.models import RunSpec

    await harness.rig.service.state.submit_intent(
        instance_id=spec["instance_id"],
        intent_id=spec["intent_id"],
        run_spec=RunSpec.model_validate(spec),
        submitted_by="tester",
        causation_id="stuck-wait",
        policy_version="1.1.0",
    )
    await harness.rig.service.activities.policy_check(run_id)
    await harness.rig.service.activities.check_capacity(run_id, 1)
    await harness.rig.service.activities.open_wait(
        run_id, "approval", 10, "reject", "PROVISIONING"
    )
    harness.rig.clock.advance(30)

    report = await harness.rig.service.reconciler.sweep(
        instance_id=harness.rig.service.instance_id
    )
    assert report.stuck_runs_recovered == 1
    run = await harness.rig.store.get_run(spec["instance_id"], run_id)
    assert run is not None and run.state == RunState.REJECTED
    assert harness.rig.telemetry.sink is not None
    assert harness.rig.telemetry.sink.total("qaas.orchestration.stuck_waits") == 1
