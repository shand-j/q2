"""AT-003-02: unknown-outcome reconciliation without blind duplicate effects."""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from temporalio.exceptions import ApplicationError

from qaas.contracts.adapter_spi import IdempotencyIdentity
from qaas.contracts.common import CONTRACT_VERSION, ErrorClass, RunState
from qaas.contracts.models import RunSpec
from qaas.orchestration.errors import FailClosedError, UnknownOutcomeError
from qaas.orchestration.models import RetryAction, SideEffectKind, SideEffectState

from .conftest import TemporalHarness


@pytest.mark.at("AT-003-02")
async def test_sandbox_timeout_after_apply_reconciles_by_original_identity(
    harness: TemporalHarness,
    api_client: Any,
) -> None:
    run_id = str(uuid.uuid4())
    spec = harness.rig.spec(run_id=run_id, shard_limit=1)
    provider = harness.rig.provider
    provider.timeout_once.add(SideEffectKind.SANDBOX_CREATE)

    await harness.start_worker()
    handle = await harness.start_run(spec)
    result = await handle.result()
    assert result["state"] == RunState.REJECTED.value

    # Provider applied the VM before timing out; Temporal did not blindly retry.
    assert provider.sandbox_create_calls == 1
    assert provider.query_calls == 0
    assert harness.rig.telemetry.sink is not None
    assert harness.rig.telemetry.sink.total("qaas.orchestration.unknown_outcomes") == 1

    creates = [
        e
        for e in await harness.rig.service.ledger.list_effects(
            spec["instance_id"], run_id
        )
        if e.kind == SideEffectKind.SANDBOX_CREATE
    ]
    assert len(creates) == 1
    effect = creates[0]
    assert effect.state == SideEffectState.UNKNOWN
    assert effect.error is not None and effect.error.outcome_unknown is True
    original_identity = effect.identity

    # Any attempt to re-begin the same effect before reconciliation fails closed.
    with pytest.raises(UnknownOutcomeError):
        await harness.rig.service.ledger.begin(
            instance_id=spec["instance_id"],
            run_id=run_id,
            kind=SideEffectKind.SANDBOX_CREATE,
            identity=original_identity,
            request_sha256=effect.request_sha256,
        )
    assert provider.sandbox_create_calls == 1

    # Reconciliation queries the original identity and adopts the applied VM.
    response = await api_client.post(
        "/orchestration/reconcile",
        json={
            "contract_version": CONTRACT_VERSION,
            "identity": original_identity.model_dump(mode="json"),
            "provider_handle": effect.provider_handle,
            "reason": "post_timeout_unknown_outcome",
        },
        headers={"Authorization": "Bearer worker-token"},
    )
    assert response.status_code == 200
    assert response.json()["state"] == "succeeded"
    assert response.json()["provider_handle"] == "vm-0001"

    assert provider.sandbox_create_calls == 1
    assert provider.query_calls >= 1
    reconciled = await harness.rig.service.ledger.get_effect(
        spec["instance_id"], effect.effect_id
    )
    assert reconciled is not None
    assert reconciled.state == SideEffectState.RECONCILED
    assert reconciled.reconcile_attempts == 1
    assert reconciled.result is not None
    assert reconciled.result["reconcile_applied"] is True

    shards = await harness.rig.store.list_shards(spec["instance_id"], run_id)
    assert len(shards) == 1
    assert shards[0].sandbox_vm_id == "vm-0001"

    # TTL reconciler cleans up the adopted VM with zero orphans remaining.
    report = await harness.rig.service.reconciler.sweep(instance_id=spec["instance_id"])
    assert report.orphans_remaining == 0
    assert provider.sandbox_create_calls == 1


@pytest.mark.at("AT-003-02")
async def test_unknown_outcome_confirmed_not_applied_never_blindly_recreates(
    harness: TemporalHarness,
) -> None:
    run_id = str(uuid.uuid4())
    spec = harness.rig.spec(run_id=run_id, shard_limit=1)
    run, _ = await harness.rig.service.state.submit_intent(
        instance_id=spec["instance_id"],
        intent_id=spec["intent_id"],
        run_spec=RunSpec.model_validate(spec),
        submitted_by="tester",
        causation_id="test-not-applied",
        policy_version="1.1.0",
    )
    identity = IdempotencyIdentity(
        instance_id=spec["instance_id"],
        run_id=run_id,
        attempt=1,
        idempotency_key=f"{spec['idempotency_key']}:purchase",
        request_sha256=run.input_digest,
    )
    # Simulate an unknown purchase/notification timeout that never reached provider.
    record, dispatch = await harness.rig.service.ledger.begin(
        instance_id=spec["instance_id"],
        run_id=run_id,
        kind=SideEffectKind.NOTIFICATION,
        identity=identity,
        request_sha256=run.input_digest,
    )
    assert dispatch is True
    from qaas.contracts.adapter_spi import AdapterError

    await harness.rig.service.ledger.mark_unknown(
        instance_id=spec["instance_id"],
        effect_id=record.effect_id,
        error=AdapterError(
            error_class=ErrorClass.UNKNOWN,
            code="gateway_timeout",
            message="timed out before provider confirmation",
            retryable=False,
            outcome_unknown=True,
        ),
    )
    resolved = await harness.rig.service.reconciler.reconcile_effect(
        instance_id=spec["instance_id"], effect_id=record.effect_id
    )
    assert resolved.state == SideEffectState.RECONCILED
    assert resolved.result is not None
    assert resolved.result["reconcile_applied"] is False
    assert provider_calls_zero(harness.rig.provider.notify_calls)


def provider_calls_zero(count: int) -> bool:
    return count == 0


@pytest.mark.at("AT-003-02")
async def test_worker_restart_after_timeout_reconciles_without_duplicate(
    harness: TemporalHarness,
) -> None:
    run_id = str(uuid.uuid4())
    spec = harness.rig.spec(run_id=run_id, shard_limit=1)
    provider = harness.rig.provider
    provider.timeout_once.add(SideEffectKind.COMMAND_START)

    await harness.start_worker()
    handle = await harness.start_run(spec)
    await handle.result()
    await harness.restart_worker()

    report = await harness.rig.service.reconciler.sweep(instance_id=spec["instance_id"])
    assert report.unknown_resolved == 1
    assert report.orphans_remaining == 0
    assert provider.sandbox_create_calls == 1
    assert provider.command_start_calls == 1


@pytest.mark.at("AT-003-02")
async def test_fr003_10_inference_proposal_and_malformed_response_fail_closed(
    harness: TemporalHarness,
) -> None:
    run_id = str(uuid.uuid4())
    with pytest.raises(ApplicationError) as inference_exc:
        await harness.rig.service.activities.inference(run_id)
    assert inference_exc.value.type == "feature_disabled_fail_closed"
    assert inference_exc.value.non_retryable is True

    with pytest.raises(ApplicationError) as proposal_exc:
        await harness.rig.service.activities.proposal_write(run_id)
    assert proposal_exc.value.type == "feature_disabled_fail_closed"
    assert proposal_exc.value.non_retryable is True

    with pytest.raises(FailClosedError):
        harness.rig.service.ledger.assert_enabled(SideEffectKind.PROPOSAL_WRITE)

    m0 = harness.rig.service.retry.classify(
        error_class=ErrorClass.MALFORMED_RESPONSE, attempt=1, agents_enabled=False
    )
    assert m0.action == RetryAction.FAIL_CLOSED
    assert m0.retryable is False

    m3_first = harness.rig.service.retry.classify(
        error_class=ErrorClass.MALFORMED_RESPONSE, attempt=1, agents_enabled=True
    )
    m3_second = harness.rig.service.retry.classify(
        error_class=ErrorClass.MALFORMED_RESPONSE, attempt=2, agents_enabled=True
    )
    assert m3_first.action == RetryAction.RETRY
    assert m3_second.retryable is False
