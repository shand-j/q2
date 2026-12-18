"""AT-003-03: retry taxonomy, repeated-signature stop, and budget enforcement."""

from __future__ import annotations

import uuid

import pytest

from qaas.contracts.common import ErrorClass, RunState
from qaas.contracts.models import RunSpec
from qaas.orchestration.errors import BudgetExceededError
from qaas.orchestration.models import (
    BudgetUsage,
    CampaignBudget,
    RetryAction,
    SideEffectKind,
    SideEffectState,
    shift_iso,
)

from .conftest import TemporalHarness


@pytest.mark.at("AT-003-03")
async def test_provider_throttle_and_transient_infra_retry_only_permitted_paths(
    harness: TemporalHarness,
) -> None:
    provider = harness.rig.provider
    provider.throttle_remaining[SideEffectKind.SANDBOX_CREATE] = 2
    provider.infra_fail_remaining[SideEffectKind.TEST_EXECUTE] = 1

    await harness.start_worker()
    run_id = str(uuid.uuid4())
    spec = harness.rig.spec(run_id=run_id, shard_limit=1)
    handle = await harness.start_run(spec)
    result = await handle.result()
    assert result["state"] == RunState.PROPOSED.value

    # Throttled twice before dispatch -> 1 actual VM; transient test infra
    # failure before dispatch -> 1 actual test execution.
    assert provider.sandbox_create_calls == 1
    assert provider.test_execute_calls == 1

    creates = [
        e
        for e in await harness.rig.service.ledger.list_effects(
            spec["instance_id"], run_id
        )
        if e.kind == SideEffectKind.SANDBOX_CREATE
    ]
    assert len(creates) == 1
    assert creates[0].state == SideEffectState.COMPENSATED
    assert SideEffectState.SUCCEEDED in creates[0].history
    assert SideEffectState.FAILED in creates[0].history
    assert harness.rig.telemetry.sink is not None


@pytest.mark.at("AT-003-03")
async def test_throttle_ceiling_stops_without_exceeding_attempt_budget(
    harness: TemporalHarness,
) -> None:
    provider = harness.rig.provider
    provider.throttle_remaining[SideEffectKind.SANDBOX_CREATE] = 10

    await harness.start_worker()
    run_id = str(uuid.uuid4())
    spec = harness.rig.spec(run_id=run_id, shard_limit=1)
    handle = await harness.start_run(spec)
    result = await handle.result()
    assert result["state"] == RunState.REJECTED.value
    assert provider.sandbox_create_calls == 0
    creates = [
        e
        for e in await harness.rig.service.ledger.list_effects(
            spec["instance_id"], run_id
        )
        if e.kind == SideEffectKind.SANDBOX_CREATE
    ]
    assert len(creates) == 1
    assert creates[0].state == SideEffectState.FAILED
    assert creates[0].error is not None
    assert creates[0].error.error_class == ErrorClass.PROVIDER_THROTTLE


@pytest.mark.at("AT-003-03")
@pytest.mark.parametrize(
    ("flag", "expected_class", "expected_run_state"),
    [
        ("product_failure_all", ErrorClass.PRODUCT_FAILURE, RunState.REJECTED),
        ("test_failure_all", ErrorClass.TEST_FAILURE, RunState.REJECTED),
        ("security_signal_all", ErrorClass.SECURITY_SIGNAL, RunState.QUARANTINED),
    ],
)
async def test_product_test_and_security_failures_never_blindly_retry(
    harness: TemporalHarness,
    flag: str,
    expected_class: ErrorClass,
    expected_run_state: RunState,
) -> None:
    provider = harness.rig.provider
    setattr(provider, flag, True)

    await harness.start_worker()
    run_id = str(uuid.uuid4())
    spec = harness.rig.spec(run_id=run_id, shard_limit=1)
    handle = await harness.start_run(spec)
    result = await handle.result()
    assert result["state"] == expected_run_state.value

    assert provider.test_execute_calls == 1
    decision = harness.rig.service.retry.classify(error_class=expected_class)
    assert decision.retryable is False
    if expected_class in (ErrorClass.PRODUCT_FAILURE, ErrorClass.TEST_FAILURE):
        assert decision.action == RetryAction.CLASSIFY_NO_RETRY
        assert decision.consumes_repair_budget is False
    else:
        assert decision.action == RetryAction.QUARANTINE
        assert provider.sandbox_destroy_calls == 1
        assert provider.credential_revoke_calls == 1


@pytest.mark.at("AT-003-03")
async def test_repeated_repair_signature_stops_loop(
    harness: TemporalHarness,
) -> None:
    provider = harness.rig.provider
    provider.test_failure_all = True

    await harness.start_worker()
    run_id = str(uuid.uuid4())
    spec = harness.rig.spec(run_id=run_id, shard_limit=2)
    handle = await harness.start_run(spec)
    result = await handle.result()
    assert result["state"] == RunState.FAILED.value
    assert provider.test_execute_calls == 2

    shards = await harness.rig.store.list_shards(spec["instance_id"], run_id)
    signatures = {s.failure_signature for s in shards}
    assert len(signatures) == 1
    history = await harness.rig.service.state.history(spec["instance_id"], run_id)
    assert history[-1].to_state == RunState.FAILED
    assert history[-1].guard == "unrecoverable_infrastructure_failure" or (
        "repeated_signature" in history[-1].causation_id
    )


@pytest.mark.at("AT-003-03")
async def test_concurrency_budget_caps_parallel_sandboxes(
    harness: TemporalHarness,
) -> None:
    provider = harness.rig.provider
    await harness.start_worker()
    run_id = str(uuid.uuid4())
    spec = harness.rig.spec(run_id=run_id, shard_limit=4)
    handle = await harness.start_run(spec, options={"max_concurrent_shards": 2})
    result = await handle.result()
    assert result["state"] == RunState.PROPOSED.value
    assert provider.sandbox_create_calls == 4
    assert provider.peak_active_sandboxes <= 2


@pytest.mark.at("AT-003-03")
async def test_budget_enforcer_denies_before_effect_across_all_dimensions(
    harness: TemporalHarness,
) -> None:
    run_id = str(uuid.uuid4())
    raw_spec = harness.rig.spec(run_id=run_id, shard_limit=2)
    spec = RunSpec.model_validate(raw_spec)
    now = harness.rig.clock.now_iso()
    limits = harness.rig.service.budgets.limits_for_run(
        run_spec=spec,
        instance_config=harness.rig.instance_config,
        started_at=now,
        campaign=CampaignBudget(
            campaign_id="camp-synthetic-1", max_runs=3, max_spend_usd=1.0
        ),
    )

    # Within budget allows a sandbox create.
    allowed = harness.rig.service.budgets.check(
        instance_id=spec.instance_id,
        run_id=run_id,
        limits=limits,
        usage=BudgetUsage(),
        kind=SideEffectKind.SANDBOX_CREATE,
        now=now,
    )
    assert allowed.allowed is True

    cases = [
        (
            BudgetUsage(),
            shift_iso(limits.deadline_at, seconds=1),
            "deadline",
        ),
        (
            BudgetUsage(repair_iterations=1),
            now,
            "iteration",
        ),
        (
            BudgetUsage(tokens_used=1, requested_tokens=1),
            now,
            "token",
        ),
        (
            BudgetUsage(requested_model_spend_usd=0.01),
            now,
            "model_spend",
        ),
        (
            BudgetUsage(active_shards=2, requested_concurrency=1),
            now,
            "concurrency",
        ),
        (
            BudgetUsage(active_instance_sandboxes=8),
            now,
            "instance_sandbox_concurrency",
        ),
        (
            BudgetUsage(campaign_runs=3, requested_campaign_runs=1),
            now,
            "campaign_runs",
        ),
        (
            BudgetUsage(campaign_spend_usd=1.0, requested_model_spend_usd=0.01),
            now,
            "campaign_spend",
        ),
    ]
    for usage, at, dimension in cases:
        decision = harness.rig.service.budgets.check(
            instance_id=spec.instance_id,
            run_id=run_id,
            limits=limits,
            usage=usage,
            kind=SideEffectKind.SANDBOX_CREATE,
            now=at,
        )
        assert decision.allowed is False, dimension
        assert dimension in decision.exhausted
        with pytest.raises(BudgetExceededError):
            harness.rig.service.budgets.enforce(
                instance_id=spec.instance_id,
                run_id=run_id,
                limits=limits,
                usage=usage,
                kind=SideEffectKind.SANDBOX_CREATE,
                now=at,
            )

    assert harness.rig.provider.sandbox_create_calls == 0
    assert harness.rig.telemetry.sink is not None
    assert (
        harness.rig.telemetry.sink.total("qaas.orchestration.budget_denials")
        == len(cases) * 2
    )


@pytest.mark.at("AT-003-03")
async def test_expired_run_deadline_blocks_provisioning_before_provider_call(
    harness: TemporalHarness,
) -> None:
    run_id = str(uuid.uuid4())
    spec = harness.rig.spec(run_id=run_id, shard_limit=1, deadline_seconds=10)
    _run, _ = await harness.rig.service.state.submit_intent(
        instance_id=spec["instance_id"],
        intent_id=spec["intent_id"],
        run_spec=RunSpec.model_validate(spec),
        submitted_by="tester",
        causation_id="expired-deadline",
        policy_version="1.1.0",
    )
    await harness.rig.service.activities.policy_check(run_id)
    # Advance beyond the run deadline before capacity/provisioning.
    harness.rig.clock.advance(30)
    granted = await harness.rig.service.activities.check_capacity(run_id, 1)
    assert granted == "failed"
    updated = await harness.rig.store.get_run(spec["instance_id"], run_id)
    assert updated is not None and updated.state == RunState.FAILED
    assert harness.rig.provider.sandbox_create_calls == 0
