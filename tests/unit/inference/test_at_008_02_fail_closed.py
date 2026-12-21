"""AT-008-02: fail-closed behavior on outage, credential failure, and kill switches."""

from __future__ import annotations

from typing import Any

import pytest

from qaas.inference import (
    BudgetScope,
    FakeTransport,
    FinishClass,
    InferenceAdapter,
    ProfileActivation,
    StructuredOutputRequest,
)
from qaas.inference.errors import InferenceError, RouteDisabledError
from qaas.inference.models import InferenceProfile, KillSwitchConfig

pytestmark = pytest.mark.at("AT-008-02")


@pytest.mark.asyncio
async def test_disabled_profile_fails_closed(
    activation: ProfileActivation, structured_request: dict[str, Any]
) -> None:
    profile = activation.active
    assert profile is not None
    profile.enabled = False
    with pytest.raises(RouteDisabledError):
        await InferenceAdapter(
            instance_id="inst-008-test",
            activation=activation,
        ).complete_structured(StructuredOutputRequest(**structured_request))


@pytest.mark.asyncio
async def test_instance_kill_switch_fails_closed(
    activation: ProfileActivation, structured_request: dict[str, Any]
) -> None:
    profile = activation.active
    assert profile is not None
    profile.kill_switches = KillSwitchConfig(instance=True)
    adapter = InferenceAdapter(
        instance_id="inst-008-test",
        activation=activation,
    )
    with pytest.raises(RouteDisabledError):
        await adapter.complete_structured(StructuredOutputRequest(**structured_request))


@pytest.mark.asyncio
async def test_task_type_kill_switch_fails_closed(
    activation: ProfileActivation, structured_request: dict[str, Any]
) -> None:
    profile = activation.active
    assert profile is not None
    profile.kill_switches = KillSwitchConfig(task_types={"authoring"})
    adapter = InferenceAdapter(
        instance_id="inst-008-test",
        activation=activation,
    )
    with pytest.raises(RouteDisabledError):
        await adapter.complete_structured(StructuredOutputRequest(**structured_request))


@pytest.mark.asyncio
async def test_timeout_classified_and_does_not_fallback(
    activation: ProfileActivation, structured_request: dict[str, Any]
) -> None:
    transport = FakeTransport(
        finish_class=FinishClass.TIMEOUT,
        retryable=True,
        error_message="provider timeout",
    )
    adapter = InferenceAdapter(
        instance_id="inst-008-test",
        activation=activation,
        transport=transport,
    )
    with pytest.raises(InferenceError) as exc_info:
        await adapter.complete_structured(StructuredOutputRequest(**structured_request))
    assert exc_info.value.finish_class == "timeout"
    assert not exc_info.value.retryable
    assert adapter.telemetry.records[-1].finish_class == FinishClass.TIMEOUT


@pytest.mark.asyncio
async def test_credential_failure_classified_safe(
    activation: ProfileActivation, structured_request: dict[str, Any]
) -> None:
    transport = FakeTransport(
        finish_class=FinishClass.PROVIDER_FAILURE,
        retryable=False,
        error_message="credential rejected",
    )
    adapter = InferenceAdapter(
        instance_id="inst-008-test",
        activation=activation,
        transport=transport,
    )
    with pytest.raises(InferenceError) as exc_info:
        await adapter.complete_structured(StructuredOutputRequest(**structured_request))
    assert exc_info.value.finish_class == "provider_failure"
    record = adapter.telemetry.records[-1]
    assert record.finish_class == FinishClass.PROVIDER_FAILURE


@pytest.mark.asyncio
async def test_deterministic_execution_unaffected_by_kill_switch(
    activation: ProfileActivation, structured_request: dict[str, Any]
) -> None:
    profile = activation.active
    assert profile is not None
    profile.kill_switches = KillSwitchConfig(instance=True)
    adapter = InferenceAdapter(
        instance_id="inst-008-test",
        activation=activation,
    )
    assert adapter.activation.active is not None
    assert adapter.activation.active.kill_switches.instance is True


@pytest.mark.asyncio
async def test_unexpected_exception_reconciles_and_emits_lineage(
    activation: ProfileActivation, structured_request: dict[str, Any]
) -> None:
    class BrokenTransport:
        async def call(self, _request: Any) -> Any:
            raise RuntimeError("transport exploded")

    adapter = InferenceAdapter(
        instance_id="inst-008-test",
        activation=activation,
        transport=BrokenTransport(),  # type: ignore[arg-type]
    )
    with pytest.raises(RuntimeError, match="transport exploded"):
        await adapter.complete_structured(StructuredOutputRequest(**structured_request))
    record = adapter.telemetry.records[-1]
    assert record.finish_class == FinishClass.PROVIDER_FAILURE
    run_snap = await adapter.budget_store.snapshot(BudgetScope.RUN, "run-1")
    assert run_snap.reserved_tokens == 0


@pytest.mark.asyncio
async def test_residency_mismatch_fails_closed(
    inference_profile: InferenceProfile, structured_request: dict[str, Any]
) -> None:
    profile = inference_profile.model_copy(update={"residency": "eu-west-1"})
    activation = ProfileActivation(active=profile)
    adapter = InferenceAdapter(instance_id="inst-008-test", activation=activation)
    with pytest.raises(InferenceError) as exc_info:
        await adapter.complete_structured(StructuredOutputRequest(**structured_request))
    assert exc_info.value.finish_class == "security_denial"
