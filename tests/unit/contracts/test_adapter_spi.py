"""AT-001-03 adapter SPI contract semantics and 13-state run state machine."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from qaas.contracts.adapter_spi import (
    CancelRequest,
    Deadline,
    IdempotencyIdentity,
    InMemoryIdempotentAdapter,
    MajorVersionRejectedError,
    ReconcileRequest,
    StartRequest,
    StatusRequest,
)
from qaas.contracts.common import ErrorClass, RunState
from qaas.contracts.state_machine import RunStateMachine

EXPECTED_STATE_COUNT = 13

ADAPTERS = (
    "orchestration",
    "execution",
    "sandbox",
    "inference",
    "artifact-storage",
    "source-control",
    "reporting",
)


def _start_request(identity: dict[str, Any], **overrides: Any) -> StartRequest:
    kwargs: dict[str, Any] = {
        "contract_version": "1.1.0",
        "identity": IdempotencyIdentity.model_validate(identity),
        "deadline": Deadline(timeout_seconds=60),
        "payload": {},
    }
    kwargs.update(overrides)
    return StartRequest(**kwargs)


@pytest.mark.at("AT-001-03")
@pytest.mark.parametrize("kind", ["orchestration", "execution"])
def test_adapter_idempotency_conflict_timeout_cancel_and_reconcile(
    fixtures_root: Path, kind: str
) -> None:
    scenario = json.loads(
        (fixtures_root / "scenarios/adapter-lifecycle.json").read_text()
    )
    adapter = InMemoryIdempotentAdapter(kind)
    identity = scenario["identity"]

    first = adapter.start(_start_request(identity))
    second = adapter.start(_start_request(identity))
    assert first.provider_handle == second.provider_handle
    assert adapter.side_effect_count == scenario["duplicate_start"]["side_effect_count"]
    assert (
        adapter.status(
            StatusRequest(
                contract_version="1.1.0", identity=IdempotencyIdentity(**identity)
            )
        ).state
        == "accepted"
    )

    conflict_identity = {
        **identity,
        "request_sha256": scenario["conflicting_start"]["request_sha256"],
    }
    conflict = adapter.start(_start_request(conflict_identity))
    assert conflict.state == "failed"
    assert conflict.error is not None
    assert conflict.error.code == scenario["conflicting_start"]["expected_error_code"]
    assert conflict.error.error_class == ErrorClass.SECURITY_SIGNAL
    assert adapter.side_effect_count == 1

    timeout_adapter = InMemoryIdempotentAdapter(kind)
    timed_out = timeout_adapter.start(
        _start_request(identity, payload=scenario["timeout_unknown_outcome"]["payload"])
    )
    assert timed_out.state == "unknown"
    assert timed_out.error is not None
    assert timed_out.error.outcome_unknown is True
    assert timed_out.error.error_class == ErrorClass.UNKNOWN
    assert timed_out.error.retryable is False

    reconciled = timeout_adapter.reconcile(
        ReconcileRequest(
            contract_version="1.1.0",
            identity=IdempotencyIdentity(**identity),
            provider_handle=timed_out.provider_handle,
            reason="worker_restart_after_timeout",
        )
    )
    assert reconciled.state == "accepted"
    assert reconciled.provider_handle == timed_out.provider_handle
    assert timeout_adapter.side_effect_count == 1

    cancelled = timeout_adapter.cancel(
        CancelRequest(
            contract_version="1.1.0",
            identity=IdempotencyIdentity(**identity),
            reason=scenario["cancel"]["reason"],
            term_grace_seconds=scenario["cancel"]["term_grace_seconds"],
        )
    )
    assert cancelled.state == "cancelled"
    again = timeout_adapter.cancel(
        CancelRequest(
            contract_version="1.1.0",
            identity=IdempotencyIdentity(**identity),
            reason="duplicate_cancel",
            term_grace_seconds=0,
        )
    )
    assert again.state == "cancelled"
    health = timeout_adapter.health()
    assert health.healthy is True
    assert set(health.capabilities) == {
        "start",
        "status",
        "cancel",
        "reconcile",
        "health",
    }


@pytest.mark.at("AT-001-03")
def test_unknown_contract_major_rejected_before_side_effects(
    fixtures_root: Path,
) -> None:
    scenario = json.loads(
        (fixtures_root / "scenarios/adapter-lifecycle.json").read_text()
    )
    adapter = InMemoryIdempotentAdapter("orchestration")
    with pytest.raises(ValidationError):
        _start_request(
            scenario["identity"],
            contract_version=scenario["unsupported_major"]["contract_version"],
        )
    with pytest.raises(MajorVersionRejectedError):
        adapter.health("2.0.0")
    assert adapter.side_effect_count == 0


@pytest.mark.at("AT-001-03")
def test_all_seven_adapter_schemas_and_openapi_cover_common_operations(
    repo_root: Path,
) -> None:
    spi_dir = repo_root / "contracts/adapter-spi/v1"
    for name in ADAPTERS:
        doc = json.loads((spi_dir / f"{name}-adapter.json").read_text())
        assert set(doc["required"]) == {
            "start",
            "status",
            "cancel",
            "reconcile",
            "health",
        }
    openapi = json.loads((spi_dir / "openapi.json").read_text())
    assert openapi["openapi"].startswith("3.1")
    for prefix in (
        "orchestration",
        "execution",
        "sandbox",
        "inference",
        "artifacts",
        "source-control",
        "reporting",
    ):
        for op in ("start", "status", "cancel", "reconcile"):
            assert f"/{prefix}/{op}" in openapi["paths"]
    assert "/health" in openapi["paths"]


@pytest.mark.at("AT-001-03")
def test_error_taxonomy_covers_all_eight_classes(repo_root: Path) -> None:
    doc = json.loads(
        (repo_root / "contracts/adapter-spi/v1/error-taxonomy.json").read_text()
    )
    policy = {p["error_class"]: p for p in doc["x-qaas-policy"]}
    assert set(policy) == set(ErrorClass)
    assert policy["security_signal"]["retryable_by_temporal"] is False
    assert policy["unknown"]["reconcile_first"] is True
    assert policy["unknown"]["retryable_by_temporal"] is False
    assert policy["product_failure"]["consumes_repair_budget"] is False
    assert policy["test_failure"]["consumes_repair_budget"] is True


@pytest.mark.at("AT-001-03")
def test_thirteen_state_machine_transitions_and_guards(fixtures_root: Path) -> None:
    fixture = json.loads(
        (fixtures_root / "scenarios/run-state-machine.json").read_text()
    )
    machine = RunStateMachine.load()
    assert len(machine.states()) == EXPECTED_STATE_COUNT
    assert set(machine.states()) == set(RunState)
    assert set(machine.terminal_states) == set(fixture["terminal_states"])

    for t in fixture["valid_transitions"]:
        decision = machine.evaluate(RunState(t["from"]), RunState(t["to"]), t["actor"])
        assert decision.allowed, f"{t}: {decision.reason}"

    for t in fixture["invalid_transitions"]:
        decision = machine.evaluate(RunState(t["from"]), RunState(t["to"]), t["actor"])
        assert not decision.allowed, f"unexpectedly allowed: {t}"
        assert decision.reason

    for terminal in machine.terminal_states:
        assert machine.allowed_targets(terminal) == ()
