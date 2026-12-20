"""Unit edge cases for PRD-012 sanitizer, stores, capacity, and economics."""

from __future__ import annotations

from uuid import uuid4

import pytest
from pydantic import ValidationError

from qaas.ops.alerts import OperationalAlerter
from qaas.ops.capacity import (
    CapacityClass,
    CapacityManager,
    CapacityPoolConfig,
    CapacityRequest,
)
from qaas.ops.correlation import CorrelationContext, ModelRoute, ModelRouteMode
from qaas.ops.economics import EconomicsEngine
from qaas.ops.errors import (
    AlertPolicyError,
    ReconciliationError,
    RunbookError,
    RunbookVerificationError,
    TelemetryPolicyError,
)
from qaas.ops.records import (
    CostCategory,
    CostRecord,
    CostSource,
    InstanceControls,
    InvoiceRecord,
    ModelCallRecord,
    OpsRole,
    RatioMetric,
    RecoveryCheck,
    RunbookAction,
    RunbookDefinition,
    RunbookStep,
    TelemetrySignalKind,
)
from qaas.ops.runbooks import (
    ActionResult,
    RunbookExecutor,
    RunbookRegistry,
)
from qaas.ops.store import InMemoryOpsStore, build_audit_record
from qaas.ops.telemetry import OpsTelemetry, TelemetrySanitizer
from qaas.orchestration.db import verify_audit_chain

from .conftest import INSTANCE_ID, FakeClock, OpsRig


def test_sanitizer_strict_and_scrubbing() -> None:
    sanitizer = TelemetrySanitizer(secrets=["synthetic-super-secret"])
    with pytest.raises(TelemetryPolicyError):
        sanitizer.sanitize({"prompt": "write a test"}, strict=True)
    with pytest.raises(TelemetryPolicyError):
        sanitizer.sanitize({"source_code": "def secret(): pass"}, strict=True)
    with pytest.raises(TelemetryPolicyError):
        sanitizer.sanitize({"qaas.secret_ref": "plaintext-token"}, strict=True)
    with pytest.raises(TelemetryPolicyError):
        sanitizer.sanitize(
            {"qaas.artifact_uri": "https://user:pw@example.test/a.xml"}, strict=True
        )
    with pytest.raises(TelemetryPolicyError):
        sanitizer.sanitize({"qaas.run_state": ["not", "scalar"]}, strict=True)

    clean, redacted = sanitizer.sanitize(
        {
            "qaas.run_state": "PROPOSED",
            "qaas.secret_ref": "secret://railway/token",
            "qaas.artifact_uri": "s3://evidence/run-1/junit.xml",
            "prompt": "ignored prompt",
            "qaas.outcome": (
                "user alice@example.invalid Bearer abcdefghijklmnop "
                "synthetic-super-secret https://u:p@host x" * 30
            ),
        }
    )
    assert clean["qaas.secret_ref"] == "secret://railway/token"
    assert clean["qaas.artifact_uri"] == "s3://evidence/run-1/junit.xml"
    assert "prompt" in redacted
    outcome = str(clean["qaas.outcome"])
    assert "alice@example.invalid" not in outcome
    assert "abcdefghijklmnop" not in outcome
    assert "synthetic-super-secret" not in outcome
    assert "u:p@host" not in outcome
    assert "[REDACTED]" in outcome


def test_domain_validators_reject_invalid_records() -> None:
    with pytest.raises(ValidationError):
        ModelRoute(mode=ModelRouteMode.DISABLED, provider="openai", model="gpt")
    with pytest.raises(ValidationError):
        ModelRoute(mode=ModelRouteMode.CLIENT, provider="none", model="none")

    ctx = CorrelationContext(instance_id=INSTANCE_ID, model_route=ModelRoute.disabled())
    with pytest.raises(ValidationError):
        ModelCallRecord(
            call_id=str(uuid4()),
            instance_id=INSTANCE_ID,
            run_id=str(uuid4()),
            attempt=1,
            model_route=ModelRoute.disabled(),
            prompt_tokens=10,
            outcome="disabled",
            correlation=ctx,
            occurred_at="2026-12-20T12:00:00Z",
        )
    with pytest.raises(ValidationError):
        CostRecord(
            cost_id=str(uuid4()),
            instance_id=INSTANCE_ID,
            category=CostCategory.MODEL,
            task_type="unit",
            repository="r",
            profile="p",
            autonomy_level="A1",
            quantity=2.0,
            unit="s",
            unit_price_usd=1.0,
            amount_usd=1.0,
            source=CostSource.OBSERVED,
            occurred_at="2026-12-20T12:00:00Z",
        )
    with pytest.raises(ValidationError):
        CostRecord(
            cost_id=str(uuid4()),
            instance_id=INSTANCE_ID,
            category=CostCategory.STORAGE,
            task_type="unit",
            repository="r",
            profile="p",
            autonomy_level="A1",
            quantity=1.0,
            unit="gb",
            unit_price_usd=1.0,
            amount_usd=1.0,
            source=CostSource.ALLOCATED,
            occurred_at="2026-12-20T12:00:00Z",
        )
    with pytest.raises(ValidationError):
        CostRecord(
            cost_id=str(uuid4()),
            instance_id=INSTANCE_ID,
            category=CostCategory.MODEL,
            task_type="unit",
            repository="r",
            profile="p",
            autonomy_level="A1",
            quantity=1.0,
            unit="token",
            unit_price_usd=1.0,
            amount_usd=1.0,
            source=CostSource.OBSERVED,
            model_route=ModelRoute.disabled(),
            occurred_at="2026-12-20T12:00:00Z",
        )
    with pytest.raises(ValidationError):
        CapacityPoolConfig(
            workspace_sandbox_cap=10,
            reserved_headroom=1,
            instance_max_sandboxes=10,
        )
    with pytest.raises(ValidationError):
        CapacityPoolConfig(
            workspace_sandbox_cap=10,
            reserved_headroom=1,
            instance_max_sandboxes=8,
            class_quotas={CapacityClass.UNIT_API: 9},
        )
    with pytest.raises(ValidationError):
        CapacityPoolConfig(
            workspace_sandbox_cap=10,
            reserved_headroom=1,
            instance_max_sandboxes=8,
            class_quotas={CapacityClass.AUTHORING: 1},
            agent_authoring_enabled=False,
        )


def test_ratio_metric_zero_and_nonfinite() -> None:
    zero = RatioMetric.compute(
        numerator=5, denominator=0, denominator_definition="reviewed proposals"
    )
    assert zero.value is None and zero.status == "insufficient_data"
    with pytest.raises(ValueError, match="finite"):
        RatioMetric.compute(
            numerator=float("nan"),
            denominator=1,
            denominator_definition="runs",
        )


async def test_inmemory_store_outbox_bound_and_audit_tamper() -> None:
    store = InMemoryOpsStore()
    telemetry = OpsTelemetry(store, max_outbox=2)
    ctx = CorrelationContext(instance_id=INSTANCE_ID, run_id=str(uuid4()), attempt=1)
    for idx in range(4):
        await telemetry.record_signal(
            TelemetrySignalKind.LOG, f"log-{idx}", ctx, {"qaas.count": idx}
        )
    pending = await store.list_telemetry_outbox(INSTANCE_ID)
    assert [e.name for e in pending] == ["log-2", "log-3"]
    await telemetry.record_model_call(ctx, outcome="disabled")
    calls = await store.list_model_calls(INSTANCE_ID)
    assert len(calls) == 1
    gaps = await store.list_telemetry_gaps(INSTANCE_ID)
    call_gaps = [g for g in gaps if g.subject_kind == "model_call"]
    drop_gaps = [g for g in gaps if g.subject_kind == "telemetry_outbox"]
    assert len(call_gaps) == 1
    assert "event_id" in call_gaps[0].missing_fields
    assert len(drop_gaps) == 3

    await store.save_instance_controls(
        InstanceControls(instance_id=INSTANCE_ID, updated_at="2026-12-20T12:00:00Z")
    )
    loaded = await store.get_instance_controls(INSTANCE_ID)
    assert loaded is not None and loaded.storage_connected is True

    first = await store.append_audit(
        instance_id=INSTANCE_ID,
        actor="tester",
        roles=["ops_responder"],
        action="test",
        target_id="t1",
        outcome="succeeded",
        reason="ok",
        request_digest="sha256:" + "0" * 64,
        occurred_at="2026-12-20T12:00:00Z",
    )
    assert verify_audit_chain([first]) is True
    tampered = build_audit_record(
        instance_id=INSTANCE_ID,
        sequence=1,
        actor="tester",
        roles=["ops_responder"],
        action="test",
        target_id="t1",
        outcome="succeeded",
        reason="tampered",
        request_digest="sha256:" + "0" * 64,
        previous_digest=None,
        occurred_at="2026-12-20T12:00:00Z",
    )
    assert tampered.record_digest != first.record_digest
    forged = first.model_copy(update={"reason": "forged"})
    assert verify_audit_chain([forged]) is False


async def test_capacity_ttl_reclaim_and_promotion() -> None:
    store = InMemoryOpsStore()
    clock = FakeClock()
    mgr = CapacityManager(
        store,
        CapacityPoolConfig(
            workspace_sandbox_cap=4,
            reserved_headroom=1,
            instance_max_sandboxes=2,
            class_quotas={CapacityClass.UNIT_API: 2},
            default_source_quota=1,
        ),
        clock=clock,
    )
    run_id = str(uuid4())
    active = await mgr.acquire(
        CapacityRequest(
            instance_id=INSTANCE_ID,
            source_id="s1",
            capacity_class=CapacityClass.UNIT_API,
            run_id=run_id,
            attempt=1,
            shard_id="a",
            ttl_seconds=10,
        )
    )
    queued = await mgr.acquire(
        CapacityRequest(
            instance_id=INSTANCE_ID,
            source_id="s1",
            capacity_class=CapacityClass.UNIT_API,
            run_id=run_id,
            attempt=1,
            shard_id="b",
            ttl_seconds=100,
        )
    )
    clock.advance(11)
    expired = await mgr.reclaim_expired()
    assert expired == [active.lease_id]
    promoted = await store.get_capacity_lease(INSTANCE_ID, queued.lease_id)
    assert promoted is not None and promoted.state.value == "active"


async def test_economics_invoice_mismatch_and_residual() -> None:
    store = InMemoryOpsStore()
    econ = EconomicsEngine(store)
    inv = await econ.record_invoice(
        InvoiceRecord(
            invoice_id=str(uuid4()),
            instance_id=INSTANCE_ID,
            provider="railway",
            category=CostCategory.STORAGE,
            period_start="2026-12-01T00:00:00Z",
            period_end="2026-12-31T00:00:00Z",
            amount_usd=10.0,
            external_ref="po-1",
        )
    )
    with pytest.raises(ReconciliationError):
        await econ.record_cost(
            CostRecord(
                cost_id=str(uuid4()),
                instance_id=INSTANCE_ID,
                category=CostCategory.NETWORK,
                task_type="unit",
                repository="r",
                profile="p",
                autonomy_level="A1",
                quantity=1,
                unit="gb",
                unit_price_usd=1,
                amount_usd=1,
                source=CostSource.OBSERVED,
                invoice_id=inv.invoice_id,
                occurred_at="2026-12-20T12:00:00Z",
            )
        )
    await econ.record_cost(
        CostRecord(
            cost_id=str(uuid4()),
            instance_id=INSTANCE_ID,
            category=CostCategory.STORAGE,
            task_type="unit",
            repository="r",
            profile="p",
            autonomy_level="A1",
            quantity=4,
            unit="gb",
            unit_price_usd=1,
            amount_usd=4,
            source=CostSource.OBSERVED,
            invoice_id=inv.invoice_id,
            occurred_at="2026-12-20T12:00:00Z",
        )
    )
    report = await econ.build_report(INSTANCE_ID)
    assert report.reconciled is False
    assert report.invoice_reconciliations[0].residual_usd == 6.0
    assert await econ.reconcile_report(report) == []


async def test_alerter_and_runbook_fail_closed_paths(ops_rig: OpsRig) -> None:
    class _EmptyCatalog:
        def get(self, runbook_id: str, version: str) -> None:
            return None

    with pytest.raises(AlertPolicyError):
        OperationalAlerter(ops_rig.ops_store, runbooks=_EmptyCatalog())

    registry = RunbookRegistry(
        [
            RunbookDefinition(
                runbook_id="RB-012-test-fail",
                version="1.0.0",
                title="Failing check",
                summary="test",
                allowed_roles=[OpsRole.OPS_RESPONDER],
                steps=[
                    RunbookStep(
                        step_id="s1",
                        action=RunbookAction.RECONNECT_STORAGE,
                        required_role=OpsRole.OPS_RESPONDER,
                        description="reconnect",
                    )
                ],
                recovery_checks=[
                    RecoveryCheck(
                        check_id="c1",
                        action=RunbookAction.VERIFY_AUDIT_CHAIN,
                        description="audit",
                    )
                ],
            )
        ]
    )
    with pytest.raises(RunbookError):
        registry.register(
            RunbookDefinition(
                runbook_id="RB-012-test-fail",
                version="1.0.0",
                title="Conflicting",
                summary="different",
                allowed_roles=[OpsRole.OPS_RESPONDER],
                steps=registry.all()[0].steps,
                recovery_checks=registry.all()[0].recovery_checks,
            )
        )

    class _BadActions:
        async def execute(self, *args: object, **kwargs: object) -> ActionResult:
            return ActionResult(ok=True, detail="ok")

        async def verify(self, *args: object, **kwargs: object) -> ActionResult:
            return ActionResult(ok=False, detail="check failed")

    executor = RunbookExecutor(ops_rig.ops_store, _BadActions(), registry=registry)
    with pytest.raises(RunbookVerificationError):
        await executor.execute(
            instance_id=INSTANCE_ID,
            runbook_id="RB-012-test-fail",
            incident_id="INC-X",
            operator="ops",
            operator_roles=[OpsRole.OPS_RESPONDER],
        )
    with pytest.raises(RunbookError):
        await executor.execute(
            instance_id=INSTANCE_ID,
            runbook_id="RB-012-missing",
            incident_id="INC-X",
            operator="ops",
            operator_roles=[OpsRole.OPS_RESPONDER],
        )
