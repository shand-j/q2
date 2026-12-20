"""R3 surgical red regression tests for QA R2 residuals and peer R2 notes."""

from __future__ import annotations

import asyncio
import json
import time
from uuid import uuid4

import pytest

from qaas.contracts.common import RunState
from qaas.ops.capacity import (
    CapacityClass,
    CapacityManager,
    CapacityPoolConfig,
    CapacityRequest,
)
from qaas.ops.correlation import CorrelationContext, ModelRoute
from qaas.ops.economics import EconomicsEngine
from qaas.ops.errors import ReconciliationError
from qaas.ops.records import (
    CostCategory,
    CostRecord,
    CostSource,
    TelemetryEnvelope,
)
from qaas.ops.scorecards import ScorecardEngine
from qaas.ops.store import InMemoryOpsStore
from qaas.ops.telemetry import (
    InMemoryTelemetryBackend,
    OpsTelemetry,
    TelemetrySanitizer,
)

from .conftest import FOREIGN_INSTANCE_ID, OpsRig
from .ops_helpers import (
    link_proposal,
    make_run_spec,
    persist_complete_evidence,
    persist_run,
    persist_shard,
)


@pytest.mark.at("AT-012-04")
@pytest.mark.parametrize("backend", ["sql", "memory"])
async def test_r3_two_instance_workspace_ceiling_holds(
    ops_rig: OpsRig, backend: str
) -> None:
    """Two instances in one workspace jointly respect workspace cap - headroom."""
    store = ops_rig.ops_store if backend == "sql" else InMemoryOpsStore()
    cfg = CapacityPoolConfig(
        workspace_sandbox_cap=10,
        reserved_headroom=2,
        instance_max_sandboxes=8,
        class_quotas={CapacityClass.UNIT_API: 8},
        default_source_quota=8,
        default_source_queue_limit=64,
        instance_queue_limit=128,
    )
    managers = [CapacityManager(store, cfg, clock=ops_rig.clock) for _ in range(8)]
    for round_no in range(3):
        reqs = [
            CapacityRequest(
                instance_id=(
                    ops_rig.instance_id if i % 2 == 0 else FOREIGN_INSTANCE_ID
                ),
                source_id="src-repo-alpha",
                capacity_class=CapacityClass.UNIT_API,
                run_id=str(uuid4()),
                attempt=1,
                shard_id=f"r{round_no}-s-{i}",
            )
            for i in range(32)
        ]
        await asyncio.gather(*(managers[i % 8].acquire(r) for i, r in enumerate(reqs)))
        active = await store.list_capacity_leases(states=("active",))
        assert len(active) <= 8, (
            f"workspace ceiling 8 breached across 2 instances "
            f"({backend}) in round {round_no}: {len(active)} active"
        )
        for lease in active:
            await managers[0].release(lease.instance_id, lease.lease_id)


@pytest.mark.at("AT-012-01")
async def test_r3_disabled_model_route_route_id_scrubbed(ops_rig: OpsRig) -> None:
    route = ModelRoute(
        mode="disabled",
        provider="none",
        model="none",
        route_id="route-r3.canary@example.invalid-https://u:r3-pw-canary-9@h",
    )
    ctx = CorrelationContext.from_run_spec(
        make_run_spec(ops_rig.run_spec_template)
    ).with_updates(model_route=route)
    tel = OpsTelemetry(ops_rig.ops_store, ops_rig.telemetry_backend)
    env = await tel.record_span("qaas.probe.route_id", ctx)
    await tel.save_identity_link(ctx)
    blob = json.dumps(env.model_dump(mode="json"))
    stored = await ops_rig.ops_store.get_identity_link(
        ops_rig.instance_id, str(ctx.run_id)
    )
    blob += json.dumps(stored.model_dump(mode="json") if stored else {})
    assert "r3.canary@example.invalid" not in blob
    assert "r3-pw-canary-9" not in blob


@pytest.mark.at("AT-012-01")
async def test_r3_disabled_model_route_model_copy_bypass_scrubbed(
    ops_rig: OpsRig,
) -> None:
    secret = "sk-live-r3-canary-9876543210"
    route = ModelRoute.disabled().model_copy(
        update={"provider": secret, "model": "r3.canary@example.invalid"}
    )
    ctx = CorrelationContext.from_run_spec(
        make_run_spec(ops_rig.run_spec_template)
    ).model_copy(update={"model_route": route})
    tel = OpsTelemetry(ops_rig.ops_store, ops_rig.telemetry_backend)
    env = await tel.record_span("qaas.probe.route_copy", ctx)
    await tel.save_identity_link(ctx)
    blob = json.dumps(env.model_dump(mode="json"))
    stored = await ops_rig.ops_store.get_identity_link(
        ops_rig.instance_id, str(ctx.run_id)
    )
    blob += json.dumps(stored.model_dump(mode="json") if stored else {})
    assert secret not in blob
    assert "r3.canary@example.invalid" not in blob


@pytest.mark.at("AT-012-01")
async def test_r3_outbox_gap_does_not_mask_terminal_run_coverage(
    ops_rig: OpsRig,
) -> None:
    run = await persist_run(
        ops_rig,
        make_run_spec(ops_rig.run_spec_template, event_id=str(uuid4())),
        final_state=RunState.PROPOSED,
    )
    tel = OpsTelemetry(ops_rig.ops_store, ops_rig.telemetry_backend, max_outbox=1)
    ctx = CorrelationContext(
        instance_id=ops_rig.instance_id, run_id=run.run_id, attempt=1
    )
    await tel.record_log("first", ctx)
    await tel.record_log("second-evicts-first", ctx)
    gaps = await ops_rig.ops_store.list_telemetry_gaps(ops_rig.instance_id)
    assert any(
        g.subject_kind == "telemetry_outbox" and g.run_id == run.run_id for g in gaps
    )
    coverage = await tel.verify_correlation_coverage(ops_rig.instance_id)
    assert coverage.compliant is False
    assert f"terminal_run:{run.run_id}:1" in coverage.uncovered_subjects


@pytest.mark.at("AT-012-01")
async def test_r3_model_call_gap_does_not_mask_terminal_run_coverage(
    ops_rig: OpsRig,
) -> None:
    run = await persist_run(
        ops_rig,
        make_run_spec(ops_rig.run_spec_template, event_id=str(uuid4())),
        final_state=RunState.PROPOSED,
    )
    tel = OpsTelemetry(ops_rig.ops_store, ops_rig.telemetry_backend)
    ctx = CorrelationContext(
        instance_id=ops_rig.instance_id,
        run_id=run.run_id,
        attempt=1,
        model_route=ModelRoute(mode="client", provider="p", model="m", route_id="r"),
    )
    await tel.record_model_call(ctx, outcome="succeeded", cost_usd=0.01)
    coverage = await tel.verify_correlation_coverage(ops_rig.instance_id)
    assert coverage.compliant is False
    assert f"terminal_run:{run.run_id}:1" in coverage.uncovered_subjects


@pytest.mark.at("AT-012-01")
def test_r3_sha256_prefixed_hex_redacted_unless_allowlisted() -> None:
    secret_a = "deadbeef" * 8
    secret_b = "cafebabe" * 8
    approved = "0123456789abcdef" * 4
    sanitizer = TelemetrySanitizer(allowed_digests=[f"sha256:{approved}"])

    scrubbed_name = sanitizer.sanitize_name(
        f"upstream rejected credential sha256:{secret_a}"
    )
    assert secret_a not in scrubbed_name

    clean, _ = sanitizer.sanitize(
        {
            "qaas.outcome": f"token=sha256:{secret_b}",
            "qaas.digest": f"sha256:{secret_b}",
            "qaas.artifact_uri": f"s3://b/{approved}/junit.xml",
        }
    )
    assert secret_b not in str(clean["qaas.outcome"])
    assert clean["qaas.digest"] == f"sha256:{secret_b}"
    assert approved in str(clean["qaas.artifact_uri"])

    sanitizer.register_digest(f"sha256:{secret_a}")
    assert secret_a in sanitizer.sanitize_name(f"digest sha256:{secret_a}")


@pytest.mark.at("AT-012-01")
async def test_r3_healthy_150ms_export_succeeds_at_default_timeout(
    ops_rig: OpsRig,
) -> None:
    class _SlowHealthyBackend(InMemoryTelemetryBackend):
        async def export(self, envelopes: list[TelemetryEnvelope]) -> None:
            await asyncio.sleep(0.15)
            await super().export(envelopes)

    backend = _SlowHealthyBackend()
    tel = OpsTelemetry(ops_rig.ops_store, backend)
    ctx = CorrelationContext.from_run_spec(make_run_spec(ops_rig.run_spec_template))
    for i in range(3):
        await tel.record_log(f"batch-{i}", ctx)
    result = await tel.flush(ops_rig.instance_id)
    assert result.backend_available is True
    assert result.exported == 3
    assert result.buffered == 0

    class _HungExportBackend(InMemoryTelemetryBackend):
        async def export(self, envelopes: list[TelemetryEnvelope]) -> None:
            await asyncio.sleep(3600)

    hung = OpsTelemetry(ops_rig.ops_store, _HungExportBackend())
    await hung.record_log("hang", ctx)
    t0 = time.monotonic()
    res = await hung.flush(ops_rig.instance_id)
    assert res.backend_available is False
    assert time.monotonic() - t0 < 3.0


@pytest.mark.at("AT-012-01")
async def test_r3_explicit_backend_timeout_bounds_health_by_default(
    ops_rig: OpsRig,
) -> None:
    class _HungHealthBackend(InMemoryTelemetryBackend):
        async def health(self) -> bool:
            await asyncio.sleep(3600)
            return True

    tel = OpsTelemetry(
        ops_rig.ops_store, _HungHealthBackend(), backend_timeout_seconds=0.05
    )
    assert tel.health_timeout_seconds == 0.05
    ctx = CorrelationContext.from_run_spec(make_run_spec(ops_rig.run_spec_template))
    await tel.record_log("hang-health", ctx)
    t0 = time.monotonic()
    res = await tel.flush(ops_rig.instance_id)
    view = await tel.inspect_run(ops_rig.instance_id, str(ctx.run_id))
    assert res.backend_available is False
    assert view.backend_available is False
    assert time.monotonic() - t0 < 0.5


@pytest.mark.at("AT-012-04")
async def test_r3_queued_leases_hold_source_backpressure_across_rounds(
    ops_rig: OpsRig,
) -> None:
    from qaas.ops.errors import CapacityExceededError

    cfg = CapacityPoolConfig(
        workspace_sandbox_cap=10,
        reserved_headroom=2,
        instance_max_sandboxes=8,
        class_quotas={CapacityClass.UNIT_API: 8},
        default_source_quota=8,
    )
    managers = [
        CapacityManager(ops_rig.ops_store, cfg, clock=ops_rig.clock) for _ in range(8)
    ]
    for round_no in range(5):
        reqs = [
            CapacityRequest(
                instance_id=(
                    ops_rig.instance_id if i % 2 == 0 else FOREIGN_INSTANCE_ID
                ),
                source_id="src-repo-alpha",
                capacity_class=CapacityClass.UNIT_API,
                run_id=str(uuid4()),
                attempt=1,
                shard_id=f"s-{round_no * 100 + i}",
            )
            for i in range(32)
        ]
        if round_no < 2:
            await asyncio.gather(
                *(managers[i % 8].acquire(r) for i, r in enumerate(reqs))
            )
        else:
            results = await asyncio.gather(
                *(managers[i % 8].acquire(r) for i, r in enumerate(reqs)),
                return_exceptions=True,
            )
            assert any(isinstance(r, CapacityExceededError) for r in results)
        leases = await ops_rig.ops_store.list_capacity_leases()
        active = [lease for lease in leases if lease.state.value == "active"]
        assert len(active) == 8
        for lease in active:
            await managers[0].release(lease.instance_id, lease.lease_id)

    for state in ("active", "queued"):
        for lease in await ops_rig.ops_store.list_capacity_leases(states=(state,)):
            await managers[0].release(lease.instance_id, lease.lease_id)
    final_reqs = [
        r.model_copy(update={"shard_id": f"final-{i}"}) for i, r in enumerate(reqs)
    ]
    await asyncio.gather(
        *(managers[i % 8].acquire(r) for i, r in enumerate(final_reqs))
    )
    assert len(await ops_rig.ops_store.list_capacity_leases(states=("active",))) == 8


@pytest.mark.at("AT-012-05")
async def test_r3_reconcile_checks_derived_cost_scalars(ops_rig: OpsRig) -> None:
    econ = EconomicsEngine(ops_rig.ops_store, clock=ops_rig.clock)
    sc = ScorecardEngine(ops_rig.ops_store, economics=econ, clock=ops_rig.clock)
    spec = make_run_spec(ops_rig.run_spec_template)
    run = await persist_run(ops_rig, spec, final_state=RunState.PROPOSED)
    await persist_shard(ops_rig, run)
    bundle, _ = await persist_complete_evidence(ops_rig, run)
    await link_proposal(ops_rig, run, bundle, status="accepted")
    await econ.record_cost(
        CostRecord(
            cost_id=str(uuid4()),
            instance_id=ops_rig.instance_id,
            category=CostCategory.MODEL,
            task_type="unit",
            run_id=run.run_id,
            repository="synthetic-org/ledger-service",
            profile="unit-python",
            autonomy_level="A1",
            quantity=1.0,
            unit="usd",
            unit_price_usd=1.0,
            amount_usd=1.0,
            source=CostSource.OBSERVED,
            model_route=ModelRoute(
                mode="client", provider="p", model="m", route_id="r"
            ),
            occurred_at=ops_rig.clock.now_iso(),
        )
    )
    report = await sc.build_report(ops_rig.instance_id)
    await sc.assert_reconciled(report)

    for field, value in (
        ("model_cost_usd", 99.0),
        ("uninvoiced_cost_usd", 99.0),
        ("unattributed_cost_rows", ["forged-row"]),
    ):
        tampered = report.model_copy(
            update={"cost_report": report.cost_report.model_copy(update={field: value})}
        )
        with pytest.raises(ReconciliationError, match="reconciliation"):
            await sc.assert_reconciled(tampered)


@pytest.mark.at("AT-012-05")
async def test_r3_shared_cost_overflow_raises_reconciliation_error(
    ops_rig: OpsRig,
) -> None:
    econ = EconomicsEngine(ops_rig.ops_store, clock=ops_rig.clock)
    sc = ScorecardEngine(ops_rig.ops_store, economics=econ, clock=ops_rig.clock)
    await persist_run(
        ops_rig, make_run_spec(ops_rig.run_spec_template), final_state=RunState.PROPOSED
    )
    for _ in range(2):
        await ops_rig.ops_store.save_cost_record(
            CostRecord(
                cost_id=str(uuid4()),
                instance_id=ops_rig.instance_id,
                category=CostCategory.INFRASTRUCTURE,
                task_type="deterministic-unit",
                run_id=None,
                repository="synthetic-org/ledger-service",
                profile="unit-python",
                autonomy_level="A1",
                quantity=1e308,
                unit="usd",
                unit_price_usd=1.0,
                amount_usd=1e308,
                source=CostSource.ALLOCATED,
                allocation_basis="overflow probe",
                occurred_at=ops_rig.clock.now_iso(),
            )
        )
    with pytest.raises(ReconciliationError, match="overflow"):
        await sc.build_report(ops_rig.instance_id)
