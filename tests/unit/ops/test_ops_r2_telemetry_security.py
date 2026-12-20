"""R2 red regression tests: telemetry scrubbing, outage containment, drops, sequence."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import httpx
import pytest
from pydantic import ValidationError

from qaas.contracts.common import RunState
from qaas.evidence.errors import EvidenceNotFoundError
from qaas.ops.correlation import CorrelationContext
from qaas.ops.errors import TelemetryPolicyError, TelemetryUnavailableError
from qaas.ops.records import TelemetryEnvelope, TelemetrySignalKind
from qaas.ops.store import InMemoryOpsStore, SqlAlchemyOpsStore
from qaas.ops.telemetry import (
    IndependentEvidenceReader,
    InMemoryTelemetryBackend,
    OpsTelemetry,
    TelemetrySanitizer,
)

from .conftest import OpsRig
from .ops_helpers import (
    make_run_spec,
    persist_complete_evidence,
    persist_run,
    persist_shard,
)

CANARIES = [
    "r2-canary-secret-9f8e7d6c5b",
    "r2.canary.pii@example.invalid",
    "https://r2-user:r2-pass-canary@internal.example/x",
    "```python\nprint('r2-source-canary')\n```",
    "Bearer r2canarytoken1234567890",
    "b" * 64,
]


def _assert_no_canaries(blob: str, label: str) -> None:
    leaked = [
        c
        for c in CANARIES
        if c in blob or c.split("://", 1)[-1].split("@", 1)[0] in blob
    ]
    assert not leaked, f"{label} leaked canaries: {leaked}\n{blob[:1500]}"


@pytest.mark.at("AT-012-01")
@pytest.mark.parametrize("long_name", [False, True])
async def test_r2_signal_names_scrubbed_and_bounded(
    ops_rig: OpsRig, long_name: bool
) -> None:
    sanitizer = TelemetrySanitizer(secrets=[CANARIES[0]])
    tel = OpsTelemetry(
        ops_rig.ops_store, ops_rig.telemetry_backend, sanitizer=sanitizer
    )
    ctx = CorrelationContext.from_run_spec(make_run_spec(ops_rig.run_spec_template))
    suffix = " | ".join(CANARIES) + (" x" * 200 if long_name else "")
    env = await tel.record_log(f"run failed for {suffix}", ctx)
    _assert_no_canaries(json.dumps(env.model_dump(mode="json")), "signal name")
    assert len(env.name) <= 256


@pytest.mark.at("AT-012-01")
@pytest.mark.parametrize("use_updates", [False, True])
async def test_r2_correlation_ids_scrubbed_in_envelope_and_gaps(
    ops_rig: OpsRig, use_updates: bool
) -> None:
    sanitizer = TelemetrySanitizer(secrets=[CANARIES[0]])
    tel = OpsTelemetry(
        ops_rig.ops_store, ops_rig.telemetry_backend, sanitizer=sanitizer
    )
    base = CorrelationContext.from_run_spec(make_run_spec(ops_rig.run_spec_template))
    hostile_fields = {
        "workflow_id": "wf-" + CANARIES[0],
        "sandbox_id": "sbx-" + CANARIES[1],
        "shard_id": "shard-" + CANARIES[2],
        "acceptance_id": "acc-" + CANARIES[4],
        "idempotency_key": "idem-" + CANARIES[0],
    }
    if use_updates:
        hostile = base.with_updates(**hostile_fields)
    else:
        hostile = CorrelationContext(
            instance_id=base.instance_id,
            event_id=base.event_id,
            intent_id=base.intent_id,
            run_id=base.run_id,
            attempt=1,
            **hostile_fields,
        )
    env = await tel.record_span("qaas.probe.correlation", hostile)
    _assert_no_canaries(json.dumps(env.model_dump(mode="json")), "envelope.correlation")
    await tel.record_terminal_run(hostile, terminal_state="FAILED")
    gaps = await ops_rig.ops_store.list_telemetry_gaps(ops_rig.instance_id)
    assert gaps
    _assert_no_canaries(
        json.dumps(gaps[0].model_dump(mode="json")), "TelemetryGapRecord"
    )


@pytest.mark.at("AT-012-01")
def test_r2_artifact_uri_and_secret_ref_embedded_secret_scrubbed() -> None:
    sanitizer = TelemetrySanitizer(secrets=[CANARIES[0]])
    clean, redacted = sanitizer.sanitize(
        {
            "qaas.artifact_uri": f"s3://evidence/run/{CANARIES[0]}/junit.xml",
            "qaas.secret_ref": f"secret://railway/{CANARIES[0]}",
        }
    )
    _assert_no_canaries(json.dumps(clean), "ref/uri")
    assert set(redacted) == {"qaas.artifact_uri", "qaas.secret_ref"}


@pytest.mark.at("AT-012-01")
async def test_r2_nonfinite_attributes_rejected_and_never_persisted(
    ops_rig: OpsRig,
) -> None:
    sanitizer = TelemetrySanitizer()
    with pytest.raises(TelemetryPolicyError):
        sanitizer.sanitize({"qaas.count": float("nan")}, strict=True)
    with pytest.raises(TelemetryPolicyError):
        sanitizer.sanitize({"qaas.latency_ms": float("inf")}, strict=True)

    ctx = CorrelationContext.from_run_spec(make_run_spec(ops_rig.run_spec_template))
    tel = OpsTelemetry(ops_rig.ops_store, sanitizer=sanitizer)
    env = await tel.record_metric(
        "qaas.probe.finite",
        float("nan"),
        ctx,
        {"qaas.latency_ms": float("inf"), "qaas.cost_usd": 1.5},
    )
    assert "qaas.count" not in env.attributes
    assert "qaas.latency_ms" not in env.attributes
    assert env.attributes["qaas.cost_usd"] == 1.5
    with pytest.raises(ValidationError):
        TelemetryEnvelope(
            sequence=1,
            instance_id=ops_rig.instance_id,
            signal_kind=TelemetrySignalKind.METRIC,
            name="bad",
            attributes={"qaas.count": float("nan")},
            correlation=ctx,
            recorded_at=ops_rig.clock.now_iso(),
        )


class _FaultyBackend:
    def __init__(self, exc: BaseException | None = None, *, on: str = "export") -> None:
        self.exc = exc
        self.on = on

    async def health(self) -> bool:
        if self.on == "health" and self.exc is not None:
            raise self.exc
        if self.on == "health_hang":
            await asyncio.sleep(3600)
        return True

    async def export(self, envelopes: list[Any]) -> None:
        if self.on == "export_hang":
            await asyncio.sleep(3600)
        if self.on in ("export", "export_and_query") and self.exc is not None:
            raise self.exc

    async def query(self, instance_id: str, *, run_id: str | None = None) -> list[Any]:
        if self.on in ("query", "export_and_query") and self.exc is not None:
            raise self.exc
        return []


@pytest.mark.at("AT-012-01")
@pytest.mark.parametrize("on", ["health", "export_and_query", "query"])
@pytest.mark.parametrize(
    "exc",
    [
        TelemetryUnavailableError("down"),
        TimeoutError("timed out"),
        ConnectionError("reset"),
        httpx.ReadTimeout("read timed out"),
        RuntimeError("grpc StatusCode.UNAVAILABLE"),
    ],
)
async def test_r2_backend_exceptions_never_escape_flush_or_inspect(
    ops_rig: OpsRig, on: str, exc: BaseException
) -> None:
    ctx = CorrelationContext.from_run_spec(make_run_spec(ops_rig.run_spec_template))
    tel = OpsTelemetry(ops_rig.ops_store, _FaultyBackend(exc, on=on))
    await tel.record_log("qaas.probe.outage", ctx)
    result = await tel.flush(ops_rig.instance_id)
    if on == "query":
        assert result.backend_available is True
    else:
        assert result.backend_available is False
        assert result.buffered == 1
    view = await tel.inspect_run(ops_rig.instance_id, str(ctx.run_id))
    if on == "export_and_query":
        assert view.backend_available is False


@pytest.mark.at("AT-012-01")
async def test_r2_backend_query_exception_contained_in_inspect_run(
    ops_rig: OpsRig,
) -> None:
    ctx = CorrelationContext.from_run_spec(make_run_spec(ops_rig.run_spec_template))
    tel = OpsTelemetry(
        ops_rig.ops_store, _FaultyBackend(httpx.ReadTimeout("query"), on="query")
    )
    view = await tel.inspect_run(ops_rig.instance_id, str(ctx.run_id))
    assert view.backend_available is False


@pytest.mark.at("AT-012-01")
@pytest.mark.parametrize("on", ["health_hang", "export_hang"])
async def test_r2_backend_hang_times_out(ops_rig: OpsRig, on: str) -> None:
    ctx = CorrelationContext.from_run_spec(make_run_spec(ops_rig.run_spec_template))
    tel = OpsTelemetry(
        ops_rig.ops_store, _FaultyBackend(on=on), backend_timeout_seconds=0.05
    )
    await tel.record_log("qaas.probe.hang", ctx)
    started = asyncio.get_running_loop().time()
    result = await asyncio.wait_for(tel.flush(ops_rig.instance_id), timeout=2.0)
    elapsed = asyncio.get_running_loop().time() - started
    assert result.backend_available is False
    assert elapsed < 1.0


@pytest.mark.at("AT-012-01")
async def test_r2_outbox_overflow_accounted_and_gap_recorded(
    ops_rig: OpsRig,
) -> None:
    ops_rig.telemetry_backend.set_available(False)
    tel = OpsTelemetry(ops_rig.ops_store, ops_rig.telemetry_backend, max_outbox=5)
    ctx = CorrelationContext.from_run_spec(make_run_spec(ops_rig.run_spec_template))
    for i in range(25):
        await tel.record_log(f"qaas.probe.burst.{i}", ctx, {"qaas.ordinal": i})
    pending = await ops_rig.ops_store.list_telemetry_outbox(
        ops_rig.instance_id, limit=1000
    )
    assert len(pending) == 5
    flushed = await tel.flush(ops_rig.instance_id)
    assert flushed.dropped == 20
    gaps = await ops_rig.ops_store.list_telemetry_gaps(ops_rig.instance_id)
    assert any("outbox" in g.subject_kind for g in gaps)


@pytest.mark.at("AT-012-01")
async def test_r2_sequence_monotonic_across_flush_and_restart(
    ops_rig: OpsRig,
) -> None:
    backend = InMemoryTelemetryBackend()
    ctx = CorrelationContext.from_run_spec(make_run_spec(ops_rig.run_spec_template))
    t1 = OpsTelemetry(ops_rig.ops_store, backend)
    for i in range(3):
        await t1.record_log(f"boot1-{i}", ctx)
    await t1.flush(ops_rig.instance_id)

    t2 = OpsTelemetry(ops_rig.ops_store, backend)
    for i in range(2):
        await t2.record_log(f"boot2-{i}", ctx)
    await t2.flush(ops_rig.instance_id)
    seqs = [e.sequence for e in backend.exported]
    assert seqs == [1, 2, 3, 4, 5]


@pytest.mark.at("AT-012-01")
async def test_r2_concurrent_first_signals_sql_unique_sequences(
    ops_rig: OpsRig,
) -> None:
    tel = OpsTelemetry(ops_rig.ops_store, max_outbox=100)
    ctx = CorrelationContext.from_run_spec(make_run_spec(ops_rig.run_spec_template))
    await asyncio.gather(*(tel.record_log(f"sig-{i}", ctx) for i in range(12)))
    pending = await ops_rig.ops_store.list_telemetry_outbox(ops_rig.instance_id)
    assert len(pending) == 12
    assert len({e.sequence for e in pending}) == 12


@pytest.mark.at("AT-012-01")
@pytest.mark.parametrize("backend", ["memory", "sql"])
async def test_r2_mixed_instance_outbox_batch_rejected(
    ops_rig: OpsRig, backend: str
) -> None:
    store: Any = (
        InMemoryOpsStore()
        if backend == "memory"
        else SqlAlchemyOpsStore(ops_rig.session_factory)
    )
    ctx = CorrelationContext(instance_id=ops_rig.instance_id)
    e1 = TelemetryEnvelope(
        sequence=1,
        instance_id=ops_rig.instance_id,
        signal_kind=TelemetrySignalKind.LOG,
        name="a",
        correlation=ctx,
        recorded_at=ops_rig.clock.now_iso(),
    )
    e2 = e1.model_copy(
        update={
            "instance_id": "22222222-2222-4222-8222-222222222222",
            "sequence": 2,
        }
    )
    with pytest.raises(ValueError, match="instance"):
        await store.enqueue_telemetry([e1, e2], max_pending=10)


@pytest.mark.at("AT-012-01")
async def test_r2_independent_reader_tamper_and_missing_blob_no_crash(
    ops_rig: OpsRig,
) -> None:
    run = await persist_run(
        ops_rig,
        make_run_spec(ops_rig.run_spec_template),
        final_state=RunState.PROPOSED,
    )
    await persist_shard(ops_rig, run)
    _, artifacts = await persist_complete_evidence(ops_rig, run)
    reader = IndependentEvidenceReader(
        ops_rig.orch_store, ops_rig.evidence_store, ops_rig.blobs
    )
    art = artifacts[0]
    path = ops_rig.tmp_path / "blobs" / art.storage_key
    original = path.read_bytes()

    path.write_bytes(original + b"\nappended-tamper")
    res = await reader.read_run(ops_rig.instance_id, run.run_id)
    assert res.artifact_bytes_verified[art.artifact_id] is False

    path.unlink()
    with pytest.raises(EvidenceNotFoundError):
        await ops_rig.blobs.read_bytes(art.storage_key)
    res2 = await reader.read_run(ops_rig.instance_id, run.run_id)
    assert res2.artifact_bytes_verified[art.artifact_id] is False
