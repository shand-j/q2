"""NFR-006-01 / AT-006-02: synthetic-load webhook acknowledgment p95 < 2 seconds."""

from __future__ import annotations

import asyncio
import math
import time

import pytest

from qaas.events.config import RateLimitPolicy

from .conftest import GatewayRig, canonical_bytes, github_headers, pr_payload


@pytest.mark.at("AT-006-02")
async def test_webhook_acknowledgment_p95_under_synthetic_load(rig: GatewayRig) -> None:
    load_bundle = rig.policy_bundle.model_copy(
        update={
            "rate_limit": RateLimitPolicy(
                burst_capacity=500,
                refill_per_second=1000.0,
                window_seconds=60,
                max_events_per_window=1000,
                instance_max_events_per_window=2000,
            )
        }
    )
    rig.gateway.update_policy(load_bundle)
    total = 150
    semaphore = asyncio.Semaphore(16)
    latencies: list[float] = []

    async def _send(index: int) -> tuple[int, str, float]:
        revision = f"{index + 1:040x}"
        body = canonical_bytes(pr_payload(number=1000 + index, revision=revision))
        async with semaphore:
            start = time.perf_counter()
            resp = await rig.client.post(
                "/v1/events/webhooks/src-repo-alpha",
                content=body,
                headers=github_headers("pull_request", f"load-deliv-{index}", body),
            )
            elapsed = time.perf_counter() - start
        return resp.status_code, resp.text, elapsed

    results = await asyncio.gather(*(_send(i) for i in range(total)))
    for status_code, text_body, elapsed in results:
        assert status_code == 202, text_body
        latencies.append(elapsed)

    ordered = sorted(latencies)
    p95 = ordered[max(0, math.ceil(0.95 * total) - 1)]
    assert p95 < 2.0, f"webhook acknowledgment p95 {p95:.3f}s exceeded 2.0s"

    events = await rig.store.list_events(rig.instance_id, limit=500)
    assert len(events) == total
    assert all(e.outbox is not None and e.outbox.status == "pending" for e in events)
    assert await rig.orch_store.list_runs(rig.instance_id) == []
    assert rig.provider.test_execute_calls == 0
    assert rig.telemetry.sink is not None
    samples = rig.telemetry.sink.histograms["qaas.events.acceptance_latency"]
    assert len(samples) == total
