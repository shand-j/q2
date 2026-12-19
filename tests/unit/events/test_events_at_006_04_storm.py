"""AT-006-04: event storm grouping, rate limiting, ceilings, and inspectability."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from qaas.events.config import RateLimitPolicy, StormPolicy

from .conftest import (
    INCIDENT_TOKEN,
    REVISION_1,
    GatewayRig,
    TemporalWorkerController,
    canonical_bytes,
    github_headers,
    incident_payload,
)


@pytest.mark.at("AT-006-04")
async def test_incident_and_ci_storm_is_bounded_grouped_and_inspectable(
    rig: GatewayRig,
    workers: TemporalWorkerController,
) -> None:
    storm_bundle = rig.policy_bundle.model_copy(
        update={
            "rate_limit": RateLimitPolicy(
                burst_capacity=6,
                refill_per_second=0.0,
                window_seconds=60,
                max_events_per_window=10,
                instance_max_events_per_window=14,
                on_exceed="queue",
            ),
            "storm": StormPolicy(
                enabled=True,
                group_by=("incident", "failure_signature", "revision", "repository"),
                window_seconds=300.0,
                max_runs_per_group=1,
                max_grouped_events=100,
            ),
        }
    )
    rig.gateway.update_policy(storm_bundle)

    requests: list[tuple[str, bytes, dict[str, str]]] = []
    # 8 incident events for the same incident across changing revisions.
    for index in range(8):
        body = canonical_bytes(
            incident_payload(
                incident_id="inc-900",
                revision=f"{index + 1:040x}",
                event_type="incident.opened" if index == 0 else "incident.updated",
                observed_at=f"2026-12-19T11:59:{index:02d}Z",
            )
        )
        requests.append(
            (
                "/v1/events/webhooks/src-incident",
                body,
                {
                    "content-type": "application/json",
                    "authorization": f"Bearer {INCIDENT_TOKEN}",
                    "x-qaas-delivery": f"storm-inc-{index}",
                },
            )
        )

    # 8 GitHub CI failure events sharing one failure signature on REVISION_1.
    for index in range(8):
        ci_run = {
            "action": "completed",
            "repository": {"full_name": "synthetic-org/ledger-service"},
            "workflow_run": {
                "id": 7000 + index,
                "name": "unit-tests",
                "status": "completed",
                "conclusion": "failure",
                "head_sha": REVISION_1,
                "updated_at": f"2026-12-19T11:59:{index:02d}Z",
            },
        }
        body = canonical_bytes(ci_run)
        requests.append(
            (
                "/v1/events/webhooks/src-repo-alpha",
                body,
                github_headers("workflow_run", f"storm-ci-{index}", body),
            )
        )

    responses = await asyncio.gather(
        *(
            rig.client.post(url, content=body, headers=headers)
            for url, body, headers in requests
        )
    )
    assert all(r.status_code == 202 for r in responses), [
        (r.status_code, r.text) for r in responses if r.status_code != 202
    ]

    # All 16 events remain durable and inspectable; none disappeared silently.
    all_events = await rig.client.get(
        "/v1/events", headers=rig.auth_headers("viewer-token")
    )
    assert all_events.status_code == 200
    assert len(all_events.json()) == 16

    grouped_resp = await rig.client.get(
        "/v1/events?status=grouped", headers=rig.auth_headers("viewer-token")
    )
    queued_resp = await rig.client.get(
        "/v1/events?status=queued", headers=rig.auth_headers("viewer-token")
    )
    grouped = grouped_resp.json()
    queued = queued_resp.json()
    assert len(grouped) + len(queued) == 14

    # Every grouped event references the storm group holding the primary run.
    incident_group_ids = {
        g["group_id"]
        for g in grouped
        if g["envelope"]["subject"].get("incident") == "inc-900"
    }
    assert len(incident_group_ids) == 1
    ci_group_ids = {
        g["group_id"] for g in grouped if g["envelope"]["event_type"] == "ci.failed"
    }
    assert len(ci_group_ids) == 1

    for item in grouped + queued:
        detail = await rig.client.get(
            f"/v1/events/{item['envelope']['event_id']}",
            headers=rig.auth_headers("viewer-token"),
        )
        assert detail.status_code == 200
        body = detail.json()
        assert body["status"] in ("grouped", "queued")
        assert body["outbox"] is None

    # Work is bounded to one run per storm group (incident group + CI failure group).
    summary = await rig.gateway.dispatch_outbox(limit=20)
    assert summary.dispatched == 2
    assert summary.dead_lettered == 0
    assert len(await rig.orch_store.list_runs(rig.instance_id)) == 2

    await workers.start()
    for run_id in summary.run_ids:
        await workers.wait_for_run_state(run_id, "PROPOSED")

    # Per-instance sandbox concurrency ceiling holds under burst dispatch.
    ceiling = rig.instance_config.execution_policy.quotas.max_concurrent_sandboxes
    assert rig.provider.peak_active_sandboxes <= ceiling
    assert rig.provider.sandbox_create_calls == 2
    assert rig.provider.test_execute_calls == 2
    assert rig.telemetry.sink is not None
    assert rig.telemetry.sink.total("qaas.events.grouped") >= 1


@pytest.mark.at("AT-006-04")
async def test_hard_rate_limit_rejects_with_429_retry_after_and_full_audit(
    rig: GatewayRig,
) -> None:
    strict_bundle = rig.policy_bundle.model_copy(
        update={
            "rate_limit": RateLimitPolicy(
                burst_capacity=2,
                refill_per_second=0.0,
                window_seconds=60,
                max_events_per_window=2,
                instance_max_events_per_window=10,
                on_exceed="reject",
            )
        }
    )
    rig.gateway.update_policy(strict_bundle)

    results: list[Any] = []
    for index in range(4):
        body = canonical_bytes(
            incident_payload(
                incident_id=f"inc-rate-{index}",
                revision=f"{index + 10:040x}",
            )
        )
        resp = await rig.client.post(
            "/v1/events/webhooks/src-incident",
            content=body,
            headers={
                "content-type": "application/json",
                "authorization": f"Bearer {INCIDENT_TOKEN}",
                "x-qaas-delivery": f"rate-deliv-{index}",
            },
        )
        results.append(resp)

    assert [r.status_code for r in results] == [202, 202, 429, 429]
    for limited in results[2:]:
        assert limited.json()["error"]["code"] == "rate_limited"
        assert int(limited.headers["retry-after"]) >= 1

    assert len(await rig.store.list_events(rig.instance_id)) == 2
    assert await rig.orch_store.list_runs(rig.instance_id) == []
    audits = await rig.store.list_audits(rig.instance_id)
    assert sum(1 for a in audits if a.outcome == "rate_limited") == 2
    assert sum(1 for a in audits if a.outcome == "accepted") == 2
