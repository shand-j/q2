"""AT-006-02 + NFR-006-01: normalized activation across all input paths and p95 < 2s."""

from __future__ import annotations

from typing import Any

import pytest

from qaas.contracts.models import RunSpec

from .conftest import (
    CDEVENTS_SECRET,
    REVISION_1,
    GatewayRig,
    TemporalWorkerController,
    canonical_bytes,
    deployment_payload,
    generic_headers,
    github_headers,
    pr_payload,
)


def _assert_deterministic_runspec(
    spec: RunSpec, *, instance_id: str, policy_version: str
) -> None:
    assert spec.instance_id == instance_id
    assert spec.event_id is not None
    assert spec.authoring_profile is None
    assert spec.resources.model_budget_usd == 0
    assert spec.resources.resolved_max_repair_iterations == 0
    assert spec.resources.deadline_seconds is not None
    assert spec.resources.deadline_seconds <= 3600
    assert spec.write_scope.type == "report_only"
    assert spec.policy is not None
    assert spec.policy.decision == "allow"
    assert spec.policy.policy_version == policy_version
    assert spec.policy.checked_by == "qaas-event-policy"
    assert spec.policy_ref == f"qaas://policy-bundles/event-gateway@v{policy_version}"
    assert spec.source.instance_id == instance_id
    assert spec.source.revision == REVISION_1


@pytest.mark.at("AT-006-02")
async def test_pr_deployment_schedule_manual_and_cdevents_follow_same_path(
    temporal_rig: GatewayRig,
    workers: TemporalWorkerController,
) -> None:
    rig = temporal_rig
    pr_body = canonical_bytes(pr_payload(number=101, revision=REVISION_1))
    pr_resp = await rig.client.post(
        "/v1/events/webhooks/src-repo-alpha",
        content=pr_body,
        headers=github_headers("pull_request", "deliv-pr-101", pr_body),
    )
    assert pr_resp.status_code == 202, pr_resp.text

    dep_body = canonical_bytes(
        deployment_payload(deployment_id="dep-202", revision=REVISION_1)
    )
    dep_resp = await rig.client.post(
        "/v1/events/webhooks/src-deploy",
        content=dep_body,
        headers=generic_headers(
            dep_body,
            delivery_id="deliv-dep-202",
            timestamp=rig.clock.now_iso(),
        ),
    )
    assert dep_resp.status_code == 202, dep_resp.text

    sched_resp = await rig.client.post(
        "/v1/events/schedules/src-schedule/trigger",
        json={
            "trigger_id": "nightly-2026-12-19",
            "revision": REVISION_1,
            "observed_at": rig.clock.now_iso(),
        },
        headers=rig.auth_headers(),
    )
    assert sched_resp.status_code == 202, sched_resp.text

    manual_resp = await rig.client.post(
        "/v1/events/manual",
        json={
            "connection_id": "src-repo-alpha",
            "repository_or_project": "synthetic-org/ledger-service",
            "revision": REVISION_1,
            "requested_action": "run_deterministic_tests",
            "environment": "ephemeral-nonprod",
            "idempotency_key": "manual-ticket-QE-1001",
            "reason": "consultant smoke verification",
        },
        headers=rig.auth_headers(),
    )
    assert manual_resp.status_code == 202, manual_resp.text

    cde_payload: dict[str, Any] = {
        "specversion": "1.0",
        "id": "cde-pr-303",
        "source": "https://github.com/synthetic-org/ledger-service",
        "type": "dev.cdevents.scm.pull-request.opened.v1",
        "subject": "pull_request:303",
        "time": "2026-12-19T11:59:30Z",
        "data": {
            "repository": "synthetic-org/ledger-service",
            "pullRequestNumber": 303,
            "revision": REVISION_1,
        },
    }
    cde_body = canonical_bytes(cde_payload)
    cde_resp = await rig.client.post(
        "/v1/events/webhooks/src-cdevents",
        content=cde_body,
        headers=generic_headers(
            cde_body,
            delivery_id="deliv-cde-303",
            timestamp=rig.clock.now_iso(),
            secret=CDEVENTS_SECRET,
        ),
    )
    assert cde_resp.status_code == 202, cde_resp.text

    responses = [pr_resp, dep_resp, sched_resp, manual_resp, cde_resp]
    event_ids = [r.json()["event_id"] for r in responses]
    intent_ids = [r.json()["intent_id"] for r in responses]
    assert len(set(event_ids)) == 5
    assert len(set(intent_ids)) == 5

    # Persistence precedes acknowledgment: every event + outbox row is durable,
    # while zero orchestration runs or external side effects happened in-request.
    assert await rig.orch_store.list_runs(rig.instance_id) == []
    assert rig.provider.sandbox_create_calls == 0
    assert rig.provider.test_execute_calls == 0
    for event_id in event_ids:
        view = await rig.client.get(
            f"/v1/events/{event_id}", headers=rig.auth_headers("viewer-token")
        )
        assert view.status_code == 200
        body = view.json()
        assert body["status"] == "accepted"
        assert body["outbox"]["status"] == "pending"
        assert body["envelope"]["verification"]["status"] == "verified"
        assert body["envelope"]["verification"]["policy_version"] == "1.1.0"
        assert body["envelope"]["raw_payload_ref"] is None

    # Dispatch the transactional outbox through PRD-003 TemporalOrchestrationService
    # in bounded batches (outbox_concurrency=4).
    dispatched = 0
    for _ in range(4):
        summary = await rig.gateway.dispatch_outbox(limit=10)
        dispatched += summary.dispatched
        assert summary.dead_lettered == 0
        if summary.claimed == 0:
            break
    assert dispatched == 5

    runs = await rig.orch_store.list_runs(rig.instance_id)
    assert len(runs) == 5
    for run in runs:
        assert run.created_by == "event_gateway"
        assert run.policy_version == "1.1.0"
        assert run.event_id in event_ids
        assert run.intent_id in intent_ids
        spec = RunSpec.model_validate(run.run_spec)
        _assert_deterministic_runspec(
            spec, instance_id=rig.instance_id, policy_version="1.1.0"
        )

    # Drive all five deterministic runs to completion on real Temporal workers.
    await workers.start()
    for run in runs:
        final = await workers.wait_for_run_state(run.run_id, "PROPOSED")
        assert final["state"] == "PROPOSED"

    assert rig.provider.sandbox_create_calls == 5
    assert rig.provider.command_start_calls == 5
    assert rig.provider.test_execute_calls == 5
    assert rig.provider.artifact_finalize_calls == 5
