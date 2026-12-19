"""AT-006-03 + NFR-006-02: dedupe, revision ordering, and restart reconciliation."""

from __future__ import annotations

import asyncio
import json
import uuid
from typing import Any

import pytest

from qaas.contracts.adapter_spi import (
    OperationResult,
    ReconcileRequest,
    StartRequest,
    StatusRequest,
)
from qaas.orchestration.models import RunExecutionOptions

from .conftest import (
    REVISION_1,
    REVISION_2,
    REVISION_3,
    GatewayRig,
    TemporalWorkerController,
    canonical_bytes,
    github_headers,
    pr_payload,
)


@pytest.mark.at("AT-006-03")
async def test_duplicates_content_hash_and_stale_revisions_across_worker_restart(
    temporal_rig: GatewayRig,
    workers: TemporalWorkerController,
) -> None:
    rig = temporal_rig
    t0 = "2026-12-19T11:50:00Z"
    t1 = "2026-12-19T11:55:00Z"
    t2 = "2026-12-19T11:58:00Z"

    rev1_payload = pr_payload(
        action="opened", number=77, revision=REVISION_1, updated_at=t0
    )
    rev1_body = canonical_bytes(rev1_payload)

    # 1. Same provider delivery sent concurrently three times.
    async def _send_rev1() -> Any:
        return await rig.client.post(
            "/v1/events/webhooks/src-repo-alpha",
            content=rev1_body,
            headers=github_headers("pull_request", "deliv-001", rev1_body),
        )

    first, second, third = await asyncio.gather(
        _send_rev1(), _send_rev1(), _send_rev1()
    )
    for resp in (first, second, third):
        assert resp.status_code == 202, resp.text
    dispositions = sorted(r.json()["disposition"] for r in (first, second, third))
    assert dispositions == ["accepted", "duplicate", "duplicate"]
    event_ids = {r.json()["event_id"] for r in (first, second, third)}
    outbox_ids = {r.json()["outbox_id"] for r in (first, second, third)}
    intent_ids = {r.json()["intent_id"] for r in (first, second, third)}
    assert len(event_ids) == 1
    assert len(outbox_ids) == 1
    assert len(intent_ids) == 1
    primary_event_id = first.json()["event_id"]
    primary_run_id = first.json()["run_id"]

    # 2. Same semantic payload with reordered keys/whitespace and a new delivery ID.
    reordered_body = json.dumps(rev1_payload, indent=4, sort_keys=False).encode("utf-8")
    assert reordered_body != rev1_body
    same_content = await rig.client.post(
        "/v1/events/webhooks/src-repo-alpha",
        content=reordered_body,
        headers=github_headers("pull_request", "deliv-002", reordered_body),
    )
    assert same_content.status_code == 202
    assert same_content.json()["disposition"] == "duplicate"
    assert same_content.json()["dedupe_basis"] == "payload_subject_hash"
    assert same_content.json()["event_id"] == primary_event_id
    assert same_content.json()["outbox_id"] == first.json()["outbox_id"]

    # 3. Newer PR revision arrives first at t2.
    rev2_body = canonical_bytes(
        pr_payload(action="synchronize", number=77, revision=REVISION_2, updated_at=t2)
    )
    rev2 = await rig.client.post(
        "/v1/events/webhooks/src-repo-alpha",
        content=rev2_body,
        headers=github_headers("pull_request", "deliv-003", rev2_body),
    )
    assert rev2.status_code == 202
    assert rev2.json()["disposition"] == "accepted"
    assert rev2.json()["intent_id"] != first.json()["intent_id"]

    # 4. Delayed older revision arrives at t1 (< t2) under a fresh delivery ID.
    stale_body = canonical_bytes(
        pr_payload(action="synchronize", number=77, revision=REVISION_1, updated_at=t1)
    )
    stale = await rig.client.post(
        "/v1/events/webhooks/src-repo-alpha",
        content=stale_body,
        headers=github_headers("pull_request", "deliv-004", stale_body),
    )
    assert stale.status_code == 202
    assert stale.json()["disposition"] == "stale"
    assert stale.json()["reason_code"] == "stale_revision"
    assert stale.json()["outbox_id"] is None

    # 5. Independent PR and a push event without a provider delivery ID (fallback).
    other_pr_body = canonical_bytes(
        pr_payload(number=78, revision=REVISION_3, updated_at=t2)
    )
    other_pr = await rig.client.post(
        "/v1/events/webhooks/src-repo-alpha",
        content=other_pr_body,
        headers=github_headers("pull_request", "deliv-005", other_pr_body),
    )
    assert other_pr.status_code == 202

    push_payload = {
        "repository": {"full_name": "synthetic-org/ledger-service"},
        "ref": "refs/heads/main",
        "after": REVISION_3,
        "head_commit": {"timestamp": t2},
    }
    push_body = canonical_bytes(push_payload)
    push1 = await rig.client.post(
        "/v1/events/webhooks/src-repo-alpha",
        content=push_body,
        headers=github_headers("push", None, push_body),
    )
    push2 = await rig.client.post(
        "/v1/events/webhooks/src-repo-alpha",
        content=push_body,
        headers=github_headers("push", None, push_body),
    )
    assert push1.status_code == 202 and push1.json()["disposition"] == "accepted"
    assert push2.status_code == 202 and push2.json()["disposition"] == "duplicate"
    assert push2.json()["event_id"] == push1.json()["event_id"]

    # Exactly five durable envelopes exist (3 accepted PRs, 1 push, 1 stale); duplicates
    # suppressed 4 deliveries without inserting extra envelope or outbox rows.
    events = await rig.store.list_events(rig.instance_id)
    assert len(events) == 5
    pending_outbox = [
        e for e in events if e.outbox is not None and e.outbox.status == "pending"
    ]
    assert len(pending_outbox) == 4

    # Pause runs in durable approval wait so we can restart workers mid-flight.
    rig.orchestrator.profile_options["deterministic-unit"] = RunExecutionOptions(
        require_approval=True
    )
    summary = await rig.gateway.dispatch_outbox(limit=10)
    assert summary.dispatched == 4
    assert summary.dead_lettered == 0

    runs = await rig.orch_store.list_runs(rig.instance_id)
    assert len(runs) == 4
    run_ids = {r.run_id for r in runs}
    assert primary_run_id in run_ids

    await workers.start()
    await asyncio.gather(
        *(workers.wait_for_run_state(r, "WAITING_APPROVAL") for r in run_ids)
    )

    # Hard worker restart while workflows are durably suspended.
    await workers.restart()

    # Duplicate submissions after restart reconcile to the exact same run IDs.
    after_restart = await rig.client.post(
        "/v1/events/webhooks/src-repo-alpha",
        content=rev1_body,
        headers=github_headers("pull_request", "deliv-001", rev1_body),
    )
    assert after_restart.status_code == 202
    assert after_restart.json()["disposition"] == "duplicate"
    assert after_restart.json()["run_id"] == primary_run_id
    second_dispatch = await rig.gateway.dispatch_outbox(limit=10)
    assert second_dispatch.claimed == 0
    assert len(await rig.orch_store.list_runs(rig.instance_id)) == 4

    for run_id in sorted(run_ids):
        await rig.orchestrator.approve(
            run_id=run_id,
            approver="consultant.synthetic@example.invalid",
            approved=True,
            reason="reviewed deterministic event activation",
        )
        final = await workers.wait_for_run_state(run_id, "PROPOSED")
        assert final["state"] == "PROPOSED"

    # NFR-006-02: zero duplicate external side effects across duplicates + restart.
    assert rig.provider.sandbox_create_calls == 4
    assert rig.provider.command_start_calls == 4
    assert rig.provider.test_execute_calls == 4
    assert rig.provider.artifact_finalize_calls == 4
    assert rig.provider.notify_calls == 4

    submissions = await rig.orch_store.list_submissions(rig.instance_id, primary_run_id)
    assert len(submissions) == 1
    assert submissions[0].run_id == primary_run_id
    assert submissions[0].is_duplicate is False
    for run_id in run_ids:
        run_subs = await rig.orch_store.list_submissions(rig.instance_id, run_id)
        assert len(run_subs) == 1

    audits = await rig.store.list_audits(rig.instance_id)
    assert sum(1 for a in audits if a.reason_code == "duplicate_suppressed") == 5
    assert sum(1 for a in audits if a.reason_code == "stale_revision") == 1


class _LosingFirstResponseAdapter:
    """Delegates to the real orchestrator, then simulates a lost first response."""

    def __init__(self, inner: Any) -> None:
        self.inner = inner
        self.start_calls = 0
        self.reconcile_calls = 0

    async def start(
        self,
        request: StartRequest,
        *,
        submitted_by: str = "consultant_launcher",
        causation_id: str | None = None,
    ) -> OperationResult:
        self.start_calls += 1
        result = await self.inner.start(
            request, submitted_by=submitted_by, causation_id=causation_id
        )
        if self.start_calls == 1:
            return result.model_copy(
                update={
                    "state": "unknown",
                    "error": {
                        "error_class": "unknown",
                        "code": "provider_timeout",
                        "message": "simulated lost response after workflow start",
                        "retryable": False,
                        "outcome_unknown": True,
                    },
                }
            )
        return result

    async def reconcile(self, request: ReconcileRequest) -> OperationResult:
        self.reconcile_calls += 1
        return await self.inner.reconcile(request)

    async def status(self, request: StatusRequest) -> OperationResult:
        return await self.inner.status(request)


@pytest.mark.at("AT-006-03")
async def test_outbox_retry_reconciles_unknown_outcome_to_existing_identities(
    rig: GatewayRig,
) -> None:
    body = canonical_bytes(pr_payload(number=88, revision=REVISION_1))
    resp = await rig.client.post(
        "/v1/events/webhooks/src-repo-alpha",
        content=body,
        headers=github_headers("pull_request", f"deliv-{uuid.uuid4()}", body),
    )
    assert resp.status_code == 202
    run_id = resp.json()["run_id"]

    proxy = _LosingFirstResponseAdapter(rig.orchestrator)
    rig.gateway.dispatcher.orchestrator = proxy

    summary = await rig.gateway.dispatch_outbox(limit=5)
    assert summary.dispatched == 1
    assert summary.dead_lettered == 0
    assert proxy.start_calls == 2
    assert proxy.reconcile_calls == 1

    runs = await rig.orch_store.list_runs(rig.instance_id)
    assert len(runs) == 1
    assert runs[0].run_id == run_id
    submissions = await rig.orch_store.list_submissions(rig.instance_id, run_id)
    assert len(submissions) == 2
    assert sorted(s.is_duplicate for s in submissions) == [False, True]

    view = await rig.store.get_event(rig.instance_id, resp.json()["event_id"])
    assert view is not None and view.outbox is not None
    assert view.outbox.status == "dispatched"
    assert view.outbox.run_id == run_id
    assert await rig.store.list_dead_letters(rig.instance_id) == []
