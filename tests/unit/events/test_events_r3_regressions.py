"""R3 red regression tests for PR #55 R1 peer and QA review findings."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest
from sqlalchemy import text
from starlette.requests import Request

from qaas.contracts.adapter_spi import OperationResult, StartRequest
from qaas.events.config import RateLimitPolicy, StormPolicy
from qaas.events.outbox import OutboxDispatcher
from qaas.events.polling import CheckpointedPoller, PolledRecord, PollPage
from qaas.events.service import EventGatewayService
from qaas.events.store import EventsStore

from .conftest import (
    GITHUB_SECRET,
    REVISION_1,
    REVISION_2,
    GatewayRig,
    TemporalWorkerController,
    canonical_bytes,
    ci_payload,
    github_headers,
    pr_payload,
)


class _FailOnceAfterStart:
    def __init__(self, inner: Any) -> None:
        self.inner = inner
        self.calls = 0

    async def start(self, request: StartRequest, **kwargs: Any) -> OperationResult:
        self.calls += 1
        result = await self.inner.start(request, **kwargs)
        if self.calls == 1:
            return result.model_copy(update={"state": "unknown"})
        return result

    async def reconcile(self, request: Any) -> OperationResult:
        return await self.inner.reconcile(request)

    async def status(self, request: Any) -> OperationResult:
        return await self.inner.status(request)


class _FlakyOrchestrator:
    def __init__(self, inner: Any, fail_times: int, message: str = "transient") -> None:
        self.inner = inner
        self.fail_times = fail_times
        self.message = message
        self.calls = 0

    async def start(self, request: StartRequest, **kwargs: Any) -> OperationResult:
        self.calls += 1
        if self.calls <= self.fail_times:
            raise RuntimeError(self.message)
        return await self.inner.start(request, **kwargs)

    async def reconcile(self, request: Any) -> OperationResult:
        return await self.inner.reconcile(request)

    async def status(self, request: Any) -> OperationResult:
        return await self.inner.status(request)


@pytest.mark.at("AT-006-03")
@pytest.mark.at("AT-006-05")
async def test_replay_pending_outbox_after_policy_change_keeps_immutable_digest(
    rig: GatewayRig,
    workers: TemporalWorkerController,
) -> None:
    body = canonical_bytes(pr_payload(number=310, revision=REVISION_1))
    resp = await rig.client.post(
        "/v1/events/webhooks/src-repo-alpha",
        content=body,
        headers=github_headers("pull_request", "r3-replay-pending", body),
    )
    assert resp.status_code == 202
    event_id = resp.json()["event_id"]
    run_id = resp.json()["run_id"]

    flaky = _FlakyOrchestrator(rig.orchestrator, fail_times=1)
    first = await OutboxDispatcher(rig.store, flaky).dispatch_pending(limit=1)
    assert first.retried == 1

    rig.clock.advance(5.0)
    rig.gateway.update_policy(
        rig.policy_bundle.model_copy(update={"policy_version": "1.2.0"})
    )
    replay = await rig.gateway.replay_event(
        rig_caller(), event_id, reason="replay while retry pending"
    )
    assert replay.run_id == run_id

    rig.clock.advance(5.0)
    second = await rig.gateway.dispatch_outbox(limit=1)
    assert second.dispatched == 1
    dls = await rig.store.list_dead_letters(rig.instance_id)
    assert not any(d.reason_code == "idempotency_conflict" for d in dls)

    await workers.start()
    await workers.wait_for_run_state(run_id, "PROPOSED")
    runs = await rig.orch_store.list_runs(rig.instance_id)
    assert len(runs) == 1 and runs[0].run_id == run_id
    assert rig.provider.sandbox_create_calls == 1
    assert rig.provider.test_execute_calls == 1


def rig_caller() -> Any:
    from qaas.orchestration.api import CallerContext

    return CallerContext(
        subject="consultant.synthetic@example.invalid",
        instance_id="11111111-1111-4111-8111-111111111111",
        roles=["consultant_launcher", "human_reviewer"],
    )


@pytest.mark.at("AT-006-01")
@pytest.mark.at("AT-006-05")
async def test_secret_hygiene_schema_errors_audit_outbox_and_dlq(
    rig: GatewayRig,
) -> None:
    db_password = "QaDbPassw0rd99"
    db_url = f"postgresql://qaas:{db_password}@postgres.internal:5432/qaas_app"
    leaky_action = f"{db_url} {GITHUB_SECRET} " + "x" * 80
    raw = canonical_bytes(pr_payload(number=300, action=leaky_action))
    resp = await rig.client.post(
        "/v1/events/webhooks/src-repo-alpha",
        content=raw,
        headers=github_headers("pull_request", "r3-leak-schema", raw),
    )
    assert resp.status_code == 422
    assert db_password not in resp.text
    assert GITHUB_SECRET not in resp.text
    assert db_url not in resp.text

    ok_raw = canonical_bytes(pr_payload(number=301, revision=REVISION_1))
    ok = await rig.client.post(
        "/v1/events/webhooks/src-repo-alpha",
        content=ok_raw,
        headers=github_headers("pull_request", "r3-leak-outbox", ok_raw),
    )
    assert ok.status_code == 202
    leaking = _FlakyOrchestrator(
        rig.orchestrator,
        fail_times=99,
        message=f"connect failed for {db_url} with webhook secret {GITHUB_SECRET}",
    )
    dispatcher = OutboxDispatcher(rig.store, leaking, max_concurrent=1)
    for _ in range(5):
        rig.clock.advance(120.0)
        summary = await dispatcher.dispatch_pending(limit=1)
    assert summary.dead_lettered == 1

    dls = await rig.store.list_dead_letters(rig.instance_id)
    view = await rig.store.get_event(rig.instance_id, ok.json()["event_id"])
    audits = await rig.store.list_audits(rig.instance_id)
    from qaas.events.models import EventOutboxRow

    async with rig.session_factory() as session:
        ob_row = await session.get(
            EventOutboxRow, (rig.instance_id, view.outbox.outbox_id)
        )
        raw_error = ob_row.last_error_message or ""

    for secret in (db_password, GITHUB_SECRET, db_url):
        assert secret not in resp.text
        assert secret not in json.dumps([d.model_dump(mode="json") for d in dls])
        assert secret not in json.dumps([a.model_dump(mode="json") for a in audits])
        assert secret not in raw_error
        assert secret not in json.dumps(view.outbox.model_dump(mode="json"))


@pytest.mark.at("AT-006-01")
@pytest.mark.at("AT-006-02")
async def test_manual_requested_action_enforces_allowlist(rig: GatewayRig) -> None:
    rig.gateway.update_policy(
        rig.policy_bundle.model_copy(update={"storm": StormPolicy(enabled=False)})
    )
    allowed = await rig.client.post(
        "/v1/events/manual",
        json={
            "connection_id": "src-repo-alpha",
            "repository_or_project": "synthetic-org/ledger-service",
            "revision": REVISION_1,
            "requested_action": "run_deterministic_tests",
            "idempotency_key": "r3-manual-allowed",
        },
        headers=rig.auth_headers(),
    )
    assert allowed.status_code == 202
    assert allowed.json()["outbox_id"] is not None

    for idx, action in enumerate(
        ("deploy_production", "run_agent_authoring", "arbitrary_admin_action")
    ):
        resp = await rig.client.post(
            "/v1/events/manual",
            json={
                "connection_id": "src-repo-alpha",
                "repository_or_project": "synthetic-org/ledger-service",
                "revision": REVISION_1,
                "requested_action": action,
                "idempotency_key": f"r3-manual-denied-{idx}",
            },
            headers=rig.auth_headers(),
        )
        assert resp.status_code in (403, 422), (action, resp.text)
        assert resp.json().get("outbox_id") is None
    assert len(await rig.orch_store.list_runs(rig.instance_id)) == 0
    assert len(await rig.store.list_events(rig.instance_id)) == 1
    audits = await rig.store.list_audits(rig.instance_id)
    assert any(a.outcome == "rejected" for a in audits)


@pytest.mark.at("AT-006-01")
@pytest.mark.at("AT-006-03")
async def test_clock_skew_and_malformed_embedded_timestamp_status(
    rig: GatewayRig,
) -> None:
    skewed = canonical_bytes(
        pr_payload(number=603, revision=REVISION_1, updated_at="2026-12-19T12:00:02Z")
    )
    async with rig.client.__class__(
        transport=rig.client._transport,
        base_url="http://qaas-events.test",
    ) as client:
        ok = await client.post(
            "/v1/events/webhooks/src-repo-alpha",
            content=skewed,
            headers=github_headers("pull_request", "r3-skew-2s", skewed),
        )
    assert ok.status_code == 202, ok.text
    assert ok.json()["disposition"] == "accepted"
    assert ok.json()["envelope"]["observed_at"] <= ok.json()["envelope"]["received_at"]

    bad_ts = canonical_bytes(pr_payload(number=401, updated_at="not-a-timestamp"))
    bad = await rig.client.post(
        "/v1/events/webhooks/src-repo-alpha",
        content=bad_ts,
        headers=github_headers("pull_request", "r3-bad-embedded-ts", bad_ts),
    )
    assert bad.status_code == 422, bad.text
    assert bad.json()["error"]["code"] == "event_payload_invalid"

    far_future = canonical_bytes(
        pr_payload(number=604, revision=REVISION_1, updated_at="2026-12-19T13:00:00Z")
    )
    future = await rig.client.post(
        "/v1/events/webhooks/src-repo-alpha",
        content=far_future,
        headers=github_headers("pull_request", "r3-far-future", far_future),
    )
    assert future.status_code in (401, 422), future.text
    assert future.status_code != 500


@pytest.mark.at("AT-006-03")
async def test_empty_updated_at_cannot_regress_pr_revision_watermark(
    rig: GatewayRig,
) -> None:
    t2 = "2026-12-19T11:58:00Z"
    rev_a = "a" * 40
    rev_b = "b" * 40
    reg2 = canonical_bytes(
        pr_payload(action="synchronize", number=212, revision=rev_b, updated_at=t2)
    )
    rr2 = await rig.client.post(
        "/v1/events/webhooks/src-repo-alpha",
        content=reg2,
        headers=github_headers("pull_request", "r3-reg-2", reg2),
    )
    assert rr2.json()["disposition"] == "accepted"

    rig.clock.advance(60.0)
    old_empty = canonical_bytes(
        pr_payload(action="synchronize", number=212, revision=rev_a, updated_at="")
    )
    rold = await rig.client.post(
        "/v1/events/webhooks/src-repo-alpha",
        content=old_empty,
        headers=github_headers("pull_request", "r3-reg-1-empty", old_empty),
    )
    assert rold.status_code == 202
    assert rold.json()["disposition"] == "stale", rold.json()
    assert rold.json()["outbox_id"] is None

    reg2_again = canonical_bytes(
        pr_payload(
            action="synchronize",
            number=212,
            revision=rev_b,
            updated_at=t2,
            title="rev2-redelivered",
        )
    )
    rr2b = await rig.client.post(
        "/v1/events/webhooks/src-repo-alpha",
        content=reg2_again,
        headers=github_headers("pull_request", "r3-reg-2-again", reg2_again),
    )
    assert rr2b.json()["disposition"] != "stale"


@pytest.mark.at("AT-006-01")
@pytest.mark.at("AT-006-02")
async def test_github_check_run_realistic_payload(rig: GatewayRig) -> None:
    payload = {
        "action": "completed",
        "repository": {"full_name": "synthetic-org/ledger-service"},
        "check_run": {
            "id": 9901,
            "name": "unit-tests",
            "status": "completed",
            "conclusion": "success",
            "head_sha": REVISION_1,
            "updated_at": "2026-12-19T11:59:00Z",
        },
    }
    body = canonical_bytes(payload)
    resp = await rig.client.post(
        "/v1/events/webhooks/src-repo-alpha",
        content=body,
        headers=github_headers("check_run", "r3-check-run-1", body),
    )
    assert resp.status_code == 202, resp.text
    assert resp.json()["disposition"] == "accepted"


@pytest.mark.at("AT-006-04")
async def test_storm_max_runs_gt_one_same_tick_and_max_grouped_events(
    rig: GatewayRig,
) -> None:
    rig.gateway.update_policy(
        rig.policy_bundle.model_copy(
            update={
                "rate_limit": RateLimitPolicy(
                    burst_capacity=100,
                    refill_per_second=100.0,
                    max_events_per_window=100,
                    instance_max_events_per_window=100,
                ),
                "storm": StormPolicy(
                    enabled=True,
                    group_by=("repository",),
                    window_seconds=300.0,
                    max_runs_per_group=2,
                    max_grouped_events=3,
                ),
            }
        )
    )
    codes: list[int] = []
    disps: list[str] = []
    for idx in range(7):
        body = canonical_bytes(
            pr_payload(action="opened", number=500 + idx, revision=f"{idx + 1:040x}")
        )
        resp = await rig.client.post(
            "/v1/events/webhooks/src-repo-alpha",
            content=body,
            headers=github_headers("pull_request", f"r3-storm-{idx}", body),
        )
        codes.append(resp.status_code)
        if resp.status_code == 202:
            disps.append(resp.json()["disposition"])
    assert codes == [202] * 7, codes
    assert disps.count("accepted") == 2, disps
    assert disps.count("grouped") == 3, disps
    assert disps.count("queued") == 2, disps

    summary = await rig.gateway.dispatch_outbox(limit=20)
    assert summary.dispatched == 2
    async with rig.session_factory() as session:
        rows = (
            await session.execute(
                text("SELECT event_count FROM events.events_storm_groups")
            )
        ).all()
    assert len(rows) == 1
    assert rows[0][0] == 5


@pytest.mark.at("AT-006-03")
@pytest.mark.at("AT-006-04")
async def test_same_intent_mutation_dedupes_without_inflating_storm_count(
    rig: GatewayRig,
) -> None:
    payload = pr_payload(
        number=604, revision=REVISION_1, updated_at="2026-12-19T11:50:00Z"
    )
    b1 = canonical_bytes(payload)
    r1 = await rig.client.post(
        "/v1/events/webhooks/src-repo-alpha",
        content=b1,
        headers=github_headers("pull_request", "r3-mut-1", b1),
    )
    assert r1.json()["disposition"] == "accepted"
    mutated = pr_payload(
        number=604,
        revision=REVISION_1,
        updated_at="2026-12-19T11:51:00Z",
        title="edited",
    )
    b2 = canonical_bytes(mutated)
    r2 = await rig.client.post(
        "/v1/events/webhooks/src-repo-alpha",
        content=b2,
        headers=github_headers("pull_request", "r3-mut-2", b2),
    )
    assert r2.json()["disposition"] == "duplicate", r2.json()
    assert r2.json()["run_id"] == r1.json()["run_id"]
    async with rig.session_factory() as session:
        count = (
            await session.execute(
                text("SELECT event_count FROM events.events_storm_groups")
            )
        ).scalar_one()
    assert count == 1


class _TwoRecordClient:
    def __init__(self, records: list[PolledRecord]) -> None:
        self.records = records

    async def fetch_page(self, *, cursor: str | None, limit: int) -> PollPage:
        start = 0
        if cursor is not None:
            for index, rec in enumerate(self.records):
                if rec.cursor == cursor:
                    start = index + 1
                    break
        window = self.records[start : start + limit]
        return PollPage(
            records=window,
            next_cursor=window[-1].cursor if window else cursor,
            high_watermark=window[-1].record_id if window else None,
            has_more=False,
        )


@pytest.mark.at("AT-006-06")
@pytest.mark.parametrize("mode", ["reject", "queue", "group"])
async def test_polling_rate_limit_modes_have_no_gaps(
    rig: GatewayRig, mode: str
) -> None:
    rig.gateway.update_policy(
        rig.policy_bundle.model_copy(
            update={
                "storm": StormPolicy(enabled=False),
                "rate_limit": RateLimitPolicy(
                    burst_capacity=1,
                    refill_per_second=1.0,
                    window_seconds=60,
                    max_events_per_window=100,
                    instance_max_events_per_window=100,
                    on_exceed=mode,  # type: ignore[arg-type]
                ),
            }
        )
    )
    conn = rig.connections["src-polled"]
    records = [
        PolledRecord(
            record_id=f"poll-rl-{i}",
            cursor=f"poll-rl-cursor-{i}",
            payload=ci_payload(revision=f"{i:040x}", status="success"),
        )
        for i in (1, 2)
    ]
    poller = CheckpointedPoller(rig.store, rig.gateway.ingest_polled_record)
    summary = await poller.poll_once(conn, _TwoRecordClient(records))
    events = await rig.store.list_events(rig.instance_id)
    cp = await rig.store.get_checkpoint(rig.instance_id, conn.connection_id)
    if mode == "reject":
        assert len(events) == 1
        assert cp.cursor is None
        assert cp.in_flight is not None and cp.in_flight["offset"] == 1
        rig.clock.advance(2.0)
        resumed = await poller.poll_once(conn, _TwoRecordClient(records))
        assert resumed.resumed_in_flight is True
        events = await rig.store.list_events(rig.instance_id)
        cp = await rig.store.get_checkpoint(rig.instance_id, conn.connection_id)
    assert len(events) == 2, summary
    assert cp.cursor == "poll-rl-cursor-2"


@pytest.mark.at("AT-006-05")
async def test_replay_exhausted_outbox_resets_attempts_and_rereplay_status(
    rig: GatewayRig,
) -> None:
    rig.gateway.update_policy(
        rig.policy_bundle.model_copy(update={"max_outbox_attempts": 2})
    )
    body = canonical_bytes(pr_payload(number=600, revision=REVISION_1))
    resp = await rig.client.post(
        "/v1/events/webhooks/src-repo-alpha",
        content=body,
        headers=github_headers("pull_request", "r3-replay-budget", body),
    )
    assert resp.status_code == 202
    event_id = resp.json()["event_id"]

    failing = _FlakyOrchestrator(rig.orchestrator, fail_times=2)
    rig.gateway.dispatcher.orchestrator = failing
    for _ in range(2):
        rig.clock.advance(120.0)
        await rig.gateway.dispatch_outbox(limit=5)
    view = await rig.store.get_event(rig.instance_id, event_id)
    assert view is not None and view.outbox is not None
    assert view.outbox.status == "dead_lettered"
    assert view.outbox.attempts == 2

    recovering = _FlakyOrchestrator(rig.orchestrator, fail_times=1)
    rig.gateway.dispatcher.orchestrator = recovering
    replay = await rig.gateway.replay_event(
        rig_caller(), event_id, reason="provider recovered"
    )
    assert replay.status == "pending"
    rig.clock.advance(5.0)
    await rig.gateway.dispatch_outbox(limit=5)
    view_after = await rig.store.get_event(rig.instance_id, event_id)
    assert view_after is not None and view_after.outbox is not None
    assert view_after.outbox.status == "pending"
    assert view_after.outbox.attempts == 1

    rig.clock.advance(120.0)
    await rig.gateway.dispatch_outbox(limit=5)
    view_done = await rig.store.get_event(rig.instance_id, event_id)
    assert view_done is not None and view_done.status.value == "dispatched"

    rig.clock.advance(5.0)
    again = await rig.gateway.replay_event(rig_caller(), event_id, reason="re-replay")
    assert again.status == "dispatched"
    final = await rig.store.get_event(rig.instance_id, event_id)
    assert final is not None and final.status.value == "dispatched"


@pytest.mark.at("AT-006-03")
@pytest.mark.at("AT-006-05")
async def test_concurrent_multistore_ingress_dispatch_replay_audit_serialized(
    rig: GatewayRig,
) -> None:
    store2 = EventsStore(
        rig.session_factory, policy_engine=rig.gateway.policy_engine, clock=rig.clock
    )
    gw2 = EventGatewayService(
        instance_config=rig.instance_config,
        orchestrator=rig.orchestrator,
        store=store2,
        policy_bundle=rig.policy_bundle,
        connections=rig.connections,
        secret_resolver=rig.gateway.secret_resolver,
        clock=rig.clock,
    )
    bodies = [
        canonical_bytes(pr_payload(number=700 + i, revision=f"{i + 100:040x}"))
        for i in range(6)
    ]

    async def _send(svc: EventGatewayService, idx: int, body: bytes) -> Any:
        headers = [
            (k.lower().encode(), v.encode())
            for k, v in github_headers("pull_request", f"r3-audit-{idx}", body).items()
        ]
        received = False

        async def receive() -> dict[str, Any]:
            nonlocal received
            if received:
                return {"type": "http.disconnect"}
            received = True
            return {"type": "http.request", "body": body, "more_body": False}

        scope = {
            "type": "http",
            "method": "POST",
            "path": "/v1/events/webhooks/src-repo-alpha",
            "headers": headers,
        }
        return await svc.handle_webhook("src-repo-alpha", Request(scope, receive))

    await asyncio.gather(
        *(
            _send(rig.gateway if i % 2 == 0 else gw2, i, bodies[i])
            for i in range(len(bodies))
        )
    )
    await asyncio.gather(
        rig.gateway.dispatch_outbox(limit=3),
        gw2.dispatch_outbox(limit=3),
    )
    eid = (await rig.store.list_events(rig.instance_id))[0].envelope.event_id
    await asyncio.gather(
        rig.gateway.replay_event(rig_caller(), eid, reason="concurrent audit check"),
        gw2.replay_event(rig_caller(), eid, reason="concurrent audit check 2"),
    )

    audits = await rig.store.list_audits(rig.instance_id)
    sequences = [a.sequence for a in audits]
    assert sequences == list(range(1, len(audits) + 1))
    previous: str | None = None
    from qaas.events.store import compute_event_audit_digest

    for entry in audits:
        assert entry.previous_digest == previous
        previous = entry.record_digest
        assert (
            compute_event_audit_digest(
                audit_id=entry.audit_id,
                instance_id=entry.instance_id,
                sequence=entry.sequence,
                actor=entry.actor,
                connection_id=entry.connection_id,
                action=entry.action,
                target_id=entry.target_id,
                outcome=entry.outcome,
                reason_code=entry.reason_code,
                reason=entry.reason,
                request_digest=entry.request_digest,
                previous_digest=entry.previous_digest,
                occurred_at=entry.occurred_at,
            )
            == entry.record_digest
        )


@pytest.mark.at("AT-006-01")
@pytest.mark.at("AT-006-04")
async def test_rate_limit_429_records_rate_limit_metric(rig: GatewayRig) -> None:
    rig.gateway.update_policy(
        rig.policy_bundle.model_copy(
            update={
                "rate_limit": RateLimitPolicy(
                    burst_capacity=1,
                    refill_per_second=0.0,
                    window_seconds=60,
                    max_events_per_window=1,
                    instance_max_events_per_window=100,
                    on_exceed="reject",
                )
            }
        )
    )
    first = canonical_bytes(pr_payload(number=801, revision=REVISION_1))
    second = canonical_bytes(pr_payload(number=802, revision=REVISION_2))
    r1 = await rig.client.post(
        "/v1/events/webhooks/src-repo-alpha",
        content=first,
        headers=github_headers("pull_request", "r3-rl-1", first),
    )
    r2 = await rig.client.post(
        "/v1/events/webhooks/src-repo-alpha",
        content=second,
        headers=github_headers("pull_request", "r3-rl-2", second),
    )
    assert r1.status_code == 202
    assert r2.status_code == 429
    assert rig.telemetry.sink is not None
    assert rig.telemetry.sink.total("qaas.events.rate_limited") == 1
    assert rig.telemetry.sink.total("qaas.events.verification_failures") == 0
