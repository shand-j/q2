"""AT-006-06: checkpointed polling fallback with interruption and dedupe resume."""

from __future__ import annotations

import pytest

from qaas.events.polling import (
    CheckpointedPoller,
    PolledRecord,
    PollIngestResult,
    PollPage,
)
from qaas.events.providers import EventSourceConnection

from .conftest import REVISION_1, GatewayRig, TemporalWorkerController, ci_payload


class SyntheticCiPollingClient:
    """Deterministic at-least-once polling source with cursor pagination."""

    def __init__(self, records: list[PolledRecord]) -> None:
        self.records = records
        self.fetch_cursors: list[str | None] = []

    async def fetch_page(self, *, cursor: str | None, limit: int) -> PollPage:
        self.fetch_cursors.append(cursor)
        start = 0
        if cursor is not None:
            for index, record in enumerate(self.records):
                if record.cursor == cursor:
                    start = index + 1
                    break
        window = self.records[start : start + limit]
        end = start + len(window)
        return PollPage(
            records=window,
            next_cursor=window[-1].cursor if window else cursor,
            high_watermark=window[-1].record_id if window else None,
            has_more=end < len(self.records),
        )


def _make_records(count: int) -> list[PolledRecord]:
    records: list[PolledRecord] = []
    for index in range(1, count + 1):
        records.append(
            PolledRecord(
                record_id=f"ci-run-{index}",
                cursor=f"cursor-{index}",
                occurred_at=f"2026-12-19T11:59:{index:02d}Z",
                payload=ci_payload(
                    revision=f"{index:040x}",
                    pipeline="polled-unit",
                    status="failure" if index % 2 else "success",
                    observed_at=f"2026-12-19T11:59:{index:02d}Z",
                ),
            )
        )
    return records


@pytest.mark.at("AT-006-06")
async def test_interrupted_polling_resumes_without_gaps_or_duplicate_effects(
    rig: GatewayRig,
    workers: TemporalWorkerController,
) -> None:
    connection: EventSourceConnection = rig.connections["src-polled"]
    # 8 unique records; record 3 is redelivered by the provider after record 6.
    base_records = _make_records(8)
    feed = [*base_records[:6], base_records[2], *base_records[6:]]
    client = SyntheticCiPollingClient(feed)

    call_count = 0

    async def crashing_ingest(
        conn: EventSourceConnection, record: PolledRecord
    ) -> PollIngestResult:
        nonlocal call_count
        call_count += 1
        if call_count == 3:
            msg = "simulated polling worker crash before page commit"
            raise RuntimeError(msg)
        return await rig.gateway.ingest_polled_record(conn, record)

    interrupted_poller = CheckpointedPoller(rig.store, crashing_ingest)
    with pytest.raises(RuntimeError, match="simulated polling worker crash"):
        await interrupted_poller.poll_once(connection, client, page_size=4)

    checkpoint = await rig.store.get_checkpoint(
        rig.instance_id, connection.connection_id
    )
    assert checkpoint.cursor is None
    assert checkpoint.in_flight is not None
    assert checkpoint.in_flight["offset"] == 2
    assert len(checkpoint.in_flight["records"]) == 4
    assert len(await rig.store.list_events(rig.instance_id)) == 2
    assert client.fetch_cursors == [None]

    # Resume on a fresh poller instance sharing the same durable store.
    resumed_poller = CheckpointedPoller(rig.store, rig.gateway.ingest_polled_record)
    summary = await resumed_poller.poll_once(connection, client, page_size=4)
    assert summary.resumed_in_flight is True
    # First provider fetch after resume starts strictly after page 1 (cursor-4),
    # proving the in-flight suffix was drained from the checkpoint before fetching.
    assert client.fetch_cursors[1] == "cursor-4"
    assert summary.duplicates >= 1

    events = await rig.store.list_events(rig.instance_id, limit=100)
    assert len(events) == 8
    event_ids = {e.envelope.event_id for e in events}
    assert len(event_ids) == 8
    delivery_ids = {e.envelope.provider_delivery_id for e in events}
    assert delivery_ids == {
        f"poll:{connection.connection_id}:ci-run-{i}" for i in range(1, 9)
    }

    for view in events:
        envelope = view.envelope
        assert envelope.schema_version == "1.1.0"
        assert envelope.instance_id == rig.instance_id
        assert envelope.source.connection_id == connection.connection_id
        assert envelope.verification.status == "verified"
        assert envelope.dedupe_key.startswith("dedupe:sha256:")
        assert view.outbox is not None

    final_checkpoint = await rig.store.get_checkpoint(
        rig.instance_id, connection.connection_id
    )
    assert final_checkpoint.in_flight is None
    assert final_checkpoint.cursor == "cursor-8"

    # Dispatch all 8 polled events and verify exactly 8 factory runs execute.
    dispatched = 0
    for _ in range(4):
        batch = await rig.gateway.dispatch_outbox(limit=4)
        dispatched += batch.dispatched
        if batch.claimed == 0:
            break
    assert dispatched == 8
    await workers.start()
    for view in events:
        assert view.outbox is not None
        await workers.wait_for_run_state(view.outbox.run_id, "PROPOSED")

    assert rig.provider.sandbox_create_calls == 8
    assert rig.provider.test_execute_calls == 8
    assert len(await rig.orch_store.list_runs(rig.instance_id)) == 8

    # Polling again after catching up performs no work and creates no duplicates.
    idle = await resumed_poller.poll_once(connection, client, page_size=4)
    assert idle.processed == 0
    assert idle.accepted == 0
    assert len(await rig.store.list_events(rig.instance_id, limit=100)) == 8
    assert rig.provider.test_execute_calls == 8


@pytest.mark.at("AT-006-06")
async def test_polling_envelope_matches_webhook_policy_path(rig: GatewayRig) -> None:
    connection = rig.connections["src-polled"]
    record = PolledRecord(
        record_id="ci-run-parity-1",
        cursor="cursor-parity-1",
        payload=ci_payload(revision=REVISION_1, status="success"),
    )
    result = await rig.gateway.ingest_polled_record(connection, record)
    assert result.disposition == "accepted"
    view = await rig.store.get_event(rig.instance_id, str(result.event_id))
    assert view is not None
    assert view.envelope.normalized_intent.requested_action == "run_deterministic_tests"
    assert view.envelope.normalized_intent.type == "deterministic_test"
    assert view.outbox is not None
    run_spec = view.outbox.start_request.payload["run_spec"]
    assert run_spec["policy"]["decision"] == "allow"
    assert run_spec["resources"]["model_budget_usd"] == 0
    assert run_spec["authoring_profile"] is None
