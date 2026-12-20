"""Checkpointed polling fallback normalizing into the canonical EventEnvelope path."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any, Protocol

from pydantic import Field

from qaas.contracts.common import ContractModel, UtcTimestamp
from qaas.events.providers import EventSourceConnection
from qaas.events.store import EventsStore, PollCheckpoint
from qaas.events.telemetry import EventsTelemetry
from qaas.orchestration.models import Clock, SystemClock


class PolledRecord(ContractModel):
    """One provider record fetched by a polling connector."""

    record_id: str = Field(min_length=1, max_length=256)
    cursor: str = Field(min_length=1, max_length=1024)
    payload: dict[str, Any]
    occurred_at: UtcTimestamp | None = None


class PollPage(ContractModel):
    """One ordered page of provider records plus the next page cursor."""

    records: list[PolledRecord] = Field(default_factory=list)
    next_cursor: str | None = None
    high_watermark: str | None = None
    has_more: bool = False


class PollingSourceClient(Protocol):
    """Read-only provider client returning ordered, cursor-paginated records."""

    async def fetch_page(self, *, cursor: str | None, limit: int) -> PollPage:
        """Fetch records strictly after ``cursor`` in provider order."""
        ...


class PollIngestResult(ContractModel):
    """Minimal result returned by the gateway's shared polling ingest seam."""

    disposition: str
    event_id: str | None = None


PollIngestFn = Callable[
    [EventSourceConnection, PolledRecord], Awaitable[PollIngestResult]
]


class PollSummary(ContractModel):
    """Outcome of one checkpointed polling run."""

    connection_id: str
    fetched_pages: int = 0
    processed: int = 0
    accepted: int = 0
    duplicates: int = 0
    resumed_in_flight: bool = False
    checkpoint_version: int = 0
    cursor: str | None = None


class CheckpointedPoller:
    """Gap-free, duplicate-free polling loop with crash-safe in-flight checkpoints.

    Protocol:
    1. Persist the fetched page as ``in_flight`` (with its ``next_cursor``)
       *before* ingesting any record from it.
    2. Ingest each record through the exact webhook normalization/policy/dedupe/
       outbox path, advancing the in-flight offset after every durable accept.
    3. Only after all records in the page are durable, commit ``cursor =
       next_cursor`` and clear ``in_flight`` in one optimistic-version update.

    A crash at any point resumes the uncommitted ``in_flight`` suffix first;
    any record already persisted before the crash is suppressed by the store's
    delivery/content dedupe, so resumption has neither gaps nor duplicate runs.
    If ingress rejects a record as ``rate_limited`` (``on_exceed="reject"``),
    draining pauses before that record without advancing its offset or committing
    ``next_cursor``; the next poll resumes the suffix once capacity refills.
    """

    def __init__(
        self,
        store: EventsStore,
        ingest: PollIngestFn,
        *,
        telemetry: EventsTelemetry | None = None,
        clock: Clock | None = None,
    ) -> None:
        """Bind the poller to the event store and shared gateway ingest function."""
        self.store = store
        self.ingest = ingest
        self.telemetry = telemetry or EventsTelemetry.noop()
        self.clock = clock or SystemClock()

    async def poll_once(
        self,
        connection: EventSourceConnection,
        client: PollingSourceClient,
        *,
        page_size: int = 50,
        max_pages: int = 10,
    ) -> PollSummary:
        """Poll until caught up (or ``max_pages`` reached), resuming checkpoints."""
        checkpoint = await self.store.get_checkpoint(
            connection.instance_id, connection.connection_id
        )
        summary = PollSummary(connection_id=connection.connection_id)

        with self.telemetry.span(
            "qaas.events.poll",
            {
                "instance_id": connection.instance_id,
                "connection_id": connection.connection_id,
                "checkpoint_version": checkpoint.version,
            },
        ):
            if checkpoint.in_flight is not None:
                summary.resumed_in_flight = True
                checkpoint, _ = await self._drain_in_flight(
                    connection, checkpoint, summary
                )
                if checkpoint.in_flight is not None:
                    summary.checkpoint_version = checkpoint.version
                    summary.cursor = checkpoint.cursor
                    return summary

            while summary.fetched_pages < max_pages:
                page = await client.fetch_page(
                    cursor=checkpoint.cursor, limit=page_size
                )
                summary.fetched_pages += 1
                if not page.records:
                    if (
                        page.next_cursor is not None
                        and page.next_cursor != checkpoint.cursor
                    ):
                        checkpoint = await self.store.save_checkpoint(
                            checkpoint.model_copy(
                                update={
                                    "cursor": page.next_cursor,
                                    "high_watermark": (
                                        page.high_watermark or checkpoint.high_watermark
                                    ),
                                    "in_flight": None,
                                }
                            ),
                            expected_version=checkpoint.version,
                        )
                    break

                in_flight: dict[str, Any] = {
                    "records": [r.model_dump(mode="json") for r in page.records],
                    "next_cursor": page.next_cursor,
                    "high_watermark": page.high_watermark,
                    "offset": 0,
                }
                checkpoint = await self.store.save_checkpoint(
                    checkpoint.model_copy(update={"in_flight": in_flight}),
                    expected_version=checkpoint.version,
                )
                checkpoint, _ = await self._drain_in_flight(
                    connection, checkpoint, summary
                )
                if checkpoint.in_flight is not None or not page.has_more:
                    break

        summary.checkpoint_version = checkpoint.version
        summary.cursor = checkpoint.cursor
        return summary

    async def _drain_in_flight(
        self,
        connection: EventSourceConnection,
        checkpoint: PollCheckpoint,
        summary: PollSummary,
    ) -> tuple[PollCheckpoint, int]:
        in_flight = checkpoint.in_flight
        if in_flight is None:
            return checkpoint, 0
        raw_records = list(in_flight.get("records") or [])
        offset = int(in_flight.get("offset") or 0)
        drained = 0
        for index in range(offset, len(raw_records)):
            record = PolledRecord.model_validate(raw_records[index])
            result = await self.ingest(connection, record)
            if result.disposition == "rate_limited":
                return checkpoint, drained
            summary.processed += 1
            drained += 1
            if result.disposition in ("accepted", "dispatched"):
                summary.accepted += 1
            elif result.disposition == "duplicate":
                summary.duplicates += 1
            in_flight = {**in_flight, "offset": index + 1}
            checkpoint = await self.store.save_checkpoint(
                checkpoint.model_copy(update={"in_flight": in_flight}),
                expected_version=checkpoint.version,
            )
        checkpoint = await self.store.save_checkpoint(
            checkpoint.model_copy(
                update={
                    "cursor": in_flight.get("next_cursor"),
                    "high_watermark": (
                        in_flight.get("high_watermark") or checkpoint.high_watermark
                    ),
                    "in_flight": None,
                }
            ),
            expected_version=checkpoint.version,
        )
        return checkpoint, drained


__all__ = [
    "CheckpointedPoller",
    "PollIngestFn",
    "PollIngestResult",
    "PollPage",
    "PollSummary",
    "PolledRecord",
    "PollingSourceClient",
]
