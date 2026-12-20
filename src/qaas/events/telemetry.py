"""OpenTelemetry spans and metrics for PRD-006 (no-op safe by default)."""

from __future__ import annotations

import os
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from typing import Any

from opentelemetry import metrics, trace
from opentelemetry.metrics import Meter
from opentelemetry.trace import Span, SpanKind, Tracer

from qaas.orchestration.telemetry import RecordedTelemetry

Attributes = Mapping[str, str | int | float | bool]


class _RecordingCounter:
    def __init__(self, sink: RecordedTelemetry, name: str) -> None:
        self._sink = sink
        self._name = name

    def add(self, amount: float, attributes: Attributes | None = None) -> None:
        self._sink.counters.setdefault(self._name, []).append(
            (amount, dict(attributes or {}))
        )


class _RecordingHistogram:
    def __init__(self, sink: RecordedTelemetry, name: str) -> None:
        self._sink = sink
        self._name = name

    def record(self, amount: float, attributes: Attributes | None = None) -> None:
        self._sink.histograms.setdefault(self._name, []).append(
            (amount, dict(attributes or {}))
        )


class _RecordingMeter:
    def __init__(self, sink: RecordedTelemetry) -> None:
        self._sink = sink

    def create_counter(
        self, name: str, *, unit: str = "", description: str = ""
    ) -> _RecordingCounter:
        return _RecordingCounter(self._sink, name)

    def create_histogram(
        self, name: str, *, unit: str = "", description: str = ""
    ) -> _RecordingHistogram:
        return _RecordingHistogram(self._sink, name)


class _RecordingSpan:
    def __init__(
        self, sink: RecordedTelemetry, name: str, attrs: dict[str, Any]
    ) -> None:
        self._sink = sink
        self._name = name
        self._attrs = attrs

    def __enter__(self) -> _RecordingSpan:
        return self

    def __exit__(self, *_exc: object) -> None:
        self._sink.spans.append((self._name, dict(self._attrs)))

    def set_attribute(self, key: str, value: Any) -> None:
        self._attrs[key] = value


class _RecordingTracer:
    def __init__(self, sink: RecordedTelemetry) -> None:
        self._sink = sink

    def start_as_current_span(
        self,
        name: str,
        *,
        kind: SpanKind = SpanKind.INTERNAL,
        attributes: Attributes | None = None,
    ) -> _RecordingSpan:
        return _RecordingSpan(self._sink, name, dict(attributes or {}))


class EventsTelemetry:
    """Typed span and metric helpers for the webhook gateway and outbox."""

    def __init__(
        self,
        *,
        tracer: Tracer | None = None,
        meter: Meter | Any | None = None,
        sink: RecordedTelemetry | None = None,
    ) -> None:
        """Initialize with explicit providers, an in-memory sink, or no-op."""
        self.sink = sink
        if sink is not None:
            self._tracer: Any = _RecordingTracer(sink)
            meter = _RecordingMeter(sink)
        else:
            self._tracer = tracer or trace.NoOpTracer()
            meter = meter or metrics.NoOpMeter("qaas.events")
        self._meter: Any = meter
        self._acceptance_latency = meter.create_histogram(
            "qaas.events.acceptance_latency",
            unit="s",
            description="Time to verify, normalize, persist event/outbox, and ack",
        )
        self._verification_failures = meter.create_counter(
            "qaas.events.verification_failures",
            unit="{delivery}",
            description="Deliveries rejected by signature, token, timestamp, or schema",
        )
        self._duplicate_suppressions = meter.create_counter(
            "qaas.events.duplicate_suppressions",
            unit="{delivery}",
            description=(
                "Duplicate deliveries suppressed by delivery ID or content hash"
            ),
        )
        self._event_grouping = meter.create_counter(
            "qaas.events.grouped",
            unit="{event}",
            description="Events grouped under an existing storm group",
        )
        self._rate_limited = meter.create_counter(
            "qaas.events.rate_limited",
            unit="{delivery}",
            description="Deliveries throttled by per-source rate limits",
        )
        self._dead_letters = meter.create_counter(
            "qaas.events.dead_letters",
            unit="{event}",
            description="Events routed to redacted dead-letter records",
        )
        self._replays = meter.create_counter(
            "qaas.events.replays",
            unit="{replay}",
            description="Authenticated consultant replay attempts by outcome",
        )
        self._source_quarantine = meter.create_counter(
            "qaas.events.source_quarantine",
            unit="{source}",
            description="Source kill-switch disable or quarantine transitions",
        )
        self._outbox_attempts = meter.create_counter(
            "qaas.events.outbox_attempts",
            unit="{attempt}",
            description="Outbox dispatch attempts to the orchestration SPI",
        )
        self._stale_suppressions = meter.create_counter(
            "qaas.events.stale_suppressions",
            unit="{event}",
            description="Out-of-order stale revisions suppressed by policy",
        )

    @classmethod
    def noop(cls) -> EventsTelemetry:
        """Return a telemetry helper bound to no-op span and metric backends."""
        return cls()

    @classmethod
    def recording(cls) -> EventsTelemetry:
        """Return a telemetry helper capturing spans and metrics in memory."""
        return cls(sink=RecordedTelemetry())

    @contextmanager
    def span(
        self, name: str, attributes: Attributes | None = None
    ) -> Iterator[Span | Any]:
        """Open a span carrying only redacted identifiers and digests."""
        clean = {
            key: value
            for key, value in (attributes or {}).items()
            if isinstance(value, (str, int, float, bool))
        }
        with self._tracer.start_as_current_span(
            name, kind=SpanKind.INTERNAL, attributes=clean
        ) as span:
            yield span

    def record_acceptance_latency(
        self, *, instance_id: str, connection_id: str, outcome: str, seconds: float
    ) -> None:
        """Record webhook acknowledgment latency in seconds."""
        self._acceptance_latency.record(
            max(0.0, seconds),
            {
                "instance_id": instance_id,
                "connection_id": connection_id,
                "outcome": outcome,
            },
        )

    def record_verification_failure(self, *, connection_id: str, reason: str) -> None:
        """Record a verification or validation rejection."""
        self._verification_failures.add(
            1, {"connection_id": connection_id, "reason": reason}
        )

    def record_duplicate(self, *, instance_id: str, event_id: str, basis: str) -> None:
        """Record a suppressed duplicate delivery."""
        self._duplicate_suppressions.add(
            1, {"instance_id": instance_id, "event_id": event_id, "basis": basis}
        )

    def record_grouped(self, *, instance_id: str, group_id: str) -> None:
        """Record an event grouped into a storm group."""
        self._event_grouping.add(1, {"instance_id": instance_id, "group_id": group_id})

    def record_rate_limited(self, *, instance_id: str, connection_id: str) -> None:
        """Record a rate-limited delivery."""
        self._rate_limited.add(
            1, {"instance_id": instance_id, "connection_id": connection_id}
        )

    def record_dead_letter(
        self, *, instance_id: str, event_id: str, reason_code: str
    ) -> None:
        """Record a dead-lettered event."""
        self._dead_letters.add(
            1,
            {
                "instance_id": instance_id,
                "event_id": event_id,
                "reason_code": reason_code,
            },
        )

    def record_replay(self, *, instance_id: str, event_id: str, outcome: str) -> None:
        """Record a consultant replay outcome."""
        self._replays.add(
            1, {"instance_id": instance_id, "event_id": event_id, "outcome": outcome}
        )

    def record_source_quarantine(self, *, instance_id: str, connection_id: str) -> None:
        """Record a source kill-switch or quarantine action."""
        self._source_quarantine.add(
            1, {"instance_id": instance_id, "connection_id": connection_id}
        )

    def record_outbox_attempt(
        self, *, instance_id: str, outbox_id: str, attempt: int, outcome: str
    ) -> None:
        """Record one outbox dispatch attempt."""
        self._outbox_attempts.add(
            1,
            {
                "instance_id": instance_id,
                "outbox_id": outbox_id,
                "attempt": attempt,
                "outcome": outcome,
            },
        )

    def record_stale(self, *, instance_id: str, event_id: str) -> None:
        """Record a suppressed stale revision."""
        self._stale_suppressions.add(
            1, {"instance_id": instance_id, "event_id": event_id}
        )


def configure_from_env(
    env: Mapping[str, str] | None = None,
) -> EventsTelemetry:
    """Configure OTLP gRPC exporters only when an endpoint is explicitly set."""
    source = os.environ if env is None else env
    endpoint = source.get("OTEL_EXPORTER_OTLP_ENDPOINT", "").strip()
    if not endpoint:
        return EventsTelemetry.noop()

    from opentelemetry.exporter.otlp.proto.grpc.metric_exporter import (
        OTLPMetricExporter,
    )
    from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
    from opentelemetry.sdk.metrics import MeterProvider
    from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor

    resource = Resource.create(
        {
            "service.name": source.get("OTEL_SERVICE_NAME", "qaas-events"),
            "deployment.environment": source.get("QAAS_ENVIRONMENT", "validation"),
        }
    )
    insecure = not endpoint.lower().startswith("https://")
    tracer_provider = TracerProvider(resource=resource)
    tracer_provider.add_span_processor(
        BatchSpanProcessor(OTLPSpanExporter(endpoint=endpoint, insecure=insecure))
    )
    reader = PeriodicExportingMetricReader(
        OTLPMetricExporter(endpoint=endpoint, insecure=insecure)
    )
    meter_provider = MeterProvider(resource=resource, metric_readers=[reader])
    return EventsTelemetry(
        tracer=tracer_provider.get_tracer("qaas.events"),
        meter=meter_provider.get_meter("qaas.events"),
    )


__all__ = [
    "Attributes",
    "EventsTelemetry",
    "configure_from_env",
]
