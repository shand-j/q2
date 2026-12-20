"""OpenTelemetry spans and metrics for PRD-007 (no-op safe by default)."""

from __future__ import annotations

import os
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from typing import Any

from opentelemetry import metrics, trace
from opentelemetry.metrics import Meter
from opentelemetry.trace import Span, SpanKind, Tracer

from qaas.events.telemetry import _RecordingMeter, _RecordingTracer
from qaas.orchestration.telemetry import RecordedTelemetry

Attributes = Mapping[str, str | int | float | bool]


class KnowledgeTelemetry:
    """Typed span and metric helpers for ingestion, stewardship, and retrieval."""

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
            meter = meter or metrics.NoOpMeter("qaas.knowledge")
        self._meter: Any = meter
        self._ingestion_lag = meter.create_histogram(
            "qaas.knowledge.ingestion_lag",
            unit="s",
            description="Seconds between source observation and durable commit",
        )
        self._checkpoint_age = meter.create_histogram(
            "qaas.knowledge.checkpoint_age",
            unit="s",
            description="Seconds since the connector last committed a checkpoint",
        )
        self._duplicate_suppressions = meter.create_counter(
            "qaas.knowledge.duplicate_suppressions",
            unit="{record}",
            description="Unchanged source records suppressed without a new version",
        )
        self._rejected_payloads = meter.create_counter(
            "qaas.knowledge.rejected_payloads",
            unit="{record}",
            description="Source payloads rejected or stripped by minimization policy",
        )
        self._candidate_aging = meter.create_histogram(
            "qaas.knowledge.candidate_aging",
            unit="s",
            description="Age of unverified candidate records at evaluation time",
        )
        self._stale_selections = meter.create_counter(
            "qaas.knowledge.stale_selections",
            unit="{record}",
            description="Stale or expired records excluded from current context",
        )
        self._context_size = meter.create_histogram(
            "qaas.knowledge.context_size",
            unit="{token}",
            description="Estimated tokens assembled into a ContextBundle",
        )
        self._authorization_denials = meter.create_counter(
            "qaas.knowledge.authorization_denials",
            unit="{request}",
            description="Fail-closed 403 denials of privileged knowledge mutations",
        )

    @classmethod
    def noop(cls) -> KnowledgeTelemetry:
        """Return a telemetry helper bound to no-op span and metric backends."""
        return cls()

    @classmethod
    def recording(cls) -> KnowledgeTelemetry:
        """Return a telemetry helper capturing spans and metrics in memory."""
        return cls(sink=RecordedTelemetry())

    @contextmanager
    def span(
        self, name: str, attributes: Attributes | None = None
    ) -> Iterator[Span | Any]:
        """Open a span carrying only instance IDs, identifiers, and digests."""
        clean = {
            key: value
            for key, value in (attributes or {}).items()
            if isinstance(value, (str, int, float, bool))
        }
        with self._tracer.start_as_current_span(
            name, kind=SpanKind.INTERNAL, attributes=clean
        ) as span:
            yield span

    def record_ingestion_lag(
        self, *, connector_id: str, connector_version: str, seconds: float
    ) -> None:
        """Record source-to-commit lag in seconds."""
        self._ingestion_lag.record(
            max(0.0, seconds),
            {"connector_id": connector_id, "connector_version": connector_version},
        )

    def record_checkpoint(
        self,
        *,
        connector_id: str,
        connector_version: str,
        checkpoint_version: int,
        age_seconds: float,
    ) -> None:
        """Record checkpoint commit and age."""
        attrs: dict[str, str | int] = {
            "connector_id": connector_id,
            "connector_version": connector_version,
            "checkpoint_version": checkpoint_version,
        }
        self._checkpoint_age.record(max(0.0, age_seconds), attrs)

    def record_duplicate_suppression(
        self, *, connector_id: str, source_version: str
    ) -> None:
        """Record an unchanged source record suppressed by content dedupe."""
        self._duplicate_suppressions.add(
            1, {"connector_id": connector_id, "source_version": source_version}
        )

    def record_rejected_record(
        self, *, connector_id: str, rejection_id: str, reason_code: str
    ) -> None:
        """Record a rejected or minimized source payload."""
        self._rejected_payloads.add(
            1,
            {
                "connector_id": connector_id,
                "rejected_record_id": rejection_id,
                "reason_code": reason_code,
            },
        )

    def record_candidate_aging(
        self, *, knowledge_id: str, knowledge_version: int, age_seconds: float
    ) -> None:
        """Record unverified candidate age in seconds."""
        self._candidate_aging.record(
            max(0.0, age_seconds),
            {"knowledge_id": knowledge_id, "knowledge_version": knowledge_version},
        )

    def record_stale_selection(self, *, knowledge_id: str, reason: str) -> None:
        """Record exclusion of a stale, expired, or superseded record."""
        self._stale_selections.add(1, {"knowledge_id": knowledge_id, "reason": reason})

    def record_context_size(
        self,
        *,
        context_id: str,
        context_bundle_sha256: str,
        ranking_policy: str,
        tokens: int,
    ) -> None:
        """Record assembled ContextBundle token size."""
        self._context_size.record(
            max(0, tokens),
            {
                "context_id": context_id,
                "context_bundle_sha256": context_bundle_sha256,
                "ranking_policy": ranking_policy,
            },
        )

    def record_authorization_denial(self, *, actor_role: str, action: str) -> None:
        """Record a fail-closed stewardship authorization denial."""
        self._authorization_denials.add(1, {"actor_role": actor_role, "action": action})


def configure_from_env(
    env: Mapping[str, str] | None = None,
) -> KnowledgeTelemetry:
    """Configure OTLP gRPC exporters only when an endpoint is explicitly set."""
    source = os.environ if env is None else env
    endpoint = source.get("OTEL_EXPORTER_OTLP_ENDPOINT", "").strip()
    if not endpoint:
        return KnowledgeTelemetry.noop()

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
            "service.name": source.get("OTEL_SERVICE_NAME", "qaas-knowledge"),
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
    return KnowledgeTelemetry(
        tracer=tracer_provider.get_tracer("qaas.knowledge"),
        meter=meter_provider.get_meter("qaas.knowledge"),
    )


__all__ = [
    "Attributes",
    "KnowledgeTelemetry",
    "configure_from_env",
]
