"""OpenTelemetry tracing and metrics for PRD-005 evidence operations."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from typing import Any

from opentelemetry import metrics, trace
from opentelemetry.trace import Span, SpanKind

TRACER_NAME = "qaas.evidence"
METER_NAME = "qaas.evidence"


def get_tracer() -> trace.Tracer:
    """Return the evidence subsystem tracer."""
    return trace.get_tracer(TRACER_NAME, schema_url=None)


def get_meter() -> metrics.Meter:
    """Return the evidence subsystem meter."""
    return metrics.get_meter(METER_NAME, schema_url=None)


class EvidenceMetrics:
    """Counter and histogram instruments required by PRD-005 telemetry."""

    def __init__(self, meter: metrics.Meter | None = None) -> None:
        """Initialize instruments on the provided or global meter."""
        m = meter or get_meter()
        self.artifacts_ingested = m.create_counter(
            "qaas.evidence.artifacts.ingested",
            unit="{artifact}",
            description="Artifacts finalized after safety and digest verification",
        )
        self.artifacts_rejected = m.create_counter(
            "qaas.evidence.artifacts.rejected",
            unit="{artifact}",
            description="Artifacts rejected or quarantined by hostile-content controls",
        )
        self.upload_retries = m.create_counter(
            "qaas.evidence.upload.retries",
            unit="{retry}",
            description="Resumed or retried artifact upload attempts",
        )
        self.completeness_decisions = m.create_counter(
            "qaas.evidence.completeness.decisions",
            unit="{decision}",
            description="Completeness decisions keyed by complete true/false",
        )
        self.retention_actions = m.create_counter(
            "qaas.evidence.retention.actions",
            unit="{action}",
            description="Retention outcomes including protected and deleted objects",
        )
        self.deletion_backlog = m.create_up_down_counter(
            "qaas.evidence.deletion.backlog",
            unit="{object}",
            description="Objects awaiting physical deletion retry",
        )
        self.broken_links = m.create_counter(
            "qaas.evidence.broken_links",
            unit="{link}",
            description="Missing or unreachable immutable artifact objects",
        )
        self.ingest_duration = m.create_histogram(
            "qaas.evidence.ingest.duration",
            unit="s",
            description="Wall-clock time spent finalizing and inspecting uploads",
        )
        self.restore_operations = m.create_counter(
            "qaas.evidence.restore.operations",
            unit="{restore}",
            description="Portable export restore attempts by outcome",
        )


DEFAULT_METRICS = EvidenceMetrics()


@contextmanager
def trace_operation(
    name: str,
    *,
    kind: SpanKind = SpanKind.INTERNAL,
    attributes: Mapping[str, Any] | None = None,
) -> Iterator[Span]:
    """Start a span carrying redacted PRD-005 lineage attributes."""
    clean = {
        key: value
        for key, value in (attributes or {}).items()
        if value is not None and isinstance(value, (str, int, float, bool))
    }
    with get_tracer().start_as_current_span(name, kind=kind, attributes=clean) as span:
        yield span


__all__ = [
    "DEFAULT_METRICS",
    "EvidenceMetrics",
    "get_meter",
    "get_tracer",
    "trace_operation",
]
