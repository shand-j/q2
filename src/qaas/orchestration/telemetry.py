"""OpenTelemetry spans and metrics for orchestration (PRD-003 telemetry).

No-op safe when no OTLP endpoint is configured: spans and instruments bind to
OpenTelemetry's no-op implementations unless an SDK provider is explicitly
configured via :func:`configure_from_env` or dependency injection.
"""

from __future__ import annotations

import os
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

from opentelemetry import metrics, trace
from opentelemetry.metrics import Meter
from opentelemetry.trace import Span, SpanKind, Tracer

Attributes = Mapping[str, str | int | float | bool]


@dataclass
class RecordedTelemetry:
    """In-memory telemetry capture for deterministic offline assertions."""

    spans: list[tuple[str, dict[str, Any]]] = field(default_factory=list)
    counters: dict[str, list[tuple[float, dict[str, Any]]]] = field(
        default_factory=dict
    )
    histograms: dict[str, list[tuple[float, dict[str, Any]]]] = field(
        default_factory=dict
    )

    def counter_names(self) -> set[str]:
        """Return the set of counter instrument names recorded."""
        return set(self.counters)

    def total(self, name: str) -> float:
        """Return the summed value of all recordings for ``name``."""
        return sum(value for value, _ in self.counters.get(name, []))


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


class OrchestrationTelemetry:
    """Typed span and metric helpers for the durable orchestration plane."""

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
            meter = meter or metrics.NoOpMeter("qaas.orchestration")
        self._meter: Any = meter
        self._duplicate_submissions = meter.create_counter(
            "qaas.orchestration.duplicate_submissions",
            unit="{submission}",
            description="Duplicate intent submissions linked to an existing run",
        )
        self._unknown_outcomes = meter.create_counter(
            "qaas.orchestration.unknown_outcomes",
            unit="{effect}",
            description="External effects whose outcome is unknown pending reconcile",
        )
        self._retry_amplification = meter.create_counter(
            "qaas.orchestration.retry_amplification",
            unit="{retry}",
            description="Retries permitted by the Temporal retry taxonomy",
        )
        self._stuck_waits = meter.create_counter(
            "qaas.orchestration.stuck_waits",
            unit="{wait}",
            description="Approval or capacity waits recovered past their deadline",
        )
        self._reconciliation_lag = meter.create_histogram(
            "qaas.orchestration.reconciliation_lag",
            unit="s",
            description="Lag between unknown outcome and reconciliation resolution",
        )
        self._orphaned_resources = meter.create_counter(
            "qaas.orchestration.orphaned_resources",
            unit="{resource}",
            description="Orphaned sandboxes, shards, or credentials reclaimed by TTL",
        )
        self._budget_denials = meter.create_counter(
            "qaas.orchestration.budget_denials",
            unit="{decision}",
            description="External effects denied by a pre-effect budget check",
        )
        self._cancellations = meter.create_histogram(
            "qaas.orchestration.cancellation_propagation",
            unit="ms",
            description="Time from durable cancel persistence to shard scheduling stop",
        )

    @classmethod
    def noop(cls) -> OrchestrationTelemetry:
        """Return a telemetry helper bound to no-op span and metric backends."""
        return cls()

    @classmethod
    def recording(cls) -> OrchestrationTelemetry:
        """Return a telemetry helper capturing spans and metrics in memory."""
        return cls(sink=RecordedTelemetry())

    @contextmanager
    def span(
        self, name: str, attributes: Attributes | None = None
    ) -> Iterator[Span | Any]:
        """Open a span carrying run/intent/attempt/owner attributes."""
        with self._tracer.start_as_current_span(
            name, kind=SpanKind.INTERNAL, attributes=dict(attributes or {})
        ) as span:
            yield span

    def record_duplicate_submission(self, *, instance_id: str, run_id: str) -> None:
        """Record a duplicate intent submission linked to ``run_id``."""
        self._duplicate_submissions.add(
            1, {"instance_id": instance_id, "run_id": run_id}
        )

    def record_unknown_outcome(
        self, *, instance_id: str, run_id: str, owner: str, kind: str
    ) -> None:
        """Record an external effect whose outcome is unknown."""
        self._unknown_outcomes.add(
            1,
            {
                "instance_id": instance_id,
                "run_id": run_id,
                "side_effect_owner": owner,
                "effect_kind": kind,
            },
        )

    def record_retry(
        self,
        *,
        instance_id: str,
        run_id: str,
        attempt: int,
        error_class: str,
        retry_reason: str,
    ) -> None:
        """Record one permitted retry and its taxonomy reason."""
        self._retry_amplification.add(
            1,
            {
                "instance_id": instance_id,
                "run_id": run_id,
                "attempt": attempt,
                "error_class": error_class,
                "retry_reason": retry_reason,
            },
        )

    def record_stuck_wait(
        self, *, instance_id: str, run_id: str, wait_kind: str
    ) -> None:
        """Record a wait recovered after its deadline or worker restart."""
        self._stuck_waits.add(
            1,
            {"instance_id": instance_id, "run_id": run_id, "wait_kind": wait_kind},
        )

    def record_reconciliation_lag(
        self, *, instance_id: str, lag_seconds: float
    ) -> None:
        """Record the lag in seconds for a completed reconciliation."""
        self._reconciliation_lag.record(
            max(0.0, lag_seconds), {"instance_id": instance_id}
        )

    def record_orphans(
        self, *, instance_id: str, resource_kind: str, count: int
    ) -> None:
        """Record orphaned resources reclaimed by the TTL reconciler."""
        if count > 0:
            self._orphaned_resources.add(
                count, {"instance_id": instance_id, "resource_kind": resource_kind}
            )

    def record_budget_decision(
        self, *, instance_id: str, run_id: str, allowed: bool, reason: str
    ) -> None:
        """Record a pre-effect budget decision when denied."""
        if not allowed:
            self._budget_denials.add(
                1,
                {
                    "instance_id": instance_id,
                    "run_id": run_id,
                    "budget_decision": "deny",
                    "reason": reason,
                },
            )

    def record_cancellation_propagation(
        self, *, instance_id: str, run_id: str, propagation_ms: float
    ) -> None:
        """Record cancellation propagation latency against NFR-003-02."""
        self._cancellations.record(
            max(0.0, propagation_ms),
            {"instance_id": instance_id, "run_id": run_id},
        )


def configure_from_env(
    env: Mapping[str, str] | None = None,
) -> OrchestrationTelemetry:
    """Configure OTLP gRPC exporters only when an endpoint is explicitly set.

    Args:
        env: Environment mapping (defaults to ``os.environ``).

    Returns:
        An :class:`OrchestrationTelemetry` bound to the SDK when configured,
        otherwise a no-op safe instance.
    """
    source = os.environ if env is None else env
    endpoint = source.get("OTEL_EXPORTER_OTLP_ENDPOINT", "").strip()
    if not endpoint:
        return OrchestrationTelemetry.noop()

    from opentelemetry.exporter.otlp.proto.grpc.metric_exporter import (
        OTLPMetricExporter,
    )
    from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import (
        OTLPSpanExporter,
    )
    from opentelemetry.sdk.metrics import MeterProvider
    from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor

    resource = Resource.create(
        {
            "service.name": source.get("OTEL_SERVICE_NAME", "qaas-orchestration"),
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
    return OrchestrationTelemetry(
        tracer=tracer_provider.get_tracer("qaas.orchestration"),
        meter=meter_provider.get_meter("qaas.orchestration"),
    )


__all__ = [
    "Attributes",
    "OrchestrationTelemetry",
    "RecordedTelemetry",
    "configure_from_env",
]
