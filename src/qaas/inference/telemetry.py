"""Usage telemetry for inference calls: lineage without raw prompt content."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from qaas.inference.models import FinishClass, RouteKind


@dataclass
class InferenceCallRecord:
    """Lineage record for one inference call."""

    record_id: str
    instance_id: str
    task_id: str
    run_id: str
    task_type: str
    route_kind: RouteKind
    requested_model: str
    resolved_model: str
    resolved_provider: str
    resolved_endpoint: str
    profile_version: str
    context_bundle_digest: str | None
    data_class: str
    input_tokens: int
    output_tokens: int
    cost_usd: float
    latency_seconds: float
    finish_class: FinishClass
    retry_count: int
    error_code: str | None = None
    created_at: str = field(
        default_factory=lambda: datetime.now(UTC).isoformat().replace("+00:00", "Z")
    )

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary without prompt content."""
        return {
            "record_id": self.record_id,
            "instance_id": self.instance_id,
            "task_id": self.task_id,
            "run_id": self.run_id,
            "task_type": self.task_type,
            "route_kind": self.route_kind.value,
            "requested_model": self.requested_model,
            "resolved_model": self.resolved_model,
            "resolved_provider": self.resolved_provider,
            "resolved_endpoint": self.resolved_endpoint,
            "profile_version": self.profile_version,
            "context_bundle_digest": self.context_bundle_digest,
            "data_class": self.data_class,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "cost_usd": self.cost_usd,
            "latency_seconds": self.latency_seconds,
            "finish_class": self.finish_class.value,
            "retry_count": self.retry_count,
            "error_code": self.error_code,
            "created_at": self.created_at,
        }


class TelemetrySink:
    """Abstract telemetry sink."""

    async def emit(self, record: InferenceCallRecord) -> None:
        """Emit a call record to the sink."""
        raise NotImplementedError


class InMemoryTelemetrySink(TelemetrySink):
    """In-memory telemetry sink for tests."""

    def __init__(self) -> None:
        self.records: list[InferenceCallRecord] = []

    async def emit(self, record: InferenceCallRecord) -> None:
        """Store a call record in memory."""
        self.records.append(record)


def _new_record_id() -> str:
    return f"icr-{uuid.uuid4()}"
