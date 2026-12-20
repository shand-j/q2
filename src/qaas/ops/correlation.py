"""Cross-signal identity correlation for PRD-012 (FR-012-01, INV-005).

Every trace span, metric sample, and structured log record carries a
:class:`CorrelationContext` linking the event, intent, workflow, run, attempt,
sandbox, shard, proposal, model route, artifact, and acceptance identities.
In M0-M2 the deterministic path declares an explicit ``disabled``/``none``
model route rather than omitting the field.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any, Literal

from pydantic import Field, field_validator, model_validator

from qaas.contracts.common import ContractModel, Identifier, JsonInt, UtcTimestamp
from qaas.contracts.models import RunSpec
from qaas.orchestration.models import deterministic_id

CORRELATION_SCHEMA_VERSION: Literal["1.0.0"] = "1.0.0"

REQUIRED_TERMINAL_RUN_FIELDS: tuple[str, ...] = (
    "instance_id",
    "event_id",
    "intent_id",
    "workflow_id",
    "run_id",
    "attempt",
    "model_route",
    "acceptance_id",
)

REQUIRED_MODEL_CALL_FIELDS: tuple[str, ...] = (
    "instance_id",
    "event_id",
    "intent_id",
    "workflow_id",
    "run_id",
    "attempt",
    "model_route",
)

OPTIONAL_STAGE_FIELDS: tuple[str, ...] = (
    "sandbox_id",
    "shard_id",
    "artifact_id",
    "evidence_id",
    "proposal_id",
)


class ModelRouteMode(StrEnum):
    """Declared inference route mode for a run or model call."""

    DISABLED = "disabled"
    NONE = "none"
    CLIENT = "client"
    CONSULTANCY = "consultancy"


class ModelRoute(ContractModel):
    """Explicit model route identity; ``disabled``/``none`` in M0-M2."""

    mode: ModelRouteMode = ModelRouteMode.DISABLED
    provider: str = Field(default="none", min_length=1, max_length=64)
    model: str = Field(default="none", min_length=1, max_length=128)
    route_id: str = Field(default="route-disabled", min_length=1, max_length=128)
    fallback_policy: Literal["fail_closed", "allow_declared"] = "fail_closed"

    @field_validator("provider", "model", "route_id")
    @classmethod
    def _check_route_text(cls, value: str) -> str:
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
            msg = "model route fields must not contain control characters"
            raise ValueError(msg)
        if not value.strip():
            msg = "model route fields must not be blank"
            raise ValueError(msg)
        return value

    @model_validator(mode="after")
    def _check_disabled_route(self) -> ModelRoute:
        if self.mode in (ModelRouteMode.DISABLED, ModelRouteMode.NONE):
            if self.provider != "none" or self.model != "none":
                msg = "disabled/none model route must use provider='none' model='none'"
                raise ValueError(msg)
        elif self.provider == "none" or self.model == "none":
            msg = "enabled model route requires explicit provider and model"
            raise ValueError(msg)
        return self

    @classmethod
    def disabled(cls) -> ModelRoute:
        """Return the canonical M0-M2 deterministic disabled route."""
        return cls()

    @property
    def is_disabled(self) -> bool:
        """Return True when no inference provider is invoked."""
        return self.mode in (ModelRouteMode.DISABLED, ModelRouteMode.NONE)

    def label(self) -> str:
        """Return a bounded low-cardinality metric label."""
        return f"{self.mode.value}:{self.provider}:{self.model}"


class CorrelationContext(ContractModel):
    """Immutable correlation identities propagated across traces/metrics/logs."""

    schema_version: Literal["1.0.0"] = CORRELATION_SCHEMA_VERSION
    instance_id: Identifier
    event_id: Identifier | None = None
    intent_id: Identifier | None = None
    workflow_id: str | None = Field(default=None, min_length=1, max_length=256)
    run_id: Identifier | None = None
    attempt: JsonInt | None = Field(default=None, ge=1)
    sandbox_id: str | None = Field(default=None, min_length=1, max_length=256)
    shard_id: str | None = Field(default=None, min_length=1, max_length=128)
    proposal_id: Identifier | None = None
    model_route: ModelRoute = Field(default_factory=ModelRoute.disabled)
    artifact_id: Identifier | None = None
    evidence_id: Identifier | None = None
    acceptance_id: str | None = Field(default=None, min_length=1, max_length=128)
    idempotency_key: str | None = Field(default=None, min_length=1, max_length=256)
    trace_id: str | None = Field(
        default=None, pattern=r"^[0-9a-f]{32}$", description="W3C trace ID"
    )

    @field_validator(
        "workflow_id",
        "sandbox_id",
        "shard_id",
        "acceptance_id",
        "idempotency_key",
    )
    @classmethod
    def _check_identifier_text(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
            msg = "correlation identifiers must not contain control characters"
            raise ValueError(msg)
        if not value.strip():
            msg = "correlation identifiers must not be blank"
            raise ValueError(msg)
        return value

    @classmethod
    def from_run_spec(
        cls,
        run_spec: RunSpec | dict[str, Any],
        *,
        workflow_id: str | None = None,
        attempt: int = 1,
        model_route: ModelRoute | None = None,
    ) -> CorrelationContext:
        """Build a correlation context from a canonical RunSpec."""
        spec = (
            run_spec
            if isinstance(run_spec, RunSpec)
            else RunSpec.model_validate(run_spec)
        )
        resolved_workflow = workflow_id or (
            f"qaas-run-{spec.instance_id}-{spec.run_id}"
        )
        return cls(
            instance_id=spec.instance_id,
            event_id=spec.event_id,
            intent_id=spec.intent_id,
            workflow_id=resolved_workflow,
            run_id=spec.run_id,
            attempt=attempt,
            model_route=model_route or ModelRoute.disabled(),
            idempotency_key=spec.idempotency_key,
        )

    def with_updates(self, **updates: Any) -> CorrelationContext:
        """Return a validated copy with stage identities attached."""
        return type(self).model_validate({**self.model_dump(mode="json"), **updates})

    def missing_fields(self, required: tuple[str, ...]) -> list[str]:
        """Return required identity fields that are absent or empty."""
        missing: list[str] = []
        for name in required:
            value = getattr(self, name)
            if value is None or (isinstance(value, str) and not value.strip()):
                missing.append(name)
        return missing

    def validate_for(
        self,
        subject_kind: Literal["terminal_run", "model_call"],
        *,
        require_event: bool = True,
        require_acceptance: bool = True,
    ) -> list[str]:
        """Return missing required identities for a terminal run or model call."""
        if subject_kind == "model_call":
            required = REQUIRED_MODEL_CALL_FIELDS
        else:
            required = REQUIRED_TERMINAL_RUN_FIELDS
        effective = tuple(
            name
            for name in required
            if (require_event or name != "event_id")
            and (require_acceptance or name != "acceptance_id")
        )
        return self.missing_fields(effective)

    def to_otel_attributes(self) -> dict[str, str | int]:
        """Project approved correlation identities into OTel attribute keys."""
        attrs: dict[str, str | int] = {
            "qaas.instance_id": self.instance_id,
            "qaas.model_route": self.model_route.label(),
        }
        for name in (
            "event_id",
            "intent_id",
            "workflow_id",
            "run_id",
            "sandbox_id",
            "shard_id",
            "proposal_id",
            "artifact_id",
            "evidence_id",
            "acceptance_id",
            "idempotency_key",
            "trace_id",
        ):
            value = getattr(self, name)
            if value is not None:
                attrs[f"qaas.{name}"] = value
        if self.attempt is not None:
            attrs["qaas.attempt"] = self.attempt
        return attrs


class TelemetryGapRecord(ContractModel):
    """Explicit record for missing identities or bounded outbox eviction."""

    gap_id: Identifier
    instance_id: Identifier
    subject_kind: Literal["terminal_run", "model_call", "telemetry_outbox"]
    subject_id: str = Field(min_length=1, max_length=256)
    run_id: Identifier | None = None
    attempt: JsonInt | None = Field(default=None, ge=1)
    missing_fields: list[str] = Field(min_length=1)
    reason: str = Field(min_length=1, max_length=1024)
    partial_attributes: dict[str, str | int] = Field(default_factory=dict)
    detected_at: UtcTimestamp

    @classmethod
    def create(
        cls,
        *,
        instance_id: str,
        subject_kind: Literal["terminal_run", "model_call", "telemetry_outbox"],
        subject_id: str,
        missing_fields: list[str],
        reason: str,
        context: CorrelationContext | None,
        detected_at: str,
    ) -> TelemetryGapRecord:
        """Construct a deterministic telemetry-gap record."""
        bounded_subject = subject_id[:256]
        gap_id = deterministic_id(
            "telemetry-gap",
            instance_id,
            subject_kind,
            bounded_subject,
            ",".join(sorted(missing_fields)),
        )
        return cls(
            gap_id=gap_id,
            instance_id=instance_id,
            subject_kind=subject_kind,
            subject_id=bounded_subject,
            run_id=context.run_id if context else None,
            attempt=context.attempt if context else None,
            missing_fields=sorted(set(missing_fields)),
            reason=reason[:1024],
            partial_attributes=context.to_otel_attributes() if context else {},
            detected_at=detected_at,
        )


class IdentityChain(ContractModel):
    """Queryable end-to-end identity chain for one run attempt."""

    instance_id: Identifier
    event_id: Identifier | None = None
    intent_id: Identifier | None = None
    workflow_id: str | None = None
    run_id: Identifier
    attempt: JsonInt = Field(ge=1)
    model_routes: list[ModelRoute] = Field(default_factory=list)
    sandbox_ids: list[str] = Field(default_factory=list)
    shard_ids: list[str] = Field(default_factory=list)
    artifact_ids: list[Identifier] = Field(default_factory=list)
    evidence_id: Identifier | None = None
    proposal_ids: list[Identifier] = Field(default_factory=list)
    acceptance_id: str | None = None
    terminal_state: str | None = None
    telemetry_gap_ids: list[Identifier] = Field(default_factory=list)


__all__ = [
    "CORRELATION_SCHEMA_VERSION",
    "OPTIONAL_STAGE_FIELDS",
    "REQUIRED_MODEL_CALL_FIELDS",
    "REQUIRED_TERMINAL_RUN_FIELDS",
    "CorrelationContext",
    "IdentityChain",
    "ModelRoute",
    "ModelRouteMode",
    "TelemetryGapRecord",
]
