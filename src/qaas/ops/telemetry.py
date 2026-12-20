"""PRD-012 telemetry pipeline, scrubbing, outage buffering, and evidence access.

Telemetry is instance-local and replaceable. Every signal is sanitized against
an approved-metadata allowlist, stripped of secrets/source/PII/prompts, and
journaled to the instance-local ``ops_telemetry_outbox`` before export. When
the telemetry backend is unavailable, export pauses without blocking runs or
evidence finalization, and original evidence remains independently addressable
through :class:`IndependentEvidenceReader` (FR-012-02, AT-012-01).
"""

from __future__ import annotations

import asyncio
import hashlib
import math
import re
from collections.abc import Awaitable, Iterable, Mapping
from typing import Any, Literal, Protocol, TypeVar
from urllib.parse import urlsplit

from pydantic import Field

from qaas.contracts.common import ContractModel, RunState
from qaas.contracts.models import EvidenceBundle
from qaas.contracts.redaction import REDACTED
from qaas.events.redaction import DEFAULT_REDACTOR, GatewayRedactor
from qaas.evidence.errors import ArtifactTooLargeError, EvidenceNotFoundError
from qaas.evidence.specs import StoredArtifact
from qaas.evidence.storage import ArtifactBlobStore
from qaas.evidence.store import EvidenceStore
from qaas.orchestration.db import OrchestrationStore, assert_instance_owned
from qaas.orchestration.models import Clock, RunRecord, SystemClock, parse_iso

from .correlation import CorrelationContext, IdentityChain, TelemetryGapRecord
from .errors import TelemetryPolicyError, TelemetryUnavailableError
from .records import (
    ModelCallRecord,
    TelemetryEnvelope,
    TelemetrySignalKind,
    new_ops_id,
)
from .store import OpsProjectionSource, OpsStore

MAX_ATTRIBUTE_VALUE_LENGTH = 256
MAX_OUTBOX_PENDING = 2048
DEFAULT_BACKEND_TIMEOUT_SECONDS = 2.0
DEFAULT_HEALTH_TIMEOUT_SECONDS = 0.5

_T = TypeVar("_T")

TERMINAL_RUN_STATES: frozenset[RunState] = frozenset(
    {
        RunState.PROPOSED,
        RunState.REJECTED,
        RunState.FAILED,
        RunState.CANCELLED,
        RunState.QUARANTINED,
    }
)

CORRELATION_KEYS = frozenset(
    {
        "qaas.instance_id",
        "qaas.event_id",
        "qaas.intent_id",
        "qaas.workflow_id",
        "qaas.run_id",
        "qaas.attempt",
        "qaas.sandbox_id",
        "qaas.shard_id",
        "qaas.proposal_id",
        "qaas.model_route",
        "qaas.artifact_id",
        "qaas.evidence_id",
        "qaas.acceptance_id",
        "qaas.idempotency_key",
        "qaas.trace_id",
    }
)

_APPROVED_METADATA_KEYS = frozenset(
    {
        "qaas.run_state",
        "qaas.from_state",
        "qaas.to_state",
        "qaas.guard",
        "qaas.error_class",
        "qaas.reason_code",
        "qaas.classification",
        "qaas.ordinal",
        "qaas.shard_count",
        "qaas.duration_ms",
        "qaas.queue_delay_ms",
        "qaas.tokens_prompt",
        "qaas.tokens_completion",
        "qaas.cost_usd",
        "qaas.size_bytes",
        "qaas.digest",
        "qaas.image_digest",
        "qaas.policy_version",
        "qaas.capacity_class",
        "qaas.source_id",
        "qaas.condition",
        "qaas.severity",
        "qaas.runbook_id",
        "qaas.warm_reused",
        "qaas.discard_reason",
        "qaas.egress_denials",
        "qaas.outcome",
        "qaas.actor_role",
        "qaas.secret_ref",
        "qaas.artifact_uri",
        "qaas.signal",
        "qaas.count",
        "qaas.buffered",
        "qaas.dropped",
        "qaas.exported",
        "qaas.latency_ms",
        "qaas.queue_depth",
        "qaas.active_sandboxes",
        "qaas.workspace_cap",
        "qaas.instance_ceiling",
        "qaas.category",
        "qaas.task_type",
        "qaas.autonomy_level",
    }
)

_FORBIDDEN_KEY_RE = re.compile(
    r"(?:^|[._-])(?:prompt|completion|source_?code|raw_?source|source_?text|"
    r"pii|ssn|email|phone|password|passwd|secret|token|api_?key|private_?key|"
    r"access_?key|authorization|cookie|raw_?payload|request_?body|response_?body|"
    r"stack_?trace|locals|env)(?:$|[._-])",
    re.IGNORECASE,
)
_ALLOWED_REF_SUFFIXES = ("_ref", "_refs", ".ref", ".refs")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_BEARER_RE = re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{8,}\b", re.IGNORECASE)
_PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*")
_RAW_HEX_SECRET_RE = re.compile(r"[0-9a-fA-F]{64,}")
_DIGEST_KEYS = frozenset({"qaas.digest", "qaas.image_digest", "qaas.artifact_uri"})
_URL_USERINFO_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^:/\s@]+:)[^@\s]+(@)")
_CODE_FENCE_RE = re.compile(r"```[\s\S]*?```")
_SECRET_SCHEME_RE = re.compile(r"^(?:secret|vault|env-ref)://[A-Za-z0-9._/-]+$")


def _is_safe_artifact_ref(value: str) -> bool:
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in value):
        return False
    try:
        parts = urlsplit(value)
        _ = parts.port
    except ValueError:
        return False
    if parts.scheme.lower() not in {"s3", "evidence", "http", "https"}:
        return False
    if not parts.netloc or parts.username is not None or parts.password is not None:
        return False
    return not parts.query and not parts.fragment


class TelemetrySanitizer:
    """Enforce approved telemetry metadata and scrub secrets, source, and PII."""

    def __init__(
        self,
        secrets: Iterable[str] = (),
        *,
        allowed_digests: Iterable[str] = (),
    ) -> None:
        """Initialize with literal secrets and allowlisted content digests."""
        self._redactor: GatewayRedactor = GatewayRedactor(secrets)
        self._extra = DEFAULT_REDACTOR
        self._allowed_hex: set[str] = set()
        for digest in allowed_digests:
            self.register_digest(digest)

    def add_secret(self, value: str | None) -> None:
        """Register an additional literal secret for redaction."""
        self._redactor.add_secret(value)

    def register_digest(self, digest: str) -> None:
        """Allowlist a content digest (``sha256:<64hex>`` or bare hex)."""
        hex_part = str(digest).strip().lower().removeprefix("sha256:")
        if len(hex_part) == 64 and all(ch in "0123456789abcdef" for ch in hex_part):
            self._allowed_hex.add(hex_part)

    @staticmethod
    def is_approved_key(key: str) -> bool:
        """Return True for approved correlation or operational metadata keys."""
        if key in CORRELATION_KEYS or key in _APPROVED_METADATA_KEYS:
            return True
        if _FORBIDDEN_KEY_RE.search(key):
            return key.endswith(_ALLOWED_REF_SUFFIXES)
        return False

    def _redact_hex(self, value: str, *, preserve_digests: bool) -> str:
        def _replace(match: re.Match[str]) -> str:
            token = match.group(0)
            if token.lower() in self._allowed_hex:
                return token
            if preserve_digests and len(token) == 64:
                prefix = value[max(0, match.start() - 7) : match.start()].lower()
                if prefix == "sha256:":
                    return token
            return "[REDACTED_HEX]"

        return _RAW_HEX_SECRET_RE.sub(_replace, value)

    def scrub_text(
        self,
        value: str,
        *,
        max_length: int = MAX_ATTRIBUTE_VALUE_LENGTH,
        preserve_digests: bool = False,
    ) -> str:
        """Scrub credentials, PII, URL passwords, code fences, and raw hex keys."""
        cleaned = _PRIVATE_KEY_RE.sub(REDACTED, value)
        cleaned = _CODE_FENCE_RE.sub(REDACTED, cleaned)
        cleaned = _URL_USERINFO_RE.sub(r"\1" + REDACTED + r"\2", cleaned)
        cleaned = self._redactor.redact(cleaned)
        cleaned = self._extra.redact(cleaned)
        cleaned = _BEARER_RE.sub(REDACTED, cleaned)
        cleaned = _EMAIL_RE.sub("[REDACTED_EMAIL]", cleaned)
        cleaned = self._redact_hex(cleaned, preserve_digests=preserve_digests)
        cleaned = "".join(ch for ch in cleaned if ord(ch) >= 0x20 and ord(ch) != 0x7F)
        if len(cleaned) > max_length:
            digest = hashlib.sha256(cleaned.encode("utf-8")).hexdigest()[:12]
            suffix = f"…[truncated:{digest}]"
            keep = max(0, max_length - len(suffix))
            cleaned = f"{cleaned[:keep]}{suffix}"
        return cleaned

    def sanitize_name(self, name: str) -> str:
        """Scrub and bound a signal/span/log name to 256 characters."""
        cleaned = self.scrub_text(str(name)).strip()
        return cleaned or "qaas.redacted"

    def sanitize_context(
        self, context: CorrelationContext
    ) -> tuple[CorrelationContext, list[str]]:
        """Scrub free-form correlation IDs and model route labels."""
        updates: dict[str, Any] = {}
        redacted: list[str] = []
        limits = {
            "workflow_id": 256,
            "sandbox_id": 256,
            "shard_id": 128,
            "acceptance_id": 128,
            "idempotency_key": 256,
        }
        for field, limit in limits.items():
            value = getattr(context, field)
            if value is None:
                continue
            cleaned = self.scrub_text(value, max_length=limit).strip()
            if not cleaned:
                cleaned = REDACTED
            if cleaned != value:
                updates[field] = cleaned
                redacted.append(f"qaas.{field}")
        route = context.model_route
        route_id = self.scrub_text(route.route_id, max_length=128).strip() or REDACTED
        if route.is_disabled:
            provider = "none"
            model = "none"
        else:
            provider = (
                self.scrub_text(route.provider, max_length=64).strip() or REDACTED
            )
            model = self.scrub_text(route.model, max_length=128).strip() or REDACTED
        if (provider, model, route_id) != (
            route.provider,
            route.model,
            route.route_id,
        ):
            updates["model_route"] = type(route).model_validate(
                {
                    **route.model_dump(mode="json"),
                    "provider": provider,
                    "model": model,
                    "route_id": route_id,
                }
            )
            redacted.append("qaas.model_route")
        if not updates:
            return context, []
        return (
            CorrelationContext.model_validate(
                {**context.model_dump(mode="json"), **updates}
            ),
            sorted(set(redacted)),
        )

    def sanitize(
        self,
        attributes: Mapping[str, Any] | None,
        *,
        strict: bool = False,
    ) -> tuple[dict[str, str | int | float | bool], list[str]]:
        """Return ``(approved_attributes, redacted_keys)``.

        Forbidden keys (prompts, raw source, credentials, PII fields, raw
        payloads) are never emitted: in ``strict`` mode they raise
        :class:`TelemetryPolicyError`; otherwise they are dropped and listed in
        ``redacted_keys``. Allowed reference keys must carry ``secret://``,
        ``vault://``, ``env-ref://``, or credential-free ``s3://``/``evidence://``
        /``https://`` references.
        """
        clean: dict[str, str | int | float | bool] = {}
        redacted: list[str] = []
        for raw_key, raw_value in (attributes or {}).items():
            key = str(raw_key)
            if not self.is_approved_key(key):
                if strict:
                    msg = f"telemetry attribute {key!r} is not approved metadata"
                    raise TelemetryPolicyError(msg)
                redacted.append(key)
                continue
            if isinstance(raw_value, bool):
                clean[key] = raw_value
                continue
            if isinstance(raw_value, (int, float)):
                if isinstance(raw_value, float) and not math.isfinite(raw_value):
                    if strict:
                        msg = f"telemetry attribute {key!r} must be finite"
                        raise TelemetryPolicyError(msg)
                    redacted.append(key)
                    continue
                clean[key] = raw_value
                continue
            if not isinstance(raw_value, str):
                if strict:
                    msg = f"telemetry attribute {key!r} must be a scalar"
                    raise TelemetryPolicyError(msg)
                redacted.append(key)
                continue
            if key.endswith(_ALLOWED_REF_SUFFIXES) and _FORBIDDEN_KEY_RE.search(key):
                if not _SECRET_SCHEME_RE.match(raw_value):
                    if strict:
                        msg = f"reference {key!r} must use secret://, vault://, env-ref://"
                        raise TelemetryPolicyError(msg)
                    redacted.append(key)
                    continue
                scrubbed_ref = self.scrub_text(raw_value)
                if scrubbed_ref != raw_value:
                    redacted.append(key)
                clean[key] = scrubbed_ref
                continue
            if key == "qaas.artifact_uri":
                if not _is_safe_artifact_ref(raw_value):
                    if strict:
                        msg = "artifact_uri must be a credential-free access reference"
                        raise TelemetryPolicyError(msg)
                    redacted.append(key)
                    continue
                scrubbed_uri = self.scrub_text(raw_value, preserve_digests=True)
                if scrubbed_uri != raw_value:
                    redacted.append(key)
                clean[key] = scrubbed_uri
                continue
            scrubbed = self.scrub_text(raw_value, preserve_digests=key in _DIGEST_KEYS)
            if scrubbed != raw_value:
                redacted.append(key)
            clean[key] = scrubbed
        return clean, sorted(set(redacted))


class TelemetryBackend(Protocol):
    """Replaceable instance-local telemetry backend boundary."""

    async def export(self, envelopes: list[TelemetryEnvelope]) -> None:
        """Export a batch of sanitized telemetry envelopes."""
        ...

    async def health(self) -> bool:
        """Return whether the backend is reachable."""
        ...

    async def query(
        self, instance_id: str, *, run_id: str | None = None
    ) -> list[TelemetryEnvelope]:
        """Query exported envelopes for one instance, optionally by run."""
        ...


class InMemoryTelemetryBackend:
    """Offline telemetry backend with programmable outage simulation."""

    def __init__(self) -> None:
        """Initialize an available empty backend."""
        self.available = True
        self.exported: list[TelemetryEnvelope] = []
        self.export_calls = 0

    def set_available(self, available: bool) -> None:
        """Toggle backend availability to simulate an outage/recovery."""
        self.available = available

    async def export(self, envelopes: list[TelemetryEnvelope]) -> None:
        """Store exported envelopes, failing closed while unavailable."""
        self.export_calls += 1
        if not self.available:
            msg = "simulated telemetry backend outage"
            raise TelemetryUnavailableError(msg)
        self.exported.extend(e.model_copy(deep=True) for e in envelopes)

    async def health(self) -> bool:
        """Return backend availability."""
        return self.available

    async def query(
        self, instance_id: str, *, run_id: str | None = None
    ) -> list[TelemetryEnvelope]:
        """Query exported envelopes scoped to ``instance_id``."""
        if not self.available:
            msg = "simulated telemetry backend outage"
            raise TelemetryUnavailableError(msg)
        return [
            e.model_copy(deep=True)
            for e in self.exported
            if e.instance_id == instance_id
            and (run_id is None or e.correlation.run_id == run_id)
        ]


class TelemetryFlushResult(ContractModel):
    """Outcome of one non-blocking telemetry outbox flush."""

    instance_id: str
    exported: int = Field(ge=0)
    buffered: int = Field(ge=0)
    dropped: int = Field(ge=0)
    backend_available: bool


class CorrelationCoverageReport(ContractModel):
    """NFR-012-01 verification over terminal runs and model calls."""

    instance_id: str
    terminal_runs: int = Field(ge=0)
    covered_terminal_runs: int = Field(ge=0)
    model_calls: int = Field(ge=0)
    covered_model_calls: int = Field(ge=0)
    uncovered_subjects: list[str] = Field(default_factory=list)
    compliant: bool


class RunTelemetryView(ContractModel):
    """Inspectable telemetry view for one run attempt."""

    context: CorrelationContext | None = None
    model_calls: list[ModelCallRecord] = Field(default_factory=list)
    buffered: list[TelemetryEnvelope] = Field(default_factory=list)
    exported: list[TelemetryEnvelope] = Field(default_factory=list)
    gaps: list[TelemetryGapRecord] = Field(default_factory=list)
    backend_available: bool = True


class OpsTelemetry:
    """Correlated, scrubbed, outage-resilient telemetry recorder."""

    def __init__(
        self,
        store: OpsStore,
        backend: TelemetryBackend | None = None,
        *,
        clock: Clock | None = None,
        sanitizer: TelemetrySanitizer | None = None,
        max_outbox: int = MAX_OUTBOX_PENDING,
        backend_timeout_seconds: float = DEFAULT_BACKEND_TIMEOUT_SECONDS,
        health_timeout_seconds: float | None = None,
    ) -> None:
        """Initialize over an instance-local ``OpsStore`` and optional backend."""
        if not math.isfinite(backend_timeout_seconds) or backend_timeout_seconds <= 0:
            msg = "backend_timeout_seconds must be positive and finite"
            raise ValueError(msg)
        if health_timeout_seconds is None:
            health_timeout_seconds = min(
                DEFAULT_HEALTH_TIMEOUT_SECONDS, backend_timeout_seconds
            )
        if not math.isfinite(health_timeout_seconds) or health_timeout_seconds <= 0:
            msg = "health_timeout_seconds must be positive and finite"
            raise ValueError(msg)
        if max_outbox < 1:
            msg = "max_outbox must be >= 1"
            raise ValueError(msg)
        self.store = store
        self.backend = backend
        self.clock = clock or SystemClock()
        self.sanitizer = sanitizer or TelemetrySanitizer()
        self.max_outbox = max_outbox
        self.backend_timeout_seconds = backend_timeout_seconds
        self.health_timeout_seconds = health_timeout_seconds
        self._signal_lock = asyncio.Lock()

    async def _backend_call(self, awaitable: Awaitable[_T]) -> _T:
        return await asyncio.wait_for(awaitable, timeout=self.backend_timeout_seconds)

    async def _health_call(self, awaitable: Awaitable[_T]) -> _T:
        return await asyncio.wait_for(awaitable, timeout=self.health_timeout_seconds)

    async def record_signal(
        self,
        signal_kind: TelemetrySignalKind,
        name: str,
        context: CorrelationContext,
        attributes: Mapping[str, Any] | None = None,
    ) -> TelemetryEnvelope:
        """Sanitize and durably journal one telemetry signal before export."""
        clean_context, ctx_redacted = self.sanitizer.sanitize_context(context)
        clean_name = self.sanitizer.sanitize_name(name)
        clean, redacted = self.sanitizer.sanitize(
            {
                **clean_context.to_otel_attributes(),
                **dict(attributes or {}),
            }
        )
        envelope = TelemetryEnvelope(
            sequence=0,
            instance_id=clean_context.instance_id,
            signal_kind=signal_kind,
            name=clean_name,
            attributes=clean,
            correlation=clean_context,
            redacted_keys=sorted(set(redacted + ctx_redacted)),
            recorded_at=self.clock.now_iso(),
        )
        async with self._signal_lock:
            _, dropped = await self.store.enqueue_telemetry(
                [envelope], max_pending=self.max_outbox
            )
            if dropped > 0:
                gap = TelemetryGapRecord.create(
                    instance_id=clean_context.instance_id,
                    subject_kind="telemetry_outbox",
                    subject_id=(
                        f"outbox:{clean_context.instance_id}:{envelope.sequence}"
                    ),
                    missing_fields=["outbox_envelopes"],
                    reason=(
                        f"evicted {dropped} telemetry envelope(s) at "
                        f"max_outbox={self.max_outbox}"
                    ),
                    context=clean_context,
                    detected_at=self.clock.now_iso(),
                )
                await self.store.save_telemetry_gap(gap)
        return envelope

    async def record_span(
        self,
        name: str,
        context: CorrelationContext,
        attributes: Mapping[str, Any] | None = None,
    ) -> TelemetryEnvelope:
        """Record a correlated span."""
        return await self.record_signal(
            TelemetrySignalKind.SPAN, name, context, attributes
        )

    async def record_metric(
        self,
        name: str,
        value: float | int,
        context: CorrelationContext,
        attributes: Mapping[str, Any] | None = None,
    ) -> TelemetryEnvelope:
        """Record a correlated metric sample."""
        return await self.record_signal(
            TelemetrySignalKind.METRIC,
            name,
            context,
            {"qaas.count": value, **dict(attributes or {})},
        )

    async def record_log(
        self,
        name: str,
        context: CorrelationContext,
        attributes: Mapping[str, Any] | None = None,
    ) -> TelemetryEnvelope:
        """Record a correlated structured log event."""
        return await self.record_signal(
            TelemetrySignalKind.LOG, name, context, attributes
        )

    async def flush(self, instance_id: str) -> TelemetryFlushResult:
        """Export buffered envelopes, containing all backend errors and hangs."""
        pending = await self.store.list_telemetry_outbox(
            instance_id, limit=self.max_outbox
        )
        dropped = await self.store.drain_telemetry_dropped(instance_id)
        if not pending:
            healthy = False
            if self.backend is not None:
                try:
                    healthy = await self._health_call(self.backend.health())
                except Exception:
                    healthy = False
            return TelemetryFlushResult(
                instance_id=instance_id,
                exported=0,
                buffered=0,
                dropped=dropped,
                backend_available=healthy,
            )
        if self.backend is None:
            return TelemetryFlushResult(
                instance_id=instance_id,
                exported=0,
                buffered=len(pending),
                dropped=dropped,
                backend_available=False,
            )
        try:
            healthy = await self._health_call(self.backend.health())
        except Exception:
            healthy = False
        if not healthy:
            return TelemetryFlushResult(
                instance_id=instance_id,
                exported=0,
                buffered=len(pending),
                dropped=dropped,
                backend_available=False,
            )
        try:
            await self._backend_call(self.backend.export(pending))
        except Exception:
            return TelemetryFlushResult(
                instance_id=instance_id,
                exported=0,
                buffered=len(pending),
                dropped=dropped,
                backend_available=False,
            )
        await self.store.delete_telemetry_outbox(
            instance_id, [e.sequence for e in pending]
        )
        remaining = await self.store.list_telemetry_outbox(
            instance_id, limit=self.max_outbox
        )
        return TelemetryFlushResult(
            instance_id=instance_id,
            exported=len(pending),
            buffered=len(remaining),
            dropped=dropped,
            backend_available=True,
        )

    async def save_identity_link(self, context: CorrelationContext) -> None:
        """Persist the sanitized correlation context for a run attempt."""
        clean_context, _ = self.sanitizer.sanitize_context(context)
        if clean_context.run_id is not None and clean_context.attempt is not None:
            await self.store.save_identity_link(
                clean_context, updated_at=self.clock.now_iso()
            )

    async def record_model_call(
        self,
        context: CorrelationContext,
        *,
        outcome: Literal["disabled", "succeeded", "failed", "fallback_blocked"],
        prompt_tokens: int = 0,
        completion_tokens: int = 0,
        cost_usd: float = 0.0,
    ) -> ModelCallRecord:
        """Record a model call (or disabled route) with NFR-012-01 gap tracking."""
        context, _ = self.sanitizer.sanitize_context(context)
        await self.save_identity_link(context)
        call_id = new_ops_id(
            "model-call",
            context.instance_id,
            context.run_id or "none",
            str(context.attempt or 0),
            context.model_route.label(),
            outcome,
            str(prompt_tokens + completion_tokens),
        )
        record = ModelCallRecord(
            call_id=call_id,
            instance_id=context.instance_id,
            run_id=context.run_id or "00000000-0000-0000-0000-000000000000",
            attempt=context.attempt or 1,
            model_route=context.model_route,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            cost_usd=cost_usd,
            outcome=outcome,
            correlation=context,
            occurred_at=self.clock.now_iso(),
        )
        await self.store.save_model_call(record)
        missing = context.validate_for("model_call")
        if missing:
            gap = TelemetryGapRecord.create(
                instance_id=context.instance_id,
                subject_kind="model_call",
                subject_id=call_id,
                missing_fields=missing,
                reason="model call missing required correlation identities",
                context=context,
                detected_at=self.clock.now_iso(),
            )
            await self.store.save_telemetry_gap(gap)
        await self.record_metric(
            "qaas.ops.model_calls",
            1,
            context,
            {"qaas.outcome": outcome, "qaas.cost_usd": cost_usd},
        )
        return record

    async def record_terminal_run(
        self,
        context: CorrelationContext,
        *,
        terminal_state: str,
        require_event: bool = True,
        require_acceptance: bool = True,
    ) -> list[str]:
        """Validate NFR-012-01 identities for a terminal run, emitting gaps."""
        context, _ = self.sanitizer.sanitize_context(context)
        await self.save_identity_link(context)
        missing = context.validate_for(
            "terminal_run",
            require_event=require_event,
            require_acceptance=require_acceptance,
        )
        if missing and context.run_id is not None:
            gap = TelemetryGapRecord.create(
                instance_id=context.instance_id,
                subject_kind="terminal_run",
                subject_id=f"{context.run_id}:{context.attempt or 1}",
                missing_fields=missing,
                reason=f"terminal run {terminal_state} missing correlation identities",
                context=context,
                detected_at=self.clock.now_iso(),
            )
            await self.store.save_telemetry_gap(gap)
            await self.record_metric(
                "qaas.ops.telemetry_gaps",
                1,
                context,
                {"qaas.reason_code": "missing_correlation_identities"},
            )
        await self.record_span(
            "qaas.ops.terminal_run",
            context,
            {"qaas.run_state": terminal_state},
        )
        return missing

    async def inspect_run(self, instance_id: str, run_id: str) -> RunTelemetryView:
        """Inspect correlation context, model calls, gaps, and exported signals."""
        context = await self.store.get_identity_link(instance_id, run_id)
        calls = [
            c
            for c in await self.store.list_model_calls(instance_id)
            if c.run_id == run_id
        ]
        gaps = [
            g
            for g in await self.store.list_telemetry_gaps(instance_id)
            if g.run_id == run_id
        ]
        buffered = [
            e
            for e in await self.store.list_telemetry_outbox(instance_id)
            if e.correlation.run_id == run_id
        ]
        exported: list[TelemetryEnvelope] = []
        available = False
        if self.backend is not None:
            try:
                healthy = await self._health_call(self.backend.health())
                if healthy:
                    exported = await self._backend_call(
                        self.backend.query(instance_id, run_id=run_id)
                    )
                    available = True
            except Exception:
                available = False
        return RunTelemetryView(
            context=context,
            model_calls=calls,
            buffered=buffered,
            exported=exported,
            gaps=gaps,
            backend_available=available,
        )

    async def verify_correlation_coverage(
        self, instance_id: str
    ) -> CorrelationCoverageReport:
        """Verify every terminal run and model call has identities or a gap."""
        projection = await self._load_projection(instance_id)
        gaps = await self.store.list_telemetry_gaps(instance_id)
        run_gap_subjects = {
            g.subject_id for g in gaps if g.subject_kind == "terminal_run"
        }
        run_gap_keys = {
            (g.run_id, g.attempt)
            for g in gaps
            if g.subject_kind == "terminal_run" and g.run_id is not None
        }
        call_gap_subjects = {
            g.subject_id for g in gaps if g.subject_kind == "model_call"
        }

        uncovered: list[str] = []
        terminal_runs = [r for r in projection.runs if r.state in TERMINAL_RUN_STATES]
        covered_runs = 0
        for run in terminal_runs:
            ctx = await self.store.get_identity_link(
                instance_id, run.run_id, run.attempt
            )
            if ctx is None:
                subject = f"{run.run_id}:{run.attempt}"
                if (
                    run.run_id,
                    run.attempt,
                ) in run_gap_keys or subject in run_gap_subjects:
                    covered_runs += 1
                else:
                    uncovered.append(f"terminal_run:{subject}")
                continue
            missing = ctx.validate_for("terminal_run")
            subject = f"{run.run_id}:{run.attempt}"
            if not missing or subject in run_gap_subjects:
                covered_runs += 1
            else:
                uncovered.append(f"terminal_run:{subject}")

        calls = await self.store.list_model_calls(instance_id)
        covered_calls = 0
        for call in calls:
            missing = call.correlation.validate_for("model_call")
            if not missing or call.call_id in call_gap_subjects:
                covered_calls += 1
            else:
                uncovered.append(f"model_call:{call.call_id}")

        return CorrelationCoverageReport(
            instance_id=instance_id,
            terminal_runs=len(terminal_runs),
            covered_terminal_runs=covered_runs,
            model_calls=len(calls),
            covered_model_calls=covered_calls,
            uncovered_subjects=sorted(uncovered),
            compliant=not uncovered,
        )

    async def _load_projection(self, instance_id: str) -> Any:
        loader: OpsProjectionSource | None = (
            self.store if isinstance(self.store, OpsProjectionSource) else None
        )
        if loader is None:
            from .store import ProjectionSnapshot

            return ProjectionSnapshot()
        return await loader.load_projection(instance_id)


class IndependentRunResult(ContractModel):
    """Original run result and artifact references independent of telemetry."""

    run: dict[str, Any]
    bundle: dict[str, Any] | None = None
    artifacts: list[dict[str, Any]] = Field(default_factory=list)
    artifact_bytes_verified: dict[str, bool] = Field(default_factory=dict)


class IndependentEvidenceReader:
    """Read original run results and artifacts without the telemetry backend."""

    def __init__(
        self,
        orchestration_store: OrchestrationStore,
        evidence_store: EvidenceStore,
        blobs: ArtifactBlobStore,
    ) -> None:
        """Initialize over the authoritative instance-local stores."""
        self._orch = orchestration_store
        self._evidence = evidence_store
        self._blobs = blobs

    async def read_run(
        self, instance_id: str, run_id: str, *, attempt: int = 1
    ) -> IndependentRunResult:
        """Load the run header, finalized bundle, and verified artifact bytes."""
        run: RunRecord = await assert_instance_owned(self._orch, instance_id, run_id)
        bundle_record = await self._evidence.get_bundle_for_attempt(
            instance_id, run_id, attempt
        )
        artifacts: list[StoredArtifact] = await self._evidence.list_artifacts(
            instance_id, run_id=run_id, attempt=attempt
        )
        verified: dict[str, bool] = {}
        for artifact in artifacts:
            if artifact.status.value == "deleted":
                verified[artifact.artifact_id] = False
                continue
            try:
                data = await self._blobs.read_bytes(
                    artifact.storage_key, max_bytes=max(artifact.size_bytes, 1)
                )
            except (ArtifactTooLargeError, EvidenceNotFoundError, OSError):
                verified[artifact.artifact_id] = False
                continue
            digest = "sha256:" + hashlib.sha256(data).hexdigest()
            verified[artifact.artifact_id] = (
                digest == artifact.digest and len(data) == artifact.size_bytes
            )
        bundle: EvidenceBundle | None = (
            EvidenceBundle.model_validate(bundle_record.bundle)
            if bundle_record is not None
            else None
        )
        return IndependentRunResult(
            run=run.model_dump(mode="json"),
            bundle=bundle.model_dump(mode="json") if bundle else None,
            artifacts=[
                {
                    "artifact_id": a.artifact_id,
                    "uri": a.uri,
                    "digest": a.digest,
                    "size_bytes": a.size_bytes,
                    "status": a.status.value,
                    "shard_id": a.shard_id,
                }
                for a in artifacts
            ],
            artifact_bytes_verified=verified,
        )


def compute_queue_delay_ms(created_at: str, dispatched_at: str) -> float:
    """Return non-negative queue delay in milliseconds between RFC 3339 stamps."""
    delta = (parse_iso(dispatched_at) - parse_iso(created_at)).total_seconds()
    return max(0.0, delta * 1000.0)


def identity_chain_from_context(
    context: CorrelationContext,
    *,
    terminal_state: str | None = None,
    gap_ids: list[str] | None = None,
    artifact_ids: list[str] | None = None,
    sandbox_ids: list[str] | None = None,
    shard_ids: list[str] | None = None,
) -> IdentityChain:
    """Assemble an ``IdentityChain`` from a context plus observed resources."""
    if context.run_id is None or context.attempt is None:
        msg = "identity chain requires run_id and attempt"
        raise ValueError(msg)
    sandboxes = sandbox_ids or ([context.sandbox_id] if context.sandbox_id else [])
    shards = shard_ids or ([context.shard_id] if context.shard_id else [])
    artifacts = artifact_ids or ([context.artifact_id] if context.artifact_id else [])
    return IdentityChain(
        instance_id=context.instance_id,
        event_id=context.event_id,
        intent_id=context.intent_id,
        workflow_id=context.workflow_id,
        run_id=context.run_id,
        attempt=context.attempt,
        model_routes=[context.model_route],
        sandbox_ids=sorted(set(sandboxes)),
        shard_ids=sorted(set(shards)),
        artifact_ids=sorted(set(artifacts)),
        evidence_id=context.evidence_id,
        proposal_ids=[context.proposal_id] if context.proposal_id else [],
        acceptance_id=context.acceptance_id,
        terminal_state=terminal_state,
        telemetry_gap_ids=sorted(set(gap_ids or [])),
    )


__all__ = [
    "CORRELATION_KEYS",
    "DEFAULT_BACKEND_TIMEOUT_SECONDS",
    "DEFAULT_HEALTH_TIMEOUT_SECONDS",
    "MAX_OUTBOX_PENDING",
    "TERMINAL_RUN_STATES",
    "CorrelationCoverageReport",
    "InMemoryTelemetryBackend",
    "IndependentEvidenceReader",
    "IndependentRunResult",
    "OpsTelemetry",
    "RunTelemetryView",
    "TelemetryBackend",
    "TelemetryFlushResult",
    "TelemetrySanitizer",
    "compute_queue_delay_ms",
    "identity_chain_from_context",
]
