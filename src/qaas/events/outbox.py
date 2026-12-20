"""Transactional outbox dispatcher reconciling retries to PRD-003 identities."""

from __future__ import annotations

import asyncio
from typing import Protocol

from pydantic import Field

from qaas.contracts.adapter_spi import (
    MajorVersionRejectedError,
    OperationResult,
    ReconcileRequest,
    StartRequest,
    StatusRequest,
)
from qaas.contracts.common import CONTRACT_VERSION, ContractModel
from qaas.events.redaction import DEFAULT_REDACTOR, GatewayRedactor
from qaas.events.store import EventsStore, OutboxEntry
from qaas.events.telemetry import EventsTelemetry
from qaas.orchestration.errors import (
    BudgetExceededError,
    CrossInstanceAccessError,
    FailClosedError,
    IdempotencyConflictError,
    InvalidPayloadError,
    ProfileResolutionError,
    ProviderTimeoutError,
    UnauthorizedRoleError,
    UnknownOutcomeError,
)
from qaas.orchestration.models import Clock, SystemClock


class OrchestrationPort(Protocol):
    """Structural port satisfied by PRD-003 ``TemporalOrchestrationService``."""

    async def start(
        self,
        request: StartRequest,
        *,
        submitted_by: str = "consultant_launcher",
        causation_id: str | None = None,
    ) -> OperationResult:
        """Idempotently start a durable run from a canonical ``StartRequest``."""
        ...

    async def reconcile(self, request: ReconcileRequest) -> OperationResult:
        """Reconcile an unknown outcome by its original idempotency identity."""
        ...

    async def status(self, request: StatusRequest) -> OperationResult:
        """Read durable operation state by original idempotency identity."""
        ...


class DispatchSummary(ContractModel):
    """Counts of one outbox dispatch batch."""

    claimed: int = 0
    dispatched: int = 0
    retried: int = 0
    dead_lettered: int = 0
    run_ids: list[str] = Field(default_factory=list)


def classify_dispatch_error(exc: Exception) -> tuple[str, bool]:
    """Map an orchestration exception to ``(error_code, retryable)``."""
    if isinstance(exc, CrossInstanceAccessError):
        return "cross_instance_access_denied", False
    if isinstance(exc, IdempotencyConflictError):
        return "idempotency_conflict", False
    if isinstance(exc, (InvalidPayloadError, MajorVersionRejectedError)):
        return "invalid_start_payload", False
    if isinstance(exc, (FailClosedError, UnauthorizedRoleError)):
        return "policy_fail_closed", False
    if isinstance(exc, BudgetExceededError):
        return "budget_exceeded", True
    if isinstance(exc, ProfileResolutionError):
        return exc.code, exc.retryable
    if isinstance(exc, (UnknownOutcomeError, ProviderTimeoutError)):
        return exc.code, True
    return getattr(exc, "code", "transient_dispatch_error"), True


class OutboxDispatcher:
    """Claims outbox rows and submits them idempotently to PRD-003."""

    def __init__(
        self,
        store: EventsStore,
        orchestrator: OrchestrationPort,
        *,
        telemetry: EventsTelemetry | None = None,
        clock: Clock | None = None,
        worker_id: str = "events-outbox-worker",
        max_concurrent: int = 4,
        lease_seconds: float = 30.0,
    ) -> None:
        """Initialize with the transactional store and orchestration SPI."""
        self.store = store
        self.orchestrator = orchestrator
        self.telemetry = telemetry or EventsTelemetry.noop()
        self.redactor: GatewayRedactor = DEFAULT_REDACTOR
        self.clock = clock or SystemClock()
        self.worker_id = worker_id
        self.max_concurrent = max(1, max_concurrent)
        self.lease_seconds = lease_seconds

    async def _dispatch_one(self, entry: OutboxEntry) -> str:
        attempt = entry.attempts + 1
        iid = entry.instance_id
        with self.telemetry.span(
            "qaas.events.outbox.dispatch",
            {
                "instance_id": iid,
                "event_id": entry.event_id,
                "intent_id": entry.intent_id,
                "run_id": entry.run_id,
                "outbox_id": entry.outbox_id,
                "outbox_attempt": attempt,
            },
        ):
            try:
                result = await self.orchestrator.start(
                    entry.start_request,
                    submitted_by="event_gateway",
                    causation_id=f"event:{entry.event_id}",
                )
                if result.state == "unknown" or (
                    result.error is not None and result.error.outcome_unknown
                ):
                    self.telemetry.record_outbox_attempt(
                        instance_id=iid,
                        outbox_id=entry.outbox_id,
                        attempt=attempt,
                        outcome="reconciling_unknown",
                    )
                    await self.orchestrator.reconcile(
                        ReconcileRequest(
                            contract_version=CONTRACT_VERSION,
                            identity=entry.start_request.identity,
                            provider_handle=result.provider_handle,
                            reason="outbox retry reconciling unknown outcome",
                        )
                    )
                    durable = await self.orchestrator.status(
                        StatusRequest(
                            contract_version=CONTRACT_VERSION,
                            identity=entry.start_request.identity,
                            provider_handle=result.provider_handle,
                        )
                    )
                    if durable.state in ("accepted", "running", "waiting", "succeeded"):
                        result = await self.orchestrator.start(
                            entry.start_request,
                            submitted_by="event_gateway",
                            causation_id=f"event:{entry.event_id}",
                        )
                    elif durable.state in ("cancelled", "failed"):
                        result = durable
                    else:
                        msg = "orchestration outcome remains unknown after reconcile"
                        raise UnknownOutcomeError(
                            msg, identity=entry.start_request.identity
                        )
                if result.state == "failed":
                    code = (
                        result.error.code
                        if result.error is not None
                        else "orchestration_failed"
                    )
                    retryable = (
                        result.error.retryable if result.error is not None else False
                    )
                    raise _ClassifiedDispatchError(
                        code, result.state, retryable=retryable
                    )
                await self.store.complete_outbox(
                    iid, entry.outbox_id, provider_handle=result.provider_handle
                )
                self.telemetry.record_outbox_attempt(
                    instance_id=iid,
                    outbox_id=entry.outbox_id,
                    attempt=attempt,
                    outcome="dispatched",
                )
                return "dispatched"
            except Exception as exc:
                if isinstance(exc, _ClassifiedDispatchError):
                    code, retryable = exc.code, exc.retryable
                else:
                    code, retryable = classify_dispatch_error(exc)
                delay = min(2.0 ** max(0, entry.attempts), 60.0)
                dead = await self.store.fail_outbox(
                    iid,
                    entry.outbox_id,
                    error_code=code,
                    error_message=self.redactor.redact(str(exc)),
                    retryable=retryable,
                    retry_delay_seconds=delay,
                )
                outcome = "dead_lettered" if dead else "retry_scheduled"
                self.telemetry.record_outbox_attempt(
                    instance_id=iid,
                    outbox_id=entry.outbox_id,
                    attempt=attempt,
                    outcome=outcome,
                )
                if dead:
                    self.telemetry.record_dead_letter(
                        instance_id=iid,
                        event_id=entry.event_id,
                        reason_code=code,
                    )
                return "dead_lettered" if dead else "retried"

    async def dispatch_pending(self, *, limit: int = 20) -> DispatchSummary:
        """Claim a bounded batch of outbox entries and dispatch them concurrently."""
        entries = await self.store.claim_outbox(
            limit=limit,
            worker_id=self.worker_id,
            lease_seconds=self.lease_seconds,
            max_concurrent=self.max_concurrent,
        )
        if not entries:
            return DispatchSummary()
        semaphore = asyncio.Semaphore(self.max_concurrent)

        async def _guarded(entry: OutboxEntry) -> str:
            async with semaphore:
                return await self._dispatch_one(entry)

        outcomes = await asyncio.gather(*(_guarded(e) for e in entries))
        return DispatchSummary(
            claimed=len(entries),
            dispatched=outcomes.count("dispatched"),
            retried=outcomes.count("retried"),
            dead_lettered=outcomes.count("dead_lettered"),
            run_ids=[
                e.run_id
                for e, o in zip(entries, outcomes, strict=True)
                if o == "dispatched"
            ],
        )

    async def run_forever(
        self, stop_event: asyncio.Event, *, poll_interval_seconds: float = 0.5
    ) -> None:
        """Run the outbox polling loop until ``stop_event`` is set."""
        while not stop_event.is_set():
            summary = await self.dispatch_pending(limit=self.max_concurrent * 2)
            if summary.claimed == 0:
                try:
                    await asyncio.wait_for(
                        stop_event.wait(), timeout=poll_interval_seconds
                    )
                except TimeoutError:
                    continue


class _ClassifiedDispatchError(Exception):
    def __init__(self, code: str, message: str, *, retryable: bool) -> None:
        super().__init__(message)
        self.code = code
        self.retryable = retryable


__all__ = [
    "DispatchSummary",
    "OrchestrationPort",
    "OutboxDispatcher",
    "classify_dispatch_error",
]
