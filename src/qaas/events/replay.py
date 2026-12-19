"""Authenticated consultant replay following current policy and reusing dedupe IDs."""

from __future__ import annotations

from collections.abc import Sequence

from pydantic import Field

from qaas.contracts.common import ContractModel
from qaas.contracts.models import Reviewer
from qaas.events.errors import (
    CrossInstanceEventError,
    EventNotFoundError,
    EventPolicyDeniedError,
    ReplayUnauthorizedError,
    SourceDisabledError,
)
from qaas.events.policy import EventPolicyEngine
from qaas.events.providers import EventSourceConnection
from qaas.events.store import EventsStore
from qaas.events.telemetry import EventsTelemetry
from qaas.orchestration.api import CallerContext
from qaas.orchestration.models import Clock, SystemClock

REPLAY_ROLES = frozenset({"consultant_launcher", "human_reviewer"})
REPLAY_PERMISSION = "events:replay"


class ReplayResult(ContractModel):
    """Result of an authenticated consultant replay submission."""

    event_id: str
    intent_id: str
    run_id: str
    outbox_id: str
    policy_version: str
    status: str = Field(min_length=1)


def authorize_replay(
    caller: CallerContext,
    *,
    expected_instance_id: str,
    reviewers: Sequence[Reviewer] = (),
) -> None:
    """Require an authenticated in-instance consultant with replay permission.

    Fails closed with HTTP 403 for cross-instance callers, unprivileged roles,
    and reviewers whose explicit scope list omits replay/review rights.
    """
    if caller.instance_id != expected_instance_id:
        msg = "caller instance does not match this engagement instance"
        raise CrossInstanceEventError(msg)
    roles = set(caller.roles)
    if not (roles & REPLAY_ROLES) and REPLAY_PERMISSION not in roles:
        msg = "caller lacks authenticated consultant role or events:replay permission"
        raise ReplayUnauthorizedError(msg)
    for reviewer in reviewers:
        if caller.subject in (reviewer.identity, reviewer.reviewer_id):
            if (
                roles & REPLAY_ROLES
                and roles <= {"consultant_launcher", "human_reviewer"}
                and "consultant_launcher" in roles
            ):
                return
            if {REPLAY_PERMISSION, "proposal:review", "run:approve"} & set(
                reviewer.scopes
            ):
                return
            msg = "reviewer identity is not scoped for event replay"
            raise ReplayUnauthorizedError(msg)


class ReplayService:
    """Re-evaluates stored events under current policy and requeues idempotently."""

    def __init__(
        self,
        store: EventsStore,
        policy_engine: EventPolicyEngine,
        *,
        connections: dict[str, EventSourceConnection],
        telemetry: EventsTelemetry | None = None,
        clock: Clock | None = None,
    ) -> None:
        """Initialize with store, current policy engine, and connection allowlist."""
        self.store = store
        self.policy_engine = policy_engine
        self.connections = connections
        self.telemetry = telemetry or EventsTelemetry.noop()
        self.clock = clock or SystemClock()

    async def replay(
        self,
        caller: CallerContext,
        event_id: str,
        *,
        reason: str = "consultant policy-corrected replay",
    ) -> ReplayResult:
        """Replay an event under current policy without bypassing any control."""
        authorize_replay(
            caller,
            expected_instance_id=self.policy_engine.instance_id,
            reviewers=self.policy_engine.instance_config.reviewers,
        )
        iid = self.policy_engine.instance_id
        view = await self.store.get_event(iid, event_id)
        if view is None:
            self.telemetry.record_replay(
                instance_id=iid, event_id=event_id, outcome="not_found"
            )
            msg = f"event not found in this instance: {event_id}"
            raise EventNotFoundError(msg)
        envelope = view.envelope
        connection = self.connections.get(envelope.source.connection_id)
        if connection is None or connection.instance_id != iid:
            raise CrossInstanceEventError("event connection is out of scope")
        source_state = await self.store.get_source_state(iid, connection.connection_id)
        if (source_state is not None and not source_state.enabled) or (
            not connection.enabled
        ):
            self.telemetry.record_replay(
                instance_id=iid, event_id=event_id, outcome="source_disabled"
            )
            msg = "source connection is disabled by kill switch"
            raise SourceDisabledError(msg)

        with self.telemetry.span(
            "qaas.events.replay",
            {
                "instance_id": iid,
                "event_id": event_id,
                "actor": caller.subject,
                "policy_version": self.policy_engine.bundle.policy_version,
            },
        ):
            evaluation = self.policy_engine.evaluate(envelope, latest_revision=None)
            if evaluation.disposition == "reject":
                self.telemetry.record_replay(
                    instance_id=iid, event_id=event_id, outcome="rejected"
                )
                await self.store.record_rejection_audit(
                    connection_id=connection.connection_id,
                    action="event.replay",
                    target_id=event_id,
                    reason_code=evaluation.reason_code,
                    reason=evaluation.reason_detail,
                    request_digest=envelope.payload_sha256,
                    actor=caller.subject,
                )
                raise EventPolicyDeniedError(evaluation.reason_detail)
            if evaluation.disposition == "dead_letter" or evaluation.mapping is None:
                detail = evaluation.reason_detail
                self.telemetry.record_replay(
                    instance_id=iid, event_id=event_id, outcome="policy_denied"
                )
                if evaluation.disposition == "dead_letter":
                    await self.store.record_dead_letter_direct(
                        envelope,
                        reason_code=evaluation.reason_code,
                        reason_detail=detail,
                        retryable=evaluation.retryable,
                        actor=caller.subject,
                    )
                raise EventPolicyDeniedError(detail)

            start_request = self.policy_engine.compile_start_request(
                envelope, evaluation.mapping
            )
            outbox = await self.store.prepare_replay(
                envelope,
                start_request=start_request,
                actor=caller.subject,
                reason=reason,
            )
            self.telemetry.record_replay(
                instance_id=iid, event_id=event_id, outcome="accepted"
            )
            return ReplayResult(
                event_id=event_id,
                intent_id=outbox.intent_id,
                run_id=outbox.run_id,
                outbox_id=outbox.outbox_id,
                policy_version=self.policy_engine.bundle.policy_version,
                status=outbox.status.value,
            )


__all__ = [
    "REPLAY_PERMISSION",
    "REPLAY_ROLES",
    "ReplayResult",
    "ReplayService",
    "authorize_replay",
]
