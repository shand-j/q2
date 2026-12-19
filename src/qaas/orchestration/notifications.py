"""M1 notification sink recording run lifecycle notifications without agents."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from qaas.contracts.adapter_spi import IdempotencyIdentity
from qaas.contracts.canonical import canonical_sha256
from qaas.orchestration.models import Clock, SystemClock, deterministic_id
from qaas.orchestration.ports import EffectOutcome

if TYPE_CHECKING:
    from qaas.orchestration.db import OrchestrationStore

logger = logging.getLogger("qaas.orchestration.notifications")


def notification_audit_token(idempotency_key: str) -> str:
    """Return the unambiguous audit-reason token for a notification key."""
    return f"notify_key={idempotency_key}"


def is_notification_audit_for(reason: str, idempotency_key: str) -> bool:
    """Match the exact notification key token, never a prefix substring.

    Supports the R4 ``notify_key=<key>`` token and the R3 ``notify:<key>``
    token using whitespace-delimited equality so ``PROPOSED_V2`` never matches
    ``PROPOSED``.
    """
    tokens = reason.split()
    return (
        notification_audit_token(idempotency_key) in tokens
        or f"notify:{idempotency_key}" in tokens
    )


class AuditLogNotifier:
    """Record M1 run notifications durably in the orchestration audit trail.

    M0/M1 configures no external outbound delivery channel (Slack, email, or
    webhook) and agents/models remain disabled. Rather than failing a workflow
    *after* the run already reached a terminal gate verdict, this notifier
    records an instance-scoped ``run.notify`` audit record keyed by
    ``identity.idempotency_key`` and reports explicitly that external delivery
    did not occur (``delivered=False``, ``outbound_enabled=False``). With a
    durable store, repeat invocations for the same notification key are
    deduplicated by checking for an existing ``run.notify`` audit record before
    appending; without a store, it writes a structured log line instead.
    """

    def __init__(
        self, store: OrchestrationStore | None, *, clock: Clock | None = None
    ) -> None:
        """Bind the notifier to an optional durable store and clock."""
        self._store = store
        self._clock = clock or SystemClock()

    async def __call__(
        self, identity: IdempotencyIdentity, event: str, summary: str
    ) -> EffectOutcome:
        """Record the notification idempotently and report non-outbound result."""
        handle = deterministic_id(
            "notification",
            identity.instance_id,
            identity.run_id,
            str(identity.attempt),
            identity.idempotency_key,
        )
        digest = canonical_sha256(
            {
                "notification_key": identity.idempotency_key,
                "event": event,
                "run_id": identity.run_id,
                "attempt": identity.attempt,
                "run_spec_sha256": identity.request_sha256,
            }
        )
        token = notification_audit_token(identity.idempotency_key)
        recorded = "structured_log"
        if self._store is not None:
            list_audits = getattr(self._store, "list_audits", None)
            if callable(list_audits):
                existing = await list_audits(identity.instance_id, identity.run_id)
                prior = next(
                    (
                        entry
                        for entry in existing
                        if entry.action == "run.notify"
                        and is_notification_audit_for(
                            entry.reason, identity.idempotency_key
                        )
                    ),
                    None,
                )
                if prior is not None:
                    return EffectOutcome(
                        state="succeeded",
                        provider_handle=handle,
                        result={
                            "delivered": False,
                            "outbound_enabled": False,
                            "recorded": "audit_log",
                            "event": event,
                            "duplicate": True,
                        },
                    )
            await self._store.append_audit(
                instance_id=identity.instance_id,
                actor="orchestration.notifier",
                roles=["temporal_worker"],
                action="run.notify",
                target_id=identity.run_id,
                outcome="succeeded",
                reason=(
                    f"{event}: {token} outbound_delivery=disabled_m1 audit_recorded"
                ),
                request_digest=digest,
                occurred_at=self._clock.now_iso(),
            )
            recorded = "audit_log"
        else:
            logger.info(
                "run notification recorded (outbound disabled in M1): "
                "instance=%s run=%s event=%s",
                identity.instance_id,
                identity.run_id,
                event,
            )
        return EffectOutcome(
            state="succeeded",
            provider_handle=handle,
            result={
                "delivered": False,
                "outbound_enabled": False,
                "recorded": recorded,
                "event": event,
            },
        )


__all__ = [
    "AuditLogNotifier",
    "is_notification_audit_for",
    "notification_audit_token",
]
