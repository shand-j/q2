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
        digest = identity.request_sha256 or canonical_sha256(
            {
                "instance_id": identity.instance_id,
                "run_id": identity.run_id,
                "event": event,
                "summary": summary,
            }
        )
        marker = f"notify:{identity.idempotency_key}"
        recorded = "structured_log"
        if self._store is not None:
            list_audits = getattr(self._store, "list_audits", None)
            if callable(list_audits):
                existing = await list_audits(identity.instance_id, identity.run_id)
                prior = next(
                    (
                        entry
                        for entry in existing
                        if entry.action == "run.notify" and marker in entry.reason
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
                    f"{event}: {marker} outbound_delivery=disabled_m1 audit_recorded"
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


__all__ = ["AuditLogNotifier"]
