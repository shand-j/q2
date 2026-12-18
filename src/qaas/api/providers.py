"""Fail-closed ``EffectProvider`` default when ``BROKER_BASE_URL`` is unset.

When ``BROKER_BASE_URL`` and a scoped broker token reference are configured,
``load_broker_provider`` constructs the production PRD-004 HTTP bridge
(``HttpBrokerEffectProvider``). ``UnavailableEffectProvider`` remains the
production-safe default when no broker endpoint is configured.
"""

from __future__ import annotations

from typing import Any, Literal

from qaas.contracts.adapter_spi import IdempotencyIdentity
from qaas.contracts.common import ErrorClass
from qaas.orchestration.models import SideEffectKind
from qaas.orchestration.ports import (
    ActiveResources,
    EffectOutcome,
    EffectProvider,
    failed_outcome,
    unknown_timeout_outcome,
)

_MESSAGE = (
    "external effect provider is not configured: set BROKER_BASE_URL and a "
    "scoped BROKER_TOKEN_REF to enable HttpBrokerEffectProvider"
)


class UnavailableEffectProvider:
    """Production-safe ``EffectProvider`` that never fakes external side effects.

    ``DeterministicFakeProvider`` and ``InMemoryOrchestrationStore`` are never
    used outside explicit ``QAAS_ENV=test``/``fake``. Mutating calls fail
    closed without retry, read-only queries report ``unknown`` so pending
    ledger entries stay blocked from re-dispatch, and active-resource listings
    are empty so the TTL reconciler never destroys resources it cannot verify.
    """

    @staticmethod
    def _unavailable() -> EffectOutcome:
        return failed_outcome(
            ErrorClass.INFRASTRUCTURE_FAILURE,
            "effect_provider_unavailable",
            _MESSAGE,
            retryable=False,
        )

    async def provision_sandbox(
        self,
        *,
        identity: IdempotencyIdentity,
        run_spec: dict[str, Any],
        shard_id: str,
    ) -> EffectOutcome:
        """Fail closed: never simulate sandbox creation outside test mode."""
        return self._unavailable()

    async def issue_credentials(
        self,
        *,
        identity: IdempotencyIdentity,
        shard_id: str,
        audience: str,
        ttl_seconds: int,
    ) -> EffectOutcome:
        """Fail closed: never issue synthetic credentials outside test mode."""
        return self._unavailable()

    async def start_command(
        self,
        *,
        identity: IdempotencyIdentity,
        sandbox_vm_id: str,
        command: str,
        term_grace_seconds: int,
    ) -> EffectOutcome:
        """Fail closed: never simulate command start."""
        return self._unavailable()

    async def execute_tests(
        self,
        *,
        identity: IdempotencyIdentity,
        sandbox_vm_id: str,
        shard_id: str,
    ) -> EffectOutcome:
        """Fail closed: never simulate test execution."""
        return self._unavailable()

    async def finalize_artifacts(
        self,
        *,
        identity: IdempotencyIdentity,
        shards: list[dict[str, Any]],
    ) -> EffectOutcome:
        """Fail closed: never fabricate an evidence manifest."""
        return self._unavailable()

    async def notify(
        self, *, identity: IdempotencyIdentity, event: str, summary: str
    ) -> EffectOutcome:
        """Fail closed: never drop a notification while reporting success."""
        return self._unavailable()

    async def terminate_command(
        self,
        *,
        identity: IdempotencyIdentity,
        command_handle: str,
        signal: Literal["TERM", "KILL"],
    ) -> EffectOutcome:
        """Fail closed: report that termination could not be dispatched."""
        return self._unavailable()

    async def destroy_sandbox(
        self, *, identity: IdempotencyIdentity, sandbox_vm_id: str, reason: str
    ) -> EffectOutcome:
        """Fail closed: report that sandbox destruction could not be dispatched."""
        return self._unavailable()

    async def revoke_credentials(
        self, *, identity: IdempotencyIdentity, credential_id: str, reason: str
    ) -> EffectOutcome:
        """Fail closed: report that credential revocation could not be dispatched."""
        return self._unavailable()

    async def query_by_identity(
        self,
        *,
        identity: IdempotencyIdentity,
        kind: SideEffectKind,
        provider_handle: str | None = None,
    ) -> EffectOutcome:
        """Report ``unknown`` so unverified effects are never re-dispatched."""
        return unknown_timeout_outcome(provider_handle)

    async def wait_command_stopped(
        self, *, command_handle: str, timeout_seconds: float
    ) -> bool:
        """Return False because no live command state can be verified."""
        return False

    async def list_active_resources(self, *, instance_id: str) -> ActiveResources:
        """Return no visible resources rather than guessing broker state."""
        return ActiveResources()

    async def list_resource_owners(self, *, instance_id: str) -> dict[str, str]:
        """Return no resource owners rather than guessing broker state."""
        return {}


_EFFECT_PROVIDER_PROTOCOL_CHECK: type[EffectProvider] = UnavailableEffectProvider

__all__ = ["UnavailableEffectProvider"]
