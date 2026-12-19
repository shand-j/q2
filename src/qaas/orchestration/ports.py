"""External side-effect provider port and deterministic offline harness."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from typing import Any, Literal, Protocol

from pydantic import Field

from qaas.contracts.adapter_spi import AdapterError, IdempotencyIdentity
from qaas.contracts.common import ContractModel, ErrorClass
from qaas.orchestration.models import (
    SideEffectKind,
    deterministic_id,
)


class EffectOutcome(ContractModel):
    """Normalized result returned by an external provider boundary."""

    state: Literal["succeeded", "failed", "unknown"]
    provider_handle: str | None = None
    result: dict[str, Any] = Field(default_factory=dict)
    error: AdapterError | None = None


class ActiveResources(ContractModel):
    """Live provider-side resources used by the TTL orphan reconciler."""

    sandbox_vm_ids: list[str] = Field(default_factory=list)
    command_handles: list[str] = Field(default_factory=list)
    credential_ids: list[str] = Field(default_factory=list)


class EffectProvider(Protocol):
    """Boundary implemented by the sandbox broker, evidence store, and notifier."""

    async def provision_sandbox(
        self,
        *,
        identity: IdempotencyIdentity,
        run_spec: dict[str, Any],
        shard_id: str,
    ) -> EffectOutcome:
        """Create or return one fresh sandbox VM keyed by ``identity``."""
        ...

    async def issue_credentials(
        self,
        *,
        identity: IdempotencyIdentity,
        shard_id: str,
        audience: str,
        ttl_seconds: int,
    ) -> EffectOutcome:
        """Issue short-lived, audience-restricted credentials (INV-009)."""
        ...

    async def start_command(
        self,
        *,
        identity: IdempotencyIdentity,
        sandbox_vm_id: str,
        command: str,
        term_grace_seconds: int,
    ) -> EffectOutcome:
        """Start the signed runner command inside the sandbox VM."""
        ...

    async def execute_tests(
        self,
        *,
        identity: IdempotencyIdentity,
        sandbox_vm_id: str,
        shard_id: str,
    ) -> EffectOutcome:
        """Execute deterministic tests inside the sandbox VM."""
        ...

    async def finalize_artifacts(
        self,
        *,
        identity: IdempotencyIdentity,
        shards: list[dict[str, Any]],
    ) -> EffectOutcome:
        """Finalize the content-addressed evidence manifest."""
        ...

    async def notify(
        self, *, identity: IdempotencyIdentity, event: str, summary: str
    ) -> EffectOutcome:
        """Deliver an idempotent notification."""
        ...

    async def terminate_command(
        self,
        *,
        identity: IdempotencyIdentity,
        command_handle: str,
        signal: Literal["TERM", "KILL"],
    ) -> EffectOutcome:
        """Deliver TERM or KILL to an active command."""
        ...

    async def destroy_sandbox(
        self, *, identity: IdempotencyIdentity, sandbox_vm_id: str, reason: str
    ) -> EffectOutcome:
        """Destroy a sandbox VM idempotently."""
        ...

    async def revoke_credentials(
        self, *, identity: IdempotencyIdentity, credential_id: str, reason: str
    ) -> EffectOutcome:
        """Revoke ephemeral credentials idempotently."""
        ...

    async def query_by_identity(
        self,
        *,
        identity: IdempotencyIdentity,
        kind: SideEffectKind,
        provider_handle: str | None = None,
    ) -> EffectOutcome:
        """Query provider state by original identity without creating anything."""
        ...

    async def wait_command_stopped(
        self, *, command_handle: str, timeout_seconds: float
    ) -> bool:
        """Wait up to ``timeout_seconds`` for a command to exit after TERM."""
        ...

    async def list_active_resources(self, *, instance_id: str) -> ActiveResources:
        """List live sandboxes, commands, and credentials for TTL reconciliation."""
        ...

    async def list_resource_owners(self, *, instance_id: str) -> dict[str, str]:
        """Map live resource IDs (VMs, commands, credentials) to owning run IDs."""
        ...


def unknown_timeout_outcome(handle: str | None = None) -> EffectOutcome:
    """Build the canonical post-dispatch timeout outcome (FR-003-08)."""
    return EffectOutcome(
        state="unknown",
        provider_handle=handle,
        error=AdapterError(
            error_class=ErrorClass.UNKNOWN,
            code="provider_timeout",
            message="provider timed out after possible application",
            retryable=False,
            outcome_unknown=True,
        ),
    )


def failed_outcome(
    error_class: ErrorClass,
    code: str,
    message: str,
    *,
    retryable: bool = False,
    handle: str | None = None,
    result: dict[str, Any] | None = None,
) -> EffectOutcome:
    """Build a classified, non-unknown failed provider outcome."""
    return EffectOutcome(
        state="failed",
        provider_handle=handle,
        result=dict(result) if result else {},
        error=AdapterError(
            error_class=error_class,
            code=code,
            message=message,
            retryable=retryable,
            outcome_unknown=False,
        ),
    )


class DeterministicFakeProvider:
    """In-memory provider enforcing SPI idempotency with programmable faults.

    Tracks every real mutation separately from idempotent replays so tests can
    prove that duplicate submissions, worker restarts, and unknown-outcome
    reconciliations never create duplicate VMs, commands, or purchases.
    """

    def __init__(self) -> None:
        """Initialize empty provider state and fault-injection controls."""
        self.sandboxes: dict[str, dict[str, Any]] = {}
        self.commands: dict[str, dict[str, Any]] = {}
        self.credentials: dict[str, dict[str, Any]] = {}
        self.artifacts: dict[str, dict[str, Any]] = {}
        self.notifications: list[dict[str, Any]] = []
        self._by_identity: dict[tuple[str, ...], EffectOutcome] = {}

        self.sandbox_create_calls = 0
        self.sandbox_destroy_calls = 0
        self.credential_issue_calls = 0
        self.credential_revoke_calls = 0
        self.command_start_calls = 0
        self.test_execute_calls = 0
        self.artifact_finalize_calls = 0
        self.notify_calls = 0
        self.term_signals = 0
        self.kill_signals = 0
        self.query_calls = 0

        self.timeout_once: set[SideEffectKind] = set()
        self.throttle_remaining: dict[SideEffectKind, int] = {}
        self.infra_fail_remaining: dict[SideEffectKind, int] = {}
        self.product_failure_shards: set[str] = set()
        self.test_failure_shards: set[str] = set()
        self.security_signal_shards: set[str] = set()
        self.product_failure_all = False
        self.test_failure_all = False
        self.security_signal_all = False
        self.ignore_term = False
        self.ignore_term_shards: set[str] = set()
        self.before_execute_hook: Callable[[str], Awaitable[None]] | None = None
        self.start_command_outcomes: list[EffectOutcome] = []
        self.stop_during_grace_seconds: float | None = None
        self.command_signal_log: list[tuple[str, str, float]] = []
        self.peak_active_sandboxes = 0

    @staticmethod
    def _key(identity: IdempotencyIdentity, kind: SideEffectKind) -> tuple[str, ...]:
        return (
            identity.instance_id,
            identity.run_id,
            str(identity.attempt),
            identity.shard_id or "",
            kind.value,
            identity.idempotency_key,
        )

    def _check_digest(
        self, identity: IdempotencyIdentity, kind: SideEffectKind
    ) -> EffectOutcome | None:
        key = self._key(identity, kind)
        prior = self._by_identity.get(key)
        if (
            prior is not None
            and prior.result.get("request_sha256")
            and prior.result["request_sha256"] != identity.request_sha256
        ):
            return failed_outcome(
                ErrorClass.SECURITY_SIGNAL,
                "idempotency_conflict",
                "idempotency key reused with a different request digest",
            )
        return prior

    def _maybe_transient(self, kind: SideEffectKind) -> EffectOutcome | None:
        if self.throttle_remaining.get(kind, 0) > 0:
            self.throttle_remaining[kind] -= 1
            return failed_outcome(
                ErrorClass.PROVIDER_THROTTLE,
                "rate_limited",
                "provider throttled request",
                retryable=True,
            )
        if self.infra_fail_remaining.get(kind, 0) > 0:
            self.infra_fail_remaining[kind] -= 1
            return failed_outcome(
                ErrorClass.INFRASTRUCTURE_FAILURE,
                "transient_infra",
                "transient infrastructure failure before dispatch",
                retryable=True,
            )
        return None

    def _finish(
        self,
        identity: IdempotencyIdentity,
        kind: SideEffectKind,
        outcome: EffectOutcome,
    ) -> EffectOutcome:
        if identity.request_sha256 is not None:
            outcome = outcome.model_copy(
                update={
                    "result": {
                        **outcome.result,
                        "request_sha256": identity.request_sha256,
                    }
                }
            )
        self._by_identity[self._key(identity, kind)] = outcome
        if kind in self.timeout_once and outcome.state == "succeeded":
            self.timeout_once.discard(kind)
            timed_out = unknown_timeout_outcome(outcome.provider_handle)
            self._by_identity[self._key(identity, kind)] = timed_out.model_copy(
                update={"result": outcome.result}
            )
            return timed_out
        return outcome

    async def provision_sandbox(
        self,
        *,
        identity: IdempotencyIdentity,
        run_spec: dict[str, Any],
        shard_id: str,
    ) -> EffectOutcome:
        """Create one sandbox VM or return the existing VM for ``identity``."""
        prior = self._check_digest(identity, SideEffectKind.SANDBOX_CREATE)
        if prior is not None:
            return prior
        transient = self._maybe_transient(SideEffectKind.SANDBOX_CREATE)
        if transient is not None:
            return transient
        self.sandbox_create_calls += 1
        vm_id = f"vm-{self.sandbox_create_calls:04d}"
        self.sandboxes[vm_id] = {
            "instance_id": identity.instance_id,
            "run_id": identity.run_id,
            "shard_id": shard_id,
            "destroyed": False,
            "issued_at_monotonic": 0.0,
        }
        active_now = sum(
            1
            for vm in self.sandboxes.values()
            if vm["instance_id"] == identity.instance_id and not vm["destroyed"]
        )
        self.peak_active_sandboxes = max(self.peak_active_sandboxes, active_now)
        return self._finish(
            identity,
            SideEffectKind.SANDBOX_CREATE,
            EffectOutcome(
                state="succeeded",
                provider_handle=vm_id,
                result={
                    "sandbox_vm_id": vm_id,
                    "image_digest": run_spec.get("runner_image_digest"),
                },
            ),
        )

    async def issue_credentials(
        self,
        *,
        identity: IdempotencyIdentity,
        shard_id: str,
        audience: str,
        ttl_seconds: int,
    ) -> EffectOutcome:
        """Issue one audience-restricted credential or return the existing one."""
        prior = self._check_digest(identity, SideEffectKind.CREDENTIAL_ISSUE)
        if prior is not None:
            return prior
        transient = self._maybe_transient(SideEffectKind.CREDENTIAL_ISSUE)
        if transient is not None:
            return transient
        self.credential_issue_calls += 1
        cred_id = deterministic_id(
            "credential",
            identity.instance_id,
            identity.run_id,
            str(identity.attempt),
            shard_id,
        )
        self.credentials[cred_id] = {
            "instance_id": identity.instance_id,
            "run_id": identity.run_id,
            "shard_id": shard_id,
            "audience": audience,
            "ttl_seconds": ttl_seconds,
            "revoked": False,
        }
        return self._finish(
            identity,
            SideEffectKind.CREDENTIAL_ISSUE,
            EffectOutcome(
                state="succeeded",
                provider_handle=cred_id,
                result={
                    "credential_id": cred_id,
                    "audience": audience,
                    "secret_ref": f"env-ref://QAAS_EPHEMERAL_{cred_id.upper()}",
                },
            ),
        )

    async def start_command(
        self,
        *,
        identity: IdempotencyIdentity,
        sandbox_vm_id: str,
        command: str,
        term_grace_seconds: int,
    ) -> EffectOutcome:
        """Start one command in a live sandbox VM."""
        prior = self._check_digest(identity, SideEffectKind.COMMAND_START)
        if prior is not None:
            return prior
        transient = self._maybe_transient(SideEffectKind.COMMAND_START)
        if transient is not None:
            return transient
        if self.start_command_outcomes:
            programmed = self.start_command_outcomes.pop(0)
            if programmed.state == "succeeded":
                return self._finish(identity, SideEffectKind.COMMAND_START, programmed)
            return programmed
        if (
            sandbox_vm_id not in self.sandboxes
            or self.sandboxes[sandbox_vm_id]["destroyed"]
        ):
            return failed_outcome(
                ErrorClass.INFRASTRUCTURE_FAILURE,
                "sandbox_not_running",
                "sandbox VM is not running",
                retryable=True,
            )
        self.command_start_calls += 1
        handle = f"cmd-{self.command_start_calls:04d}"
        self.commands[handle] = {
            "instance_id": identity.instance_id,
            "run_id": identity.run_id,
            "shard_id": identity.shard_id,
            "sandbox_vm_id": sandbox_vm_id,
            "command": command,
            "term_grace_seconds": term_grace_seconds,
            "terminated": False,
            "signals": [],
        }
        return self._finish(
            identity,
            SideEffectKind.COMMAND_START,
            EffectOutcome(
                state="succeeded",
                provider_handle=handle,
                result={
                    "command_handle": handle,
                    "partial_evidence_refs": [
                        f"s3://artifacts/{identity.run_id}/{identity.shard_id}/stdout.partial.log"
                    ],
                },
            ),
        )

    async def execute_tests(
        self,
        *,
        identity: IdempotencyIdentity,
        sandbox_vm_id: str,
        shard_id: str,
    ) -> EffectOutcome:
        """Execute tests, returning programmed product/test/security outcomes."""
        prior = self._check_digest(identity, SideEffectKind.TEST_EXECUTE)
        if prior is not None:
            return prior
        transient = self._maybe_transient(SideEffectKind.TEST_EXECUTE)
        if transient is not None:
            return transient
        if self.before_execute_hook is not None:
            await self.before_execute_hook(shard_id)
        self.test_execute_calls += 1
        if self.security_signal_all or shard_id in self.security_signal_shards:
            return self._finish(
                identity,
                SideEffectKind.TEST_EXECUTE,
                failed_outcome(
                    ErrorClass.SECURITY_SIGNAL,
                    "egress_violation",
                    "default-deny egress firewall blocked forbidden destination",
                ),
            )
        if self.product_failure_all or shard_id in self.product_failure_shards:
            return self._finish(
                identity,
                SideEffectKind.TEST_EXECUTE,
                failed_outcome(
                    ErrorClass.PRODUCT_FAILURE,
                    "assertion_failed",
                    "verified product behavior defect reproduced",
                ),
            )
        if self.test_failure_all or shard_id in self.test_failure_shards:
            return self._finish(
                identity,
                SideEffectKind.TEST_EXECUTE,
                failed_outcome(
                    ErrorClass.TEST_FAILURE,
                    "candidate_syntax_error",
                    "candidate test code failed to compile at line 12",
                ),
            )
        return self._finish(
            identity,
            SideEffectKind.TEST_EXECUTE,
            EffectOutcome(
                state="succeeded",
                provider_handle=f"test-{self.test_execute_calls:04d}",
                result={
                    "classification": "passed",
                    "evidence_refs": [
                        f"s3://artifacts/{identity.run_id}/{shard_id}/junit.xml",
                        f"s3://artifacts/{identity.run_id}/{shard_id}/stdout.log",
                    ],
                },
            ),
        )

    async def finalize_artifacts(
        self,
        *,
        identity: IdempotencyIdentity,
        shards: list[dict[str, Any]],
    ) -> EffectOutcome:
        """Append or return the content-addressed evidence manifest."""
        prior = self._check_digest(identity, SideEffectKind.ARTIFACT_FINALIZE)
        if prior is not None:
            return prior
        transient = self._maybe_transient(SideEffectKind.ARTIFACT_FINALIZE)
        if transient is not None:
            return transient
        self.artifact_finalize_calls += 1
        manifest_id = deterministic_id(
            "manifest", identity.instance_id, identity.run_id, str(identity.attempt)
        )
        self.artifacts[manifest_id] = {
            "instance_id": identity.instance_id,
            "run_id": identity.run_id,
            "shards": shards,
        }
        return self._finish(
            identity,
            SideEffectKind.ARTIFACT_FINALIZE,
            EffectOutcome(
                state="succeeded",
                provider_handle=manifest_id,
                result={"evidence_id": manifest_id, "shard_count": len(shards)},
            ),
        )

    async def notify(
        self, *, identity: IdempotencyIdentity, event: str, summary: str
    ) -> EffectOutcome:
        """Deliver one idempotent notification."""
        prior = self._check_digest(identity, SideEffectKind.NOTIFICATION)
        if prior is not None:
            return prior
        self.notify_calls += 1
        handle = f"ntf-{self.notify_calls:04d}"
        self.notifications.append(
            {
                "handle": handle,
                "run_id": identity.run_id,
                "event": event,
                "summary": summary,
            }
        )
        return self._finish(
            identity,
            SideEffectKind.NOTIFICATION,
            EffectOutcome(
                state="succeeded", provider_handle=handle, result={"delivered": True}
            ),
        )

    async def terminate_command(
        self,
        *,
        identity: IdempotencyIdentity,
        command_handle: str,
        signal: Literal["TERM", "KILL"],
    ) -> EffectOutcome:
        """Deliver TERM or KILL to an active command."""
        cmd = self.commands.get(command_handle)
        if cmd is None:
            return failed_outcome(
                ErrorClass.INFRASTRUCTURE_FAILURE,
                "command_not_found",
                "command handle not found",
            )
        cmd["signals"].append(signal)
        self.command_signal_log.append((command_handle, signal, time.monotonic()))
        if signal == "TERM":
            self.term_signals += 1
            stubborn = self.ignore_term or (
                cmd.get("shard_id") in self.ignore_term_shards
            )
            if not stubborn:
                cmd["terminated"] = True
            elif self.stop_during_grace_seconds is not None:
                asyncio.get_running_loop().call_later(
                    self.stop_during_grace_seconds,
                    self._mark_command_stopped,
                    command_handle,
                )
        else:
            self.kill_signals += 1
            cmd["terminated"] = True
        return EffectOutcome(
            state="succeeded",
            provider_handle=command_handle,
            result={"terminated": bool(cmd["terminated"]), "signal": signal},
        )

    def _mark_command_stopped(self, command_handle: str) -> None:
        cmd = self.commands.get(command_handle)
        if cmd is not None:
            cmd["terminated"] = True

    async def wait_command_stopped(
        self, *, command_handle: str, timeout_seconds: float
    ) -> bool:
        """Poll until the command exits or ``timeout_seconds`` elapses."""
        deadline = time.monotonic() + max(0.0, timeout_seconds)
        while time.monotonic() < deadline:
            cmd = self.commands.get(command_handle)
            if cmd is None or cmd.get("terminated", False):
                return True
            await asyncio.sleep(min(0.02, max(0.001, deadline - time.monotonic())))
        cmd = self.commands.get(command_handle)
        return cmd is None or bool(cmd.get("terminated", False))

    async def list_resource_owners(self, *, instance_id: str) -> dict[str, str]:
        """Return owning run IDs for all live VMs, commands, and credentials."""
        active = await self.list_active_resources(instance_id=instance_id)
        owners: dict[str, str] = {}
        for vm_id in active.sandbox_vm_ids:
            owners[vm_id] = str(self.sandboxes[vm_id]["run_id"])
        for handle in active.command_handles:
            owners[handle] = str(self.commands[handle]["run_id"])
        for cred_id in active.credential_ids:
            owners[cred_id] = str(self.credentials[cred_id]["run_id"])
        return owners

    async def destroy_sandbox(
        self, *, identity: IdempotencyIdentity, sandbox_vm_id: str, reason: str
    ) -> EffectOutcome:
        """Destroy a sandbox VM idempotently."""
        vm = self.sandboxes.get(sandbox_vm_id)
        if vm is None:
            return EffectOutcome(
                state="succeeded",
                provider_handle=sandbox_vm_id,
                result={"destroyed": True, "already_absent": True},
            )
        if not vm["destroyed"]:
            self.sandbox_destroy_calls += 1
            vm["destroyed"] = True
            vm["destroy_reason"] = reason
        return EffectOutcome(
            state="succeeded",
            provider_handle=sandbox_vm_id,
            result={"destroyed": True},
        )

    async def revoke_credentials(
        self, *, identity: IdempotencyIdentity, credential_id: str, reason: str
    ) -> EffectOutcome:
        """Revoke ephemeral credentials idempotently."""
        cred = self.credentials.get(credential_id)
        if cred is None:
            return EffectOutcome(
                state="succeeded",
                provider_handle=credential_id,
                result={"revoked": True, "already_absent": True},
            )
        if not cred["revoked"]:
            self.credential_revoke_calls += 1
            cred["revoked"] = True
            cred["revoke_reason"] = reason
        return EffectOutcome(
            state="succeeded",
            provider_handle=credential_id,
            result={"revoked": True},
        )

    async def query_by_identity(
        self,
        *,
        identity: IdempotencyIdentity,
        kind: SideEffectKind,
        provider_handle: str | None = None,
    ) -> EffectOutcome:
        """Read provider state by original identity without mutating resources."""
        self.query_calls += 1
        recorded = self._by_identity.get(self._key(identity, kind))
        if recorded is None:
            return EffectOutcome(
                state="succeeded",
                provider_handle=provider_handle,
                result={"found": False, "applied": False},
            )
        if recorded.state == "unknown":
            vm_id = recorded.result.get("sandbox_vm_id")
            if vm_id and vm_id in self.sandboxes:
                return EffectOutcome(
                    state="succeeded",
                    provider_handle=vm_id,
                    result={
                        **recorded.result,
                        "found": True,
                        "applied": True,
                        "recovered_from": "unknown",
                    },
                )
            cred_id = recorded.result.get("credential_id")
            if cred_id and cred_id in self.credentials:
                return EffectOutcome(
                    state="succeeded",
                    provider_handle=cred_id,
                    result={
                        **recorded.result,
                        "found": True,
                        "applied": True,
                        "recovered_from": "unknown",
                    },
                )
            return EffectOutcome(
                state="succeeded",
                provider_handle=recorded.provider_handle,
                result={
                    **recorded.result,
                    "found": True,
                    "applied": True,
                    "recovered_from": "unknown",
                },
            )
        return recorded.model_copy(
            update={"result": {**recorded.result, "found": True, "applied": True}}
        )

    async def list_active_resources(self, *, instance_id: str) -> ActiveResources:
        """List live VMs, active commands, and unrevoked credentials."""
        return ActiveResources(
            sandbox_vm_ids=sorted(
                vm_id
                for vm_id, vm in self.sandboxes.items()
                if vm["instance_id"] == instance_id and not vm["destroyed"]
            ),
            command_handles=sorted(
                handle
                for handle, cmd in self.commands.items()
                if cmd["instance_id"] == instance_id and not cmd["terminated"]
            ),
            credential_ids=sorted(
                cred_id
                for cred_id, cred in self.credentials.items()
                if cred["instance_id"] == instance_id and not cred["revoked"]
            ),
        )


__all__ = [
    "ActiveResources",
    "DeterministicFakeProvider",
    "EffectOutcome",
    "EffectProvider",
    "failed_outcome",
    "unknown_timeout_outcome",
]
