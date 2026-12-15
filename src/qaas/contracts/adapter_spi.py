"""Pydantic models and deterministic reference adapter for the Adapter SPI v1."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import Field

from qaas.contracts.common import (
    CONTRACT_VERSION,
    SCHEMA_VERSION_RE,
    ContractModel,
    ContractVersion,
    ErrorClass,
    Identifier,
    JsonInt,
    RunState,
    Sha256Digest,
    UtcTimestamp,
)
from qaas.contracts.state_machine import RunStateMachine, default_state_machine


class IdempotencyIdentity(ContractModel):
    """Original idempotency identity propagated across all adapter calls."""

    instance_id: Identifier
    run_id: Identifier
    attempt: JsonInt = Field(ge=1)
    shard_id: str | None = None
    idempotency_key: str = Field(min_length=8, max_length=256)
    request_sha256: Sha256Digest | None = None


class Deadline(ContractModel):
    """Activity timeout and optional absolute deadline."""

    timeout_seconds: JsonInt = Field(ge=1)
    deadline_at: UtcTimestamp | None = None


class StartRequest(ContractModel):
    """Idempotent adapter start request."""

    contract_version: ContractVersion
    identity: IdempotencyIdentity
    deadline: Deadline
    payload: dict[str, Any]


class StatusRequest(ContractModel):
    """Read-only status query by original identity."""

    contract_version: ContractVersion
    identity: IdempotencyIdentity
    provider_handle: str | None = None


class CancelRequest(ContractModel):
    """Idempotent cancellation request with TERM grace period."""

    contract_version: ContractVersion
    identity: IdempotencyIdentity
    reason: str = Field(min_length=1)
    term_grace_seconds: JsonInt = Field(ge=0)


class ReconcileRequest(ContractModel):
    """Unknown-outcome reconciliation by original idempotency identity."""

    contract_version: ContractVersion
    identity: IdempotencyIdentity
    provider_handle: str | None = None
    reason: str = Field(min_length=1)


class AdapterError(ContractModel):
    """Classified, redacted adapter error."""

    error_class: ErrorClass
    code: str = Field(min_length=1)
    message: str = Field(min_length=1)
    retryable: bool
    outcome_unknown: bool
    details_ref: str | None = None


class OperationResult(ContractModel):
    """Uniform result returned by start, status, cancel, and reconcile."""

    contract_version: ContractVersion
    identity: IdempotencyIdentity
    state: Literal[
        "accepted", "running", "waiting", "succeeded", "failed", "cancelled", "unknown"
    ]
    provider_handle: str | None
    accepted_at: UtcTimestamp
    updated_at: UtcTimestamp
    error: AdapterError | None = None


class HealthResult(ContractModel):
    """Adapter readiness and capability report."""

    contract_version: ContractVersion
    healthy: bool
    checked_at: UtcTimestamp
    capabilities: list[str]
    error: AdapterError | None = None


class MajorVersionRejectedError(ValueError):
    """Raised when an adapter receives an unsupported contract major version."""


def check_adapter_version(version: str) -> None:
    """Reject contract versions outside major version 1 before side effects.

    Args:
        version: Candidate contract version string.

    Raises:
        MajorVersionRejectedError: If ``version`` is not ``1.x.y``.
    """
    if not SCHEMA_VERSION_RE.match(version):
        msg = f"unsupported_schema_major: {version}"
        raise MajorVersionRejectedError(msg)


class InMemoryIdempotentAdapter:
    """Deterministic reference adapter enforcing SPI idempotency and state rules.

    Used by the adapter contract suite (AT-001-03) to verify that orchestration
    and execution adapters share identical duplicate-start, conflict, timeout,
    cancellation, and unknown-outcome reconciliation semantics.
    """

    def __init__(
        self, adapter_kind: str, machine: RunStateMachine | None = None
    ) -> None:
        """Initialize an empty adapter ledger.

        Args:
            adapter_kind: Adapter name (for example ``orchestration`` or ``execution``).
            machine: Optional run state machine override.
        """
        self.adapter_kind = adapter_kind
        self.machine = machine or default_state_machine()
        self._by_key: dict[str, OperationResult] = {}
        self._request_hashes: dict[str, str | None] = {}
        self._run_states: dict[str, RunState] = {}
        self.side_effect_count = 0

    def start(self, request: StartRequest) -> OperationResult:
        """Start work idempotently, rejecting key reuse with a different payload.

        Args:
            request: Validated start request.

        Returns:
            The original or newly created operation result.

        Raises:
            MajorVersionRejectedError: If the contract major is unsupported.
        """
        check_adapter_version(request.contract_version)
        key = self._scoped_key(request.identity)
        if key in self._by_key:
            if self._request_hashes[key] != request.identity.request_sha256:
                now = _now()
                return OperationResult(
                    contract_version=request.contract_version,
                    identity=request.identity,
                    state="failed",
                    provider_handle=self._by_key[key].provider_handle,
                    accepted_at=self._by_key[key].accepted_at,
                    updated_at=now,
                    error=AdapterError(
                        error_class=ErrorClass.SECURITY_SIGNAL,
                        code="idempotency_conflict",
                        message=(
                            "idempotency_key reused with a different request digest"
                        ),
                        retryable=False,
                        outcome_unknown=False,
                    ),
                )
            return self._by_key[key]

        self.side_effect_count += 1
        now = _now()
        simulate_timeout = bool(request.payload.get("simulate_timeout", False))
        handle = f"{self.adapter_kind}-{self.side_effect_count:04d}"
        if simulate_timeout:
            result = OperationResult(
                contract_version=request.contract_version,
                identity=request.identity,
                state="unknown",
                provider_handle=handle,
                accepted_at=now,
                updated_at=now,
                error=AdapterError(
                    error_class=ErrorClass.UNKNOWN,
                    code="provider_timeout",
                    message="provider timed out after possible application",
                    retryable=False,
                    outcome_unknown=True,
                ),
            )
        else:
            result = OperationResult(
                contract_version=request.contract_version,
                identity=request.identity,
                state="accepted",
                provider_handle=handle,
                accepted_at=now,
                updated_at=now,
            )
        self._by_key[key] = result
        self._request_hashes[key] = request.identity.request_sha256
        if request.identity.shard_id is None:
            self._run_states[request.identity.run_id] = RunState.REQUESTED
        return result

    def status(self, request: StatusRequest) -> OperationResult:
        """Return the recorded operation status without mutating state."""
        check_adapter_version(request.contract_version)
        key = self._scoped_key(request.identity)
        if key not in self._by_key:
            return self._missing(request.contract_version, request.identity)
        return self._by_key[key]

    def cancel(self, request: CancelRequest) -> OperationResult:
        """Cancel active work idempotently and transition the run to CANCELLED."""
        check_adapter_version(request.contract_version)
        key = self._scoped_key(request.identity)
        existing = self._by_key.get(key)
        now = _now()
        if existing and existing.state == "cancelled":
            return existing
        result = OperationResult(
            contract_version=request.contract_version,
            identity=request.identity,
            state="cancelled",
            provider_handle=existing.provider_handle if existing else None,
            accepted_at=existing.accepted_at if existing else now,
            updated_at=now,
        )
        self._by_key[key] = result
        if request.identity.shard_id is None:
            self._run_states[request.identity.run_id] = RunState.CANCELLED
        return result

    def reconcile(self, request: ReconcileRequest) -> OperationResult:
        """Resolve an unknown outcome by original idempotency identity."""
        check_adapter_version(request.contract_version)
        key = self._scoped_key(request.identity)
        existing = self._by_key.get(key)
        if existing is None:
            return self._missing(request.contract_version, request.identity)
        if existing.state != "unknown":
            return existing
        resolved = existing.model_copy(
            update={
                "state": "accepted",
                "updated_at": _now(),
                "error": None,
            }
        )
        self._by_key[key] = resolved
        return resolved

    def health(self, contract_version: str = CONTRACT_VERSION) -> HealthResult:
        """Return adapter health and supported SPI capabilities."""
        check_adapter_version(contract_version)
        return HealthResult(
            contract_version=contract_version,
            healthy=True,
            checked_at=_now(),
            capabilities=["start", "status", "cancel", "reconcile", "health"],
        )

    def transition_run(self, run_id: str, to_state: RunState, actor: str) -> RunState:
        """Apply a guarded run-state transition for orchestration tests."""
        current = self._run_states[run_id]
        decision = self.machine.evaluate(current, to_state, actor)
        if not decision.allowed:
            msg = decision.reason
            raise ValueError(msg)
        self._run_states[run_id] = to_state
        return to_state

    def _scoped_key(self, identity: IdempotencyIdentity) -> str:
        return (
            f"{identity.instance_id}:{identity.run_id}:"
            f"{identity.attempt}:{identity.shard_id or ''}:{identity.idempotency_key}"
        )

    def _missing(self, version: str, identity: IdempotencyIdentity) -> OperationResult:
        now = _now()
        return OperationResult(
            contract_version=version,
            identity=identity,
            state="unknown",
            provider_handle=None,
            accepted_at=now,
            updated_at=now,
            error=AdapterError(
                error_class=ErrorClass.INFRASTRUCTURE_FAILURE,
                code="operation_not_found",
                message="no operation recorded for original identity",
                retryable=False,
                outcome_unknown=True,
            ),
        )


def _now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


__all__ = [
    "AdapterError",
    "CancelRequest",
    "Deadline",
    "HealthResult",
    "IdempotencyIdentity",
    "InMemoryIdempotentAdapter",
    "MajorVersionRejectedError",
    "OperationResult",
    "ReconcileRequest",
    "StartRequest",
    "StatusRequest",
    "check_adapter_version",
]
