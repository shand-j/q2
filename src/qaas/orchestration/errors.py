"""Typed fail-closed errors for durable orchestration (PRD-003)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from qaas.contracts.common import ErrorClass

if TYPE_CHECKING:
    from qaas.contracts.adapter_spi import IdempotencyIdentity
    from qaas.orchestration.models import BudgetDecision


class OrchestrationError(Exception):
    """Base error for orchestration failures with a stable machine code."""

    code = "orchestration_error"

    def __init__(self, message: str, *, code: str | None = None) -> None:
        """Initialize the error with a redacted message and optional code."""
        super().__init__(message)
        if code is not None:
            self.code = code
        self.message = message


class CrossInstanceAccessError(OrchestrationError):
    """Raised when a caller or resource crosses an engagement boundary."""

    code = "cross_instance_access_denied"


class UnauthorizedRoleError(OrchestrationError):
    """Raised when an authenticated caller lacks the required instance role."""

    code = "unauthorized_role"


class FailClosedError(OrchestrationError):
    """Raised when a disabled M0/M1 capability (agents/inference) is requested."""

    code = "feature_disabled_fail_closed"


class CleanupUnconfirmedError(OrchestrationError):
    """Raised when external cleanup is unconfirmed and handles are preserved."""

    code = "cleanup_unconfirmed"


class IdempotencyConflictError(OrchestrationError):
    """Raised when an idempotency key is reused with a different request digest."""

    code = "idempotency_conflict"


class InvalidTransitionError(OrchestrationError):
    """Raised when a run-state transition violates the v1 state machine."""

    code = "invalid_state_transition"


class InvalidPayloadError(OrchestrationError):
    """Raised when an SPI request payload violates the canonical JSON schema."""

    code = "invalid_start_payload"


class RunNotFoundError(OrchestrationError):
    """Raised when the requested run does not exist in the caller's instance."""

    code = "run_not_found"


class EffectNotFoundError(OrchestrationError):
    """Raised when a side-effect ledger entry does not exist."""

    code = "side_effect_not_found"


class EffectInProgressError(OrchestrationError):
    """Raised when a duplicate caller arrives while an effect lease is active."""

    code = "side_effect_in_progress"


class UnknownOutcomeError(OrchestrationError):
    """Raised when an effect has an unknown outcome and must reconcile first."""

    code = "unknown_outcome_reconcile_required"

    def __init__(
        self, message: str, *, identity: IdempotencyIdentity | None = None
    ) -> None:
        """Initialize with the original identity requiring reconciliation."""
        super().__init__(message)
        self.identity = identity


class BudgetExceededError(OrchestrationError):
    """Raised before an external effect that would exceed a hard budget."""

    code = "budget_exceeded"

    def __init__(self, decision: BudgetDecision) -> None:
        """Initialize from the denying budget decision."""
        exhausted = ", ".join(decision.exhausted)
        super().__init__(f"budget exceeded: {exhausted} ({decision.reason})")
        self.decision = decision


class RepeatedFailureSignatureError(OrchestrationError):
    """Raised when a repair loop repeats an identical failure signature."""

    code = "repeated_failure_signature"

    def __init__(self, signature: str, occurrences: int) -> None:
        """Initialize with the repeated signature and occurrence count."""
        super().__init__(
            f"repeated failure signature {signature} seen {occurrences} times"
        )
        self.signature = signature
        self.occurrences = occurrences


class ProviderTimeoutError(OrchestrationError):
    """Raised by a provider boundary when an operation may have been applied."""

    code = "provider_timeout_unknown_outcome"


class ProfileResolutionError(OrchestrationError):
    """Raised when the broker's signed runner profile digest cannot be resolved."""

    code = "profile_digest_unresolved"

    def __init__(
        self,
        message: str,
        *,
        error_class: ErrorClass = ErrorClass.INFRASTRUCTURE_FAILURE,
        retryable: bool = True,
        code: str | None = None,
    ) -> None:
        """Initialize with classified error taxonomy and retry eligibility."""
        super().__init__(message, code=code)
        self.error_class = error_class
        self.retryable = retryable


__all__ = [
    "BudgetExceededError",
    "CleanupUnconfirmedError",
    "CrossInstanceAccessError",
    "EffectInProgressError",
    "EffectNotFoundError",
    "FailClosedError",
    "IdempotencyConflictError",
    "InvalidPayloadError",
    "InvalidTransitionError",
    "OrchestrationError",
    "ProfileResolutionError",
    "ProviderTimeoutError",
    "RepeatedFailureSignatureError",
    "RunNotFoundError",
    "UnauthorizedRoleError",
    "UnknownOutcomeError",
]
