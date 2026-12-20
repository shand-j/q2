"""Typed errors for PRD-012 operations, telemetry, and economics."""

from __future__ import annotations


class OpsError(Exception):
    """Base error carrying a stable machine-readable code."""

    def __init__(self, message: str, *, code: str = "ops_error") -> None:
        super().__init__(message)
        self.code = code


class CrossInstanceOpsError(OpsError):
    """Raised when an operation references a foreign engagement instance."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="cross_instance_access")


class TelemetryUnavailableError(OpsError):
    """Raised by a telemetry backend that cannot accept or serve telemetry."""

    def __init__(self, message: str = "telemetry backend unavailable") -> None:
        super().__init__(message, code="telemetry_unavailable")


class TelemetryPolicyError(OpsError):
    """Raised when telemetry content violates approved-metadata policy."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="telemetry_policy_violation")


class AlertPolicyError(OpsError):
    """Raised when an alert or QE work-item action violates ops policy."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="alert_policy_violation")


class RunbookError(OpsError):
    """Base error for runbook loading, authorization, or execution."""

    def __init__(self, message: str, *, code: str = "runbook_error") -> None:
        super().__init__(message, code=code)


class RunbookAuthorizationError(RunbookError):
    """Raised when an operator lacks the least-privilege runbook role."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="runbook_unauthorized")


class RunbookApprovalError(RunbookError):
    """Raised when a destructive runbook step lacks required approval."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="runbook_approval_required")


class RunbookVerificationError(RunbookError):
    """Raised when post-runbook recovery checks fail."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="runbook_recovery_unverified")


class CapacityExceededError(OpsError):
    """Raised when concurrency quotas or durable queue ceilings are full."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="capacity_exceeded")


class WarmPoolUnsafeError(OpsError):
    """Raised when a warm sandbox cannot be proven clean and is discarded."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="warm_pool_unsafe")


class ReconciliationError(OpsError):
    """Raised when health or cost projections fail reconciliation."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="reconciliation_mismatch")


__all__ = [
    "AlertPolicyError",
    "CapacityExceededError",
    "CrossInstanceOpsError",
    "OpsError",
    "ReconciliationError",
    "RunbookApprovalError",
    "RunbookAuthorizationError",
    "RunbookError",
    "RunbookVerificationError",
    "TelemetryPolicyError",
    "TelemetryUnavailableError",
    "WarmPoolUnsafeError",
]
