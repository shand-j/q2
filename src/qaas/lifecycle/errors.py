"""Lifecycle-specific errors with machine-readable codes."""

from __future__ import annotations


class LifecycleError(Exception):
    """Base for PRD-014 lifecycle errors."""

    def __init__(self, message: str, code: str = "lifecycle_error") -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class LifecycleNotAuthorizedError(LifecycleError):
    """Caller lacks the role/approval for this lifecycle operation."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="lifecycle_not_authorized")


class LifecycleStateError(LifecycleError):
    """Operation not permitted in current engagement state."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="lifecycle_state_error")


class ExportIntegrityError(LifecycleError):
    """Manifest or payload digest verification failed."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="export_integrity_error")


class RestoreVerificationError(LifecycleError):
    """Restore rehearsal found a blocking discrepancy."""

    def __init__(self, message: str, discrepancies: list[str] | None = None) -> None:
        super().__init__(message, code="restore_verification_error")
        self.discrepancies = discrepancies or []


class HandoverNotReadyError(LifecycleError):
    """Handover package cannot be built until prerequisites pass."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="handover_not_ready")


class ClosureNotCompleteError(LifecycleError):
    """Closure cannot finish because required steps or approvals are missing."""

    def __init__(self, message: str, blockers: list[str] | None = None) -> None:
        super().__init__(message, code="closure_not_complete")
        self.blockers = blockers or []


class OrphanResourceError(LifecycleError):
    """Teardown found unexplained residual resources."""

    def __init__(self, message: str, residuals: list[str] | None = None) -> None:
        super().__init__(message, code="orphan_resource_error")
        self.residuals = residuals or []


class EncryptionError(LifecycleError):
    """Export encryption or key handling failed."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="encryption_error")
