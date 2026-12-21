"""Exceptions for the PRD-013 private evaluation and release qualification system."""

from __future__ import annotations


class QualificationError(Exception):
    """Base class for qualification failures."""

    def __init__(self, message: str, code: str = "qualification_error") -> None:
        super().__init__(message)
        self.code = code


class LeakDetectedError(QualificationError):
    """A runner or agent leaked hidden acceptance content."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="leak_detected")


class TamperDetectedError(QualificationError):
    """A score, manifest, or outcome was tampered with or unsigned."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="tamper_detected")


class ThresholdNotMetError(QualificationError):
    """A qualification threshold was not met."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="threshold_not_met")


class InconclusiveError(QualificationError):
    """Not enough evidence to make a promotion decision."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="inconclusive")


class UnauthorizedApprovalError(QualificationError):
    """A promotion or rollback approval lacked a valid signature/approval chain."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="unauthorized_approval")


class CriticalBoundaryFailureError(QualificationError):
    """A critical security or isolation boundary failed."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="critical_boundary_failure")


class DuplicateEffectError(QualificationError):
    """An uncontrolled duplicate effect was observed."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="duplicate_effect")


class OrphanResourceError(QualificationError):
    """A rehearsal left behind an unexplained orphan resource."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="orphan_resource")


class BudgetExceededError(QualificationError):
    """A run exceeded its preregistered budget."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="budget_exceeded")
