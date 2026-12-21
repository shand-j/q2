"""Typed domain errors for the PRD-008 inference adapter."""

from __future__ import annotations

from qaas.contracts.common import ErrorClass


class InferenceError(Exception):
    """Base error for inference operations with a stable machine code."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "inference_error",
        error_class: ErrorClass = ErrorClass.PRODUCT_FAILURE,
        retryable: bool = False,
        finish_class: str | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.error_class = error_class
        self.retryable = retryable
        self.finish_class = finish_class


class RouteDisabledError(InferenceError):
    """Raised when the profile or kill switch disables inference."""

    def __init__(self, message: str = "inference is disabled") -> None:
        super().__init__(
            message,
            code="route_disabled",
            error_class=ErrorClass.SECURITY_SIGNAL,
            finish_class="killed",
        )


class UnauthorizedRouteError(InferenceError):
    """Raised when a caller attempts to override the resolved route."""

    def __init__(self, message: str = "caller route override rejected") -> None:
        super().__init__(
            message,
            code="unauthorized_route",
            error_class=ErrorClass.SECURITY_SIGNAL,
            finish_class="security_denial",
        )


class DataClassDeniedError(InferenceError):
    """Raised when the payload data class is not approved."""

    def __init__(self, message: str = "data class denied for inference") -> None:
        super().__init__(
            message,
            code="data_class_denied",
            error_class=ErrorClass.SECURITY_SIGNAL,
            finish_class="security_denial",
        )


class ResidencyDeniedError(InferenceError):
    """Raised when the route residency does not match the instance policy."""

    def __init__(self, message: str = "route residency denied") -> None:
        super().__init__(
            message,
            code="residency_denied",
            error_class=ErrorClass.SECURITY_SIGNAL,
            finish_class="security_denial",
        )


class BudgetExceededError(InferenceError):
    """Raised when a budget ceiling would be exceeded."""

    def __init__(self, message: str = "inference budget exceeded") -> None:
        super().__init__(
            message,
            code="budget_exceeded",
            error_class=ErrorClass.PRODUCT_FAILURE,
            retryable=False,
            finish_class="budget_exceeded",
        )


class ProviderError(InferenceError):
    """Raised when the provider returns a retryable or non-retryable failure."""

    attempt_count: int = 0

    def __init__(
        self,
        message: str,
        *,
        retryable: bool = False,
        finish_class: str | None = None,
    ) -> None:
        resolved_finish = finish_class or (
            "provider_failure" if retryable else "malformed_response"
        )
        super().__init__(
            message,
            code="provider_error",
            error_class=(
                ErrorClass.INFRASTRUCTURE_FAILURE
                if retryable
                else ErrorClass.PRODUCT_FAILURE
            ),
            retryable=retryable,
            finish_class=resolved_finish,
        )


class SchemaValidationError(InferenceError):
    """Raised when structured output does not conform to the declared schema."""

    def __init__(self, message: str) -> None:
        super().__init__(
            message,
            code="schema_validation_failed",
            error_class=ErrorClass.PRODUCT_FAILURE,
            retryable=False,
            finish_class="malformed_response",
        )
