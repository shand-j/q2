"""Fail-closed error taxonomy for the PRD-006 event gateway."""

from __future__ import annotations


class EventsError(Exception):
    """Base error carrying a stable machine code, HTTP status, and retryability."""

    code = "events_error"
    status_code = 400

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        retryable: bool = False,
    ) -> None:
        """Initialize with a safe, secret-free diagnostic message."""
        super().__init__(message)
        if code is not None:
            self.code = code
        self.retryable = retryable


class EventAuthenticationError(EventsError):
    """Signature, token, or timestamp verification failed."""

    code = "event_authentication_failed"
    status_code = 401


class EventForbiddenError(EventsError):
    """Authenticated caller or source is not permitted for this action."""

    code = "event_forbidden"
    status_code = 403


class CrossInstanceEventError(EventForbiddenError):
    """Event or caller crosses the single-engagement instance boundary."""

    code = "cross_instance_event"


class SourceDisabledError(EventForbiddenError):
    """Source connection is disabled by its kill switch."""

    code = "source_disabled"


class EventScopeDeniedError(EventForbiddenError):
    """Event targets a repository, project, event type, or environment out of scope."""

    code = "event_scope_denied"


class ReplayUnauthorizedError(EventForbiddenError):
    """Caller lacks authenticated consultant replay authorization."""

    code = "replay_unauthorized"


class EventNotFoundError(EventsError):
    """Requested event or schedule does not exist in this instance."""

    code = "event_not_found"
    status_code = 404


class EventConflictError(EventsError):
    """Idempotency or delivery identity was reused with conflicting content."""

    code = "event_idempotency_conflict"
    status_code = 409


class EventPayloadTooLargeError(EventsError):
    """Payload exceeds the configured bounded body size."""

    code = "payload_too_large"
    status_code = 413


class EventMediaTypeError(EventsError):
    """Content-Type is not an accepted JSON media type."""

    code = "unsupported_media_type"
    status_code = 415


class EventPayloadValidationError(EventsError):
    """Payload is malformed JSON or violates the provider/event schema."""

    code = "event_payload_invalid"
    status_code = 422


class EventMappingError(EventsError):
    """Payload cannot be normalized into a supported canonical event."""

    code = "event_mapping_failed"
    status_code = 422


class EventPolicyDeniedError(EventForbiddenError):
    """Current deterministic event policy denies the requested action."""

    code = "event_policy_denied"


class EventRateLimitedError(EventsError):
    """Per-source or per-instance rate ceiling exceeded."""

    code = "rate_limited"
    status_code = 429

    def __init__(
        self,
        message: str,
        *,
        retry_after_seconds: float = 1.0,
        retryable: bool = True,
    ) -> None:
        """Initialize with the computed ``Retry-After`` hint in seconds."""
        super().__init__(message, retryable=retryable)
        self.retry_after_seconds = max(0.1, retry_after_seconds)


__all__ = [
    "CrossInstanceEventError",
    "EventAuthenticationError",
    "EventConflictError",
    "EventForbiddenError",
    "EventMappingError",
    "EventMediaTypeError",
    "EventNotFoundError",
    "EventPayloadTooLargeError",
    "EventPayloadValidationError",
    "EventPolicyDeniedError",
    "EventRateLimitedError",
    "EventScopeDeniedError",
    "EventsError",
    "ReplayUnauthorizedError",
    "SourceDisabledError",
]
