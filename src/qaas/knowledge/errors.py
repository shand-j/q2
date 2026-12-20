"""Typed domain errors for PRD-007 ingestion, knowledge, and ContextBundles."""

from __future__ import annotations


class KnowledgeError(Exception):
    """Base error for knowledge operations with stable machine code and HTTP status."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "knowledge_error",
        status_code: int = 400,
        retryable: bool = False,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.status_code = status_code
        self.retryable = retryable


class KnowledgeAuthorizationError(KnowledgeError):
    """Raised when a caller lacks the required stewardship or writer role (403)."""

    def __init__(
        self, message: str = "knowledge operation requires steward role"
    ) -> None:
        super().__init__(message, code="knowledge_forbidden", status_code=403)


class CrossInstanceKnowledgeError(KnowledgeAuthorizationError):
    """Raised when an operation crosses the engagement instance boundary (403)."""

    def __init__(self, message: str = "cross-instance knowledge access denied") -> None:
        super().__init__(message)
        self.code = "cross_instance_access"


class KnowledgeNotFoundError(KnowledgeError):
    """Raised when a knowledge record, bundle, or export is missing (404)."""

    def __init__(self, message: str = "knowledge record not found") -> None:
        super().__init__(message, code="knowledge_not_found", status_code=404)


class KnowledgeConflictError(KnowledgeError):
    """Raised on version, digest, or optimistic-checkpoint conflicts (409)."""

    def __init__(self, message: str, *, code: str = "knowledge_conflict") -> None:
        super().__init__(message, code=code, status_code=409)


class KnowledgeValidationError(KnowledgeError):
    """Raised when a knowledge write or query violates contract invariants (422)."""

    def __init__(self, message: str, *, code: str = "knowledge_invalid") -> None:
        super().__init__(message, code=code, status_code=422)


class KnowledgeImmutableError(KnowledgeAuthorizationError):
    """Raised when a caller attempts to mutate an immutable observation or bundle."""

    def __init__(self, message: str = "knowledge record is immutable") -> None:
        super().__init__(message)
        self.code = "knowledge_immutable"


class EmbeddingRouteUnavailableError(KnowledgeError):
    """Raised when semantic/hybrid retrieval is requested without an approved route."""

    def __init__(self, message: str = "embedding route is not configured") -> None:
        super().__init__(message, code="embedding_route_unavailable", status_code=503)


class KnowledgeExportError(KnowledgeError):
    """Raised when knowledge export or restore fails integrity or path checks."""

    def __init__(self, message: str, *, code: str = "export_integrity_failure") -> None:
        super().__init__(message, code=code, status_code=422)


class ExportRootNotConfiguredError(KnowledgeExportError):
    """Raised when export/restore is attempted without ``QAAS_EXPORT_ROOT``."""

    def __init__(self, message: str = "export root is not configured") -> None:
        super().__init__(message, code="export_root_not_configured")


__all__ = [
    "CrossInstanceKnowledgeError",
    "EmbeddingRouteUnavailableError",
    "ExportRootNotConfiguredError",
    "KnowledgeAuthorizationError",
    "KnowledgeConflictError",
    "KnowledgeError",
    "KnowledgeExportError",
    "KnowledgeImmutableError",
    "KnowledgeNotFoundError",
    "KnowledgeValidationError",
]
