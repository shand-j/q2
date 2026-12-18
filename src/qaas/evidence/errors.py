"""Typed domain errors for the PRD-005 evidence and artifact subsystem."""

from __future__ import annotations

from qaas.contracts.common import ErrorClass


class EvidenceError(Exception):
    """Base error for evidence operations with a stable machine code."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "evidence_error",
        error_class: ErrorClass = ErrorClass.PRODUCT_FAILURE,
        retryable: bool = False,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.error_class = error_class
        self.retryable = retryable


class CrossInstanceAccessError(EvidenceError):
    """Raised when an operation crosses the instance engagement boundary."""

    def __init__(self, message: str = "cross-instance evidence access denied") -> None:
        super().__init__(
            message,
            code="cross_instance_access",
            error_class=ErrorClass.SECURITY_SIGNAL,
        )


class UploadNotFoundError(EvidenceError):
    """Raised when an upload identity or provider handle is unknown."""

    def __init__(self, message: str = "upload session not found") -> None:
        super().__init__(
            message,
            code="upload_not_found",
            error_class=ErrorClass.INFRASTRUCTURE_FAILURE,
        )


class UploadConflictError(EvidenceError):
    """Raised when an idempotency key or artifact identity is reused inconsistently."""

    def __init__(self, message: str) -> None:
        super().__init__(
            message, code="upload_conflict", error_class=ErrorClass.SECURITY_SIGNAL
        )


class UploadStateError(EvidenceError):
    """Raised when an upload cannot accept bytes or finalize in its current state."""

    def __init__(self, message: str, *, code: str = "invalid_upload_state") -> None:
        super().__init__(message, code=code)


class ArtifactTooLargeError(EvidenceError):
    """Raised when an upload or expanded archive exceeds configured byte bounds."""

    def __init__(self, message: str) -> None:
        super().__init__(
            message, code="size_limit_exceeded", error_class=ErrorClass.SECURITY_SIGNAL
        )


class UnsupportedMediaTypeError(EvidenceError):
    """Raised when a declared or sniffed media type is outside the allowlist."""

    def __init__(self, message: str) -> None:
        super().__init__(
            message,
            code="unsupported_media_type",
            error_class=ErrorClass.SECURITY_SIGNAL,
        )


class DigestMismatchError(EvidenceError):
    """Raised when received or stored bytes do not match the declared SHA-256."""

    def __init__(self, message: str) -> None:
        super().__init__(
            message, code="digest_mismatch", error_class=ErrorClass.SECURITY_SIGNAL
        )


class HostileArtifactError(EvidenceError):
    """Raised when hostile content is rejected outright during inspection."""

    def __init__(self, message: str, *, code: str = "hostile_artifact") -> None:
        super().__init__(message, code=code, error_class=ErrorClass.SECURITY_SIGNAL)


class SecretDetectedError(EvidenceError):
    """Raised when credential material is detected and policy requires quarantine."""

    def __init__(self, message: str) -> None:
        super().__init__(
            message, code="secret_detected", error_class=ErrorClass.SECURITY_SIGNAL
        )


class QuarantinedArtifactError(EvidenceError):
    """Raised when a normal read/export is attempted on a quarantined artifact."""

    def __init__(self, message: str = "artifact is under quarantine") -> None:
        super().__init__(
            message, code="artifact_quarantined", error_class=ErrorClass.SECURITY_SIGNAL
        )


class CompletenessViolationError(EvidenceError):
    """Raised when incomplete evidence is marked complete or used as a pass."""

    def __init__(self, message: str) -> None:
        super().__init__(
            message,
            code="completeness_violation",
            error_class=ErrorClass.SECURITY_SIGNAL,
        )


class EvidenceImmutableError(EvidenceError):
    """Raised when a finalized bundle or verified artifact would be mutated."""

    def __init__(self, message: str) -> None:
        super().__init__(
            message, code="evidence_immutable", error_class=ErrorClass.SECURITY_SIGNAL
        )


class EvidenceNotFoundError(EvidenceError):
    """Raised when a requested run, bundle, artifact, or export does not exist."""

    def __init__(self, message: str = "evidence record not found") -> None:
        super().__init__(
            message,
            code="evidence_not_found",
            error_class=ErrorClass.INFRASTRUCTURE_FAILURE,
        )


class RetentionProtectedError(EvidenceError):
    """Raised when deletion is attempted on held or proposal-referenced evidence."""

    def __init__(self, message: str) -> None:
        super().__init__(
            message, code="retention_protected", error_class=ErrorClass.SECURITY_SIGNAL
        )


class ExportIntegrityError(EvidenceError):
    """Raised when an export or restore fails schema, path, or digest verification."""

    def __init__(self, message: str) -> None:
        super().__init__(
            message,
            code="export_integrity_failure",
            error_class=ErrorClass.SECURITY_SIGNAL,
        )


class ExportRootNotConfiguredError(EvidenceError):
    """Raised when export/restore is attempted without a configured export root."""

    def __init__(self, message: str = "export root is not configured") -> None:
        super().__init__(
            message,
            code="export_root_not_configured",
            error_class=ErrorClass.SECURITY_SIGNAL,
        )
