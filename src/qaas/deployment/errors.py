"""Exception hierarchy for PRD-002 instance deployment and lifecycle."""

from __future__ import annotations

from qaas.contracts.redaction import redact_text


class DeploymentError(Exception):
    """Base class for redacted deployment errors."""

    code = "deployment_error"

    def __init__(self, message: str, *, secrets: tuple[str, ...] = ()) -> None:
        """Initialize a redacted deployment error."""
        self.safe_message = redact_text(message, secrets)
        super().__init__(self.safe_message)


class ConfigValidationError(DeploymentError):
    """Raised when InstanceConfig or blueprint inputs fail validation."""

    code = "config_validation_error"


class PlaintextSecretError(ConfigValidationError):
    """Raised when a literal credential is supplied instead of a secret reference."""

    code = "plaintext_secret_forbidden"


class CrossEngagementError(ConfigValidationError):
    """Raised when a resource, destination, or credential belongs to another tenant."""

    code = "cross_engagement_reference"


class BlueprintEvaluationError(ConfigValidationError):
    """Raised when the Railway TypeScript blueprint fails static or graph validation."""

    code = "blueprint_evaluation_error"


class ImageVerificationError(ConfigValidationError):
    """Raised when an image is not digest-pinned or lacks an approved signature."""

    code = "image_verification_error"


class PreflightFailedError(DeploymentError):
    """Raised when read-only preflight rejects activation before resource creation."""

    code = "preflight_failed"

    def __init__(self, message: str, *, report_id: str | None = None) -> None:
        """Initialize with an optional preflight report identifier."""
        self.report_id = report_id
        super().__init__(message)


class MissingScopedTokenError(DeploymentError):
    """Raised when live Railway execution lacks a scoped token."""

    code = "missing_scoped_token"


class PlanApprovalError(DeploymentError):
    """Raised when a saved plan is unapproved, tampered, or mismatched."""

    code = "plan_approval_error"


class DestructiveChangeError(PlanApprovalError):
    """Raised when a destructive plan lacks explicit destructive approval."""

    code = "destructive_change_unapproved"


class FeatureFlagEscalationError(DeploymentError):
    """Raised when upgrade or rollback attempts to broaden disabled feature flags."""

    code = "feature_flag_escalation"


class DeploymentVerificationError(DeploymentError):
    """Raised when a submitted deployment fails to reach SUCCESS by ID."""

    code = "deployment_verification_error"


class InventorySignatureError(DeploymentError):
    """Raised when a signed resource inventory fails verification or coverage."""

    code = "inventory_signature_error"


class TeardownVerificationError(DeploymentError):
    """Raised when teardown leaves orphaned Railway resources."""

    code = "teardown_orphans_remaining"
