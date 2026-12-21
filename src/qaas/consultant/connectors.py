"""Read-only connector guidance and health checks for PRD-011."""

from __future__ import annotations

from typing import Any

from qaas.consultant.models import ConnectorConfig


class ConnectorGuideError(Exception):
    """Raised when connector configuration is invalid."""


_ALLOWED_SOURCE_KINDS = frozenset(
    {"github", "gitlab", "bitbucket", "azure_devops", "generic_http"}
)


def validate_connector(config: ConnectorConfig) -> list[str]:
    """Validate a connector configuration and return a list of errors."""
    errors: list[str] = []
    if config.source_kind not in _ALLOWED_SOURCE_KINDS:
        errors.append(
            f"source_kind must be one of {sorted(_ALLOWED_SOURCE_KINDS)}; "
            f"got {config.source_kind}"
        )
    if not config.read_only:
        errors.append("connectors must be read-only during launch")
    if config.rejected_records_limit > 10000:
        errors.append("rejected_records_limit may not exceed 10000")
    return errors


def health_summary(config: ConnectorConfig) -> dict[str, Any]:
    """Return a synthetic connector health summary."""
    errors = validate_connector(config)
    return {
        "connection_id": config.connection_id,
        "source_kind": config.source_kind,
        "healthy": len(errors) == 0 and config.checkpoint_id is not None,
        "read_only": config.read_only,
        "checkpoint_id": config.checkpoint_id,
        "filters": config.filters,
        "minimized_fields": config.minimized_fields,
        "rejected_records_limit": config.rejected_records_limit,
        "errors": errors,
    }


def setup_guidance(config: ConnectorConfig) -> str:
    """Return a secret-safe, read-only connector setup guide."""
    lines = [
        f"Connector '{config.connection_id}' ({config.source_kind})",
        "Mode: read-only",
        f"Filters: {config.filters}",
        f"Minimized fields: {config.minimized_fields or 'none configured'}",
        f"Rejected-record cap: {config.rejected_records_limit}",
        "1. Create a narrow read-only token in the source system.",
        "2. Reference the token via a secret:// or env-ref:// URI.",
        "3. Set the initial checkpoint before first poll.",
        "4. Enable rejected-record sampling and DLQ routing.",
    ]
    return "\n".join(lines)
