"""Shared enums, scalar patterns, and base model for QaaS v1 contracts."""

from __future__ import annotations

import math
import re
from datetime import datetime
from enum import StrEnum
from typing import Annotated, Any
from urllib.parse import urlsplit

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    StringConstraints,
)

CONTRACT_MAJOR = 1
CONTRACT_VERSION = "1.1.0"

IDENTIFIER_PATTERN = (
    r"^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    r"|[0-7][0-9A-HJKMNP-TV-Z]{25})$"
)
DIGEST_PATTERN = r"^sha256:[0-9a-f]{64}$"
PINNED_IMAGE_PATTERN = (
    r"^[a-z0-9][a-z0-9._/-]*(?::[0-9]+)?(?:/[a-z0-9._-]+)+@sha256:[0-9a-f]{64}$"
)
TIMESTAMP_PATTERN = (
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|\+00:00)$"
)
SCHEMA_VERSION_PATTERN = r"^1\.[0-9]+\.[0-9]+$"
SEMVER_PATTERN = r"^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$"
GIT_REVISION_PATTERN = r"^[0-9a-f]{40}$"
SECRET_REF_PATTERN = r"^(secret|vault|env-ref)://[a-zA-Z0-9._/-]+$"

SCHEMA_VERSION_RE = re.compile(SCHEMA_VERSION_PATTERN)
DIGEST_RE = re.compile(DIGEST_PATTERN)
PINNED_IMAGE_RE = re.compile(PINNED_IMAGE_PATTERN)
TIMESTAMP_RE = re.compile(TIMESTAMP_PATTERN)
URI_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*$")

METADATA_HOSTS = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "100.100.100.200",
        "168.63.129.16",
        "fd00:ec2::254",
        "metadata.google.internal",
        "metadata.google",
        "instance-data",
        "instance-data.ec2.internal",
        "metadata",
    }
)
PROVIDER_CONTROL_HOSTS = frozenset(
    {
        "api.railway.app",
        "backboard.railway.app",
        "kubernetes.default",
        "kubernetes.default.svc",
        "kubernetes.default.svc.cluster.local",
    }
)


class RunStatus(StrEnum):
    """Terminal run classification."""

    PASSED = "passed"
    FAILED = "failed"
    INFRASTRUCTURE_FAILED = "infrastructure_failed"
    CANCELLED = "cancelled"
    QUARANTINED = "quarantined"
    INCOMPLETE = "incomplete"


class ShardStatus(StrEnum):
    """Terminal shard classification."""

    PASSED = "passed"
    FAILED = "failed"
    INFRASTRUCTURE_FAILED = "infrastructure_failed"
    CANCELLED = "cancelled"
    QUARANTINED = "quarantined"
    INCOMPLETE = "incomplete"


class TerminalClassification(StrEnum):
    """Normalized terminal classification shared by runs and shards."""

    PASSED = "passed"
    FAILED = "failed"
    INFRASTRUCTURE_FAILED = "infrastructure_failed"
    CANCELLED = "cancelled"
    QUARANTINED = "quarantined"
    INCOMPLETE = "incomplete"


class ErrorClass(StrEnum):
    """Adapter and workflow failure taxonomy."""

    PROVIDER_THROTTLE = "provider_throttle"
    MALFORMED_RESPONSE = "malformed_response"
    INFRASTRUCTURE_FAILURE = "infrastructure_failure"
    PRODUCT_FAILURE = "product_failure"
    TEST_FAILURE = "test_failure"
    MISSING_CONTEXT = "missing_context"
    SECURITY_SIGNAL = "security_signal"
    UNKNOWN = "unknown"


class RunState(StrEnum):
    """Thirteen-state durable run state machine."""

    REQUESTED = "REQUESTED"
    POLICY_CHECKED = "POLICY_CHECKED"
    PROVISIONING = "PROVISIONING"
    AUTHORING = "AUTHORING"
    EXECUTING = "EXECUTING"
    EVALUATING = "EVALUATING"
    WAITING_APPROVAL = "WAITING_APPROVAL"
    WAITING_CAPACITY = "WAITING_CAPACITY"
    PROPOSED = "PROPOSED"
    REJECTED = "REJECTED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    QUARANTINED = "QUARANTINED"


class NetworkIsolation(StrEnum):
    """Railway Sandbox network isolation mode."""

    ISOLATED = "ISOLATED"
    PRIVATE = "PRIVATE"


class ResourceSize(StrEnum):
    """Sandbox VM resource size class."""

    SMALL = "small"
    MEDIUM = "medium"
    LARGE = "large"
    XLARGE = "xlarge"


class DataClassification(StrEnum):
    """Payload and artifact data classification."""

    SYNTHETIC = "synthetic"
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"


class EnvironmentClass(StrEnum):
    """Target environment class for sandboxed execution (never production)."""

    EPHEMERAL_NONPROD = "ephemeral-nonprod"
    INSTANCE_LOCAL_INTEGRATION = "instance-local-integration"
    EPHEMERAL = "ephemeral"
    STAGING = "staging"
    SYNTHETIC = "synthetic"


def parse_utc_timestamp(value: str) -> datetime:
    """Parse and validate an RFC 3339 UTC timestamp.

    Args:
        value: Candidate timestamp string.

    Returns:
        Timezone-aware UTC datetime.

    Raises:
        ValueError: If the value is not a valid RFC 3339 UTC timestamp.
    """
    if not isinstance(value, str) or not TIMESTAMP_RE.match(value):
        msg = "timestamp must be RFC 3339 UTC (ending in Z or +00:00)"
        raise ValueError(msg)
    normalized = value.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        msg = "timestamp is not a valid calendar date-time"
        raise ValueError(msg) from exc
    offset = parsed.utcoffset()
    if offset is None or offset.total_seconds() != 0:
        msg = "timestamp must be in UTC"
        raise ValueError(msg)
    return parsed


def _check_utc_timestamp(value: str) -> str:
    parse_utc_timestamp(value)
    return value


def _parse_json_int(value: Any) -> int:
    """Accept JSON integers (and integral floats), rejecting booleans and strings."""
    if isinstance(value, bool):
        msg = "expected integer, got boolean"
        raise ValueError(msg)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value) or not value.is_integer():
            msg = "expected integer"
            raise ValueError(msg)
        return int(value)
    msg = f"expected integer, got {type(value).__name__}"
    raise ValueError(msg)


def _check_uri(value: str) -> str:
    """Validate an RFC 3986 URI without mutating its wire representation."""
    if not value or any(ord(c) <= 0x20 or ord(c) == 0x7F for c in value):
        msg = "value must be a valid URI without whitespace or control characters"
        raise ValueError(msg)
    parts = urlsplit(value)
    if not parts.scheme or not URI_SCHEME_RE.match(parts.scheme):
        msg = "value must be a valid URI with a scheme"
        raise ValueError(msg)
    if parts.scheme.lower() in {"http", "https"} and not parts.hostname:
        msg = "HTTP(S) URI must include a host"
        raise ValueError(msg)
    try:
        _ = parts.port
    except ValueError as exc:
        msg = "URI port is invalid"
        raise ValueError(msg) from exc
    return value


def is_forbidden_control_or_metadata_host(host: str) -> bool:
    """Return True for cloud metadata IPs/hostnames and provider control APIs."""
    normalized = host.strip().lower().rstrip(".")
    if normalized in METADATA_HOSTS or normalized in PROVIDER_CONTROL_HOSTS:
        return True
    return normalized.startswith("metadata.") and normalized.endswith(
        ".google.internal"
    )


def validate_schema_major(value: str) -> str:
    """Validate that a contract schema version belongs to major version 1.

    Args:
        value: Candidate semantic version string.

    Returns:
        The validated version string.

    Raises:
        ValueError: If the version is malformed or has an unsupported major.
    """
    if not SCHEMA_VERSION_RE.match(value):
        msg = f"unsupported_schema_major: expected 1.x.y, got {value!r}"
        raise ValueError(msg)
    return value


Identifier = Annotated[str, StringConstraints(pattern=IDENTIFIER_PATTERN)]
Sha256Digest = Annotated[str, StringConstraints(pattern=DIGEST_PATTERN)]
PinnedImage = Annotated[str, StringConstraints(pattern=PINNED_IMAGE_PATTERN)]
ContractVersion = Annotated[str, StringConstraints(pattern=SCHEMA_VERSION_PATTERN)]
SemVer = Annotated[str, StringConstraints(pattern=SEMVER_PATTERN)]
GitRevision = Annotated[str, StringConstraints(pattern=GIT_REVISION_PATTERN)]
SecretRef = Annotated[str, StringConstraints(pattern=SECRET_REF_PATTERN)]
JsonInt = Annotated[int, BeforeValidator(_parse_json_int)]
PortInt = Annotated[int, BeforeValidator(_parse_json_int), Field(ge=1, le=65535)]
StrictBool = Annotated[bool, Field(strict=True)]
UriString = Annotated[
    str,
    StringConstraints(min_length=1, max_length=512),
    AfterValidator(_check_uri),
]
UtcTimestamp = Annotated[
    str,
    StringConstraints(pattern=TIMESTAMP_PATTERN),
    AfterValidator(_check_utc_timestamp),
]


class ContractModel(BaseModel):
    """Base model enforcing closed objects for all QaaS v1 contracts."""

    model_config = ConfigDict(extra="forbid")
