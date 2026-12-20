"""Provider signature/token verification and strict bounded payload validation."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from datetime import UTC, datetime
from functools import lru_cache
from typing import Any

from fastapi import Request
from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

from qaas.contracts.canonical import sha256_digest
from qaas.contracts.common import parse_utc_timestamp
from qaas.contracts.validation import REPO_ROOT
from qaas.events.errors import (
    EventAuthenticationError,
    EventMediaTypeError,
    EventPayloadTooLargeError,
    EventPayloadValidationError,
)

_HEX_64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_JSON_MEDIA_RE = re.compile(r"^application/(?:[a-z0-9._-]+\+)?json$", re.IGNORECASE)

_PULL_REQUEST_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "required": ["action", "number", "repository", "pull_request"],
    "properties": {
        "action": {"type": "string", "minLength": 1, "maxLength": 64},
        "number": {"type": "integer", "minimum": 1},
        "repository": {"$ref": "#/$defs/repository"},
        "pull_request": {
            "type": "object",
            "required": ["head", "updated_at"],
            "properties": {
                "head": {
                    "type": "object",
                    "required": ["sha"],
                    "properties": {
                        "sha": {"type": "string", "pattern": "^[0-9a-fA-F]{7,64}$"},
                        "ref": {"type": "string"},
                    },
                },
                "base": {"type": "object"},
                "created_at": {"type": "string"},
                "updated_at": {"type": "string"},
                "merged": {"type": "boolean"},
            },
        },
        "sender": {"type": "object"},
        "installation": {"type": "object"},
    },
    "$defs": {
        "repository": {
            "type": "object",
            "required": ["full_name"],
            "properties": {
                "full_name": {"type": "string", "minLength": 1, "maxLength": 512},
                "name": {"type": "string"},
                "private": {"type": "boolean"},
            },
        }
    },
}

_WORKFLOW_RUN_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "required": ["action", "repository", "workflow_run"],
    "properties": {
        "action": {"type": "string", "minLength": 1, "maxLength": 64},
        "repository": {
            "type": "object",
            "required": ["full_name"],
            "properties": {
                "full_name": {"type": "string", "minLength": 1, "maxLength": 512}
            },
        },
        "workflow_run": {
            "type": "object",
            "required": ["id", "head_sha", "updated_at"],
            "properties": {
                "id": {"type": ["integer", "string"]},
                "name": {"type": "string"},
                "status": {"type": "string"},
                "conclusion": {"type": ["string", "null"]},
                "head_sha": {"type": "string", "pattern": "^[0-9a-fA-F]{7,64}$"},
                "head_branch": {"type": "string"},
                "pull_requests": {"type": "array"},
                "created_at": {"type": "string"},
                "updated_at": {"type": "string"},
            },
        },
    },
}

_DEPLOYMENT_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "required": ["repository", "deployment"],
    "properties": {
        "action": {"type": "string"},
        "repository": {
            "type": "object",
            "required": ["full_name"],
            "properties": {
                "full_name": {"type": "string", "minLength": 1, "maxLength": 512}
            },
        },
        "deployment": {
            "type": "object",
            "required": ["id", "sha"],
            "properties": {
                "id": {"type": ["integer", "string"]},
                "sha": {"type": "string", "pattern": "^[0-9a-fA-F]{7,64}$"},
                "environment": {"type": "string", "minLength": 1, "maxLength": 128},
                "updated_at": {"type": "string"},
                "created_at": {"type": "string"},
            },
        },
        "deployment_status": {
            "type": "object",
            "required": ["state", "updated_at"],
            "properties": {
                "state": {"type": "string", "minLength": 1, "maxLength": 64},
                "updated_at": {"type": "string"},
                "created_at": {"type": "string"},
            },
        },
    },
}

_PUSH_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "required": ["repository", "after"],
    "properties": {
        "ref": {"type": "string"},
        "after": {"type": "string", "pattern": "^[0-9a-fA-F]{7,64}$"},
        "repository": {
            "type": "object",
            "required": ["full_name"],
            "properties": {
                "full_name": {"type": "string", "minLength": 1, "maxLength": 512}
            },
        },
        "head_commit": {
            "anyOf": [
                {"type": "null"},
                {
                    "type": "object",
                    "properties": {"timestamp": {"type": "string"}},
                },
            ]
        },
    },
}

_GENERIC_EVENT_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "required": ["event_type"],
    "properties": {
        "event_type": {"type": "string", "minLength": 1, "maxLength": 128},
        "action": {"type": "string", "maxLength": 128},
        "repository": {"type": "string", "minLength": 1, "maxLength": 512},
        "repository_or_project": {"type": "string", "minLength": 1, "maxLength": 512},
        "project": {"type": "string", "minLength": 1, "maxLength": 256},
        "observed_at": {"type": "string"},
        "timestamp": {"type": "string"},
        "subject": {"type": "object"},
        "data": {"type": "object"},
        "payload": {"type": "object"},
    },
}

_CLOUDEVENTS_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "required": ["specversion", "id", "source", "type", "data"],
    "properties": {
        "specversion": {"const": "1.0"},
        "id": {"type": "string", "minLength": 1, "maxLength": 256},
        "source": {"type": "string", "minLength": 1, "maxLength": 512},
        "type": {
            "type": "string",
            "pattern": "^dev\\.cdevents\\.[a-z0-9.-]+\\.v[0-9]+$",
        },
        "subject": {"type": "string", "maxLength": 512},
        "time": {"type": "string"},
        "datacontenttype": {"type": "string"},
        "data": {"type": "object"},
    },
}

_CHECK_RUN_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "required": ["action", "repository", "check_run"],
    "properties": {
        "action": {"type": "string", "minLength": 1, "maxLength": 64},
        "repository": {
            "type": "object",
            "required": ["full_name"],
            "properties": {
                "full_name": {"type": "string", "minLength": 1, "maxLength": 512}
            },
        },
        "check_run": {
            "type": "object",
            "required": ["id", "head_sha", "updated_at"],
            "properties": {
                "id": {"type": ["integer", "string"]},
                "name": {"type": "string"},
                "status": {"type": "string"},
                "conclusion": {"type": ["string", "null"]},
                "head_sha": {"type": "string", "pattern": "^[0-9a-fA-F]{7,64}$"},
                "head_branch": {"type": "string"},
                "pull_requests": {"type": "array"},
                "created_at": {"type": "string"},
                "updated_at": {"type": "string"},
            },
        },
    },
}

_PROVIDER_SCHEMAS: dict[str, dict[str, Any]] = {
    "pull_request": _PULL_REQUEST_SCHEMA,
    "workflow_run": _WORKFLOW_RUN_SCHEMA,
    "check_run": _CHECK_RUN_SCHEMA,
    "deployment": _DEPLOYMENT_SCHEMA,
    "deployment_status": _DEPLOYMENT_SCHEMA,
    "push": _PUSH_SCHEMA,
    "generic": _GENERIC_EVENT_SCHEMA,
    "cdevents": _CLOUDEVENTS_SCHEMA,
    "schedule": _GENERIC_EVENT_SCHEMA,
    "manual": _GENERIC_EVENT_SCHEMA,
}


@lru_cache(maxsize=1)
def _contract_registry() -> Registry[Any]:
    resources: list[tuple[str, Resource[Any]]] = []
    for path in sorted((REPO_ROOT / "contracts").rglob("*.json")):
        doc = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(doc, dict) and "$id" in doc and "$schema" in doc:
            resources.append(
                (
                    str(doc["$id"]),
                    Resource.from_contents(doc, default_specification=DRAFT202012),
                )
            )
    return Registry().with_resources(resources)


@lru_cache(maxsize=16)
def get_provider_validator(provider_event: str) -> Draft202012Validator:
    """Return a Draft 2020-12 validator for a supported provider event family."""
    schema = _PROVIDER_SCHEMAS.get(provider_event)
    if schema is None:
        msg = f"unsupported provider event schema: {provider_event}"
        raise EventPayloadValidationError(msg)
    return Draft202012Validator(schema, registry=_contract_registry())


def validate_content_type(content_type: str | None) -> None:
    """Require ``application/json`` or ``application/*+json`` media types."""
    if not content_type:
        msg = "missing Content-Type; expected application/json"
        raise EventMediaTypeError(msg)
    media_type = content_type.split(";", 1)[0].strip()
    if not _JSON_MEDIA_RE.match(media_type):
        msg = "unsupported Content-Type; expected application/json"
        raise EventMediaTypeError(msg)


async def read_bounded_body(request: Request, max_bytes: int) -> bytes:
    """Read the request body enforcing both Content-Length and streamed byte caps."""
    declared = request.headers.get("content-length")
    if declared is not None:
        try:
            length = int(declared)
        except ValueError:
            msg = "invalid Content-Length header"
            raise EventPayloadValidationError(msg) from None
        if length < 0:
            msg = "invalid negative Content-Length header"
            raise EventPayloadValidationError(msg)
        if length > max_bytes:
            msg = f"payload exceeds maximum size of {max_bytes} bytes"
            raise EventPayloadTooLargeError(msg)
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > max_bytes:
            msg = f"payload exceeds maximum size of {max_bytes} bytes"
            raise EventPayloadTooLargeError(msg)
        chunks.append(chunk)
    return b"".join(chunks)


def _reject_constant(value: str) -> Any:
    msg = f"non-finite JSON constant is forbidden: {value}"
    raise ValueError(msg)


def _strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            msg = "duplicate JSON object key is forbidden"
            raise ValueError(msg)
        obj[key] = value
    return obj


def _check_depth(value: Any, *, max_depth: int, depth: int = 0) -> None:
    if depth > max_depth:
        msg = "JSON payload exceeds maximum nesting depth"
        raise EventPayloadValidationError(msg)
    if isinstance(value, dict):
        for child in value.values():
            _check_depth(child, max_depth=max_depth, depth=depth + 1)
    elif isinstance(value, list):
        for item in value:
            _check_depth(item, max_depth=max_depth, depth=depth + 1)


def parse_strict_json(body: bytes, *, max_depth: int = 32) -> dict[str, Any]:
    """Parse UTF-8 JSON rejecting NaN/Infinity, duplicate keys, and deep nesting."""
    if not body:
        msg = "empty request body"
        raise EventPayloadValidationError(msg)
    try:
        text = body.decode("utf-8", errors="strict")
        parsed = json.loads(
            text,
            parse_constant=_reject_constant,
            object_pairs_hook=_strict_object,
        )
    except (UnicodeDecodeError, ValueError) as exc:
        msg = "request body is not valid strict UTF-8 JSON"
        raise EventPayloadValidationError(msg) from exc
    if not isinstance(parsed, dict):
        msg = "JSON event payload must be an object"
        raise EventPayloadValidationError(msg)
    _check_depth(parsed, max_depth=max_depth)
    return parsed


def _safe_schema_detail(error: Any) -> str:
    """Describe a schema violation using only schema keywords, never instance data."""
    keyword = str(error.validator)
    value = error.validator_value
    if keyword == "maxLength" and isinstance(value, int):
        return f"string exceeds maxLength {value}"
    if keyword == "minLength" and isinstance(value, int):
        return f"string shorter than minLength {value}"
    if keyword == "maxItems" and isinstance(value, int):
        return f"array exceeds maxItems {value}"
    if keyword == "minimum" and isinstance(value, (int, float)):
        return f"number below minimum {value}"
    if keyword == "maximum" and isinstance(value, (int, float)):
        return f"number above maximum {value}"
    if keyword == "pattern":
        return "string does not match required pattern"
    if keyword in ("enum", "const"):
        return f"value is not an allowed {keyword} value"
    if keyword == "required":
        return "missing required property"
    if keyword == "additionalProperties":
        return "unexpected additional property"
    if keyword == "type":
        return "value has an unexpected JSON type"
    return f"{keyword} constraint failed"


def validate_provider_payload(provider_event: str, payload: dict[str, Any]) -> None:
    """Validate payload against its provider JSON Schema without echoing values."""
    validator = get_provider_validator(provider_event)
    errors = sorted(validator.iter_errors(payload), key=lambda e: list(e.absolute_path))
    if errors:
        error = errors[0]
        path = ".".join(str(p) for p in error.absolute_path) or "$"
        msg = f"payload schema violation at {path}: {_safe_schema_detail(error)}"
        raise EventPayloadValidationError(msg)


def verify_hmac_signature(
    secret: str,
    body: bytes,
    presented_signature: str | None,
) -> str:
    """Verify a GitHub or generic HMAC-SHA256 signature in constant time.

    Returns the canonical ``sha256:<hex>`` digest of the verified MAC for audit.
    """
    if not secret:
        msg = "webhook signing secret is not configured"
        raise EventAuthenticationError(msg)
    if not presented_signature:
        msg = "missing webhook signature header"
        raise EventAuthenticationError(msg)
    candidate = presented_signature.strip()
    if candidate.lower().startswith("sha256="):
        candidate = candidate[7:]
    if not _HEX_64_RE.match(candidate):
        msg = "malformed webhook signature"
        raise EventAuthenticationError(msg)
    key = secret.encode("utf-8")
    actual = hmac.new(key, body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(actual, candidate.lower()):
        msg = "webhook signature verification failed"
        raise EventAuthenticationError(msg)
    return sha256_digest(actual)


def verify_bearer_token(expected_token: str, presented_token: str | None) -> None:
    """Verify a provider bearer token in constant time."""
    if not expected_token or not presented_token:
        msg = "missing bearer token"
        raise EventAuthenticationError(msg)
    if not hmac.compare_digest(
        expected_token.encode("utf-8"), presented_token.encode("utf-8")
    ):
        msg = "bearer token verification failed"
        raise EventAuthenticationError(msg)


def parse_event_timestamp(value: str) -> datetime:
    """Parse an RFC 3339 timestamp or Unix epoch seconds into aware UTC."""
    raw = value.strip()
    if not raw:
        msg = "empty event timestamp"
        raise EventAuthenticationError(msg)
    if re.fullmatch(r"[0-9]{9,13}(?:\.[0-9]+)?", raw):
        epoch = float(raw)
        if raw.isdigit() and len(raw) >= 12:
            epoch = epoch / 1000.0
        try:
            return datetime.fromtimestamp(epoch, tz=UTC)
        except (OverflowError, OSError, ValueError) as exc:
            msg = "invalid epoch timestamp"
            raise EventAuthenticationError(msg) from exc
    try:
        return parse_utc_timestamp(raw)
    except ValueError:
        try:
            fallback = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError as exc:
            msg = "invalid event timestamp format"
            raise EventAuthenticationError(msg) from exc
        if fallback.tzinfo is None:
            msg = "event timestamp must include a UTC offset"
            raise EventAuthenticationError(msg) from None
        return fallback.astimezone(UTC)


def enforce_timestamp_window(
    timestamp: str | None,
    *,
    now: datetime,
    tolerance_seconds: int,
    required: bool,
) -> datetime | None:
    """Enforce the provider timestamp/replay window when supported or required."""
    if timestamp is None or not timestamp.strip():
        if required:
            msg = "missing required event timestamp"
            raise EventAuthenticationError(msg)
        return None
    signed_at = parse_event_timestamp(timestamp)
    delta = abs((now - signed_at).total_seconds())
    if delta > tolerance_seconds:
        msg = "event timestamp is outside the permitted replay window"
        raise EventAuthenticationError(msg, code="timestamp_outside_window")
    return signed_at


__all__ = [
    "enforce_timestamp_window",
    "get_provider_validator",
    "parse_event_timestamp",
    "parse_strict_json",
    "read_bounded_body",
    "validate_content_type",
    "validate_provider_payload",
    "verify_bearer_token",
    "verify_hmac_signature",
]
