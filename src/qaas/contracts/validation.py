"""Contract validation combining JSON Schema, Pydantic, and secret redaction."""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from jsonschema import Draft202012Validator, FormatChecker
from pydantic import BaseModel, ValidationError
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

from qaas.contracts.common import (
    CONTRACT_MAJOR,
    SCHEMA_VERSION_RE,
    parse_utc_timestamp,
)
from qaas.contracts.models import (
    ContextBundle,
    EventEnvelope,
    EvidenceBundle,
    InstanceConfig,
    KnowledgeRecord,
    Proposal,
    RunSpec,
)
from qaas.contracts.redaction import (
    collect_literal_secrets,
    is_sensitive_key,
    redact_payload,
    redact_text,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_SCHEMA_DIR = REPO_ROOT / "contracts" / "v1"

CONTRACT_MODELS: dict[str, type[BaseModel]] = {
    "InstanceConfig": InstanceConfig,
    "EventEnvelope": EventEnvelope,
    "ContextBundle": ContextBundle,
    "RunSpec": RunSpec,
    "EvidenceBundle": EvidenceBundle,
    "Proposal": Proposal,
    "KnowledgeRecord": KnowledgeRecord,
}

CONTRACT_FILES: dict[str, str] = {
    "InstanceConfig": "instance-config.json",
    "EventEnvelope": "event-envelope.json",
    "ContextBundle": "context-bundle.json",
    "RunSpec": "run-spec.json",
    "EvidenceBundle": "evidence-bundle.json",
    "Proposal": "proposal.json",
    "KnowledgeRecord": "knowledge-record.json",
    "x-qaas": "extension.json",
}

_URI_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*$")
CONTRACT_FORMAT_CHECKER = FormatChecker()
CONTRACT_FORMAT_CHECKER.checkers = dict(Draft202012Validator.FORMAT_CHECKER.checkers)


@CONTRACT_FORMAT_CHECKER.checks("uri", raises=(ValueError, TypeError))
def _check_uri_format(value: Any) -> bool:
    if not isinstance(value, str):
        return True
    if not value or any(ord(c) <= 0x20 or ord(c) == 0x7F for c in value):
        return False
    parts = urlsplit(value)
    if not parts.scheme or not _URI_SCHEME_RE.match(parts.scheme):
        return False
    if parts.scheme.lower() in {"http", "https"} and not parts.hostname:
        return False
    _ = parts.port
    return True


@CONTRACT_FORMAT_CHECKER.checks("date-time", raises=(ValueError, TypeError))
def _check_datetime_format(value: Any) -> bool:
    if not isinstance(value, str):
        return True
    parse_utc_timestamp(value)
    return True


class ValidationIssue(BaseModel):
    """One redacted, machine-readable contract validation error."""

    code: str
    path: str
    message: str
    retryable: bool = False


class ValidationResult(BaseModel):
    """Structured outcome of validating a contract payload."""

    valid: bool
    contract: str
    schema_version: str | None
    errors: list[ValidationIssue]
    data: dict[str, Any] | None = None


def normalize_contract_name(name: str) -> str:
    """Normalize a contract name or filename to its canonical class name.

    Args:
        name: Contract class name, snake_case, or kebab-case file stem.

    Returns:
        Canonical contract name (for example ``InstanceConfig``).

    Raises:
        KeyError: If the contract name is not one of the seven shared contracts
            or ``x-qaas``.
    """
    cleaned = name.strip().removesuffix(".json").replace("_", "-").lower()
    for canonical in CONTRACT_FILES:
        if canonical.lower() == name.strip().lower():
            return canonical
        if canonical.replace("_", "-").lower() == cleaned:
            return canonical
    aliases = {
        "instanceconfig": "InstanceConfig",
        "eventenvelope": "EventEnvelope",
        "contextbundle": "ContextBundle",
        "runspec": "RunSpec",
        "evidencebundle": "EvidenceBundle",
        "proposal": "Proposal",
        "knowledgerecord": "KnowledgeRecord",
        "extension": "x-qaas",
    }
    compact = cleaned.replace("-", "")
    if compact in aliases:
        return aliases[compact]
    msg = f"unknown contract: {name}"
    raise KeyError(msg)


@lru_cache(maxsize=8)
def _schema_registry(schema_dir: Path) -> Registry:
    resources: list[tuple[str, Resource[dict[str, Any]]]] = []
    contracts_root = schema_dir.parent
    search_dirs = [schema_dir, contracts_root / "x-qaas" / "v1"]
    for directory in search_dirs:
        if not directory.is_dir():
            continue
        for path in sorted(directory.glob("*.json")):
            schema = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(schema, dict) and "$id" in schema and "$schema" in schema:
                resource = Resource.from_contents(
                    schema, default_specification=DRAFT202012
                )
                resources.append((schema["$id"], resource))
    return Registry().with_resources(resources)


def _load_schema(canonical: str, schema_dir: Path) -> dict[str, Any]:
    if canonical == "x-qaas":
        path = schema_dir.parent / "x-qaas" / "v1" / CONTRACT_FILES[canonical]
    else:
        path = schema_dir / CONTRACT_FILES[canonical]
    loaded: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return loaded


def _format_path(parts: list[Any], secrets: set[str] | None = None) -> str:
    if not parts:
        return "$"
    out = "$"
    for part in parts:
        if isinstance(part, int):
            out += f"[{part}]"
        else:
            out += f".{redact_text(str(part), secrets or ())}"
    return out


def _json_type_name(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    mapping: dict[type[Any], str] = {
        int: "integer",
        float: "number",
        str: "string",
        list: "array",
        dict: "object",
    }
    return mapping.get(type(value), type(value).__name__)


def _safe_jsonschema_message(error: Any, secrets: set[str]) -> str:
    """Render a diagnostic that never echoes instance values from JSON Schema."""
    validator = str(getattr(error, "validator", "unknown"))
    if validator == "additionalProperties":
        return "unexpected or forbidden property"
    if validator == "required":
        return f"missing required property (allowed/required: {error.validator_value})"
    if validator in {"enum", "const"}:
        return f"value does not match allowed {validator}"
    if validator == "type":
        expected = error.validator_value
        actual = _json_type_name(error.instance)
        return f"expected type {expected}, got {actual}"
    if validator in {"pattern", "format"}:
        return f"value does not match required {validator}"
    if validator in {
        "minimum",
        "maximum",
        "exclusiveMinimum",
        "exclusiveMaximum",
        "multipleOf",
        "minLength",
        "maxLength",
        "minItems",
        "maxItems",
        "minProperties",
        "maxProperties",
    }:
        return f"value violates constraint {validator}={error.validator_value}"
    if validator == "uniqueItems":
        return "array items must be unique"
    if validator == "not":
        return "value matches a forbidden schema ('not')"
    if validator in {"anyOf", "oneOf", "allOf"}:
        return f"value does not satisfy {validator} subschema"
    return redact_text(f"value violates schema constraint '{validator}'", secrets)


def _has_literal_secret_value(value: Any) -> bool:
    if isinstance(value, str):
        return bool(value) and not value.startswith(
            ("secret://", "vault://", "env-ref://", "[REDACTED]")
        )
    if isinstance(value, dict):
        return any(_has_literal_secret_value(v) for v in value.values())
    if isinstance(value, list):
        return any(_has_literal_secret_value(item) for item in value)
    return False


def _find_sensitive_paths(data: Any, prefix: str = "$") -> list[str]:
    paths: list[str] = []
    if isinstance(data, dict):
        for key, value in data.items():
            child = f"{prefix}.{key}"
            if (
                isinstance(key, str)
                and is_sensitive_key(key)
                and _has_literal_secret_value(value)
            ):
                paths.append(child)
            paths.extend(_find_sensitive_paths(value, child))
    elif isinstance(data, list):
        for idx, item in enumerate(data):
            paths.extend(_find_sensitive_paths(item, f"{prefix}[{idx}]"))
    return paths


def validate_contract(
    name: str,
    data: Any,
    *,
    schema_dir: Path | None = None,
) -> ValidationResult:
    """Validate a payload against its JSON Schema and Pydantic cross-field rules.

    Literal credentials under sensitive keys are rejected and redacted from all
    returned error messages, paths, and normalized data.

    Args:
        name: Contract name (for example ``InstanceConfig`` or ``run-spec``).
        data: Parsed JSON-like payload to validate.
        schema_dir: Optional override for the ``contracts/v1`` schema directory.

    Returns:
        A redacted :class:`ValidationResult` with deterministic error ordering.
    """
    canonical = normalize_contract_name(name)
    active_dir = (schema_dir or DEFAULT_SCHEMA_DIR).resolve()
    secrets = collect_literal_secrets(data)
    errors: list[ValidationIssue] = []

    if not isinstance(data, dict):
        errors.append(
            ValidationIssue(
                code="invalid_type",
                path="$",
                message=(
                    f"contract payload must be an object, got {_json_type_name(data)}"
                ),
            )
        )
        return ValidationResult(
            valid=False, contract=canonical, schema_version=None, errors=errors
        )

    raw_version = data.get("schema_version", data.get("contractVersion"))
    schema_version = raw_version if isinstance(raw_version, str) else None
    if schema_version is None or not SCHEMA_VERSION_RE.match(schema_version):
        errors.append(
            ValidationIssue(
                code="unsupported_schema_major",
                path="$.schema_version",
                message=(
                    f"unsupported or missing schema_version; expected major "
                    f"{CONTRACT_MAJOR} (1.x.y)"
                ),
            )
        )

    for path in _find_sensitive_paths(data):
        errors.append(
            ValidationIssue(
                code="plaintext_secret_forbidden",
                path=path,
                message="plaintext credential fields are forbidden; use secret_ref",
            )
        )

    schema = _load_schema(canonical, active_dir)
    registry = _schema_registry(active_dir)
    validator = Draft202012Validator(
        schema, registry=registry, format_checker=CONTRACT_FORMAT_CHECKER
    )
    json_errors = sorted(
        validator.iter_errors(data),
        key=lambda e: tuple(str(p) for p in e.absolute_path),
    )
    for err in json_errors:
        rel_path = list(err.absolute_path)
        if (
            rel_path
            and isinstance(rel_path[-1], str)
            and is_sensitive_key(rel_path[-1])
        ):
            code = "plaintext_secret_forbidden"
        else:
            code = f"schema_{err.validator}"
        errors.append(
            ValidationIssue(
                code=code,
                path=_format_path(rel_path, secrets),
                message=_safe_jsonschema_message(err, secrets),
            )
        )

    if canonical != "x-qaas":
        model_cls = CONTRACT_MODELS[canonical]
        safe_data = redact_payload(data, secrets)
        try:
            model_cls.model_validate(safe_data)
        except ValidationError as exc:
            for item in exc.errors(include_input=False, include_url=False):
                loc = [p for p in item["loc"] if p != "__root__"]
                err_type = item["type"]
                code = (
                    "cross_field_violation"
                    if err_type in {"value_error", "assertion_error"}
                    else f"pydantic_{err_type}"
                )
                errors.append(
                    ValidationIssue(
                        code=code,
                        path=_format_path(loc, secrets),
                        message=redact_text(item["msg"], secrets),
                    )
                )

    unique: dict[tuple[str, str, str], ValidationIssue] = {}
    for issue in errors:
        unique[(issue.code, issue.path, issue.message)] = issue
    ordered = sorted(unique.values(), key=lambda i: (i.path, i.code, i.message))

    return ValidationResult(
        valid=not ordered,
        contract=canonical,
        schema_version=schema_version,
        errors=ordered,
        data=None if ordered else redact_payload(data, secrets),
    )


def validate_x_qaas(data: Any, *, schema_dir: Path | None = None) -> ValidationResult:
    """Validate an OFS ``x-qaas`` extension object.

    Args:
        data: Parsed ``x-qaas`` mapping.
        schema_dir: Optional override for the ``contracts/v1`` directory.

    Returns:
        A redacted :class:`ValidationResult`.
    """
    return validate_contract("x-qaas", data, schema_dir=schema_dir)
