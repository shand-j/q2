"""Secret detection and recursive redaction for contract validation diagnostics."""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

REDACTED = "[REDACTED]"

SENSITIVE_KEY_RE = re.compile(
    r"(?:^|_)(?:api_?key|private_?key|password|passwd|token|secret|credential|"
    r"client_secret|access_key|authorization)(?:$|_)",
    re.IGNORECASE,
)

TOKEN_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bgh[ousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\brw_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{10,}\b", re.IGNORECASE),
    re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?"
        r"-----END [A-Z0-9 ]*PRIVATE KEY-----"
    ),
)


def is_sensitive_key(key: str) -> bool:
    """Return True when a mapping key denotes a plaintext credential field.

    Reference keys ending in ``_ref`` (including ``secret_ref``) are permitted.

    Args:
        key: Mapping key to inspect.

    Returns:
        True if the key carries a literal credential rather than a reference.
    """
    normalized = key.strip().lower().replace("-", "_")
    if normalized.endswith("_ref"):
        return False
    return bool(SENSITIVE_KEY_RE.search(normalized))


def _is_secret_ref_value(value: str) -> bool:
    return value.startswith(("secret://", "vault://", "env-ref://"))


def collect_literal_secrets(data: Any) -> set[str]:
    """Collect literal credential values from sensitive keys in a payload.

    Args:
        data: Arbitrary parsed JSON-like payload.

    Returns:
        Set of non-empty literal credential strings found under sensitive keys.
    """
    secrets: set[str] = set()
    if isinstance(data, dict):
        for key, value in data.items():
            if (
                isinstance(key, str)
                and is_sensitive_key(key)
                and isinstance(value, str)
                and value
                and not _is_secret_ref_value(value)
            ):
                secrets.add(value)
            secrets.update(collect_literal_secrets(value))
    elif isinstance(data, list):
        for item in data:
            secrets.update(collect_literal_secrets(item))
    return secrets


def redact_text(text: str, extra_secrets: Iterable[str] = ()) -> str:
    """Redact known token shapes and explicit secret values from text.

    Args:
        text: Diagnostic or log text to sanitize.
        extra_secrets: Additional literal secret values to replace.

    Returns:
        Sanitized text with secrets replaced by ``[REDACTED]``.
    """
    redacted = text
    for secret in sorted((s for s in extra_secrets if s), key=len, reverse=True):
        redacted = redacted.replace(secret, REDACTED)
    for pattern in TOKEN_VALUE_PATTERNS:
        redacted = pattern.sub(REDACTED, redacted)
    return redacted


def redact_payload(data: Any, extra_secrets: Iterable[str] = ()) -> Any:
    """Recursively redact sensitive mapping values and token patterns.

    Args:
        data: Parsed JSON-like payload.
        extra_secrets: Additional literal secret values to redact.

    Returns:
        A new JSON-like structure safe for diagnostics and secondary parsing.
    """
    secrets = set(extra_secrets)
    if isinstance(data, dict):
        result: dict[Any, Any] = {}
        for key, value in data.items():
            if (
                isinstance(key, str)
                and is_sensitive_key(key)
                and isinstance(value, str)
                and value
                and not _is_secret_ref_value(value)
            ):
                secrets.add(value)
                result[key] = REDACTED
            else:
                result[key] = redact_payload(value, secrets)
        return result
    if isinstance(data, list):
        return [redact_payload(item, secrets) for item in data]
    if isinstance(data, str):
        return redact_text(data, secrets)
    return data
