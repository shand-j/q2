"""Secret detection and recursive redaction for contract validation diagnostics."""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

REDACTED = "[REDACTED]"

_CAMEL_BOUNDARY_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_COMPACT_SENSITIVE_RE = re.compile(
    r"(?:password|passwd|secret|credential|token|apikey|privatekey|secretkey|"
    r"accesskey|signingkey|encryptionkey|authorization|cookie)s?$",
    re.IGNORECASE,
)
_SNAKE_SENSITIVE_RE = re.compile(
    r"(?:^|_)(?:password|passwd|secret|credential|token|api_?key|private_?key|"
    r"secret_?key|access_?key|signing_?key|encryption_?key|authorization|cookie)s?$",
    re.IGNORECASE,
)
_EXACT_SENSITIVE = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "secrets",
        "credential",
        "credentials",
        "token",
        "tokens",
        "api_key",
        "api_keys",
        "apikey",
        "apikeys",
        "private_key",
        "private_keys",
        "secret_key",
        "secret_keys",
        "access_key",
        "access_keys",
        "signing_key",
        "signing_keys",
        "encryption_key",
        "encryption_keys",
        "authorization",
        "proxy_authorization",
        "cookie",
        "cookies",
        "set_cookie",
    }
)
_NON_SECRET_KEYS = frozenset(
    {
        "redact_credentials",
        "redact_secrets",
        "redact_tokens",
        "allow_credentials",
        "forbid_credentials",
        "deny_credentials",
        "credentials_required",
        "token_budget",
        "max_tokens_per_run",
        "min_tokens_per_run",
        "token_count",
        "tokens_used",
    }
)
_REFERENCE_SUFFIXES = ("_ref", "_refs", "ref", "refs", "_reference", "_references")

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


def _normalize_key(key: str) -> tuple[str, str]:
    snake = _CAMEL_BOUNDARY_RE.sub("_", key.strip()).replace("-", "_").replace(" ", "_")
    snake = re.sub(r"_+", "_", snake).lower()
    compact = snake.replace("_", "")
    return snake, compact


def is_sensitive_key(key: str) -> bool:
    """Return True when a mapping key denotes a plaintext credential field.

    Handles ``snake_case``, ``camelCase``, ``PascalCase``, ``kebab-case``, and
    plural credential keys (for example ``clientSecret``, ``accessToken``,
    ``authToken``, ``secretKey``, ``modelToken``, ``credentials``, ``tokens``).
    Reference keys ending in ``_ref``/``Ref`` (including ``secret_ref``,
    ``tokenRef``, and ``authorization_ref``) are permitted, as are non-secret
    fields such as ``idempotency_key``, ``token_budget``, and ``max_tokens_per_run``.

    Args:
        key: Mapping key to inspect.

    Returns:
        True if the key carries a literal credential rather than a reference.
    """
    if not key or not key.strip():
        return False
    snake, compact = _normalize_key(key)
    if snake in _NON_SECRET_KEYS or compact in _NON_SECRET_KEYS:
        return False
    for suffix in _REFERENCE_SUFFIXES:
        if snake.endswith(suffix) or compact.endswith(suffix.replace("_", "")):
            return False
    if snake in _EXACT_SENSITIVE or compact in _EXACT_SENSITIVE:
        return True
    return bool(
        _SNAKE_SENSITIVE_RE.search(snake) or _COMPACT_SENSITIVE_RE.search(compact)
    )


def _is_secret_ref_value(value: str) -> bool:
    return value.startswith(("secret://", "vault://", "env-ref://"))


def _collect_strings(value: Any, secrets: set[str]) -> None:
    if isinstance(value, str):
        if value and not _is_secret_ref_value(value) and value != REDACTED:
            secrets.add(value)
    elif isinstance(value, dict):
        for child in value.values():
            _collect_strings(child, secrets)
    elif isinstance(value, (list, tuple)):
        for child in value:
            _collect_strings(child, secrets)


def collect_literal_secrets(data: Any) -> set[str]:
    """Collect literal credential values under sensitive keys in a payload.

    Args:
        data: Arbitrary parsed JSON-like payload.

    Returns:
        Set of non-empty literal credential strings found under sensitive keys.
    """
    secrets: set[str] = set()
    if isinstance(data, dict):
        for key, value in data.items():
            if isinstance(key, str) and is_sensitive_key(key):
                _collect_strings(value, secrets)
            secrets.update(collect_literal_secrets(value))
    elif isinstance(data, (list, tuple)):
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
                and isinstance(value, (str, dict, list))
            ):
                _collect_strings(value, secrets)
                if isinstance(value, str) and _is_secret_ref_value(value):
                    result[key] = value
                elif value == "" or value == [] or value == {}:
                    result[key] = redact_payload(value, secrets)
                else:
                    result[key] = REDACTED
            else:
                result[key] = redact_payload(value, secrets)
        return result
    if isinstance(data, list):
        return [redact_payload(item, secrets) for item in data]
    if isinstance(data, str):
        return redact_text(data, secrets)
    return data
