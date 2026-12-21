"""Configuration digest utilities for PRD-011."""

from __future__ import annotations

from typing import Any

from qaas.contracts.canonical import canonical_sha256
from qaas.contracts.redaction import collect_literal_secrets, redact_payload


class ConfigDigestError(Exception):
    """Raised when a configuration cannot be safely digested."""


def config_digest(config: dict[str, Any]) -> str:
    """Return a stable SHA-256 digest of a redacted instance configuration.

    Plaintext credential fields are rejected outright. The remaining config is
    then redacted before digesting so that rotating a secret reference does not
    change the engagement's canonical config digest.
    """
    plaintext = collect_literal_secrets(config)
    if plaintext:
        msg = (
            "config contains plaintext credential fields; "
            "reference secrets via secret://, vault://, or env-ref://"
        )
        raise ConfigDigestError(msg)
    redacted = redact_payload(config)
    normalised = _normalise(redacted)
    return canonical_sha256(normalised)


def _normalise(value: Any) -> Any:
    """Recursively normalise a JSON-serialisable value for stable hashing."""
    if isinstance(value, dict):
        return {k: _normalise(value[k]) for k in sorted(value)}
    if isinstance(value, list):
        return [_normalise(v) for v in value]
    return value
