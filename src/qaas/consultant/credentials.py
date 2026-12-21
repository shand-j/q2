"""Instance-scoped credential provider for consultant authentication.

The provider derives a per-instance expected token from a short-lived master key
using HMAC-SHA256. Tokens are never persisted; the master key is kept in memory
only and supplied via environment or explicit construction.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from typing import Protocol, runtime_checkable


class ConsultantCredentialError(Exception):
    """Raised when a credential provider cannot produce or verify a token."""


@runtime_checkable
class CredentialProvider(Protocol):
    """Protocol for instance-scoped token derivation."""

    def expected_token(self, instance_id: str) -> str:
        """Return the expected token for the given instance."""
        ...


class MasterKeyCredentialProvider:
    """Derive per-instance tokens from an in-memory master key via HMAC-SHA256.

    The derived token is the lowercase hex digest of
    ``HMAC-SHA256(master_key, instance_id)``. This makes every instance's token
    independent without storing instance tokens anywhere.
    """

    def __init__(self, master_key: str | bytes) -> None:
        if isinstance(master_key, str):
            master_key = master_key.encode("utf-8")
        if len(master_key) < 16:
            msg = "master key must be at least 16 bytes"
            raise ConsultantCredentialError(msg)
        self._key = master_key

    def expected_token(self, instance_id: str) -> str:
        """Return the HMAC-derived token for the given instance."""
        if not instance_id:
            msg = "instance_id is required"
            raise ConsultantCredentialError(msg)
        return hmac.new(
            self._key, instance_id.encode("utf-8"), hashlib.sha256
        ).hexdigest()


class StaticCredentialProvider:
    """Return a fixed token regardless of instance.

    This is useful only in unit tests; production code should never use it.
    """

    def __init__(self, token: str) -> None:
        self._token = token

    def expected_token(self, instance_id: str) -> str:
        """Return the fixed test token."""
        return self._token


CREDENTIAL_ENV_VAR = "QAAS_CONSULTANT_MASTER_KEY"


def default_credential_provider() -> CredentialProvider:
    """Return the production credential provider from the environment.

    Raises:
        ConsultantCredentialError: If the master key is missing or too short.
    """
    raw = os.environ.get(CREDENTIAL_ENV_VAR, "").strip()
    if not raw:
        msg = f"{CREDENTIAL_ENV_VAR} is not configured"
        raise ConsultantCredentialError(msg)
    return MasterKeyCredentialProvider(raw)


def synthetic_credential_provider() -> CredentialProvider:
    """Return a deterministic provider for offline tests.

    The synthetic master key is never used in production.
    """
    return MasterKeyCredentialProvider(b"synthetic-test-master-key-32bytes")


def derive_test_token(provider: CredentialProvider, instance_id: str) -> str:
    """Return the expected token for an instance under the given provider."""
    return provider.expected_token(instance_id)


def synthetic_master_key() -> str:
    """Generate a fresh random master key for one-time setup helpers."""
    return secrets.token_hex(32)


__all__ = [
    "CREDENTIAL_ENV_VAR",
    "ConsultantCredentialError",
    "CredentialProvider",
    "MasterKeyCredentialProvider",
    "StaticCredentialProvider",
    "default_credential_provider",
    "derive_test_token",
    "synthetic_credential_provider",
    "synthetic_master_key",
]
