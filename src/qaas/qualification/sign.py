"""Deterministic HMAC-SHA256 signing for qualification manifests and records."""

from __future__ import annotations

from typing import Any

from qaas.contracts.canonical import (
    canonical_sha256,
    hmac_sha256_hex,
    verify_hmac_sha256_hex,
)
from qaas.contracts.common import Sha256Digest


def signing_payload(record: Any) -> dict[str, Any]:
    """Return the canonical payload excluding mutable digest/signature fields."""
    data = (
        record.model_dump(mode="json")
        if hasattr(record, "model_dump")
        else dict(record)
    )
    for key in ("manifest_digest", "record_digest", "signature", "signed_at"):
        data.pop(key, None)
    return data


def compute_digest(record: Any) -> Sha256Digest:
    """Compute the canonical SHA-256 digest over the unsigned record body."""
    return canonical_sha256(signing_payload(record))


def sign_record(record: Any, secret_hex: str) -> str:
    """Return an HMAC-SHA256 hex signature over the record payload."""
    payload = compute_digest(record)
    return hmac_sha256_hex(secret_hex, payload)


def verify_record(record: Any, secret_hex: str, signature: str | None) -> None:
    """Verify an HMAC-SHA256 signature or fail closed.

    Raises:
        ValueError: if the signature is missing, malformed, or wrong.
    """
    from qaas.qualification.errors import TamperDetectedError

    if not signature:
        raise TamperDetectedError("signature is missing")
    expected = compute_digest(record)
    stored = getattr(record, "manifest_digest", None) or getattr(
        record, "record_digest", None
    )
    if stored is not None and stored != expected:
        raise TamperDetectedError(f"digest mismatch: expected {expected}, got {stored}")
    payload = compute_digest(record)
    if not verify_hmac_sha256_hex(secret_hex, payload, signature):
        raise TamperDetectedError("signature verification failed")
