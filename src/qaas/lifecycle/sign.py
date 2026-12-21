"""Deterministic manifest signing and digest verification for lifecycle exports."""

from __future__ import annotations

from typing import Any

from qaas.contracts.canonical import (
    canonical_sha256,
    hmac_sha256_hex,
    verify_hmac_sha256_hex,
)
from qaas.contracts.common import Sha256Digest
from qaas.lifecycle.errors import ExportIntegrityError


def manifest_signing_payload(manifest: Any) -> dict[str, Any]:
    """Return the canonical payload that is signed for a manifest.

    Excludes mutable/signature fields so the digest is stable across
    serialization round-trips.
    """
    data = (
        manifest.model_dump(mode="json")
        if hasattr(manifest, "model_dump")
        else dict(manifest)
    )
    for key in (
        "manifest_digest",
        "signature",
        "report_digest",
        "package_digest",
    ):
        data.pop(key, None)
    return data


def compute_manifest_digest(manifest: Any) -> Sha256Digest:
    """Compute the canonical SHA-256 digest over the unsigned manifest body."""
    return canonical_sha256(manifest_signing_payload(manifest))


def sign_manifest(manifest: Any, secret_hex: str) -> str:
    """Return an HMAC-SHA256 hex signature over the manifest payload."""
    payload = canonical_sha256(manifest_signing_payload(manifest))
    return hmac_sha256_hex(secret_hex, payload)


def verify_manifest(manifest: Any, secret_hex: str, signature: str | None) -> None:
    """Verify an HMAC-SHA256 signature or fail closed.

    Raises:
        ExportIntegrityError: if the signature is missing, malformed, or wrong.
    """
    if not signature:
        raise ExportIntegrityError("manifest signature is missing")
    expected_digest = compute_manifest_digest(manifest)
    if (
        hasattr(manifest, "manifest_digest")
        and manifest.manifest_digest != expected_digest
    ):
        raise ExportIntegrityError(
            f"manifest digest mismatch: expected {expected_digest}, "
            f"got {manifest.manifest_digest}"
        )
    payload = canonical_sha256(manifest_signing_payload(manifest))
    if not verify_hmac_sha256_hex(secret_hex, payload, signature):
        raise ExportIntegrityError("manifest signature verification failed")


def verify_object_digest(expected: Sha256Digest, content: bytes) -> None:
    """Verify that ``content`` matches the expected SHA-256 digest."""
    from qaas.contracts.canonical import sha256_digest

    actual = sha256_digest(content)
    if actual != expected:
        raise ExportIntegrityError(
            f"object digest mismatch: expected {expected}, got {actual}"
        )
