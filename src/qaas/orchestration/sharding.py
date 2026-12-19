"""Shared RunSpec suite digest and canonical 1-based shard key derivation."""

from __future__ import annotations

from qaas.contracts.canonical import (
    canonical_sha256,
    compute_shard_idempotency_key,
    compute_shard_key,
)
from qaas.contracts.models import RunSpec

SUBKEY_SUFFIXES = (":cred", ":exec", ":test", ":revoke", ":destroy")


def strip_subkey(idempotency_key: str) -> str:
    """Strip a fine-grained SPI sub-key suffix (``:exec``, ``:cred``, etc.)."""
    for suffix in SUBKEY_SUFFIXES:
        if idempotency_key.endswith(suffix):
            return idempotency_key[: -len(suffix)]
    return idempotency_key


def compute_suite_digest(spec: RunSpec, profile_digest: str) -> str:
    """Compute ``source.suite_digest`` or PRD-004's canonical fallback digest.

    Mirrors PRD-004 ``policy.ts`` ``computeSuiteDigest`` over the canonical
    RunSpec wire mapping so explicit ``null`` and omitted optional keys match
    JavaScript ``canonicalJson`` byte-for-byte.
    """
    if spec.source.suite_digest:
        return spec.source.suite_digest
    wire = spec.canonical_wire_dict()
    return canonical_sha256(
        {
            "repository": wire["source"]["repository"],
            "revision": wire["source"]["revision"],
            "profile_digest": profile_digest,
            "execution_profile": wire["execution_profile"],
            "acceptance_profile": wire["acceptance_profile"],
        }
    )


def shard_profile_digest(
    spec: RunSpec, *, resolved_profile_digest: str | None = None
) -> str:
    """Resolve the profile digest used by PRD-004 ``planShardInputs``."""
    if spec.execution_profile.sha256:
        return spec.execution_profile.sha256
    return resolved_profile_digest or ""


def shard_key_for(
    spec: RunSpec,
    *,
    ordinal: int,
    total: int,
    resolved_profile_digest: str | None = None,
) -> str:
    """Compute the canonical 1-based broker ``shard_key`` for a shard."""
    profile_digest = shard_profile_digest(
        spec, resolved_profile_digest=resolved_profile_digest
    )
    suite_digest = compute_suite_digest(spec, profile_digest)
    return compute_shard_key(spec.run_id, profile_digest, suite_digest, ordinal, total)


def shard_identity_parts(
    spec: RunSpec,
    *,
    attempt: int,
    ordinal: int,
    total: int,
    resolved_profile_digest: str | None = None,
) -> tuple[str, str, str]:
    """Return ``(shard_key, shard_idempotency_key, shard_id)`` for one shard."""
    shard_key = shard_key_for(
        spec,
        ordinal=ordinal,
        total=total,
        resolved_profile_digest=resolved_profile_digest,
    )
    idem_key = compute_shard_idempotency_key(
        spec.instance_id, spec.run_id, attempt, shard_key
    )
    shard_id = f"shard-{ordinal:03d}-{shard_key.removeprefix('sha256:')[:12]}"
    return shard_key, idem_key, shard_id


__all__ = [
    "SUBKEY_SUFFIXES",
    "compute_suite_digest",
    "shard_identity_parts",
    "shard_key_for",
    "shard_profile_digest",
    "strip_subkey",
]
