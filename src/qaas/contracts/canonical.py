"""Cross-language canonical JSON, SHA-256, and HMAC-SHA256 for RunSpec v1.

Matches ``services/sandbox-broker/src/canonical.ts`` in PRD-004: recursively
sorted object keys, no insignificant whitespace, UTF-8 strings, ``-0`` and
integral floats normalized to integers, non-finite numbers and cycles rejected.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
from typing import Any

from qaas.contracts.models import RunSpec


class _Undefined:
    """Sentinel mirroring JavaScript ``undefined`` (omitted from objects)."""


UNDEFINED = _Undefined()


def _normalize_numbers(value: Any, seen: set[int]) -> Any:
    if isinstance(value, RunSpec):
        return _normalize_numbers(value.canonical_wire_dict(), seen)
    if isinstance(value, bool) or value is None or isinstance(value, (str, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            msg = "Canonical JSON cannot encode non-finite numbers"
            raise ValueError(msg)
        if value == 0:
            return 0
        if value.is_integer() and abs(value) < 1e21:
            return int(value)
        return value
    obj_id = id(value)
    if isinstance(value, (list, tuple)):
        if obj_id in seen:
            msg = "Canonical JSON cannot encode cyclic structures"
            raise ValueError(msg)
        seen.add(obj_id)
        items = [_normalize_numbers(item, seen) for item in value]
        seen.remove(obj_id)
        return items
    if isinstance(value, dict):
        if obj_id in seen:
            msg = "Canonical JSON cannot encode cyclic structures"
            raise ValueError(msg)
        seen.add(obj_id)
        mapping = {
            str(k): _normalize_numbers(v, seen)
            for k, v in value.items()
            if not isinstance(v, _Undefined)
        }
        seen.remove(obj_id)
        return mapping
    msg = f"Canonical JSON cannot encode value of type {type(value).__name__}"
    raise TypeError(msg)


def canonical_json(value: Any) -> str:
    """Serialize a JSON-compatible value into canonical UTF-8 JSON text."""
    normalized = _normalize_numbers(value, set())
    return json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def sha256_hex(data: str | bytes) -> str:
    """Return the lowercase hex SHA-256 digest of ``data``."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def sha256_digest(data: str | bytes) -> str:
    """Return a ``sha256:<hex>`` digest of ``data``."""
    return f"sha256:{sha256_hex(data)}"


def canonical_sha256(value: Any) -> str:
    """Return ``sha256:<hex>`` over :func:`canonical_json` of ``value``."""
    return sha256_digest(canonical_json(value))


def run_spec_sha256(run_spec: RunSpec | dict[str, Any]) -> str:
    """Compute the canonical ``run_spec_sha256`` binding evidence to a RunSpec."""
    payload = (
        run_spec.canonical_wire_dict() if isinstance(run_spec, RunSpec) else run_spec
    )
    return canonical_sha256(payload)


def hmac_sha256_hex(secret_hex: str, payload: str | bytes) -> str:
    """Compute hex-encoded HMAC-SHA256 using a hex-encoded key."""
    key = bytes.fromhex(secret_hex)
    raw = payload.encode("utf-8") if isinstance(payload, str) else payload
    return hmac.new(key, raw, hashlib.sha256).hexdigest()


def verify_hmac_sha256_hex(
    secret_hex: str, payload: str | bytes, expected_mac_hex: str
) -> bool:
    """Constant-time verification of a hex-encoded HMAC-SHA256 signature."""
    if len(expected_mac_hex) % 2 != 0:
        return False
    try:
        bytes.fromhex(expected_mac_hex)
    except ValueError:
        return False
    actual = hmac_sha256_hex(secret_hex, payload)
    return hmac.compare_digest(actual, expected_mac_hex.lower())


def compute_shard_key(
    run_id: str,
    profile_digest: str,
    suite_digest: str,
    ordinal: int,
    total: int,
) -> str:
    """Compute the deterministic shard key shared with PRD-004 ``policy.ts``."""
    return canonical_sha256([run_id, profile_digest, suite_digest, ordinal, total])


def compute_shard_idempotency_key(
    instance_id: str, run_id: str, attempt: int, shard_key: str
) -> str:
    """Compute the per-shard idempotency key shared with PRD-004 ``policy.ts``."""
    return (
        f"idem:{sha256_hex(canonical_json([instance_id, run_id, attempt, shard_key]))}"
    )


__all__ = [
    "UNDEFINED",
    "canonical_json",
    "canonical_sha256",
    "compute_shard_idempotency_key",
    "compute_shard_key",
    "hmac_sha256_hex",
    "run_spec_sha256",
    "sha256_digest",
    "sha256_hex",
    "verify_hmac_sha256_hex",
]
