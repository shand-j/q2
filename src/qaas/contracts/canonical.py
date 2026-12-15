"""Cross-language canonical JSON, SHA-256, and HMAC-SHA256 for RunSpec v1.

Matches ``services/sandbox-broker/src/canonical.ts`` in PRD-004 and ECMAScript
``JSON.stringify``: recursively sorted object keys (UTF-16 code units), no
insignificant whitespace, UTF-8 strings, ECMAScript shortest round-trip number
formatting (fixed notation for ``1e-6 <= |x| < 1e21``, ``-0`` -> ``0``), and
rejection of non-finite numbers and cycles.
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


def _shortest_digits_and_exponent(value: float) -> tuple[str, int]:
    """Extract shortest round-trip significand digits and decimal exponent ``n``.

    Uses Python's shortest round-trip ``repr`` digits and normalizes them so the
    represented value is ``0.<digits> * 10**n``, matching ECMAScript's ``s`` and
    ``n`` in ``Number::toString``.
    """
    text = repr(value)
    if "e" in text or "E" in text:
        mantissa, exp_text = text.lower().split("e", 1)
        digits = mantissa.replace(".", "").lstrip("0").rstrip("0") or "0"
        return digits, int(exp_text) + 1
    int_part, _, frac_part = text.partition(".")
    if int_part != "0":
        return (int_part + frac_part).rstrip("0"), len(int_part)
    stripped = frac_part.lstrip("0")
    return stripped.rstrip("0"), -(len(frac_part) - len(stripped))


def format_ecmascript_number(value: float) -> str:
    """Format a finite float identically to ECMAScript ``JSON.stringify``."""
    if not math.isfinite(value):
        msg = "Canonical JSON cannot encode non-finite numbers"
        raise ValueError(msg)
    if value == 0:
        return "0"
    sign = "-" if value < 0 else ""
    digits, n = _shortest_digits_and_exponent(abs(value))
    k = len(digits)
    if k <= n <= 21:
        return f"{sign}{digits}{'0' * (n - k)}"
    if 0 < n <= 21:
        return f"{sign}{digits[:n]}.{digits[n:]}"
    if -6 < n <= 0:
        return f"{sign}0.{'0' * (-n)}{digits}"
    exponent = n - 1
    exp_sign = "+" if exponent >= 0 else "-"
    mantissa = digits if k == 1 else f"{digits[0]}.{digits[1:]}"
    return f"{sign}{mantissa}e{exp_sign}{abs(exponent)}"


def _utf16_sort_key(key: str) -> bytes:
    return key.encode("utf-16-be", "surrogatepass")


def _serialize(value: Any, seen: set[int]) -> str:
    if isinstance(value, RunSpec):
        return _serialize(value.canonical_wire_dict(), seen)
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return format_ecmascript_number(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        obj_id = id(value)
        if obj_id in seen:
            msg = "Canonical JSON cannot encode cyclic structures"
            raise ValueError(msg)
        seen.add(obj_id)
        items = [_serialize(item, seen) for item in value]
        seen.remove(obj_id)
        return f"[{','.join(items)}]"
    if isinstance(value, dict):
        obj_id = id(value)
        if obj_id in seen:
            msg = "Canonical JSON cannot encode cyclic structures"
            raise ValueError(msg)
        seen.add(obj_id)
        keys = sorted(
            (str(k) for k, v in value.items() if not isinstance(v, _Undefined)),
            key=_utf16_sort_key,
        )
        entries = [
            f"{json.dumps(k, ensure_ascii=False)}:{_serialize(value[k], seen)}"
            for k in keys
        ]
        seen.remove(obj_id)
        return f"{{{','.join(entries)}}}"
    msg = f"Canonical JSON cannot encode value of type {type(value).__name__}"
    raise TypeError(msg)


def canonical_json(value: Any) -> str:
    """Serialize a JSON-compatible value into canonical ECMAScript UTF-8 JSON."""
    return _serialize(value, set())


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
    """Compute ``run_spec_sha256`` over the normalized canonical RunSpec wire form.

    Raw mappings are validated and normalized through :class:`RunSpec` first so
    omitted defaulted fields (e.g. ``network_isolation``, ``event_id``) hash
    identically whether callers pass a ``RunSpec`` model or a JSON dictionary.
    """
    spec = (
        run_spec if isinstance(run_spec, RunSpec) else RunSpec.model_validate(run_spec)
    )
    return canonical_sha256(spec.canonical_wire_dict())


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
    "format_ecmascript_number",
    "hmac_sha256_hex",
    "run_spec_sha256",
    "sha256_digest",
    "sha256_hex",
    "verify_hmac_sha256_hex",
]
