#!/usr/bin/env python3
"""Generate or verify the shared cross-language RunSpec v1 golden test vector."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))

from qaas.contracts import RunSpec, validate_contract  # noqa: E402
from qaas.contracts.canonical import (  # noqa: E402
    canonical_json,
    compute_shard_idempotency_key,
    compute_shard_key,
    format_ecmascript_number,
    hmac_sha256_hex,
    run_spec_sha256,
    sha256_hex,
)

DEFAULT_SPEC = REPO_ROOT / "contracts" / "v1" / "examples" / "run-spec.json"
DEFAULT_VECTOR = (
    REPO_ROOT / "contracts" / "v1" / "test-vectors" / "runspec-v1-vector.json"
)

NUMBER_VECTOR_SAMPLES: tuple[float, ...] = (
    0.0,
    -0.0,
    1.0,
    -1.0,
    1.5,
    2.5,
    0.1 + 0.2,
    0.00001,
    0.000001,
    1e-7,
    1.23e-7,
    0.00123,
    1e20,
    1e21,
    5e-324,
    100.0,
)

FRACTIONAL_BUDGETS: tuple[float, ...] = (0.00001, 0.000001, 1e-7, 1.5, 2.5)


def render_vector(spec_path: Path = DEFAULT_SPEC) -> str:
    """Build the deterministic JSON test vector for ``spec_path``."""
    spec_dict = json.loads(spec_path.read_text(encoding="utf-8"))
    result = validate_contract("RunSpec", spec_dict)
    if not result.valid:
        raise ValueError(f"golden RunSpec invalid: {result.model_dump_json()}")
    spec = RunSpec.model_validate(spec_dict)
    canon = canonical_json(spec)
    profile_digest = spec.execution_profile.sha256
    suite_digest = spec.source.suite_digest
    if profile_digest is None or suite_digest is None:
        raise ValueError(
            "golden RunSpec requires execution_profile.sha256 and suite_digest"
        )
    secret_hex = sha256_hex("qaas-synthetic-runspec-vector-key-v1")
    shard_key = compute_shard_key(spec.run_id, profile_digest, suite_digest, 1, 4)

    number_vectors = [
        {
            "input_json": json.dumps(sample),
            "expected": format_ecmascript_number(sample),
        }
        for sample in NUMBER_VECTOR_SAMPLES
    ]
    fractional_runspec_vectors = []
    for budget in FRACTIONAL_BUDGETS:
        variant = json.loads(json.dumps(spec_dict))
        variant["resources"]["model_budget_usd"] = budget
        variant_result = validate_contract("RunSpec", variant)
        if not variant_result.valid:
            raise ValueError(
                f"fractional RunSpec {budget} invalid: "
                f"{variant_result.model_dump_json()}"
            )
        variant_model = RunSpec.model_validate(variant)
        variant_canon = canonical_json(variant_model)
        fractional_runspec_vectors.append(
            {
                "model_budget_usd": budget,
                "canonical_json": variant_canon,
                "run_spec_sha256": run_spec_sha256(variant_model),
                "mac_hex": hmac_sha256_hex(secret_hex, variant_canon),
            }
        )

    vector = {
        "schema_version": "1.1.0",
        "vector_id": "runspec-v1-unit-python-golden",
        "description": (
            "Shared Python/TypeScript canonicalization, SHA-256, HMAC-SHA256, and "
            "shard-key test vector for the canonical RunSpec v1 golden fixture."
        ),
        "test_only": True,
        "canonicalization": {
            "rule": (
                "RFC 8785-style JCS subset matching PRD-004 canonical.ts: object keys "
                "sorted by UTF-16 code unit, no whitespace, UTF-8, explicit null "
                "preserved, unset optional fields omitted, Zod defaults materialized, "
                "ECMAScript shortest round-trip number formatting (fixed notation "
                "for 1e-6 <= |x| < 1e21, -0 -> 0, no leading zero in exponent)."
            ),
            "canonical_json": canon,
            "canonical_json_utf8_bytes": len(canon.encode("utf-8")),
        },
        "run_spec_sha256": run_spec_sha256(spec),
        "hmac": {
            "algorithm": "HMAC-SHA256",
            "key_id": "qaas-synthetic-runspec-vector-v1",
            "test_only": True,
            "secret_hex": secret_hex,
            "mac_hex": hmac_sha256_hex(secret_hex, canon),
            "warning": (
                "SYNTHETIC TEST-ONLY KEY. Never use to sign or accept production "
                "RunSpecs or profiles."
            ),
        },
        "number_vectors": number_vectors,
        "fractional_runspec_vectors": fractional_runspec_vectors,
        "shard_vectors": [
            {
                "ordinal": 1,
                "total": 4,
                "attempt": 1,
                "profile_digest": profile_digest,
                "suite_digest": suite_digest,
                "shard_key": shard_key,
                "idempotency_key": compute_shard_idempotency_key(
                    spec.instance_id, spec.run_id, 1, shard_key
                ),
            }
        ],
    }
    return json.dumps(vector, indent=2, sort_keys=True) + "\n"


def main() -> int:
    """CLI entry point for generating or checking the shared RunSpec vector."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--spec", type=Path, default=DEFAULT_SPEC)
    parser.add_argument("--vector", type=Path, default=DEFAULT_VECTOR)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    rendered = render_vector(args.spec)
    if args.check:
        if (
            not args.vector.is_file()
            or args.vector.read_text(encoding="utf-8") != rendered
        ):
            print(f"RunSpec vector out of date: {args.vector}")
            return 1
        print("RunSpec canonicalization/HMAC vector up to date")
        return 0
    args.vector.parent.mkdir(parents=True, exist_ok=True)
    args.vector.write_text(rendered, encoding="utf-8")
    print(f"wrote {args.vector}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
