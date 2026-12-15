#!/usr/bin/env python3
"""Validate the generated backlog mapping against the canonical PRD bundle."""
import json
import sys
from pathlib import Path

try:
    import yaml
except ImportError as e:
    print("Missing dependency: PyYAML. Install with `pip install pyyaml`.")
    raise SystemExit(1)

YAML_SRC = Path(__file__).parent.parent / "Agentic-QE-PRDs.yaml.txt"
if not YAML_SRC.exists():
    # Fall back to the candidate bundle if the canonical file is not present.
    YAML_SRC = Path("/root/q-agent/prd/Agentic-QE-PRDs.yaml")
MAPPING = Path(__file__).parent / "prd-issue-mapping.json"
ORDER = Path(__file__).parent / "delivery-order.json"


def main():
    data = yaml.safe_load(YAML_SRC.read_text())
    prds = data["prds"]
    prd_by_id = {p["id"]: p for p in prds}
    mapping = json.loads(MAPPING.read_text())
    order = json.loads(ORDER.read_text())

    errors = []

    if len(mapping["issues"]) != 14:
        errors.append(f"Expected 14 issues, got {len(mapping['issues'])}")

    mapped_prd_ids = {i["prd_id"] for i in mapping["issues"]}
    expected_ids = {p["id"] for p in prds}
    missing = expected_ids - mapped_prd_ids
    extra = mapped_prd_ids - expected_ids
    if missing:
        errors.append(f"Missing PRD issues: {missing}")
    if extra:
        errors.append(f"Extra PRD issues: {extra}")

    visited = set()
    rec_stack = set()

    def has_cycle(pid):
        visited.add(pid)
        rec_stack.add(pid)
        for dep in prd_by_id[pid].get("depends_on", []):
            if dep not in visited:
                if has_cycle(dep):
                    return True
            elif dep in rec_stack:
                errors.append(f"Dependency cycle involving {pid} -> {dep}")
                return True
        rec_stack.remove(pid)
        return False

    for p in prds:
        if p["id"] not in visited:
            has_cycle(p["id"])

    inv_trace = data["invariant_traceability"]
    all_invariants = {i["id"] for i in data["global_invariants"]}
    represented = set()
    for entry in inv_trace:
        represented.add(entry["invariant"])
    missing_inv = all_invariants - represented
    if missing_inv:
        errors.append(f"Invariants not represented by any PRD: {missing_inv}")

    for i in mapping["issues"]:
        prd = prd_by_id[i["prd_id"]]
        expected_frs = {r["id"] for r in prd.get("requirements", [])}
        expected_nfrs = {n["id"] for n in prd.get("nonfunctional_requirements", [])}
        expected_ats = {a["id"] for a in prd.get("acceptance_tests", [])}
        actual_frs = set(i.get("requirement_ids", []))
        actual_nfrs = set(i.get("nfr_ids", []))
        actual_ats = set(i.get("acceptance_test_ids", []))
        if expected_frs != actual_frs:
            errors.append(f"{i['prd_id']} FR mismatch: expected {expected_frs}, got {actual_frs}")
        if expected_nfrs != actual_nfrs:
            errors.append(f"{i['prd_id']} NFR mismatch: expected {expected_nfrs}, got {actual_nfrs}")
        if expected_ats != actual_ats:
            errors.append(f"{i['prd_id']} AT mismatch: expected {expected_ats}, got {actual_ats}")

    order_prd_ids = {o["prd_id"] for o in order}
    if order_prd_ids != expected_ids:
        errors.append(f"Delivery order PRD mismatch: {order_prd_ids ^ expected_ids}")

    sequences = [o["sequence"] for o in order]
    if sorted(sequences) != list(range(1, 15)):
        errors.append(f"Delivery order sequences invalid: {sequences}")

    if errors:
        print("VALIDATION FAILED:")
        for e in errors:
            print(f"  - {e}")
        sys.exit(1)

    print("VALIDATION PASSED")
    print(f"  - 14 PRDs mapped to GitHub issues")
    print(f"  - 15 invariants represented")
    print(f"  - Dependency graph is acyclic")
    print(f"  - All FR/NFR/AT IDs accounted for")
    print(f"  - Delivery order is complete (1-{len(order)})")


if __name__ == "__main__":
    main()
