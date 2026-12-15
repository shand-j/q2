#!/usr/bin/env python3
"""Check backward compatibility between two QaaS contract schema bundles."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))

from qaas.contracts.compatibility import compare_bundles  # noqa: E402


def _display_path(path: Path) -> str:
    resolved = path.resolve()
    try:
        return resolved.relative_to(REPO_ROOT).as_posix()
    except ValueError:
        return str(resolved)


def main() -> int:
    """Run the compatibility check and emit a deterministic JSON report."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--old",
        type=Path,
        default=REPO_ROOT / "tests" / "fixtures" / "contracts" / "previous-bundle",
    )
    parser.add_argument("--new", type=Path, default=REPO_ROOT / "contracts" / "v1")
    parser.add_argument("--migration-record", default=None)
    parser.add_argument("--report", type=Path, default=None)
    args = parser.parse_args()

    report = compare_bundles(
        args.old.resolve(), args.new.resolve(), migration_record=args.migration_record
    )
    report.old_bundle = _display_path(args.old)
    report.new_bundle = _display_path(args.new)
    rendered = report.model_dump_json(indent=2) + "\n"
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0 if report.compatible else 1


if __name__ == "__main__":
    sys.exit(main())
