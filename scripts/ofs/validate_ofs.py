#!/usr/bin/env python3
"""Validate OFS v0.2.0 provenance, templates, cross-file rules, and x-qaas bindings."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))

from qaas.contracts import validate_ofs_factory_references, validate_x_qaas_references  # noqa: E402
from qaas.ofs import (  # noqa: E402
    OFSError,
    default_templates_dir,
    load_factory,
    render_factory,
    scan_for_secrets,
    validate_factory,
    verify_provenance,
)


def _verify_upstream_reference(upstream_dir: Path, reference_dir: Path) -> list[str]:
    errors: list[str] = []
    provenance = json.loads(
        (upstream_dir / "PROVENANCE.json").read_text(encoding="utf-8")
    )
    for rel, entry in sorted(provenance["files"].items()):
        vendored = upstream_dir / rel
        upstream = reference_dir / rel
        if not upstream.is_file():
            errors.append(f"upstream reference missing {rel}")
            continue
        v_digest = hashlib.sha256(vendored.read_bytes()).hexdigest()
        u_digest = hashlib.sha256(upstream.read_bytes()).hexdigest()
        if v_digest != entry["sha256"] or u_digest != entry["sha256"]:
            errors.append(f"{rel}: SHA-256 mismatch against upstream reference")
    return errors


def validate_templates(
    templates_dir: Path, upstream_ref: Path | None = None
) -> list[str]:
    """Validate provenance, shipped OFS profiles, and canonical x-qaas bindings."""
    errors: list[str] = [
        f"provenance: {i.path}: {i.message}"
        for i in verify_provenance(templates_dir / "upstream")
    ]
    if upstream_ref is not None:
        errors.extend(
            _verify_upstream_reference(templates_dir / "upstream", upstream_ref)
        )

    for profile in ("consultancy-hosted", "client-hosted"):
        root = templates_dir / profile
        try:
            tree = load_factory(root)
            validate_factory(tree, templates_dir=templates_dir)
            findings = scan_for_secrets(tree)
            if findings:
                errors.append(
                    f"{profile}: plaintext credential findings: {len(findings)}"
                )
            rendered = render_factory(tree, templates_dir=templates_dir)
        except OFSError as exc:
            errors.append(f"{profile}: {exc}")
            continue

        ic_fixture = REPO_ROOT / f"tests/fixtures/ofs/{profile}-instance-config.json"
        instance_config = json.loads(ic_fixture.read_text(encoding="utf-8"))
        ref_issues = validate_ofs_factory_references(rendered.config, instance_config)
        errors.extend(f"{profile}: {i.code} {i.path}: {i.message}" for i in ref_issues)

    x_qaas_fixture = json.loads(
        (REPO_ROOT / "tests/fixtures/contracts/valid/x-qaas.json").read_text(
            encoding="utf-8"
        )
    )
    golden_ic = json.loads(
        (REPO_ROOT / "tests/fixtures/contracts/valid/instance-config.json").read_text(
            encoding="utf-8"
        )
    )
    for issue in validate_x_qaas_references(x_qaas_fixture, golden_ic):
        errors.append(f"x-qaas fixture: {issue.code} {issue.path}: {issue.message}")
    return errors


def main() -> int:
    """CLI entry point for OFS v0.2.0 validation."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--templates-dir", type=Path, default=default_templates_dir())
    parser.add_argument(
        "--upstream-ref",
        type=Path,
        default=Path("/root/upstream-ref/ofs-v0.2.0")
        if Path("/root/upstream-ref/ofs-v0.2.0").is_dir()
        else None,
    )
    args = parser.parse_args()
    errors = validate_templates(args.templates_dir.resolve(), args.upstream_ref)
    if errors:
        for err in errors:
            print(err)
        return 1
    print("OFS v0.2.0 provenance, templates, and x-qaas contract bindings valid")
    return 0


if __name__ == "__main__":
    sys.exit(main())
