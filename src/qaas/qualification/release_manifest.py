"""Release candidate manifest builder and offline checker for PRD-013."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from qaas.evidence.specs import new_id, to_utc_iso
from qaas.qualification.errors import InconclusiveError, UnauthorizedApprovalError
from qaas.qualification.models import (
    ApprovalRef,
    Gate,
    ReleaseCandidateManifest,
    SourceDigests,
)
from qaas.qualification.sign import compute_digest, sign_record, verify_record

REPO_ROOT = Path(__file__).resolve().parents[3]
SCHEMA_VERSION = "1.1.0"


def _sha256_file(path: Path) -> str:
    return f"sha256:{hashlib.sha256(path.read_bytes()).hexdigest()}"


def _sha256_text(text: str) -> str:
    return f"sha256:{hashlib.sha256(text.encode('utf-8')).hexdigest()}"


def _reject_constant(token: str) -> Any:
    raise ValueError(f"non-standard JSON constant {token!r}")


def _reject_non_finite(value: Any) -> Any:
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError("non-finite JSON number")
    if isinstance(value, dict):
        for item in value.values():
            _reject_non_finite(item)
    elif isinstance(value, list):
        for item in value:
            _reject_non_finite(item)
    return value


def _reject_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key {key!r}")
        obj[key] = val
    return obj


def load_strict_json(text: str) -> Any:
    """Parse strict RFC 8259 JSON."""
    return _reject_non_finite(
        json.loads(
            text,
            parse_constant=_reject_constant,
            object_pairs_hook=_reject_duplicate_pairs,
        )
    )


def render_manifest(manifest: dict[str, Any]) -> str:
    """Render a canonical manifest with sorted keys and a trailing newline."""
    return (
        json.dumps(
            manifest, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False
        )
        + "\n"
    )


def source_digests(
    repo_root: Path,
    *,
    evaluation_set_sha256: str,
    blueprint_sha256: str,
    runner_image: str,
    sandbox_image: str,
    model_profile_digest: str,
    policy_digest: str,
) -> SourceDigests:
    """Compute source digests for a release candidate."""
    contracts_dir = repo_root / "contracts" / "v1"
    schemas = {
        str(p.relative_to(repo_root)): _sha256_file(p)
        for p in sorted(contracts_dir.glob("*.json"))
    }
    return SourceDigests(
        prd_yaml_sha256=_sha256_file(repo_root / "prd" / "Agentic-QE-PRDs.yaml"),
        prd_json_sha256=_sha256_file(repo_root / "prd" / "Agentic-QE-PRDs.json"),
        contracts_schemas_sha256=schemas,
        evaluation_set_sha256=evaluation_set_sha256,
        blueprint_sha256=blueprint_sha256,
        runner_image=runner_image,
        sandbox_image=sandbox_image,
        model_profile_digest=model_profile_digest,
        policy_digest=policy_digest,
    )


class ReleaseCandidateManifestBuilder:
    """Build and offline-verify release candidate manifests."""

    def __init__(
        self,
        release_name: str,
        blueprint_version: str,
        previous_version: str,
        source_digests: SourceDigests,
        evaluation_set_version: str,
        rollback_target: str,
        *,
        live_evidence_blocked: bool = True,
        review_provenance_blocked: bool = True,
    ) -> None:
        self.release_name = release_name
        self.blueprint_version = blueprint_version
        self.previous_version = previous_version
        self.source_digests = source_digests
        self.evaluation_set_version = evaluation_set_version
        self.rollback_target = rollback_target
        self.live_evidence_blocked = live_evidence_blocked
        self.review_provenance_blocked = review_provenance_blocked

    def build(
        self,
        gates: list[Gate],
        scorecard_refs: list[str],
        approval_refs: list[ApprovalRef],
        known_limitations: list[str] | None = None,
    ) -> ReleaseCandidateManifest:
        """Build a release candidate manifest and fail-closed if evidence is missing."""
        if self.live_evidence_blocked:
            raise InconclusiveError(
                "mandatory live evidence is missing; cannot claim GA"
            )
        if self.review_provenance_blocked:
            raise InconclusiveError("review provenance is blocked; cannot claim GA")
        live_passed = any(g.kind == "live" and g.status == "passed" for g in gates)
        if not live_passed:
            raise InconclusiveError(
                "GA manifest requires at least one passed live gate"
            )
        if not approval_refs:
            raise UnauthorizedApprovalError(
                "GA manifest requires at least one signed approval ref"
            )
        for ref in approval_refs:
            if not ref.signature:
                raise UnauthorizedApprovalError(
                    f"approval ref {ref.approval_id} is unsigned"
                )
        manifest = ReleaseCandidateManifest(
            schema_version=SCHEMA_VERSION,
            candidate_id=new_id(),
            release_name=self.release_name,
            blueprint_version=self.blueprint_version,
            previous_version=self.previous_version,
            created_at=to_utc_iso(datetime.now(UTC)),
            source_digests=self.source_digests,
            evaluation_set_version=self.evaluation_set_version,
            gates=tuple(gates),
            scorecard_refs=tuple(scorecard_refs),
            known_limitations=tuple(known_limitations or []),
            approval_refs=tuple(approval_refs),
            rollback_target=self.rollback_target,
            live_evidence_blocked=self.live_evidence_blocked,
            review_provenance_blocked=self.review_provenance_blocked,
            manifest_digest="sha256:" + "0" * 64,
        )
        manifest.manifest_digest = compute_digest(manifest)
        return manifest

    def sign(
        self, manifest: ReleaseCandidateManifest, secret_hex: str
    ) -> ReleaseCandidateManifest:
        """Sign the manifest and return it."""
        manifest.signature = sign_record(manifest, secret_hex)
        return manifest

    def verify(
        self,
        manifest: ReleaseCandidateManifest,
        secret_hex: str,
    ) -> None:
        """Verify manifest signature and digest."""
        verify_record(manifest, secret_hex, manifest.signature)


def check_manifest_file(path: Path) -> list[str]:
    """Offline check of a release candidate manifest file."""
    problems: list[str] = []
    try:
        raw = path.read_bytes()
        data = load_strict_json(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        return [f"unable to load manifest: {exc}"]
    if not isinstance(data, dict):
        return ["manifest must be a JSON object"]
    try:
        rendered = render_manifest(data)
    except (ValueError, TypeError) as exc:
        return [f"manifest is not canonical: {exc}"]
    if raw != rendered.encode("utf-8"):
        problems.append("manifest is not in canonical form")
    if data.get("schema_version") != SCHEMA_VERSION:
        problems.append(f"schema_version mismatch: expected {SCHEMA_VERSION}")
    if data.get("live_evidence_blocked"):
        problems.append("live evidence blocked; GA claim is not allowed")
    return problems


def main(argv: list[str] | None = None) -> int:
    """CLI for manifest verification."""
    parser = argparse.ArgumentParser(
        description="Verify a PRD-013 release candidate manifest"
    )
    parser.add_argument("manifest", type=Path)
    args = parser.parse_args(argv)
    problems = check_manifest_file(args.manifest)
    for problem in problems:
        print(f"[FAIL] {problem}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
