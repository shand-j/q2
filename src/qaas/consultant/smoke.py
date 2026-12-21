"""Fail-closed smoke-pack orchestration seam for PRD-011."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from pathlib import Path

from qaas.consultant.models import SmokeCase, SmokeResult
from qaas.contracts.canonical import canonical_sha256
from qaas.events.errors import EventAuthenticationError
from qaas.events.verify import verify_hmac_signature


class SmokePackError(Exception):
    """Raised when the smoke pack itself is misconfigured."""


_SYNTHETIC_ONLY = "unconfigured: {} not available without --synthetic-smoke"


def run_smoke_pack(
    instance_id: str,
    *,
    export_root: Path,
    fail_case: str | None = None,
    synthetic: bool = False,
) -> SmokeResult:
    """Run the standard consultant smoke pack.

    The pack is fail-closed: any failed case causes ``overall == "failed"`` and
    blocks progressive activation. By default only the signed-event verification
    and canonical dedupe seams are real; other cases report ``unconfigured``.
    Pass ``synthetic=True`` to enable in-memory test doubles for unit/API/browser
    cancellation, evidence export, and teardown rehearsal.
    """
    if not export_root.is_dir():
        msg = f"export_root must be an existing directory: {export_root}"
        raise SmokePackError(msg)

    smoke_secret = secrets.token_hex(32)

    cases: list[SmokeCase] = []
    cases.append(_signed_event_case(instance_id, smoke_secret, fail_case))
    cases.append(_duplicate_replay_case(instance_id, fail_case))
    cases.append(_unit_sample_case(fail_case, synthetic=synthetic))
    cases.append(_api_sample_case(fail_case, synthetic=synthetic))
    cases.append(_browser_sample_case(fail_case, synthetic=synthetic))
    cases.append(_cancellation_case(fail_case, synthetic=synthetic))
    cases.append(
        _evidence_export_case(instance_id, export_root, fail_case, synthetic=synthetic)
    )
    cases.append(_teardown_rehearsal_case(fail_case, synthetic=synthetic))

    overall = "passed" if all(c.passed for c in cases) else "failed"
    return SmokeResult(
        instance_id=instance_id,
        overall=overall,  # type: ignore[arg-type]
        cases=cases,
    )


def _case(
    case_id: str, passed: bool, evidence: list[str], error: str | None
) -> SmokeCase:
    return SmokeCase(
        case_id=case_id,
        passed=passed,
        evidence=evidence,
        error=error,
    )


def _signed_event_case(
    instance_id: str, smoke_secret: str, fail_case: str | None
) -> SmokeCase:
    case_id = "signed_event"
    if fail_case == case_id:
        return _case(case_id, False, [], "injected synthetic signature failure")
    body = json.dumps(
        {"instance_id": instance_id, "event": "push", "repository": "synthetic/repo"}
    ).encode("utf-8")
    signature = (
        "sha256="
        + hmac.new(smoke_secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    )
    try:
        mac = verify_hmac_signature(smoke_secret, body, signature)
        return _case(case_id, True, [f"verified mac: {mac}"], None)
    except EventAuthenticationError as exc:
        return _case(case_id, False, [], str(exc))


def _duplicate_replay_case(instance_id: str, fail_case: str | None) -> SmokeCase:
    case_id = "duplicate_replay"
    if fail_case == case_id:
        return _case(case_id, False, [], "injected synthetic duplicate failure")
    seen: set[str] = set()
    duplicate = False
    for delivery_id in ("d1", "d1", "d2"):
        key = canonical_sha256({"instance_id": instance_id, "delivery_id": delivery_id})
        if key in seen:
            duplicate = True
        seen.add(key)
    return _case(
        case_id, duplicate, ["deduplication detected duplicate delivery"], None
    )


def _unit_sample_case(fail_case: str | None, *, synthetic: bool) -> SmokeCase:
    case_id = "unit_sample"
    if fail_case == case_id:
        return _case(case_id, False, [], "injected unit sample failure")
    if not synthetic:
        return _case(
            case_id,
            False,
            [],
            _SYNTHETIC_ONLY.format("unit sample runner"),
        )
    return _case(case_id, True, ["deterministic unit sample passed"], None)


def _api_sample_case(fail_case: str | None, *, synthetic: bool) -> SmokeCase:
    case_id = "api_sample"
    if fail_case == case_id:
        return _case(case_id, False, [], "injected api sample failure")
    if not synthetic:
        return _case(
            case_id,
            False,
            [],
            _SYNTHETIC_ONLY.format("API sample runner"),
        )
    return _case(case_id, True, ["deterministic api sample passed"], None)


def _browser_sample_case(fail_case: str | None, *, synthetic: bool) -> SmokeCase:
    case_id = "browser_sample"
    if fail_case == case_id:
        return _case(case_id, False, [], "injected browser sample failure")
    if not synthetic:
        return _case(
            case_id,
            False,
            [],
            _SYNTHETIC_ONLY.format("browser sample runner"),
        )
    return _case(case_id, True, ["synthetic browser check passed"], None)


def _cancellation_case(fail_case: str | None, *, synthetic: bool) -> SmokeCase:
    case_id = "cancellation"
    if fail_case == case_id:
        return _case(case_id, False, [], "injected cancellation failure")
    if not synthetic:
        return _case(
            case_id,
            False,
            [],
            _SYNTHETIC_ONLY.format("cancellation seam"),
        )
    return _case(
        case_id, True, ["cancel signal acknowledged and cleanup recorded"], None
    )


def _evidence_export_case(
    instance_id: str, export_root: Path, fail_case: str | None, *, synthetic: bool
) -> SmokeCase:
    case_id = "evidence_export"
    if fail_case == case_id:
        return _case(case_id, False, [], "injected export failure")
    if not synthetic:
        return _case(
            case_id,
            False,
            [],
            _SYNTHETIC_ONLY.format("evidence export seam"),
        )
    manifest = {
        "format": "q2-evidence-export/1",
        "instance_id": instance_id,
        "bundles": [],
        "artifacts": [],
    }
    path = export_root / f"smoke-export-{instance_id}.json"
    path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return _case(case_id, True, [f"export manifest written to {path}"], None)


def _teardown_rehearsal_case(fail_case: str | None, *, synthetic: bool) -> SmokeCase:
    case_id = "teardown_rehearsal"
    if fail_case == case_id:
        return _case(case_id, False, [], "injected teardown rehearsal failure")
    if not synthetic:
        return _case(
            case_id,
            False,
            [],
            _SYNTHETIC_ONLY.format("teardown rehearsal seam"),
        )
    return _case(
        case_id,
        True,
        ["resource deletion plan validated without mutating live state"],
        None,
    )
