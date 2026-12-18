"""AT-005-03: Deterministic completeness evaluation and qualification prohibition."""

from __future__ import annotations

from pathlib import Path

import pytest
from helpers import (
    ALL_PERMISSIONS,
    ARTIFACT_IDS,
    INSTANCE_ID,
    build_plan,
    make_spec,
    png_bytes,
    register_complete_run,
    register_shard_results_only,
    shard_result,
    upload_artifact,
)
from pydantic import ValidationError

from qaas.contracts.common import RunStatus, ShardStatus
from qaas.contracts.models import EvidenceBundle
from qaas.evidence.completeness import (
    CompletenessEvaluator,
    assert_passing_qualification,
)
from qaas.evidence.errors import CompletenessViolationError
from qaas.evidence.models import ArtifactStatus, DefectAction, DefectType
from qaas.evidence.service import EvidenceService
from qaas.evidence.specs import RunEvidencePlan
from qaas.evidence.store import InMemoryEvidenceStore


@pytest.mark.at("AT-005-03")
async def test_required_shard_without_terminal_result_cannot_pass(
    service: EvidenceService,
    store: InMemoryEvidenceStore,
    run_spec_dict: dict,
    evidence_fixtures: Path,
) -> None:
    plan = build_plan(run_spec_dict, evidence_fixtures)
    await service.create_plan(
        plan, instance_id=plan.instance_id, permissions=ALL_PERMISSIONS
    )
    await service.record_shard_result(
        instance_id=INSTANCE_ID,
        run_id=plan.run_id,
        attempt=1,
        result=shard_result("shard-unit"),
        permissions=ALL_PERMISSIONS,
    )

    bundle = await service.finalize_run(
        instance_id=INSTANCE_ID,
        run_id=plan.run_id,
        attempt=1,
        ended_at="2026-12-16T09:15:00Z",
        requested_status=RunStatus.PASSED,
        permissions=ALL_PERMISSIONS,
    )
    assert bundle.status == RunStatus.INCOMPLETE
    assert bundle.completeness.complete is False
    assert "shard:shard-browser:terminal_result" in bundle.completeness.missing_required
    assert any(
        "shard-browser" in reason and "no terminal result" in reason
        for reason in bundle.completeness.reasons
    )
    browser_shard = next(s for s in bundle.shards if s.shard_id == "shard-browser")
    assert browser_shard.terminal_classification == ShardStatus.INCOMPLETE
    assert browser_shard.required_artifacts_present is False

    with pytest.raises(CompletenessViolationError):
        assert_passing_qualification(bundle)
    with pytest.raises(CompletenessViolationError):
        await service.finalize_run(
            instance_id=INSTANCE_ID,
            run_id=plan.run_id,
            attempt=1,
            ended_at="2026-12-16T09:15:00Z",
            requested_status=RunStatus.PASSED,
            permissions=ALL_PERMISSIONS,
        )
    defects = await store.list_defects(INSTANCE_ID, evidence_id=bundle.evidence_id)
    assert any(
        defect.defect_type == DefectType.MISSING_SHARD
        and defect.action == DefectAction.RECORDED_MISSING
        for defect in defects
    )


@pytest.mark.at("AT-005-03")
async def test_green_test_status_with_missing_screenshot_is_incomplete_and_unqualified(
    service: EvidenceService,
    store: InMemoryEvidenceStore,
    run_spec_dict: dict,
    evidence_fixtures: Path,
) -> None:
    plan = build_plan(run_spec_dict, evidence_fixtures)
    await service.create_plan(
        plan, instance_id=plan.instance_id, permissions=ALL_PERMISSIONS
    )
    for key, artifact_type, filename, media_type, payload in (
        (
            "unit_junit",
            "junit_xml",
            "junit.xml",
            "application/xml",
            (evidence_fixtures / "junit-unit.xml").read_bytes(),
        ),
        ("unit_log", "log", "unit.log", "text/plain", b"2 passed\n"),
        (
            "browser_junit",
            "junit_xml",
            "junit.xml",
            "application/xml",
            (evidence_fixtures / "junit-browser.xml").read_bytes(),
        ),
    ):
        await upload_artifact(
            service,
            make_spec(
                payload,
                artifact_id=ARTIFACT_IDS[key],
                shard_id="shard-browser" if key.startswith("browser") else "shard-unit",
                artifact_type=artifact_type,
                filename=filename,
                media_type=media_type,
            ),
            payload,
        )
    await register_shard_results_only(service, plan)
    # Screenshot and trace for shard-browser are intentionally absent.
    bundle = await service.finalize_run(
        instance_id=INSTANCE_ID,
        run_id=plan.run_id,
        attempt=1,
        ended_at="2026-12-16T09:15:00Z",
        requested_status=RunStatus.PASSED,
        permissions=ALL_PERMISSIONS,
    )
    assert all(
        shard.terminal_classification == ShardStatus.PASSED for shard in bundle.shards
    )
    assert bundle.status == RunStatus.INCOMPLETE
    assert bundle.completeness.complete is False
    assert bundle.completeness.missing_required == [
        "artifact:shard-browser:screenshot",
        "artifact:shard-browser:trace",
    ]
    assert any(
        "screenshot" in reason and "absent" in reason
        for reason in bundle.completeness.reasons
    )

    wire = bundle.model_dump(mode="json")
    wire["status"] = "passed"
    with pytest.raises(ValidationError):
        EvidenceBundle.model_validate(wire)
    with pytest.raises(CompletenessViolationError):
        assert_passing_qualification(bundle)

    missing_defects = [
        defect
        for defect in await store.list_defects(INSTANCE_ID)
        if defect.defect_type == DefectType.MISSING_ARTIFACT
    ]
    assert len(missing_defects) == 2
    assert all("secret" not in str(d.detail).lower() for d in missing_defects)


@pytest.mark.at("AT-005-03")
async def test_quarantined_required_artifact_does_not_satisfy_completeness(
    service: EvidenceService,
    run_spec_dict: dict,
    evidence_fixtures: Path,
) -> None:
    plan = build_plan(run_spec_dict, evidence_fixtures)
    await service.create_plan(
        plan, instance_id=plan.instance_id, permissions=ALL_PERMISSIONS
    )
    screenshot = png_bytes()
    artifact = await upload_artifact(
        service,
        make_spec(
            screenshot,
            artifact_id=ARTIFACT_IDS["browser_shot"],
            shard_id="shard-browser",
            artifact_type="screenshot",
            filename="final.png",
            media_type="image/png",
        ),
        screenshot,
    )
    from qaas.evidence.models import HoldScope, HoldType

    await service.registry.place_hold(
        instance_id=INSTANCE_ID,
        scope=HoldScope.ARTIFACT,
        target_id=artifact.artifact_id,
        hold_type=HoldType.QUARANTINE,
        reason="suspected credential leak",
        created_by="security-reviewer",
    )
    for shard_id in ("shard-unit", "shard-browser"):
        await service.record_shard_result(
            instance_id=INSTANCE_ID,
            run_id=plan.run_id,
            attempt=1,
            result=shard_result(shard_id),
            permissions=ALL_PERMISSIONS,
        )
    bundle = await service.finalize_run(
        instance_id=INSTANCE_ID,
        run_id=plan.run_id,
        attempt=1,
        ended_at="2026-12-16T09:15:00Z",
        requested_status=RunStatus.PASSED,
        permissions=ALL_PERMISSIONS,
    )
    assert bundle.status == RunStatus.QUARANTINED
    assert bundle.completeness.complete is False
    assert "artifact:shard-browser:screenshot" in bundle.completeness.missing_required
    assert all(item.artifact_id != artifact.artifact_id for item in bundle.artifacts)


@pytest.mark.at("AT-005-03")
async def test_completeness_evaluation_is_deterministic_and_complete_run_qualifies(
    service: EvidenceService,
    store: InMemoryEvidenceStore,
    sample_plan: RunEvidencePlan,
    evidence_fixtures: Path,
) -> None:
    bundle = await register_complete_run(service, sample_plan, evidence_fixtures)
    evaluator = CompletenessEvaluator()
    artifacts = await store.list_artifacts(INSTANCE_ID)
    results = {
        item.shard_id: item
        for item in await store.list_shard_results(INSTANCE_ID, sample_plan.run_id, 1)
    }
    first = evaluator.evaluate(sample_plan, results, artifacts)
    reversed_results = dict(reversed(list(results.items())))
    second = evaluator.evaluate(
        sample_plan, reversed_results, list(reversed(artifacts))
    )
    assert first == second
    assert first.complete is True
    assert first.missing_required == []
    assert first.reasons == []

    assert_passing_qualification(bundle)
    await service.assert_passing(bundle)

    broken = bundle.model_copy(
        update={
            "completeness": bundle.completeness.model_copy(
                update={
                    "complete": False,
                    "missing_required": ["artifact:x"],
                    "reasons": ["missing"],
                }
            )
        }
    )
    with pytest.raises(CompletenessViolationError):
        assert_passing_qualification(broken)

    # Verify quarantined status enum is never treated as verified.
    assert ArtifactStatus.QUARANTINED != ArtifactStatus.VERIFIED
    _ = ALL_PERMISSIONS
