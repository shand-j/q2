"""AT-005-01: Multi-shard EvidenceBundle lineage and environment provenance."""

from __future__ import annotations

from pathlib import Path

import pytest
from helpers import (
    ALL_PERMISSIONS,
    ARTIFACT_IDS,
    INSTANCE_ID,
    OTHER_INSTANCE_ID,
    build_plan,
    register_complete_run,
    shard_result,
)

from qaas.contracts.canonical import run_spec_sha256
from qaas.contracts.common import RunStatus, ShardStatus
from qaas.contracts.models import EvidenceBundle
from qaas.contracts.validation import validate_contract
from qaas.evidence.errors import (
    CrossInstanceAccessError,
    DigestMismatchError,
    EvidenceNotFoundError,
)
from qaas.evidence.registry import bundle_to_wire, compute_bundle_sha256
from qaas.evidence.service import EvidenceService
from qaas.evidence.specs import RunEvidencePlan
from qaas.evidence.store import InMemoryEvidenceStore


@pytest.mark.at("AT-005-01")
async def test_multi_shard_bundle_binds_exact_runspec_environment_and_digests(
    service: EvidenceService,
    store: InMemoryEvidenceStore,
    sample_plan: RunEvidencePlan,
    run_spec_dict: dict,
    evidence_fixtures: Path,
) -> None:
    expected_spec_digest = run_spec_sha256(run_spec_dict)
    bundle = await register_complete_run(service, sample_plan, evidence_fixtures)

    assert bundle.run_spec_sha256 == expected_spec_digest
    assert bundle.instance_id == sample_plan.instance_id
    assert bundle.run_id == sample_plan.run_id
    assert bundle.attempt == 1
    assert bundle.status == RunStatus.PASSED
    assert bundle.completeness.complete is True
    assert bundle.completeness.missing_required == []

    assert [shard.shard_id for shard in bundle.shards] == [
        "shard-unit",
        "shard-browser",
    ]
    for shard in bundle.shards:
        assert shard.terminal_classification == ShardStatus.PASSED
        assert shard.required_artifacts_present is True

    assert bundle.environment.image_digest is not None
    assert bundle.environment.image_digest in bundle.environment.images
    assert bundle.environment.runtime.browser == "chromium-131.0.6778"
    assert bundle.environment.network_policy == "netpol-unit-python-v1"
    assert bundle.environment.network_mode == "ISOLATED"
    assert bundle.environment.region == "us-west1"

    assert len(bundle.artifacts) == 5
    for manifest in bundle.artifacts:
        artifact = await store.get_artifact(INSTANCE_ID, manifest.artifact_id)
        assert artifact is not None
        assert artifact.evidence_id == bundle.evidence_id
        assert artifact.runner_identity is not None
        assert artifact.sandbox_vm_id is not None
        assert manifest.digest == artifact.digest
        assert await service.registry.verify_artifact_digest(
            instance_id=INSTANCE_ID, artifact_id=manifest.artifact_id
        )

    assert bundle.bundle_sha256 == compute_bundle_sha256(bundle)
    validation = validate_contract("EvidenceBundle", bundle_to_wire(bundle))
    assert validation.valid, validation.errors

    reloaded = await service.get_bundle(
        instance_id=INSTANCE_ID,
        evidence_id=bundle.evidence_id,
        permissions=ALL_PERMISSIONS,
    )
    assert reloaded == bundle


@pytest.mark.at("AT-005-01")
async def test_retry_attempt_links_previous_attempt_and_preserves_prior_bundle(
    service: EvidenceService,
    run_spec_dict: dict,
    evidence_fixtures: Path,
) -> None:
    attempt1 = build_plan(run_spec_dict, evidence_fixtures, attempt=1)
    await service.create_plan(
        attempt1, instance_id=attempt1.instance_id, permissions=ALL_PERMISSIONS
    )
    await service.record_shard_result(
        instance_id=attempt1.instance_id,
        run_id=attempt1.run_id,
        attempt=1,
        result=shard_result("shard-unit", status="infrastructure_failed"),
        permissions=ALL_PERMISSIONS,
    )
    failed_bundle = await service.finalize_run(
        instance_id=attempt1.instance_id,
        run_id=attempt1.run_id,
        attempt=1,
        ended_at="2026-12-16T09:05:00Z",
        requested_status=RunStatus.INFRASTRUCTURE_FAILED,
        permissions=ALL_PERMISSIONS,
    )
    assert failed_bundle.status == RunStatus.INFRASTRUCTURE_FAILED
    assert failed_bundle.completeness.complete is False

    attempt2 = build_plan(run_spec_dict, evidence_fixtures, attempt=2)
    bundle2 = await register_complete_run(
        service,
        attempt2,
        evidence_fixtures,
        previous_attempt_id="attempt-1-shard-lineage",
    )
    assert bundle2.evidence_id != failed_bundle.evidence_id
    assert bundle2.run_spec_sha256 == failed_bundle.run_spec_sha256
    assert bundle2.status == RunStatus.PASSED
    assert all(
        shard.previous_attempt_id == "attempt-1-shard-lineage"
        for shard in bundle2.shards
    )


@pytest.mark.at("AT-005-01")
async def test_lineage_rejects_wrong_runspec_digest_cross_instance_and_tampering(
    service: EvidenceService,
    store: InMemoryEvidenceStore,
    sample_plan: RunEvidencePlan,
    run_spec_dict: dict,
    evidence_fixtures: Path,
) -> None:
    wrong_digest_plan = sample_plan.model_copy(
        update={"run_spec_sha256": "sha256:" + "f" * 64}
    )
    with pytest.raises(DigestMismatchError):
        await service.create_plan(
            wrong_digest_plan,
            instance_id=wrong_digest_plan.instance_id,
            permissions=ALL_PERMISSIONS,
        )

    bundle = await register_complete_run(service, sample_plan, evidence_fixtures)

    with pytest.raises(EvidenceNotFoundError):
        await service.get_bundle(
            instance_id=OTHER_INSTANCE_ID,
            evidence_id=bundle.evidence_id,
            permissions=ALL_PERMISSIONS,
        )
    with pytest.raises(CrossInstanceAccessError):
        await service.read_artifact(
            instance_id=INSTANCE_ID,
            artifact_id=ARTIFACT_IDS["unit_log"],
            permissions=frozenset(),
        )

    tampered = dict(bundle.model_dump(mode="json"))
    tampered["status"] = "failed"
    record = await store.get_bundle(INSTANCE_ID, bundle.evidence_id)
    assert record is not None
    store._bundles[bundle.evidence_id] = record.model_copy(update={"bundle": tampered})
    with pytest.raises(DigestMismatchError):
        await service.get_bundle(
            instance_id=INSTANCE_ID,
            evidence_id=bundle.evidence_id,
            permissions=ALL_PERMISSIONS,
        )


@pytest.mark.at("AT-005-01")
def test_golden_evidence_bundle_contract_fixture_still_validates(
    repo_root: Path,
) -> None:
    from qaas.contracts import validate_contract

    fixture = repo_root / "tests/fixtures/contracts/valid/evidence-bundle-passed.json"
    import json

    result = validate_contract("EvidenceBundle", json.loads(fixture.read_text()))
    assert result.valid
    assert EvidenceBundle.model_validate(result.data).status == RunStatus.PASSED
