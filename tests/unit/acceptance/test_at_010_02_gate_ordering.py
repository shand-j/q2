"""AT-010-02: gate ordering, cheap gates first, failure classification."""

from __future__ import annotations

import pytest

from qaas.acceptance import (
    AcceptanceService,
    AcceptanceState,
    GateStatus,
    InMemoryEvidenceStore,
    SyntheticTestBackend,
)

from .helpers import make_proposal

pytestmark = pytest.mark.at("AT-010-02")


@pytest.mark.asyncio
async def test_invalid_provenance_stops_early(
    acceptance_profile, reviewer_registry, passing_test_backend, signature_service
) -> None:
    store = InMemoryEvidenceStore(
        payloads={"44444444-4444-4444-8444-444444444444": {"passed": True}},
        trusted={"44444444-4444-4444-8444-444444444444"},
    )
    service = AcceptanceService(
        profile=acceptance_profile,
        reviewer_registry=reviewer_registry,
        evidence_store=store,
        test_backend=passing_test_backend,
        signature_service=signature_service,
    )
    proposal = make_proposal(content_ref="http://external/patch")
    record = await service.evaluate(proposal)
    provenance = next(r for r in record.gate_results if r.gate_id.value == "provenance")
    assert provenance.status == GateStatus.FAILED
    assert record.state == AcceptanceState.REJECTED


@pytest.mark.asyncio
async def test_missing_evidence_fails_before_behavioral(
    acceptance_profile, reviewer_registry, passing_test_backend, signature_service
) -> None:
    store = InMemoryEvidenceStore(payloads={}, trusted=set())
    service = AcceptanceService(
        profile=acceptance_profile,
        reviewer_registry=reviewer_registry,
        evidence_store=store,
        test_backend=passing_test_backend,
        signature_service=signature_service,
    )
    proposal = make_proposal(evidence_ids=["00000000-0000-4000-8000-000000000000"])
    record = await service.evaluate(proposal)
    evidence = next(
        r for r in record.gate_results if r.gate_id.value == "evidence_completeness"
    )
    assert evidence.status == GateStatus.STALE
    intended = next(
        (r for r in record.gate_results if r.gate_id.value == "intended_tests"), None
    )
    assert intended is None or intended.status == GateStatus.PENDING


@pytest.mark.asyncio
async def test_behavioral_failure_classified(
    acceptance_profile, reviewer_registry, evidence_store, signature_service
) -> None:
    backend = SyntheticTestBackend(
        outcomes={
            "tests/test_foo.py": {
                "exit_code": 1,
                "stdout": "",
                "stderr": "AssertionError",
            }
        }
    )
    service = AcceptanceService(
        profile=acceptance_profile,
        reviewer_registry=reviewer_registry,
        evidence_store=evidence_store,
        test_backend=backend,
        signature_service=signature_service,
    )
    proposal = make_proposal()
    record = await service.evaluate(proposal)
    intended = next(
        r for r in record.gate_results if r.gate_id.value == "intended_tests"
    )
    assert intended.status == GateStatus.FAILED
    assert intended.failure_class is not None
    assert record.state == AcceptanceState.REJECTED


@pytest.mark.asyncio
async def test_zero_discovered_tests_rejects(
    acceptance_profile,
    reviewer_registry,
    evidence_store,
    passing_test_backend,
    signature_service,
) -> None:
    service = AcceptanceService(
        profile=acceptance_profile,
        reviewer_registry=reviewer_registry,
        evidence_store=evidence_store,
        test_backend=passing_test_backend,
        signature_service=signature_service,
    )
    proposal = make_proposal(allowed_paths=["src/calc.py"])
    record = await service.evaluate(proposal)
    discovery = next(
        r for r in record.gate_results if r.gate_id.value == "test_discovery"
    )
    assert discovery.status == GateStatus.FAILED
    assert record.state == AcceptanceState.REJECTED
