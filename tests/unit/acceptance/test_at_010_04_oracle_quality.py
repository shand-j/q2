"""AT-010-04: oracle quality, coverage diagnostic, mutation."""

from __future__ import annotations

import pytest

from qaas.acceptance import (
    AcceptanceProfile,
    AcceptanceService,
    AcceptanceState,
    GateKind,
    GateSpecification,
    GateStatus,
)

from .helpers import make_proposal

pytestmark = pytest.mark.at("AT-010-04")


@pytest.fixture
def oracle_profile(acceptance_profile: AcceptanceProfile) -> AcceptanceProfile:
    gates = list(acceptance_profile.gates)
    for i, spec in enumerate(gates):
        if spec.gate_id == GateKind.MUTATION:
            gates[i] = GateSpecification(
                gate_id=GateKind.MUTATION,
                mandatory=True,
                params={"mutants_killed": 2, "mutants_total": 10},
            )
    return acceptance_profile.model_copy(update={"gates": gates})


@pytest.mark.asyncio
async def test_coverage_alone_does_not_qualify(
    acceptance_profile,
    reviewer_registry,
    evidence_store,
    passing_test_backend,
    signature_service,
) -> None:
    profile = acceptance_profile.model_copy(
        update={
            "gates": [
                g.model_copy(update={"params": {"line_coverage": 1.0}})
                if g.gate_id == GateKind.COVERAGE
                else g
                for g in acceptance_profile.gates
            ]
        }
    )
    service = AcceptanceService(
        profile=profile,
        reviewer_registry=reviewer_registry,
        evidence_store=evidence_store,
        test_backend=passing_test_backend,
        signature_service=signature_service,
    )
    proposal = make_proposal()
    record = await service.evaluate(proposal)
    coverage = next(r for r in record.gate_results if r.gate_id == GateKind.COVERAGE)
    assert coverage.status == GateStatus.PASSED
    assert coverage.diagnostics["sufficient_alone"] is False


@pytest.mark.asyncio
async def test_vacuous_assertion_rejected(
    acceptance_profile,
    reviewer_registry,
    evidence_store,
    passing_test_backend,
    signature_service,
) -> None:
    profile = acceptance_profile.model_copy(
        update={
            "gates": [
                g.model_copy(update={"params": {"vacuous_assertion_count": 1}})
                if g.gate_id == GateKind.ASSERTION_QUALITY
                else g
                for g in acceptance_profile.gates
            ]
        }
    )
    service = AcceptanceService(
        profile=profile,
        reviewer_registry=reviewer_registry,
        evidence_store=evidence_store,
        test_backend=passing_test_backend,
        signature_service=signature_service,
    )
    proposal = make_proposal()
    record = await service.evaluate(proposal)
    assertion = next(
        r for r in record.gate_results if r.gate_id == GateKind.ASSERTION_QUALITY
    )
    assert assertion.status == GateStatus.FAILED
    assert record.state == AcceptanceState.REJECTED


@pytest.mark.asyncio
async def test_weak_mutation_score_rejected(
    oracle_profile,
    reviewer_registry,
    evidence_store,
    passing_test_backend,
    signature_service,
) -> None:
    service = AcceptanceService(
        profile=oracle_profile,
        reviewer_registry=reviewer_registry,
        evidence_store=evidence_store,
        test_backend=passing_test_backend,
        signature_service=signature_service,
    )
    proposal = make_proposal()
    record = await service.evaluate(proposal)
    mutation = next(r for r in record.gate_results if r.gate_id == GateKind.MUTATION)
    assert mutation.status == GateStatus.FAILED
    assert record.state == AcceptanceState.REJECTED


@pytest.mark.asyncio
async def test_maintainability_diff_within_limit(
    acceptance_profile,
    reviewer_registry,
    evidence_store,
    passing_test_backend,
    signature_service,
) -> None:
    profile = acceptance_profile.model_copy(update={"max_diff_lines": 5})
    service = AcceptanceService(
        profile=profile,
        reviewer_registry=reviewer_registry,
        evidence_store=evidence_store,
        test_backend=passing_test_backend,
        signature_service=signature_service,
    )
    proposal = make_proposal()
    record = await service.evaluate(proposal)
    maintainability = next(
        r for r in record.gate_results if r.gate_id == GateKind.MAINTAINABILITY
    )
    assert maintainability.status == GateStatus.PASSED


@pytest.mark.asyncio
async def test_maintainability_diff_exceeds_limit(
    acceptance_profile,
    reviewer_registry,
    evidence_store,
    passing_test_backend,
    signature_service,
) -> None:
    gates = list(acceptance_profile.gates)
    for i, spec in enumerate(gates):
        if spec.gate_id == GateKind.MAINTAINABILITY:
            gates[i] = spec.model_copy(update={"params": {"diff_lines": 500}})
    profile = acceptance_profile.model_copy(
        update={"gates": gates, "max_diff_lines": 5}
    )
    service = AcceptanceService(
        profile=profile,
        reviewer_registry=reviewer_registry,
        evidence_store=evidence_store,
        test_backend=passing_test_backend,
        signature_service=signature_service,
    )
    proposal = make_proposal()
    record = await service.evaluate(proposal)
    maintainability = next(
        r for r in record.gate_results if r.gate_id == GateKind.MAINTAINABILITY
    )
    assert maintainability.status == GateStatus.FAILED
    assert record.state == AcceptanceState.REJECTED
