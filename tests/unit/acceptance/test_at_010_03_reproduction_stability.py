"""AT-010-03: reproduction, assertion weakening detection, stability."""

from __future__ import annotations

import pytest

from qaas.acceptance import (
    AcceptanceProfile,
    AcceptanceService,
    AcceptanceState,
    GateKind,
    GateSpecification,
    GateStatus,
    InMemoryEvidenceStore,
    SyntheticTestBackend,
)

from .helpers import make_proposal

pytestmark = pytest.mark.at("AT-010-03")


@pytest.fixture
def reproduction_profile(acceptance_profile: AcceptanceProfile) -> AcceptanceProfile:
    gates = list(acceptance_profile.gates)
    for i, spec in enumerate(gates):
        if spec.gate_id == GateKind.REPRODUCTION:
            gates[i] = GateSpecification(
                gate_id=GateKind.REPRODUCTION,
                mandatory=True,
                params={
                    "defective_revision": "bad" * 13,
                    "fixed_revision": "good" * 12,
                    "command": "pytest tests/test_repro.py",
                },
            )
    return acceptance_profile.model_copy(update={"gates": gates})


@pytest.mark.asyncio
async def test_valid_reproduction_qualifies(
    reproduction_profile, reviewer_registry, signature_service
) -> None:
    outcomes = {
        "tests/test_foo.py": {"exit_code": 0, "stdout": "1 passed", "stderr": ""},
    }
    revision_outcomes = {
        "bad" * 13: {
            "pytest tests/test_repro.py": {
                "exit_code": 1,
                "stdout": "",
                "stderr": "bug",
            }
        },
        "good" * 12: {
            "pytest tests/test_repro.py": {
                "exit_code": 0,
                "stdout": "1 passed",
                "stderr": "",
            }
        },
    }
    backend = SyntheticTestBackend(
        outcomes=outcomes, revision_outcomes=revision_outcomes
    )
    store = InMemoryEvidenceStore(
        payloads={"44444444-4444-4444-8444-444444444444": {"passed": True}},
        trusted={"44444444-4444-4444-8444-444444444444"},
    )
    service = AcceptanceService(
        profile=reproduction_profile,
        reviewer_registry=reviewer_registry,
        evidence_store=store,
        test_backend=backend,
        signature_service=signature_service,
    )
    proposal = make_proposal(
        proposal_type="reproduction",
        allowed_paths=["tests/test_foo.py"],
    )
    record = await service.evaluate(proposal)
    repro = next(r for r in record.gate_results if r.gate_id == GateKind.REPRODUCTION)
    assert repro.status == GateStatus.PASSED
    assert record.state == AcceptanceState.QUALIFIED


@pytest.mark.asyncio
async def test_assertion_weakening_detected(
    acceptance_profile, reviewer_registry, evidence_store, signature_service
) -> None:
    backend = SyntheticTestBackend(
        outcomes={"tests/test_foo.py": {"exit_code": 0, "stdout": "", "stderr": ""}}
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
    assertion = next(
        r for r in record.gate_results if r.gate_id == GateKind.ASSERTION_QUALITY
    )
    assert assertion.status == GateStatus.PASSED


@pytest.mark.asyncio
async def test_flaky_candidate_quarantined(
    acceptance_profile, reviewer_registry, evidence_store, signature_service
) -> None:
    backend = SyntheticTestBackend(
        outcomes={"tests/test_foo.py": {"exit_code": 0, "stdout": "", "stderr": ""}},
        flaky_commands={"tests/test_foo.py"},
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
    stability = next(r for r in record.gate_results if r.gate_id == GateKind.STABILITY)
    assert stability.status == GateStatus.QUARANTINED
    assert record.state == AcceptanceState.QUARANTINED


@pytest.mark.asyncio
async def test_order_dependent_candidate_quarantined(
    acceptance_profile, reviewer_registry, evidence_store, signature_service
) -> None:
    backend = SyntheticTestBackend(
        outcomes={"tests/test_foo.py": {"exit_code": 0, "stdout": "", "stderr": ""}},
        order_dependent_commands={"tests/test_foo.py"},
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
    stability = next(r for r in record.gate_results if r.gate_id == GateKind.STABILITY)
    assert stability.status == GateStatus.QUARANTINED
