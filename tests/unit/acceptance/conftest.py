"""Shared fixtures for PRD-010 acceptance tests."""

from __future__ import annotations

import pytest

from qaas.acceptance import (
    AcceptanceProfile,
    GateKind,
    GateSpecification,
    InMemoryEvidenceStore,
    ReviewerIdentity,
    ReviewerRegistry,
    SignatureService,
    SyntheticTestBackend,
)


@pytest.fixture
def acceptance_profile() -> AcceptanceProfile:
    return AcceptanceProfile(
        profile_id="acceptance-v1",
        version="1.0.0",
        profile_sha256="sha256:" + "a" * 64,
        gates=[
            GateSpecification(gate_id=GateKind.PROVENANCE, mandatory=True),
            GateSpecification(gate_id=GateKind.EVIDENCE_COMPLETENESS, mandatory=True),
            GateSpecification(gate_id=GateKind.COMPILATION, mandatory=True),
            GateSpecification(gate_id=GateKind.TEST_DISCOVERY, mandatory=True),
            GateSpecification(gate_id=GateKind.INTENDED_TESTS, mandatory=True),
            GateSpecification(gate_id=GateKind.HIDDEN_TESTS, mandatory=False),
            GateSpecification(gate_id=GateKind.REPRODUCTION, mandatory=False),
            GateSpecification(gate_id=GateKind.STABILITY, mandatory=True),
            GateSpecification(gate_id=GateKind.COVERAGE, mandatory=False),
            GateSpecification(gate_id=GateKind.MUTATION, mandatory=False),
            GateSpecification(gate_id=GateKind.ASSERTION_QUALITY, mandatory=True),
            GateSpecification(gate_id=GateKind.MAINTAINABILITY, mandatory=True),
            GateSpecification(gate_id=GateKind.SECURITY, mandatory=True),
        ],
        max_diff_lines=200,
        require_two_approvers_for_promote=True,
    )


@pytest.fixture
def reviewer_registry() -> ReviewerRegistry:
    registry = ReviewerRegistry()
    registry.register(
        ReviewerIdentity(
            reviewer_id="11111111-1111-4111-8111-111111111111",
            identity="human-reviewer-1",
            identity_kind="human",
            scopes=["review", "approve"],
            public_key_fingerprint="fp-reviewer-1",
        )
    )
    registry.register(
        ReviewerIdentity(
            reviewer_id="22222222-2222-4222-8222-222222222222",
            identity="human-reviewer-2",
            identity_kind="human",
            scopes=["review", "approve"],
            public_key_fingerprint="fp-reviewer-2",
        )
    )
    registry.register(
        ReviewerIdentity(
            reviewer_id="33333333-3333-4333-8333-333333333333",
            identity="author-agent",
            identity_kind="similarity_check",
            scopes=["review", "approve"],
            is_authoring_agent=True,
        )
    )
    return registry


@pytest.fixture
def evidence_store() -> InMemoryEvidenceStore:
    return InMemoryEvidenceStore(
        payloads={
            "44444444-4444-4444-8444-444444444444": {"type": "test_run", "passed": True}
        },
        trusted={"44444444-4444-4444-8444-444444444444"},
    )


@pytest.fixture
def passing_test_backend() -> SyntheticTestBackend:
    return SyntheticTestBackend(
        outcomes={
            "tests/test_foo.py": {"exit_code": 0, "stdout": "1 passed", "stderr": ""}
        }
    )


@pytest.fixture
def signature_service() -> SignatureService:
    return SignatureService(secret_key=b"test-key")
