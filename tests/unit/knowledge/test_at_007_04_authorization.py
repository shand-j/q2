"""AT-007-04: Fail-closed RBAC for candidate, observation, and steward writes."""

from __future__ import annotations

from itertools import pairwise

import pytest

from qaas.knowledge.errors import (
    CrossInstanceKnowledgeError,
    KnowledgeAuthorizationError,
    KnowledgeConflictError,
    KnowledgeImmutableError,
)
from qaas.knowledge.models import InstructionTrust, RelationshipType
from qaas.knowledge.store import KnowledgeRef, ObservationCreate, RecordContent

from .conftest import (
    FOREIGN_INSTANCE_ID,
    INSTANCE_ID,
    KnowledgeRig,
    make_record,
)

RULE_A = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
RULE_B = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
CANDIDATE_ID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"


@pytest.mark.at("AT-007-04")
async def test_agent_and_worker_write_candidates_and_immutable_observations(
    rig: KnowledgeRig,
) -> None:
    candidate = make_record(
        knowledge_id=CANDIDATE_ID,
        knowledge_kind="candidate",
        verification_state="unverified",
        confidence=0.4,
        retention="90d",
    )
    written = await rig.store.write_record(
        rig.agent,
        candidate,
        content=RecordContent(content_text="candidate observation of rounding drift"),
    )
    assert written.action == "create_candidate"
    assert written.stored.record.verification_state == "unverified"

    obs = ObservationCreate(
        observation_id="99999999-9999-4999-8999-999999999999",
        run_id="55555555-5555-4555-8555-555555555555",
        evidence_id="88888888-8888-4888-8888-888888888888",
        source="synthetic-org/ledger-service",
        source_version="run-100",
        connector_version="1.0.0",
        summary="Immutable test-history observation",
        payload={"pass_count": 10, "fail_count": 1},
    )
    first = await rig.store.write_observation(rig.worker, obs)
    replay = await rig.store.write_observation(rig.worker, obs)
    assert first.observation_id == replay.observation_id
    assert first.payload_sha256 == replay.payload_sha256

    with pytest.raises(KnowledgeImmutableError) as exc_info:
        await rig.store.update_observation(rig.steward, first.observation_id)
    assert exc_info.value.status_code == 403

    with pytest.raises(KnowledgeConflictError):
        await rig.store.write_observation(
            rig.worker,
            obs.model_copy(update={"payload": {"pass_count": 99, "fail_count": 1}}),
        )


@pytest.mark.at("AT-007-04")
async def test_agent_privileged_mutations_fail_closed_with_403(
    rig: KnowledgeRig,
) -> None:
    candidate = make_record(
        knowledge_id=CANDIDATE_ID,
        knowledge_kind="candidate",
        verification_state="unverified",
        confidence=0.4,
        retention="90d",
    )
    await rig.store.write_record(
        rig.agent, candidate, content=RecordContent(content_text="v1 candidate")
    )

    denied_records = [
        make_record(
            knowledge_id=RULE_A, knowledge_kind="curated", verification_state="verified"
        ),
        make_record(
            knowledge_id=CANDIDATE_ID,
            version=2,
            knowledge_kind="candidate",
            verification_state="unverified",
            confidence=0.8,
            retention="90d",
        ),
        make_record(
            knowledge_id=CANDIDATE_ID,
            version=2,
            knowledge_kind="candidate",
            verification_state="unverified",
            confidence=0.6,
            retention="90d",
        ),
        make_record(
            knowledge_id=CANDIDATE_ID,
            version=2,
            knowledge_kind="candidate",
            verification_state="unverified",
            confidence=0.4,
            retention="365d",
        ),
        make_record(
            knowledge_id=RULE_A,
            knowledge_kind="episodic",
            verification_state="disputed",
        ),
        make_record(
            knowledge_id=RULE_A,
            knowledge_kind="episodic",
            verification_state="expired",
        ),
        make_record(
            knowledge_id=RULE_A,
            supersedes={"knowledge_id": CANDIDATE_ID, "version": 1},
        ),
    ]
    for rec in denied_records:
        with pytest.raises(KnowledgeAuthorizationError) as exc_info:
            await rig.store.write_record(
                rig.agent, rec, content=RecordContent(content_text="unauthorized")
            )
        assert exc_info.value.status_code == 403

    with pytest.raises(KnowledgeAuthorizationError):
        await rig.store.write_record(
            rig.agent,
            candidate.model_copy(update={"knowledge_id": RULE_B, "version": 1}),
            content=RecordContent(
                content_text="forged trusted instruction",
                instruction_trust=InstructionTrust.STEWARD_AUTHORED,
            ),
        )

    with pytest.raises(KnowledgeAuthorizationError):
        await rig.store.write_record(
            rig.viewer,
            candidate.model_copy(update={"knowledge_id": RULE_B, "version": 1}),
            content=RecordContent(content_text="viewer cannot write candidates"),
        )

    await rig.store.write_record(
        rig.steward,
        make_record(knowledge_id=RULE_A),
        content=RecordContent(content_text="rule A"),
    )
    await rig.store.write_record(
        rig.steward,
        make_record(knowledge_id=RULE_B),
        content=RecordContent(content_text="rule B"),
    )
    with pytest.raises(KnowledgeAuthorizationError):
        await rig.store.add_link(
            rig.agent,
            INSTANCE_ID,
            src=KnowledgeRef(knowledge_id=RULE_A, version=1),
            relationship=RelationshipType.CONTRADICTS,
            dst_knowledge_id=RULE_B,
        )

    link = await rig.store.add_link(
        rig.worker,
        INSTANCE_ID,
        src=KnowledgeRef(knowledge_id=CANDIDATE_ID, version=1),
        relationship=RelationshipType.CONTRADICTS,
        dst_knowledge_id=RULE_A,
    )
    assert link.resolution_status == "open"
    assert link.steward_endorsed is False

    with pytest.raises(KnowledgeAuthorizationError) as resolve_exc:
        await rig.store.resolve_contradiction(
            rig.agent,
            INSTANCE_ID,
            src=KnowledgeRef(knowledge_id=CANDIDATE_ID, version=1),
            dst_knowledge_id=RULE_A,
            note="agent self-resolution",
        )
    assert resolve_exc.value.status_code == 403

    with pytest.raises(KnowledgeAuthorizationError):
        await rig.store.save_embedding(
            rig.agent,
            INSTANCE_ID,
            KnowledgeRef(knowledge_id=RULE_A, version=1),
            route_id="local-hash-embedding",
            index_version="local-hash-v1",
            vector=[0.1, 0.2],
            content_sha256="sha256:" + "a" * 64,
        )

    audit = await rig.store.list_audit(rig.steward, INSTANCE_ID)
    assert all(e.outcome == "allowed" for e in audit)
    assert "resolve_contradiction" not in {e.action for e in audit}


@pytest.mark.at("AT-007-04")
async def test_steward_resolves_contradiction_and_owner_updates_retention(
    rig: KnowledgeRig,
) -> None:
    await rig.store.write_record(
        rig.steward,
        make_record(knowledge_id=RULE_A, confidence=0.8, retention="90d"),
        content=RecordContent(content_text="rule A"),
    )
    await rig.store.write_record(
        rig.steward,
        make_record(knowledge_id=RULE_B),
        content=RecordContent(content_text="rule B"),
    )
    await rig.store.add_link(
        rig.steward,
        INSTANCE_ID,
        src=KnowledgeRef(knowledge_id=RULE_A, version=1),
        relationship=RelationshipType.CONTRADICTS,
        dst_knowledge_id=RULE_B,
    )
    disputed = await rig.store.get_record(rig.steward, INSTANCE_ID, RULE_A, 1)
    assert disputed is not None
    assert disputed.record.verification_state == "disputed"

    resolved = await rig.store.resolve_contradiction(
        rig.steward,
        INSTANCE_ID,
        src=KnowledgeRef(knowledge_id=RULE_A, version=1),
        dst_knowledge_id=RULE_B,
        note=(
            "Confirmed rule A governs ledger rounding; "
            "rule B applies to UI display only."
        ),
    )
    assert resolved.resolution_status == "resolved"
    assert resolved.resolved_by == rig.steward.subject

    restored = await rig.store.get_record(rig.steward, INSTANCE_ID, RULE_A, 1)
    assert restored is not None
    assert restored.record.verification_state == "verified"

    elevated = make_record(
        knowledge_id=RULE_A,
        version=2,
        confidence=0.99,
        retention="365d",
    )
    result = await rig.store.write_record(
        rig.client_owner,
        elevated,
        content=RecordContent(
            content_text="rule A with elevated confidence and retention"
        ),
    )
    assert result.superseded_previous is True
    assert "elevate_confidence" in result.audit_reasons
    assert "change_retention" in result.audit_reasons

    audit = await rig.store.list_audit(rig.steward, INSTANCE_ID)
    for prev, curr in pairwise(audit):
        assert curr.previous_digest == prev.record_digest
        assert curr.sequence == prev.sequence + 1


@pytest.mark.at("AT-007-04")
async def test_foreign_instance_caller_is_denied_everywhere(rig: KnowledgeRig) -> None:
    with pytest.raises(CrossInstanceKnowledgeError):
        await rig.store.write_record(
            rig.foreign_steward,
            make_record(knowledge_id=RULE_A),
            content=RecordContent(content_text="cross-instance write"),
        )
    with pytest.raises(CrossInstanceKnowledgeError):
        await rig.store.get_record(rig.foreign_steward, INSTANCE_ID, RULE_A)
    with pytest.raises(CrossInstanceKnowledgeError):
        await rig.store.export_snapshot(rig.foreign_steward, INSTANCE_ID)
    with pytest.raises(CrossInstanceKnowledgeError):
        await rig.store.resolve_contradiction(
            rig.foreign_steward,
            INSTANCE_ID,
            src=KnowledgeRef(knowledge_id=RULE_A, version=1),
            dst_knowledge_id=RULE_B,
            note="cross-instance",
        )
    assert rig.foreign_steward.instance_id == FOREIGN_INSTANCE_ID
