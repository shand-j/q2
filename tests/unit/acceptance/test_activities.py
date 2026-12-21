"""Unit tests for PRD-010 Temporal activities (outside worker context)."""

from __future__ import annotations

import pytest

from qaas.acceptance import (
    AcceptanceActivities,
    AcceptanceActivityDeps,
    AcceptanceProfile,
    InMemoryEvidenceStore,
    PublicationTarget,
    ReviewerIdentity,
    ReviewerRegistry,
    SyntheticPublicationBackend,
    SyntheticTestBackend,
)
from qaas.contracts.common import Sha256Digest
from qaas.orchestration.models import (
    EffectOwner,
    IdempotencyStrategy,
    SideEffectRecord,
    SideEffectState,
)

from .helpers import make_proposal


class FakeLedger:
    """In-memory ledger that immediately succeeds for tests."""

    def __init__(self, *, replay_state: SideEffectState | None = None) -> None:
        self._effects: dict[str, SideEffectRecord] = {}
        self._replay_state = replay_state

    async def begin(
        self,
        *,
        instance_id: str,
        run_id: str,
        kind: object,
        identity: object,
        request_sha256: Sha256Digest,
        previous_effect_id: str | None = None,
        now: str | None = None,
    ) -> tuple[SideEffectRecord, bool]:
        if self._replay_state is not None:
            record = SideEffectRecord(
                effect_id="11111111-1111-4111-8111-111111111111",
                instance_id=instance_id,
                run_id=run_id,
                kind=kind,
                owner=EffectOwner.TEMPORAL,
                activity_name="acceptance.publish",
                strategy=IdempotencyStrategy.PROVIDER_KEY,
                identity=identity,
                request_sha256=request_sha256,
                state=self._replay_state,
                attempt=1,
                created_at="2026-12-21T00:00:00Z",
                updated_at="2026-12-21T00:00:00Z",
                history=[SideEffectState.PENDING, self._replay_state],
                result={"status": "published", "publication_id": "pub-001"}
                if self._replay_state == SideEffectState.SUCCEEDED
                else None,
            )
            return record, False
        record = SideEffectRecord(
            effect_id="11111111-1111-4111-8111-111111111111",
            instance_id=instance_id,
            run_id=run_id,
            kind=kind,
            owner=EffectOwner.TEMPORAL,
            activity_name="acceptance.publish",
            strategy=IdempotencyStrategy.PROVIDER_KEY,
            identity=identity,
            request_sha256=request_sha256,
            state=SideEffectState.IN_FLIGHT,
            attempt=1,
            created_at="2026-12-21T00:00:00Z",
            updated_at="2026-12-21T00:00:00Z",
            history=[SideEffectState.PENDING, SideEffectState.IN_FLIGHT],
        )
        self._effects[record.effect_id] = record
        return record, True

    async def succeed(
        self,
        *,
        instance_id: str,
        effect_id: str,
        provider_handle: str | None,
        result: dict[str, object] | None = None,
        now: str | None = None,
    ) -> SideEffectRecord:
        record = self._effects[effect_id]
        record.state = SideEffectState.SUCCEEDED
        return record

    async def fail(
        self,
        *,
        instance_id: str,
        effect_id: str,
        error: object,
        now: str | None = None,
    ) -> SideEffectRecord:
        record = self._effects[effect_id]
        record.state = SideEffectState.FAILED
        return record


@pytest.fixture
def activities_deps(
    acceptance_profile: AcceptanceProfile,
) -> AcceptanceActivityDeps:
    registry = ReviewerRegistry()
    registry.register(
        ReviewerIdentity(
            reviewer_id="11111111-1111-4111-8111-111111111111",
            identity="human-reviewer",
            identity_kind="human",
            scopes=["review", "approve"],
        )
    )
    registry.register(
        ReviewerIdentity(
            reviewer_id="22222222-2222-4222-8222-222222222222",
            identity="human-reviewer-2",
            identity_kind="human",
            scopes=["review", "approve"],
        )
    )
    return AcceptanceActivityDeps(
        profile=acceptance_profile,
        reviewer_registry=registry,
        evidence_store=InMemoryEvidenceStore(
            payloads={"44444444-4444-4444-8444-444444444444": {"passed": True}},
            trusted={"44444444-4444-4444-8444-444444444444"},
        ),
        test_backend=SyntheticTestBackend(
            outcomes={
                "tests/test_foo.py": {
                    "exit_code": 0,
                    "stdout": "1 passed",
                    "stderr": "",
                }
            }
        ),
        publication_backend=SyntheticPublicationBackend(),
        ledger=FakeLedger(),  # type: ignore[arg-type]
        signature_key=b"activity-test-key",
    )


@pytest.mark.asyncio
async def test_activity_evaluates_draft_proposal(
    activities_deps: AcceptanceActivityDeps,
) -> None:
    activities = AcceptanceActivities(activities_deps)
    proposal = make_proposal()
    result = await activities.evaluate(proposal.model_dump(mode="json"))
    assert result["state"] == "qualified"


@pytest.mark.asyncio
async def test_activity_rejects_non_draft_proposal(
    activities_deps: AcceptanceActivityDeps,
) -> None:
    activities = AcceptanceActivities(activities_deps)
    data = make_proposal().model_dump(mode="json")
    data["status"] = "accepted"
    with pytest.raises(Exception, match="only evaluate draft proposals"):
        await activities.evaluate(data)


@pytest.mark.asyncio
async def test_activity_records_review(activities_deps: AcceptanceActivityDeps) -> None:
    activities = AcceptanceActivities(activities_deps)
    proposal = make_proposal()
    record = await activities.evaluate(proposal.model_dump(mode="json"))
    reviewed = await activities.record_review(
        {
            "record_id": record["record_id"],
            "reviewer_identity": "human-reviewer",
            "decision": "approved",
            "reason": "LGTM",
            "proposal_author_identities": [],
        }
    )
    assert reviewed["state"] == "accepted"


@pytest.mark.asyncio
async def test_activity_publish_requires_accepted_record(
    activities_deps: AcceptanceActivityDeps,
) -> None:
    activities = AcceptanceActivities(activities_deps)
    proposal = make_proposal()
    record = await activities.evaluate(proposal.model_dump(mode="json"))
    with pytest.raises(Exception, match="not accepted"):
        await activities.publish(
            {
                "record": record,
                "target": PublicationTarget.PULL_REQUEST.value,
                "revision": "rev-abc",
                "paths": ["tests/test_foo.py"],
            }
        )


@pytest.mark.asyncio
async def test_activity_publish_happy_path(
    activities_deps: AcceptanceActivityDeps,
) -> None:
    activities = AcceptanceActivities(activities_deps)
    proposal = make_proposal()
    record = await activities.evaluate(proposal.model_dump(mode="json"))
    reviewed = await activities.record_review(
        {
            "record_id": record["record_id"],
            "reviewer_identity": "human-reviewer",
            "decision": "approved",
            "reason": "LGTM",
            "proposal_author_identities": [],
        }
    )
    published = await activities.publish(
        {
            "record": reviewed,
            "target": PublicationTarget.PULL_REQUEST.value,
            "revision": "rev-abc",
            "paths": ["tests/test_foo.py"],
        }
    )
    assert published["status"] == "published"


@pytest.mark.asyncio
async def test_activity_promotes_accepted_record(
    activities_deps: AcceptanceActivityDeps,
) -> None:
    activities = AcceptanceActivities(activities_deps)
    proposal = make_proposal()
    record = await activities.evaluate(proposal.model_dump(mode="json"))
    reviewed = await activities.record_review(
        {
            "record_id": record["record_id"],
            "reviewer_identity": "human-reviewer",
            "decision": "approved",
            "reason": "LGTM",
            "proposal_author_identities": [],
        }
    )
    promoted = await activities.promote(
        {
            "record_id": reviewed["record_id"],
            "reviewer_identity": "human-reviewer-2",
            "proposal_author_identities": [],
        }
    )
    assert promoted["state"] == "promoted"
    assert len(promoted["decision_signatures"]) == 2


@pytest.mark.asyncio
async def test_activity_publish_replays_succeeded_ledger_result(
    acceptance_profile: AcceptanceProfile,
) -> None:
    registry = ReviewerRegistry()
    registry.register(
        ReviewerIdentity(
            reviewer_id="11111111-1111-4111-8111-111111111111",
            identity="human-reviewer",
            identity_kind="human",
            scopes=["review", "approve"],
        )
    )
    deps = AcceptanceActivityDeps(
        profile=acceptance_profile,
        reviewer_registry=registry,
        evidence_store=InMemoryEvidenceStore(
            payloads={"44444444-4444-4444-8444-444444444444": {"passed": True}},
            trusted={"44444444-4444-4444-8444-444444444444"},
        ),
        test_backend=SyntheticTestBackend(
            outcomes={
                "tests/test_foo.py": {
                    "exit_code": 0,
                    "stdout": "1 passed",
                    "stderr": "",
                }
            }
        ),
        publication_backend=SyntheticPublicationBackend(),
        ledger=FakeLedger(replay_state=SideEffectState.SUCCEEDED),  # type: ignore[arg-type]
        signature_key=b"activity-test-key",
    )
    activities = AcceptanceActivities(deps)
    proposal = make_proposal()
    record = await activities.evaluate(proposal.model_dump(mode="json"))
    reviewed = await activities.record_review(
        {
            "record_id": record["record_id"],
            "reviewer_identity": "human-reviewer",
            "decision": "approved",
            "reason": "LGTM",
            "proposal_author_identities": [],
        }
    )
    published = await activities.publish(
        {
            "record": reviewed,
            "target": PublicationTarget.PULL_REQUEST.value,
            "revision": "rev-abc",
            "paths": ["tests/test_foo.py"],
        }
    )
    assert published["status"] == "published"
    assert published["publication_id"] == "pub-001"


@pytest.mark.asyncio
async def test_activity_publish_fails_closed_on_in_flight_ledger(
    acceptance_profile: AcceptanceProfile,
) -> None:
    registry = ReviewerRegistry()
    registry.register(
        ReviewerIdentity(
            reviewer_id="11111111-1111-4111-8111-111111111111",
            identity="human-reviewer",
            identity_kind="human",
            scopes=["review", "approve"],
        )
    )
    deps = AcceptanceActivityDeps(
        profile=acceptance_profile,
        reviewer_registry=registry,
        evidence_store=InMemoryEvidenceStore(
            payloads={"44444444-4444-4444-8444-444444444444": {"passed": True}},
            trusted={"44444444-4444-4444-8444-444444444444"},
        ),
        test_backend=SyntheticTestBackend(
            outcomes={
                "tests/test_foo.py": {
                    "exit_code": 0,
                    "stdout": "1 passed",
                    "stderr": "",
                }
            }
        ),
        publication_backend=SyntheticPublicationBackend(),
        ledger=FakeLedger(replay_state=SideEffectState.IN_FLIGHT),  # type: ignore[arg-type]
        signature_key=b"activity-test-key",
    )
    activities = AcceptanceActivities(deps)
    proposal = make_proposal()
    record = await activities.evaluate(proposal.model_dump(mode="json"))
    reviewed = await activities.record_review(
        {
            "record_id": record["record_id"],
            "reviewer_identity": "human-reviewer",
            "decision": "approved",
            "reason": "LGTM",
            "proposal_author_identities": [],
        }
    )
    with pytest.raises(Exception, match="in_flight"):
        await activities.publish(
            {
                "record": reviewed,
                "target": PublicationTarget.PULL_REQUEST.value,
                "revision": "rev-abc",
                "paths": ["tests/test_foo.py"],
            }
        )


def test_activities_reject_missing_signature_key(
    activities_deps: AcceptanceActivityDeps,
) -> None:
    activities_deps.signature_key = b""
    with pytest.raises(Exception, match="signature key"):
        AcceptanceActivities(activities_deps)
