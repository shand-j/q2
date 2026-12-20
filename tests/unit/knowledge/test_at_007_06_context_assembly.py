"""AT-007-06: Deterministic, bounded ContextBundle assembly with explicit health."""

from __future__ import annotations

import pytest

from qaas.contracts.common import parse_utc_timestamp
from qaas.contracts.models import SourceRevision
from qaas.contracts.validation import validate_contract
from qaas.knowledge.connectors import ConnectorScope, ConnectorSpec, KnowledgeCheckpoint
from qaas.knowledge.context import (
    ContextAssemblyRequest,
    compute_context_bundle_sha256,
    context_bundle_to_wire,
)
from qaas.knowledge.errors import CrossInstanceKnowledgeError
from qaas.knowledge.models import (
    IngestionHealthStatus,
    KnowledgeKind,
    RelationshipType,
    VerificationState,
)
from qaas.knowledge.store import KnowledgeRef, RecordContent

from .conftest import (
    FOREIGN_INSTANCE_ID,
    INSTANCE_ID,
    REVISION_V1,
    TASK_ID,
    KnowledgeRig,
    make_record,
)

R_TOP = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
R_MID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
R_LOW = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
R_CONTRA = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
R_CANDIDATE = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"


@pytest.mark.at("AT-007-06")
async def test_bundle_is_bounded_reproducible_and_explicit_about_gaps(
    rig: KnowledgeRig,
) -> None:
    filler = (
        "Ledger invoice rounding rule requires exact decimal arithmetic "
        "with HALF_EVEN banker rounding on every line item before summing. "
    )
    for kid, title, extra in (
        (R_TOP, "ERR-1042 invoice rounding", "ERR-1042 primary oracle."),
        (R_MID, "invoice rounding guide", "Secondary rounding implementation guide."),
        (R_LOW, "invoice rounding history", "Historical rounding notes."),
    ):
        await rig.store.write_record(
            rig.steward,
            make_record(knowledge_id=kid),
            content=RecordContent(
                title=title,
                content_text=(filler * 2) + extra,
                repository="synthetic-org/ledger-service",
                revision=REVISION_V1,
                environment="staging",
                task_id=TASK_ID,
            ),
        )
    await rig.store.write_record(
        rig.steward,
        make_record(knowledge_id=R_CONTRA),
        content=RecordContent(
            title="Conflicting rounding rule",
            content_text=(
                "Conflicting rule: use HALF_UP instead of HALF_EVEN for invoices."
            ),
            repository="synthetic-org/ledger-service",
            revision=REVISION_V1,
            environment="staging",
            task_id=TASK_ID,
        ),
    )
    await rig.store.write_record(
        rig.worker,
        make_record(
            knowledge_id=R_CANDIDATE,
            knowledge_kind=KnowledgeKind.CANDIDATE.value,
            verification_state=VerificationState.UNVERIFIED.value,
            confidence=0.4,
            retention="90d",
        ),
        content=RecordContent(
            title="Unverified rounding candidate",
            content_text="Candidate observation: rounding mismatch seen in CI.",
            repository="synthetic-org/ledger-service",
            revision=REVISION_V1,
            environment="staging",
            task_id=TASK_ID,
        ),
    )
    await rig.store.add_link(
        rig.steward,
        INSTANCE_ID,
        src=KnowledgeRef(knowledge_id=R_TOP, version=1),
        relationship=RelationshipType.CONTRADICTS,
        dst_knowledge_id=R_CONTRA,
    )

    partial_spec = ConnectorSpec(
        connector_id="conn-partial",
        instance_id=INSTANCE_ID,
        kind="test_history",
        connector_version="1.0.0",
        scope=ConnectorScope(),
    )
    failed_spec = ConnectorSpec(
        connector_id="conn-failed",
        instance_id=INSTANCE_ID,
        kind="deployment",
        connector_version="1.0.0",
        scope=ConnectorScope(),
    )
    stale_spec = ConnectorSpec(
        connector_id="conn-stale",
        instance_id=INSTANCE_ID,
        kind="issue",
        connector_version="1.0.0",
        scope=ConnectorScope(),
        stale_after_seconds=60.0,
    )
    cp_partial = await rig.store.get_checkpoint(INSTANCE_ID, "conn-partial")
    assert cp_partial is None
    cp_partial = await rig.store.save_checkpoint(
        KnowledgeCheckpoint(
            instance_id=INSTANCE_ID,
            connector_id="conn-partial",
            connector_kind="test_history",
            connector_version="1.0.0",
            cursor="10",
            in_flight={
                "records": [],
                "next_cursor": "20",
                "offset": 1,
                "rejected": 1,
            },
            status=IngestionHealthStatus.PARTIAL,
            last_run_rejected=1,
            last_started_at="2026-12-20T09:59:00Z",
        ),
        expected_version=None,
    )
    await rig.store.save_checkpoint(
        KnowledgeCheckpoint(
            instance_id=INSTANCE_ID,
            connector_id="conn-failed",
            connector_kind="deployment",
            connector_version="1.0.0",
            status=IngestionHealthStatus.FAILED,
            last_error_code="source_timeout",
            last_error_detail="read-only deployment API timed out",
            last_started_at="2026-12-20T09:59:30Z",
        ),
        expected_version=None,
    )
    await rig.store.save_checkpoint(
        KnowledgeCheckpoint(
            instance_id=INSTANCE_ID,
            connector_id="conn-stale",
            connector_kind="issue",
            connector_version="1.0.0",
            cursor="5",
            status=IngestionHealthStatus.HEALTHY,
            last_success_at="2026-12-20T09:00:00Z",
            last_committed_at="2026-12-20T09:00:00Z",
            stale_after_seconds=60.0,
        ),
        expected_version=None,
    )

    request = ContextAssemblyRequest(
        instance_id=INSTANCE_ID,
        task_id=TASK_ID,
        query="invoice rounding",
        identifiers=("ERR-1042",),
        source_revisions=[
            SourceRevision(
                repository="synthetic-org/ledger-service", revision=REVISION_V1
            )
        ],
        token_budget=320,
        environment="staging",
        connector_specs=(partial_spec, failed_spec, stale_spec),
        include_uncertain=True,
        as_of="2026-12-20T10:00:00Z",
    )
    first = await rig.assembler.assemble(rig.viewer, request)
    second = await rig.assembler.assemble(rig.viewer, request)

    assert first.bundle.model_dump_json() == second.bundle.model_dump_json()
    assert first.bundle.bundle_sha256 == second.bundle.bundle_sha256
    assert compute_context_bundle_sha256(first.bundle) == first.bundle.bundle_sha256
    assert first.total_tokens <= request.token_budget
    assert first.entries

    validation = validate_contract(
        "ContextBundle", context_bundle_to_wire(first.bundle)
    )
    assert validation.valid is True, validation.errors

    reasons = {
        (o.scope, o.reason.split(":", 1)[0]) for o in first.bundle.omitted_context
    }
    assert any(reason == "token_budget_exceeded" for _, reason in reasons)
    assert ("connector:conn-partial", "ingestion_partial") in reasons
    assert ("connector:conn-failed", "ingestion_failed") in reasons
    assert ("connector:conn-stale", "ingestion_stale") in reasons

    assert len(first.bundle.unresolved_contradictions) == 1
    contra = first.bundle.unresolved_contradictions[0]
    assert f"{R_TOP}@1" in contra.record_refs
    assert f"{R_CONTRA}@1" in contra.record_refs

    health_by_id = {h.connector_id: h for h in first.ingestion_health}
    assert health_by_id["conn-partial"].status == IngestionHealthStatus.PARTIAL
    assert health_by_id["conn-partial"].partial is True
    assert health_by_id["conn-failed"].status == IngestionHealthStatus.FAILED
    assert health_by_id["conn-stale"].status == IngestionHealthStatus.STALE
    assert health_by_id["conn-stale"].stale is True

    as_of_ts = parse_utc_timestamp("2026-12-20T10:00:00Z").timestamp()
    uncertain = set(first.uncertain_record_refs)
    for entry in first.entries:
        resolved = await rig.store.get_record(
            rig.viewer, INSTANCE_ID, entry.knowledge_id, entry.version
        )
        assert resolved is not None
        rec = resolved.record
        if entry.trust_label == "trusted":
            assert rec.verification_state == "verified"
            assert rec.knowledge_kind in ("curated", "episodic")
            assert parse_utc_timestamp(rec.valid_from).timestamp() <= as_of_ts
            assert rec.valid_to is None or (
                parse_utc_timestamp(rec.valid_to).timestamp() > as_of_ts
            )
            assert entry.ref not in uncertain
        else:
            assert entry.ref in uncertain
    assert f"{R_TOP}@1" in uncertain
    assert f"{R_CANDIDATE}@1" in uncertain
    assert first.trusted_instructions == ()


@pytest.mark.at("AT-007-06")
async def test_zero_budget_and_cross_instance_guards(rig: KnowledgeRig) -> None:
    await rig.store.write_record(
        rig.steward,
        make_record(knowledge_id=R_TOP),
        content=RecordContent(
            title="rounding",
            content_text="rounding rule",
            repository="synthetic-org/ledger-service",
            revision=REVISION_V1,
        ),
    )
    zero = await rig.assembler.assemble(
        rig.viewer,
        ContextAssemblyRequest(
            instance_id=INSTANCE_ID,
            task_id=TASK_ID,
            query="rounding",
            source_revisions=[
                SourceRevision(
                    repository="synthetic-org/ledger-service", revision=REVISION_V1
                )
            ],
            token_budget=0,
            as_of="2026-12-20T10:00:00Z",
        ),
    )
    assert zero.total_tokens == 0
    assert zero.bundle.knowledge_records == []
    assert any(o.reason == "token_budget_exceeded" for o in zero.bundle.omitted_context)

    with pytest.raises(CrossInstanceKnowledgeError):
        await rig.assembler.assemble(
            rig.viewer,
            ContextAssemblyRequest(
                instance_id=INSTANCE_ID,
                task_id=TASK_ID,
                query="rounding",
                source_revisions=[
                    SourceRevision(
                        repository="synthetic-org/ledger-service",
                        revision=REVISION_V1,
                        instance_id=FOREIGN_INSTANCE_ID,
                    )
                ],
                token_budget=100,
            ),
        )

    pinned = await rig.assembler.assemble(
        rig.viewer,
        ContextAssemblyRequest(
            instance_id=INSTANCE_ID,
            task_id=TASK_ID,
            query="rounding",
            source_revisions=[
                SourceRevision(
                    repository="synthetic-org/ledger-service", revision=REVISION_V1
                )
            ],
            token_budget=500,
            pinned_refs=(f"{R_TOP}@1", "ffffffff-ffff-4fff-8fff-ffffffffffff@9"),
            as_of="2026-12-20T10:00:00Z",
        ),
    )
    assert [e.ref for e in pinned.entries] == [f"{R_TOP}@1"]
    assert any(
        o.reason == "pinned_record_not_found" for o in pinned.bundle.omitted_context
    )
