"""Deterministic synthetic instance record builders for PRD-012 tests."""

from __future__ import annotations

import hashlib
from copy import deepcopy
from typing import Any

from qaas.contracts.adapter_spi import Deadline, IdempotencyIdentity, StartRequest
from qaas.contracts.common import (
    DataClassification,
    RunState,
    RunStatus,
    ShardStatus,
)
from qaas.contracts.models import EvidenceEnvironment, RunSpec
from qaas.evidence.models import ArtifactStatus
from qaas.evidence.specs import (
    ArtifactRequirement,
    ArtifactUploadSpec,
    BundleRecord,
    ProposalEvidenceRef,
    RunEvidencePlan,
    ShardExecutionResult,
    ShardRequirement,
    StoredArtifact,
)
from qaas.ops.records import new_ops_id
from qaas.orchestration.db import OrchestrationRunRow
from qaas.orchestration.models import (
    RunRecord,
    RunSubmissionRecord,
    RunTransitionRecord,
    ShardPhase,
    ShardState,
    deterministic_id,
)
from qaas.orchestration.models import RunState as OrchRunState

from .conftest import INSTANCE_ID, OpsRig

ALL_PERMISSIONS = frozenset(
    {
        "evidence:read",
        "evidence:write",
        "evidence:finalize",
        "evidence:export",
        "evidence:restore",
        "artifact:read",
        "artifact:write",
        "artifact:finalize",
        "artifact:retention",
        "artifact:quarantine_read",
    }
)

_TRANSITION_PATHS: dict[RunState, list[tuple[RunState, str, str]]] = {
    RunState.PROPOSED: [
        (RunState.POLICY_CHECKED, "policy_admitted", "policy_service"),
        (RunState.PROVISIONING, "capacity_available", "temporal"),
        (RunState.EXECUTING, "sandbox_ready", "temporal"),
        (RunState.EVALUATING, "shards_complete", "temporal"),
        (RunState.PROPOSED, "all_gates_passed", "acceptance_service"),
    ],
    RunState.REJECTED: [
        (RunState.POLICY_CHECKED, "policy_admitted", "policy_service"),
        (RunState.PROVISIONING, "capacity_available", "temporal"),
        (RunState.EXECUTING, "sandbox_ready", "temporal"),
        (RunState.EVALUATING, "shards_complete", "temporal"),
        (RunState.REJECTED, "gate_failed", "acceptance_service"),
    ],
    RunState.FAILED: [
        (RunState.POLICY_CHECKED, "policy_admitted", "policy_service"),
        (RunState.FAILED, "infrastructure_failure", "temporal"),
    ],
    RunState.CANCELLED: [
        (RunState.CANCELLED, "cancel_requested", "authenticated_caller"),
    ],
    RunState.QUARANTINED: [
        (RunState.POLICY_CHECKED, "policy_admitted", "policy_service"),
        (RunState.PROVISIONING, "capacity_available", "temporal"),
        (RunState.EXECUTING, "sandbox_ready", "temporal"),
        (RunState.QUARANTINED, "security_signal", "security_policy"),
    ],
    RunState.EXECUTING: [
        (RunState.POLICY_CHECKED, "policy_admitted", "policy_service"),
        (RunState.PROVISIONING, "capacity_available", "temporal"),
        (RunState.EXECUTING, "sandbox_ready", "temporal"),
    ],
    RunState.WAITING_CAPACITY: [
        (RunState.POLICY_CHECKED, "policy_admitted", "policy_service"),
        (RunState.WAITING_CAPACITY, "capacity_exhausted", "temporal"),
    ],
}


def make_run_spec(
    template: dict[str, Any],
    *,
    run_id: str | None = None,
    intent_id: str | None = None,
    event_id: str | None = None,
    repository: str = "synthetic-org/ledger-service",
    playbook: str = "deterministic-unit",
    profile_id: str = "unit-python",
    instance_id: str = INSTANCE_ID,
) -> dict[str, Any]:
    """Clone the golden RunSpec with deterministic identity overrides."""
    spec = deepcopy(template)
    from uuid import uuid4

    rid = run_id or str(uuid4())
    iid = intent_id or str(uuid4())
    spec["instance_id"] = instance_id
    spec["run_id"] = rid
    spec["intent_id"] = iid
    spec["event_id"] = event_id
    spec["idempotency_key"] = f"{instance_id}:{iid}:{playbook}-v1"
    spec["playbook"] = playbook
    spec["source"]["instance_id"] = instance_id
    spec["source"]["repository"] = repository
    spec["execution_profile"]["profile_id"] = profile_id
    return spec


async def persist_run(
    rig: OpsRig,
    spec: dict[str, Any],
    *,
    final_state: RunState = RunState.PROPOSED,
    is_duplicate_submission: bool = False,
) -> RunRecord:
    """Insert a run and walk canonical guarded transitions to ``final_state``."""
    parsed = RunSpec.model_validate(spec)
    now = rig.clock.now_iso()
    run = RunRecord(
        instance_id=parsed.instance_id,
        run_id=parsed.run_id,
        intent_id=parsed.intent_id,
        event_id=parsed.event_id,
        idempotency_key=parsed.idempotency_key,
        state=OrchRunState.REQUESTED,
        policy_version=(parsed.policy.policy_version if parsed.policy else "1.1.0"),
        input_digest=rig_digest(spec),
        run_spec=parsed.canonical_wire_dict(),
        created_by="consultant.synthetic@example.invalid",
        causation_id=f"event:{parsed.event_id or 'manual'}",
        created_at=now,
        updated_at=now,
    )
    submission = RunSubmissionRecord(
        submission_id=deterministic_id("submission", run.instance_id, run.run_id),
        instance_id=run.instance_id,
        intent_id=run.intent_id,
        idempotency_key=run.idempotency_key,
        run_id=run.run_id,
        submitted_by=run.created_by,
        request_sha256=run.input_digest,
        submitted_at=now,
        is_duplicate=False,
    )
    await rig.orch_store.insert_run(run, submission)
    if is_duplicate_submission:
        dup = submission.model_copy(
            update={
                "submission_id": deterministic_id(
                    "submission-dup", run.instance_id, run.run_id
                ),
                "is_duplicate": True,
            }
        )
        await rig.orch_store.add_submission(dup)

    path = _TRANSITION_PATHS.get(final_state, [])
    current = run
    for index, (to_state, guard, actor) in enumerate(path, start=1):
        rig.clock.advance(1.0)
        occurred = rig.clock.now_iso()
        transition = RunTransitionRecord(
            transition_id=deterministic_id(
                "transition", run.instance_id, run.run_id, str(index), to_state.value
            ),
            instance_id=run.instance_id,
            run_id=run.run_id,
            sequence=index,
            from_state=current.state,
            to_state=to_state,
            guard=guard,
            actor=actor,
            causation_id=f"transition:{run.run_id}:{index}",
            policy_version=run.policy_version,
            input_digest=run.input_digest,
            occurred_at=occurred,
        )
        updates: dict[str, Any] = {"state": to_state, "updated_at": occurred}
        if to_state == RunState.CANCELLED:
            updates.update(
                {
                    "cancel_requested": True,
                    "cancel_persisted_at": occurred,
                    "cancelled_by": actor,
                }
            )
        current = await rig.orch_store.save_run(
            current.model_copy(update=updates),
            expected_version=current.version,
            transition=transition,
        )
    return current


def rig_digest(payload: Any) -> str:
    from qaas.contracts.canonical import canonical_sha256

    return canonical_sha256(payload)


async def persist_shard(
    rig: OpsRig,
    run: RunRecord,
    *,
    shard_id: str = "shard-unit",
    ordinal: int = 1,
    total: int = 1,
    attempt: int | None = None,
    phase: ShardPhase = ShardPhase.COMPLETED,
    classification: ShardStatus = ShardStatus.PASSED,
    vm_id: str | None = None,
    command_handle: str | None = None,
    credential_id: str | None = None,
    cleanup_stats: dict[str, int] | None = None,
    evidence_refs: list[str] | None = None,
) -> ShardState:
    """Persist one orchestration shard row."""
    att = attempt or run.attempt
    shard = ShardState(
        shard_id=shard_id,
        instance_id=run.instance_id,
        run_id=run.run_id,
        attempt=att,
        ordinal=ordinal,
        total=total,
        idempotency_key=f"{run.idempotency_key}:shard:{ordinal}:{att}",
        phase=phase,
        sandbox_vm_id=vm_id,
        command_handle=command_handle,
        credential_id=credential_id,
        evidence_refs=list(evidence_refs or []),
        classification=classification,
        cleanup_stats=dict(
            cleanup_stats
            or (
                {
                    "verified_pass": 1,
                    "exit_code": 0,
                    "missing_evidence_count": 0,
                    "egress_denials": 0,
                    "cleanup_unconfirmed": 0,
                }
                if classification == ShardStatus.PASSED
                else {"cleanup_unconfirmed": 0}
            )
        ),
        provisioned_at=run.created_at,
        updated_at=rig.clock.now_iso(),
    )
    return await rig.orch_store.upsert_shard(shard)


def _artifact_spec(
    run: RunRecord,
    *,
    shard_id: str,
    artifact_type: str,
    filename: str,
    media_type: str,
    data: bytes,
    sandbox_vm_id: str,
) -> ArtifactUploadSpec:
    return ArtifactUploadSpec(
        artifact_id=deterministic_id(
            "artifact",
            run.instance_id,
            run.run_id,
            str(run.attempt),
            shard_id,
            filename,
        ),
        shard_id=shard_id,
        artifact_type=artifact_type,
        filename=filename,
        media_type=media_type,
        size_bytes=len(data),
        digest="sha256:" + hashlib.sha256(data).hexdigest(),
        classification=DataClassification.SYNTHETIC,
        retention="90d",
        runner_identity="runner-unit@sha256:" + "b" * 64,
        sandbox_vm_id=sandbox_vm_id,
    )


async def upload_bytes(
    rig: OpsRig, run: RunRecord, spec: ArtifactUploadSpec, data: bytes
) -> StoredArtifact:
    """Upload and finalize one artifact through the real PRD-005 pipeline."""
    started = await rig.evidence_service.uploads.start(
        StartRequest(
            contract_version="1.1.0",
            identity=IdempotencyIdentity(
                instance_id=run.instance_id,
                run_id=run.run_id,
                attempt=run.attempt,
                shard_id=spec.shard_id,
                idempotency_key=f"upl:{spec.artifact_id}",
                request_sha256=spec.digest,
            ),
            deadline=Deadline(timeout_seconds=120),
            payload=spec.model_dump(mode="json"),
        )
    )
    assert started.provider_handle is not None
    upload_id = started.provider_handle.removeprefix("upl_")
    await rig.evidence_service.uploads.write_chunk(upload_id, offset=0, data=data)
    return await rig.evidence_service.uploads.finalize(upload_id)


async def persist_complete_evidence(
    rig: OpsRig,
    run: RunRecord,
    *,
    shard_ids: tuple[str, ...] = ("shard-unit",),
    status: RunStatus = RunStatus.PASSED,
    include_second_artifact: bool = False,
) -> tuple[BundleRecord, list[StoredArtifact]]:
    """Create plan, upload verified artifacts, and finalize an EvidenceBundle."""
    parsed = RunSpec.model_validate(run.run_spec)
    environment = EvidenceEnvironment(
        images=[
            "ghcr.io/synthetic/qe-unit-runner@sha256:" + "a" * 64,
        ],
        image_digest="ghcr.io/synthetic/qe-unit-runner@sha256:" + "a" * 64,
        dependencies=[],
        runtime={
            "language": "python",
            "version": "3.11.18",
            "browser": "chromium-131.0.6778",
        },
        network_policy="netpol-unit-python-v1",
        network_mode="ISOLATED",
        data_snapshot=None,
        sandbox_vm_id=f"sbx-{run.run_id[:8]}",
        region="us-west1",
        resource_size="small",
    )
    requirements = [
        ShardRequirement(
            shard_id=shard_id,
            ordinal=index,
            required_artifacts=[
                ArtifactRequirement(
                    artifact_type="junit_xml",
                    media_types=["application/xml"],
                ),
                ArtifactRequirement(artifact_type="log", media_types=["text/plain"]),
            ],
        )
        for index, shard_id in enumerate(shard_ids, start=1)
    ]
    plan = RunEvidencePlan.from_run_spec(
        parsed,
        attempt=run.attempt,
        shards=requirements,
        environment=environment,
        started_at=run.created_at,
    )
    await rig.evidence_service.create_plan(
        plan, instance_id=run.instance_id, permissions=ALL_PERMISSIONS
    )
    artifacts: list[StoredArtifact] = []
    for shard_id in shard_ids:
        payloads = [
            (
                "junit_xml",
                "junit.xml",
                "application/xml",
                b'<testsuites tests="2" failures="0" errors="0"/>',
            ),
            ("log", "unit.log", "text/plain", b"2 passed in 0.05s\n"),
        ]
        for artifact_type, filename, media_type, data in payloads:
            spec = _artifact_spec(
                run,
                shard_id=shard_id,
                artifact_type=artifact_type,
                filename=filename,
                media_type=media_type,
                data=data,
                sandbox_vm_id=f"sbx-{shard_id}",
            )
            artifacts.append(await upload_bytes(rig, run, spec, data))
        if include_second_artifact:
            extra = _artifact_spec(
                run,
                shard_id=shard_id,
                artifact_type="log",
                filename="debug.log",
                media_type="text/plain",
                data=b"debug trace summary\n",
                sandbox_vm_id=f"sbx-{shard_id}",
            )
            artifacts.append(await upload_bytes(rig, run, extra, extra_bytes(extra)))

    for shard_id in shard_ids:
        await rig.evidence_service.record_shard_result(
            instance_id=run.instance_id,
            run_id=run.run_id,
            attempt=run.attempt,
            result=ShardExecutionResult(
                shard_id=shard_id,
                attempt=run.attempt,
                terminal_classification=(
                    ShardStatus.PASSED
                    if status == RunStatus.PASSED
                    else ShardStatus.FAILED
                ),
                sandbox_vm_id=f"sbx-{shard_id}",
                exit_code=0 if status == RunStatus.PASSED else 1,
                runner_identity="runner-unit@sha256:" + "b" * 64,
            ),
            permissions=ALL_PERMISSIONS,
        )
    ended_at = rig.clock.now_iso()
    bundle = await rig.evidence_service.finalize_run(
        instance_id=run.instance_id,
        run_id=run.run_id,
        attempt=run.attempt,
        ended_at=ended_at,
        requested_status=status,
        permissions=ALL_PERMISSIONS,
    )
    record = await rig.evidence_store.get_bundle_for_attempt(
        run.instance_id, run.run_id, run.attempt
    )
    assert record is not None and bundle.evidence_id == record.evidence_id
    return record, artifacts


def extra_bytes(spec: ArtifactUploadSpec) -> bytes:
    return b"debug trace summary\n"


async def link_proposal(
    rig: OpsRig,
    run: RunRecord,
    bundle: BundleRecord,
    *,
    proposal_id: str | None = None,
    status: str = "accepted",
) -> str:
    """Link a proposal to a finalized bundle in ``evidence_proposal_refs``."""
    pid = proposal_id or deterministic_id("proposal", run.instance_id, run.run_id)
    await rig.evidence_store.link_proposal(
        ProposalEvidenceRef(
            proposal_id=pid,
            evidence_id=bundle.evidence_id,
            instance_id=run.instance_id,
            proposal_status=status,
            updated_at=rig.clock.now_iso(),
        )
    )
    return pid


async def seed_event_outbox(
    rig: OpsRig,
    run: RunRecord,
    *,
    source_connection: str = "src-repo-alpha",
    status: str = "dispatched",
    queue_age_seconds: float = 2.0,
) -> str:
    """Insert an accepted event envelope and outbox entry for a run."""
    from qaas.events.models import EventEnvelopeRow, EventOutboxRow
    from qaas.orchestration.models import shift_iso

    event_id = run.event_id or deterministic_id("event", run.run_id)
    now = shift_iso(rig.clock.now_iso(), seconds=-queue_age_seconds)
    dispatched = rig.clock.now_iso() if status == "dispatched" else None
    async with rig.session_factory.begin() as session:
        session.add(
            EventEnvelopeRow(
                instance_id=run.instance_id,
                event_id=event_id,
                source_connection=source_connection,
                provider_delivery_id=f"deliv-{event_id}",
                dedupe_key=rig_digest(f"dedupe:{event_id}"),
                payload_sha256=run.input_digest,
                event_type="pull_request.opened",
                repository_or_project="synthetic-org/ledger-service",
                status="dispatched" if status == "dispatched" else "accepted",
                envelope={
                    "event_id": event_id,
                    "instance_id": run.instance_id,
                    "source": {"connection_id": source_connection},
                },
                policy_version="1.1.0",
                observed_at=now,
                received_at=now,
                created_at=now,
                updated_at=now,
            )
        )
        session.add(
            EventOutboxRow(
                instance_id=run.instance_id,
                outbox_id=deterministic_id("outbox", event_id),
                event_id=event_id,
                intent_id=run.intent_id,
                run_id=run.run_id,
                idempotency_key=run.idempotency_key,
                start_request={"identity": {"request_sha256": run.input_digest}},
                status=status,
                attempts=0,
                max_attempts=5,
                next_attempt_at=now,
                created_at=now,
                updated_at=now,
                dispatched_at=dispatched,
            )
        )
    return event_id


async def seed_dead_letter(
    rig: OpsRig,
    *,
    source_connection: str = "src-repo-alpha",
    reason_code: str = "mapping_failed",
) -> str:
    """Insert a redacted unreplayed dead-letter row."""
    from uuid import uuid4

    from qaas.events.models import EventDeadLetterRow, EventEnvelopeRow

    event_id = str(uuid4())
    dl_id = new_ops_id("dl", event_id)
    now = rig.clock.now_iso()
    async with rig.session_factory.begin() as session:
        session.add(
            EventEnvelopeRow(
                instance_id=INSTANCE_ID,
                event_id=event_id,
                source_connection=source_connection,
                dedupe_key=rig_digest(f"dl:{event_id}"),
                payload_sha256=rig_digest(event_id),
                event_type="pull_request.opened",
                repository_or_project="synthetic-org/ledger-service",
                status="dead_lettered",
                envelope={"event_id": event_id},
                policy_version="1.1.0",
                observed_at=now,
                received_at=now,
                created_at=now,
                updated_at=now,
            )
        )
        await session.flush()
        session.add(
            EventDeadLetterRow(
                instance_id=INSTANCE_ID,
                dead_letter_id=dl_id,
                event_id=event_id,
                source_connection=source_connection,
                reason_code=reason_code,
                reason_detail="synthetic redacted dead letter",
                safe_payload_ref=f"event://{event_id}",
                payload_sha256=rig_digest(event_id),
                policy_version="1.1.0",
                retryable=True,
                attempts=3,
                created_at=now,
            )
        )
    return dl_id


async def get_artifact_row(rig: OpsRig, artifact_id: str) -> Any:
    from qaas.evidence.models import EvidenceArtifactRow

    async with rig.session_factory() as session:
        return await session.get(EvidenceArtifactRow, artifact_id)


__all__ = [
    "ALL_PERMISSIONS",
    "ArtifactStatus",
    "OrchestrationRunRow",
    "get_artifact_row",
    "link_proposal",
    "make_run_spec",
    "persist_complete_evidence",
    "persist_run",
    "persist_shard",
    "rig_digest",
    "seed_dead_letter",
    "seed_event_outbox",
    "upload_bytes",
]
