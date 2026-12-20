"""AT-012-03: incident rehearsal across all ten PRD-012 runbooks."""

from __future__ import annotations

from typing import Any

import pytest

from qaas.contracts.adapter_spi import IdempotencyIdentity
from qaas.contracts.common import RunState, ShardStatus
from qaas.events.providers import connections_from_instance_config
from qaas.events.store import PollCheckpoint
from qaas.evidence.models import HoldScope, HoldType
from qaas.evidence.specs import EvidenceHold, utc_now
from qaas.ops.correlation import CorrelationContext
from qaas.ops.errors import (
    RunbookApprovalError,
    RunbookAuthorizationError,
)
from qaas.ops.records import OpsRole
from qaas.ops.runbooks import (
    REPO_RUNBOOKS_DIR,
    InstanceOpsController,
    RunbookExecutor,
    RunbookRegistry,
    builtin_runbooks,
)
from qaas.ops.telemetry import IndependentEvidenceReader
from qaas.orchestration.db import verify_audit_chain
from qaas.orchestration.models import CredentialRecord, ShardPhase

from .conftest import OpsRig
from .ops_helpers import (
    link_proposal,
    make_run_spec,
    persist_complete_evidence,
    persist_run,
    persist_shard,
    seed_dead_letter,
)


@pytest.mark.at("AT-012-03")
async def test_at_012_03_incident_rehearsal(ops_rig: OpsRig) -> None:
    """Given a synthetic instance with active runs and simulated credential,
    source, sandbox compromise, storage, and model incidents; when operators
    execute disablement, quarantine, revocation, isolation, recovery, and
    rollback runbooks; then blast radius is contained, evidence and audit
    remain, deterministic capability is preserved, and recovery is verified.
    """
    rig = ops_rig

    # Healthy deterministic capability that must survive every incident action.
    healthy_spec = make_run_spec(rig.run_spec_template)
    healthy_run = await persist_run(rig, healthy_spec, final_state=RunState.PROPOSED)
    await persist_shard(rig, healthy_run, vm_id="sbx-healthy")
    healthy_bundle, _ = await persist_complete_evidence(rig, healthy_run)
    await link_proposal(rig, healthy_run, healthy_bundle, status="accepted")

    # Source compromise on src-repo-alpha.
    connections = connections_from_instance_config(rig.instance_config)
    repo_conn = connections["src-repo-alpha"]
    await rig.events_store.set_source_state(
        connection=repo_conn,
        enabled=True,
        actor="consultant.synthetic@example.invalid",
        reason="initial enablement",
    )
    await rig.events_store.save_checkpoint(
        PollCheckpoint(
            instance_id=rig.instance_id,
            connection_id=repo_conn.connection_id,
            cursor="cursor-100",
            high_watermark="rev-100",
        ),
        expected_version=0,
    )

    # Sandbox compromise with partial evidence and an active security hold.
    compromised_spec = make_run_spec(rig.run_spec_template)
    compromised_run = await persist_run(
        rig, compromised_spec, final_state=RunState.QUARANTINED
    )
    await rig.provider.provision_sandbox(
        identity=IdempotencyIdentity(
            instance_id=rig.instance_id,
            run_id=compromised_run.run_id,
            attempt=1,
            shard_id="shard-unit",
            idempotency_key="prov-compromised",
        ),
        run_spec=compromised_run.run_spec,
        shard_id="shard-unit",
    )
    # Align fake provider VM ID with our deterministic handle.
    actual_vm = next(iter(rig.provider.sandboxes))
    rig.provider.sandboxes[actual_vm]["run_id"] = compromised_run.run_id
    cred_out = await rig.provider.issue_credentials(
        identity=IdempotencyIdentity(
            instance_id=rig.instance_id,
            run_id=compromised_run.run_id,
            attempt=1,
            shard_id="shard-unit",
            idempotency_key="cred-compromised",
        ),
        shard_id="shard-unit",
        audience="https://pypi-proxy.synthetic.example",
        ttl_seconds=900,
    )
    actual_cred = str(cred_out.provider_handle)
    await rig.orch_store.upsert_credential(
        CredentialRecord(
            credential_id=actual_cred,
            instance_id=rig.instance_id,
            run_id=compromised_run.run_id,
            shard_id="shard-unit",
            audience="https://pypi-proxy.synthetic.example",
            secret_ref=f"env-ref://QAAS_EPHEMERAL_{actual_cred.upper()}",
            issued_at=rig.clock.now_iso(),
            expires_at="2026-12-20T13:00:00Z",
        )
    )
    cmd_out = await rig.provider.start_command(
        identity=IdempotencyIdentity(
            instance_id=rig.instance_id,
            run_id=compromised_run.run_id,
            attempt=1,
            shard_id="shard-unit",
            idempotency_key="cmd-compromised",
        ),
        sandbox_vm_id=actual_vm,
        command="pytest",
        term_grace_seconds=1,
    )
    actual_cmd = str(cmd_out.provider_handle)
    partial_ref = (
        f"s3://artifacts/{compromised_run.run_id}/shard-unit/stdout.partial.log"
    )
    await persist_shard(
        rig,
        compromised_run,
        phase=ShardPhase.RUNNING,
        classification=ShardStatus.QUARANTINED,
        vm_id=actual_vm,
        command_handle=actual_cmd,
        credential_id=actual_cred,
        cleanup_stats={"egress_denials": 2, "cleanup_unconfirmed": 1},
        evidence_refs=[partial_ref],
    )
    await rig.evidence_store.put_hold(
        EvidenceHold(
            hold_id="dddddddd-0001-4000-8000-000000000001",
            instance_id=rig.instance_id,
            scope=HoldScope.RUN,
            target_id=compromised_run.run_id,
            hold_type=HoldType.SECURITY,
            reason="incident quarantine evidence hold",
            created_by="security.synthetic@example.invalid",
            created_at=utc_now(),
        )
    )

    # Stuck run whose command ignores TERM and requires KILL escalation.
    stuck_spec = make_run_spec(rig.run_spec_template)
    stuck_run = await persist_run(rig, stuck_spec, final_state=RunState.EXECUTING)
    stuck_vm_out = await rig.provider.provision_sandbox(
        identity=IdempotencyIdentity(
            instance_id=rig.instance_id,
            run_id=stuck_run.run_id,
            attempt=1,
            shard_id="shard-unit",
            idempotency_key="prov-stuck",
        ),
        run_spec=stuck_run.run_spec,
        shard_id="shard-unit",
    )
    stuck_vm = str(stuck_vm_out.provider_handle)
    stuck_cmd_out = await rig.provider.start_command(
        identity=IdempotencyIdentity(
            instance_id=rig.instance_id,
            run_id=stuck_run.run_id,
            attempt=1,
            shard_id="shard-unit",
            idempotency_key="cmd-stuck",
        ),
        sandbox_vm_id=stuck_vm,
        command="pytest --run-slow",
        term_grace_seconds=1,
    )
    stuck_cmd = str(stuck_cmd_out.provider_handle)
    rig.provider.ignore_term = True
    partial_stuck_ref = (
        f"s3://artifacts/{stuck_run.run_id}/shard-unit/stdout.partial.log"
    )
    await persist_shard(
        rig,
        stuck_run,
        phase=ShardPhase.TERMINATING,
        classification=ShardStatus.INCOMPLETE,
        vm_id=stuck_vm,
        command_handle=stuck_cmd,
        cleanup_stats={"cleanup_unconfirmed": 1},
        evidence_refs=[partial_stuck_ref],
    )

    # Storage + telemetry outage: backend unavailable, signals buffered.
    rig.telemetry_backend.set_available(False)
    await rig.telemetry.record_log(
        "qaas.ops.storage.outage",
        CorrelationContext(instance_id=rig.instance_id, run_id=stuck_run.run_id),
        {"qaas.outcome": "buffered"},
    )
    assert len(await rig.ops_store.list_telemetry_outbox(rig.instance_id)) == 1

    # Dead-letter backlog for connector recovery.
    dl_id = await seed_dead_letter(rig)

    reader = IndependentEvidenceReader(rig.orch_store, rig.evidence_store, rig.blobs)

    async def _disable_source(
        iid: str, conn_id: str, enabled: bool, actor: str
    ) -> None:
        await rig.events_store.set_source_state(
            connection=repo_conn,
            enabled=enabled,
            actor=actor,
            reason="incident quarantine",
        )

    async def _read_source(iid: str, conn_id: str) -> bool | None:
        state = await rig.events_store.get_source_state(iid, conn_id)
        return state.enabled if state else None

    replayed_calls: list[list[str]] = []

    async def _replay(iid: str, rows: list[dict], actor: str) -> list[str]:
        from qaas.events.models import EventDeadLetterRow

        ids = [str(r["dead_letter_id"]) for r in rows]
        async with rig.session_factory.begin() as session:
            for dl_id in ids:
                row = await session.get(EventDeadLetterRow, (iid, dl_id))
                assert row is not None
                row.replayed_at = rig.clock.now_iso()
                row.replayed_by = actor
                row.replay_event_id = row.event_id
        replayed_calls.append(ids)
        return ids

    # Simulate bucket data loss: back up healthy artifact bytes, then delete one.
    import hashlib

    from qaas.ops.runbooks import ActionResult

    healthy_artifacts = await rig.evidence_store.list_artifacts(
        rig.instance_id, run_id=healthy_run.run_id
    )
    backup_bytes = {
        a.storage_key: await rig.blobs.read_bytes(a.storage_key)
        for a in healthy_artifacts
    }
    lost_key = healthy_artifacts[0].storage_key
    await rig.blobs.delete(lost_key)

    async def _verify_backup_copy(
        iid: str, params: dict[str, Any], actor: str
    ) -> ActionResult:
        for artifact in await rig.evidence_store.list_artifacts(
            iid, run_id=str(params["run_id"])
        ):
            expected = backup_bytes.get(artifact.storage_key)
            if (
                expected is None
                or "sha256:" + hashlib.sha256(expected).hexdigest() != artifact.digest
            ):
                return ActionResult(ok=False, detail="backup copy digest mismatch")
        return ActionResult(
            ok=True,
            detail=f"verified {len(backup_bytes)} backup artifacts by SHA-256",
        )

    async def _restore(iid: str, params: dict[str, Any], actor: str) -> ActionResult:
        restored = 0
        for artifact in await rig.evidence_store.list_artifacts(
            iid, run_id=str(params["run_id"])
        ):
            expected = backup_bytes.get(artifact.storage_key)
            if expected is None:
                return ActionResult(ok=False, detail="backup missing artifact")
            if "sha256:" + hashlib.sha256(expected).hexdigest() != artifact.digest:
                return ActionResult(ok=False, detail="backup digest mismatch")
            if not await rig.blobs.exists(artifact.storage_key):
                await rig.blobs.put_bytes(artifact.storage_key, expected)
                restored += 1
        return ActionResult(
            ok=True, detail=f"restored {restored} missing artifact(s) from backup"
        )

    async def _rollback(iid: str, params: dict[str, Any], actor: str) -> ActionResult:
        target = str(params["target_deployment_id"])
        reviewed_success = {"dep-000"}
        if target not in reviewed_success:
            return ActionResult(
                ok=False, detail=f"target {target} is not a reviewed SUCCESS deployment"
            )
        return ActionResult(
            ok=True, detail=f"rolled back service to reviewed deployment {target}"
        )

    controller = InstanceOpsController(
        rig.ops_store,
        rig.orch_store,
        rig.evidence_store,
        rig.provider,
        clock=rig.clock,
        telemetry=rig.telemetry,
        evidence_reader=reader,
        deterministic_execution_enabled=True,
        replay_handler=_replay,
        restore_handler=_restore,
        backup_verifier=_verify_backup_copy,
        rollback_handler=_rollback,
    )
    registry = RunbookRegistry.default()
    assert len(registry.all()) == len(builtin_runbooks()) == 10
    executor = RunbookExecutor(
        rig.ops_store, controller, registry=registry, clock=rig.clock
    )

    sec = [OpsRole.SECURITY_RESPONDER]
    ops = [OpsRole.OPS_RESPONDER]
    rel = [OpsRole.RELEASE_MANAGER]
    ic = [OpsRole.INCIDENT_COMMANDER]

    # Negative checks: least-privilege role enforcement and separation of duties.
    with pytest.raises(RunbookAuthorizationError):
        await executor.execute(
            instance_id=rig.instance_id,
            runbook_id="RB-012-source-quarantine",
            incident_id="INC-012-001",
            operator="consultant.synthetic@example.invalid",
            operator_roles=[],
        )
    with pytest.raises(RunbookAuthorizationError):
        await executor.execute(
            instance_id=rig.instance_id,
            runbook_id="RB-012-source-quarantine",
            incident_id="INC-012-001",
            operator="ops.synthetic@example.invalid",
            operator_roles=ops,
            params={"connection_id": "src-repo-alpha"},
        )
    with pytest.raises(RunbookApprovalError):
        await executor.execute(
            instance_id=rig.instance_id,
            runbook_id="RB-012-node-isolation",
            incident_id="INC-012-004",
            operator="sec.synthetic@example.invalid",
            operator_roles=sec,
            approver="sec.synthetic@example.invalid",
            approver_roles=ic,
            params={
                "node_id": "worker-1",
                "sandbox_id": actual_vm,
                "run_id": compromised_run.run_id,
            },
        )

    # 1. Model incident -> authoring disablement.
    ex1 = await executor.execute(
        instance_id=rig.instance_id,
        runbook_id="RB-012-authoring-disablement",
        incident_id="INC-012-001",
        operator="sec.synthetic@example.invalid",
        operator_roles=sec + ops,
        approver="ic.synthetic@example.invalid",
        approver_roles=ic,
        params={"run_id": healthy_run.run_id},
    )
    # 2. Source incident -> quarantine.
    ex2 = await executor.execute(
        instance_id=rig.instance_id,
        runbook_id="RB-012-source-quarantine",
        incident_id="INC-012-002",
        operator="sec.synthetic@example.invalid",
        operator_roles=sec,
        params={
            "connection_id": "src-repo-alpha",
            "source_disable_hook": _disable_source,
            "source_state_reader": _read_source,
        },
    )
    # 3. Credential incident -> revocation + broker token rotation.
    ex3 = await executor.execute(
        instance_id=rig.instance_id,
        runbook_id="RB-012-credential-revocation",
        incident_id="INC-012-003",
        operator="sec.synthetic@example.invalid",
        operator_roles=sec,
        approver="ic.synthetic@example.invalid",
        approver_roles=ic,
        params={
            "run_id": compromised_run.run_id,
            "consultant": "consultant.synthetic@example.invalid",
        },
    )
    # 4. Sandbox compromise -> node isolation + forced VM destruction.
    ex4 = await executor.execute(
        instance_id=rig.instance_id,
        runbook_id="RB-012-node-isolation",
        incident_id="INC-012-004",
        operator="sec.synthetic@example.invalid",
        operator_roles=sec + ops,
        approver="ic.synthetic@example.invalid",
        approver_roles=ic,
        params={
            "node_id": "worker-1",
            "sandbox_id": actual_vm,
            "run_id": compromised_run.run_id,
        },
    )
    # 5. Stuck run -> TERM/KILL cleanup + orphan reconcile.
    ex5 = await executor.execute(
        instance_id=rig.instance_id,
        runbook_id="RB-012-stuck-runs",
        incident_id="INC-012-005",
        operator="ops.synthetic@example.invalid",
        operator_roles=ops,
        params={"run_id": stuck_run.run_id, "term_grace_seconds": 0.01},
    )
    # 6. Storage/model outage -> reconnect + drain telemetry outbox.
    rig.telemetry_backend.set_available(True)
    ex6 = await executor.execute(
        instance_id=rig.instance_id,
        runbook_id="RB-012-storage-outage",
        incident_id="INC-012-006",
        operator="ops.synthetic@example.invalid",
        operator_roles=ops,
        params={},
    )
    # 7. Connector recovery -> resume + DLQ replay.
    ex7 = await executor.execute(
        instance_id=rig.instance_id,
        runbook_id="RB-012-connector-recovery",
        incident_id="INC-012-007",
        operator="ops.synthetic@example.invalid",
        operator_roles=ops,
        params={"connection_id": "src-repo-alpha"},
    )
    # 8. Rollback to prior known-good deployment.
    ex8 = await executor.execute(
        instance_id=rig.instance_id,
        runbook_id="RB-012-rollback",
        incident_id="INC-012-008",
        operator="rel.synthetic@example.invalid",
        operator_roles=rel,
        approver="ic.synthetic@example.invalid",
        approver_roles=ic,
        params={
            "target_deployment_id": "dep-000",
            "known_good_deployments": ["dep-000"],
            "run_id": healthy_run.run_id,
        },
    )
    # 9. Verified backup + restore.
    ex9 = await executor.execute(
        instance_id=rig.instance_id,
        runbook_id="RB-012-restore",
        incident_id="INC-012-009",
        operator="rel.synthetic@example.invalid",
        operator_roles=rel,
        approver="ic.synthetic@example.invalid",
        approver_roles=ic,
        params={
            "run_id": healthy_run.run_id,
            "evidence_id": healthy_bundle.evidence_id,
            "bundle_sha256": healthy_bundle.bundle["bundle_sha256"],
        },
    )

    for execution in (ex1, ex2, ex3, ex4, ex5, ex6, ex7, ex8, ex9):
        assert execution.status == "succeeded"
        assert execution.recovery_verified is True

    # Blast radius contained.
    controls = await rig.ops_store.get_instance_controls(rig.instance_id)
    assert controls is not None
    assert controls.authoring_disabled is True
    assert "src-repo-alpha" in controls.quarantined_sources
    assert "src-repo-alpha" not in controls.paused_connectors
    assert "consultant.synthetic@example.invalid" in controls.revoked_consultants
    assert "worker-1" in controls.isolated_nodes
    assert controls.storage_connected is True
    assert controls.active_deployment_id == "dep-000"
    assert controls.restored_evidence_id == healthy_bundle.evidence_id

    src_state = await rig.events_store.get_source_state(
        rig.instance_id, "src-repo-alpha"
    )
    assert src_state is not None and src_state.enabled is False
    assert rig.provider.sandboxes[actual_vm]["destroyed"] is True
    assert rig.provider.credentials[actual_cred]["revoked"] is True
    assert rig.provider.commands[stuck_cmd]["terminated"] is True
    assert rig.provider.kill_signals >= 1
    assert rig.provider.sandboxes[stuck_vm]["destroyed"] is True

    settled_stuck = await rig.orch_store.get_run(rig.instance_id, stuck_run.run_id)
    assert settled_stuck is not None and settled_stuck.state == RunState.CANCELLED
    stuck_shards = await rig.orch_store.list_shards(rig.instance_id, stuck_run.run_id)
    assert stuck_shards[0].phase == ShardPhase.CANCELLED
    assert partial_stuck_ref in stuck_shards[0].evidence_refs
    assert stuck_shards[0].cleanup_stats["cleanup_unconfirmed"] == 0

    # Quarantined shard and its partial evidence were NOT overwritten by cleanup.
    comp_shards = await rig.orch_store.list_shards(
        rig.instance_id, compromised_run.run_id
    )
    assert comp_shards[0].classification == ShardStatus.QUARANTINED
    assert partial_ref in comp_shards[0].evidence_refs

    # Evidence, DLQ history, telemetry outbox, and audit chain remain intact.
    healthy_result = await reader.read_run(rig.instance_id, healthy_run.run_id)
    assert healthy_result.bundle is not None
    assert all(healthy_result.artifact_bytes_verified.values())
    assert await rig.ops_store.list_telemetry_outbox(rig.instance_id) == []
    assert replayed_calls and dl_id in replayed_calls[0]
    audits = await rig.ops_store.list_audits(rig.instance_id)
    assert verify_audit_chain(audits) is True
    denied = [a for a in audits if a.outcome == "denied"]
    assert len(denied) >= 3

    # All 10 runbook YAML files match builtin definitions.
    from pathlib import Path

    assert (
        Path(__file__).resolve().parents[3] / "docs" / "runbooks" == REPO_RUNBOOKS_DIR
    )
    from_directory = RunbookRegistry.from_directory(REPO_RUNBOOKS_DIR)
    assert from_directory.all() == registry.all()
