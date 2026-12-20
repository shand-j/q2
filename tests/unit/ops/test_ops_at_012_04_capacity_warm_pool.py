"""AT-012-04: capacity quotas, workspace caps, and warm-pool isolation."""

from __future__ import annotations

import asyncio
from uuid import uuid4

import pytest

from qaas.ops.capacity import (
    CapacityClass,
    CapacityManager,
    CapacityPoolConfig,
    CapacityRequest,
    WarmPoolManager,
    baseline_network_identity,
)
from qaas.ops.errors import CapacityExceededError, WarmPoolUnsafeError
from qaas.ops.records import (
    LeaseState,
    NetworkIdentity,
    NetworkResetProof,
    ProcessInfo,
    SandboxProvenance,
    SandboxStateSnapshot,
    WarmPoolEntry,
    new_ops_id,
)
from qaas.ops.store import InMemoryOpsStore

from .conftest import OpsRig

IMAGE_DIGEST = "sha256:" + "a" * 64
TOOLCHAIN_DIGEST = "sha256:" + "c" * 64


class FakeProvisioner:
    """Offline fresh-VM provisioner recording warm discards and fresh snapshots."""

    def __init__(self) -> None:
        self.fresh_count = 0
        self.destroyed_warm: list[tuple[str, str]] = []
        self.snapshots: dict[str, SandboxStateSnapshot] = {}

    async def provision_fresh(
        self, request: CapacityRequest
    ) -> tuple[str, SandboxStateSnapshot]:
        self.fresh_count += 1
        vm_id = f"vm-fresh-{self.fresh_count:04d}"
        snapshot = SandboxStateSnapshot(
            filesystem_paths=["/usr/bin/python3", "/opt/toolchain/pytest"],
            processes=[ProcessInfo(pid=1, uid=0, command="rlwy-init")],
            browser_state_entries=[],
            credential_refs=[],
            network_identity=NetworkIdentity(
                vm_id=vm_id,
                hostname=f"{vm_id}.internal",
                ip_address=f"10.0.1.{self.fresh_count}",
                session_id=f"sess-fresh-{uuid4().hex[:12]}",
                network_namespace=f"netns-fresh-{self.fresh_count}",
            ),
            toolchain_digest=TOOLCHAIN_DIGEST,
        )
        self.snapshots[vm_id] = snapshot
        return vm_id, snapshot

    async def destroy_warm(self, entry: WarmPoolEntry, reason: str) -> None:
        self.destroyed_warm.append((entry.entry_id, reason))


def _clean_entry(
    instance_id: str,
    *,
    vm_id: str = "vm-warm-0001",
    capacity_class: CapacityClass = CapacityClass.UNIT_API,
) -> WarmPoolEntry:
    old_net = baseline_network_identity(vm_id)
    new_net = old_net.model_copy(
        update={
            "session_id": f"sess-{vm_id}-1",
            "network_namespace": f"netns-{vm_id}-1",
        }
    )
    return WarmPoolEntry(
        entry_id=new_ops_id("warm", instance_id, vm_id),
        instance_id=instance_id,
        capacity_class=capacity_class,
        state="ready",
        snapshot=SandboxStateSnapshot(
            filesystem_paths=["/usr/bin/python3", "/opt/toolchain/pytest"],
            processes=[ProcessInfo(pid=1, uid=0, command="rlwy-init")],
            browser_state_entries=[],
            credential_refs=[],
            network_identity=new_net,
            toolchain_digest=TOOLCHAIN_DIGEST,
        ),
        provenance=SandboxProvenance(
            image_digest=IMAGE_DIGEST,
            toolchain_digest=TOOLCHAIN_DIGEST,
            checkpoint_version="1.0.0",
            sanitized=True,
            created_from_run_id=None,
            attested_by="sandbox_broker",
        ),
        network_reset=NetworkResetProof(
            previous_session_id=old_net.session_id,
            new_session_id=new_net.session_id,
            conntrack_flushed=True,
            dns_cache_cleared=True,
            fresh_network_namespace=True,
        ),
    )


@pytest.mark.at("AT-012-04")
async def test_at_012_04_capacity_ceilings_and_warm_pool_isolation(
    ops_rig: OpsRig,
) -> None:
    """Given concurrent unit, browser, load, and high-risk workloads approaching
    the Railway workspace sandbox cap plus a sanitized toolchain checkpoint;
    when quotas, durable queueing, and fresh-VM reset processing run; then
    per-instance concurrency stays below Railway caps, target ceilings hold,
    and no state, credential, process, or network identity leaks between users.
    """
    rig = ops_rig
    config = CapacityPoolConfig(
        workspace_sandbox_cap=12,
        reserved_headroom=2,
        instance_max_sandboxes=10,
        class_quotas={
            CapacityClass.CONTROL: 0,
            CapacityClass.AUTHORING: 0,
            CapacityClass.UNIT_API: 4,
            CapacityClass.BROWSER: 2,
            CapacityClass.LOAD: 2,
            CapacityClass.HIGH_RISK: 2,
        },
        default_source_quota=6,
        default_source_queue_limit=16,
        instance_queue_limit=32,
    )
    assert config.warm_pool_enabled is False
    provisioner = FakeProvisioner()
    manager = CapacityManager(
        rig.ops_store, config, clock=rig.clock, provisioner=provisioner
    )

    # Authoring is fail-closed while agent_authoring is disabled.
    with pytest.raises(CapacityExceededError):
        await manager.acquire(
            CapacityRequest(
                instance_id=rig.instance_id,
                source_id="src-repo-alpha",
                capacity_class=CapacityClass.AUTHORING,
                run_id=str(uuid4()),
                attempt=1,
                shard_id="author-1",
            )
        )

    # Fire 28 concurrent acquisitions across classes and two sources.
    classes = [
        CapacityClass.UNIT_API,
        CapacityClass.BROWSER,
        CapacityClass.LOAD,
        CapacityClass.HIGH_RISK,
    ]
    requests = [
        CapacityRequest(
            instance_id=rig.instance_id,
            source_id="src-repo-alpha" if idx % 2 == 0 else "src-deploy",
            capacity_class=classes[idx % len(classes)],
            run_id=str(uuid4()),
            attempt=1,
            shard_id=f"shard-{idx:03d}",
        )
        for idx in range(28)
    ]
    leases = await asyncio.gather(*(manager.acquire(req) for req in requests))
    active = [lease for lease in leases if lease.state == LeaseState.ACTIVE]
    queued = [lease for lease in leases if lease.state == LeaseState.QUEUED]
    assert len(active) == 10
    assert len(queued) == 18
    assert all(lease.sandbox_id is not None for lease in active)

    summary = await manager.summary(rig.instance_id)
    assert summary["workspace_active"] == 10
    assert summary["workspace_active"] < summary["workspace_sandbox_cap"]
    assert summary["instance_active"] == 10
    assert summary["instance_queued"] == 18
    assert summary["active:unit_api"] == 4
    assert summary["active:browser"] == 2
    assert summary["active:load"] == 2
    assert summary["active:high_risk"] == 2

    source_counts: dict[str, int] = {}
    for lease in active:
        source_counts[lease.source_id] = source_counts.get(lease.source_id, 0) + 1
    assert all(count <= 6 for count in source_counts.values())

    # Idempotent re-acquire returns the original lease without double-counting.
    first_req = requests[0]
    replay = await manager.acquire(first_req)
    assert replay.lease_id == leases[0].lease_id
    assert (await manager.summary(rig.instance_id))["workspace_active"] == 10

    # Queue overflow beyond the per-source durable ceiling fails closed.
    tiny_queue_cfg = CapacityPoolConfig(
        workspace_sandbox_cap=4,
        reserved_headroom=1,
        instance_max_sandboxes=2,
        class_quotas={CapacityClass.UNIT_API: 2},
        default_source_quota=1,
        default_source_queue_limit=1,
    )
    tiny = CapacityManager(InMemoryOpsStore(), tiny_queue_cfg, clock=rig.clock)
    run_x = str(uuid4())
    await tiny.acquire(
        CapacityRequest(
            instance_id=rig.instance_id,
            source_id="src-queue",
            capacity_class=CapacityClass.UNIT_API,
            run_id=run_x,
            attempt=1,
            shard_id="q-active",
        )
    )
    await tiny.acquire(
        CapacityRequest(
            instance_id=rig.instance_id,
            source_id="src-queue",
            capacity_class=CapacityClass.UNIT_API,
            run_id=run_x,
            attempt=1,
            shard_id="q-wait",
        )
    )
    with pytest.raises(CapacityExceededError):
        await tiny.acquire(
            CapacityRequest(
                instance_id=rig.instance_id,
                source_id="src-queue",
                capacity_class=CapacityClass.UNIT_API,
                run_id=run_x,
                attempt=1,
                shard_id="q-overflow",
            )
        )

    # Release promotes queued requests FIFO while respecting ceilings.
    released_ids: list[str] = []
    for lease in active:
        released = await manager.release(rig.instance_id, lease.lease_id)
        assert released is not None and released.state == LeaseState.RELEASED
        released_ids.append(lease.lease_id)
        snap = await manager.summary(rig.instance_id)
        assert snap["workspace_active"] <= 10
        assert snap["active:unit_api"] <= 4
        assert snap["active:browser"] <= 2
        assert snap["active:load"] <= 2
        assert snap["active:high_risk"] <= 2
    final_summary = await manager.summary(rig.instance_id)
    assert final_summary["instance_active"] <= 10
    assert final_summary["instance_active"] + final_summary["instance_queued"] == 18
    assert final_summary["active:unit_api"] <= 4
    assert final_summary["active:browser"] <= 2
    assert final_summary["active:load"] <= 2
    assert final_summary["active:high_risk"] <= 2

    # Fresh-VM default: warm_pool_enabled=False never reuses warm entries.
    warm_store = InMemoryOpsStore()
    warm_mgr = WarmPoolManager(
        warm_store,
        expected_image_digest=IMAGE_DIGEST,
        expected_toolchain_digest=TOOLCHAIN_DIGEST,
        clock=rig.clock,
        provisioner=provisioner,
    )
    clean = await warm_mgr.register_checkpoint(_clean_entry(rig.instance_id))
    assert clean.state == "ready"
    default_mgr = CapacityManager(
        warm_store,
        CapacityPoolConfig(
            workspace_sandbox_cap=20,
            reserved_headroom=2,
            instance_max_sandboxes=12,
            class_quotas={CapacityClass.UNIT_API: 12},
        ),
        clock=rig.clock,
        warm_pool=warm_mgr,
        provisioner=provisioner,
    )
    fresh_lease = await default_mgr.acquire(
        CapacityRequest(
            instance_id=rig.instance_id,
            source_id="src-fresh",
            capacity_class=CapacityClass.UNIT_API,
            run_id=str(uuid4()),
            attempt=1,
            shard_id="fresh-default",
            allow_warm=True,
        )
    )
    assert fresh_lease.warm_reused is False
    assert fresh_lease.sandbox_id is not None
    assert fresh_lease.sandbox_id.startswith("vm-fresh-")

    # Warm-pool enabled: proven-clean checkpoint is reused for unit_api.
    warm_cfg = CapacityPoolConfig(
        workspace_sandbox_cap=20,
        reserved_headroom=2,
        instance_max_sandboxes=12,
        class_quotas={
            CapacityClass.UNIT_API: 8,
            CapacityClass.HIGH_RISK: 4,
        },
        warm_pool_enabled=True,
    )
    warm_cap = CapacityManager(
        warm_store,
        warm_cfg,
        clock=rig.clock,
        warm_pool=warm_mgr,
        provisioner=provisioner,
    )
    reused = await warm_cap.acquire(
        CapacityRequest(
            instance_id=rig.instance_id,
            source_id="src-warm",
            capacity_class=CapacityClass.UNIT_API,
            run_id=str(uuid4()),
            attempt=1,
            shard_id="warm-reuse",
            allow_warm=True,
        )
    )
    assert reused.warm_reused is True
    assert reused.sandbox_id == "vm-warm-0001"

    # High-risk workloads NEVER reuse warm sandboxes.
    await warm_mgr.register_checkpoint(
        _clean_entry(
            rig.instance_id, vm_id="vm-warm-hr", capacity_class=CapacityClass.HIGH_RISK
        )
    )
    hr_lease = await warm_cap.acquire(
        CapacityRequest(
            instance_id=rig.instance_id,
            source_id="src-warm",
            capacity_class=CapacityClass.HIGH_RISK,
            run_id=str(uuid4()),
            attempt=1,
            shard_id="hr-fresh",
            allow_warm=True,
        )
    )
    assert hr_lease.warm_reused is False
    assert hr_lease.sandbox_id is not None and hr_lease.sandbox_id.startswith(
        "vm-fresh-"
    )

    # Every unproven reset dimension fails closed to discard + destroy.
    dirty_variants: list[tuple[str, WarmPoolEntry]] = []
    base = _clean_entry(rig.instance_id, vm_id="vm-warm-dirty-fs")
    dirty_variants.append(
        (
            "filesystem",
            base.model_copy(
                update={
                    "snapshot": base.snapshot.model_copy(
                        update={"filesystem_paths": ["/qaas/work/client/secret.py"]}
                    )
                }
            ),
        )
    )
    base = _clean_entry(rig.instance_id, vm_id="vm-warm-dirty-proc")
    dirty_variants.append(
        (
            "processes",
            base.model_copy(
                update={
                    "snapshot": base.snapshot.model_copy(
                        update={
                            "processes": [
                                ProcessInfo(pid=1, uid=0, command="rlwy-init"),
                                ProcessInfo(pid=4242, uid=10001, command="pytest"),
                            ]
                        }
                    )
                }
            ),
        )
    )
    base = _clean_entry(rig.instance_id, vm_id="vm-warm-dirty-browser")
    dirty_variants.append(
        (
            "browser_state",
            base.model_copy(
                update={
                    "snapshot": base.snapshot.model_copy(
                        update={"browser_state_entries": ["chromium/Cookies"]}
                    )
                }
            ),
        )
    )
    base = _clean_entry(rig.instance_id, vm_id="vm-warm-dirty-cred")
    dirty_variants.append(
        (
            "credentials",
            base.model_copy(
                update={
                    "snapshot": base.snapshot.model_copy(
                        update={"credential_refs": ["env-ref://QAAS_EPHEMERAL_LEAK"]}
                    )
                }
            ),
        )
    )
    base = _clean_entry(rig.instance_id, vm_id="vm-warm-dirty-net")
    dirty_variants.append(
        (
            "network_identity",
            base.model_copy(
                update={
                    "network_reset": base.network_reset.model_copy(
                        update={"conntrack_flushed": False}
                    )
                }
            ),
        )
    )
    base = _clean_entry(rig.instance_id, vm_id="vm-warm-dirty-prov")
    dirty_variants.append(
        (
            "provenance",
            base.model_copy(
                update={
                    "provenance": base.provenance.model_copy(
                        update={"sanitized": False}
                    )
                }
            ),
        )
    )

    for dimension, dirty in dirty_variants:
        with pytest.raises(WarmPoolUnsafeError, match=dimension):
            await warm_mgr.register_checkpoint(dirty)
        stored = await warm_store.list_warm_pool_entries(
            rig.instance_id, state="discarded"
        )
        assert any(e.entry_id == dirty.entry_id for e in stored)
        assert any(eid == dirty.entry_id for eid, _ in provisioner.destroyed_warm)

    # Handout-time tampering discards the warm VM and falls back to a fresh VM.
    tampered = await warm_mgr.register_checkpoint(
        _clean_entry(rig.instance_id, vm_id="vm-warm-tampered")
    )
    await warm_store.save_warm_pool_entry(
        tampered.model_copy(
            update={
                "snapshot": tampered.snapshot.model_copy(
                    update={"credential_refs": ["env-ref://QAAS_EPHEMERAL_STOLEN"]}
                )
            }
        )
    )
    fallback = await warm_cap.acquire(
        CapacityRequest(
            instance_id=rig.instance_id,
            source_id="src-warm",
            capacity_class=CapacityClass.UNIT_API,
            run_id=str(uuid4()),
            attempt=1,
            shard_id="tampered-fallback",
            allow_warm=True,
        )
    )
    assert fallback.warm_reused is False
    assert fallback.sandbox_id is not None and fallback.sandbox_id.startswith(
        "vm-fresh-"
    )
    fresh_snap = provisioner.snapshots[fallback.sandbox_id]
    assert fresh_snap.credential_refs == []
    assert fresh_snap.browser_state_entries == []
    assert all(p.uid != 10001 for p in fresh_snap.processes)
    assert fresh_snap.network_identity.vm_id == fallback.sandbox_id
    assert (
        fresh_snap.network_identity.session_id
        != tampered.snapshot.network_identity.session_id
    )
    assert any(eid == tampered.entry_id for eid, _ in provisioner.destroyed_warm)
