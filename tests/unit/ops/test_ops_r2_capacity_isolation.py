"""R2 red regression tests: warm-pool containment, cross-manager races, TTL."""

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
from qaas.ops.errors import WarmPoolUnsafeError
from qaas.ops.records import (
    LeaseState,
    NetworkResetProof,
    ProcessInfo,
    SandboxProvenance,
    SandboxStateSnapshot,
    WarmPoolEntry,
    new_ops_id,
)
from qaas.ops.store import InMemoryOpsStore

from .conftest import OpsRig
from .test_ops_at_012_04_capacity_warm_pool import (
    IMAGE_DIGEST,
    TOOLCHAIN_DIGEST,
    FakeProvisioner,
)

BAD_PATHS = [
    "/usr/../tmp/client-secret.py",
    "/opt/toolchain/../../qaas/work/payload",
    "/etc/../home/runner/.bashrc",
    "/usr/../home/runner/secret.txt",
    "/etc/../root/.ssh/id_rsa",
    "/etc/cron.d/persisted-job",
    "/usr/local/bin/implant",
    "/opt/qaas/runner-work/leftover.json",
]


def _clean_entry(
    iid: str, vm: str = "vm-warm-r2-1", paths: list[str] | None = None
) -> WarmPoolEntry:
    old = baseline_network_identity(vm)
    new = old.model_copy(
        update={
            "session_id": f"sess-{vm}-1",
            "network_namespace": f"netns-{vm}-1",
        }
    )
    return WarmPoolEntry(
        entry_id=new_ops_id("warm", iid, vm),
        instance_id=iid,
        capacity_class=CapacityClass.UNIT_API,
        state="ready",
        snapshot=SandboxStateSnapshot(
            filesystem_paths=(
                paths if paths is not None else ["/usr/bin/python3", "/opt/toolchain/pytest"]
            ),
            processes=[ProcessInfo(pid=1, uid=0, command="rlwy-init")],
            browser_state_entries=[],
            credential_refs=[],
            network_identity=new,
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
            previous_session_id=old.session_id,
            new_session_id=new.session_id,
            conntrack_flushed=True,
            dns_cache_cleared=True,
            fresh_network_namespace=True,
        ),
    )


@pytest.mark.at("AT-012-04")
@pytest.mark.parametrize("bad_path", BAD_PATHS)
async def test_r2_warm_pool_path_traversal_and_implants_rejected(
    ops_rig: OpsRig, bad_path: str
) -> None:
    prov = FakeProvisioner()
    warm = WarmPoolManager(
        ops_rig.ops_store,
        expected_image_digest=IMAGE_DIGEST,
        expected_toolchain_digest=TOOLCHAIN_DIGEST,
        provisioner=prov,
        clock=ops_rig.clock,
    )
    entry = _clean_entry(
        ops_rig.instance_id,
        vm=f"vm-bad-{abs(hash(bad_path)) % 100000}",
        paths=[bad_path],
    )
    assert "filesystem" in warm.inspect_reset(entry)
    with pytest.raises(WarmPoolUnsafeError, match="filesystem"):
        await warm.register_checkpoint(entry)
    assert any(eid == entry.entry_id for eid, _ in prov.destroyed_warm)


@pytest.mark.at("AT-012-04")
async def test_r2_warm_pool_untrusted_attester_rejected(ops_rig: OpsRig) -> None:
    prov = FakeProvisioner()
    warm = WarmPoolManager(
        ops_rig.ops_store,
        expected_image_digest=IMAGE_DIGEST,
        expected_toolchain_digest=TOOLCHAIN_DIGEST,
        provisioner=prov,
        clock=ops_rig.clock,
    )
    entry = _clean_entry(ops_rig.instance_id)
    dirty = entry.model_copy(
        update={
            "provenance": entry.provenance.model_copy(
                update={"attested_by": "untrusted-attacker"}
            )
        }
    )
    assert "provenance" in warm.inspect_reset(dirty)
    with pytest.raises(WarmPoolUnsafeError, match="provenance"):
        await warm.register_checkpoint(dirty)


@pytest.mark.at("AT-012-04")
async def test_r2_multi_manager_capacity_ceiling_holds_on_sqlite(
    ops_rig: OpsRig,
) -> None:
    cfg = CapacityPoolConfig(
        workspace_sandbox_cap=6,
        reserved_headroom=2,
        instance_max_sandboxes=4,
        class_quotas={CapacityClass.UNIT_API: 4},
        default_source_quota=4,
    )
    managers = [
        CapacityManager(ops_rig.ops_store, cfg, clock=ops_rig.clock)
        for _ in range(4)
    ]
    reqs = [
        CapacityRequest(
            instance_id=ops_rig.instance_id,
            source_id="src-repo-alpha",
            capacity_class=CapacityClass.UNIT_API,
            run_id=str(uuid4()),
            attempt=1,
            shard_id=f"race-{i:03d}",
        )
        for i in range(16)
    ]
    await asyncio.gather(
        *(managers[i % 4].acquire(r) for i, r in enumerate(reqs))
    )
    active = await ops_rig.ops_store.list_capacity_leases(
        ops_rig.instance_id, states=("active",)
    )
    assert len(active) <= 4


@pytest.mark.at("AT-012-04")
async def test_r2_multi_manager_warm_checkout_single_lease(ops_rig: OpsRig) -> None:
    prov = FakeProvisioner()
    w1 = WarmPoolManager(
        ops_rig.ops_store,
        expected_image_digest=IMAGE_DIGEST,
        expected_toolchain_digest=TOOLCHAIN_DIGEST,
        provisioner=prov,
        clock=ops_rig.clock,
    )
    w2 = WarmPoolManager(
        ops_rig.ops_store,
        expected_image_digest=IMAGE_DIGEST,
        expected_toolchain_digest=TOOLCHAIN_DIGEST,
        provisioner=prov,
        clock=ops_rig.clock,
    )
    await w1.register_checkpoint(_clean_entry(ops_rig.instance_id))
    results = await asyncio.gather(
        *(
            w.checkout(ops_rig.instance_id, CapacityClass.UNIT_API)
            for w in (w1, w2, w1, w2)
        )
    )
    leased = [r for r in results if r is not None]
    assert len(leased) <= 1


@pytest.mark.at("AT-012-04")
async def test_r2_ttl_aware_datetime_comparison(ops_rig: OpsRig) -> None:
    cfg = CapacityPoolConfig(
        workspace_sandbox_cap=4,
        reserved_headroom=1,
        instance_max_sandboxes=2,
        class_quotas={CapacityClass.UNIT_API: 2},
        default_source_quota=2,
    )
    # Case A: whole-second expiry, fractional now 0.5s after -> expired.
    clock_a = type(ops_rig.clock)("2026-12-20T12:00:00Z")
    store_a = InMemoryOpsStore()
    mgr_a = CapacityManager(store_a, cfg, clock=clock_a)
    run_id = str(uuid4())
    a = await mgr_a.acquire(
        CapacityRequest(
            instance_id=ops_rig.instance_id,
            source_id="s1",
            capacity_class=CapacityClass.UNIT_API,
            run_id=run_id,
            attempt=1,
            shard_id="a",
            ttl_seconds=10,
        )
    )
    clock_a.advance(10.5)
    expired_a = await mgr_a.reclaim_expired()
    assert expired_a == [a.lease_id]

    # Case B: fractional expiry 0.5s in future, whole-second now -> still active.
    clock_b = type(ops_rig.clock)("2026-12-20T12:00:00Z")
    store_b = InMemoryOpsStore()
    mgr_b = CapacityManager(store_b, cfg, clock=clock_b)
    b = await mgr_b.acquire(
        CapacityRequest(
            instance_id=ops_rig.instance_id,
            source_id="s1",
            capacity_class=CapacityClass.UNIT_API,
            run_id=run_id,
            attempt=1,
            shard_id="b",
            ttl_seconds=0.5,
        )
    )
    expired_b = await mgr_b.reclaim_expired()
    assert expired_b == []
    still_b = await store_b.get_capacity_lease(ops_rig.instance_id, b.lease_id)
    assert still_b is not None and still_b.state == LeaseState.ACTIVE

    # Case C: expired queued lease must NOT be promoted on release.
    clock_c = type(ops_rig.clock)("2026-12-20T12:00:00Z")
    store_c = InMemoryOpsStore()
    cfg_c = cfg.model_copy(update={"default_source_quota": 1})
    mgr_c = CapacityManager(store_c, cfg_c, clock=clock_c)
    active = await mgr_c.acquire(
        CapacityRequest(
            instance_id=ops_rig.instance_id,
            source_id="s1",
            capacity_class=CapacityClass.UNIT_API,
            run_id=run_id,
            attempt=1,
            shard_id="active",
            ttl_seconds=100,
        )
    )
    queued = await mgr_c.acquire(
        CapacityRequest(
            instance_id=ops_rig.instance_id,
            source_id="s1",
            capacity_class=CapacityClass.UNIT_API,
            run_id=run_id,
            attempt=1,
            shard_id="queued",
            ttl_seconds=10,
        )
    )
    clock_c.advance(10.5)
    await mgr_c.release(ops_rig.instance_id, active.lease_id)
    promoted_q = await store_c.get_capacity_lease(
        ops_rig.instance_id, queued.lease_id
    )
    assert promoted_q is not None and promoted_q.state != LeaseState.ACTIVE


@pytest.mark.at("AT-012-04")
async def test_r2_queued_allow_warm_false_gets_fresh_vm(ops_rig: OpsRig) -> None:
    prov = FakeProvisioner()
    store = InMemoryOpsStore()
    warm = WarmPoolManager(
        store,
        expected_image_digest=IMAGE_DIGEST,
        expected_toolchain_digest=TOOLCHAIN_DIGEST,
        provisioner=prov,
        clock=ops_rig.clock,
    )
    await warm.register_checkpoint(_clean_entry(ops_rig.instance_id))
    cfg = CapacityPoolConfig(
        workspace_sandbox_cap=4,
        reserved_headroom=1,
        instance_max_sandboxes=1,
        class_quotas={CapacityClass.UNIT_API: 1},
        default_source_quota=1,
        warm_pool_enabled=True,
    )
    mgr = CapacityManager(
        store, cfg, clock=ops_rig.clock, warm_pool=warm, provisioner=prov
    )
    reqs = [
        CapacityRequest(
            instance_id=ops_rig.instance_id,
            source_id="s1",
            capacity_class=CapacityClass.UNIT_API,
            run_id=str(uuid4()),
            attempt=1,
            shard_id=f"fresh-only-{i}",
            allow_warm=False,
        )
        for i in (1, 2)
    ]
    first = await mgr.acquire(reqs[0])
    second = await mgr.acquire(reqs[1])
    assert first.state == LeaseState.ACTIVE
    assert second.state == LeaseState.QUEUED
    await mgr.release(ops_rig.instance_id, first.lease_id)
    promoted = await store.get_capacity_lease(ops_rig.instance_id, second.lease_id)
    assert promoted is not None and promoted.state == LeaseState.ACTIVE
    assert promoted.warm_reused is False
    assert promoted.sandbox_id is not None
    assert promoted.sandbox_id.startswith("vm-fresh-")
