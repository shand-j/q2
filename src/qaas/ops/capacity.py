"""Capacity pools, workspace caps, durable queueing, and warm-pool safety.

Implements FR-012-06 and FR-012-07 (AT-012-04):

- Separate ``control``, ``authoring``, ``unit_api``, ``browser``, ``load``, and
  ``high_risk`` capacity classes with per-source and per-instance concurrency
  quotas and FIFO durable queueing.
- Instance ceilings are strictly below the actual Railway workspace sandbox cap
  with a mandatory headroom reserve, and class quotas cannot oversubscribe the
  instance ceiling.
- Fresh Railway Sandbox VMs remain the default (``warm_pool_enabled=False``).
  Optional warm reuse requires proven reset of filesystem, processes, browser
  state, credentials, and network identity plus signed toolchain-only
  provenance; any unproven dimension fails closed to discard + fresh VM.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterable
from typing import Any, Protocol

from pydantic import Field, model_validator

from qaas.contracts.canonical import canonical_sha256
from qaas.contracts.common import ContractModel, Identifier, JsonInt, SemVer
from qaas.orchestration.models import Clock, SystemClock, shift_iso

from .errors import CapacityExceededError, WarmPoolUnsafeError
from .records import (
    CapacityClass,
    CapacityLease,
    LeaseState,
    NetworkIdentity,
    ProcessInfo,
    SandboxStateSnapshot,
    WarmPoolEntry,
    new_ops_id,
)
from .store import OpsStore
from .telemetry import OpsTelemetry

DEFAULT_WORKSPACE_SANDBOX_CAP = 50
DEFAULT_RESERVED_HEADROOM = 4
DEFAULT_INSTANCE_SANDBOX_CEILING = 40

SYSTEM_TOOLCHAIN_PREFIXES: tuple[str, ...] = (
    "/bin/",
    "/sbin/",
    "/lib/",
    "/lib64/",
    "/usr/",
    "/etc/",
    "/opt/toolchain/",
    "/opt/qaas/",
    "/var/lib/dpkg/",
    "/ms-playwright/",
)

DEFAULT_ALLOWED_INIT_COMMANDS: frozenset[str] = frozenset(
    {
        "/sbin/init",
        "rlwy-init",
        "/usr/lib/systemd/systemd",
        "/opt/qaas/broker-agent",
    }
)


class CapacityPoolConfig(ContractModel):
    """Workspace, instance, class, and source capacity policy."""

    workspace_sandbox_cap: JsonInt = Field(default=DEFAULT_WORKSPACE_SANDBOX_CAP, ge=2)
    reserved_headroom: JsonInt = Field(default=DEFAULT_RESERVED_HEADROOM, ge=1)
    instance_max_sandboxes: JsonInt = Field(
        default=DEFAULT_INSTANCE_SANDBOX_CEILING, ge=1
    )
    class_quotas: dict[CapacityClass, int] = Field(
        default_factory=lambda: {
            CapacityClass.CONTROL: 2,
            CapacityClass.AUTHORING: 0,
            CapacityClass.UNIT_API: 16,
            CapacityClass.BROWSER: 12,
            CapacityClass.LOAD: 4,
            CapacityClass.HIGH_RISK: 6,
        }
    )
    default_source_quota: JsonInt = Field(default=8, ge=1)
    source_quotas: dict[str, int] = Field(default_factory=dict)
    default_source_queue_limit: JsonInt = Field(default=32, ge=0)
    source_queue_limits: dict[str, int] = Field(default_factory=dict)
    instance_queue_limit: JsonInt = Field(default=128, ge=0)
    lease_ttl_seconds: float = Field(default=3600.0, gt=0, allow_inf_nan=False)
    agent_authoring_enabled: bool = False
    warm_pool_enabled: bool = False

    @model_validator(mode="before")
    @classmethod
    def _fill_class_quotas(cls, data: Any) -> Any:
        if isinstance(data, dict):
            raw = dict(data)
            supplied = dict(raw.get("class_quotas") or {})
            raw["class_quotas"] = {
                cls_enum: supplied.get(cls_enum, supplied.get(cls_enum.value, 0))
                for cls_enum in CapacityClass
            }
            return raw
        return data

    @model_validator(mode="after")
    def _check_ceilings(self) -> CapacityPoolConfig:
        if self.instance_max_sandboxes >= self.workspace_sandbox_cap:
            msg = "instance_max_sandboxes must be strictly below workspace_sandbox_cap"
            raise ValueError(msg)
        workspace_budget = self.workspace_sandbox_cap - self.reserved_headroom
        if self.instance_max_sandboxes > workspace_budget:
            msg = "instance_max_sandboxes exceeds workspace cap minus reserved headroom"
            raise ValueError(msg)
        quotas = self.class_quotas
        if any(v < 0 for v in quotas.values()):
            msg = "capacity class quotas must be non-negative"
            raise ValueError(msg)
        if sum(quotas.values()) > self.instance_max_sandboxes:
            msg = "sum of class_quotas exceeds instance_max_sandboxes"
            raise ValueError(msg)
        if quotas[CapacityClass.AUTHORING] > 0 and not self.agent_authoring_enabled:
            msg = "authoring quota must be zero when agent_authoring is disabled"
            raise ValueError(msg)
        return self

    def source_quota(self, source_id: str) -> int:
        """Return the concurrency quota for ``source_id``."""
        return int(self.source_quotas.get(source_id, self.default_source_quota))

    def source_queue_limit(self, source_id: str) -> int:
        """Return the durable queue ceiling for ``source_id``."""
        return int(
            self.source_queue_limits.get(source_id, self.default_source_queue_limit)
        )


class CapacityRequest(ContractModel):
    """Request one sandbox slot for a run attempt/shard."""

    instance_id: Identifier
    source_id: str = Field(min_length=1, max_length=128)
    capacity_class: CapacityClass
    run_id: Identifier
    attempt: JsonInt = Field(ge=1)
    shard_id: str = Field(min_length=1, max_length=128)
    ttl_seconds: float | None = Field(default=None, gt=0, allow_inf_nan=False)
    allow_warm: bool = False


class SandboxProvisioner(Protocol):
    """Boundary that creates fresh VMs and destroys rejected warm VMs."""

    async def provision_fresh(
        self, request: CapacityRequest
    ) -> tuple[str, SandboxStateSnapshot]:
        """Provision a fresh VM and return ``(sandbox_id, clean_snapshot)``."""
        ...

    async def destroy_warm(self, entry: WarmPoolEntry, reason: str) -> None:
        """Destroy a warm VM that failed reset or provenance verification."""
        ...


def baseline_network_identity(vm_id: str) -> NetworkIdentity:
    """Return a deterministic clean network identity for synthetic tests."""
    return NetworkIdentity(
        vm_id=vm_id,
        hostname=f"{vm_id}.internal",
        ip_address="10.0.0.2",
        session_id=f"sess-{vm_id}-0",
        network_namespace=f"netns-{vm_id}-0",
    )


class WarmPoolManager:
    """Fail-closed warm sandbox pool restricted to sanitized toolchain checkpoints."""

    def __init__(
        self,
        store: OpsStore,
        *,
        expected_image_digest: str,
        expected_toolchain_digest: str,
        expected_checkpoint_version: SemVer = "1.0.0",
        allowed_init_commands: frozenset[str] = DEFAULT_ALLOWED_INIT_COMMANDS,
        clock: Clock | None = None,
        provisioner: SandboxProvisioner | None = None,
        telemetry: OpsTelemetry | None = None,
    ) -> None:
        """Initialize the warm pool with pinned toolchain provenance."""
        self.store = store
        self.expected_image_digest = expected_image_digest
        self.expected_toolchain_digest = expected_toolchain_digest
        self.expected_checkpoint_version = expected_checkpoint_version
        self.allowed_init_commands = allowed_init_commands
        self.clock = clock or SystemClock()
        self.provisioner = provisioner
        self.telemetry = telemetry

    def inspect_reset(self, entry: WarmPoolEntry) -> list[str]:
        """Return every reset/provenance dimension that is not proven clean."""
        violations: list[str] = []
        snap = entry.snapshot
        prov = entry.provenance

        non_system = [
            p
            for p in snap.filesystem_paths
            if not any(p.startswith(prefix) for prefix in SYSTEM_TOOLCHAIN_PREFIXES)
        ]
        if non_system:
            violations.append("filesystem")

        leftover = [
            proc for proc in snap.processes if not self._is_baseline_process(proc)
        ]
        if leftover:
            violations.append("processes")

        if snap.browser_state_entries:
            violations.append("browser_state")

        if snap.credential_refs:
            violations.append("credentials")

        reset = entry.network_reset
        if (
            reset is None
            or reset.previous_session_id == reset.new_session_id
            or snap.network_identity.session_id != reset.new_session_id
            or not reset.conntrack_flushed
            or not reset.dns_cache_cleared
            or not reset.fresh_network_namespace
        ):
            violations.append("network_identity")

        if (
            not prov.sanitized
            or prov.image_digest != self.expected_image_digest
            or prov.toolchain_digest != self.expected_toolchain_digest
            or snap.toolchain_digest != self.expected_toolchain_digest
            or prov.checkpoint_version != self.expected_checkpoint_version
        ):
            violations.append("provenance")

        return violations

    def _is_baseline_process(self, proc: ProcessInfo) -> bool:
        if proc.uid == 10001:
            return False
        return proc.command in self.allowed_init_commands

    async def register_checkpoint(self, entry: WarmPoolEntry) -> WarmPoolEntry:
        """Register a candidate warm VM, failing closed to discard if unsafe."""
        violations = self.inspect_reset(entry)
        if violations:
            reason = "unproven reset dimensions: " + ", ".join(violations)
            discarded = entry.model_copy(
                update={"state": "discarded", "discard_reason": reason}
            )
            await self.store.save_warm_pool_entry(discarded)
            await self._record_discard(discarded, violations)
            if self.provisioner is not None:
                await self.provisioner.destroy_warm(discarded, reason)
            raise WarmPoolUnsafeError(reason)
        ready = entry.model_copy(update={"state": "ready", "discard_reason": None})
        await self.store.save_warm_pool_entry(ready)
        return ready

    async def checkout(
        self, instance_id: str, capacity_class: CapacityClass
    ) -> WarmPoolEntry | None:
        """Lease a proven-clean warm VM or discard it and return ``None``.

        High-risk workloads never reuse warm sandboxes. If reset or provenance
        cannot be proven at handout time, the entry is discarded (and destroyed
        via the provisioner) so the caller provisions a fresh VM instead.
        """
        if capacity_class == CapacityClass.HIGH_RISK:
            return None
        candidates = [
            e
            for e in await self.store.list_warm_pool_entries(instance_id, state="ready")
            if e.capacity_class == capacity_class
        ]
        if not candidates:
            return None
        entry = candidates[0]
        violations = self.inspect_reset(entry)
        if violations:
            reason = "handout reset check failed: " + ", ".join(violations)
            discarded = entry.model_copy(
                update={"state": "discarded", "discard_reason": reason}
            )
            await self.store.save_warm_pool_entry(discarded)
            await self._record_discard(discarded, violations)
            if self.provisioner is not None:
                await self.provisioner.destroy_warm(discarded, reason)
            return None
        leased = entry.model_copy(update={"state": "leased"})
        await self.store.save_warm_pool_entry(leased)
        return leased

    async def _record_discard(
        self, entry: WarmPoolEntry, violations: Iterable[str]
    ) -> None:
        await self.store.append_audit(
            instance_id=entry.instance_id,
            actor="warm_pool_manager",
            roles=["ops_monitor"],
            action="warm_pool.discarded",
            target_id=entry.entry_id,
            outcome="succeeded",
            reason=entry.discard_reason or "warm pool reset unproven",
            request_digest=canonical_sha256(
                {
                    "entry_id": entry.entry_id,
                    "violations": sorted(set(violations)),
                }
            ),
            occurred_at=self.clock.now_iso(),
        )


class CapacityManager:
    """Durable per-source, per-instance, per-class concurrency controller."""

    def __init__(
        self,
        store: OpsStore,
        config: CapacityPoolConfig | None = None,
        *,
        clock: Clock | None = None,
        warm_pool: WarmPoolManager | None = None,
        provisioner: SandboxProvisioner | None = None,
        telemetry: OpsTelemetry | None = None,
    ) -> None:
        """Initialize capacity control with fresh-VM default."""
        self.store = store
        self.config = config or CapacityPoolConfig()
        self.clock = clock or SystemClock()
        self.warm_pool = warm_pool
        self.provisioner = provisioner
        self.telemetry = telemetry
        self._lock = asyncio.Lock()

    async def acquire(self, request: CapacityRequest) -> CapacityLease:
        """Acquire an active slot or enqueue durably under all quotas."""
        if (
            request.capacity_class == CapacityClass.AUTHORING
            and not self.config.agent_authoring_enabled
        ):
            msg = "authoring capacity is disabled in M0-M2"
            raise CapacityExceededError(msg)
        async with self._lock:
            existing = await self._find_shard_lease(request)
            if existing is not None and existing.state in (
                LeaseState.ACTIVE,
                LeaseState.QUEUED,
            ):
                return existing

            now = self.clock.now_iso()
            ttl = request.ttl_seconds or self.config.lease_ttl_seconds
            expires = shift_iso(now, seconds=ttl)
            active = await self._active_leases()
            if self._has_capacity(request, active):
                lease = await self._activate(request, now, expires)
                return lease

            queued_leases = await self.store.list_capacity_leases(
                states=(LeaseState.QUEUED.value,)
            )
            queued_instance = [
                lease
                for lease in queued_leases
                if lease.instance_id == request.instance_id
            ]
            queued_source = [
                lease
                for lease in queued_instance
                if lease.source_id == request.source_id
            ]
            if (
                len(queued_source) >= self.config.source_queue_limit(request.source_id)
                or len(queued_instance) >= self.config.instance_queue_limit
            ):
                msg = (
                    f"queue ceiling reached for source={request.source_id} "
                    f"instance={request.instance_id}"
                )
                raise CapacityExceededError(msg)

            queued = CapacityLease(
                lease_id=new_ops_id(
                    "capacity-lease",
                    request.instance_id,
                    request.run_id,
                    str(request.attempt),
                    request.shard_id,
                ),
                instance_id=request.instance_id,
                source_id=request.source_id,
                capacity_class=request.capacity_class,
                run_id=request.run_id,
                attempt=request.attempt,
                shard_id=request.shard_id,
                state=LeaseState.QUEUED,
                queue_position=len(queued_instance) + 1,
                acquired_at=now,
                expires_at=expires,
            )
            saved = await self.store.save_capacity_lease(queued)
            await self._emit_metric("qaas.ops.capacity_queued", request, 1)
            return saved

    async def release(self, instance_id: str, lease_id: str) -> CapacityLease | None:
        """Release a lease idempotently and promote FIFO queued work."""
        async with self._lock:
            lease = await self.store.get_capacity_lease(instance_id, lease_id)
            if lease is None:
                return None
            if lease.state in (LeaseState.RELEASED, LeaseState.EXPIRED):
                return lease
            released = lease.model_copy(
                update={
                    "state": LeaseState.RELEASED,
                    "released_at": self.clock.now_iso(),
                    "queue_position": None,
                }
            )
            await self.store.save_capacity_lease(released)
            if lease.state == LeaseState.ACTIVE:
                await self._promote_queued(instance_id)
            return released

    async def reclaim_expired(self) -> list[str]:
        """Expire leases past TTL and promote queued work within quotas."""
        now = self.clock.now_iso()
        expired_ids: list[str] = []
        async with self._lock:
            candidates = await self.store.list_capacity_leases(
                states=(LeaseState.ACTIVE.value, LeaseState.QUEUED.value)
            )
            touched_instances: set[str] = set()
            for lease in candidates:
                if lease.expires_at <= now:
                    await self.store.save_capacity_lease(
                        lease.model_copy(
                            update={
                                "state": LeaseState.EXPIRED,
                                "released_at": now,
                                "queue_position": None,
                            }
                        )
                    )
                    expired_ids.append(lease.lease_id)
                    touched_instances.add(lease.instance_id)
            for instance_id in sorted(touched_instances):
                await self._promote_queued(instance_id)
        return expired_ids

    async def summary(self, instance_id: str) -> dict[str, int]:
        """Return active/queued counts per class plus workspace totals."""
        leases = await self.store.list_capacity_leases()
        active = [lease for lease in leases if lease.state == LeaseState.ACTIVE]
        queued = [lease for lease in leases if lease.state == LeaseState.QUEUED]
        result: dict[str, int] = {
            "workspace_active": len(active),
            "workspace_ceiling": self.config.workspace_sandbox_cap
            - self.config.reserved_headroom,
            "workspace_sandbox_cap": self.config.workspace_sandbox_cap,
            "instance_active": sum(
                1 for lease in active if lease.instance_id == instance_id
            ),
            "instance_queued": sum(
                1 for lease in queued if lease.instance_id == instance_id
            ),
            "instance_ceiling": self.config.instance_max_sandboxes,
        }
        for cls in CapacityClass:
            result[f"active:{cls.value}"] = sum(
                1
                for lease in active
                if lease.instance_id == instance_id and lease.capacity_class == cls
            )
            result[f"queued:{cls.value}"] = sum(
                1
                for lease in queued
                if lease.instance_id == instance_id and lease.capacity_class == cls
            )
        return result

    async def _find_shard_lease(self, request: CapacityRequest) -> CapacityLease | None:
        candidates = await self.store.list_capacity_leases(request.instance_id)
        for lease in candidates:
            if (
                lease.run_id == request.run_id
                and lease.attempt == request.attempt
                and lease.shard_id == request.shard_id
            ):
                return lease
        return None

    async def _active_leases(self) -> list[CapacityLease]:
        return await self.store.list_capacity_leases(states=(LeaseState.ACTIVE.value,))

    def _has_capacity(
        self, request: CapacityRequest, active: list[CapacityLease]
    ) -> bool:
        workspace_ceiling = (
            self.config.workspace_sandbox_cap - self.config.reserved_headroom
        )
        if len(active) >= workspace_ceiling:
            return False
        instance_active = [
            lease for lease in active if lease.instance_id == request.instance_id
        ]
        if len(instance_active) >= self.config.instance_max_sandboxes:
            return False
        class_active = sum(
            1
            for lease in instance_active
            if lease.capacity_class == request.capacity_class
        )
        if class_active >= self.config.class_quotas[request.capacity_class]:
            return False
        source_active = sum(
            1 for lease in instance_active if lease.source_id == request.source_id
        )
        return source_active < self.config.source_quota(request.source_id)

    async def _activate(
        self, request: CapacityRequest, now: str, expires: str
    ) -> CapacityLease:
        sandbox_id: str | None = None
        warm_reused = False
        if (
            self.config.warm_pool_enabled
            and request.allow_warm
            and request.capacity_class != CapacityClass.HIGH_RISK
            and self.warm_pool is not None
        ):
            warm = await self.warm_pool.checkout(
                request.instance_id, request.capacity_class
            )
            if warm is not None:
                sandbox_id = warm.snapshot.network_identity.vm_id
                warm_reused = True
        if sandbox_id is None and self.provisioner is not None:
            sandbox_id, _ = await self.provisioner.provision_fresh(request)

        lease = CapacityLease(
            lease_id=new_ops_id(
                "capacity-lease",
                request.instance_id,
                request.run_id,
                str(request.attempt),
                request.shard_id,
            ),
            instance_id=request.instance_id,
            source_id=request.source_id,
            capacity_class=request.capacity_class,
            run_id=request.run_id,
            attempt=request.attempt,
            shard_id=request.shard_id,
            sandbox_id=sandbox_id,
            state=LeaseState.ACTIVE,
            warm_reused=warm_reused,
            acquired_at=now,
            expires_at=expires,
        )
        saved = await self.store.save_capacity_lease(lease)
        await self._emit_metric("qaas.ops.capacity_acquired", request, 1)
        return saved

    async def _promote_queued(self, instance_id: str) -> None:
        now = self.clock.now_iso()
        queued = [
            lease
            for lease in await self.store.list_capacity_leases(
                instance_id, states=(LeaseState.QUEUED.value,)
            )
            if lease.expires_at > now
        ]
        queued.sort(key=lambda lease: (lease.acquired_at, lease.queue_position or 0))
        position = 0
        for lease in queued:
            active = await self._active_leases()
            request = CapacityRequest(
                instance_id=lease.instance_id,
                source_id=lease.source_id,
                capacity_class=lease.capacity_class,
                run_id=lease.run_id,
                attempt=lease.attempt,
                shard_id=lease.shard_id,
            )
            if self._has_capacity(request, active):
                sandbox_id: str | None = None
                warm_reused = False
                if (
                    self.config.warm_pool_enabled
                    and lease.capacity_class != CapacityClass.HIGH_RISK
                    and self.warm_pool is not None
                ):
                    warm = await self.warm_pool.checkout(
                        lease.instance_id, lease.capacity_class
                    )
                    if warm is not None:
                        sandbox_id = warm.snapshot.network_identity.vm_id
                        warm_reused = True
                if sandbox_id is None and self.provisioner is not None:
                    sandbox_id, _ = await self.provisioner.provision_fresh(request)
                await self.store.save_capacity_lease(
                    lease.model_copy(
                        update={
                            "state": LeaseState.ACTIVE,
                            "sandbox_id": sandbox_id,
                            "warm_reused": warm_reused,
                            "queue_position": None,
                        }
                    )
                )
            else:
                position += 1
                if lease.queue_position != position:
                    await self.store.save_capacity_lease(
                        lease.model_copy(update={"queue_position": position})
                    )

    async def _emit_metric(
        self, name: str, request: CapacityRequest, value: int
    ) -> None:
        if self.telemetry is None:
            return
        from .correlation import CorrelationContext

        await self.telemetry.record_metric(
            name,
            value,
            CorrelationContext(
                instance_id=request.instance_id,
                run_id=request.run_id,
                attempt=request.attempt,
                shard_id=request.shard_id,
            ),
            {
                "qaas.capacity_class": request.capacity_class.value,
                "qaas.source_id": request.source_id,
            },
        )


__all__ = [
    "DEFAULT_INSTANCE_SANDBOX_CEILING",
    "DEFAULT_RESERVED_HEADROOM",
    "DEFAULT_WORKSPACE_SANDBOX_CAP",
    "CapacityManager",
    "CapacityPoolConfig",
    "CapacityRequest",
    "SandboxProvisioner",
    "WarmPoolManager",
    "baseline_network_identity",
]
