"""Atomic budget reservation and reconciliation for inference calls."""

from __future__ import annotations

import asyncio
from abc import ABC, abstractmethod
from dataclasses import dataclass

from qaas.inference.errors import BudgetExceededError
from qaas.inference.models import BudgetCeilings, BudgetScope

__all__ = ["BudgetSnapshot", "BudgetStore", "InMemoryBudgetStore"]


@dataclass
class BudgetSnapshot:
    """Current used and reserved amounts for one budget scope."""

    scope: BudgetScope
    scope_key: str
    max_tokens: int | None = None
    max_cost_usd: float | None = None
    max_time_seconds: float | None = None
    used_tokens: int = 0
    used_cost_usd: float = 0.0
    used_time_seconds: float = 0.0
    reserved_tokens: int = 0
    reserved_cost_usd: float = 0.0
    reserved_time_seconds: float = 0.0

    @property
    def available_tokens(self) -> int | None:
        """Tokens remaining after used and reserved amounts."""
        if self.max_tokens is None:
            return None
        return max(0, self.max_tokens - self.used_tokens - self.reserved_tokens)

    @property
    def available_cost_usd(self) -> float | None:
        """Cost remaining after used and reserved amounts."""
        if self.max_cost_usd is None:
            return None
        return max(0.0, self.max_cost_usd - self.used_cost_usd - self.reserved_cost_usd)

    @property
    def available_time_seconds(self) -> float | None:
        """Time remaining after used and reserved amounts."""
        if self.max_time_seconds is None:
            return None
        return max(
            0.0,
            self.max_time_seconds - self.used_time_seconds - self.reserved_time_seconds,
        )

    def copy(self) -> BudgetSnapshot:
        """Return a shallow copy of the snapshot."""
        return BudgetSnapshot(
            scope=self.scope,
            scope_key=self.scope_key,
            max_tokens=self.max_tokens,
            max_cost_usd=self.max_cost_usd,
            max_time_seconds=self.max_time_seconds,
            used_tokens=self.used_tokens,
            used_cost_usd=self.used_cost_usd,
            used_time_seconds=self.used_time_seconds,
            reserved_tokens=self.reserved_tokens,
            reserved_cost_usd=self.reserved_cost_usd,
            reserved_time_seconds=self.reserved_time_seconds,
        )


class BudgetStore(ABC):
    """Abstract budget store; implementations must be atomic per instance."""

    @abstractmethod
    async def reserve(
        self,
        scope: BudgetScope,
        scope_key: str,
        *,
        tokens: int,
        cost_usd: float,
        time_seconds: float,
        ceilings: BudgetCeilings | None,
    ) -> BudgetSnapshot:
        """Reserve estimated usage; raise BudgetExceededError if any ceiling blocks."""

    @abstractmethod
    async def reserve_multi(
        self,
        reservations: list[
            tuple[BudgetScope, str, BudgetCeilings | None, int, float, float]
        ],
    ) -> list[BudgetSnapshot]:
        """Reserve all scopes atomically; roll back earlier scopes on any denial.

        Rollback is one-level: only reservations made by this call are undone.
        Reservations committed by other calls, tasks, or scopes are not touched.
        """

    @abstractmethod
    async def reconcile(
        self,
        scope: BudgetScope,
        scope_key: str,
        *,
        reserved_tokens: int,
        reserved_cost_usd: float,
        reserved_time_seconds: float,
        actual_tokens: int,
        actual_cost_usd: float,
        actual_time_seconds: float,
        ceilings: BudgetCeilings | None,
    ) -> BudgetSnapshot:
        """Release reservation and commit actual usage; fail-closed on overruns."""

    @abstractmethod
    async def snapshot(self, scope: BudgetScope, scope_key: str) -> BudgetSnapshot:
        """Return the current budget snapshot for a scope."""

    @abstractmethod
    async def release(
        self,
        scope: BudgetScope,
        scope_key: str,
        *,
        reserved_tokens: int,
        reserved_cost_usd: float,
        reserved_time_seconds: float,
    ) -> BudgetSnapshot:
        """Release a reservation without committing usage (rollback helper)."""


@dataclass
class _Bucket:
    """Internal mutable budget bucket."""

    snapshot: BudgetSnapshot


class InMemoryBudgetStore(BudgetStore):
    """Atomic in-memory budget store for unit tests and single-process adapters."""

    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._buckets: dict[tuple[BudgetScope, str], _Bucket] = {}

    def _bucket(
        self, scope: BudgetScope, scope_key: str, ceilings: BudgetCeilings | None
    ) -> _Bucket:
        key = (scope, scope_key)
        if key not in self._buckets:
            self._buckets[key] = _Bucket(
                BudgetSnapshot(
                    scope=scope,
                    scope_key=scope_key,
                    max_tokens=ceilings.max_tokens if ceilings else None,
                    max_cost_usd=ceilings.max_cost_usd if ceilings else None,
                    max_time_seconds=ceilings.max_time_seconds if ceilings else None,
                )
            )
        bucket = self._buckets[key]
        if ceilings:
            bucket.snapshot.max_tokens = ceilings.max_tokens
            bucket.snapshot.max_cost_usd = ceilings.max_cost_usd
            bucket.snapshot.max_time_seconds = ceilings.max_time_seconds
        return bucket

    async def reserve(
        self,
        scope: BudgetScope,
        scope_key: str,
        *,
        tokens: int,
        cost_usd: float,
        time_seconds: float,
        ceilings: BudgetCeilings | None,
    ) -> BudgetSnapshot:
        """Reserve estimated usage atomically."""
        async with self._lock:
            return self._reserve_unsafe(
                scope, scope_key, tokens, cost_usd, time_seconds, ceilings
            )

    def _reserve_unsafe(
        self,
        scope: BudgetScope,
        scope_key: str,
        tokens: int,
        cost_usd: float,
        time_seconds: float,
        ceilings: BudgetCeilings | None,
    ) -> BudgetSnapshot:
        bucket = self._bucket(scope, scope_key, ceilings)
        snap = bucket.snapshot
        if snap.available_tokens is not None and tokens > snap.available_tokens:
            raise BudgetExceededError(
                f"{scope.value}:{scope_key} token budget exhausted "
                f"(need {tokens}, available {snap.available_tokens})"
            )
        if snap.available_cost_usd is not None and cost_usd > snap.available_cost_usd:
            raise BudgetExceededError(
                f"{scope.value}:{scope_key} cost budget exhausted "
                f"(need {cost_usd:.6f}, available {snap.available_cost_usd:.6f})"
            )
        if (
            snap.available_time_seconds is not None
            and time_seconds > snap.available_time_seconds
        ):
            available = snap.available_time_seconds
            raise BudgetExceededError(
                f"{scope.value}:{scope_key} time budget exhausted "
                f"(need {time_seconds:.3f}, available {available:.3f})"
            )
        snap.reserved_tokens += tokens
        snap.reserved_cost_usd += cost_usd
        snap.reserved_time_seconds += time_seconds
        return snap.copy()

    async def reserve_multi(
        self,
        reservations: list[
            tuple[BudgetScope, str, BudgetCeilings | None, int, float, float]
        ],
    ) -> list[BudgetSnapshot]:
        """Reserve all scopes atomically; roll back earlier scopes on any denial.

        Rollback is one-level: only reservations made by this call are undone.
        Reservations committed by other calls, tasks, or scopes are not touched.
        """
        snapshots: list[BudgetSnapshot] = []
        async with self._lock:
            for index, (
                scope,
                scope_key,
                ceilings,
                tokens,
                cost_usd,
                time_seconds,
            ) in enumerate(reservations):
                try:
                    snap = self._reserve_unsafe(
                        scope, scope_key, tokens, cost_usd, time_seconds, ceilings
                    )
                    snapshots.append(snap)
                except BudgetExceededError as exc:
                    # Roll back all previously reserved scopes in this call.
                    for prev in reservations[:index]:
                        prev_scope, prev_key, _, prev_tokens, prev_cost, prev_time = (
                            prev
                        )
                        bucket = self._buckets.get((prev_scope, prev_key))
                        if bucket is not None:
                            bucket.snapshot.reserved_tokens = max(
                                0, bucket.snapshot.reserved_tokens - prev_tokens
                            )
                            bucket.snapshot.reserved_cost_usd = max(
                                0.0,
                                bucket.snapshot.reserved_cost_usd - prev_cost,
                            )
                            bucket.snapshot.reserved_time_seconds = max(
                                0.0,
                                bucket.snapshot.reserved_time_seconds - prev_time,
                            )
                    raise exc
        return snapshots

    async def reconcile(
        self,
        scope: BudgetScope,
        scope_key: str,
        *,
        reserved_tokens: int,
        reserved_cost_usd: float,
        reserved_time_seconds: float,
        actual_tokens: int,
        actual_cost_usd: float,
        actual_time_seconds: float,
        ceilings: BudgetCeilings | None,
    ) -> BudgetSnapshot:
        """Release reservation and commit actual usage atomically."""
        async with self._lock:
            bucket = self._bucket(scope, scope_key, ceilings)
            snap = bucket.snapshot
            snap.reserved_tokens = max(0, snap.reserved_tokens - reserved_tokens)
            snap.reserved_cost_usd = max(
                0.0, snap.reserved_cost_usd - reserved_cost_usd
            )
            snap.reserved_time_seconds = max(
                0.0, snap.reserved_time_seconds - reserved_time_seconds
            )
            additional_tokens = max(0, actual_tokens - reserved_tokens)
            additional_cost = max(0.0, actual_cost_usd - reserved_cost_usd)
            additional_time = max(0.0, actual_time_seconds - reserved_time_seconds)
            if (
                snap.available_tokens is not None
                and additional_tokens > snap.available_tokens
            ):
                raise BudgetExceededError(
                    f"{scope.value}:{scope_key} actual tokens exceed budget "
                    f"(additional {additional_tokens}, "
                    f"available {snap.available_tokens})"
                )
            if (
                snap.available_cost_usd is not None
                and additional_cost > snap.available_cost_usd
            ):
                raise BudgetExceededError(
                    f"{scope.value}:{scope_key} actual cost exceeds budget "
                    f"(additional {additional_cost:.6f}, "
                    f"available {snap.available_cost_usd:.6f})"
                )
            if (
                snap.available_time_seconds is not None
                and additional_time > snap.available_time_seconds
            ):
                available = snap.available_time_seconds
                raise BudgetExceededError(
                    f"{scope.value}:{scope_key} actual time exceeds budget "
                    f"(additional {additional_time:.3f}, available {available:.3f})"
                )
            snap.used_tokens += actual_tokens
            snap.used_cost_usd += actual_cost_usd
            snap.used_time_seconds += actual_time_seconds
            return snap.copy()

    async def release(
        self,
        scope: BudgetScope,
        scope_key: str,
        *,
        reserved_tokens: int,
        reserved_cost_usd: float,
        reserved_time_seconds: float,
    ) -> BudgetSnapshot:
        """Release a reservation without committing usage."""
        async with self._lock:
            bucket = self._bucket(scope, scope_key, None)
            snap = bucket.snapshot
            snap.reserved_tokens = max(0, snap.reserved_tokens - reserved_tokens)
            snap.reserved_cost_usd = max(
                0.0, snap.reserved_cost_usd - reserved_cost_usd
            )
            snap.reserved_time_seconds = max(
                0.0, snap.reserved_time_seconds - reserved_time_seconds
            )
            return snap.copy()

    async def snapshot(self, scope: BudgetScope, scope_key: str) -> BudgetSnapshot:
        """Return the current budget snapshot for a scope."""
        async with self._lock:
            bucket = self._bucket(scope, scope_key, None)
            return bucket.snapshot.copy()
