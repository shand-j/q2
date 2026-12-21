"""Capped, prioritized review queue with reviewer-capacity enforcement."""

from __future__ import annotations

from datetime import datetime

from qaas.consultant.models import (
    QueueItem,
    QueueItemKind,
    QueuePriority,
    ReviewQueueState,
)
from qaas.evidence.specs import new_id, utc_now


class QueueCapacityError(Exception):
    """Raised when enqueueing would exceed queue capacity or reviewer load."""


_PRIORITY_RANK = {
    QueuePriority.CRITICAL: 0,
    QueuePriority.HIGH: 1,
    QueuePriority.NORMAL: 2,
    QueuePriority.LOW: 3,
}


def _active_reviewers(queue: ReviewQueueState) -> set[str]:
    """Return the set of reviewer IDs currently assigned to at least one item."""
    return {i.reviewer_id for i in queue.items if i.reviewer_id is not None}


def _active_reviewer_count(queue: ReviewQueueState) -> int:
    return len(_active_reviewers(queue))


def _update_reviewer_loads(queue: ReviewQueueState) -> None:
    """Recompute active reviewer count and per-reviewer load counters."""
    queue.active_reviewer_count = _active_reviewer_count(queue)
    loads: dict[str, int] = {}
    for item in queue.items:
        if item.reviewer_id:
            loads[item.reviewer_id] = loads.get(item.reviewer_id, 0) + 1
    queue.reviewer_loads = loads


def enqueue(
    queue: ReviewQueueState,
    item: QueueItem,
) -> QueueItem:
    """Add an item to the queue, rejecting only queue-size overflow."""
    if len(queue.items) >= queue.max_queue_size:
        msg = (
            f"review queue cap reached ({queue.max_queue_size}); "
            "resolve or deprioritise items before adding more"
        )
        raise QueueCapacityError(msg)
    if not item.item_id:
        item.item_id = new_id()
    queue.items.append(item)
    _reorder(queue)
    return item


def assign_next(queue: ReviewQueueState, reviewer_id: str) -> QueueItem | None:
    """Assign the highest-priority, oldest unassigned item to a reviewer.

    Capacity is enforced by the number of distinct reviewer identities, but a
    reviewer who is already active may receive additional items.
    """
    unassigned = [i for i in queue.items if i.reviewer_id is None]
    if not unassigned:
        return None
    active_reviewers = _active_reviewers(queue)
    if (
        reviewer_id not in active_reviewers
        and len(active_reviewers) >= queue.reviewer_capacity
    ):
        return None
    _reorder(queue)
    next_item = unassigned[0]
    next_item.reviewer_id = reviewer_id
    _update_reviewer_loads(queue)
    return next_item


def resolve(queue: ReviewQueueState, item_id: str) -> QueueItem | None:
    """Resolve an item and free reviewer capacity."""
    for item in queue.items:
        if item.item_id == item_id:
            queue.items.remove(item)
            _update_reviewer_loads(queue)
            return item
    return None


def _reorder(queue: ReviewQueueState) -> None:
    """Sort by priority rank then age (older first)."""

    def sort_key(item: QueueItem) -> tuple[int, float]:
        rank = _PRIORITY_RANK.get(item.priority, 2)
        try:
            ts = datetime.fromisoformat(item.created_at).timestamp()
        except Exception:  # pragma: no cover
            ts = 0.0
        return (rank, ts)

    queue.items.sort(key=sort_key)


def oldest_age_hours(queue: ReviewQueueState) -> float:
    """Return the age in hours of the oldest pending item, or 0.0."""
    unassigned = [i for i in queue.items if i.reviewer_id is None]
    if not unassigned:
        return 0.0
    try:
        oldest = min(datetime.fromisoformat(i.created_at) for i in unassigned)
        return (utc_now() - oldest).total_seconds() / 3600.0
    except Exception:  # pragma: no cover
        return 0.0


def activation_blocked(queue: ReviewQueueState, max_age_hours: float = 24.0) -> bool:
    """Return True when activation should be blocked due to queue load."""
    pending = [i for i in queue.items if i.reviewer_id is None]
    over_capacity = len(pending) > queue.reviewer_capacity
    too_old = oldest_age_hours(queue) > max_age_hours
    return over_capacity or too_old


def make_item(
    kind: QueueItemKind,
    title: str,
    priority: QueuePriority = QueuePriority.NORMAL,
    raw_evidence_refs: list[str] | None = None,
) -> QueueItem:
    """Factory for review queue items."""
    return QueueItem(
        kind=kind,
        title=title,
        priority=priority,
        raw_evidence_refs=raw_evidence_refs or [],
    )
