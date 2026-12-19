"""Durable per-source token-bucket/sliding-window limits and storm grouping."""

from __future__ import annotations

from sqlalchemy.ext.asyncio import AsyncSession

from qaas.contracts.canonical import canonical_sha256
from qaas.contracts.common import ContractModel
from qaas.contracts.models import EventSubject
from qaas.events.config import RateLimitPolicy, StormPolicy
from qaas.events.models import EventRateBucketRow


class RateLimitDecision(ContractModel):
    """Outcome of consuming one unit from a rate-limit bucket."""

    allowed: bool
    retry_after_seconds: float = 0.0
    bucket_key: str = ""


async def consume_rate_limit(
    session: AsyncSession,
    *,
    instance_id: str,
    connection_id: str,
    policy: RateLimitPolicy,
    now_epoch: float,
) -> RateLimitDecision:
    """Atomically consume one token in the source and instance buckets.

    Runs inside the caller's transaction with row locking on PostgreSQL so
    concurrent workers cannot exceed source or instance ceilings.
    """
    buckets = (
        (
            f"source:{connection_id}",
            float(policy.burst_capacity),
            policy.refill_per_second,
            policy.max_events_per_window,
        ),
        (
            "instance",
            float(policy.burst_capacity * 4),
            policy.refill_per_second * 4.0,
            policy.instance_max_events_per_window,
        ),
    )
    for bucket_key, capacity, refill, max_window in buckets:
        decision = await _consume_one(
            session,
            instance_id=instance_id,
            bucket_key=bucket_key,
            capacity=capacity,
            refill=refill,
            window_seconds=float(policy.window_seconds),
            max_window=max_window,
            now_epoch=now_epoch,
        )
        if not decision.allowed:
            return decision
    return RateLimitDecision(allowed=True, bucket_key=f"source:{connection_id}")


async def _consume_one(
    session: AsyncSession,
    *,
    instance_id: str,
    bucket_key: str,
    capacity: float,
    refill: float,
    window_seconds: float,
    max_window: int,
    now_epoch: float,
) -> RateLimitDecision:
    row = await session.get(
        EventRateBucketRow, (instance_id, bucket_key), with_for_update=True
    )
    if row is None:
        session.add(
            EventRateBucketRow(
                instance_id=instance_id,
                bucket_key=bucket_key,
                tokens=max(0.0, capacity - 1.0),
                updated_epoch=now_epoch,
                window_started_epoch=now_epoch,
                window_count=1,
            )
        )
        return RateLimitDecision(allowed=True, bucket_key=bucket_key)

    elapsed = max(0.0, now_epoch - row.updated_epoch)
    tokens = min(capacity, row.tokens + elapsed * refill)
    window_start = row.window_started_epoch
    window_count = row.window_count
    if now_epoch - window_start >= window_seconds:
        window_start = now_epoch
        window_count = 0

    token_blocked = tokens < 1.0
    window_blocked = window_count >= max_window
    row.tokens = tokens
    row.updated_epoch = now_epoch
    row.window_started_epoch = window_start
    row.window_count = window_count
    if token_blocked or window_blocked:
        retry_after = 0.1
        if token_blocked and refill > 0:
            retry_after = max(retry_after, (1.0 - tokens) / refill)
        if window_blocked:
            retry_after = max(retry_after, window_start + window_seconds - now_epoch)
        return RateLimitDecision(
            allowed=False,
            retry_after_seconds=max(0.1, retry_after),
            bucket_key=bucket_key,
        )

    row.tokens = tokens - 1.0
    row.window_count = window_count + 1
    return RateLimitDecision(allowed=True, bucket_key=bucket_key)


def compute_storm_group_key(
    *,
    instance_id: str,
    connection_id: str,
    event_type: str,
    repository_or_project: str,
    subject: EventSubject,
    failure_signature: str | None,
    policy: StormPolicy,
) -> str | None:
    """Derive the deterministic storm-group key for an event, if grouping applies."""
    if not policy.enabled:
        return None
    dimension: str | None = None
    for candidate in policy.group_by:
        if candidate == "incident" and subject.incident:
            dimension = f"incident:{subject.incident}"
        elif candidate == "deployment" and subject.deployment:
            dimension = f"deployment:{subject.deployment}"
        elif candidate == "pull_request" and subject.pull_request is not None:
            dimension = f"pull_request:{event_type}:{subject.pull_request}"
        elif candidate == "revision" and subject.revision:
            dimension = f"revision:{event_type}:{subject.revision.lower()}"
        elif candidate == "failure_signature" and failure_signature:
            dimension = f"failure:{failure_signature}"
        elif candidate == "repository":
            dimension = f"repository:{event_type}:{repository_or_project}"
        if dimension is not None:
            break
    if dimension is None:
        return None
    return canonical_sha256(
        {
            "instance_id": instance_id,
            "connection_id": connection_id,
            "dimension": dimension,
        }
    )


__all__ = [
    "RateLimitDecision",
    "compute_storm_group_key",
    "consume_rate_limit",
]
