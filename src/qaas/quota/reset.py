"""Parse provider quota error text and compute reset timestamps."""

from __future__ import annotations

import hashlib
import re
from datetime import UTC, datetime, timedelta
from typing import Any, Final

from qaas.quota.models import QuotaType

_RESET_PATTERNS: Final[tuple[tuple[re.Pattern[str], QuotaType], ...]] = (
    (
        re.compile(
            r"(?:5[-\s]?hour\s+usage\s+limit|5[-\s]?hour\s+window)", re.IGNORECASE
        ),
        QuotaType.FIVE_HOUR,
    ),
    (
        re.compile(
            r"(?:monthly\s+(?:usage\s+)?quota|monthly\s+usage\s+limit)", re.IGNORECASE
        ),
        QuotaType.MONTHLY,
    ),
    (
        re.compile(
            r"(?:weekly\s+(?:usage\s+)?quota|weekly\s+usage\s+limit)", re.IGNORECASE
        ),
        QuotaType.WEEKLY,
    ),
)

_JITTER_SECONDS_MIN: Final[int] = 60
_JITTER_SECONDS_MAX: Final[int] = 120
_MAX_PROVIDER_RESET_OFFSET: Final[timedelta] = timedelta(days=32)


def detect_quota_type(text: str) -> QuotaType:
    """Return the quota window type indicated by provider error text."""
    for pattern, quota_type in _RESET_PATTERNS:
        if pattern.search(text):
            return quota_type
    return QuotaType.UNKNOWN


def _utc_now() -> datetime:
    """Return the current UTC datetime."""
    return datetime.now(UTC)


def normalize_utc(value: datetime) -> datetime:
    """Return an aware UTC datetime, assuming UTC for naive inputs."""
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def parse_timestamp(value: Any) -> datetime | None:
    """Parse epoch milliseconds/seconds or ISO-8601 into an aware UTC datetime.

    Naive ISO timestamps are interpreted as UTC. Invalid or missing values
    return ``None`` instead of raising ``TypeError`` or ``ValueError``.
    """
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, datetime):
        return normalize_utc(value)
    if isinstance(value, (int, float)):
        return _from_epoch(value)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        if re.fullmatch(r"-?\d+(?:\.\d+)?", text):
            return _from_epoch(float(text))
        iso = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
        try:
            return normalize_utc(datetime.fromisoformat(iso))
        except ValueError:
            return None
    return None


def _from_epoch(value: float) -> datetime | None:
    """Convert an epoch value (ms when large, seconds otherwise) to UTC."""
    try:
        seconds = value / 1000.0 if abs(value) >= 1e11 else float(value)
        return datetime.fromtimestamp(seconds, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None


def _add_jitter(
    dt: datetime, detected_at: datetime, jitter_seed: str | None = None
) -> datetime:
    """Add a deterministic 60-120s offset from untruncated reset + seed."""
    base = normalize_utc(dt)
    span = _JITTER_SECONDS_MAX - _JITTER_SECONDS_MIN + 1
    if jitter_seed is not None:
        seed = int.from_bytes(hashlib.sha256(jitter_seed.encode()).digest()[:8], "big")
    else:
        detected = normalize_utc(detected_at)
        seed = int(detected.timestamp() * 1_000_000) * 31
    mixed = int(base.timestamp() * 1000) ^ seed
    seconds = _JITTER_SECONDS_MIN + (mixed % span)
    return base + timedelta(seconds=seconds)


def compute_reset_at(
    quota_type: QuotaType,
    error_detected_at: datetime,
    session_created_at: datetime | None = None,
    provider_reset_at: datetime | None = None,
    jitter_seed: str | None = None,
) -> datetime:
    """Compute the safe resume time after the quota window resets.

    Provider ``resetAt`` is authoritative when present: a past ``resetAt``
    means the window has already rolled and wakes immediately, while an
    implausible far-future ``resetAt`` (beyond the window's maximum horizon)
    is ignored as clock skew. Fallback windows are anchored on
    ``error_detected_at`` in UTC rather than session creation time. A
    deterministic 60-120s jitter is added from the untruncated reset time and
    optional ``jitter_seed`` so jitter is bounded and stable across polls.

    Args:
        quota_type: The detected quota window type.
        error_detected_at: Datetime when the quota error was observed.
        session_created_at: Accepted for backward compatibility; not used as
            a reset anchor because sessions routinely outlive quota windows.
        provider_reset_at: Exact reset timestamp reported by the provider.
        jitter_seed: Optional stable seed (e.g. session + window) so periodic
            preventive checks do not churn the scheduled second.

    Returns:
        An aware UTC datetime shortly after the reset boundary.
    """
    del session_created_at
    detected = normalize_utc(error_detected_at)
    provider = normalize_utc(provider_reset_at) if provider_reset_at else None

    if provider is not None and provider > detected + _MAX_PROVIDER_RESET_OFFSET:
        provider = None

    if provider is not None:
        base = provider if provider > detected else detected
    elif quota_type == QuotaType.FIVE_HOUR:
        base = detected + timedelta(hours=5)
    elif quota_type == QuotaType.MONTHLY:
        if detected.month == 12:
            base = detected.replace(
                year=detected.year + 1, month=1, day=1, hour=0, minute=0, second=0
            )
        else:
            base = detected.replace(
                month=detected.month + 1, day=1, hour=0, minute=0, second=0
            )
    elif quota_type == QuotaType.WEEKLY:
        days_until_sunday = (6 - detected.weekday()) % 7
        if days_until_sunday == 0:
            days_until_sunday = 7
        base = (detected + timedelta(days=days_until_sunday)).replace(
            hour=0, minute=0, second=0, microsecond=0
        )
    else:
        base = detected + timedelta(hours=1)

    return _add_jitter(base, detected, jitter_seed)
