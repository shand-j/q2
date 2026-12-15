"""Parse provider quota error text and compute reset timestamps."""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from typing import Final

from qaas.quota.models import QuotaType

_RESET_PATTERNS: Final[tuple[tuple[re.Pattern[str], QuotaType], ...]] = (
    (re.compile(r"5[-\s]?hour\s+usage\s+limit", re.IGNORECASE), QuotaType.FIVE_HOUR),
    (re.compile(r"monthly\s+(?:usage\s+)?quota", re.IGNORECASE), QuotaType.MONTHLY),
    (re.compile(r"weekly\s+(?:usage\s+)?quota", re.IGNORECASE), QuotaType.WEEKLY),
)

_JITTER_SECONDS_MIN: Final[int] = 60
_JITTER_SECONDS_MAX: Final[int] = 120


def detect_quota_type(text: str) -> QuotaType:
    """Return the quota window type indicated by provider error text."""
    for pattern, quota_type in _RESET_PATTERNS:
        if pattern.search(text):
            return quota_type
    return QuotaType.UNKNOWN


def _utc_now() -> datetime:
    """Return the current UTC datetime."""
    return datetime.now(UTC)


def _add_jitter(dt: datetime) -> datetime:
    """Add a deterministic small safety offset based on the input timestamp."""
    seconds = _JITTER_SECONDS_MIN + (
        dt.second % (_JITTER_SECONDS_MAX - _JITTER_SECONDS_MIN + 1)
    )
    return dt + timedelta(seconds=seconds)


def compute_reset_at(
    quota_type: QuotaType,
    error_detected_at: datetime,
    session_created_at: datetime | None,
) -> datetime:
    """Compute the earliest safe resume time after the quota window resets.

    Args:
        quota_type: The detected quota window type.
        error_detected_at: UTC datetime when the quota error was observed.
        session_created_at: UTC datetime when the session began. Used as a
            conservative estimate of the rolling window start for the five-hour
            quota.

    Returns:
        A UTC datetime at or shortly after the estimated reset, including a
        small jitter to avoid racing the provider window boundary.
    """
    if quota_type == QuotaType.FIVE_HOUR:
        window_start = session_created_at or error_detected_at
        reset = window_start + timedelta(hours=5)
    elif quota_type == QuotaType.MONTHLY:
        if session_created_at is not None and session_created_at.month == 12:
            reset = session_created_at.replace(
                year=session_created_at.year + 1, month=1, day=1
            )
        elif session_created_at is not None:
            reset = session_created_at.replace(
                month=session_created_at.month + 1, day=1
            )
        else:
            now = _utc_now()
            if now.month == 12:
                reset = now.replace(year=now.year + 1, month=1, day=1)
            else:
                reset = now.replace(month=now.month + 1, day=1)
        reset = reset.replace(hour=0, minute=0, second=0, microsecond=0)
    elif quota_type == QuotaType.WEEKLY:
        week_start = session_created_at or _utc_now()
        days_until_sunday = (6 - week_start.weekday()) % 7
        reset = week_start + timedelta(days=days_until_sunday)
        reset = reset.replace(hour=0, minute=0, second=0, microsecond=0)
    else:
        reset = error_detected_at + timedelta(hours=1)

    if reset <= error_detected_at:
        reset = error_detected_at + timedelta(minutes=5)

    return _add_jitter(reset)
