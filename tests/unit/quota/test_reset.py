from datetime import UTC, datetime, timedelta

import pytest

from qaas.quota.models import QuotaType
from qaas.quota.reset import compute_reset_at, detect_quota_type


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("You've reached your 5-hour usage limit", QuotaType.FIVE_HOUR),
        ("Your monthly quota has been exceeded", QuotaType.MONTHLY),
        ("weekly quota exhausted", QuotaType.WEEKLY),
        ("something else entirely", QuotaType.UNKNOWN),
    ],
)
def test_detect_quota_type(text: str, expected: QuotaType) -> None:
    assert detect_quota_type(text) == expected


def test_five_hour_reset_uses_session_creation() -> None:
    created = datetime(2026, 12, 15, 21, 15, 44, tzinfo=UTC)
    detected = datetime(2026, 12, 15, 22, 52, 20, tzinfo=UTC)
    reset = compute_reset_at(QuotaType.FIVE_HOUR, detected, created)
    assert reset >= created + timedelta(hours=5)
    assert reset > detected


def test_five_hour_reset_falls_back_to_detection_time() -> None:
    detected = datetime(2026, 12, 15, 22, 52, 20, tzinfo=UTC)
    reset = compute_reset_at(QuotaType.FIVE_HOUR, detected, None)
    assert reset >= detected + timedelta(hours=5)


def test_monthly_reset_advances_to_first_of_next_month() -> None:
    created = datetime(2026, 12, 15, 21, 15, 44, tzinfo=UTC)
    detected = datetime(2026, 12, 15, 22, 52, 20, tzinfo=UTC)
    reset = compute_reset_at(QuotaType.MONTHLY, detected, created)
    assert reset.year == 2027
    assert reset.month == 1
    assert reset.day == 1
    assert reset > detected


def test_weekly_reset_advances_to_sunday() -> None:
    created = datetime(2026, 12, 15, 21, 15, 44, tzinfo=UTC)  # Tuesday
    detected = datetime(2026, 12, 15, 22, 52, 20, tzinfo=UTC)
    reset = compute_reset_at(QuotaType.WEEKLY, detected, created)
    assert reset.weekday() == 6  # Sunday
    assert reset > detected


def test_unknown_quota_gets_short_fallback() -> None:
    detected = datetime(2026, 12, 15, 22, 52, 20, tzinfo=UTC)
    reset = compute_reset_at(QuotaType.UNKNOWN, detected, None)
    assert reset >= detected + timedelta(minutes=5)


def test_jitter_is_bounded() -> None:
    created = datetime(2026, 12, 15, 21, 15, 44, tzinfo=UTC)
    detected = datetime(2026, 12, 15, 22, 52, 20, tzinfo=UTC)
    reset = compute_reset_at(QuotaType.FIVE_HOUR, detected, created)
    base = created + timedelta(hours=5)
    assert base + timedelta(seconds=60) <= reset <= base + timedelta(seconds=120)
