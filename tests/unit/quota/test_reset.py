from datetime import UTC, datetime, timedelta, timezone

import pytest

from qaas.quota.models import QuotaType
from qaas.quota.reset import (
    compute_reset_at,
    detect_quota_type,
    normalize_utc,
    parse_timestamp,
)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("You've reached your 5-hour usage limit", QuotaType.FIVE_HOUR),
        ("Your monthly quota has been exceeded", QuotaType.MONTHLY),
        ("monthly usage limit reached", QuotaType.MONTHLY),
        ("weekly quota exhausted", QuotaType.WEEKLY),
        ("something else entirely", QuotaType.UNKNOWN),
    ],
)
def test_detect_quota_type(text: str, expected: QuotaType) -> None:
    assert detect_quota_type(text) == expected


def test_provider_reset_at_is_used_exactly_with_bounded_jitter() -> None:
    detected = datetime(2026, 12, 16, 2, 25, 7, tzinfo=UTC)
    provider = datetime(2026, 12, 16, 5, 31, 35, tzinfo=UTC)
    reset = compute_reset_at(QuotaType.FIVE_HOUR, detected, provider_reset_at=provider)
    jitter = (reset - provider).total_seconds()
    assert 60.0 <= jitter <= 120.0
    assert (
        compute_reset_at(QuotaType.FIVE_HOUR, detected, provider_reset_at=provider)
        == reset
    )


def test_five_hour_fallback_anchors_on_detection_not_session_creation() -> None:
    created = datetime(2026, 11, 30, 21, 15, 44, tzinfo=UTC)
    detected = datetime(2026, 12, 15, 22, 52, 20, tzinfo=UTC)
    reset = compute_reset_at(QuotaType.FIVE_HOUR, detected, created)
    base = detected + timedelta(hours=5)
    assert base + timedelta(seconds=60) <= reset <= base + timedelta(seconds=120)


def test_monthly_fallback_uses_detection_month_not_creation_month() -> None:
    created = datetime(2026, 11, 30, 21, 15, 44, tzinfo=UTC)
    detected = datetime(2026, 12, 15, 22, 52, 20, tzinfo=UTC)
    reset = compute_reset_at(QuotaType.MONTHLY, detected, created)
    base = datetime(2027, 1, 1, tzinfo=UTC)
    assert (reset.year, reset.month, reset.day) == (2027, 1, 1)
    assert base + timedelta(seconds=60) <= reset <= base + timedelta(seconds=120)
    assert reset > detected


def test_monthly_fallback_december_rolls_over_year() -> None:
    detected = datetime(2026, 12, 31, 23, 0, 0, tzinfo=UTC)
    reset = compute_reset_at(QuotaType.MONTHLY, detected, None)
    assert (reset.year, reset.month, reset.day) == (2027, 1, 1)


def test_weekly_fallback_on_sunday_detection_schedules_next_week() -> None:
    sunday = datetime(2026, 12, 20, 14, 0, 0, tzinfo=UTC)
    reset = compute_reset_at(QuotaType.WEEKLY, sunday, sunday)
    assert reset.weekday() == 6
    assert reset.date() == datetime(2026, 12, 27, tzinfo=UTC).date()
    assert reset > sunday


def test_weekly_fallback_midweek_advances_to_sunday() -> None:
    detected = datetime(2026, 12, 15, 22, 52, 20, tzinfo=UTC)
    reset = compute_reset_at(QuotaType.WEEKLY, detected, None)
    assert reset.weekday() == 6
    assert reset.date() == datetime(2026, 12, 20, tzinfo=UTC).date()


def test_unknown_quota_gets_short_fallback() -> None:
    detected = datetime(2026, 12, 15, 22, 52, 20, tzinfo=UTC)
    reset = compute_reset_at(QuotaType.UNKNOWN, detected, None)
    assert reset >= detected + timedelta(minutes=5)


def test_jitter_varies_and_is_not_constant_60_seconds() -> None:
    detected = datetime(2026, 12, 15, 22, 52, 20, tzinfo=UTC)
    jitters = {
        (
            compute_reset_at(QuotaType.MONTHLY, detected + timedelta(seconds=s))
            - datetime(2027, 1, 1, tzinfo=UTC)
        ).total_seconds()
        for s in range(10)
    }
    assert len(jitters) > 1
    assert jitters != {60.0}
    assert all(60.0 <= j <= 120.0 for j in jitters)


def test_jitter_seed_keeps_preventive_schedule_stable_across_polls() -> None:
    provider = datetime(2026, 12, 16, 5, 31, 35, tzinfo=UTC)
    t1 = datetime(2026, 12, 16, 2, 50, 27, 123456, tzinfo=UTC)
    t2 = datetime(2026, 12, 16, 2, 51, 28, 654321, tzinfo=UTC)
    r1 = compute_reset_at(
        QuotaType.FIVE_HOUR, t1, provider_reset_at=provider, jitter_seed="s1:limit5h"
    )
    r2 = compute_reset_at(
        QuotaType.FIVE_HOUR, t2, provider_reset_at=provider, jitter_seed="s1:limit5h"
    )
    assert r1 == r2


def test_slightly_past_provider_reset_does_not_fall_back_five_hours() -> None:
    detected = datetime(2026, 12, 16, 5, 32, 0, tzinfo=UTC)
    provider = datetime(2026, 12, 16, 5, 31, 35, tzinfo=UTC)
    reset = compute_reset_at(QuotaType.FIVE_HOUR, detected, provider_reset_at=provider)
    assert reset < detected + timedelta(minutes=5)


def test_h3_stale_past_provider_reset_wakes_immediately_not_plus_5h() -> None:
    """H-3: when the provider resetAt is already >5min past, the window has
    rolled; resume immediately rather than delaying +5h."""
    detected = datetime(2026, 12, 17, 12, 0, 0, tzinfo=UTC)
    provider = detected - timedelta(minutes=6)
    reset = compute_reset_at(QuotaType.FIVE_HOUR, detected, provider_reset_at=provider)
    assert (
        detected + timedelta(seconds=60) <= reset <= detected + timedelta(seconds=120)
    )


def test_h3_implausible_far_future_provider_reset_is_ignored() -> None:
    """H-3: a clock-skewed resetAt a year out must not postpone resume a year."""
    detected = datetime(2026, 12, 17, 12, 0, 0, tzinfo=UTC)
    provider = detected + timedelta(days=365)
    reset = compute_reset_at(QuotaType.FIVE_HOUR, detected, provider_reset_at=provider)
    assert reset <= detected + timedelta(hours=5, minutes=3)


def test_naive_and_aware_datetimes_never_raise_type_error() -> None:
    naive_detected = datetime(2026, 12, 15, 22, 52, 20)
    aware_provider = datetime(2026, 12, 16, 5, 31, 35, tzinfo=UTC)
    reset = compute_reset_at(
        QuotaType.FIVE_HOUR, naive_detected, provider_reset_at=aware_provider
    )
    assert reset.tzinfo is not None
    assert reset > aware_provider

    plus_two = timezone(timedelta(hours=2))
    aware_detected = datetime(2026, 12, 16, 0, 52, 20, tzinfo=plus_two)
    naive_created = datetime(2026, 12, 15, 21, 15, 44)
    reset2 = compute_reset_at(QuotaType.FIVE_HOUR, aware_detected, naive_created)
    assert reset2.tzinfo is not None


def test_normalize_utc_assumes_utc_for_naive() -> None:
    naive = datetime(2026, 12, 16, 1, 2, 3)
    assert normalize_utc(naive) == datetime(2026, 12, 16, 1, 2, 3, tzinfo=UTC)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (1797369344904, datetime(2026, 12, 15, 21, 15, 44, 904000, tzinfo=UTC)),
        ("1797369344904", datetime(2026, 12, 15, 21, 15, 44, 904000, tzinfo=UTC)),
        ("2026-12-16T05:31:35Z", datetime(2026, 12, 16, 5, 31, 35, tzinfo=UTC)),
        ("2026-12-16T05:31:35", datetime(2026, 12, 16, 5, 31, 35, tzinfo=UTC)),
        ("not-a-time", None),
        ("", None),
        (None, None),
        (True, None),
    ],
)
def test_parse_timestamp_normalizes_safely(
    raw: object, expected: datetime | None
) -> None:
    assert parse_timestamp(raw) == expected
