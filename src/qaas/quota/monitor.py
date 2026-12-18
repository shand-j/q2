"""Detect quota-paused sessions from authoritative Kimi wire logs and usage."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final

from qaas.quota.models import (
    QuotaState,
    QuotaType,
    QuotaWindowUsage,
    SessionState,
)
from qaas.quota.reset import compute_reset_at, detect_quota_type, parse_timestamp

APPROACHING_LIMIT_THRESHOLD: Final[float] = 0.80
_MAX_PROVIDER_HORIZON: Final[dict[QuotaType, timedelta]] = {
    QuotaType.FIVE_HOUR: timedelta(hours=6),
    QuotaType.WEEKLY: timedelta(days=8),
    QuotaType.MONTHLY: timedelta(days=32),
    QuotaType.UNKNOWN: timedelta(hours=2),
}

_QUOTA_ERROR_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:Goal \[paused\]|Paused after provider API error)[^\n]{0,320}?"
    r"(?:5[-\s]?hour(?:\s+usage\s+limit)?|"
    r"monthly(?:\s+(?:usage\s+)?(?:quota|limit))?|"
    r"weekly(?:\s+(?:usage\s+)?(?:quota|limit))?)",
    re.IGNORECASE,
)
_QUOTA_SIGNAL_RE: Final[re.Pattern[str]] = re.compile(
    r"(usage\s+limit|quota\s+(?:exceeded|exhausted|reached)|"
    r"5[-\s]?hour\s+usage|monthly\s+quota|weekly\s+quota|"
    r"APIProviderQuotaExhaustedError)",
    re.IGNORECASE,
)
_AUTHORITATIVE_EVENTS: Final[frozenset[str]] = frozenset(
    {
        "goal.create",
        "goal.update",
        "goal.clear",
        "turn.started",
        "turn.prompt",
        "turn.ended",
        "profile.bind",
    }
)


@dataclass
class GoalSnapshot:
    """Latest goal lifecycle state reconstructed from a session's wire log."""

    status: str = "none"
    goal_id: str | None = None
    objective: str | None = None
    reason: str | None = None
    updated_at: datetime | None = None
    created_at: datetime | None = None
    last_turn_started_at: datetime | None = None
    last_turn_ended_at: datetime | None = None
    last_turn_reason: str | None = None
    last_quota_error_at: datetime | None = None
    last_quota_error_message: str | None = None
    last_quota_type: QuotaType = QuotaType.UNKNOWN
    model: str | None = None

    @property
    def is_quota_paused(self) -> bool:
        """Return True if the latest goal state is a quota pause/block."""
        if self.status not in ("paused", "blocked"):
            return False
        if self.reason and _QUOTA_SIGNAL_RE.search(self.reason):
            return True
        return (
            self.last_quota_error_at is not None
            and self.updated_at is not None
            and self.last_quota_error_at <= self.updated_at
        )


def _record_timestamp(record: dict[str, Any]) -> datetime | None:
    """Extract a normalized UTC timestamp from a wire record."""
    return parse_timestamp(record.get("time") or record.get("created_at"))


def inspect_wire_jsonl(path: Path) -> GoalSnapshot:
    """Reconstruct the latest goal state from ``wire.jsonl`` in file order.

    Only authoritative lifecycle records (``goal.create``, ``goal.update``,
    ``goal.clear``, ``turn.started``/``turn.prompt``, ``turn.ended``, and
    ``profile.bind``) mutate goal state. Tool outputs and assistant prose are
    never treated as goal transitions.
    """
    snapshot = GoalSnapshot()
    try:
        handle = path.open("r", encoding="utf-8", errors="replace")
    except OSError:
        return snapshot

    with handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                raw: Any = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(raw, dict):
                continue
            event = raw.get("event")
            if (
                raw.get("type") == "context.append_loop_event"
                and isinstance(event, dict)
                and event.get("type") in _AUTHORITATIVE_EVENTS
            ):
                record = {**event, "time": event.get("time") or raw.get("time")}
            else:
                record = raw
            _apply_wire_record(snapshot, record)
    return snapshot


def _apply_wire_record(snapshot: GoalSnapshot, record: dict[str, Any]) -> None:
    """Apply one decoded wire record to the running goal snapshot."""
    rec_type = record.get("type")
    if rec_type not in _AUTHORITATIVE_EVENTS:
        return
    ts = _record_timestamp(record)
    if ts is not None and (snapshot.updated_at is None or ts >= snapshot.updated_at):
        snapshot.updated_at = ts

    if rec_type == "profile.bind":
        model = record.get("modelAlias") or record.get("model")
        if isinstance(model, str):
            snapshot.model = model
        return

    if rec_type == "goal.create":
        snapshot.status = "active"
        snapshot.goal_id = _optional_str(record.get("goalId"))
        snapshot.objective = _optional_str(record.get("objective"))
        snapshot.reason = None
        snapshot.created_at = ts or snapshot.created_at
        snapshot.last_quota_error_at = None
        snapshot.last_quota_error_message = None
        snapshot.last_quota_type = QuotaType.UNKNOWN
        return

    if rec_type == "goal.clear":
        snapshot.status = "cleared"
        snapshot.reason = None
        return

    if rec_type == "goal.update":
        status = record.get("status")
        if isinstance(status, str) and status:
            if status == "resumed":
                status = "active"
            snapshot.status = status
            reason = record.get("reason")
            snapshot.reason = reason if isinstance(reason, str) else None
            if status == "active":
                # Active/resumed transitions supersede any earlier quota error.
                snapshot.last_quota_error_at = None
                snapshot.last_quota_error_message = None
                snapshot.last_quota_type = QuotaType.UNKNOWN
        else:
            if snapshot.status == "none":
                snapshot.status = "active"
            # Status-less progress updates (tokensUsed/turnsUsed) also advance
            # the goal; paused/blocked transitions must retain last_quota_error_*
            # so generic or omitted pause reasons stay classified as quota pauses.
            snapshot.last_quota_error_at = None
            snapshot.last_quota_error_message = None
            snapshot.last_quota_type = QuotaType.UNKNOWN
        return

    if rec_type in ("turn.started", "turn.prompt"):
        if ts is not None:
            snapshot.last_turn_started_at = ts
        if snapshot.status in ("paused", "blocked"):
            snapshot.status = "active"
            snapshot.reason = None
        # New turn activity supersedes any quota error recorded for an
        # earlier turn; a fresh quota error re-sets these fields at the next
        # quota turn.ended.
        snapshot.last_quota_error_at = None
        snapshot.last_quota_error_message = None
        snapshot.last_quota_type = QuotaType.UNKNOWN
        return

    if rec_type == "turn.ended":
        if ts is not None:
            snapshot.last_turn_ended_at = ts
        reason = record.get("reason")
        snapshot.last_turn_reason = reason if isinstance(reason, str) else None
        error = record.get("error")
        if isinstance(error, dict):
            name = error.get("name")
            message = error.get("message")
            combined = f"{name or ''} {message or ''}"
            qtype = detect_quota_type(combined)
            if name == "APIProviderQuotaExhaustedError" or qtype != QuotaType.UNKNOWN:
                snapshot.last_quota_error_at = ts or snapshot.updated_at
                snapshot.last_quota_error_message = (
                    message if isinstance(message, str) else combined.strip()
                )
                snapshot.last_quota_type = qtype


def _optional_str(value: Any) -> str | None:
    """Return a string value or ``None``."""
    return value if isinstance(value, str) else None


def find_session_log_paths(session_dir: Path) -> list[Path]:
    """Return candidate log files for a session, newest first."""
    candidates: list[Path] = []
    wire = session_dir / "agents" / "main" / "wire.jsonl"
    if wire.exists():
        candidates.append(wire)
    tasks_dir = session_dir / "agents" / "main" / "tasks"
    if tasks_dir.exists():
        for task_dir in tasks_dir.iterdir():
            log = task_dir / "output.log"
            if log.is_file():
                candidates.append(log)
    candidates.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    return candidates


def _scan_text_for_quota_error(text: str) -> tuple[str, QuotaType] | None:
    """Return the latest quota error sentence and its type found in text."""
    result: tuple[str, QuotaType] | None = None
    for match in _QUOTA_ERROR_RE.finditer(text):
        start = max(0, match.start() - 120)
        end = min(len(text), match.end() + 240)
        snippet = text[start:end]
        quota_type = detect_quota_type(match.group(0))
        if quota_type == QuotaType.UNKNOWN:
            quota_type = detect_quota_type(snippet)
        result = (snippet, quota_type)
    return result


def _scan_plain_log(path: Path) -> tuple[str, str, QuotaType] | None:
    """Scan a legacy plain text log file for the latest quota error."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    found = _scan_text_for_quota_error(text)
    if found is None:
        return None
    message, quota_type = found
    return "", message, quota_type


def select_window(
    windows: list[QuotaWindowUsage],
    quota_type: QuotaType,
) -> QuotaWindowUsage | None:
    """Select the provider window matching ``quota_type`` with highest usage."""
    matches = [w for w in windows if w.quota_type == quota_type]
    if not matches:
        return None
    return max(matches, key=lambda w: w.used_ratio)


def approaching_windows(
    windows: list[QuotaWindowUsage],
    threshold: float = APPROACHING_LIMIT_THRESHOLD,
) -> list[QuotaWindowUsage]:
    """Return distinct quota windows at or above the usage threshold."""
    by_type: dict[QuotaType, QuotaWindowUsage] = {}
    for window in windows:
        if not window.is_approaching(threshold):
            continue
        current = by_type.get(window.quota_type)
        if current is None or window.used_ratio > current.used_ratio:
            by_type[window.quota_type] = window
    return list(by_type.values())


def _plausible_reset(
    candidate: datetime | None, now: datetime, quota_type: QuotaType
) -> bool:
    """Return True when a provider reset timestamp is not absurdly far ahead."""
    if candidate is None:
        return False
    horizon = _MAX_PROVIDER_HORIZON.get(quota_type, timedelta(days=32))
    return candidate <= now + horizon


def _resolve_reset(
    quota_type: QuotaType,
    detected_dt: datetime,
    windows: list[QuotaWindowUsage],
    now: datetime | None = None,
) -> tuple[datetime, float | None]:
    """Compute reset time and usage percent from matching provider windows."""
    current = now or datetime.now(UTC)
    matched = select_window(windows, quota_type)
    provider_reset = (
        parse_timestamp(matched.reset_at)
        if matched is not None and matched.reset_at
        else None
    )
    if not _plausible_reset(provider_reset, current, quota_type):
        provider_reset = None
    exhausted = [w for w in windows if w.used_ratio >= 1.0 and w.reset_at]
    for window in exhausted:
        candidate = parse_timestamp(window.reset_at)
        if not _plausible_reset(candidate, current, window.quota_type):
            continue
        if candidate is not None and (
            provider_reset is None or candidate > provider_reset
        ):
            provider_reset = candidate
    reset_at = compute_reset_at(
        quota_type,
        detected_dt,
        provider_reset_at=provider_reset,
    )
    usage_percent = matched.usage_percent if matched is not None else None
    return reset_at, usage_percent


def detect_quota_pause(
    session: SessionState,
    session_base_dir: Path,
    usage: list[QuotaWindowUsage] | None = None,
    now: datetime | None = None,
    threshold: float = APPROACHING_LIMIT_THRESHOLD,
) -> QuotaState | None:
    """Detect whether a session needs a quota-reset resume.

    Authoritative ``wire.jsonl`` state takes precedence: completed, cleared,
    or goal-less sessions never produce a resume. Paused/blocked goals resume
    at the provider's exact ``resetAt`` when available. Active goals that are
    not currently executing (no live lock holder) schedule a preventive resume
    at reset when any quota window reaches ``threshold`` (default 80%).

    Args:
        session: The session to inspect.
        session_base_dir: Root directory containing workspace session folders.
        usage: Optional provider quota windows from ``GET /api/v1/oauth/usage``.
        now: Optional current UTC time override for deterministic tests.
        threshold: Usage ratio threshold for approaching-limit scheduling.

    Returns:
        A ``QuotaState`` if recovery should be scheduled, otherwise ``None``.
    """
    session_dir = session_base_dir / session.workspace_id / session.session_id
    if not session_dir.exists():
        return None

    windows = usage or []
    wire = session_dir / "agents" / "main" / "wire.jsonl"
    if wire.exists():
        snapshot = inspect_wire_jsonl(wire)
        if snapshot.status in ("complete", "cleared", "none"):
            return None

        if snapshot.is_quota_paused:
            detected_dt = (
                snapshot.updated_at
                or snapshot.last_quota_error_at
                or now
                or datetime.now(UTC)
            )
            message = (
                snapshot.reason
                or snapshot.last_quota_error_message
                or "Quota limit reached"
            )
            quota_type = detect_quota_type(message)
            if quota_type == QuotaType.UNKNOWN:
                quota_type = snapshot.last_quota_type
            reset_at, usage_percent = _resolve_reset(
                quota_type, detected_dt, windows, now=now
            )
            return QuotaState(
                session_id=session.session_id,
                quota_type=quota_type,
                detected_at=detected_dt.isoformat(),
                reset_at=reset_at.isoformat(),
                provider_message=message,
                usage_percent=usage_percent,
            )

        if snapshot.status == "active" and not session.is_running:
            current = now or datetime.now(UTC)
            candidates = [
                w
                for w in approaching_windows(windows, threshold)
                if _plausible_reset(parse_timestamp(w.reset_at), current, w.quota_type)
            ]
            if not candidates:
                return None
            min_dt = datetime.min.replace(tzinfo=UTC)
            latest = max(
                candidates,
                key=lambda w: parse_timestamp(w.reset_at) or min_dt,
            )
            reset_dt = parse_timestamp(latest.reset_at)
            if reset_dt is None or reset_dt <= current:
                return None
            reset_at = compute_reset_at(
                latest.quota_type,
                current,
                provider_reset_at=reset_dt,
                jitter_seed=f"{session.session_id}:{latest.source_key}",
            )
            return QuotaState(
                session_id=session.session_id,
                quota_type=latest.quota_type,
                detected_at=current.isoformat(),
                reset_at=reset_at.isoformat(),
                provider_message=(
                    f"Approaching {latest.quota_type.value} quota limit "
                    f"({latest.usage_percent:.1f}% used)"
                ),
                usage_percent=latest.usage_percent,
            )
        return None

    for log_path in find_session_log_paths(session_dir):
        found = _scan_plain_log(log_path)
        if found is not None:
            raw_ts, message, quota_type = found
            detected_dt = parse_timestamp(raw_ts) or now or datetime.now(UTC)
            reset_at, usage_percent = _resolve_reset(
                quota_type, detected_dt, windows, now=now
            )
            return QuotaState(
                session_id=session.session_id,
                quota_type=quota_type,
                detected_at=detected_dt.isoformat(),
                reset_at=reset_at.isoformat(),
                provider_message=message,
                usage_percent=usage_percent,
            )
    return None
