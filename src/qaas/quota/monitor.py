"""Detect quota-paused sessions by reading Kimi session logs."""

from __future__ import annotations

import json
import re
from datetime import UTC
from pathlib import Path
from typing import Final

from qaas.quota.models import QuotaState, QuotaType, SessionState
from qaas.quota.reset import compute_reset_at

_QUOTA_ERROR_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:Goal \[paused\]|Paused after provider API error)[^\n]{0,320}?"
    r"(quota|usage\s+limit|5[-\s]?hour|monthly|weekly)",
    re.IGNORECASE,
)
_FIVE_HOUR_RE: Final[re.Pattern[str]] = re.compile(
    r"5[-\s]?hour\s+usage\s+limit",
    re.IGNORECASE,
)
_MONTHLY_RE: Final[re.Pattern[str]] = re.compile(
    r"monthly\s+(?:usage\s+)?quota", re.IGNORECASE
)
_WEEKLY_RE: Final[re.Pattern[str]] = re.compile(
    r"weekly\s+(?:usage\s+)?quota", re.IGNORECASE
)


def _quota_type_from_message(message: str) -> QuotaType:
    """Infer quota type from the provider error message."""
    if _FIVE_HOUR_RE.search(message):
        return QuotaType.FIVE_HOUR
    if _MONTHLY_RE.search(message):
        return QuotaType.MONTHLY
    if _WEEKLY_RE.search(message):
        return QuotaType.WEEKLY
    return QuotaType.UNKNOWN


def _parse_iso_timestamp(value: str) -> str:
    """Normalize a millisecond-epoch or ISO timestamp to an ISO string."""
    if value.isdigit():
        from datetime import datetime

        ms = int(value)
        return datetime.fromtimestamp(ms / 1000, tz=UTC).isoformat()
    return value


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
    """Return the first quota error sentence and its type found in text."""
    for match in _QUOTA_ERROR_RE.finditer(text):
        start = max(0, match.start() - 120)
        end = min(len(text), match.end() + 240)
        snippet = text[start:end]
        quota_type = _quota_type_from_message(snippet)
        return snippet, quota_type
    return None


def _scan_wire_jsonl(path: Path) -> tuple[str, str, QuotaType] | None:
    """Scan a Kimi wire.jsonl file for the most recent quota error."""
    result: tuple[str, str, QuotaType] | None = None
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            event = record.get("event", {})
            if event.get("type") != "tool.result":
                continue
            output = event.get("result", {}).get("output", "")
            if not isinstance(output, str):
                continue
            found = _scan_text_for_quota_error(output)
            if found is not None:
                message, quota_type = found
                result = (
                    str(record.get("time", "")),
                    message,
                    quota_type,
                )
    return result


def _scan_plain_log(path: Path) -> tuple[str, str, QuotaType] | None:
    """Scan a plain text log file for the most recent quota error."""
    text = path.read_text(encoding="utf-8", errors="replace")
    found = _scan_text_for_quota_error(text)
    if found is None:
        return None
    message, quota_type = found
    return "", message, quota_type


def detect_quota_pause(
    session: SessionState,
    session_base_dir: Path,
) -> QuotaState | None:
    """Detect whether a session is paused due to a quota limit.

    Args:
        session: The session to inspect.
        session_base_dir: Root directory containing workspace session folders
            (e.g. ``~/.kimi-code/sessions``).

    Returns:
        A ``QuotaState`` if a quota pause is detected, otherwise ``None``.
    """
    session_dir = session_base_dir / session.workspace_id / session.session_id
    if not session_dir.exists():
        return None

    for log_path in find_session_log_paths(session_dir):
        if log_path.name == "wire.jsonl":
            found = _scan_wire_jsonl(log_path)
        else:
            found = _scan_plain_log(log_path)
        if found is not None:
            raw_ts, message, quota_type = found
            break
    else:
        return None

    from datetime import datetime

    detected_at = (
        _parse_iso_timestamp(raw_ts) if raw_ts else datetime.now(UTC).isoformat()
    )
    detected_dt = datetime.fromisoformat(detected_at)
    created_dt = (
        datetime.fromisoformat(session.created_at)
        if session.created_at is not None
        else None
    )
    reset_at = compute_reset_at(quota_type, detected_dt, created_dt)
    return QuotaState(
        session_id=session.session_id,
        quota_type=quota_type,
        detected_at=detected_at,
        reset_at=reset_at.isoformat(),
        provider_message=message,
    )
