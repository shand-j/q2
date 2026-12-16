"""Domain models for quota monitoring and resume scheduling."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class QuotaType(StrEnum):
    """Known Kimi quota window types."""

    FIVE_HOUR = "five_hour"
    MONTHLY = "monthly"
    WEEKLY = "weekly"
    UNKNOWN = "unknown"


class ResumeStatus(StrEnum):
    """Lifecycle status of a scheduled resume job."""

    SCHEDULED = "scheduled"
    SKIPPED = "skipped"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"
    BLOCKED = "blocked"


@dataclass
class SessionState:
    """Snapshot of a Kimi role session relevant to quota recovery."""

    session_id: str
    workspace_id: str
    workspace_root: str
    pid: int | None = None
    role: str = "unknown"
    model: str | None = None
    goal_state: str = "unknown"
    last_checkpoint: str | None = None
    created_at: str | None = None
    updated_at: str | None = None
    is_running: bool = False
    pending_interaction: str = "none"


@dataclass
class QuotaWindowUsage:
    """Provider-reported usage for a single quota window."""

    quota_type: QuotaType
    used_ratio: float
    reset_at: str | None = None
    source_key: str = ""

    @property
    def usage_percent(self) -> float:
        """Return usage as a percentage in ``[0, 100+]``."""
        return self.used_ratio * 100.0

    def is_approaching(self, threshold: float = 0.80) -> bool:
        """Return True when usage meets or exceeds the warning threshold."""
        return self.used_ratio >= threshold


@dataclass
class QuotaState:
    """Detected quota-pause condition for a session."""

    session_id: str
    quota_type: QuotaType
    detected_at: str
    reset_at: str
    provider_message: str
    usage_percent: float | None = None


@dataclass
class ResumeJob:
    """A deduplicated resume command scheduled for a future reset time."""

    job_id: str
    session_id: str
    scheduled_for: str
    status: ResumeStatus
    created_at: str
    executed_at: str | None = None
    result: dict[str, Any] = field(default_factory=dict)
    quota_type: QuotaType = QuotaType.UNKNOWN
    attempts: int = 0
    next_retry_at: str | None = None
    updated_at: str | None = None


@dataclass
class Registry:
    """Persisted registry of role sessions and scheduled resume jobs."""

    version: int = 2
    sessions: dict[str, SessionState] = field(default_factory=dict)
    jobs: dict[str, ResumeJob] = field(default_factory=dict)
    usage: dict[str, dict[str, Any]] = field(default_factory=dict)
