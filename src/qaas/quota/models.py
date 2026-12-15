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
    pending_interaction: bool = False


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


@dataclass
class Registry:
    """Persisted registry of role sessions and scheduled resume jobs."""

    version: int = 1
    sessions: dict[str, SessionState] = field(default_factory=dict)
    jobs: dict[str, ResumeJob] = field(default_factory=dict)
