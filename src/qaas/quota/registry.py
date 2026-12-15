"""Persisted JSON registry of role sessions and scheduled resume jobs."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

from qaas.quota.models import QuotaType, Registry, ResumeJob, ResumeStatus, SessionState


def _session_to_dict(session: SessionState) -> dict[str, Any]:
    """Serialize a session state to a plain dict."""
    return asdict(session)


def _session_from_dict(data: dict[str, Any]) -> SessionState:
    """Deserialize a session state from a plain dict."""
    return SessionState(**data)


def _job_to_dict(job: ResumeJob) -> dict[str, Any]:
    """Serialize a resume job to a plain dict."""
    return asdict(job)


def _job_from_dict(data: dict[str, Any]) -> ResumeJob:
    """Deserialize a resume job from a plain dict."""
    return ResumeJob(
        job_id=data["job_id"],
        session_id=data["session_id"],
        scheduled_for=data["scheduled_for"],
        status=ResumeStatus(data["status"]),
        created_at=data["created_at"],
        executed_at=data.get("executed_at"),
        result=data.get("result", {}),
    )


def _quota_type_hook(obj: Any) -> Any:
    """Convert QuotaType enum values to strings during JSON serialization."""
    if isinstance(obj, QuotaType):
        return obj.value
    if isinstance(obj, ResumeStatus):
        return obj.value
    raise TypeError(f"Object of type {type(obj)} is not JSON serializable")


def load_registry(path: Path) -> Registry:
    """Load the registry from disk, returning a fresh registry if missing."""
    if not path.exists():
        return Registry()
    try:
        with path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (json.JSONDecodeError, OSError):
        return Registry()
    return Registry(
        version=data.get("version", 1),
        sessions={
            sid: _session_from_dict(s) for sid, s in data.get("sessions", {}).items()
        },
        jobs={jid: _job_from_dict(j) for jid, j in data.get("jobs", {}).items()},
    )


def save_registry(registry: Registry, path: Path) -> None:
    """Atomically save the registry to disk."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    data = {
        "version": registry.version,
        "sessions": {
            sid: _session_to_dict(session) for sid, session in registry.sessions.items()
        },
        "jobs": {jid: _job_to_dict(job) for jid, job in registry.jobs.items()},
    }
    with tmp.open("w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2, default=_quota_type_hook)
        handle.write("\n")
    tmp.replace(path)
