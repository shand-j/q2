"""Persisted JSON registry of role sessions and scheduled resume jobs."""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import tempfile
from collections.abc import Callable
from dataclasses import asdict
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from qaas.quota.models import (
    QuotaType,
    Registry,
    ResumeJob,
    ResumeStatus,
    SessionState,
)

REGISTRY_VERSION: Final[int] = 2
SUPPORTED_VERSIONS: Final[frozenset[int]] = frozenset({1, 2})


class RegistryError(ValueError):
    """Raised when a registry file fails schema validation."""


def _session_to_dict(session: SessionState) -> dict[str, Any]:
    """Serialize a session state to a plain dict."""
    return asdict(session)


def _session_from_dict(data: Any) -> SessionState:
    """Deserialize and validate a session state from a plain dict."""
    if not isinstance(data, dict):
        raise RegistryError("session entry must be an object")
    for field_name in ("session_id", "workspace_id", "workspace_root"):
        if not isinstance(data.get(field_name), str):
            raise RegistryError(f"session.{field_name} must be a string")
    pid = data.get("pid")
    if pid is not None and (not isinstance(pid, int) or isinstance(pid, bool)):
        raise RegistryError("session.pid must be an integer or null")
    pending = data.get("pending_interaction", "none")
    if isinstance(pending, bool):
        pending = "approval" if pending else "none"
    if pending is None:
        pending = "none"
    if not isinstance(pending, str):
        raise RegistryError("session.pending_interaction must be a string")
    role = data.get("role", "unknown")
    goal_state = data.get("goal_state", "unknown")
    is_running = data.get("is_running", False)
    if not isinstance(role, str) or not isinstance(goal_state, str):
        raise RegistryError("session role and goal_state must be strings")
    if not isinstance(is_running, bool):
        raise RegistryError("session.is_running must be a boolean")
    return SessionState(
        session_id=data["session_id"],
        workspace_id=data["workspace_id"],
        workspace_root=data["workspace_root"],
        pid=pid,
        role=role,
        model=_optional_str(data.get("model"), "session.model"),
        goal_state=goal_state,
        last_checkpoint=_optional_str(data.get("last_checkpoint"), "last_checkpoint"),
        created_at=_optional_str(data.get("created_at"), "session.created_at"),
        updated_at=_optional_str(data.get("updated_at"), "session.updated_at"),
        is_running=is_running,
        pending_interaction=pending,
    )


def _optional_str(value: Any, field_name: str) -> str | None:
    """Validate an optional string field."""
    if value is not None and not isinstance(value, str):
        raise RegistryError(f"{field_name} must be a string or null")
    return value


def _job_to_dict(job: ResumeJob) -> dict[str, Any]:
    """Serialize a resume job to a plain dict."""
    return asdict(job)


def _job_from_dict(data: Any) -> ResumeJob:
    """Deserialize and validate a resume job from a plain dict."""
    if not isinstance(data, dict):
        raise RegistryError("job entry must be an object")
    for field_name in ("job_id", "session_id", "scheduled_for", "created_at"):
        if not isinstance(data.get(field_name), str):
            raise RegistryError(f"job.{field_name} must be a string")
    status = ResumeStatus(data["status"])
    raw_qtype = data.get("quota_type", QuotaType.UNKNOWN.value)
    quota_type = QuotaType(raw_qtype)
    attempts = data.get("attempts", 0)
    if not isinstance(attempts, int) or isinstance(attempts, bool) or attempts < 0:
        raise RegistryError("job.attempts must be a non-negative integer")
    result = data.get("result", {})
    if not isinstance(result, dict):
        raise RegistryError("job.result must be an object")
    executed_at = _optional_str(data.get("executed_at"), "job.executed_at")
    next_retry_at = _optional_str(data.get("next_retry_at"), "job.next_retry_at")
    updated_at = _optional_str(data.get("updated_at"), "job.updated_at")
    return ResumeJob(
        job_id=data["job_id"],
        session_id=data["session_id"],
        scheduled_for=data["scheduled_for"],
        status=status,
        created_at=data["created_at"],
        executed_at=executed_at,
        result=result,
        quota_type=quota_type,
        attempts=attempts,
        next_retry_at=next_retry_at,
        updated_at=updated_at,
    )


def _parse_registry(data: Any) -> Registry:
    """Validate a decoded JSON payload into a ``Registry``."""
    if not isinstance(data, dict):
        raise RegistryError("registry root must be an object")
    version = data.get("version", 1)
    if not isinstance(version, int) or isinstance(version, bool):
        raise RegistryError("registry.version must be an integer")
    if version not in SUPPORTED_VERSIONS:
        raise RegistryError(f"unsupported registry version: {version}")
    raw_sessions = data.get("sessions", {})
    raw_jobs = data.get("jobs", {})
    raw_usage = data.get("usage", {})
    if not isinstance(raw_sessions, dict) or not isinstance(raw_jobs, dict):
        raise RegistryError("registry sessions and jobs must be objects")
    if not isinstance(raw_usage, dict):
        raise RegistryError("registry.usage must be an object")
    sessions = {sid: _session_from_dict(s) for sid, s in raw_sessions.items()}
    jobs = {jid: _job_from_dict(j) for jid, j in raw_jobs.items()}
    usage = {
        str(key): value for key, value in raw_usage.items() if isinstance(value, dict)
    }
    return Registry(
        version=REGISTRY_VERSION,
        sessions=sessions,
        jobs=jobs,
        usage=usage,
    )


def quarantine_registry(path: Path) -> Path:
    """Move a corrupt registry aside to ``<name>.corrupt-<utc-ts>``."""
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S.%fZ")
    target = path.with_name(f"{path.name}.corrupt-{stamp}")
    counter = 0
    while target.exists():
        counter += 1
        target = path.with_name(f"{path.name}.corrupt-{stamp}.{counter}")
    path.replace(target)
    return target


def load_registry(
    path: Path,
    on_quarantine: Callable[[Path, str], None] | None = None,
) -> Registry:
    """Load the registry, quarantining corrupt or incompatible files.

    Missing files return an empty registry. Unreadable, malformed, or
    schema-incompatible files are renamed to ``.corrupt-<ts>`` (never silently
    discarded) and reported via ``on_quarantine`` before returning an empty
    registry so no unverified job executes.
    """
    if not path.exists():
        return Registry()
    try:
        with path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
        return _parse_registry(data)
    except (
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        RegistryError,
        TypeError,
        KeyError,
        ValueError,
    ) as exc:
        reason = f"{type(exc).__name__}: {exc}"
        try:
            quarantined = quarantine_registry(path)
        except OSError as quarantine_exc:
            reason = f"{reason}; quarantine failed: {quarantine_exc}"
            if on_quarantine is not None:
                on_quarantine(path, reason)
            return Registry()
        if on_quarantine is not None:
            on_quarantine(quarantined, reason)
        return Registry()


def _enum_default(obj: Any) -> str:
    """Serialize ``StrEnum`` values to strings."""
    if isinstance(obj, StrEnum):
        return obj.value
    raise TypeError(f"Object of type {type(obj)} is not JSON serializable")


def save_registry(registry: Registry, path: Path) -> None:
    """Atomically save the registry under an inter-process ``flock``.

    Uses a per-process unique temporary file in the target directory, fsyncs
    file contents before ``os.replace``, and holds an exclusive lock on a
    sidecar ``.lock`` file for the duration of the write.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = path.with_name(f"{path.name}.lock")
    lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    tmp_name: str | None = None
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        data = {
            "version": REGISTRY_VERSION,
            "sessions": {
                sid: _session_to_dict(session)
                for sid, session in registry.sessions.items()
            },
            "jobs": {jid: _job_to_dict(job) for jid, job in registry.jobs.items()},
            "usage": registry.usage,
        }
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_name = handle.name
            json.dump(data, handle, indent=2, default=_enum_default)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        Path(tmp_name).replace(path)
        tmp_name = None
        dir_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        if tmp_name is not None:
            with contextlib.suppress(OSError):
                Path(tmp_name).unlink()
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)
