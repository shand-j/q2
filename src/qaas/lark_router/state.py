"""Persistent state management with restricted permissions."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from qaas.lark_router.models import Role, RoleSession, RouterState, utc_now

logger = logging.getLogger(__name__)


class StateCorruptionError(Exception):
    """Raised when persisted router state is corrupt and has been quarantined."""


class StateStore:
    """File-backed state store with restricted permissions."""

    STATE_FILE = "state.json"
    DIR_MODE = 0o700
    FILE_MODE = 0o600

    def __init__(self, state_dir: Path) -> None:
        self.state_dir = state_dir
        self.state_path = state_dir / self.STATE_FILE
        self._ensure_dir()

    def _ensure_dir(self) -> None:
        """Create state directory with restricted permissions."""
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.state_dir.chmod(self.DIR_MODE)

    def _quarantine(self, exc: Exception) -> Path:
        timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        quarantine = self.state_dir / f"{self.STATE_FILE}.corrupt-{timestamp}"
        counter = 1
        while quarantine.exists():
            quarantine = self.state_dir / (
                f"{self.STATE_FILE}.corrupt-{timestamp}-{counter}"
            )
            counter += 1
        self.state_path.replace(quarantine)
        quarantine.chmod(self.FILE_MODE)
        if isinstance(exc, ValidationError):
            locations = [list(err["loc"]) for err in exc.errors()]
            detail = f"schema errors at {locations}"
        else:
            detail = type(exc).__name__
        logger.error(
            "Corrupted router state quarantined to %s (%s); failing closed",
            quarantine,
            detail,
        )
        return quarantine

    def load(self) -> RouterState:
        """Load state from disk, failing closed and quarantining corrupt state."""
        if not self.state_path.exists():
            return RouterState(updated_at=utc_now())
        try:
            data: Any = json.loads(self.state_path.read_text(encoding="utf-8"))
            return RouterState.model_validate(data)
        except (json.JSONDecodeError, UnicodeDecodeError, ValidationError) as exc:
            quarantine = self._quarantine(exc)
            msg = (
                f"Router state is corrupt and was quarantined to {quarantine.name}; "
                "refusing to start with empty dedup/session state"
            )
            raise StateCorruptionError(msg) from exc

    def save(self, state: RouterState) -> None:
        """Persist state atomically with restricted permissions."""
        self._ensure_dir()
        tmp = self.state_path.with_suffix(".tmp")
        state.updated_at = utc_now()
        tmp.write_text(
            state.model_dump_json(indent=2, exclude_none=True),
            encoding="utf-8",
        )
        tmp.chmod(self.FILE_MODE)
        tmp.replace(self.state_path)
        self.state_path.chmod(self.FILE_MODE)

    def get_or_create_session(self, state: RouterState, role: Role) -> RoleSession:
        """Return an existing role session or create a placeholder."""
        key = role.value
        if key in state.sessions:
            return state.sessions[key]
        session = RoleSession(
            role=role,
            session_id="",
            created_at=utc_now(),
        )
        state.sessions[key] = session
        return session
