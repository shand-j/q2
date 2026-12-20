"""Configuration and settings for the Lark incoming-message router."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
from typing import Any, Literal

from pydantic import (
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)
from pydantic_settings import BaseSettings, SettingsConfigDict

from qaas.contracts.common import ContractModel

DEFAULT_ROUTING_CONFIG = Path("ops/lark/q2-routing.json")
DEFAULT_STATE_DIR = Path.home() / ".local" / "state" / "qaas" / "lark-router"
MAX_EVENT_LINE_BYTES = 1024 * 1024

OPEN_ID_PATTERN = r"^ou_[a-f0-9]{32}$"
CHAT_ID_PATTERN = r"^oc_[a-f0-9]{32}$"
APP_ID_PATTERN = r"^cli_[a-z0-9]{16}$"


class RoutingConfigError(ValueError):
    """Raised when the Lark routing configuration is missing or invalid."""


class LarkIdentity(ContractModel):
    """Allowlisted Lark user identity."""

    name: str = Field(min_length=1, max_length=128)
    open_id: str = Field(pattern=OPEN_ID_PATTERN)
    p2p_chat_id: str | None = Field(default=None, pattern=CHAT_ID_PATTERN)


class LarkGroup(ContractModel):
    """Allowlisted Lark group chat."""

    name: str = Field(min_length=1, max_length=128)
    chat_id: str = Field(pattern=CHAT_ID_PATTERN)
    purpose: str | None = Field(default=None, max_length=512)


class LarkGroups(ContractModel):
    """Required Q2 group chats."""

    delivery: LarkGroup
    dev_updates: LarkGroup


class LarkRoutingRules(ContractModel):
    """Governance rules from the collaboration contract."""

    cto_approval_requires_allowlisted_open_id: bool = True
    cto_approval_requires_exact_change_digest: bool = True
    secrets_forbidden: bool = True
    client_data_forbidden: bool = True
    thread_replies_preferred: bool = True
    deduplicate_by_event_or_update_id: bool = True
    lark_is_not_system_of_record: bool = True


class LarkRoutingConfig(ContractModel):
    """Typed, strictly validated ops/lark/q2-routing.json contract."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    workspace: str | None = Field(default=None, max_length=128)
    app_id: str = Field(pattern=APP_ID_PATTERN)
    bot: LarkIdentity
    cto: LarkIdentity
    groups: LarkGroups
    rules: LarkRoutingRules = Field(default_factory=LarkRoutingRules)

    @model_validator(mode="after")
    def _check_distinct_identities(self) -> LarkRoutingConfig:
        if self.groups.delivery.chat_id == self.groups.dev_updates.chat_id:
            msg = "groups.delivery.chat_id and groups.dev_updates.chat_id must differ"
            raise ValueError(msg)
        if self.cto.open_id == self.bot.open_id:
            msg = "cto.open_id and bot.open_id must differ"
            raise ValueError(msg)
        return self

    @property
    def cto_open_id(self) -> str:
        """Return the configured CTO open_id."""
        return self.cto.open_id

    @property
    def delivery_chat_id(self) -> str:
        """Return the Q2 Delivery group chat_id."""
        return self.groups.delivery.chat_id

    @property
    def dev_updates_chat_id(self) -> str:
        """Return the Q2 Dev Updates group chat_id."""
        return self.groups.dev_updates.chat_id

    @property
    def bot_open_id(self) -> str:
        """Return the bot open_id."""
        return self.bot.open_id

    @property
    def registered_chat_ids(self) -> frozenset[str]:
        """Return the chat targets the router is registered to reply to."""
        chats = {self.groups.delivery.chat_id, self.groups.dev_updates.chat_id}
        if self.cto.p2p_chat_id is not None:
            chats.add(self.cto.p2p_chat_id)
        return frozenset(chats)


class RouterSettings(BaseSettings):
    """Runtime settings for the Lark event router."""

    model_config = SettingsConfigDict(
        env_prefix="QAAS_LARK_ROUTER_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    routing_config_path: Path = DEFAULT_ROUTING_CONFIG
    state_dir: Path = DEFAULT_STATE_DIR
    kimi_bin: Path = Path("/root/.kimi-code/bin/kimi")
    lark_cli_bin: Path = Path("lark-cli")
    setpriv_bin: Path = Path("setpriv")
    worktree_path: Path = Path("/root/worktrees/lark-event-router")
    repo_path: Path = Path("/root/q2")

    max_queue_depth: int = Field(default=32, ge=1, le=1024)
    max_event_line_bytes: int = Field(
        default=MAX_EVENT_LINE_BYTES, ge=256, le=16 * 1024 * 1024
    )
    max_correspondent_runtime_seconds: int = Field(default=120, ge=5, le=600)
    max_message_content_length: int = Field(default=4000, ge=100, le=20000)
    max_response_length: int = Field(default=2000, ge=100, le=10000)
    max_event_age_seconds: int = Field(default=300, ge=10, le=86400)
    max_clock_skew_seconds: int = Field(default=60, ge=0, le=3600)
    max_delivery_attempts: int = Field(default=3, ge=1, le=10)
    max_dead_letters: int = Field(default=100, ge=1, le=1000)
    dedupe_history_size: int = Field(default=10_000, ge=100, le=100_000)
    consumer_restart_backoff_seconds: int = Field(default=5, ge=1, le=60)
    consumer_max_restarts: int = Field(default=10, ge=1, le=100)
    consumer_ready_timeout_seconds: int = Field(default=30, ge=1, le=120)
    consumer_stable_reset_seconds: int = Field(default=300, ge=10, le=3600)

    correspondent_mode: Literal["auto", "local", "isolated"] = "auto"
    correspondent_uid: int = Field(default=65534, ge=1)
    correspondent_gid: int = Field(default=65534, ge=1)
    correspondent_home: Path = Path("/tmp/qaas-lark-correspondent")
    log_level: str = "INFO"

    @field_validator(
        "kimi_bin",
        "lark_cli_bin",
        "setpriv_bin",
        "routing_config_path",
        "state_dir",
        "correspondent_home",
    )
    @classmethod
    def _expand_paths(cls, value: Path) -> Path:
        return Path(os.path.expandvars(str(value))).expanduser()

    @model_validator(mode="after")
    def _resolve_relative_paths(self) -> RouterSettings:
        if not self.routing_config_path.is_absolute():
            self.routing_config_path = self.repo_path / self.routing_config_path
        if not self.state_dir.is_absolute():
            self.state_dir = self.repo_path / self.state_dir
        return self

    @model_validator(mode="after")
    def _check_binaries(self) -> RouterSettings:
        for name in ("kimi_bin", "lark_cli_bin"):
            path = getattr(self, name)
            resolved = Path(shutil.which(str(path)) or path)
            if not resolved.exists():
                msg = f"{name} is not executable or does not exist: {path}"
                raise ValueError(msg)
        return self


def load_routing_config(path: Path | None = None) -> LarkRoutingConfig:
    """Load and strictly validate the Lark routing configuration."""
    target = path or DEFAULT_ROUTING_CONFIG
    try:
        raw = target.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        msg = (
            f"Lark routing config not found at {target}. "
            "Provide the merged ops/lark/q2-routing.json contract."
        )
        raise RoutingConfigError(msg) from exc
    except OSError as exc:
        msg = f"Unable to read Lark routing config at {target}: {exc.strerror}"
        raise RoutingConfigError(msg) from exc

    try:
        data: Any = json.loads(raw)
    except json.JSONDecodeError as exc:
        msg = f"Lark routing config at {target} is not valid JSON (line {exc.lineno})"
        raise RoutingConfigError(msg) from exc

    try:
        return LarkRoutingConfig.model_validate(data)
    except ValidationError as exc:
        details = "; ".join(
            f"{'.'.join(str(part) for part in err['loc'])}: {err['msg']}"
            for err in exc.errors()
        )
        msg = f"Lark routing config validation failed at {target}: {details}"
        raise RoutingConfigError(msg) from exc
