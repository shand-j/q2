"""Configuration and settings for the Lark incoming-message router."""

from __future__ import annotations

import json
import os
import shutil
from functools import lru_cache
from pathlib import Path
from typing import Any

from pydantic import ConfigDict, Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from qaas.contracts.common import ContractModel

DEFAULT_ROUTING_CONFIG = Path("ops/lark/q2-routing.json")
DEFAULT_STATE_DIR = Path.home() / ".local" / "state" / "qaas" / "lark-router"


class LarkRoutingConfig(ContractModel):
    """Subset of ops/lark/q2-routing.json used by the router."""

    model_config = ConfigDict(extra="ignore")

    schema_version: str
    cto: dict[str, str]
    groups: dict[str, dict[str, str]]
    bot: dict[str, str] | None = None
    rules: dict[str, bool | str] | None = None

    @property
    def cto_open_id(self) -> str:
        """Return the configured CTO open_id."""
        return self.cto["open_id"]

    @property
    def delivery_chat_id(self) -> str:
        """Return the Q2 Delivery group chat_id."""
        return self.groups["delivery"]["chat_id"]

    @property
    def dev_updates_chat_id(self) -> str:
        """Return the Q2 Dev Updates group chat_id."""
        return self.groups["dev_updates"]["chat_id"]

    @property
    def bot_open_id(self) -> str | None:
        """Return the bot open_id if configured."""
        return (self.bot or {}).get("open_id")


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
    worktree_path: Path = Path("/root/worktrees/lark-event-router")
    repo_path: Path = Path("/root/q2")

    max_queue_depth: int = Field(default=32, ge=1, le=1024)
    max_correspondent_runtime_seconds: int = Field(default=120, ge=5, le=600)
    max_message_content_length: int = Field(default=4000, ge=100, le=20000)
    max_response_length: int = Field(default=2000, ge=100, le=10000)
    dedupe_history_size: int = Field(default=10_000, ge=100, le=100_000)
    consumer_restart_backoff_seconds: int = Field(default=5, ge=1, le=60)
    consumer_max_restarts: int = Field(default=10, ge=1, le=100)
    log_level: str = "INFO"

    @field_validator("kimi_bin", "lark_cli_bin", "routing_config_path", "state_dir")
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


@lru_cache(maxsize=1)
def load_routing_config(path: Path | None = None) -> LarkRoutingConfig:
    """Load and validate the Lark routing configuration."""
    target = path or DEFAULT_ROUTING_CONFIG
    data: Any = json.loads(target.read_text(encoding="utf-8"))
    return LarkRoutingConfig.model_validate(data)
