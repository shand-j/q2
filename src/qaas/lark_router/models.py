"""Pydantic models for Lark events and router state."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class LarkMessageEvent(BaseModel):
    """Flattened im.message.receive_v1 event from lark-cli event consume."""

    model_config = ConfigDict(extra="ignore")

    chat_id: str = Field(min_length=1)
    chat_type: str = Field(min_length=1)
    content: str = ""
    create_time: str | None = None
    event_id: str | None = None
    id: str | None = None
    message_id: str = Field(min_length=1)
    message_type: str = ""
    mentions: list[dict[str, Any]] | None = None
    reply_to: str | None = None
    root_id: str | None = None
    sender_id: str = Field(min_length=1)
    sender_type: str = ""
    thread_id: str | None = None
    timestamp: str | None = None
    type: str | None = None
    update_time: str | None = None


class Role(StrEnum):
    """Authorized correspondent roles."""

    TECHNICAL_LEAD = "technical_lead"
    DELIVERY_MANAGER = "delivery_manager"
    DEVELOPER_QA = "developer_qa"


class DeniedAction(StrEnum):
    """Action classes blocked from LLM/chat execution."""

    APPROVAL = "approval"
    MERGE = "merge"
    DEPLOY = "deploy"
    DESTRUCTIVE = "destructive"
    AGENT_ACTIVATION = "agent_activation"
    CREDENTIAL_ACCESS = "credential_access"


class RouteDecision(BaseModel):
    """Result of routing a message to one or more roles."""

    roles: list[Role]
    is_approval_request: bool = False
    approval_digest: str | None = None
    denied_action: DeniedAction | None = None
    body: str


class RoleSession(BaseModel):
    """Persisted Kimi correspondent session for a role."""

    role: Role
    session_id: str
    created_at: str
    last_used_at: str | None = None


class DeadLetterRecord(BaseModel):
    """Bounded dead-letter entry for a poison or permanently failed message."""

    message_id: str
    chat_id: str
    sender_id: str
    attempts: int = Field(ge=1)
    error_class: str
    correlation_id: str
    failed_at: str


class RouterState(BaseModel):
    """Persisted router state: session IDs, deduplication set, and dead letters."""

    version: int = 2
    updated_at: str
    sessions: dict[str, RoleSession] = Field(default_factory=dict)
    seen_message_ids: list[str] = Field(default_factory=list)
    dead_letters: list[DeadLetterRecord] = Field(default_factory=list)


class OutboundMessage(BaseModel):
    """Message prepared for sending back to Lark."""

    chat_id: str
    text: str
    reply_to_message_id: str | None = None
    reply_in_thread: bool = True
    idempotency_key: str | None = Field(default=None, max_length=50)


def utc_now() -> str:
    """Return ISO-8601 UTC timestamp."""
    return datetime.now(UTC).isoformat()
