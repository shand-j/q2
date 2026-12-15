"""Security controls: allowlists, deduplication, self-ignore, content safety."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

from qaas.lark_router.config import LarkRoutingConfig
from qaas.lark_router.models import LarkMessageEvent, Role, RouteDecision


@dataclass(frozen=True)
class SecurityDecision:
    """Result of applying security controls to an event."""

    allowed: bool
    reason: str
    route: RouteDecision | None = None


class MessageRouterSecurity:
    """Enforce allowlists, self-ignore, deduplication, and content bounds."""

    # Accept both ASCII colon and fullwidth colon (\uFF1A).
    APPROVAL_RE = re.compile(
        r"(?i)^\s*(?:approve|approval)\s*[:\uFF1A]\s*(?P<digest>[a-f0-9]{64})\s*$"
    )
    ROUTING_RE = re.compile(
        r"(?i)^\s*(?P<prefix>TL|DM|BOTH)\s*[:\uFF1A]\s*(?P<body>.*)$", re.DOTALL
    )

    def __init__(
        self,
        config: LarkRoutingConfig,
        seen_message_ids: set[str],
        max_content_length: int,
    ) -> None:
        self.config = config
        self.seen_message_ids = seen_message_ids
        self.max_content_length = max_content_length
        self._allowlisted_chats = {
            config.delivery_chat_id,
            config.dev_updates_chat_id,
        }
        self._cto_open_id = config.cto_open_id
        self._bot_open_id = config.bot_open_id

    def evaluate(self, event: LarkMessageEvent) -> SecurityDecision:
        """Return a security decision for the event."""
        if event.sender_type == "bot":
            return SecurityDecision(allowed=False, reason="ignored: bot sender")

        if self._bot_open_id and event.sender_id == self._bot_open_id:
            return SecurityDecision(allowed=False, reason="ignored: self message")

        if event.chat_type not in {"p2p", "group"}:
            return SecurityDecision(
                allowed=False, reason=f"ignored: chat_type {event.chat_type}"
            )

        if event.chat_type == "p2p" and event.sender_id != self._cto_open_id:
            return SecurityDecision(allowed=False, reason="denied: non-CTO p2p sender")

        if event.chat_type == "group" and event.chat_id not in self._allowlisted_chats:
            return SecurityDecision(
                allowed=False, reason=f"denied: chat {event.chat_id} not allowlisted"
            )

        if event.sender_id != self._cto_open_id:
            return SecurityDecision(
                allowed=False, reason=f"denied: sender {event.sender_id} not CTO"
            )

        if len(event.content) > self.max_content_length:
            return SecurityDecision(
                allowed=False, reason="denied: message content exceeds length bound"
            )

        if event.message_id in self.seen_message_ids:
            return SecurityDecision(
                allowed=False, reason=f"duplicate: message_id {event.message_id}"
            )

        route = self._parse_route(event)
        return SecurityDecision(allowed=True, reason="allowed", route=route)

    def _parse_route(self, event: LarkMessageEvent) -> RouteDecision:
        """Determine target role(s) and approval status from message content."""
        raw = event.content or ""
        approval = self.APPROVAL_RE.match(raw)
        if approval:
            return RouteDecision(
                roles=[Role.TECHNICAL_LEAD],
                is_approval_request=True,
                approval_digest=approval.group("digest"),
                body=raw,
            )

        match = self.ROUTING_RE.match(raw)
        if match:
            prefix = match.group("prefix").upper()
            body = match.group("body").strip()
            if prefix == "TL":
                return RouteDecision(roles=[Role.TECHNICAL_LEAD], body=body)
            if prefix == "DM":
                return RouteDecision(roles=[Role.DELIVERY_MANAGER], body=body)
            if prefix == "BOTH":
                return RouteDecision(
                    roles=[Role.TECHNICAL_LEAD, Role.DELIVERY_MANAGER], body=body
                )

        default_role = (
            Role.TECHNICAL_LEAD
            if event.chat_id == self.config.delivery_chat_id
            else Role.DEVELOPER_QA
        )
        return RouteDecision(roles=[default_role], body=raw.strip())

    def update_seen(self, message_id: str) -> None:
        """Record a message ID as processed."""
        self.seen_message_ids.add(message_id)


class ReplayChecker:
    """Detect replayed or out-of-order message IDs."""

    def __init__(self, history: Iterable[str], max_size: int) -> None:
        self._seen: set[str] = set(history)
        self._order: list[str] = list(history)
        self._max_size = max_size

    def is_duplicate(self, message_id: str) -> bool:
        """Return True if the message ID has already been seen."""
        return message_id in self._seen

    def record(self, message_id: str) -> bool:
        """Record a message ID. Returns True if it was new."""
        if message_id in self._seen:
            return False
        self._seen.add(message_id)
        self._order.append(message_id)
        while len(self._order) > self._max_size:
            removed = self._order.pop(0)
            self._seen.discard(removed)
        return True

    def snapshot(self) -> list[str]:
        """Return the bounded ordered list of recorded message IDs."""
        return list(self._order)
