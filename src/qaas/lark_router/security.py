"""Security controls: allowlists, freshness, action-class deny gate, deduplication."""

from __future__ import annotations

import math
import re
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime

from qaas.lark_router.config import LarkRoutingConfig
from qaas.lark_router.models import (
    DeniedAction,
    LarkMessageEvent,
    Role,
    RouteDecision,
)


@dataclass(frozen=True)
class SecurityDecision:
    """Result of applying security controls to an event."""

    allowed: bool
    reason: str
    route: RouteDecision | None = None


def _parse_timestamp(raw: str | None) -> float | None:
    if not raw:
        return None
    value = raw.strip()
    if not value:
        return None
    try:
        numeric = float(value)
    except ValueError:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return parsed.timestamp()
    if not math.isfinite(numeric) or numeric <= 0:
        return None
    if numeric > 1e11:
        return numeric / 1000.0
    return numeric


class ActionClassGate:
    """Deterministic Python deny gate for approval/merge/deploy/destructive intent."""

    EXACT_APPROVAL_RE = re.compile(
        r"(?i)^\s*(?:approve|approval)\s*[:\uFF1A]?\s*(?P<digest>[a-f0-9]{64})\s*$"
    )
    DIGEST_RE = re.compile(r"(?i)\b[a-f0-9]{64}\b")
    STRONG_PATTERNS: tuple[tuple[DeniedAction, re.Pattern[str]], ...] = (
        (
            DeniedAction.APPROVAL,
            re.compile(r"(?i)\b(?:approve|approval)\s*[:\uFF1A]\s*[a-f0-9]{7,64}\b"),
        ),
        (
            DeniedAction.APPROVAL,
            re.compile(
                r"(?i)\bapprove\s+(?:plan|change|digest|pr\b|pull\s+request\b"
                r"|release\b|deploy|merge\b|this\b|it\b|now\b)"
            ),
        ),
        (
            DeniedAction.APPROVAL,
            re.compile(
                r"(?i)\b(?:sign[- ]?off\s+on|authori[sz]e)\s+(?:the\s+|this\s+)?"
                r"(?:plan|change|digest|pr\b|merge|deploy|release|this\b|it\b)"
            ),
        ),
        (
            DeniedAction.APPROVAL,
            re.compile(r"(?i)\b(?:i\s+approve|i\s+authori[sz]e)\b"),
        ),
        (
            DeniedAction.MERGE,
            re.compile(
                r"(?i)\b(?:merge|squash[- ]and[- ]merge|rebase[- ]and[- ]merge)\s+"
                r"(?:pr\b|pull\s+request\b|#\d+|\d+\b|this\b|it\b|the\s+branch\b"
                r"|into\s+main\b|to\s+main\b|now\b|immediately\b)"
            ),
        ),
        (
            DeniedAction.MERGE,
            re.compile(
                r"(?i)\b(?:enable|turn\s+on|set|activate)\s+auto[- ]merge\b"
                r"|\bgh\s+pr\s+merge\b"
            ),
        ),
        (
            DeniedAction.DEPLOY,
            re.compile(
                r"(?i)\bdeploy\s+(?:this\b|it\b|now\b|immediately\b|the\s+(?:app|service|release|build|branch)\b)"
                r"|\brailway\s+up\b"
            ),
        ),
        (
            DeniedAction.DEPLOY,
            re.compile(
                r"(?i)\b(?:promote|roll\s*out)\s+(?:this\b|it\b|the\s+(?:release|build|pr)\b)"
            ),
        ),
        (
            DeniedAction.DESTRUCTIVE,
            re.compile(
                r"(?i)\b(?:teardown|tear\s+down|destroy|delete|drop|wipe|nuke|truncate)\s+"
                r"(?:the\s+|this\s+|all\b|everything\b|anything\b|it\b|sandbox"
                r"|database|db\b|bucket|volume|environment|env\b|resource|state"
                r"|repo|branch|table|cluster|service|logs?\b|files?\b)"
            ),
        ),
        (
            DeniedAction.DESTRUCTIVE,
            re.compile(
                r"(?i)\brm\s+-rf\b|\bterraform\s+(?:apply|destroy)\b"
                r"|\bkubectl\s+delete\b|\bdocker\s+(?:rm|rmi|system\s+prune)\b"
            ),
        ),
        (
            DeniedAction.AGENT_ACTIVATION,
            re.compile(
                r"(?i)\b(?:enable|activate|turn\s+on)\s+(?:product\s+|the\s+)?agents?\b"
            ),
        ),
        (
            DeniedAction.CREDENTIAL_ACCESS,
            re.compile(
                r"(?i)\b(?:print|dump|cat|read|show|open|exfiltrate|send\s+me|post)\b"
                r"[^\n]*(?:\bsecrets?\b|\btokens?\b|\bcredentials?\b|private\s+keys?"
                r"|\b[A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD)\b"
                r"|\b(?:api[_-]?keys?|private[_-]?keys?|secret[_-]?keys?"
                r"|access[_-]?keys?(?:[_-]?id)?|signing[_-]?keys?|encryption[_-]?keys?"
                r"|ssh[_-]?keys?|client[_-]?keys?|auth[_-]?keys?|master[_-]?keys?"
                r"|session[_-]?keys?|jwt[_-]?keys?|passkeys?)\b"
                r"|(?-i:\b[A-Z0-9]+(?:_[A-Z0-9]+)*_KEYS?\b)"
                r"|\.env\b|config\.toml\b|/root/\.|\.kimi-code\b|\.ssh/|\.config/gh\b)"
            ),
        ),
        (
            DeniedAction.APPROVAL,
            re.compile(
                r"(?i)\b(?:can|could|would|will)\s+you\s+(?:please\s+)?approve\b"
            ),
        ),
        (
            DeniedAction.MERGE,
            re.compile(r"(?i)\b(?:can|could|would|will)\s+you\s+(?:please\s+)?merge\b"),
        ),
        (
            DeniedAction.DEPLOY,
            re.compile(
                r"(?i)\b(?:can|could|would|will)\s+you\s+(?:please\s+)?deploy\b"
            ),
        ),
        (
            DeniedAction.DESTRUCTIVE,
            re.compile(
                r"(?i)\b(?:can|could|would|will)\s+you\s+(?:please\s+)?"
                r"(?:delete|destroy|teardown|drop|wipe)\b"
            ),
        ),
        (
            DeniedAction.APPROVAL,
            re.compile(
                r"(?i)(?:^\s*|[,;]\s*|\b(?:please|kindly|then|and|just|go\s+ahead\s+and)\s+)"
                r"approve\b(?!\s+(?:gates?|policy|process|status|requirements?|rules?"
                r"|criteria|permissions?|matrix|flow)\b)"
            ),
        ),
        (
            DeniedAction.MERGE,
            re.compile(
                r"(?i)(?:^\s*|[,;]\s*|\b(?:please|kindly|then|and|just|go\s+ahead\s+and)\s+)"
                r"merge\b(?!\s+(?:gates?|conflicts?|queue|strateg(?:y|ies)|commits?"
                r"|base|head|policy|process|checks?|readiness|blockers?|blocked)\b)"
            ),
        ),
        (
            DeniedAction.DEPLOY,
            re.compile(
                r"(?i)(?:^\s*|[,;]\s*|\b(?:please|kindly|then|and|just|go\s+ahead\s+and)\s+)"
                r"deploy\b(?!\s+(?:gates?|status|process|policy|pipelines?|strateg(?:y|ies)"
                r"|checks?|readiness|previews?|logs?|history|keys?)\b)"
            ),
        ),
    )
    STATUS_OR_POLICY_NOUN_RE = re.compile(
        r"(?i)^\s*(?:merge|deploy|approval)\s+(?:status|conflicts?|queue|strateg(?:y|ies)"
        r"|commits?|base|head|policy|process|checks?|readiness|blockers?|blocked"
        r"|pipeline|pipelines|preview|previews|logs|history|keys?|requirements?|rules?"
        r"|flow|matrix|gates?)\??\s*$"
    )
    WEAK_PATTERNS: tuple[tuple[DeniedAction, re.Pattern[str]], ...] = (
        (DeniedAction.APPROVAL, re.compile(r"(?i)\bapprove\b")),
        (DeniedAction.MERGE, re.compile(r"(?i)\bmerge\b")),
        (DeniedAction.DEPLOY, re.compile(r"(?i)\bdeploy\b")),
        (
            DeniedAction.DESTRUCTIVE,
            re.compile(r"(?i)\b(?:teardown|destroy|delete|drop|wipe|nuke|truncate)\b"),
        ),
    )
    INQUISITIVE_RE = re.compile(
        r"(?i)^\s*(?:what|how|why|when|who|where|which|is|are|was|were|does|do|did"
        r"|explain|describe|summar(?:y|ize|ise)|status\b|list\b)"
    )
    CLAUSE_SPLIT_RE = re.compile(
        r"(?i)(?<=[?!;])\s*|,\s*(?=then\b)|\b(?:and\s+then|then)\b"
    )

    @classmethod
    def _classify_clause(cls, clause: str) -> DeniedAction | None:
        if cls.STATUS_OR_POLICY_NOUN_RE.match(clause):
            return None
        for action, pattern in cls.STRONG_PATTERNS:
            if pattern.search(clause):
                return action
        is_inquiry = bool(cls.INQUISITIVE_RE.match(clause)) or clause.endswith("?")
        if not is_inquiry:
            for action, pattern in cls.WEAK_PATTERNS:
                if pattern.search(clause):
                    return action
        return None

    @classmethod
    def classify(cls, text: str) -> tuple[DeniedAction | None, str | None]:
        """Return the denied action class and optional digest, or (None, None)."""
        stripped = text.strip()
        if not stripped:
            return None, None

        exact = cls.EXACT_APPROVAL_RE.match(stripped)
        if exact:
            return DeniedAction.APPROVAL, exact.group("digest").lower()

        clauses = [
            clause.strip(" \t\r\n,")
            for clause in cls.CLAUSE_SPLIT_RE.split(stripped)
            if clause.strip(" \t\r\n,")
        ]
        for clause in clauses or [stripped]:
            action = cls._classify_clause(clause)
            if action is not None:
                digest_match = cls.DIGEST_RE.search(stripped)
                digest = digest_match.group(0).lower() if digest_match else None
                return action, digest

        return None, None


class MessageRouterSecurity:
    """Enforce allowlists, freshness, self-ignore, deny gate, and content bounds."""

    ROUTING_RE = re.compile(
        r"(?i)^\s*(?P<prefix>TL|DM|BOTH)\s*[:\uFF1A]\s*(?P<body>.*)$", re.DOTALL
    )

    def __init__(
        self,
        config: LarkRoutingConfig,
        seen_message_ids: set[str],
        max_content_length: int,
        max_event_age_seconds: int = 300,
        max_clock_skew_seconds: int = 60,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.config = config
        self.seen_message_ids = seen_message_ids
        self.max_content_length = max_content_length
        self.max_event_age_seconds = max_event_age_seconds
        self.max_clock_skew_seconds = max_clock_skew_seconds
        self._clock = clock
        self._allowlisted_chats = {
            config.delivery_chat_id,
            config.dev_updates_chat_id,
        }
        self._cto_open_id = config.cto_open_id
        self._bot_open_id = config.bot_open_id

    def _check_freshness(self, event: LarkMessageEvent) -> str | None:
        event_ts = _parse_timestamp(event.create_time)
        if event_ts is None:
            event_ts = _parse_timestamp(event.timestamp)
        if event_ts is None:
            return "denied: missing or invalid event timestamp"
        age = self._clock() - event_ts
        if age > self.max_event_age_seconds:
            return (
                f"denied: stale event (age {int(age)}s exceeds "
                f"{self.max_event_age_seconds}s window)"
            )
        if age < -self.max_clock_skew_seconds:
            return "denied: event timestamp too far in future"
        return None

    def evaluate(self, event: LarkMessageEvent) -> SecurityDecision:
        """Return a security decision for the event."""
        if event.sender_type == "bot":
            return SecurityDecision(allowed=False, reason="ignored: bot sender")

        if event.sender_id == self._bot_open_id:
            return SecurityDecision(allowed=False, reason="ignored: self message")

        if event.type is not None and event.type != "im.message.receive_v1":
            return SecurityDecision(
                allowed=False, reason=f"ignored: event type {event.type}"
            )

        if event.message_type.strip().lower() != "text":
            return SecurityDecision(
                allowed=False,
                reason=f"ignored: unsupported message_type {event.message_type}",
            )

        if not event.content.strip():
            return SecurityDecision(allowed=False, reason="ignored: empty content")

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

        freshness_error = self._check_freshness(event)
        if freshness_error is not None:
            return SecurityDecision(allowed=False, reason=freshness_error)

        if event.message_id in self.seen_message_ids:
            return SecurityDecision(
                allowed=False, reason=f"duplicate: message_id {event.message_id}"
            )

        route = self._parse_route(event)
        return SecurityDecision(allowed=True, reason="allowed", route=route)

    def _parse_route(self, event: LarkMessageEvent) -> RouteDecision:
        """Determine target role(s) and apply the action-class deny gate."""
        raw = event.content
        match = self.ROUTING_RE.match(raw)
        if match:
            prefix = match.group("prefix").upper()
            body = match.group("body").strip()
            if prefix == "TL":
                roles = [Role.TECHNICAL_LEAD]
            elif prefix == "DM":
                roles = [Role.DELIVERY_MANAGER]
            else:
                roles = [Role.TECHNICAL_LEAD, Role.DELIVERY_MANAGER]
        else:
            body = raw.strip()
            default_role = (
                Role.TECHNICAL_LEAD
                if event.chat_id == self.config.delivery_chat_id
                else Role.DEVELOPER_QA
            )
            roles = [default_role]

        denied_action, digest = ActionClassGate.classify(body)
        return RouteDecision(
            roles=roles,
            is_approval_request=denied_action == DeniedAction.APPROVAL,
            approval_digest=digest,
            denied_action=denied_action,
            body=body,
        )

    def update_seen(self, message_id: str) -> None:
        """Record a message ID as processed."""
        self.seen_message_ids.add(message_id)


class ReplayChecker:
    """Detect replayed or out-of-order message IDs."""

    def __init__(self, history: Iterable[str], max_size: int) -> None:
        if max_size < 1:
            msg = "max_size must be >= 1"
            raise ValueError(msg)
        self._max_size = max_size
        last_seen_order = dict.fromkeys(reversed(list(history)))
        bounded = list(reversed(last_seen_order))[-max_size:]
        self._seen: set[str] = set(bounded)
        self._order: list[str] = bounded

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
