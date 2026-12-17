"""Post quota scheduling/recovery events to Q2 Delivery via Lark."""

from __future__ import annotations

import re
import subprocess
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from qaas.contracts.redaction import REDACTED, redact_payload, redact_text

_SUPPLEMENTAL_PATTERNS: Final[tuple[tuple[re.Pattern[str], str], ...]] = (
    (
        re.compile(
            r"(?i)\b(authorization\s*:\s*(?:basic|bearer)\s+)"
            r"[A-Za-z0-9._~+/=-]+"
        ),
        rf"\g<1>{REDACTED}",
    ),
    (
        re.compile(r"(?i)\b(basic\s+)[A-Za-z0-9+/=]{8,}"),
        rf"\g<1>{REDACTED}",
    ),
    (
        re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{4,}"),
        rf"\g<1>{REDACTED}",
    ),
    (
        re.compile(
            r"(?i)\b((?:api[_-]?key|access[_-]?token|refresh[_-]?token|"
            r"client[_-]?secret|token|password|passwd|secret)\s*[:=]\s*)"
            r"(?![\"']?(?://|(?:secret|vault|env-ref)://))"
            r"(?:\"[^\"\s]*\"|'[^'\s]*'|[^\s\"';,]+)"
        ),
        rf"\g<1>{REDACTED}",
    ),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b"),
        REDACTED,
    ),
    (
        re.compile(r"\bsk-[A-Za-z0-9_-]{8,}\b"),
        REDACTED,
    ),
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?"
            r"(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|$)"
        ),
        REDACTED,
    ),
)

_ESCAPED_JWT_CANDIDATE_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:\\u[0-9a-fA-F]{4}|[A-Za-z0-9_-]){6,}\."
    r"(?:\\u[0-9a-fA-F]{4}|[A-Za-z0-9_-]){6,}\."
    r"(?:\\u[0-9a-fA-F]{4}|[A-Za-z0-9_-]){6,}"
)
_UNICODE_ESCAPE_RE: Final[re.Pattern[str]] = re.compile(r"\\u([0-9a-fA-F]{4})")
_JWT_RE: Final[re.Pattern[str]] = re.compile(
    r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b"
)


def _redact_escaped_jwt(match: re.Match[str]) -> str:
    """Redact dotted base64url tokens whose characters use JSON unicode escapes."""
    candidate = match.group(0)
    if "\\u" not in candidate:
        return candidate
    decoded = _UNICODE_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 16)), candidate)
    if _JWT_RE.search(decoded):
        return REDACTED
    return candidate


def redact_secret_text(text: str, extra_secrets: Iterable[str] = ()) -> str:
    """Redact credential spans while preserving surrounding diagnostic text."""
    if not isinstance(text, str) or not text:
        return ""
    redacted = redact_text(text, extra_secrets)
    for pattern, replacement in _SUPPLEMENTAL_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return _ESCAPED_JWT_CANDIDATE_RE.sub(_redact_escaped_jwt, redacted)


def _redact_nested_strings(value: Any, secrets: tuple[str, ...]) -> Any:
    """Apply span-level secret redaction to every string in a nested value."""
    if isinstance(value, str):
        return redact_secret_text(value, secrets)
    if isinstance(value, dict):
        return {
            key: _redact_nested_strings(item, secrets) for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_redact_nested_strings(item, secrets) for item in value]
    return value


def redact_result(payload: Any, extra_secrets: Iterable[str] = ()) -> Any:
    """Recursively redact a structured result payload before persistence."""
    secrets = tuple(s for s in extra_secrets if s)
    cleaned = redact_payload(payload, secrets)
    return _redact_nested_strings(cleaned, secrets)


@dataclass
class Notification:
    """A concise notification payload for Q2 Delivery."""

    event_id: str
    title: str
    body: str
    chat_id: str
    thread_id: str | None = None


class LarkNotifier:
    """Send notifications through the official lark-cli bot identity."""

    def __init__(
        self,
        chat_id: str,
        lark_cli: str | Path = "lark-cli",
        extra_secrets: Iterable[str] = (),
    ) -> None:
        """Initialize the notifier with a target chat, CLI path, and secrets."""
        self.chat_id = chat_id
        self.lark_cli = str(lark_cli)
        self.extra_secrets = tuple(s for s in extra_secrets if s)

    def _redact(self, text: str) -> str:
        """Remove credential spans from notification text without truncating."""
        return redact_secret_text(text, self.extra_secrets)

    def send(self, notification: Notification) -> dict[str, Any]:
        """Send a text message to the configured chat.

        Args:
            notification: The notification to send.

        Returns:
            A dictionary with the redacted CLI result and output.
        """
        content = self._redact(f"**{notification.title}**\n\n{notification.body}")
        idempotency_key = re.sub(r"[^A-Za-z0-9_-]", "-", notification.event_id)[:50]
        if notification.thread_id:
            cmd = [
                self.lark_cli,
                "im",
                "+messages-reply",
                "--message-id",
                notification.thread_id,
                "--as",
                "bot",
                "--text",
                content,
            ]
        else:
            cmd = [
                self.lark_cli,
                "im",
                "+messages-send",
                "--as",
                "bot",
                "--chat-id",
                notification.chat_id,
                "--text",
                content,
            ]
        if idempotency_key:
            cmd.extend(["--idempotency-key", idempotency_key])
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            return {
                "event_id": notification.event_id,
                "returncode": result.returncode,
                "stdout": self._redact(result.stdout or ""),
                "stderr": self._redact(result.stderr or ""),
            }
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {
                "event_id": notification.event_id,
                "returncode": -1,
                "error": self._redact(str(exc)),
            }

    def notify_scheduled(
        self,
        event_id: str,
        session_id: str,
        reset_at: str,
        job_id: str,
        usage_percent: float | None = None,
    ) -> dict[str, Any]:
        """Notify Q2 Delivery that a resume has been scheduled."""
        usage_line = (
            f"Current usage: `{usage_percent:.1f}%`.\n"
            if usage_percent is not None
            else ""
        )
        body = (
            f"Session `{session_id}` is quota-paused or approaching a limit.\n"
            f"{usage_line}"
            f"Scheduled resume (reset + jitter): `{reset_at}`.\n"
            f"Resume job: `{job_id}`."
        )
        return self.send(
            Notification(
                event_id=event_id,
                title="Quota recovery: resume scheduled",
                body=body,
                chat_id=self.chat_id,
            )
        )

    def notify_recovered(
        self,
        event_id: str,
        session_id: str,
        job_id: str,
        result: dict[str, Any],
    ) -> dict[str, Any]:
        """Notify Q2 Delivery that a resume job was verified."""
        safe_result = redact_result(result, self.extra_secrets)
        body = (
            f"Session `{session_id}` resume job `{job_id}` verified.\n"
            f"Method: `{safe_result.get('method', 'unknown')}`.\n"
            f"Goal status: `{safe_result.get('goal_status', 'active')}`."
        )
        return self.send(
            Notification(
                event_id=event_id,
                title="Quota recovery: resume verified",
                body=body,
                chat_id=self.chat_id,
            )
        )

    def notify_blocked(
        self,
        event_id: str,
        session_id: str,
        reason: str,
    ) -> dict[str, Any]:
        """Notify Q2 Delivery that recovery is blocked and needs human action."""
        body = f"Session `{session_id}` recovery blocked: {reason}"
        return self.send(
            Notification(
                event_id=event_id,
                title="Quota recovery: blocked",
                body=body,
                chat_id=self.chat_id,
            )
        )
