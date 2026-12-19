"""Diagnostic redaction helpers to keep secrets and host paths out of chat/logs."""

from __future__ import annotations

import re
import uuid

_ABSOLUTE_PATH_RE = re.compile(
    r"(?<![\w.])(?:/(?:root|home|Users|tmp|var|etc|opt|srv|private|run)"
    r"|~/.(?:kimi-code|ssh|config|local|cache))(?:/[^\s:\"'`\\]*)?"
)
_SECRET_ASSIGNMENT_RE = re.compile(
    r"(?i)[\"']?\b(token|secret|password|passwd|api[_-]?key|app_secret"
    r"|private_key|authorization)[\"']?\s*[:=]\s*[\"']?[^\s,\"'}]+"
)
_BEARER_RE = re.compile(r"(?i)\b(bearer|basic)\s+[a-z0-9._~+/=-]+")
_TOKEN_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9]{8,}|xox[baprs]-[A-Za-z0-9-]{8,}"
    r"|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b"
)


def redact_diagnostic(text: str, max_length: int = 500) -> str:
    """Redact filesystem paths and credential-like tokens from diagnostic text."""
    if not text:
        return ""
    redacted = _ABSOLUTE_PATH_RE.sub("<path>", text)
    redacted = _SECRET_ASSIGNMENT_RE.sub(r"\1=<redacted>", redacted)
    redacted = _BEARER_RE.sub(r"\1 <redacted>", redacted)
    redacted = _TOKEN_RE.sub("<redacted>", redacted)
    if len(redacted) > max_length:
        return redacted[:max_length].rstrip() + "...[truncated]"
    return redacted


def new_correlation_id() -> str:
    """Return a short opaque correlation ID safe to share in chat."""
    return uuid.uuid4().hex[:12]
