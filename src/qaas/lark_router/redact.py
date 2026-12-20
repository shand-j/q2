"""Diagnostic redaction helpers to keep secrets and host paths out of chat/logs."""

from __future__ import annotations

import re
import uuid

_ABSOLUTE_PATH_RE = re.compile(
    r"(?<![\w.])(?:/(?:root|home|Users|tmp|var|etc|opt|srv|private|run)"
    r"|~/.(?:kimi-code|ssh|config|local|cache))(?:/[^\s:\"'`\\]*)?"
)
_KEY_SEP = r"(?:[_-]+|(?-i:(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])))"
_PREFIX_SEGMENTS = rf"(?:[A-Za-z0-9]+{_KEY_SEP})*"
_COMPOUND_PREFIX = rf"(?:[A-Za-z0-9]+{_KEY_SEP})+"
_SECRET_NOUN = (
    r"(?:tokens?|secrets?|passwords?|passwd|pwd|credentials?"
    r"|api[_-]?keys?|apikeys?|private[_-]?keys?|secret[_-]?keys?"
    r"|signing[_-]?keys?|encryption[_-]?keys?|access[_-]?keys?(?:[_-]?id)?"
    r"|ssh[_-]?keys?|passkeys?|authorization)"
)
_SECRET_KEY = rf"(?:{_PREFIX_SEGMENTS}{_SECRET_NOUN}|{_COMPOUND_PREFIX}keys?)"
_COMPOUND_SECRET_KEY = rf"(?:{_COMPOUND_PREFIX}{_SECRET_NOUN}|{_COMPOUND_PREFIX}keys?)"
_SECRET_VALUE = r"(?:\"[^\"]*\"|'[^']*'|[^\s,\"'}]+)"
_SECRET_ARG_VALUE = r"(?:\"[^\"]*\"|'[^']*'|(?!-)[^\s,\"'}]+)"

_SECRET_ASSIGNMENT_RE = re.compile(
    rf"(?i)(?<![A-Za-z0-9])(?P<lead>[\"']?)(?P<key>{_SECRET_KEY})(?P<trail>[\"']?)"
    rf"(?P<sep>\s*[:=]\s*)(?P<val>{_SECRET_VALUE})"
)
_SECRET_ARG_RE = re.compile(
    rf"(?i)(?<![A-Za-z0-9])(?P<lead>[\"']?)"
    rf"(?P<key>--{_SECRET_KEY}|{_COMPOUND_SECRET_KEY})(?P<trail>[\"']?)"
    rf"(?P<sep>[ \t]+)(?P<val>{_SECRET_ARG_VALUE})"
)
_BEARER_RE = re.compile(r"(?i)\b(bearer|basic)\s+[a-z0-9._~+/=-]+")
_TOKEN_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9]{8,}|xox[baprs]-[A-Za-z0-9-]{8,}"
    r"|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b"
)


def _redact_secret_match(match: re.Match[str]) -> str:
    value = match.group("val")
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        replacement = f"{value[0]}<redacted>{value[0]}"
    else:
        replacement = "<redacted>"
    return (
        f"{match.group('lead')}{match.group('key')}"
        f"{match.group('trail')}{match.group('sep')}{replacement}"
    )


def redact_diagnostic(text: str, max_length: int = 500) -> str:
    """Redact filesystem paths and credential-like tokens from diagnostic text."""
    if not text:
        return ""
    redacted = _ABSOLUTE_PATH_RE.sub("<path>", text)
    redacted = _SECRET_ASSIGNMENT_RE.sub(_redact_secret_match, redacted)
    redacted = _SECRET_ARG_RE.sub(_redact_secret_match, redacted)
    redacted = _BEARER_RE.sub(r"\1 <redacted>", redacted)
    redacted = _TOKEN_RE.sub("<redacted>", redacted)
    if len(redacted) > max_length:
        return redacted[:max_length].rstrip() + "...[truncated]"
    return redacted


def new_correlation_id() -> str:
    """Return a short opaque correlation ID safe to share in chat."""
    return uuid.uuid4().hex[:12]
