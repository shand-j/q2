"""Diagnostic redaction helpers to keep secrets and host paths out of chat/logs."""

from __future__ import annotations

import re
import uuid

_ABSOLUTE_PATH_RE = re.compile(
    r"(?<![\w./])(?:/(?:root|home|Users|tmp|var|etc|opt|srv|private|run)"
    r"|~/.(?:kimi-code|ssh|config|local|cache))(?:/[^\s:\"'`\\]*)?"
)
_KEY_TOKEN = r"[A-Za-z0-9_-]{1,128}"
_ESCAPED_QUOTE = r"(?:\\{0,8}[\"'])"
_DOUBLE_QUOTED_VALUE = r'\\{0,8}"(?:\\.|[^"\\\r\n])*(?:\\{0,8}"|(?=\r?\n|$))'
_SINGLE_QUOTED_VALUE = r"\\{0,8}'(?:\\.|[^'\\\r\n])*(?:\\{0,8}'|(?=\r?\n|$))"
_UNQUOTED_VALUE = r"[^\s,\"'}]+"
_ASSIGN_VALUE = rf"(?:{_DOUBLE_QUOTED_VALUE}|{_SINGLE_QUOTED_VALUE}|{_UNQUOTED_VALUE})"
_ARG_VALUE = (
    rf"(?:{_DOUBLE_QUOTED_VALUE}|{_SINGLE_QUOTED_VALUE}|(?!-){_UNQUOTED_VALUE})"
)

_SECRET_ASSIGNMENT_RE = re.compile(
    rf"(?i)(?<![A-Za-z0-9_-])(?P<lead>{_ESCAPED_QUOTE}?)(?P<key>{_KEY_TOKEN})"
    rf"(?P<trail>{_ESCAPED_QUOTE}?)(?P<sep>\s*[:=]\s*)(?P<val>{_ASSIGN_VALUE})"
)
_SECRET_ARG_RE = re.compile(
    rf"(?i)(?<![A-Za-z0-9_-])(?P<lead>{_ESCAPED_QUOTE}?)(?P<key>{_KEY_TOKEN})"
    rf"(?P<trail>{_ESCAPED_QUOTE}?)(?P<sep>[ \t]+)(?P<val>{_ARG_VALUE})"
)
_URL_USERINFO_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9+.-])([a-z][a-z0-9+.-]*://[^/\s:@\"']*):([^/\s@\"']+)@"
)
_DELIMITER_SPLIT_RE = re.compile(r"[_-]+")
_CAMEL_SPLIT_RE = re.compile(r"(?-i:(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z]))")
_BARE_SECRET_WORDS = frozenset(
    {
        "token",
        "tokens",
        "secret",
        "secrets",
        "password",
        "passwords",
        "passwd",
        "pwd",
        "credential",
        "credentials",
        "apikey",
        "apikeys",
        "authorization",
        "passkey",
        "passkeys",
    }
)
_FINAL_SECRET_WORDS = _BARE_SECRET_WORDS | {"key", "keys"}
_JOINED_SECRET_KEYS = frozenset(
    {
        "apikey",
        "apikeys",
        "privatekey",
        "privatekeys",
        "secretkey",
        "secretkeys",
        "signingkey",
        "signingkeys",
        "encryptionkey",
        "encryptionkeys",
        "accesskey",
        "accesskeys",
        "accesskeyid",
        "sshkey",
        "sshkeys",
    }
)
_JOINED_SECRET_SUFFIXES = tuple(sorted(_JOINED_SECRET_KEYS))
_MIXED_CASE_SECRET_SUFFIXES = (
    "token",
    "tokens",
    "secret",
    "secrets",
    "password",
    "passwords",
    "passwd",
    "credential",
    "credentials",
    "apikey",
    "apikeys",
    "authorization",
    "passkey",
    "passkeys",
)
_BEARER_RE = re.compile(r"(?i)\b(bearer|basic)\s+[a-z0-9._~+/=-]+")
_TOKEN_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9]{8,}|xox[baprs]-[A-Za-z0-9-]{8,}"
    r"|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b"
)


def _classify_key(key: str) -> tuple[bool, bool]:
    """Return (is_secret_key, is_compound_or_flag) in linear time."""
    is_flag = key.startswith("--")
    normalized = key[2:] if is_flag else key
    if not normalized:
        return False, is_flag
    segments = [seg for seg in _DELIMITER_SPLIT_RE.split(normalized) if seg]
    if len(segments) >= 2:
        lowered_segments = [seg.lower() for seg in segments]
        last_words = [w.lower() for w in _CAMEL_SPLIT_RE.split(segments[-1]) if w]
        joined = "".join(lowered_segments)
        is_secret = (
            lowered_segments[-1] in _FINAL_SECRET_WORDS
            or (len(last_words) >= 2 and last_words[-1] in _FINAL_SECRET_WORDS)
            or joined.endswith(_JOINED_SECRET_SUFFIXES)
        )
        return is_secret, True
    words = [w.lower() for w in _CAMEL_SPLIT_RE.split(normalized) if w]
    lowered = normalized.lower()
    if len(words) >= 2 and words[-1] in _FINAL_SECRET_WORDS:
        return True, True
    if lowered in _BARE_SECRET_WORDS or lowered in _JOINED_SECRET_KEYS:
        return True, len(words) >= 2 or is_flag
    if normalized != lowered and lowered.endswith(
        _MIXED_CASE_SECRET_SUFFIXES + _JOINED_SECRET_SUFFIXES
    ):
        return True, True
    return False, is_flag


def _format_redacted_secret(match: re.Match[str]) -> str:
    value = match.group("val")
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        replacement = f"{value[0]}<redacted>{value[0]}"
    else:
        replacement = "<redacted>"
    return (
        f"{match.group('lead')}{match.group('key')}{match.group('trail')}"
        f"{match.group('sep')}{replacement}"
    )


def _sub_secret_assignments(text: str) -> str:
    parts: list[str] = []
    pos = 0
    while True:
        match = _SECRET_ASSIGNMENT_RE.search(text, pos)
        if match is None:
            parts.append(text[pos:])
            break
        is_secret, _ = _classify_key(match.group("key"))
        parts.append(text[pos : match.start()])
        if is_secret:
            parts.append(_format_redacted_secret(match))
            pos = match.end()
        else:
            parts.append(text[match.start() : match.start("val")])
            pos = match.start("val")
    return "".join(parts)


def _sub_secret_args(text: str) -> str:
    parts: list[str] = []
    pos = 0
    while True:
        match = _SECRET_ARG_RE.search(text, pos)
        if match is None:
            parts.append(text[pos:])
            break
        is_secret, is_compound_or_flag = _classify_key(match.group("key"))
        if is_secret and is_compound_or_flag:
            parts.append(text[pos : match.start()])
            parts.append(_format_redacted_secret(match))
            pos = match.end()
        else:
            parts.append(text[pos : match.start("val")])
            pos = match.start("val")
    return "".join(parts)


def redact_diagnostic(text: str, max_length: int = 500) -> str:
    """Redact filesystem paths and credential-like tokens from diagnostic text."""
    if not text:
        return ""
    redacted = _URL_USERINFO_RE.sub(r"\1:<redacted>@", text)
    redacted = _ABSOLUTE_PATH_RE.sub("<path>", redacted)
    redacted = _sub_secret_assignments(redacted)
    redacted = _sub_secret_args(redacted)
    redacted = _BEARER_RE.sub(r"\1 <redacted>", redacted)
    redacted = _TOKEN_RE.sub("<redacted>", redacted)
    if len(redacted) > max_length:
        return redacted[:max_length].rstrip() + "...[truncated]"
    return redacted


def new_correlation_id() -> str:
    """Return a short opaque correlation ID safe to share in chat."""
    return uuid.uuid4().hex[:12]
