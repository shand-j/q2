"""Hostile-artifact inspection, sanitization, secret redaction, and safe headers.

Implements INV-007, FR-005-05, and FR-005-09: all uploaded bytes are untrusted.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import re
import stat
import struct
import tarfile
import tempfile
import zipfile
import zlib
from collections.abc import AsyncIterator
from pathlib import PurePosixPath
from typing import Any, Literal
from urllib.parse import quote, urlsplit

import nh3
from pydantic import BaseModel, ConfigDict, Field

from qaas.contracts.canonical import sha256_digest
from qaas.contracts.common import DataClassification
from qaas.contracts.redaction import (
    REDACTED,
    TOKEN_VALUE_PATTERNS,
    collect_literal_secrets,
    is_sensitive_key,
    redact_text,
)
from qaas.evidence.errors import (
    ArtifactTooLargeError,
    DigestMismatchError,
    HostileArtifactError,
    UnsupportedMediaTypeError,
)
from qaas.evidence.models import DefectAction, DefectSeverity, DefectType
from qaas.evidence.specs import ArtifactUploadSpec

DEFAULT_MAX_ARTIFACT_BYTES = 256 * 1024 * 1024
SPOOL_MEMORY_BYTES = 8 * 1024 * 1024
DEFAULT_ALLOWED_MEDIA_TYPES = frozenset(
    {
        "text/plain",
        "text/html",
        "text/csv",
        "text/markdown",
        "text/xml",
        "application/json",
        "application/x-ndjson",
        "application/xml",
        "image/png",
        "image/jpeg",
        "image/webp",
        "application/zip",
        "application/gzip",
        "application/x-gzip",
        "application/x-tar",
        "application/octet-stream",
    }
)
TEXT_MEDIA_TYPES = frozenset(
    {
        "text/plain",
        "text/html",
        "text/csv",
        "text/markdown",
        "text/xml",
        "application/json",
        "application/x-ndjson",
        "application/xml",
    }
)
INLINE_SAFE_MEDIA_TYPES = frozenset(
    {"text/plain", "text/html", "image/png", "image/jpeg", "image/webp"}
)
ARCHIVE_SUFFIXES = (".zip", ".gz", ".gzip", ".tgz", ".tar")

ALLOWED_HTML_TAGS = frozenset(
    {
        "a",
        "abbr",
        "article",
        "aside",
        "b",
        "blockquote",
        "br",
        "caption",
        "code",
        "col",
        "colgroup",
        "dd",
        "details",
        "dfn",
        "div",
        "dl",
        "dt",
        "em",
        "figcaption",
        "figure",
        "footer",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "header",
        "hr",
        "i",
        "img",
        "kbd",
        "li",
        "main",
        "mark",
        "ol",
        "p",
        "pre",
        "q",
        "s",
        "samp",
        "section",
        "small",
        "span",
        "strong",
        "sub",
        "summary",
        "sup",
        "table",
        "tbody",
        "td",
        "tfoot",
        "th",
        "thead",
        "time",
        "tr",
        "u",
        "ul",
        "var",
    }
)
CLEAN_CONTENT_TAGS = frozenset(
    {
        "script",
        "style",
        "iframe",
        "frame",
        "frameset",
        "object",
        "embed",
        "applet",
        "svg",
        "math",
        "template",
        "noscript",
        "textarea",
        "select",
        "option",
        "portal",
    }
)
ALLOWED_HTML_ATTRIBUTES: dict[str, set[str]] = {
    "a": {"href", "title"},
    "img": {"alt", "width", "height"},
    "td": {"colspan", "rowspan", "headers"},
    "th": {"colspan", "rowspan", "scope", "headers"},
    "ol": {"start", "reversed", "type"},
    "details": {"open"},
    "blockquote": {"cite"},
    "q": {"cite"},
    "time": {"datetime"},
    "col": {"span"},
    "colgroup": {"span"},
    "*": {"title", "lang", "dir"},
}

_EXEC_MAGIC: tuple[tuple[bytes, str], ...] = (
    (b"\x7fELF", "elf"),
    (b"MZ", "pe-dos"),
    (b"\xfe\xed\xfa\xce", "mach-o"),
    (b"\xfe\xed\xfa\xcf", "mach-o"),
    (b"\xce\xfa\xed\xfe", "mach-o"),
    (b"\xcf\xfa\xed\xfe", "mach-o"),
    (b"\xca\xfe\xba\xbe", "mach-o-or-java-class"),
    (b"\xbe\xba\xfe\xca", "mach-o-or-java-class"),
    (b"\x00asm", "wasm"),
    (b"\xef\xbb\xbf#!", "shebang-script"),
    (b"#!", "shebang-script"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole2-compound"),
)
_RASTER_MAGIC: dict[str, tuple[bytes, ...]] = {
    "image/png": (b"\x89PNG\r\n\x1a\n",),
    "image/jpeg": (b"\xff\xd8\xff",),
    "image/webp": (b"RIFF",),
}
_TOKEN_ASSIGNMENT_RE = re.compile(
    r"(?i)\b(api[_-]?key|client[_-]?secret|secret[_-]?key|access[_-]?token|"
    r"auth[_-]?token|password|passwd|authorization|cookie)\b"
    r"(\s*[:=]\s*)([\"']?)(?!\[REDACTED\]|secret://|vault://|env-ref://)"
    r"([^\s\"']{6,})\3",
    re.ASCII,
)
_URL_PASSWORD_RE = re.compile(
    r"\b(postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps)"
    r"://([^\s:/@]+):([^\s/@]+)@",
    re.ASCII,
)
_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b", re.ASCII
)
_BASIC_RE = re.compile(r"\bBasic\s+[A-Za-z0-9+/=]{8,}\b", re.ASCII)
_SYNTHETIC_TOKEN_RE = re.compile(r"\bsk-synthetic-[A-Za-z0-9_-]{4,}\b", re.ASCII)
_ASCII_TOKEN_VALUE_PATTERNS = tuple(
    re.compile(pattern.pattern, (pattern.flags & ~re.UNICODE) | re.ASCII)
    for pattern in TOKEN_VALUE_PATTERNS
)


class DefectFinding(BaseModel):
    """One redacted safety finding produced during artifact inspection."""

    model_config = ConfigDict(extra="forbid")

    defect_type: DefectType
    severity: DefectSeverity
    action: DefectAction
    detail: dict[str, Any] = Field(default_factory=dict)


class SafetyPolicy(BaseModel):
    """Configurable hostile-content, archive, secret, and origin controls."""

    model_config = ConfigDict(extra="forbid")

    max_artifact_bytes: int = Field(default=DEFAULT_MAX_ARTIFACT_BYTES, ge=1)
    allowed_media_types: frozenset[str] = DEFAULT_ALLOWED_MEDIA_TYPES
    forbidden_classifications: frozenset[DataClassification] = frozenset(
        {DataClassification.CONFIDENTIAL, DataClassification.RESTRICTED}
    )
    secret_action: Literal["redact", "quarantine"] = "redact"
    max_archive_entries: int = Field(default=4096, ge=1)
    max_uncompressed_bytes: int = Field(default=256 * 1024 * 1024, ge=1)
    max_single_entry_bytes: int = Field(default=128 * 1024 * 1024, ge=1)
    max_expansion_ratio: float = Field(default=100.0, gt=1.0)
    max_archive_depth: int = Field(default=2, ge=0, le=8)
    max_scan_member_bytes: int = Field(default=32 * 1024 * 1024, ge=1)
    min_ratio_check_bytes: int = Field(default=1024, ge=0)
    artifact_origin: str = "https://artifacts.instance.local"
    allow_inline_preview: bool = True


class ArchiveScanResult(BaseModel):
    """Outcome of bounded archive member scanning and optional redaction repack."""

    model_config = ConfigDict(extra="forbid")

    data: bytes
    changed: bool = False
    findings: list[DefectFinding] = Field(default_factory=list)
    quarantined: bool = False
    quarantine_reason: str | None = None


class InspectionResult(BaseModel):
    """Outcome of hostile-content inspection over a digest-verified upload."""

    model_config = ConfigDict(extra="forbid")

    content: bytes
    original_size_bytes: int = Field(ge=0)
    original_digest: str
    stored_size_bytes: int = Field(ge=0)
    stored_digest: str
    media_type: str
    disposition: Literal["inline", "attachment"]
    findings: list[DefectFinding] = Field(default_factory=list)
    quarantined: bool = False
    quarantine_reason: str | None = None


def _html_attribute_filter(tag: str, attr: str, value: str) -> str | None:
    if attr.lower().startswith("on") or attr.lower() in {
        "style",
        "srcdoc",
        "src",
        "srcset",
        "formaction",
        "action",
        "xlink:href",
        "http-equiv",
    }:
        return None
    if attr in {"href", "cite"}:
        stripped = value.strip()
        if stripped.startswith("#"):
            return stripped
        parts = urlsplit(stripped)
        if parts.scheme.lower() in {"http", "https"} and parts.netloc:
            return stripped
        if not parts.scheme and not stripped.startswith("//") and "\\" not in stripped:
            return stripped
        return None
    return value


def sanitize_html(html_text: str) -> tuple[str, bool]:
    """Sanitize HTML with ``nh3``, removing scripts, iframes, and external loads."""
    cleaned = nh3.clean(
        html_text,
        tags=set(ALLOWED_HTML_TAGS),
        clean_content_tags=set(CLEAN_CONTENT_TAGS),
        attributes={k: set(v) for k, v in ALLOWED_HTML_ATTRIBUTES.items()},
        attribute_filter=_html_attribute_filter,
        strip_comments=True,
        link_rel="noopener noreferrer nofollow",
        url_schemes={"http", "https"},
    )
    return cleaned, cleaned != html_text


def _looks_like_secret_value(value: str) -> bool:
    if (
        not value
        or value == REDACTED
        or value.startswith(("secret://", "vault://", "env-ref://"))
    ):
        return False
    if value.lower() in {"true", "false", "null", "none", "0", "1", "***"}:
        return False
    return not (value.isdigit() and len(value) <= 6)


def _redact_structured_json(text: str) -> tuple[str, list[str]]:
    try:
        parsed = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return text, []
    secrets = collect_literal_secrets(parsed)
    hits: set[str] = set()
    if secrets:
        hits.add("sensitive_json_field")

    def _walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if isinstance(key, str) and is_sensitive_key(key):
                    hits.add("sensitive_json_field")
                _walk(value)
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    _walk(parsed)
    redacted_obj = _redact_json_strings(parsed, secrets)
    rendered = json.dumps(redacted_obj, indent=2, sort_keys=True, ensure_ascii=False)
    if text.endswith("\n"):
        rendered += "\n"
    return rendered, sorted(hits)


def _redact_json_strings(node: Any, secrets: set[str]) -> Any:
    if isinstance(node, dict):
        result: dict[Any, Any] = {}
        for key, value in node.items():
            if isinstance(key, str) and is_sensitive_key(key):
                if isinstance(value, str) and value.startswith(
                    ("secret://", "vault://", "env-ref://")
                ):
                    result[key] = value
                elif isinstance(value, str):
                    result[key] = redact_text(value, secrets) if not value else REDACTED
                elif isinstance(value, (dict, list)):
                    result[key] = (
                        REDACTED if value else _redact_json_strings(value, secrets)
                    )
                elif isinstance(value, (int, float)) and not isinstance(value, bool):
                    result[key] = REDACTED
                else:
                    result[key] = value
            else:
                result[key] = _redact_json_strings(value, secrets)
        return result
    if isinstance(node, list):
        return [_redact_json_strings(item, secrets) for item in node]
    if isinstance(node, str):
        return redact_text(node, secrets)
    return node


def redact_diagnostic(text: str) -> str:
    """Redact credential patterns and assignments from diagnostic/error text."""
    cleaned, _ = redact_secrets(text, media_type="text/plain")
    return cleaned


def _safe_label(value: str) -> str:
    return redact_diagnostic(value)[:256]


def redact_secrets(text: str, *, media_type: str) -> tuple[str, list[str]]:
    """Redact credentials from text/JSON without recording raw secret values."""
    hits: list[str] = []
    working = text
    if media_type in {"application/json", "application/x-ndjson"}:
        if media_type == "application/x-ndjson":
            lines: list[str] = []
            for line in working.splitlines():
                if line.strip():
                    cleaned_line, line_hits = _redact_structured_json(line)
                    lines.append(cleaned_line)
                    hits.extend(line_hits)
                else:
                    lines.append(line)
            working = "\n".join(lines) + ("\n" if working.endswith("\n") else "")
        else:
            working, json_hits = _redact_structured_json(working)
            hits.extend(json_hits)

    for index, pattern in enumerate(_ASCII_TOKEN_VALUE_PATTERNS):
        if pattern.search(working):
            hits.append(f"token_pattern_{index}")
        working = pattern.sub(REDACTED, working)

    for name, pattern in (
        ("synthetic_token", _SYNTHETIC_TOKEN_RE),
        ("jwt", _JWT_RE),
        ("basic_auth", _BASIC_RE),
    ):
        if pattern.search(working):
            hits.append(name)
        working = pattern.sub(REDACTED, working)

    def _replace_url_password(match: re.Match[str]) -> str:
        if not _looks_like_secret_value(match.group(3)):
            return match.group(0)
        hits.append("url_password")
        return f"{match.group(1)}://{match.group(2)}:{REDACTED}@"

    working = _URL_PASSWORD_RE.sub(_replace_url_password, working)

    def _replace_assignment(match: re.Match[str]) -> str:
        if not _looks_like_secret_value(match.group(4)):
            return match.group(0)
        hits.append("credential_assignment")
        quote_char = match.group(3)
        return f"{match.group(1)}{match.group(2)}{quote_char}{REDACTED}{quote_char}"

    working = _TOKEN_ASSIGNMENT_RE.sub(_replace_assignment, working)
    working = redact_text(working)
    return working, sorted(set(hits))


def _check_path_traversal(name: str) -> None:
    if (
        not name
        or "\x00" in name
        or "\\" in name
        or name.startswith("/")
        or re.match(r"^[A-Za-z]:", name)
        or any(part == ".." for part in PurePosixPath(name).parts)
    ):
        safe = redact_diagnostic(name)[:256]
        msg = f"archive entry path traversal rejected: {safe!r}"
        raise HostileArtifactError(msg, code="archive_traversal")


def _is_archive_name(name: str) -> bool:
    lowered = name.lower()
    return lowered.endswith(ARCHIVE_SUFFIXES)


def _looks_like_archive(data: bytes | bytearray) -> bool:
    raw = bytes(data)
    return raw.startswith((b"PK\x03\x04", b"PK\x05\x06", b"\x1f\x8b")) or (
        len(raw) > 262 and raw[257:262] == b"ustar"
    )


def _check_expansion(
    uncompressed: int, compressed: int, policy: SafetyPolicy, kind: str
) -> None:
    if uncompressed > policy.max_uncompressed_bytes:
        msg = (
            f"{kind} expands to {uncompressed} bytes "
            f"(limit {policy.max_uncompressed_bytes})"
        )
        raise HostileArtifactError(msg, code="archive_bomb")
    if uncompressed >= policy.min_ratio_check_bytes:
        ratio = uncompressed / max(compressed, 1)
        if ratio > policy.max_expansion_ratio:
            msg = (
                f"{kind} expansion ratio {ratio:.1f} "
                f"exceeds {policy.max_expansion_ratio}"
            )
            raise HostileArtifactError(msg, code="archive_bomb")


def _member_media_type(name: str) -> str:
    lowered = name.lower()
    if lowered.endswith(".har") or lowered.endswith(".json"):
        return "application/json"
    if lowered.endswith(".ndjson"):
        return "application/x-ndjson"
    if lowered.endswith(".xml"):
        return "application/xml"
    return "text/plain"


def _is_known_raster(data: bytes) -> bool:
    if data.startswith(b"\x89PNG\r\n\x1a\n") or data.startswith(b"\xff\xd8\xff"):
        return True
    return len(data) >= 12 and data.startswith(b"RIFF") and data[8:12] == b"WEBP"


def _is_printable_text(text: str) -> bool:
    return "\x00" not in text and not any(
        ord(ch) < 0x20 and ch not in "\r\n\t" for ch in text
    )


def _decode_archive_text(content: bytes) -> tuple[str, str] | None:
    if content.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            text = content.decode("utf-16")
        except UnicodeDecodeError:
            return None
        return (text, "utf-16") if _is_printable_text(text) else None
    if b"\x00" in content:
        sample = content[:4096]
        odd_nulls = sample[1::2].count(0)
        even_nulls = sample[0::2].count(0)
        for encoding, null_count, other_count in (
            ("utf-16-le", odd_nulls, even_nulls),
            ("utf-16-be", even_nulls, odd_nulls),
        ):
            if null_count >= max(2, len(sample) // 8) and other_count == 0:
                try:
                    text = content.decode(encoding)
                except UnicodeDecodeError:
                    continue
                if _is_printable_text(text):
                    return text, encoding
        return None
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None
    return (text, "utf-8") if _is_printable_text(text) else None


def _scan_archive_member(
    name: str,
    content: bytes,
    policy: SafetyPolicy,
    depth: int,
    *,
    archive_digest: str,
) -> tuple[bytes, list[DefectFinding], bool, str | None]:
    """Scan one bounded archive member for secrets, recursing into nested archives."""
    safe_name = redact_diagnostic(name)[:256]
    if _looks_like_archive(content):
        if depth >= policy.max_archive_depth:
            msg = (
                f"nested archive {safe_name!r} exceeds "
                f"max depth {policy.max_archive_depth}"
            )
            raise HostileArtifactError(msg, code="archive_bomb")
        if len(content) > policy.max_scan_member_bytes:
            finding = DefectFinding(
                defect_type=DefectType.UNSCANNED_ARCHIVE_MEMBER,
                severity=DefectSeverity.CRITICAL,
                action=DefectAction.QUARANTINED,
                detail={
                    "member": safe_name,
                    "archive_digest": archive_digest,
                    "reason": "nested_archive_exceeds_scan_bound",
                    "size_bytes": len(content),
                },
            )
            return content, [finding], True, "unscanned_archive_member"
        nested = _inspect_archive(
            content, _sniff_archive_kind(content), policy, depth + 1, safe_name
        )
        return (
            nested.data,
            nested.findings,
            nested.quarantined,
            nested.quarantine_reason,
        )

    if len(content) > policy.max_scan_member_bytes:
        finding = DefectFinding(
            defect_type=DefectType.UNSCANNED_ARCHIVE_MEMBER,
            severity=DefectSeverity.CRITICAL,
            action=DefectAction.QUARANTINED,
            detail={
                "member": safe_name,
                "archive_digest": archive_digest,
                "reason": "member_exceeds_scan_bound",
                "size_bytes": len(content),
            },
        )
        return content, [finding], True, "unscanned_archive_member"

    executable = _detect_executable(content)
    if executable:
        msg = f"executable signature {executable} in archive member {safe_name!r}"
        raise HostileArtifactError(msg, code="disguised_executable")

    if _is_known_raster(content):
        if content.startswith(b"\x89PNG\r\n\x1a\n"):
            _validate_png(content)
        if _has_binary_token(content):
            finding = DefectFinding(
                defect_type=DefectType.SECRET_DETECTED,
                severity=DefectSeverity.CRITICAL,
                action=DefectAction.QUARANTINED,
                detail={
                    "member": safe_name,
                    "archive_digest": archive_digest,
                    "patterns": ["binary_credential_pattern"],
                },
            )
            return content, [finding], True, "secret_detected"
        return content, [], False, None

    decoded = _decode_archive_text(content)
    if decoded is not None:
        text, source_encoding = decoded
        redacted, hits = redact_secrets(text, media_type=_member_media_type(name))
        if hits:
            detail: dict[str, Any] = {
                "member": safe_name,
                "archive_digest": archive_digest,
                "patterns": hits,
            }
            if source_encoding != "utf-8":
                detail["source_encoding"] = source_encoding
            if policy.secret_action == "quarantine":
                finding = DefectFinding(
                    defect_type=DefectType.SECRET_DETECTED,
                    severity=DefectSeverity.CRITICAL,
                    action=DefectAction.QUARANTINED,
                    detail=detail,
                )
                return content, [finding], True, "secret_detected"
            redacted_bytes = redacted.encode("utf-8")
            if not _has_binary_token(redacted_bytes):
                finding = DefectFinding(
                    defect_type=DefectType.SECRET_DETECTED,
                    severity=DefectSeverity.CRITICAL,
                    action=DefectAction.REDACTED,
                    detail=detail,
                )
                return redacted_bytes, [finding], False, None
        if _has_binary_token(content):
            finding = DefectFinding(
                defect_type=DefectType.SECRET_DETECTED,
                severity=DefectSeverity.CRITICAL,
                action=DefectAction.QUARANTINED,
                detail={
                    "member": safe_name,
                    "archive_digest": archive_digest,
                    "patterns": ["binary_credential_pattern"],
                },
            )
            return content, [finding], True, "secret_detected"
        return content, [], False, None

    if _has_binary_token(content):
        finding = DefectFinding(
            defect_type=DefectType.SECRET_DETECTED,
            severity=DefectSeverity.CRITICAL,
            action=DefectAction.QUARANTINED,
            detail={
                "member": safe_name,
                "archive_digest": archive_digest,
                "patterns": ["binary_credential_pattern"],
            },
        )
        return content, [finding], True, "secret_detected"
    return content, [], False, None


def _has_private_key(data: bytes) -> bool:
    return b"-----BEGIN " in data and b"PRIVATE KEY-----" in data


def _has_binary_token(data: bytes) -> bool:
    if _has_private_key(data):
        return True
    sample = data.decode("latin-1")
    if any(pattern.search(sample) for pattern in _ASCII_TOKEN_VALUE_PATTERNS):
        return True
    if (
        _SYNTHETIC_TOKEN_RE.search(sample)
        or _JWT_RE.search(sample)
        or _BASIC_RE.search(sample)
    ):
        return True
    if b"\x00" in data:
        for encoding in ("utf-16-le", "utf-16-be"):
            decoded = data.decode(encoding, errors="ignore")
            if any(pattern.search(decoded) for pattern in _ASCII_TOKEN_VALUE_PATTERNS):
                return True
    return False


def _validate_png(data: bytes) -> None:
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        msg = "invalid PNG signature"
        raise HostileArtifactError(msg, code="mime_mismatch")
    pos = 8
    seen_ihdr = False
    seen_idat = False
    seen_iend = False
    chunks = 0
    valid_depths: dict[int, frozenset[int]] = {
        0: frozenset({1, 2, 4, 8, 16}),
        2: frozenset({8, 16}),
        3: frozenset({1, 2, 4, 8}),
        4: frozenset({8, 16}),
        6: frozenset({8, 16}),
    }
    while pos < len(data):
        if seen_iend:
            msg = "trailing data after PNG IEND chunk"
            raise HostileArtifactError(msg, code="mime_mismatch")
        if pos + 12 > len(data):
            msg = "truncated PNG chunk"
            raise HostileArtifactError(msg, code="mime_mismatch")
        length = int.from_bytes(data[pos : pos + 4], "big")
        kind = data[pos + 4 : pos + 8]
        end = pos + 12 + length
        if end > len(data) or re.fullmatch(rb"[A-Za-z]{4}", kind) is None:
            msg = "invalid PNG chunk bounds or type"
            raise HostileArtifactError(msg, code="mime_mismatch")
        body = data[pos + 8 : pos + 8 + length]
        crc = int.from_bytes(data[pos + 8 + length : end], "big")
        if (zlib.crc32(kind + body) & 0xFFFFFFFF) != crc:
            msg = "PNG chunk CRC mismatch"
            raise HostileArtifactError(msg, code="mime_mismatch")
        if not seen_ihdr:
            if kind != b"IHDR" or length != 13:
                msg = "PNG must begin with a 13-byte IHDR chunk"
                raise HostileArtifactError(msg, code="mime_mismatch")
            width, height, depth, color, comp, filt, interlace = struct.unpack(
                ">IIBBBBB", body
            )
            if (
                not (1 <= width <= 0x7FFFFFFF and 1 <= height <= 0x7FFFFFFF)
                or depth not in valid_depths.get(color, frozenset())
                or comp != 0
                or filt != 0
                or interlace not in (0, 1)
            ):
                msg = "invalid PNG IHDR parameters"
                raise HostileArtifactError(msg, code="mime_mismatch")
            seen_ihdr = True
        elif kind == b"IHDR":
            msg = "duplicate PNG IHDR chunk"
            raise HostileArtifactError(msg, code="mime_mismatch")
        elif kind == b"IDAT":
            seen_idat = True
        elif kind == b"IEND":
            if length != 0 or not seen_idat:
                msg = "invalid PNG IEND chunk"
                raise HostileArtifactError(msg, code="mime_mismatch")
            seen_iend = True
        chunks += 1
        if chunks > 100_000:
            msg = "PNG exceeds chunk count limit"
            raise HostileArtifactError(msg, code="archive_bomb")
        pos = end
    if not (seen_ihdr and seen_idat and seen_iend):
        msg = "incomplete PNG structure"
        raise HostileArtifactError(msg, code="mime_mismatch")


def _sniff_archive_kind(data: bytes) -> str:
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return "application/zip"
    if data.startswith(b"\x1f\x8b"):
        return "application/gzip"
    return "application/x-tar"


def _inspect_archive(
    data: bytes, media_type: str, policy: SafetyPolicy, depth: int, member_name: str
) -> ArchiveScanResult:
    if media_type == "application/zip":
        return _inspect_zip(data, policy, depth)
    if media_type == "application/gzip":
        return _inspect_gzip(data, policy, depth, member_name)
    return _inspect_tar(data, policy, depth)


def _repack_zip(members: list[tuple[str, bytes, bool]], policy: SafetyPolicy) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, content, is_dir in members:
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = (0o40755 if is_dir else 0o600) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, b"" if is_dir else content)
    repacked = buffer.getvalue()
    if len(repacked) > policy.max_artifact_bytes:
        msg = "repacked zip exceeds max_artifact_bytes"
        raise ArtifactTooLargeError(msg)
    return repacked


def _inspect_zip(data: bytes, policy: SafetyPolicy, depth: int) -> ArchiveScanResult:
    archive_digest = sha256_digest(data)
    eocd_pos = data.rfind(b"PK\x05\x06")
    if eocd_pos < 0 or eocd_pos + 22 > len(data):
        msg = "missing or truncated ZIP EOCD record"
        raise HostileArtifactError(msg, code="mime_mismatch")
    comment_len = int.from_bytes(data[eocd_pos + 20 : eocd_pos + 22], "little")
    cd_size = int.from_bytes(data[eocd_pos + 12 : eocd_pos + 16], "little")
    cd_offset = int.from_bytes(data[eocd_pos + 16 : eocd_pos + 20], "little")
    if eocd_pos + 22 + comment_len != len(data):
        msg = "trailing data after ZIP EOCD record"
        raise HostileArtifactError(msg, code="mime_mismatch")
    if cd_offset + cd_size != eocd_pos:
        msg = "ZIP central directory offsets do not match EOCD"
        raise HostileArtifactError(msg, code="mime_mismatch")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
            if len(infos) > policy.max_archive_entries:
                msg = (
                    f"zip has {len(infos)} entries (limit {policy.max_archive_entries})"
                )
                raise HostileArtifactError(msg, code="archive_bomb")
            total_uncompressed = 0
            total_compressed = 0
            for info in infos:
                _check_path_traversal(info.filename)
                if info.flag_bits & 0x1:
                    msg = (
                        f"encrypted zip entry rejected: {_safe_label(info.filename)!r}"
                    )
                    raise HostileArtifactError(msg, code="archive_bomb")
                mode = (info.external_attr >> 16) & 0xFFFF
                file_type = stat.S_IFMT(mode)
                if file_type == stat.S_IFLNK:
                    msg = f"zip symlink rejected: {_safe_label(info.filename)!r}"
                    raise HostileArtifactError(msg, code="archive_traversal")
                if file_type not in (0, stat.S_IFREG, stat.S_IFDIR):
                    msg = f"zip special file rejected: {_safe_label(info.filename)!r}"
                    raise HostileArtifactError(msg, code="archive_traversal")
                if info.is_dir():
                    continue
                if info.file_size > policy.max_single_entry_bytes:
                    msg = (
                        f"zip entry {_safe_label(info.filename)!r} "
                        "exceeds single-entry limit"
                    )
                    raise HostileArtifactError(msg, code="archive_bomb")
                total_uncompressed += info.file_size
                total_compressed += max(info.compress_size, 1)
                _check_expansion(
                    total_uncompressed, max(len(data), total_compressed), policy, "zip"
                )
            _check_expansion(
                total_uncompressed, max(len(data), total_compressed), policy, "zip"
            )
            actual_total = 0
            members: list[tuple[str, bytes, bool]] = []
            findings: list[DefectFinding] = []
            changed = False
            for info in infos:
                if info.is_dir():
                    members.append((info.filename, b"", True))
                    continue
                chunks: list[bytes] = []
                entry_size = 0
                with archive.open(info) as stream:
                    while True:
                        chunk = stream.read(64 * 1024)
                        if not chunk:
                            break
                        entry_size += len(chunk)
                        actual_total += len(chunk)
                        if entry_size > policy.max_single_entry_bytes:
                            msg = (
                                f"zip entry {_safe_label(info.filename)!r} "
                                "exceeds single-entry limit"
                            )
                            raise HostileArtifactError(msg, code="archive_bomb")
                        _check_expansion(
                            actual_total,
                            max(len(data), total_compressed),
                            policy,
                            "zip",
                        )
                        chunks.append(chunk)
                content = b"".join(chunks)
                new_content, member_findings, quarantined, reason = (
                    _scan_archive_member(
                        info.filename,
                        content,
                        policy,
                        depth,
                        archive_digest=archive_digest,
                    )
                )
                findings.extend(member_findings)
                if quarantined:
                    return ArchiveScanResult(
                        data=data,
                        findings=findings,
                        quarantined=True,
                        quarantine_reason=reason,
                    )
                if new_content != content:
                    changed = True
                members.append((info.filename, new_content, False))
    except zipfile.BadZipFile as exc:
        msg = "corrupt or invalid zip archive"
        raise HostileArtifactError(msg, code="mime_mismatch") from exc
    except NotImplementedError as exc:
        msg = "unsupported zip compression method"
        raise HostileArtifactError(msg, code="archive_bomb") from exc
    except RuntimeError as exc:
        msg = "encrypted or unreadable zip entry"
        raise HostileArtifactError(msg, code="archive_bomb") from exc
    if changed:
        return ArchiveScanResult(
            data=_repack_zip(members, policy), changed=True, findings=findings
        )
    return ArchiveScanResult(data=data, findings=findings)


def _inspect_gzip(
    data: bytes, policy: SafetyPolicy, depth: int, member_name: str
) -> ArchiveScanResult:
    archive_digest = sha256_digest(data)
    total_out = 0
    remaining = data
    payloads: list[bytes] = []
    member_count = 0
    try:
        while remaining:
            member_count += 1
            if member_count > policy.max_archive_entries:
                msg = f"gzip exceeds {policy.max_archive_entries} entries"
                raise HostileArtifactError(msg, code="archive_bomb")
            decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
            member_out = bytearray()
            offset = 0
            while offset < len(remaining) or decompressor.unconsumed_tail:
                chunk = remaining[offset : offset + 64 * 1024]
                offset += len(chunk)
                pending = chunk
                while pending:
                    out = decompressor.decompress(pending, 64 * 1024)
                    total_out += len(out)
                    member_out.extend(out)
                    _check_expansion(total_out, len(data), policy, "gzip")
                    pending = decompressor.unconsumed_tail
                    if not pending:
                        break
            if decompressor.eof:
                payloads.append(bytes(member_out))
                remaining = decompressor.unused_data
                if remaining.startswith(b"\x1f\x8b"):
                    continue
                if remaining.strip(b"\x00"):
                    msg = "trailing non-gzip data after gzip stream"
                    raise HostileArtifactError(msg, code="mime_mismatch")
                break
            if offset >= len(remaining):
                msg = "truncated gzip stream"
                raise HostileArtifactError(msg, code="mime_mismatch")
    except zlib.error as exc:
        msg = "invalid gzip stream"
        raise HostileArtifactError(msg, code="mime_mismatch") from exc

    findings: list[DefectFinding] = []
    changed = False
    rebuilt: list[bytes] = []
    base_name = PurePosixPath(member_name).name
    for index, payload in enumerate(payloads):
        if len(payloads) > 1:
            base_name = f"{PurePosixPath(member_name).name}.{index}"
        if _looks_like_archive(payload):
            if depth >= policy.max_archive_depth:
                msg = (
                    f"nested gzip payload exceeds max depth {policy.max_archive_depth}"
                )
                raise HostileArtifactError(msg, code="archive_bomb")
            if len(payload) > policy.max_scan_member_bytes:
                findings.append(
                    DefectFinding(
                        defect_type=DefectType.UNSCANNED_ARCHIVE_MEMBER,
                        severity=DefectSeverity.CRITICAL,
                        action=DefectAction.QUARANTINED,
                        detail={
                            "member": base_name[:256],
                            "archive_digest": archive_digest,
                            "reason": "nested_archive_exceeds_scan_bound",
                        },
                    )
                )
                return ArchiveScanResult(
                    data=data,
                    findings=findings,
                    quarantined=True,
                    quarantine_reason="unscanned_archive_member",
                )
            nested = _inspect_archive(
                payload, _sniff_archive_kind(payload), policy, depth + 1, base_name
            )
            new_payload = nested.data
            nested_findings = nested.findings
            quarantined = nested.quarantined
            reason = nested.quarantine_reason
        else:
            new_payload, nested_findings, quarantined, reason = _scan_archive_member(
                base_name,
                payload,
                policy,
                depth,
                archive_digest=archive_digest,
            )
        findings.extend(nested_findings)
        if quarantined:
            return ArchiveScanResult(
                data=data,
                findings=findings,
                quarantined=True,
                quarantine_reason=reason,
            )
        if new_payload != payload:
            changed = True
        buffer = io.BytesIO()
        with gzip.GzipFile(fileobj=buffer, mode="wb", mtime=0) as handle:
            handle.write(new_payload)
        rebuilt.append(buffer.getvalue())
    if changed:
        repacked = b"".join(rebuilt)
        if len(repacked) > policy.max_artifact_bytes:
            msg = "repacked gzip exceeds max_artifact_bytes"
            raise ArtifactTooLargeError(msg)
        return ArchiveScanResult(data=repacked, changed=True, findings=findings)
    return ArchiveScanResult(data=data, findings=findings)


def _inspect_tar(data: bytes, policy: SafetyPolicy, depth: int) -> ArchiveScanResult:
    archive_digest = sha256_digest(data)
    last_member_end = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            count = 0
            total = 0
            members: list[tuple[tarfile.TarInfo, bytes]] = []
            findings: list[DefectFinding] = []
            changed = False
            for member in archive:
                count += 1
                if count > policy.max_archive_entries:
                    msg = f"tar exceeds {policy.max_archive_entries} entries"
                    raise HostileArtifactError(msg, code="archive_bomb")
                _check_path_traversal(member.name)
                member_end = ((member.offset_data + member.size + 511) // 512) * 512
                last_member_end = max(last_member_end, member_end)
                if member.issym() or member.islnk():
                    msg = f"tar link rejected: {_safe_label(member.name)!r}"
                    raise HostileArtifactError(msg, code="archive_traversal")
                if member.isdev() or member.isfifo():
                    msg = f"tar special device rejected: {_safe_label(member.name)!r}"
                    raise HostileArtifactError(msg, code="archive_traversal")
                if member.isdir():
                    members.append((member, b""))
                    continue
                if not member.isfile():
                    msg = f"unsupported tar member type: {_safe_label(member.name)!r}"
                    raise HostileArtifactError(msg, code="archive_traversal")
                if member.size > policy.max_single_entry_bytes:
                    msg = (
                        f"tar member {_safe_label(member.name)!r} "
                        "exceeds single-entry limit"
                    )
                    raise HostileArtifactError(msg, code="archive_bomb")
                total += member.size
                _check_expansion(total, len(data), policy, "tar")
                extracted = archive.extractfile(member)
                content = extracted.read(member.size + 1) if extracted else b""
                if len(content) != member.size:
                    msg = f"truncated tar member: {_safe_label(member.name)!r}"
                    raise HostileArtifactError(msg, code="mime_mismatch")
                new_content, member_findings, quarantined, reason = (
                    _scan_archive_member(
                        member.name,
                        content,
                        policy,
                        depth,
                        archive_digest=archive_digest,
                    )
                )
                findings.extend(member_findings)
                if quarantined:
                    return ArchiveScanResult(
                        data=data,
                        findings=findings,
                        quarantined=True,
                        quarantine_reason=reason,
                    )
                if new_content != content:
                    changed = True
                members.append((member, new_content))
    except tarfile.TarError as exc:
        msg = "corrupt or invalid tar archive"
        raise HostileArtifactError(msg, code="mime_mismatch") from exc
    if last_member_end + 1024 > len(data) or data[last_member_end:].strip(b"\x00"):
        msg = "missing end blocks or non-zero trailing data after TAR archive"
        raise HostileArtifactError(msg, code="mime_mismatch")
    if not changed:
        return ArchiveScanResult(data=data, findings=findings)
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for original, content in members:
            info = tarfile.TarInfo(name=original.name)
            info.type = tarfile.DIRTYPE if original.isdir() else tarfile.REGTYPE
            info.mode = 0o755 if original.isdir() else 0o600
            info.mtime = 0
            info.uid = 0
            info.gid = 0
            info.size = 0 if original.isdir() else len(content)
            archive.addfile(info, None if original.isdir() else io.BytesIO(content))
    repacked = buffer.getvalue()
    if len(repacked) > policy.max_artifact_bytes:
        msg = "repacked tar exceeds max_artifact_bytes"
        raise ArtifactTooLargeError(msg)
    return ArchiveScanResult(data=repacked, changed=True, findings=findings)


def _detect_executable(data: bytes) -> str | None:
    for magic, label in _EXEC_MAGIC:
        if data.startswith(magic):
            if magic == b"MZ" and len(data) >= 64:
                pe_offset = int.from_bytes(data[0x3C:0x40], "little")
                if (
                    0 < pe_offset <= len(data) - 4
                    and data[pe_offset : pe_offset + 4] == b"PE\x00\x00"
                ):
                    return "pe-executable"
            return label
    return None


def _sniff_media_type(data: bytes, declared: str, filename: str) -> str:
    normalized = declared.split(";", 1)[0].strip().lower()
    if _detect_executable(data):
        sniffed = "executable"
    elif data.startswith(b"\x89PNG\r\n\x1a\n"):
        sniffed = "image/png"
    elif data.startswith(b"\xff\xd8\xff"):
        sniffed = "image/jpeg"
    elif len(data) >= 12 and data.startswith(b"RIFF") and data[8:12] == b"WEBP":
        sniffed = "image/webp"
    elif data.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        sniffed = "application/zip"
    elif data.startswith(b"\x1f\x8b"):
        sniffed = "application/gzip"
    elif len(data) > 262 and data[257:262] == b"ustar":
        sniffed = "application/x-tar"
    else:
        sniffed = "unknown"

    if normalized in _RASTER_MAGIC:
        if sniffed != normalized:
            msg = f"declared {normalized} does not match file signature ({sniffed})"
            raise HostileArtifactError(msg, code="mime_mismatch")
        return normalized
    if normalized == "application/zip" and sniffed != "application/zip":
        msg = "declared application/zip does not match ZIP signature"
        raise HostileArtifactError(msg, code="mime_mismatch")
    if (
        normalized in {"application/gzip", "application/x-gzip"}
        and sniffed != "application/gzip"
    ):
        msg = "declared gzip does not match gzip signature"
        raise HostileArtifactError(msg, code="mime_mismatch")
    if normalized == "application/x-tar" and sniffed != "application/x-tar":
        msg = "declared tar does not match tar signature"
        raise HostileArtifactError(msg, code="mime_mismatch")
    if normalized == "application/octet-stream":
        return sniffed if sniffed != "unknown" else "application/octet-stream"
    if normalized in TEXT_MEDIA_TYPES:
        if sniffed != "unknown":
            msg = f"declared {normalized} contains binary signature {sniffed}"
            raise HostileArtifactError(msg, code="mime_mismatch")
        return normalized
    return normalized


def sanitize_filename(filename: str) -> str:
    """Return a header-safe ASCII filename without separators, spaces, or CR/LF."""
    base = PurePosixPath(filename.replace("\\", "/")).name
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", base).strip(". ")
    return (cleaned or "artifact")[:180]


def build_safe_download_headers(
    *,
    filename: str,
    media_type: str,
    disposition: Literal["inline", "attachment"] = "attachment",
    on_artifact_origin: bool = False,
    policy: SafetyPolicy | None = None,
) -> dict[str, str]:
    """Build separate-origin, non-sniffing, sandboxed download response headers."""
    active_policy = policy or SafetyPolicy()
    safe_name = sanitize_filename(filename)
    effective = disposition
    if effective == "inline" and (
        not on_artifact_origin
        or not active_policy.allow_inline_preview
        or media_type not in INLINE_SAFE_MEDIA_TYPES
    ):
        effective = "attachment"
    ascii_fallback = safe_name.encode("ascii", "replace").decode("ascii")
    encoded = quote(safe_name, safe="")
    return {
        "Content-Type": media_type,
        "Content-Disposition": (
            f"{effective}; filename=\"{ascii_fallback}\"; filename*=UTF-8''{encoded}"
        ),
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": (
            "sandbox; default-src 'none'; img-src 'self'; "
            "style-src 'unsafe-inline'; frame-ancestors 'none'; "
            "base-uri 'none'; form-action 'none'"
        ),
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Resource-Policy": "same-origin",
        "Referrer-Policy": "no-referrer",
        "Cache-Control": "private, no-store",
    }


class ArtifactSafetyInspector:
    """Deterministic hostile-content inspector and sanitizer for uploaded artifacts."""

    def __init__(self, policy: SafetyPolicy | None = None) -> None:
        """Initialize with the supplied or default safety policy."""
        self.policy = policy or SafetyPolicy()

    def inspect(
        self,
        data: bytes,
        *,
        spec: ArtifactUploadSpec,
        declared_digest: str | None = None,
    ) -> InspectionResult:
        """Inspect, bound, sanitize, and scan a complete uploaded artifact payload."""
        expected = declared_digest or spec.digest
        actual_digest = sha256_digest(data)
        if actual_digest != expected:
            msg = f"uploaded digest {actual_digest} does not match declared {expected}"
            raise DigestMismatchError(msg)
        if len(data) > min(self.policy.max_artifact_bytes, spec.size_bytes):
            msg = f"artifact size {len(data)} exceeds configured limit"
            raise ArtifactTooLargeError(msg)

        findings: list[DefectFinding] = []
        declared_media = spec.media_type.split(";", 1)[0].strip().lower()
        if declared_media not in self.policy.allowed_media_types:
            msg = f"media type {declared_media!r} is not permitted"
            raise UnsupportedMediaTypeError(msg)
        if spec.classification in self.policy.forbidden_classifications:
            findings.append(
                DefectFinding(
                    defect_type=DefectType.FORBIDDEN_CLASSIFICATION,
                    severity=DefectSeverity.CRITICAL,
                    action=DefectAction.QUARANTINED,
                    detail={"classification": spec.classification.value},
                )
            )
            return self._quarantine_result(
                data,
                actual_digest,
                declared_media,
                findings,
                "forbidden_classification",
            )

        executable = _detect_executable(data)
        if executable:
            msg = f"executable or active binary signature detected: {executable}"
            raise HostileArtifactError(msg, code="disguised_executable")

        media_type = _sniff_media_type(data, declared_media, spec.filename)
        if media_type == "image/png":
            _validate_png(data)
        if media_type not in self.policy.allowed_media_types:
            msg = f"sniffed media type {media_type!r} is not permitted"
            raise UnsupportedMediaTypeError(msg)

        stored_bytes = data
        if media_type in {"application/zip", "application/gzip", "application/x-tar"}:
            scan = _inspect_archive(data, media_type, self.policy, 0, spec.filename)
            findings.extend(scan.findings)
            if scan.quarantined:
                return self._quarantine_result(
                    data,
                    actual_digest,
                    media_type,
                    findings,
                    scan.quarantine_reason or "secret_detected",
                )
            stored_bytes = scan.data
        if media_type in TEXT_MEDIA_TYPES:
            try:
                text = data.decode("utf-8-sig")
            except UnicodeDecodeError as exc:
                msg = f"text artifact {_safe_label(spec.filename)!r} is not valid UTF-8"
                raise HostileArtifactError(msg, code="mime_mismatch") from exc
            if "\x00" in text:
                msg = f"text artifact {_safe_label(spec.filename)!r} contains NUL bytes"
                raise HostileArtifactError(msg, code="mime_mismatch")
            if media_type == "text/html":
                text, changed = sanitize_html(text)
                if changed:
                    findings.append(
                        DefectFinding(
                            defect_type=DefectType.ACTIVE_CONTENT_SANITIZED,
                            severity=DefectSeverity.WARNING,
                            action=DefectAction.SANITIZED,
                            detail={
                                "sanitizer": "nh3",
                                "original_digest": actual_digest,
                            },
                        )
                    )
            text, secret_hits = redact_secrets(text, media_type=media_type)
            if secret_hits:
                if self.policy.secret_action == "redact":
                    findings.append(
                        DefectFinding(
                            defect_type=DefectType.SECRET_DETECTED,
                            severity=DefectSeverity.CRITICAL,
                            action=DefectAction.REDACTED,
                            detail={
                                "patterns": secret_hits,
                                "original_digest": actual_digest,
                                "original_size_bytes": len(data),
                            },
                        )
                    )
                else:
                    findings.append(
                        DefectFinding(
                            defect_type=DefectType.SECRET_DETECTED,
                            severity=DefectSeverity.CRITICAL,
                            action=DefectAction.QUARANTINED,
                            detail={"patterns": secret_hits},
                        )
                    )
                    return self._quarantine_result(
                        data, actual_digest, media_type, findings, "secret_detected"
                    )
            stored_bytes = text.encode("utf-8")
        elif (
            media_type in _RASTER_MAGIC or media_type == "application/octet-stream"
        ) and self._scan_binary_secrets(data):
            findings.append(
                DefectFinding(
                    defect_type=DefectType.SECRET_DETECTED,
                    severity=DefectSeverity.CRITICAL,
                    action=DefectAction.QUARANTINED,
                    detail={"patterns": ["binary_credential_pattern"]},
                )
            )
            return self._quarantine_result(
                data, actual_digest, media_type, findings, "secret_detected"
            )

        stored_digest = sha256_digest(stored_bytes)
        disposition: Literal["inline", "attachment"] = (
            "inline" if media_type in INLINE_SAFE_MEDIA_TYPES else "attachment"
        )
        return InspectionResult(
            content=stored_bytes,
            original_size_bytes=len(data),
            original_digest=actual_digest,
            stored_size_bytes=len(stored_bytes),
            stored_digest=stored_digest,
            media_type=media_type,
            disposition=disposition,
            findings=findings,
            quarantined=False,
        )

    async def inspect_stream(
        self,
        chunks: AsyncIterator[bytes],
        *,
        spec: ArtifactUploadSpec,
        declared_digest: str | None = None,
    ) -> InspectionResult:
        """Stream chunks through a disk-spooled buffer, enforcing size and SHA-256."""
        expected = declared_digest or spec.digest
        limit = min(self.policy.max_artifact_bytes, spec.size_bytes)
        hasher = hashlib.sha256()
        total = 0
        with tempfile.SpooledTemporaryFile(max_size=SPOOL_MEMORY_BYTES) as spool:
            async for chunk in chunks:
                total += len(chunk)
                if total > limit:
                    msg = f"streamed artifact exceeds limit {limit} bytes"
                    raise ArtifactTooLargeError(msg)
                hasher.update(chunk)
                spool.write(chunk)
            digest = f"sha256:{hasher.hexdigest()}"
            if digest != expected:
                msg = f"streamed digest {digest} does not match declared {expected}"
                raise DigestMismatchError(msg)
            spool.seek(0)
            data = spool.read()
        return self.inspect(data, spec=spec, declared_digest=expected)

    @staticmethod
    def _scan_binary_secrets(data: bytes) -> int:
        return int(_has_binary_token(data))

    @staticmethod
    def _quarantine_result(
        data: bytes,
        original_digest: str,
        media_type: str,
        findings: list[DefectFinding],
        reason: str,
    ) -> InspectionResult:
        return InspectionResult(
            content=data,
            original_size_bytes=len(data),
            original_digest=original_digest,
            stored_size_bytes=len(data),
            stored_digest=original_digest,
            media_type=media_type,
            disposition="attachment",
            findings=findings,
            quarantined=True,
            quarantine_reason=reason,
        )


def gzip_bytes(data: bytes) -> bytes:
    """Deterministically gzip-compress bytes (used only by synthetic test fixtures)."""
    buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=buffer, mode="wb", mtime=0) as handle:
        handle.write(data)
    return buffer.getvalue()


__all__ = [
    "DEFAULT_ALLOWED_MEDIA_TYPES",
    "DEFAULT_MAX_ARTIFACT_BYTES",
    "ArchiveScanResult",
    "ArtifactSafetyInspector",
    "DefectFinding",
    "InspectionResult",
    "SafetyPolicy",
    "build_safe_download_headers",
    "gzip_bytes",
    "redact_diagnostic",
    "redact_secrets",
    "sanitize_filename",
    "sanitize_html",
]
