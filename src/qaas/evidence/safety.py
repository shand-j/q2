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
    r"([^\s\"']{6,})\3"
)
_URL_PASSWORD_RE = re.compile(
    r"\b(postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps)"
    r"://([^\s:/@]+):([^\s/@]+)@"
)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_BASIC_RE = re.compile(r"\bBasic\s+[A-Za-z0-9+/=]{8,}\b")
_SYNTHETIC_TOKEN_RE = re.compile(r"\bsk-synthetic-[A-Za-z0-9_-]{4,}\b")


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
    min_ratio_check_bytes: int = Field(default=1024, ge=0)
    artifact_origin: str = "https://artifacts.instance.local"
    allow_inline_preview: bool = True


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
                elif isinstance(value, (str, dict, list)) and value not in ("", [], {}):
                    result[key] = REDACTED
                else:
                    result[key] = _redact_json_strings(value, secrets)
            else:
                result[key] = _redact_json_strings(value, secrets)
        return result
    if isinstance(node, list):
        return [_redact_json_strings(item, secrets) for item in node]
    if isinstance(node, str):
        return redact_text(node, secrets)
    return node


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

    for index, pattern in enumerate(TOKEN_VALUE_PATTERNS):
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
        msg = f"archive entry path traversal rejected: {name!r}"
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


def _inspect_zip(data: bytes, policy: SafetyPolicy, depth: int) -> None:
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
                    msg = f"encrypted zip entry rejected: {info.filename!r}"
                    raise HostileArtifactError(msg, code="archive_bomb")
                mode = (info.external_attr >> 16) & 0xFFFF
                file_type = stat.S_IFMT(mode)
                if file_type == stat.S_IFLNK:
                    msg = f"zip symlink rejected: {info.filename!r}"
                    raise HostileArtifactError(msg, code="archive_traversal")
                if file_type not in (0, stat.S_IFREG, stat.S_IFDIR):
                    msg = f"zip special file rejected: {info.filename!r}"
                    raise HostileArtifactError(msg, code="archive_traversal")
                if info.is_dir():
                    continue
                if info.file_size > policy.max_single_entry_bytes:
                    msg = f"zip entry {info.filename!r} exceeds single-entry limit"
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
            for info in infos:
                if info.is_dir():
                    continue
                entry_size = 0
                entry_probe = bytearray()
                nested_buffer = (
                    io.BytesIO()
                    if depth < policy.max_archive_depth
                    and _is_archive_name(info.filename)
                    and info.file_size <= 32 * 1024 * 1024
                    else None
                )
                with archive.open(info) as stream:
                    while True:
                        chunk = stream.read(64 * 1024)
                        if not chunk:
                            break
                        entry_size += len(chunk)
                        actual_total += len(chunk)
                        if entry_size > policy.max_single_entry_bytes:
                            msg = (
                                f"zip entry {info.filename!r} "
                                "exceeds single-entry limit"
                            )
                            raise HostileArtifactError(msg, code="archive_bomb")
                        _check_expansion(
                            actual_total,
                            max(len(data), total_compressed),
                            policy,
                            "zip",
                        )
                        if nested_buffer is not None:
                            nested_buffer.write(chunk)
                        if len(entry_probe) < 512:
                            entry_probe.extend(chunk[: 512 - len(entry_probe)])
                if nested_buffer is not None:
                    _inspect_nested(
                        nested_buffer.getvalue(), info.filename, policy, depth + 1
                    )
                elif (
                    _is_archive_name(info.filename)
                    and depth >= policy.max_archive_depth
                    and _looks_like_archive(entry_probe)
                ):
                    msg = (
                        f"nested archive {info.filename!r} exceeds "
                        f"max depth {policy.max_archive_depth}"
                    )
                    raise HostileArtifactError(msg, code="archive_bomb")
    except zipfile.BadZipFile as exc:
        msg = "corrupt or invalid zip archive"
        raise HostileArtifactError(msg, code="mime_mismatch") from exc
    except NotImplementedError as exc:
        msg = "unsupported zip compression method"
        raise HostileArtifactError(msg, code="archive_bomb") from exc
    except RuntimeError as exc:
        msg = "encrypted or unreadable zip entry"
        raise HostileArtifactError(msg, code="archive_bomb") from exc


def _inspect_gzip(data: bytes, policy: SafetyPolicy, depth: int) -> None:
    total_out = 0
    remaining = data
    decompressed = bytearray()
    keep_sample = depth < policy.max_archive_depth
    try:
        while remaining:
            decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
            offset = 0
            while offset < len(remaining) or decompressor.unconsumed_tail:
                chunk = remaining[offset : offset + 64 * 1024]
                offset += len(chunk)
                pending = chunk
                while pending:
                    out = decompressor.decompress(pending, 64 * 1024)
                    total_out += len(out)
                    if keep_sample and len(decompressed) <= 32 * 1024 * 1024:
                        decompressed.extend(out)
                    _check_expansion(total_out, len(data), policy, "gzip")
                    pending = decompressor.unconsumed_tail
                    if not pending:
                        break
            if decompressor.eof:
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
    if keep_sample and decompressed and len(decompressed) <= 32 * 1024 * 1024:
        if depth >= policy.max_archive_depth and _looks_like_archive(decompressed):
            msg = f"nested gzip payload exceeds max depth {policy.max_archive_depth}"
            raise HostileArtifactError(msg, code="archive_bomb")
        _inspect_nested(bytes(decompressed), "payload.tar", policy, depth + 1)


def _inspect_tar(data: bytes, policy: SafetyPolicy, depth: int) -> None:
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            count = 0
            total = 0
            for member in archive:
                count += 1
                if count > policy.max_archive_entries:
                    msg = f"tar exceeds {policy.max_archive_entries} entries"
                    raise HostileArtifactError(msg, code="archive_bomb")
                _check_path_traversal(member.name)
                if member.issym() or member.islnk():
                    msg = f"tar link rejected: {member.name!r}"
                    raise HostileArtifactError(msg, code="archive_traversal")
                if member.isdev() or member.isfifo():
                    msg = f"tar special device rejected: {member.name!r}"
                    raise HostileArtifactError(msg, code="archive_traversal")
                if member.isdir():
                    continue
                if not member.isfile():
                    msg = f"unsupported tar member type: {member.name!r}"
                    raise HostileArtifactError(msg, code="archive_traversal")
                if member.size > policy.max_single_entry_bytes:
                    msg = f"tar member {member.name!r} exceeds single-entry limit"
                    raise HostileArtifactError(msg, code="archive_bomb")
                total += member.size
                _check_expansion(total, len(data), policy, "tar")
                if depth < policy.max_archive_depth and _is_archive_name(member.name):
                    extracted = archive.extractfile(member)
                    if extracted is not None and member.size <= 32 * 1024 * 1024:
                        _inspect_nested(
                            extracted.read(member.size + 1),
                            member.name,
                            policy,
                            depth + 1,
                        )
    except tarfile.TarError as exc:
        msg = "corrupt or invalid tar archive"
        raise HostileArtifactError(msg, code="mime_mismatch") from exc


def _inspect_nested(data: bytes, name: str, policy: SafetyPolicy, depth: int) -> None:
    if depth > policy.max_archive_depth:
        msg = f"nested archive depth exceeds {policy.max_archive_depth}: {name!r}"
        raise HostileArtifactError(msg, code="archive_bomb")
    lowered = name.lower()
    if lowered.endswith(".zip") and data.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        _inspect_zip(data, policy, depth)
    elif lowered.endswith((".gz", ".gzip", ".tgz")) and data.startswith(b"\x1f\x8b"):
        _inspect_gzip(data, policy, depth)
    elif lowered.endswith(".tar") and len(data) > 262 and data[257:262] == b"ustar":
        _inspect_tar(data, policy, depth)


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
                continue
            return label
    return None


def _sniff_media_type(data: bytes, declared: str, filename: str) -> str:
    normalized = declared.split(";", 1)[0].strip().lower()
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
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
        if media_type not in self.policy.allowed_media_types:
            msg = f"sniffed media type {media_type!r} is not permitted"
            raise UnsupportedMediaTypeError(msg)

        if media_type == "application/zip":
            _inspect_zip(data, self.policy, depth=0)
        elif media_type == "application/gzip":
            _inspect_gzip(data, self.policy, depth=0)
        elif media_type == "application/x-tar":
            _inspect_tar(data, self.policy, depth=0)

        stored_bytes = data
        if media_type in TEXT_MEDIA_TYPES:
            try:
                text = data.decode("utf-8-sig")
            except UnicodeDecodeError as exc:
                msg = f"text artifact {spec.filename!r} is not valid UTF-8"
                raise HostileArtifactError(msg, code="mime_mismatch") from exc
            if "\x00" in text:
                msg = f"text artifact {spec.filename!r} contains NUL bytes"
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
                    detail={"patterns": ["private_key_block"]},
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
        return (data.count(b"-----BEGIN ") and data.count(b"PRIVATE KEY-----")) or 0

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
    "ArtifactSafetyInspector",
    "DefectFinding",
    "InspectionResult",
    "SafetyPolicy",
    "build_safe_download_headers",
    "gzip_bytes",
    "redact_secrets",
    "sanitize_filename",
    "sanitize_html",
]
