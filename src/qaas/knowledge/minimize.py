"""Pre-persistence data minimization for production and delivery payloads (FR-007-02).

Raw production streams, personal data, and credentials are stripped or redacted
before any database write or ContextBundle assembly. Only explicitly approved
aggregates, sanitized exemplars, and credential-free source links survive, and
every stripped or rejected record produces a safe ``RejectedRecordReport`` that
never echoes raw personal data or secret values.
"""

from __future__ import annotations

import math
import re
from typing import Any, Literal
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from pydantic import Field

from qaas.contracts.canonical import canonical_sha256, sha256_digest
from qaas.contracts.common import (
    ContractModel,
    DataClassification,
    JsonInt,
    SemVer,
)
from qaas.contracts.redaction import (
    REDACTED,
    collect_literal_secrets,
    is_sensitive_key,
    redact_text,
)
from qaas.events.redaction import GatewayRedactor
from qaas.knowledge.store import RejectedRecordReport
from qaas.orchestration.api import CallerContext
from qaas.orchestration.models import Clock, SystemClock, deterministic_id

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_PHONE_RE = re.compile(
    r"(?<!\w)(?:\+?\d{1,3}[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?)\d{3}[-.\s]?\d{4}(?!\w)"
)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_CARD_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]*?){13,19}(?!\d)")
_URL_USERINFO_RE = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.-]*://)[^:/\s@]+:[^@\s]+(@)", re.IGNORECASE
)
_SENSITIVE_QUERY_KEYS = frozenset(
    {
        "token",
        "access_token",
        "refresh_token",
        "api_key",
        "apikey",
        "key",
        "sig",
        "signature",
        "password",
        "secret",
    }
)

DEFAULT_AGGREGATE_FIELDS = (
    "error_signature",
    "exception_type",
    "status_code",
    "route_template",
    "operation",
    "count",
    "latency_ms",
    "p50_ms",
    "p95_ms",
    "p99_ms",
    "environment",
    "release",
    "revision",
    "repository",
    "test_id",
    "suite",
    "failure_class",
    "shard_count",
    "pass_count",
    "fail_count",
    "error_class",
)
DEFAULT_EXEMPLAR_FIELDS = (
    "message_template",
    "sanitized_message",
    "stack_frame",
    "error_signature",
    "summary",
    "exemplars",
)
DEFAULT_LINK_FIELDS = (
    "source_uri",
    "trace_ref",
    "span_ref",
    "evidence_ref",
    "run_id",
    "deployment_id",
    "issue_url",
)
_PII_KEYS = frozenset(
    {
        "email",
        "e_mail",
        "mail",
        "phone",
        "phone_number",
        "mobile",
        "ssn",
        "social_security_number",
        "tax_id",
        "national_id",
        "passport",
        "first_name",
        "last_name",
        "full_name",
        "customer_name",
        "user_name",
        "username",
        "dob",
        "date_of_birth",
        "address",
        "street",
        "postal_code",
        "zip_code",
        "ip",
        "ip_address",
        "client_ip",
        "customer_ip",
        "user_agent",
        "raw_log",
        "raw_logs",
        "raw_payload",
        "request_body",
        "response_body",
        "headers",
        "cookies",
        "session_id",
    }
)
_PSEUDONYM_KEYS = frozenset({"user_id", "customer_id", "account_id", "actor_id"})
_STRIPE_RE = re.compile(r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{12,}\b")
_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?"
    r"(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"
)
_KV_SECRET_RE = re.compile(
    r"(\b(?:password|passwd|secret|client[_-]?secret|api[_-]?key|access[_-]?token|"
    r"refresh[_-]?token|auth[_-]?token|token|private[_-]?key)\s*[:=]\s*)"
    r"[\"']?[^\s,;\"']+[\"']?",
    re.IGNORECASE,
)
_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\ufeff]")
_EMBEDDED_URL_RE = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^\s\"'<>]+")


def _is_pseudonym_key(norm: str) -> bool:
    return norm in _PSEUDONYM_KEYS or any(
        norm.endswith("_" + key) for key in _PSEUDONYM_KEYS
    )


class MinimizationPolicy(ContractModel):
    """Allowlist and redaction rules applied before persistence or model context."""

    policy_version: SemVer = "1.1.0"
    mode: Literal["allowlist", "redact"] = "allowlist"
    allowed_aggregate_fields: tuple[str, ...] = DEFAULT_AGGREGATE_FIELDS
    allowed_exemplar_fields: tuple[str, ...] = DEFAULT_EXEMPLAR_FIELDS
    allowed_link_fields: tuple[str, ...] = DEFAULT_LINK_FIELDS
    max_exemplars: JsonInt = Field(default=3, ge=0, le=32)
    max_string_length: JsonInt = Field(default=512, ge=16, le=8192)
    forbidden_classifications: tuple[DataClassification, ...] = (
        DataClassification.RESTRICTED,
    )
    reject_on_secret: bool = False

    @property
    def allowed_fields(self) -> frozenset[str]:
        """Return the union of approved aggregate, exemplar, and link field names."""
        return frozenset(
            self.allowed_aggregate_fields
            + self.allowed_exemplar_fields
            + self.allowed_link_fields
        )


class MinimizationResult(ContractModel):
    """Outcome of minimizing one raw payload before persistence."""

    disposition: Literal["accepted", "sanitized", "rejected"]
    sanitized_payload: dict[str, Any] | None
    dropped_fields: tuple[str, ...] = ()
    redacted_fields: tuple[str, ...] = ()
    rejection: RejectedRecordReport | None = None

    @property
    def accepted(self) -> bool:
        """Return True when a minimized payload may be persisted."""
        return self.disposition in ("accepted", "sanitized")


def _json_safe_for_hash(value: Any, *, depth: int = 0) -> Any:
    if depth > 16:
        return "[MAX_DEPTH]"
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else "[NON_FINITE]"
    if isinstance(value, dict):
        return {
            str(k): _json_safe_for_hash(v, depth=depth + 1) for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_json_safe_for_hash(v, depth=depth + 1) for v in value]
    return f"[TYPE:{type(value).__name__}]"


def _safe_payload_digest(payload: Any) -> str:
    return canonical_sha256(_json_safe_for_hash(payload))


def _luhn_valid(digits: str) -> bool:
    total = 0
    for index, ch in enumerate(reversed(digits)):
        value = int(ch)
        if index % 2 == 1:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def redact_pii_text(text: str) -> tuple[str, bool]:
    """Redact secrets, tokens, PEM blocks, and personal data patterns in text."""
    stripped = _ZERO_WIDTH_RE.sub("", text)
    changed = stripped != text
    result = stripped
    for pattern in (_PEM_BLOCK_RE, _STRIPE_RE, _JWT_RE):
        result, count = pattern.subn(REDACTED, result)
        changed = changed or count > 0
    result, kv_count = _KV_SECRET_RE.subn(r"\1" + REDACTED, result)
    changed = changed or kv_count > 0
    for pattern in (_EMAIL_RE, _SSN_RE, _PHONE_RE, _IPV4_RE):
        result, count = pattern.subn(REDACTED, result)
        changed = changed or count > 0

    def _replace_card(match: re.Match[str]) -> str:
        nonlocal changed
        digits = re.sub(r"\D", "", match.group(0))
        if _luhn_valid(digits):
            changed = True
            return REDACTED
        return match.group(0)

    result = _CARD_CANDIDATE_RE.sub(_replace_card, result)
    return result, changed


def _safe_path(path: str) -> str:
    redacted, _ = redact_pii_text(redact_text(path))
    without_userinfo = _URL_USERINFO_RE.sub(r"\1" + REDACTED + r"\2", redacted)
    segments = []
    for segment in without_userinfo.split("."):
        if is_sensitive_key(segment):
            segments.append("[SENSITIVE_KEY]")
        elif len(segment) > 64:
            segments.append(segment[:32] + "...")
        else:
            segments.append(segment)
    return ".".join(segments)[:160]


def _scrub_query(query: str) -> tuple[str, bool]:
    if not query:
        return "", False
    pairs = parse_qsl(query, keep_blank_values=True)
    clean: list[tuple[str, str]] = []
    changed = False
    for key, val in pairs:
        if is_sensitive_key(key) or key.lower() in _SENSITIVE_QUERY_KEYS:
            clean.append((key, REDACTED))
            changed = True
        else:
            cleaned_val, val_changed = redact_pii_text(redact_text(val))
            clean.append((key, cleaned_val))
            changed = changed or val_changed
    return urlencode(clean), changed


def _sanitize_link(value: str) -> tuple[str, bool]:
    if value.startswith(("secret://", "vault://", "env-ref://")):
        return value, False
    if "://" not in value:
        cleaned, changed = redact_pii_text(redact_text(value))
        return cleaned, changed
    try:
        parts = urlsplit(value)
        _ = parts.port
        _ = parts.hostname
    except ValueError:
        if "://" in value:
            scheme, rest = value.split("://", 1)
            authority = rest.split("/", 1)[0]
            if "@" in authority:
                host_and_rest = authority.rsplit("@", 1)[1] + rest[len(authority) :]
                cleaned_tail, _ = _sanitize_link(f"{scheme}://{host_and_rest}")
                _, _, tail = cleaned_tail.partition("://")
                return f"{scheme}://{REDACTED}@{tail}", True
        return REDACTED, True
    netloc = parts.netloc
    changed = False
    if "@" in netloc:
        host_part = netloc.rsplit("@", 1)[1]
        netloc = REDACTED + "@" + host_part
        changed = True
    clean_query, query_changed = _scrub_query(parts.query)
    changed = changed or query_changed
    if "=" in parts.fragment:
        clean_fragment, frag_changed = _scrub_query(parts.fragment)
    else:
        clean_fragment, frag_changed = redact_pii_text(redact_text(parts.fragment))
    changed = changed or frag_changed
    cleaned_path, path_changed = redact_pii_text(redact_text(parts.path))
    changed = changed or path_changed
    return (
        urlunsplit((parts.scheme, netloc, cleaned_path, clean_query, clean_fragment)),
        changed,
    )


def sanitize_uri(value: str) -> str:
    """Return a credential- and token-free URI or reference string."""
    cleaned, _ = _sanitize_link(value)
    return cleaned[:2048]


class DataMinimizer:
    """Strips personal data and credentials before persistence (``AT-007-02``)."""

    def __init__(
        self,
        policy: MinimizationPolicy | None = None,
        *,
        redactor: GatewayRedactor | None = None,
        clock: Clock | None = None,
    ) -> None:
        """Initialize with an optional policy, shared redactor, and clock."""
        self.policy = policy or MinimizationPolicy()
        self.redactor = redactor or GatewayRedactor()
        self.clock = clock or SystemClock()

    def minimize(
        self,
        payload: dict[str, Any],
        *,
        caller: CallerContext,
        source: str,
        record_key: str,
        connector_id: str | None = None,
        source_version: str | None = None,
        classification: DataClassification = DataClassification.INTERNAL,
    ) -> MinimizationResult:
        """Minimize ``payload`` and emit a safe rejected-record report if needed."""
        payload_sha256 = _safe_payload_digest(payload)
        record_key_digest = sha256_digest(record_key)
        dropped: list[str] = []
        redacted: list[str] = []
        categories: set[str] = set()

        def _reject(reason_code: str, detail: str) -> MinimizationResult:
            report = self._report(
                caller=caller,
                source=source,
                source_version=source_version,
                connector_id=connector_id,
                record_key_digest=record_key_digest,
                payload_sha256=payload_sha256,
                reason_code=reason_code,
                reason_detail=detail,
                field_paths=tuple(sorted(set(dropped + redacted))),
            )
            return MinimizationResult(
                disposition="rejected",
                sanitized_payload=None,
                dropped_fields=tuple(sorted(set(dropped))),
                redacted_fields=tuple(sorted(set(redacted))),
                rejection=report,
            )

        if classification in self.policy.forbidden_classifications:
            return _reject(
                "forbidden_classification",
                f"classification {classification.value!r} is forbidden by policy",
            )

        literal_secrets = collect_literal_secrets(payload)
        if literal_secrets and self.policy.reject_on_secret:
            for key in payload:
                if is_sensitive_key(str(key)):
                    redacted.append(_safe_path(str(key)))
                    categories.add("credentials")
            return _reject(
                "secret_detected",
                "payload contained literal credential material; record rejected",
            )

        if self.policy.mode == "allowlist":
            cleaned: dict[str, Any] = {}
            for raw_key, value in payload.items():
                key = str(raw_key)
                safe_key = _safe_path(key)
                norm = key.strip().lower().replace("-", "_")
                if is_sensitive_key(key):
                    dropped.append(safe_key)
                    categories.add("credentials")
                    continue
                if norm in _PII_KEYS:
                    dropped.append(safe_key)
                    categories.add("personal_data")
                    continue
                if _is_pseudonym_key(norm):
                    if isinstance(value, (str, int)) and not isinstance(value, bool):
                        cleaned[key] = f"pseudonym:{sha256_digest(str(value))[:23]}"
                        redacted.append(safe_key)
                        categories.add("personal_data")
                    else:
                        dropped.append(safe_key)
                        categories.add("personal_data")
                    continue
                if key not in self.policy.allowed_fields:
                    dropped.append(safe_key)
                    categories.add("unapproved_field")
                    continue
                if key in self.policy.allowed_link_fields:
                    if isinstance(value, str):
                        link_val, link_changed = _sanitize_link(value)
                        cleaned[key] = link_val[: self.policy.max_string_length]
                        if link_changed:
                            redacted.append(safe_key)
                            categories.add("personal_data")
                    else:
                        dropped.append(safe_key)
                    continue
                sanitized_value, value_changed = self._sanitize_value(
                    value, depth=0, key=key
                )
                if sanitized_value is _DROP:
                    dropped.append(safe_key)
                    categories.add("unapproved_field")
                    continue
                cleaned[key] = sanitized_value
                if value_changed:
                    redacted.append(safe_key)
                    categories.add("personal_data")
        else:
            cleaned = {}
            for raw_key, value in payload.items():
                key = str(raw_key)
                safe_key = _safe_path(key)
                norm = key.strip().lower().replace("-", "_")
                if is_sensitive_key(key):
                    redacted.append(safe_key)
                    categories.add("credentials")
                    continue
                if norm in _PII_KEYS:
                    redacted.append(safe_key)
                    categories.add("personal_data")
                    continue
                if _is_pseudonym_key(norm):
                    if isinstance(value, (str, int)) and not isinstance(value, bool):
                        cleaned[key] = f"pseudonym:{sha256_digest(str(value))[:23]}"
                    else:
                        cleaned[key] = REDACTED
                    redacted.append(safe_key)
                    categories.add("personal_data")
                    continue
                sanitized_value, value_changed = self._sanitize_value(
                    value, depth=0, key=key
                )
                if sanitized_value is _DROP:
                    redacted.append(safe_key)
                    categories.add("personal_data")
                    continue
                cleaned[key] = sanitized_value
                if value_changed:
                    redacted.append(safe_key)
                    categories.add("personal_data")

        if literal_secrets:
            redacted.append("[literal_secret]")
            categories.add("credentials")

        if not cleaned:
            reason = (
                "personal_data_only"
                if categories == {"personal_data"}
                else "credentials_only"
                if categories == {"credentials"}
                else "no_approved_content"
            )
            return _reject(
                reason,
                "no approved aggregate, sanitized exemplar, or source link remained",
            )

        disposition: Literal["accepted", "sanitized"] = (
            "sanitized" if (dropped or redacted) else "accepted"
        )
        report: RejectedRecordReport | None = None
        if dropped or redacted:
            report = self._report(
                caller=caller,
                source=source,
                source_version=source_version,
                connector_id=connector_id,
                record_key_digest=record_key_digest,
                payload_sha256=payload_sha256,
                reason_code="fields_minimized",
                reason_detail=(
                    "stripped or redacted categories: " + ", ".join(sorted(categories))
                ),
                field_paths=tuple(sorted(set(dropped + redacted))),
            )
        return MinimizationResult(
            disposition=disposition,
            sanitized_payload=cleaned,
            dropped_fields=tuple(sorted(set(dropped))),
            redacted_fields=tuple(sorted(set(redacted))),
            rejection=report,
        )

    def sanitize_link(self, value: str) -> tuple[str, bool]:
        """Redact credentials, tokens, and PII from a URI or reference string."""
        cleaned, changed = _sanitize_link(value)
        without_registered = self.redactor.redact(cleaned)
        truncated = without_registered[:2048]
        return truncated, changed or truncated != value

    def sanitize_text(self, text: str) -> tuple[str, bool]:
        """Redact secrets and personal data from free text and cap its length."""
        cleaned, changed = self._sanitize_value(text, depth=0, key="message_template")
        if cleaned is _DROP:
            return "", True
        return str(cleaned), changed

    def build_rejection(
        self,
        *,
        caller: CallerContext,
        source: str,
        record_key: str,
        payload: Any,
        reason_code: str,
        reason_detail: str,
        field_paths: tuple[str, ...] = (),
        connector_id: str | None = None,
        source_version: str | None = None,
    ) -> RejectedRecordReport:
        """Build a safe rejected-record report without retaining raw field values."""
        return self._report(
            caller=caller,
            source=source,
            source_version=source_version,
            connector_id=connector_id,
            record_key_digest=sha256_digest(record_key),
            payload_sha256=_safe_payload_digest(payload),
            reason_code=reason_code,
            reason_detail=reason_detail,
            field_paths=tuple(_safe_path(p) for p in field_paths),
        )

    def _sanitize_value(self, value: Any, *, depth: int, key: str) -> tuple[Any, bool]:
        if depth > 4:
            return _DROP, True
        if isinstance(value, bool) or value is None:
            return value, False
        if isinstance(value, int):
            return value, False
        if isinstance(value, float):
            return (value, False) if math.isfinite(value) else (_DROP, True)
        if isinstance(value, str):
            without_secrets = self.redactor.redact(value)
            secret_changed = without_secrets != value
            with_urls = _EMBEDDED_URL_RE.sub(
                lambda m: _sanitize_link(m.group(0))[0], without_secrets
            )
            url_changed = with_urls != without_secrets
            without_pii, pii_changed = redact_pii_text(with_urls)
            truncated = without_pii[: self.policy.max_string_length]
            if not truncated.strip():
                return _DROP, True
            return truncated, secret_changed or url_changed or pii_changed
        if isinstance(value, list):
            is_exemplar_list = key in self.policy.allowed_exemplar_fields
            limit = self.policy.max_exemplars if is_exemplar_list else 16
            items: list[Any] = []
            changed = len(value) > limit
            for item in value[:limit]:
                cleaned_item, item_changed = self._sanitize_value(
                    item, depth=depth + 1, key=key
                )
                changed = changed or item_changed
                if cleaned_item is not _DROP:
                    items.append(cleaned_item)
            return items, changed
        if isinstance(value, dict):
            if depth >= 2:
                return _DROP, True
            out: dict[str, Any] = {}
            changed = False
            for sub_key, sub_val in value.items():
                sk = str(sub_key)
                norm = sk.strip().lower().replace("-", "_")
                if is_sensitive_key(sk) or norm in _PII_KEYS:
                    changed = True
                    continue
                if _is_pseudonym_key(norm):
                    out[_safe_path(sk)] = (
                        f"pseudonym:{sha256_digest(str(sub_val))[:23]}"
                        if isinstance(sub_val, (str, int))
                        and not isinstance(sub_val, bool)
                        else REDACTED
                    )
                    changed = True
                    continue
                cleaned_sub, sub_changed = self._sanitize_value(
                    sub_val, depth=depth + 1, key=sk
                )
                changed = changed or sub_changed
                if cleaned_sub is not _DROP:
                    out[_safe_path(sk)] = cleaned_sub
            return out, changed
        return _DROP, True

    def _report(
        self,
        *,
        caller: CallerContext,
        source: str,
        source_version: str | None,
        connector_id: str | None,
        record_key_digest: str,
        payload_sha256: str,
        reason_code: str,
        reason_detail: str,
        field_paths: tuple[str, ...],
    ) -> RejectedRecordReport:
        now = self.clock.now_iso()
        rejection_id = deterministic_id(
            "qaas-knowledge-rejection-v1",
            caller.instance_id,
            connector_id or "",
            record_key_digest,
            payload_sha256,
            reason_code,
        )
        return RejectedRecordReport(
            rejection_id=rejection_id,
            instance_id=caller.instance_id,
            connector_id=connector_id,
            source=_safe_path(source),
            source_version=(
                redact_pii_text(redact_text(source_version))[0][:256]
                if source_version
                else None
            ),
            record_key_digest=record_key_digest,
            reason_code=reason_code,
            reason_detail=redact_pii_text(redact_text(reason_detail))[0],
            field_paths=field_paths,
            policy_version=self.policy.policy_version,
            payload_sha256=payload_sha256,
            created_at=now,
        )


class _DropSentinel:
    pass


_DROP = _DropSentinel()


__all__ = [
    "DEFAULT_AGGREGATE_FIELDS",
    "DEFAULT_EXEMPLAR_FIELDS",
    "DEFAULT_LINK_FIELDS",
    "DataMinimizer",
    "MinimizationPolicy",
    "MinimizationResult",
    "redact_pii_text",
    "sanitize_uri",
]
