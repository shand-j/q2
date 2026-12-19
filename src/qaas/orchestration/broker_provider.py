"""Production HTTP ``EffectProvider`` bridge to the PRD-004 sandbox broker.

Maps PRD-003's fine-grained per-shard ``EffectProvider`` SPI onto the broker's
authenticated, execution-scoped HTTP API (``/execution/start``,
``/execution/status``, ``/execution/cancel``, ``/execution/reconcile``, and
``/v1/executions/{id}``). Bearer credentials are resolved exclusively from
``env-ref://`` or ``secret://`` references and never logged or persisted.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import math
import os
import re
import time
from collections.abc import Awaitable, Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import quote

import httpx
from pydantic import Field, ValidationError, field_validator
from temporalio import activity as temporal_activity

from qaas.contracts.adapter_spi import (
    AdapterError,
    CancelRequest,
    HealthResult,
    IdempotencyIdentity,
    OperationResult,
    ReconcileRequest,
    StatusRequest,
    check_adapter_version,
)
from qaas.contracts.canonical import (
    compute_shard_idempotency_key,
    compute_shard_key,
    run_spec_sha256,
)
from qaas.contracts.common import (
    CONTRACT_VERSION,
    ContractModel,
    ErrorClass,
    Identifier,
)
from qaas.contracts.models import RunSpec
from qaas.contracts.redaction import redact_text
from qaas.deployment.errors import MissingScopedTokenError, PlaintextSecretError
from qaas.deployment.secrets import SECRET_REF_RE
from qaas.orchestration.errors import OrchestrationError, ProfileResolutionError
from qaas.orchestration.models import (
    Clock,
    SideEffectKind,
    SystemClock,
    deterministic_id,
    ephemeral_secret_ref,
)
from qaas.orchestration.notifications import is_notification_audit_for
from qaas.orchestration.ports import (
    ActiveResources,
    EffectOutcome,
    EffectProvider,
    failed_outcome,
    unknown_timeout_outcome,
)
from qaas.orchestration.sharding import (
    SUBKEY_SUFFIXES,
    compute_suite_digest,
    shard_identity_parts,
    shard_profile_digest,
    strip_subkey,
)

if TYPE_CHECKING:
    from qaas.orchestration.db import OrchestrationStore

DEFAULT_BROKER_TOKEN_REF = "env-ref://BROKER_SERVICE_TOKEN"
_ENV_REF_RE = re.compile(r"^env-ref://[A-Za-z_][A-Za-z0-9_]*$")
_ORDINAL_RE = re.compile(r"^shard-(0*[1-9][0-9]*)-")
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_SHARD_IDEM_RE = re.compile(r"^idem:[0-9a-f]{64}$")
_SHARD_ID_RE = re.compile(r"^shard-(0*[1-9][0-9]*)-[0-9a-fA-F]+$")
_ALLOWED_SUBKEY_RE = re.compile(
    r"^(:cred|:exec|:test|:revoke|:destroy|:finalize:[1-9][0-9]*"
    r"|:notify:[A-Za-z0-9_.-]+)$"
)
_SUBKEY_SUFFIXES = SUBKEY_SUFFIXES
_ACTIVE_OPERATION_STATES = frozenset({"accepted", "running", "waiting"})
_TERMINAL_SHARD_STATES = frozenset(
    {
        "passed",
        "failed",
        "infrastructure_failed",
        "cancelled",
        "quarantined",
        "incomplete",
    }
)
_IDEMPOTENCY_CONFLICT_CODES = frozenset(
    {"IDEMPOTENCY_CONFLICT", "idempotency_conflict"}
)
_PARAM_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_MAX_PARAMETERS_PER_SHARD = 64
_MAX_PARAMETER_STR_CHARS = 1024
_MAX_PARAMETER_INT = (1 << 53) - 1
_DOWNLOAD_PATH_RE = re.compile(
    r"/v1/executions/[A-Za-z0-9_-]{1,128}/artifacts/[0-9a-f]{64}"
)
_MAX_DOWNLOAD_PATH_CHARS = 512
_MAX_STAGED_DOWNLOAD_BYTES = 256 * 1024 * 1024


class BrokerProviderError(OrchestrationError):
    """Typed broker bridge read/stream error with taxonomy and retry flag."""

    code = "broker_provider_error"

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        error_class: ErrorClass = ErrorClass.INFRASTRUCTURE_FAILURE,
        retryable: bool = True,
        outcome: EffectOutcome | None = None,
    ) -> None:
        super().__init__(message, code=code)
        self.error_class = error_class
        self.retryable = retryable
        self.outcome = outcome

    @classmethod
    def from_outcome(
        cls, outcome: EffectOutcome, *, secrets: Iterable[str] = ()
    ) -> BrokerProviderError:
        """Wrap a failed/unknown ``EffectOutcome`` as a typed exception."""
        err = outcome.error
        return cls(
            redact_text(err.message if err else "broker provider call failed", secrets)[
                :512
            ],
            code=err.code if err else "broker_call_failed",
            error_class=(err.error_class if err else ErrorClass.INFRASTRUCTURE_FAILURE),
            retryable=bool(err and err.retryable),
            outcome=outcome,
        )


def _bounded_parameters(
    raw: Any, *, field_name: str = "parameters"
) -> dict[str, str | int | float | bool]:
    """Validate bounded primitive ``str|int|float|bool`` parameters strictly."""
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        msg = f"{field_name} parameter map must be an object"
        raise ValueError(msg)
    if len(raw) > _MAX_PARAMETERS_PER_SHARD:
        msg = (
            f"{field_name} parameter count {len(raw)} exceeds "
            f"limit {_MAX_PARAMETERS_PER_SHARD}"
        )
        raise ValueError(msg)
    clean: dict[str, str | int | float | bool] = {}
    for key in sorted(raw, key=str):
        if not isinstance(key, str) or not _PARAM_KEY_RE.match(key):
            msg = f"{field_name} parameter key {key!r} is invalid"
            raise ValueError(msg)
        value = raw[key]
        if not _is_bounded_primitive(value):
            msg = (
                f"{field_name} parameter {key!r} must be a bounded "
                "str/int/float/bool primitive"
            )
            raise ValueError(msg)
        clean[key] = value
    return clean


def _is_bounded_primitive(value: Any) -> bool:
    if isinstance(value, bool):
        return True
    if type(value) is int:
        return abs(value) <= _MAX_PARAMETER_INT
    if isinstance(value, float):
        return math.isfinite(value)
    if isinstance(value, str):
        return len(value) <= _MAX_PARAMETER_STR_CHARS
    return False


def _normalize_sha256(value: str) -> str:
    digest = value.strip().lower()
    normalized = digest if digest.startswith("sha256:") else f"sha256:{digest}"
    if not _DIGEST_RE.match(normalized):
        msg = "expected staged artifact digest is not sha256:<64 lowercase hex>"
        raise ValueError(msg)
    return normalized


RunSpecLoader = Callable[[str, str], Awaitable[dict[str, Any] | None]]
SecretResolver = Callable[[str], str | None]
Notifier = Callable[[IdempotencyIdentity, str, str], Awaitable[EffectOutcome]]


def constant_time_token_equals(actual: str, expected: str) -> bool:
    """Compare bearer tokens in constant time via SHA-256 pre-hashing.

    Mirrors PRD-004 ``src/auth.ts`` (SHA-256 digest + ``timingSafeEqual``) so
    token length and prefix do not leak through comparison timing.
    """
    actual_digest = hashlib.sha256(actual.encode("utf-8")).digest()
    expected_digest = hashlib.sha256(expected.encode("utf-8")).digest()
    return hmac.compare_digest(actual_digest, expected_digest)


def normalize_policy_checked_by(
    checked_by: str, *, canonical: str = "policy-service"
) -> str:
    """Normalize ``policy_service``/``policy-service`` to the canonical spelling.

    Only for constructing new policy snapshots before RunSpec hashing; an
    embedded, digest-bound ``run_spec.policy`` is always forwarded verbatim.
    """
    if checked_by == "policy_service":
        return canonical
    if checked_by == "policy-service" and canonical == "policy_service":
        return "policy_service"
    return checked_by


def resolve_broker_token(
    token_ref: str,
    *,
    env: Mapping[str, str] | None = None,
    secret_resolver: SecretResolver | None = None,
) -> str:
    """Resolve a broker bearer token from ``env-ref://`` or ``secret://``.

    Raises:
        PlaintextSecretError: If ``token_ref`` is a literal token or malformed.
        MissingScopedTokenError: If the referenced secret is unset or invalid.
    """
    source = os.environ if env is None else env
    value: str | None = None
    if _ENV_REF_RE.match(token_ref):
        value = source.get(token_ref.removeprefix("env-ref://"))
    elif SECRET_REF_RE.match(token_ref):
        if secret_resolver is not None:
            value = secret_resolver(token_ref)
    else:
        msg = "broker token must be an env-ref:// or secret:// reference"
        raise PlaintextSecretError(msg)

    token = (value or "").strip()
    if not token:
        msg = f"broker service token is not configured for reference {token_ref}"
        raise MissingScopedTokenError(msg)
    if not re.fullmatch(r"\S{24,512}", token):
        msg = "broker service token must be 24..512 non-whitespace characters"
        raise MissingScopedTokenError(msg)
    return token


class BrokerProviderConfig(ContractModel):
    """Fail-closed connection and polling settings for the broker bridge."""

    base_url: str = Field(min_length=1, max_length=512)
    instance_id: Identifier
    token_ref: str = DEFAULT_BROKER_TOKEN_REF
    request_timeout_seconds: float = Field(
        default=30.0, gt=0, le=300, allow_inf_nan=False
    )
    poll_interval_seconds: float = Field(default=1.0, gt=0, le=60, allow_inf_nan=False)
    execution_timeout_seconds: float = Field(
        default=1800.0, gt=0, le=86400, allow_inf_nan=False
    )
    term_grace_seconds: int = Field(default=10, ge=0, le=300)
    teardown_confirm_timeout_seconds: float = Field(
        default=2.0, gt=0, le=60, allow_inf_nan=False
    )
    log_chunk_limit: int = Field(default=50, ge=1, le=2000)

    @field_validator("base_url")
    @classmethod
    def _validate_base_url(cls, value: str) -> str:
        try:
            url = httpx.URL(value.strip())
        except httpx.InvalidURL as exc:
            msg = "broker base_url is not a valid URL"
            raise ValueError(msg) from exc
        if url.scheme not in ("http", "https") or not url.host:
            msg = "broker base_url must be an http:// or https:// URL with a host"
            raise ValueError(msg)
        if url.username or url.password or url.query or url.fragment:
            msg = "broker base_url must not contain userinfo, query, or fragment"
            raise ValueError(msg)
        return str(url).rstrip("/")

    @field_validator("token_ref")
    @classmethod
    def _validate_token_ref(cls, value: str) -> str:
        if not (_ENV_REF_RE.match(value) or SECRET_REF_RE.match(value)):
            msg = "token_ref must be an env-ref:// or secret:// reference"
            raise PlaintextSecretError(msg)
        return value


@dataclass(frozen=True)
class _ShardView:
    shard_key: str
    ordinal: int
    total: int
    idempotency_key: str
    state: str
    outcome: str | None
    classification: str | None
    error_code: str | None
    message: str | None
    retryable: bool
    sandbox_id: str | None
    destroyed: bool
    artifacts: list[dict[str, Any]]
    missing_evidence: list[str]
    egress_denials: int
    exit_code: int | None = None
    timed_out: bool = False
    truncated: bool = False
    provenance: dict[str, Any] | None = None
    attempt: int = 1

    @property
    def terminal(self) -> bool:
        return self.state in _TERMINAL_SHARD_STATES


@dataclass(frozen=True)
class _ExecutionView:
    execution_id: str
    instance_id: str
    run_id: str
    attempt: int
    idempotency_key: str
    run_spec_sha256: str
    state: str
    outcome: str | None
    complete: bool
    missing_required: list[str]
    cancellation_requested: bool
    shards: list[_ShardView]
    created_at: str
    updated_at: str


class _BrokerCallError(Exception):
    def __init__(self, outcome: EffectOutcome) -> None:
        message = outcome.error.message if outcome.error else "broker call failed"
        super().__init__(message)
        self.outcome = outcome


def _require_str(mapping: Mapping[str, Any], key: str) -> str:
    value = mapping.get(key)
    if not isinstance(value, str) or not value:
        msg = f"broker payload field {key!r} must be a non-empty string"
        raise ValueError(msg)
    return value


def _optional_str(mapping: Mapping[str, Any], key: str) -> str | None:
    value = mapping.get(key)
    if value is None:
        return None
    if not isinstance(value, str):
        msg = f"broker payload field {key!r} must be a string or null"
        raise ValueError(msg)
    return value


def _str_list(mapping: Mapping[str, Any], key: str) -> list[str]:
    value = mapping.get(key, [])
    if not isinstance(value, list) or any(not isinstance(v, str) for v in value):
        msg = f"broker payload field {key!r} must be a list of strings"
        raise ValueError(msg)
    return list(value)


def _parse_shard(raw: Any) -> _ShardView:
    if not isinstance(raw, dict):
        msg = "broker shard record must be an object"
        raise ValueError(msg)
    attempts = raw.get("attempts")
    if not isinstance(attempts, list) or not attempts:
        msg = "broker shard record must carry at least one attempt"
        raise ValueError(msg)
    latest = attempts[-1]
    if not isinstance(latest, dict):
        msg = "broker shard attempt must be an object"
        raise ValueError(msg)
    ordinal = raw.get("ordinal")
    total = raw.get("total")
    if type(ordinal) is not int or type(total) is not int:
        msg = "broker shard ordinal and total must be integers"
        raise ValueError(msg)
    provenance = latest.get("provenance")
    destroyed = (
        bool(provenance.get("destroyed", False))
        if isinstance(provenance, dict)
        else False
    )
    artifacts = latest.get("artifacts") or []
    if not isinstance(artifacts, list) or any(
        not isinstance(a, dict) for a in artifacts
    ):
        msg = "broker shard artifacts must be a list of objects"
        raise ValueError(msg)
    egress_denials = latest.get("egress_denials", 0)
    exit_code = latest.get("exit_code")
    attempt_no = latest.get("attempt")
    return _ShardView(
        shard_key=_require_str(raw, "shard_key"),
        ordinal=ordinal,
        total=total,
        idempotency_key=_require_str(latest, "idempotency_key"),
        state=_require_str(latest, "state"),
        outcome=_optional_str(latest, "outcome"),
        classification=_optional_str(latest, "classification"),
        error_code=_optional_str(latest, "error_code"),
        message=_optional_str(latest, "message"),
        retryable=bool(latest.get("retryable", False)),
        sandbox_id=_optional_str(latest, "sandbox_id"),
        destroyed=destroyed,
        artifacts=[dict(a) for a in artifacts],
        missing_evidence=_str_list(latest, "missing_evidence"),
        egress_denials=int(egress_denials) if type(egress_denials) is int else 0,
        exit_code=exit_code if type(exit_code) is int else None,
        timed_out=bool(latest.get("timed_out", False)),
        truncated=bool(latest.get("truncated", False)),
        provenance=dict(provenance) if isinstance(provenance, dict) else None,
        attempt=attempt_no if type(attempt_no) is int and attempt_no >= 1 else 1,
    )


def _parse_execution(raw: Any) -> _ExecutionView:
    if not isinstance(raw, dict):
        msg = "broker execution record must be an object"
        raise ValueError(msg)
    shards_raw = raw.get("shards")
    if not isinstance(shards_raw, list):
        msg = "broker execution record shards must be a list"
        raise ValueError(msg)
    attempt = raw.get("attempt")
    if type(attempt) is not int or attempt < 1:
        msg = "broker execution attempt must be a positive integer"
        raise ValueError(msg)
    return _ExecutionView(
        execution_id=_require_str(raw, "execution_id"),
        instance_id=_require_str(raw, "instance_id"),
        run_id=_require_str(raw, "run_id"),
        attempt=attempt,
        idempotency_key=_require_str(raw, "idempotency_key"),
        run_spec_sha256=_require_str(raw, "run_spec_sha256"),
        state=_require_str(raw, "state"),
        outcome=_optional_str(raw, "outcome"),
        complete=bool(raw.get("complete", False)),
        missing_required=_str_list(raw, "missing_required"),
        cancellation_requested=bool(raw.get("cancellation_requested", False)),
        shards=[_parse_shard(s) for s in shards_raw],
        created_at=_require_str(raw, "created_at"),
        updated_at=_require_str(raw, "updated_at"),
    )


def _strip_subkey(idempotency_key: str) -> str:
    return strip_subkey(idempotency_key)


def _dump_spi_request(model: ContractModel) -> dict[str, Any]:
    """Serialize SPI request models omitting unset optional fields.

    ``IdempotencyIdentity.request_sha256`` is an optional string (not nullable)
    in SPI ``common.json``; ``StatusRequest``/``CancelRequest``/``ReconcileRequest``
    contain no required-nullable fields, so ``exclude_none=True`` is exact on
    them. Canonical ``run_spec`` mappings are NEVER dumped with this helper
    because RunSpec requires explicit ``null`` for ``event_id``,
    ``context_manifest``, and ``authoring_profile``.
    """
    if isinstance(model, (StatusRequest, CancelRequest, ReconcileRequest)):
        return model.model_dump(mode="json", exclude_none=True)
    data = model.model_dump(mode="json")
    if isinstance(model, IdempotencyIdentity):
        if model.request_sha256 is None:
            data.pop("request_sha256", None)
        if model.shard_id is None:
            data.pop("shard_id", None)
    return data


def _ordinal_from_shard_id(shard_id: str | None) -> int | None:
    if not shard_id:
        return None
    match = _ORDINAL_RE.match(shard_id)
    return int(match.group(1)) if match else None


def _redact(message: str, token: str) -> str:
    return redact_text(message, [token] if token else [])[:512]


class HttpBrokerEffectProvider:
    """Authenticated ``httpx.AsyncClient`` bridge implementing ``EffectProvider``.

    Lifecycle mapping (ADR-009 section 6, Gaps A-D):
    - ``provision_sandbox`` single-flights ``POST /execution/start`` (or
      ``POST /v1/executions`` when explicit shard parameters are configured)
      for the full contiguous ``1..total`` shard-key plan and adopts the
      broker's ``exec_<id>`` handle as the execution-scoped sandbox handle.
      Duplicate per-shard calls reuse the same broker execution.
    - ``issue_credentials`` and ``start_command`` bind to the policy-checked
      execution; the broker mints destination-scoped credentials and compiles
      the signed runner command inside the VM.
    - ``execute_tests`` polls ``/execution/status`` and reads
      ``/v1/executions/{id}/shards`` to translate this shard's terminal outcome
      into ``EffectOutcome`` without fabricating passes or S3 references.
    - ``revoke_credentials`` and ``destroy_sandbox`` are non-destructive to
      sibling shards once this shard is terminal (the broker tears down each
      shard VM in its own ``finally`` block), and request ``/execution/cancel``
      only while this shard is still active.
    - ``terminate_command`` resolves the original RunSpec ``idempotency_key``
      (never ``:exec``/``:test`` sub-keys) for ``/execution/cancel`` because
      SPI ``cancelRequest`` forbids ``provider_handle``.
    """

    def __init__(
        self,
        config: BrokerProviderConfig,
        *,
        client: httpx.AsyncClient | None = None,
        env: Mapping[str, str] | None = None,
        secret_resolver: SecretResolver | None = None,
        run_spec_loader: RunSpecLoader | None = None,
        shard_parameters: Mapping[str, Mapping[int, dict[str, Any]]] | None = None,
        notifier: Notifier | None = None,
        clock: Clock | None = None,
        store: OrchestrationStore | None = None,
    ) -> None:
        """Initialize the bridge, failing closed if URL or token is invalid."""
        self.config = config
        self.instance_id = config.instance_id
        self._token = resolve_broker_token(
            config.token_ref, env=env, secret_resolver=secret_resolver
        )
        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(
            base_url=config.base_url,
            timeout=httpx.Timeout(config.request_timeout_seconds),
        )
        self._run_spec_loader = run_spec_loader
        self._shard_parameters = dict(shard_parameters or {})
        self._notifier = notifier
        self._clock = clock or SystemClock()
        self._store = store
        self._run_specs: dict[tuple[str, str], RunSpec] = {}
        self._run_idem_keys: dict[tuple[str, str, int], str] = {}
        self._executions: dict[tuple[str, str, int], str] = {}
        self._sandbox_to_execution: dict[str, str] = {}
        self._shard_plans: dict[tuple[str, str, int], int] = {}
        self._start_locks: dict[tuple[str, str, int], asyncio.Lock] = {}
        self._profile_digests: dict[tuple[str, str], str] = {}
        self._profile_items: dict[tuple[str, str], dict[str, Any]] = {}
        self._state_lock = asyncio.Lock()

    @property
    def execution_timeout_seconds(self) -> float:
        """Return the configured per-execution broker timeout budget."""
        return self.config.execution_timeout_seconds

    async def aclose(self) -> None:
        """Close the underlying HTTP client if owned by this provider."""
        if self._owns_client:
            await self._client.aclose()

    async def __aenter__(self) -> HttpBrokerEffectProvider:
        """Return this provider as an async context manager."""
        return self

    async def __aexit__(self, *exc: object) -> None:
        """Close the owned HTTP client on context exit."""
        await self.aclose()

    def register_shard_plan(
        self, *, run_id: str, attempt: int, shard_count: int
    ) -> None:
        """Record the exact ``1..total`` workflow shard plan for a run attempt."""
        if shard_count >= 1:
            self._shard_plans[(self.instance_id, run_id, attempt)] = shard_count

    def _cached_profile_digest(self, spec: RunSpec) -> str | None:
        if spec.execution_profile.sha256:
            return spec.execution_profile.sha256
        return self._profile_digests.get(
            (spec.execution_profile.profile_id, spec.execution_profile.version)
        )

    async def resolve_profile_digest(self, spec: RunSpec) -> str:
        """Resolve the broker's signed profile digest, failing closed on error.

        Uses ``GET /v1/profiles`` (cached per profile/version) when
        ``execution_profile.sha256`` is omitted. Never returns an empty digest:
        lookup failures raise :class:`ProfileResolutionError` so callers fail
        closed before persisting shard rows or dispatching ``/execution/start``.
        """
        if spec.execution_profile.sha256:
            return spec.execution_profile.sha256
        cache_key = (spec.execution_profile.profile_id, spec.execution_profile.version)
        async with self._state_lock:
            cached = self._profile_digests.get(cache_key)
        if cached and _DIGEST_RE.match(cached):
            return cached
        profiles = await self._fetch_profiles()
        async with self._state_lock:
            self._cache_profile_entries(profiles)
            resolved = self._profile_digests.get(cache_key)
        if not resolved:
            raise ProfileResolutionError(
                f"runner profile {cache_key[0]}@{cache_key[1]} "
                "has no signed digest on broker",
                error_class=ErrorClass.MISSING_CONTEXT,
                retryable=False,
                code="profile_not_found",
            )
        return resolved

    async def _fetch_profiles(self) -> list[dict[str, Any]]:
        try:
            payload = await self._call("GET", "/v1/profiles")
        except _BrokerCallError as exc:
            err = exc.outcome.error
            raise ProfileResolutionError(
                err.message if err else "broker /v1/profiles lookup failed",
                error_class=(
                    err.error_class if err else ErrorClass.INFRASTRUCTURE_FAILURE
                ),
                retryable=(
                    bool(err and err.retryable)
                    or (
                        err is not None
                        and err.error_class == ErrorClass.INFRASTRUCTURE_FAILURE
                    )
                ),
                code=err.code if err else "profile_lookup_failed",
            ) from exc
        profiles = payload.get("profiles") if isinstance(payload, dict) else None
        if not isinstance(profiles, list):
            raise ProfileResolutionError(
                "broker /v1/profiles response is missing a profiles list",
                error_class=ErrorClass.MALFORMED_RESPONSE,
                retryable=False,
                code="malformed_profiles_response",
            )
        return [entry for entry in profiles if isinstance(entry, dict)]

    def _cache_profile_entries(self, profiles: list[dict[str, Any]]) -> None:
        for entry in profiles:
            if (
                isinstance(entry.get("profile_id"), str)
                and isinstance(entry.get("version"), str)
                and isinstance(entry.get("digest"), str)
                and _DIGEST_RE.match(entry["digest"])
            ):
                key = (entry["profile_id"], entry["version"])
                self._profile_digests[key] = entry["digest"]
                self._profile_items[key] = dict(entry)

    async def resolve_profile_metadata(self, spec: RunSpec) -> dict[str, Any]:
        """Return profile ``digest`` and ``required_evidence`` for ``spec``.

        Fetches and caches full ``/v1/profiles`` items so evidence planning can
        verify the signed digest and read broker-required evidence kinds.
        """
        cache_key = (spec.execution_profile.profile_id, spec.execution_profile.version)
        async with self._state_lock:
            item = self._profile_items.get(cache_key)
        if item is None:
            profiles = await self._fetch_profiles()
            async with self._state_lock:
                self._cache_profile_entries(profiles)
                item = self._profile_items.get(cache_key)
        if item is None or not _DIGEST_RE.match(str(item.get("digest") or "")):
            raise ProfileResolutionError(
                f"runner profile {cache_key[0]}@{cache_key[1]} "
                "has no signed profile metadata on broker",
                error_class=ErrorClass.MISSING_CONTEXT,
                retryable=False,
                code="profile_not_found",
            )
        digest = str(item["digest"])
        if spec.execution_profile.sha256 and spec.execution_profile.sha256 != digest:
            raise ProfileResolutionError(
                "broker /v1/profiles digest does not match execution_profile.sha256",
                error_class=ErrorClass.SECURITY_SIGNAL,
                retryable=False,
                code="profile_digest_mismatch",
            )
        raw_required = item.get("required_evidence")
        required_evidence: list[str] | None = None
        if isinstance(raw_required, list) and all(
            isinstance(v, str) for v in raw_required
        ):
            required_evidence = list(raw_required)
        result = dict(item)
        result["digest"] = digest
        result["required_evidence"] = required_evidence
        return result

    async def get_execution_record(
        self,
        execution_id: str,
        *,
        expected_run_id: str | None = None,
        expected_attempt: int | None = None,
    ) -> dict[str, Any]:
        """Fetch the full broker execution record from ``GET /v1/executions/{id}``.

        Raises:
            BrokerProviderError: On HTTP failure, malformed payload, or
                cross-instance / run / attempt identity mismatch.
        """
        if not isinstance(execution_id, str) or not execution_id.strip():
            raise BrokerProviderError(
                "execution_id must be a non-empty string",
                code="invalid_execution_id",
                error_class=ErrorClass.MISSING_CONTEXT,
                retryable=False,
            )
        try:
            payload = await self._call(
                "GET",
                f"/v1/executions/{quote(execution_id, safe='')}",
                handle=execution_id,
            )
        except _BrokerCallError as exc:
            raise BrokerProviderError.from_outcome(
                exc.outcome, secrets=(self._token,)
            ) from None
        raw = payload.get("execution") if isinstance(payload, dict) else None
        try:
            view = _parse_execution(raw)
        except ValueError as exc:
            raise BrokerProviderError(
                _redact(f"malformed broker execution record: {exc}", self._token),
                code="malformed_execution",
                error_class=ErrorClass.MALFORMED_RESPONSE,
                retryable=False,
            ) from exc
        if view.instance_id != self.instance_id:
            raise BrokerProviderError(
                "broker execution belongs to another engagement",
                code="cross_instance_access_denied",
                error_class=ErrorClass.SECURITY_SIGNAL,
                retryable=False,
            )
        if (expected_run_id is not None and view.run_id != expected_run_id) or (
            expected_attempt is not None and view.attempt != expected_attempt
        ):
            raise BrokerProviderError(
                "broker execution record does not match requested run/attempt",
                code="broker_identity_mismatch",
                error_class=ErrorClass.SECURITY_SIGNAL,
                retryable=False,
            )
        async with self._state_lock:
            self._executions[(view.instance_id, view.run_id, view.attempt)] = (
                view.execution_id
            )
            self._run_idem_keys[(view.instance_id, view.run_id, view.attempt)] = (
                view.idempotency_key
            )
            for shard in view.shards:
                if shard.sandbox_id:
                    self._sandbox_to_execution[shard.sandbox_id] = view.execution_id
        return dict(raw) if isinstance(raw, dict) else {}

    async def get_execution_shards(
        self,
        execution_id: str,
        *,
        expected_run_id: str | None = None,
        expected_attempt: int | None = None,
    ) -> list[dict[str, Any]]:
        """Fetch authoritative shard attempts from ``GET /v1/executions/{id}/shards``.

        Used by the evidence gate so ``egress_denials`` is verified against the
        broker's REST shard endpoint even when SPI status reports ``succeeded``.
        """
        if not isinstance(execution_id, str) or not execution_id.strip():
            raise BrokerProviderError(
                "execution_id must be a non-empty string",
                code="invalid_execution_id",
                error_class=ErrorClass.MISSING_CONTEXT,
                retryable=False,
            )
        try:
            view = await self._get_execution(
                quote(execution_id, safe=""),
                expected_run_id=expected_run_id,
                expected_attempt=expected_attempt,
            )
            if view is None:
                raise _BrokerCallError(
                    failed_outcome(
                        ErrorClass.MISSING_CONTEXT,
                        "execution_not_found",
                        "broker execution not found",
                        retryable=False,
                        handle=execution_id,
                    )
                )
            payload = await self._call(
                "GET",
                f"/v1/executions/{quote(execution_id, safe='')}/shards",
                handle=execution_id,
            )
        except _BrokerCallError as exc:
            raise BrokerProviderError.from_outcome(
                exc.outcome, secrets=(self._token,)
            ) from None
        raw_shards = payload.get("shards") if isinstance(payload, dict) else None
        if not isinstance(raw_shards, list) or any(
            not isinstance(s, dict) for s in raw_shards
        ):
            raise BrokerProviderError(
                "malformed broker shards response: expected a shards list",
                code="malformed_execution",
                error_class=ErrorClass.MALFORMED_RESPONSE,
                retryable=False,
            )
        return [dict(s) for s in raw_shards]

    async def fetch_staged_artifact(
        self,
        download_path: str,
        *,
        expected_size_bytes: int,
        staged_sha256: str,
        max_size_bytes: int = _MAX_STAGED_DOWNLOAD_BYTES,
        timeout_seconds: float = 120.0,
    ) -> bytes:
        """Stream a staged artifact from broker and verify size and SHA-256.

        Uses bearer auth on the broker origin, ``follow_redirects=False``, and
        never returns bytes unless HTTP 200, Content-Length (when present),
        streamed byte count, and ``staged_sha256`` all match.

        Raises:
            BrokerProviderError: On invalid path/digest, non-200 response,
                redirect, timeout, size overrun/mismatch, or digest mismatch.
        """
        if (
            not isinstance(download_path, str)
            or not download_path.startswith("/")
            or download_path.startswith("//")
            or len(download_path) > _MAX_DOWNLOAD_PATH_CHARS
            or _DOWNLOAD_PATH_RE.fullmatch(download_path) is None
            or (bool(self._token) and self._token in download_path)
        ):
            raise BrokerProviderError(
                "artifact download_path is not a valid broker staged artifact path",
                code="invalid_download_path",
                error_class=ErrorClass.SECURITY_SIGNAL,
                retryable=False,
            )
        if not isinstance(staged_sha256, str):
            raise BrokerProviderError(
                "expected staged artifact digest must be a string",
                code="invalid_staged_digest",
                error_class=ErrorClass.MALFORMED_RESPONSE,
                retryable=False,
            )
        try:
            expected_digest = _normalize_sha256(staged_sha256)
        except ValueError as exc:
            raise BrokerProviderError(
                str(exc),
                code="invalid_staged_digest",
                error_class=ErrorClass.MALFORMED_RESPONSE,
                retryable=False,
            ) from None
        ceiling = min(max(0, max_size_bytes), _MAX_STAGED_DOWNLOAD_BYTES)
        if (
            type(expected_size_bytes) is not int
            or expected_size_bytes < 0
            or expected_size_bytes > ceiling
        ):
            raise BrokerProviderError(
                "expected staged artifact size exceeds bounded download limit",
                code="artifact_size_limit",
                error_class=ErrorClass.SECURITY_SIGNAL,
                retryable=False,
            )
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise BrokerProviderError(
                "artifact download timeout_seconds must be a positive finite number",
                code="invalid_download_timeout",
                error_class=ErrorClass.MALFORMED_RESPONSE,
                retryable=False,
            )
        try:
            base = httpx.URL(self.config.base_url)
            target = httpx.URL(f"{self.config.base_url}{download_path}")
        except (httpx.InvalidURL, ValueError):
            raise BrokerProviderError(
                "artifact download URL is invalid",
                code="invalid_download_path",
                error_class=ErrorClass.SECURITY_SIGNAL,
                retryable=False,
            ) from None
        if (
            target.scheme != base.scheme
            or target.host != base.host
            or target.port != base.port
            or target.query
            or target.fragment
        ):
            raise BrokerProviderError(
                "artifact download URL does not stay on configured broker origin",
                code="artifact_origin_mismatch",
                error_class=ErrorClass.SECURITY_SIGNAL,
                retryable=False,
            )

        total_budget = min(float(timeout_seconds), 300.0)
        request_timeout = httpx.Timeout(
            min(60.0, total_budget), connect=min(60.0, total_budget)
        )
        headers = {
            "Authorization": f"Bearer {self._token}",
            "Accept": "application/octet-stream",
        }
        deadline = time.monotonic() + total_budget
        hasher = hashlib.sha256()
        chunks: list[bytes] = []
        received = 0
        try:
            async with self._client.stream(
                "GET",
                str(target),
                headers=headers,
                follow_redirects=False,
                timeout=request_timeout,
            ) as response:
                status_code = response.status_code
                if status_code != 200:
                    if 300 <= status_code < 400:
                        raise BrokerProviderError(
                            f"artifact download redirect HTTP {status_code} refused",
                            code="artifact_redirect_forbidden",
                            error_class=ErrorClass.SECURITY_SIGNAL,
                            retryable=False,
                        )
                    retryable = status_code in (408, 429) or status_code >= 500
                    err_class = (
                        ErrorClass.PROVIDER_THROTTLE
                        if status_code == 429
                        else ErrorClass.INFRASTRUCTURE_FAILURE
                        if retryable
                        else ErrorClass.SECURITY_SIGNAL
                        if status_code in (401, 403)
                        else ErrorClass.MALFORMED_RESPONSE
                    )
                    raise BrokerProviderError(
                        f"broker artifact download failed with HTTP {status_code}",
                        code="artifact_download_http_error",
                        error_class=err_class,
                        retryable=retryable,
                    )
                content_length = response.headers.get("content-length")
                if content_length is not None:
                    stripped = content_length.strip()
                    if not stripped.isdigit() or int(stripped) != expected_size_bytes:
                        raise BrokerProviderError(
                            "artifact Content-Length does not match expected size",
                            code="artifact_size_mismatch",
                            error_class=ErrorClass.SECURITY_SIGNAL,
                            retryable=False,
                        )
                async for chunk in response.aiter_bytes(chunk_size=65536):
                    received += len(chunk)
                    if received > expected_size_bytes:
                        raise BrokerProviderError(
                            "artifact stream exceeded expected size; aborted",
                            code="artifact_size_overrun",
                            error_class=ErrorClass.SECURITY_SIGNAL,
                            retryable=False,
                        )
                    if time.monotonic() > deadline:
                        raise BrokerProviderError(
                            "artifact download exceeded total time budget",
                            code="artifact_download_timeout",
                            error_class=ErrorClass.INFRASTRUCTURE_FAILURE,
                            retryable=True,
                        )
                    hasher.update(chunk)
                    chunks.append(chunk)
        except BrokerProviderError:
            raise
        except (httpx.HTTPError, httpx.StreamError) as exc:
            raise BrokerProviderError(
                f"broker artifact download transport error: {type(exc).__name__}",
                code="artifact_download_transport",
                error_class=ErrorClass.INFRASTRUCTURE_FAILURE,
                retryable=True,
            ) from None

        if received != expected_size_bytes:
            raise BrokerProviderError(
                f"artifact byte count {received} != expected {expected_size_bytes}",
                code="artifact_size_mismatch",
                error_class=ErrorClass.SECURITY_SIGNAL,
                retryable=False,
            )
        actual_digest = f"sha256:{hasher.hexdigest()}"
        if not hmac.compare_digest(actual_digest, expected_digest):
            raise BrokerProviderError(
                "artifact SHA-256 does not match staged_sha256",
                code="artifact_digest_mismatch",
                error_class=ErrorClass.SECURITY_SIGNAL,
                retryable=False,
            )
        return b"".join(chunks)

    def _remember_spec(self, spec: RunSpec, attempt: int) -> None:
        self._run_specs[(spec.instance_id, spec.run_id)] = spec
        self._run_idem_keys[(spec.instance_id, spec.run_id, attempt)] = (
            spec.idempotency_key
        )

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._token}",
            "Accept": "application/json",
        }

    def _unknown(self, handle: str | None, message: str | None = None) -> EffectOutcome:
        outcome = unknown_timeout_outcome(handle)
        if message and outcome.error is not None:
            return outcome.model_copy(
                update={"error": outcome.error.model_copy(update={"message": message})}
            )
        return outcome

    def _malformed(self, detail: str, *, dispatched: bool) -> EffectOutcome:
        error = AdapterError(
            error_class=ErrorClass.MALFORMED_RESPONSE,
            code="malformed_broker_response",
            message=_redact(f"malformed broker response: {detail}", self._token),
            retryable=False,
            outcome_unknown=dispatched,
        )
        if dispatched:
            return EffectOutcome(state="unknown", error=error)
        return EffectOutcome(state="failed", error=error)

    def _http_error_outcome(
        self,
        status_code: int,
        payload: Any,
        *,
        dispatched: bool,
        handle: str | None,
        rest_start: bool = False,
    ) -> EffectOutcome:
        err = payload.get("error") if isinstance(payload, dict) else None
        err = err if isinstance(err, dict) else {}
        code = str(err.get("code") or f"HTTP_{status_code}")
        raw_message = str(err.get("message") or f"broker returned HTTP {status_code}")
        message = _redact(raw_message, self._token)
        classification = err.get("error_class") or err.get("classification")
        outcome_unknown = bool(err.get("outcome_unknown", False))

        if (
            code == "UNKNOWN_OUTCOME"
            or outcome_unknown
            or classification == ErrorClass.UNKNOWN.value
        ):
            return EffectOutcome(
                state="unknown",
                provider_handle=handle,
                error=AdapterError(
                    error_class=ErrorClass.UNKNOWN,
                    code=code,
                    message=message,
                    retryable=False,
                    outcome_unknown=True,
                ),
            )
        if dispatched and (status_code >= 500 or status_code == 408):
            return EffectOutcome(
                state="unknown",
                provider_handle=handle,
                error=AdapterError(
                    error_class=ErrorClass.UNKNOWN,
                    code="broker_dispatch_unconfirmed",
                    message=message,
                    retryable=False,
                    outcome_unknown=True,
                ),
            )
        if rest_start and status_code == 422 and code == "VALIDATION_FAILED":
            validation_class = (
                ErrorClass.MISSING_CONTEXT
                if "prior attempt is required" in raw_message.lower()
                else ErrorClass.MALFORMED_RESPONSE
            )
            return failed_outcome(
                validation_class,
                code,
                message,
                retryable=False,
                handle=handle,
            )

        error_class: ErrorClass
        try:
            error_class = ErrorClass(str(classification))
        except ValueError:
            if status_code in (401, 403):
                error_class = ErrorClass.SECURITY_SIGNAL
            elif status_code == 409:
                error_class = (
                    ErrorClass.SECURITY_SIGNAL
                    if code in _IDEMPOTENCY_CONFLICT_CODES
                    else ErrorClass.PRODUCT_FAILURE
                )
            elif status_code == 422:
                error_class = ErrorClass.PRODUCT_FAILURE
            elif status_code == 404:
                error_class = ErrorClass.MISSING_CONTEXT
            elif status_code == 429:
                error_class = ErrorClass.PROVIDER_THROTTLE
            else:
                error_class = ErrorClass.INFRASTRUCTURE_FAILURE
        if error_class == ErrorClass.UNKNOWN:
            error_class = ErrorClass.INFRASTRUCTURE_FAILURE

        if code in _IDEMPOTENCY_CONFLICT_CODES:
            code = "idempotency_conflict"
            error_class = ErrorClass.SECURITY_SIGNAL
        retryable = error_class == ErrorClass.PROVIDER_THROTTLE or (
            error_class == ErrorClass.INFRASTRUCTURE_FAILURE
            and bool(err.get("retryable", status_code >= 500))
            and not dispatched
        )
        return failed_outcome(
            error_class,
            code,
            message,
            retryable=retryable,
            handle=handle,
        )

    async def _call(
        self,
        method: str,
        path: str,
        *,
        body: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
        dispatched: bool = False,
        allow_not_found: bool = False,
        handle: str | None = None,
    ) -> Any:
        url = (
            path
            if path.startswith(("http://", "https://"))
            else f"{self.config.base_url}{path}"
        )
        try:
            response = await self._client.request(
                method,
                url,
                json=body,
                params=params,
                headers=self._headers(),
            )
        except httpx.ConnectError as exc:
            raise _BrokerCallError(
                failed_outcome(
                    ErrorClass.INFRASTRUCTURE_FAILURE,
                    "broker_unreachable",
                    f"broker connection failed before dispatch: {type(exc).__name__}",
                    retryable=True,
                    handle=handle,
                )
            ) from None
        except (httpx.TimeoutException, httpx.TransportError) as exc:
            if dispatched:
                raise _BrokerCallError(self._unknown(handle)) from None
            raise _BrokerCallError(
                failed_outcome(
                    ErrorClass.INFRASTRUCTURE_FAILURE,
                    "broker_transport_error",
                    f"broker transport error: {type(exc).__name__}",
                    retryable=True,
                    handle=handle,
                )
            ) from None

        if response.status_code == 404 and allow_not_found:
            return None
        rest_start = method == "POST" and path.rstrip("/") == "/v1/executions"
        try:
            payload: Any = response.json()
        except ValueError:
            if response.status_code >= 400 and not (
                response.status_code == 404 and allow_not_found
            ):
                outcome = self._http_error_outcome(
                    response.status_code,
                    {},
                    dispatched=dispatched,
                    handle=handle,
                    rest_start=rest_start,
                )
                raise _BrokerCallError(outcome) from None
            raise _BrokerCallError(
                self._malformed("response body is not JSON", dispatched=dispatched)
            ) from None

        if response.status_code >= 400:
            raise _BrokerCallError(
                self._http_error_outcome(
                    response.status_code,
                    payload,
                    dispatched=dispatched,
                    handle=handle,
                    rest_start=rest_start,
                )
            )
        return payload

    @staticmethod
    def _parse_operation_result(payload: Any, *, dispatched: bool) -> OperationResult:
        try:
            result = OperationResult.model_validate(payload)
            check_adapter_version(result.contract_version)
            return result
        except (ValidationError, ValueError) as exc:
            raise _BrokerCallError(
                EffectOutcome(
                    state="unknown" if dispatched else "failed",
                    error=AdapterError(
                        error_class=ErrorClass.MALFORMED_RESPONSE,
                        code="invalid_operation_result",
                        message="broker operationResult failed SPI schema validation",
                        retryable=False,
                        outcome_unknown=dispatched,
                    ),
                )
            ) from exc

    @staticmethod
    def _operation_error_outcome(
        result: OperationResult, handle: str | None
    ) -> EffectOutcome:
        error = result.error or AdapterError(
            error_class=ErrorClass.INFRASTRUCTURE_FAILURE,
            code=f"broker_{result.state}",
            message=f"broker execution entered state {result.state}",
            retryable=False,
            outcome_unknown=result.state == "unknown",
        )
        if result.state == "unknown" or error.outcome_unknown:
            return EffectOutcome(state="unknown", provider_handle=handle, error=error)
        return EffectOutcome(state="failed", provider_handle=handle, error=error)

    def _validate_instance(self, instance_id: str) -> EffectOutcome | None:
        if instance_id != self.instance_id:
            return failed_outcome(
                ErrorClass.SECURITY_SIGNAL,
                "cross_instance_access_denied",
                "identity instance_id does not match broker engagement",
                retryable=False,
            )
        return None

    def _security_failure(
        self, code: str, message: str, *, handle: str | None = None
    ) -> EffectOutcome:
        return failed_outcome(
            ErrorClass.SECURITY_SIGNAL,
            code,
            message,
            retryable=False,
            handle=handle,
        )

    def _verify_result_identity(
        self,
        result: OperationResult,
        *,
        expected: IdempotencyIdentity,
        expected_handle: str | None = None,
        verify_key: bool = True,
    ) -> None:
        """Verify broker OperationResult identity before caching or succeeding."""
        actual = result.identity
        mismatch = (
            actual.instance_id != expected.instance_id
            or actual.run_id != expected.run_id
            or actual.attempt != expected.attempt
            or (verify_key and actual.idempotency_key != expected.idempotency_key)
            or (
                expected.request_sha256 is not None
                and actual.request_sha256 != expected.request_sha256
            )
            or (actual.shard_id is not None and actual.shard_id != expected.shard_id)
            or (
                expected_handle is not None
                and result.provider_handle is not None
                and result.provider_handle != expected_handle
            )
        )
        if mismatch:
            raise _BrokerCallError(
                self._security_failure(
                    "broker_identity_mismatch",
                    "broker OperationResult.identity does not match the "
                    "requested execution identity",
                    handle=expected_handle or result.provider_handle,
                )
            )

    async def _validate_pre_dispatch_binding(
        self, identity: IdempotencyIdentity, spec: RunSpec
    ) -> EffectOutcome | None:
        """Validate RunSpec and identity binding before any cache write or HTTP."""
        if (
            identity.instance_id != self.instance_id
            or spec.instance_id != self.instance_id
            or identity.instance_id != spec.instance_id
            or spec.source.instance_id not in (None, self.instance_id)
        ):
            return self._security_failure(
                "cross_instance_access_denied",
                "run_spec and identity instance_id must match the broker engagement",
            )
        if spec.run_id != identity.run_id:
            return self._security_failure(
                "identity_binding_mismatch",
                "run_spec.run_id does not match identity.run_id",
            )
        digest = run_spec_sha256(spec)
        if identity.request_sha256 and identity.request_sha256 != digest:
            return self._security_failure(
                "idempotency_conflict",
                "identity.request_sha256 does not match canonical RunSpec digest",
            )
        identity_intent = getattr(identity, "intent_id", None)
        if identity_intent is not None and identity_intent != spec.intent_id:
            return self._security_failure(
                "identity_binding_mismatch",
                "run_spec.intent_id does not match identity intent_id",
            )
        if self._run_spec_loader is not None:
            stored_raw = await self._run_spec_loader(
                identity.instance_id, identity.run_id
            )
            if stored_raw is not None:
                try:
                    stored = RunSpec.model_validate(stored_raw)
                except ValidationError:
                    stored = None
                if (
                    stored is not None
                    and stored.instance_id == spec.instance_id
                    and stored.run_id == spec.run_id
                ):
                    if stored.intent_id != spec.intent_id:
                        return self._security_failure(
                            "identity_binding_mismatch",
                            "run_spec.intent_id does not match durable run intent_id",
                        )
                    if stored.idempotency_key != spec.idempotency_key:
                        return self._security_failure(
                            "idempotency_conflict",
                            "run_spec.idempotency_key does not match durable run key",
                        )

        key = identity.idempotency_key
        if key == spec.idempotency_key:
            return None
        if key.startswith(f"{spec.idempotency_key}:"):
            suffix = key[len(spec.idempotency_key) :]
            if _ALLOWED_SUBKEY_RE.match(suffix):
                return None
            return self._security_failure(
                "idempotency_conflict",
                "identity.idempotency_key uses an unrecognized sub-key suffix",
            )

        base_key = _strip_subkey(key)
        suffix = key[len(base_key) :]
        if suffix and not _ALLOWED_SUBKEY_RE.match(suffix):
            return self._security_failure(
                "idempotency_conflict",
                "identity.idempotency_key uses an unrecognized sub-key suffix",
            )
        if not _SHARD_IDEM_RE.match(base_key):
            return self._security_failure(
                "idempotency_conflict",
                "identity.idempotency_key does not match run_spec.idempotency_key "
                "or a canonical shard idempotency key",
            )
        ordinal = _ordinal_from_shard_id(identity.shard_id)
        registered_total = self._shard_plans.get(
            (spec.instance_id, spec.run_id, identity.attempt)
        )
        limit = registered_total or spec.resources.resolved_shard_limit
        if (
            ordinal is None
            or identity.shard_id is None
            or not _SHARD_ID_RE.match(identity.shard_id)
            or ordinal < 1
            or ordinal > limit
        ):
            return self._security_failure(
                "idempotency_conflict",
                "identity.shard_id ordinal is outside the shard plan",
            )
        resolved_profile = self._cached_profile_digest(spec)
        canonical_shard_id = (
            re.fullmatch(r"shard-0*[1-9][0-9]*-[0-9a-f]{12}", identity.shard_id)
            is not None
        )
        if resolved_profile is not None and (
            registered_total is not None or canonical_shard_id
        ):
            candidate_totals = (
                (registered_total,)
                if registered_total is not None
                else tuple({limit, ordinal})
            )
            matched = False
            for candidate_total in candidate_totals:
                if candidate_total < ordinal:
                    continue
                _key, expected_idem, expected_sid = shard_identity_parts(
                    spec,
                    attempt=identity.attempt,
                    ordinal=ordinal,
                    total=candidate_total,
                    resolved_profile_digest=resolved_profile,
                )
                if base_key == expected_idem and identity.shard_id == expected_sid:
                    matched = True
                    break
            if not matched:
                return self._security_failure(
                    "idempotency_conflict",
                    "identity shard key does not match derived RunSpec shard plan",
                )
        return None

    async def _ensure_execution(
        self, *, identity: IdempotencyIdentity, spec: RunSpec
    ) -> OperationResult:
        denial = await self._validate_pre_dispatch_binding(identity, spec)
        if denial is not None:
            raise _BrokerCallError(denial)
        if spec.policy is None or spec.policy.decision != "allow":
            raise _BrokerCallError(
                failed_outcome(
                    ErrorClass.SECURITY_SIGNAL,
                    "policy_rejected",
                    "RunSpec requires an embedded allow PolicyDecision "
                    "for broker start",
                    retryable=False,
                )
            )

        digest = run_spec_sha256(spec)
        key = (spec.instance_id, spec.run_id, identity.attempt)
        async with self._state_lock:
            lock = self._start_locks.setdefault(key, asyncio.Lock())
        async with lock:
            self._remember_spec(spec, identity.attempt)
            run_identity = IdempotencyIdentity(
                instance_id=spec.instance_id,
                run_id=spec.run_id,
                attempt=identity.attempt,
                idempotency_key=spec.idempotency_key,
                request_sha256=digest,
            )
            total = self._shard_plans.get(key, spec.resources.resolved_shard_limit)
            try:
                resolved_profile = await self.resolve_profile_digest(spec)
            except ProfileResolutionError as exc:
                raise _BrokerCallError(
                    failed_outcome(
                        exc.error_class,
                        exc.code,
                        str(exc),
                        retryable=exc.retryable,
                    )
                ) from exc
            profile_digest = shard_profile_digest(
                spec, resolved_profile_digest=resolved_profile or None
            )
            suite_digest = compute_suite_digest(spec, profile_digest)
            wire_spec = spec.canonical_wire_dict()
            try:
                use_rest, shard_inputs = self._resolve_shard_parameters(spec, total)
            except ValueError as exc:
                raise _BrokerCallError(
                    failed_outcome(
                        ErrorClass.MALFORMED_RESPONSE,
                        "invalid_shard_parameters",
                        _redact(str(exc), self._token),
                        retryable=False,
                    )
                ) from None

            if use_rest:
                payload = await self._call(
                    "POST",
                    "/v1/executions",
                    body={
                        "run_spec": wire_spec,
                        "identity": _dump_spi_request(run_identity),
                        "attempt": identity.attempt,
                        "shards": shard_inputs,
                    },
                    dispatched=True,
                )
                try:
                    view = _parse_execution(
                        payload.get("execution") if isinstance(payload, dict) else None
                    )
                except ValueError as exc:
                    raise _BrokerCallError(
                        self._malformed(str(exc), dispatched=True)
                    ) from exc
                result = self._record_to_operation(view)
            else:
                if profile_digest:
                    shard_keys = [
                        compute_shard_key(
                            spec.run_id,
                            profile_digest,
                            suite_digest,
                            ordinal,
                            total,
                        )
                        for ordinal in range(1, total + 1)
                    ]
                else:
                    # Without execution_profile.sha256, PRD-004 d830 and 9541
                    # differ on loaded profileDigest; ordinal keys delegate
                    # shard_key hashing to the broker identically on both.
                    shard_keys = [
                        f"{ordinal}/{total}" for ordinal in range(1, total + 1)
                    ]
                body = {
                    "contract_version": CONTRACT_VERSION,
                    "identity": _dump_spi_request(run_identity),
                    "deadline": {
                        "timeout_seconds": max(
                            1, int(spec.resources.deadline_seconds or 1800)
                        )
                    },
                    "payload": {
                        "run_spec": wire_spec,
                        "shard_keys": shard_keys,
                    },
                }
                raw = await self._call(
                    "POST", "/execution/start", body=body, dispatched=True
                )
                result = self._parse_operation_result(raw, dispatched=True)

            self._verify_result_identity(result, expected=run_identity, verify_key=True)
            if result.state == "failed" or result.state == "cancelled":
                raise _BrokerCallError(self._operation_error_outcome(result, None))
            if result.state == "unknown" or result.provider_handle is None:
                raise _BrokerCallError(
                    self._unknown(
                        result.provider_handle,
                        "broker start returned unknown outcome or missing handle",
                    )
                )
            async with self._state_lock:
                self._executions[key] = result.provider_handle
                self._run_idem_keys[key] = spec.idempotency_key
            return result

    def _resolve_shard_parameters(
        self, spec: RunSpec, total: int
    ) -> tuple[bool, list[dict[str, Any]]]:
        """Build fresh, bounded per-shard parameter mappings for one dispatch."""
        configured = self._shard_parameters.get(
            spec.execution_profile.profile_id
        ) or self._shard_parameters.get(spec.playbook)
        base = _bounded_parameters(
            getattr(spec, "parameters", None), field_name="parameters"
        )
        per_ordinal: dict[int, dict[str, str | int | float | bool]] = {}

        def _ord_of(raw_ord: Any) -> int | None:
            if type(raw_ord) is int:
                return raw_ord if 1 <= raw_ord <= 10000 else None
            if isinstance(raw_ord, str) and raw_ord.isdigit():
                parsed = int(raw_ord)
                return parsed if 1 <= parsed <= 10000 else None
            return None

        raw_shard_map = getattr(spec, "shard_parameters", None)
        if raw_shard_map is not None:
            if not isinstance(raw_shard_map, Mapping):
                msg = "shard_parameters parameter map must be an object"
                raise ValueError(msg)
            for raw_ord, raw_params in raw_shard_map.items():
                ordinal = _ord_of(raw_ord)
                if ordinal is None:
                    msg = f"shard_parameters ordinal {raw_ord!r} is invalid"
                    raise ValueError(msg)
                per_ordinal[ordinal] = _bounded_parameters(
                    raw_params, field_name=f"shard_parameters[{ordinal}]"
                )

        use_rest = configured is not None or bool(base) or any(per_ordinal.values())
        if configured is not None:
            if (
                isinstance(configured, Mapping)
                and configured
                and all(isinstance(v, Mapping) for v in configured.values())
            ):
                for raw_ord, raw_params in configured.items():
                    ordinal = _ord_of(raw_ord)
                    if ordinal is None:
                        msg = f"shard_parameters ordinal {raw_ord!r} is invalid"
                        raise ValueError(msg)
                    merged = {
                        **per_ordinal.get(ordinal, {}),
                        **_bounded_parameters(
                            raw_params, field_name=f"shard_parameters[{ordinal}]"
                        ),
                    }
                    per_ordinal[ordinal] = _bounded_parameters(
                        merged, field_name=f"shard_parameters[{ordinal}]"
                    )
            else:
                base.update(
                    _bounded_parameters(configured, field_name="shard_parameters")
                )
                base = _bounded_parameters(base, field_name="parameters")
                use_rest = True

        shard_inputs = [
            {
                "ordinal": ordinal,
                "total": total,
                "parameters": _bounded_parameters(
                    {**base, **per_ordinal.get(ordinal, {})},
                    field_name=f"shard[{ordinal}].parameters",
                ),
            }
            for ordinal in range(1, total + 1)
        ]
        return use_rest, shard_inputs

    @staticmethod
    def _record_to_operation(view: _ExecutionView) -> OperationResult:
        state: Literal[
            "accepted", "running", "succeeded", "failed", "cancelled", "unknown"
        ]
        error: AdapterError | None = None
        if view.outcome == "unknown" or view.state == "reconciling":
            state = "unknown"
        elif view.state == "queued":
            state = "accepted"
        elif view.state == "running":
            state = "running"
        elif view.outcome == "passed":
            state = "succeeded"
        elif view.outcome == "cancelled":
            state = "cancelled"
        else:
            state = "failed"
            failed = next(
                (
                    s
                    for s in view.shards
                    if s.terminal and s.outcome not in ("passed", "cancelled")
                ),
                None,
            )
            error = AdapterError(
                error_class=_error_class_for_shard(failed),
                code=(failed.error_code if failed else None)
                or f"OUTCOME_{str(view.outcome or 'incomplete').upper()}",
                message=(failed.message if failed else None)
                or f"Execution finished with outcome {view.outcome}",
                retryable=failed.retryable if failed else False,
                outcome_unknown=False,
            )
        return OperationResult(
            contract_version=CONTRACT_VERSION,
            identity=IdempotencyIdentity(
                instance_id=view.instance_id,
                run_id=view.run_id,
                attempt=view.attempt,
                idempotency_key=view.idempotency_key,
                request_sha256=view.run_spec_sha256,
            ),
            state=state,
            provider_handle=view.execution_id,
            accepted_at=view.created_at,
            updated_at=view.updated_at,
            error=error,
        )

    async def _resolve_original_identity(
        self, identity: IdempotencyIdentity, execution_id: str | None
    ) -> tuple[IdempotencyIdentity, bool]:
        """Return ``(original_identity, key_authoritative)``.

        ``key_authoritative`` is True only when the RunSpec-level key came from
        a validated RunSpec, durable run loader, or broker execution view —
        never from guessing a prefix on an unresolved caller-supplied key.
        """
        key = (identity.instance_id, identity.run_id, identity.attempt)
        async with self._state_lock:
            known_key = self._run_idem_keys.get(key)
            cached_spec = self._run_specs.get((identity.instance_id, identity.run_id))
        if cached_spec is None and self._run_spec_loader is not None:
            raw_spec = await self._run_spec_loader(
                identity.instance_id, identity.run_id
            )
            if raw_spec is not None:
                try:
                    loaded = RunSpec.model_validate(raw_spec)
                except ValidationError:
                    loaded = None
                if (
                    loaded is not None
                    and loaded.instance_id == identity.instance_id
                    and loaded.run_id == identity.run_id
                ):
                    cached_spec = loaded
                    self._remember_spec(loaded, identity.attempt)
        digest: str | None = None
        authoritative = known_key is not None
        if cached_spec is not None:
            known_key = cached_spec.idempotency_key
            digest = run_spec_sha256(cached_spec)
            authoritative = True
        if execution_id is not None and known_key is None:
            view = await self._get_execution(
                execution_id,
                expected_run_id=identity.run_id,
                expected_attempt=identity.attempt,
            )
            if view is not None:
                known_key = view.idempotency_key
                digest = digest or view.run_spec_sha256
                authoritative = True
        if digest is None and identity.request_sha256 is not None:
            digest = identity.request_sha256
        if digest is not None and not _DIGEST_RE.match(digest):
            digest = None
        stripped = _strip_subkey(identity.idempotency_key)
        if (
            known_key is None
            and not stripped.startswith("idem:")
            and not stripped.startswith(("revoke:", "orphan-cleanup:"))
        ):
            known_key = stripped
            authoritative = True
        return (
            IdempotencyIdentity(
                instance_id=identity.instance_id,
                run_id=identity.run_id,
                attempt=identity.attempt,
                shard_id=identity.shard_id,
                idempotency_key=known_key or identity.idempotency_key,
                request_sha256=digest,
            ),
            authoritative,
        )

    async def _resolve_execution(
        self,
        identity: IdempotencyIdentity,
        provider_handle: str | None = None,
        *,
        fallback_on_missing: bool = True,
    ) -> tuple[str | None, OperationResult | None, bool]:
        if denial := self._validate_instance(identity.instance_id):
            raise _BrokerCallError(denial)
        key = (identity.instance_id, identity.run_id, identity.attempt)
        async with self._state_lock:
            execution_id = provider_handle or self._executions.get(key)
            if execution_id is not None:
                execution_id = self._sandbox_to_execution.get(
                    execution_id, execution_id
                )
        original, key_authoritative = await self._resolve_original_identity(
            identity, execution_id
        )

        async def _status(handle: str | None) -> OperationResult | None:
            request = StatusRequest(
                contract_version=CONTRACT_VERSION,
                identity=original,
                provider_handle=handle,
            )
            payload = await self._call(
                "POST",
                "/execution/status",
                body=_dump_spi_request(request),
                allow_not_found=True,
                handle=handle,
            )
            if payload is None:
                return None
            result = self._parse_operation_result(payload, dispatched=False)
            self._verify_result_identity(
                result,
                expected=original,
                expected_handle=handle,
                verify_key=key_authoritative,
            )
            return result

        result = await _status(execution_id)
        if result is None and execution_id is not None and fallback_on_missing:
            # A non-execution or stale handle must not masquerade as an absent VM
            # when the execution is still present under its original identity.
            result = await _status(None)
        if result is None:
            return execution_id, None, key_authoritative
        resolved_id = result.provider_handle or execution_id
        async with self._state_lock:
            if resolved_id is not None:
                self._executions[key] = resolved_id
            self._run_idem_keys[key] = result.identity.idempotency_key
        return resolved_id, result, True

    async def _get_execution(
        self,
        execution_id: str,
        *,
        expected_run_id: str | None = None,
        expected_attempt: int | None = None,
    ) -> _ExecutionView | None:
        payload = await self._call(
            "GET",
            f"/v1/executions/{execution_id}",
            allow_not_found=True,
            handle=execution_id,
        )
        if payload is None:
            return None
        try:
            view = _parse_execution(
                payload.get("execution") if isinstance(payload, dict) else None
            )
        except ValueError as exc:
            raise _BrokerCallError(self._malformed(str(exc), dispatched=False)) from exc
        if view.instance_id != self.instance_id:
            raise _BrokerCallError(
                failed_outcome(
                    ErrorClass.SECURITY_SIGNAL,
                    "cross_instance_access_denied",
                    "broker execution belongs to another engagement",
                    handle=execution_id,
                )
            )
        if (expected_run_id is not None and view.run_id != expected_run_id) or (
            expected_attempt is not None and view.attempt != expected_attempt
        ):
            raise _BrokerCallError(
                self._security_failure(
                    "broker_identity_mismatch",
                    "broker execution view does not match requested identity",
                    handle=execution_id,
                )
            )
        async with self._state_lock:
            self._executions[(view.instance_id, view.run_id, view.attempt)] = (
                view.execution_id
            )
            self._run_idem_keys[(view.instance_id, view.run_id, view.attempt)] = (
                view.idempotency_key
            )
            for shard in view.shards:
                if shard.sandbox_id:
                    self._sandbox_to_execution[shard.sandbox_id] = view.execution_id
        return view

    async def _get_shards(self, execution_id: str) -> list[_ShardView]:
        payload = await self._call(
            "GET",
            f"/v1/executions/{execution_id}/shards",
            handle=execution_id,
        )
        try:
            raw_shards = payload.get("shards") if isinstance(payload, dict) else None
            if not isinstance(raw_shards, list):
                msg = "shards response must contain a shards list"
                raise ValueError(msg)
            shards = [_parse_shard(s) for s in raw_shards]
        except ValueError as exc:
            raise _BrokerCallError(self._malformed(str(exc), dispatched=False)) from exc
        async with self._state_lock:
            for shard in shards:
                if shard.sandbox_id:
                    self._sandbox_to_execution[shard.sandbox_id] = execution_id
        return shards

    @staticmethod
    def _find_shard(
        shards: list[_ShardView],
        identity: IdempotencyIdentity,
        shard_id: str | None = None,
    ) -> _ShardView | None:
        base_key = _strip_subkey(identity.idempotency_key)
        if base_key.startswith("idem:"):
            for shard in shards:
                derived = compute_shard_idempotency_key(
                    identity.instance_id,
                    identity.run_id,
                    identity.attempt,
                    shard.shard_key,
                )
                if shard.idempotency_key == base_key or derived == base_key:
                    return shard
        ordinal = _ordinal_from_shard_id(shard_id or identity.shard_id)
        if ordinal is not None:
            for shard in shards:
                if shard.ordinal == ordinal:
                    return shard
        return shards[0] if len(shards) == 1 else None

    async def _partial_evidence_refs(
        self, execution_id: str, shard_key: str | None
    ) -> list[str]:
        try:
            payload = await self._call(
                "GET",
                f"/v1/executions/{execution_id}/logs",
                params={
                    **({"shard_key": shard_key} if shard_key else {}),
                    "limit": self.config.log_chunk_limit,
                },
                handle=execution_id,
            )
        except _BrokerCallError:
            return []
        logs = payload.get("logs") if isinstance(payload, dict) else None
        if isinstance(logs, list) and logs:
            query = f"?shard_key={shard_key}" if shard_key else ""
            return [f"/v1/executions/{execution_id}/logs{query}"]
        return []

    @staticmethod
    def _evidence_refs(execution_id: str, shard: _ShardView) -> list[str]:
        refs = [
            f"/v1/executions/{execution_id}/shards",
            f"/v1/executions/{execution_id}/logs?shard_key={shard.shard_key}",
        ]
        for artifact in shard.artifacts:
            kind = artifact.get("evidence_kind")
            digest = artifact.get("sha256")
            if isinstance(kind, str) and isinstance(digest, str):
                refs.append(
                    f"broker://executions/{execution_id}/shards/{shard.shard_key}"
                    f"/artifacts/{kind}@{digest}"
                )
        return list(dict.fromkeys(refs))

    def _shard_result_payload(
        self,
        execution_id: str,
        shard: _ShardView,
        *,
        shard_id_hint: str | None = None,
        classification_override: str | None = None,
    ) -> dict[str, Any]:
        derived_id = (
            f"shard-{shard.ordinal:03d}-{shard.shard_key.removeprefix('sha256:')[:12]}"
        )
        terminal_cls = _terminal_shard_status(shard)
        complete = (
            shard.outcome == "passed"
            and shard.state == "passed"
            and not shard.missing_evidence
            and shard.egress_denials == 0
            and not shard.timed_out
            and not shard.truncated
        )
        return {
            "execution_id": execution_id,
            "shard_id": shard_id_hint or derived_id,
            "shard_key": shard.shard_key,
            "ordinal": shard.ordinal,
            "railway_sandbox_id": shard.sandbox_id,
            "sandbox_id": shard.sandbox_id,
            "exit_code": shard.exit_code,
            "classification": classification_override or terminal_cls,
            "broker_classification": shard.classification,
            "terminal_classification": terminal_cls,
            "outcome": shard.outcome or shard.state,
            "state": shard.state,
            "artifacts": [dict(a) for a in shard.artifacts],
            "missing_evidence": list(shard.missing_evidence),
            "missing_required": list(shard.missing_evidence),
            "egress_denials": shard.egress_denials,
            "provenance": (
                dict(shard.provenance)
                if shard.provenance is not None
                else {"destroyed": shard.destroyed}
            ),
            "timed_out": shard.timed_out,
            "truncated": shard.truncated,
            "complete": complete,
            "evidence_refs": self._evidence_refs(execution_id, shard),
        }

    def _shard_test_outcome(
        self,
        execution_id: str,
        shard: _ShardView | None,
        *,
        shard_id: str | None = None,
    ) -> EffectOutcome:
        if shard is None or not shard.terminal:
            return failed_outcome(
                ErrorClass.INFRASTRUCTURE_FAILURE,
                "shard_result_missing",
                "broker execution reached terminal state without this shard result",
                retryable=False,
                handle=execution_id,
                result={
                    "execution_id": execution_id,
                    "shard_id": shard_id,
                    "classification": "incomplete",
                },
            )
        outcome = shard.outcome or shard.state
        classification = shard.classification or ""
        if (
            outcome == "passed"
            and shard.state == "passed"
            and not shard.missing_evidence
            and shard.egress_denials == 0
            and not shard.timed_out
            and not shard.truncated
        ):
            result = self._shard_result_payload(
                execution_id,
                shard,
                shard_id_hint=shard_id,
                classification_override="passed",
            )
            result["exit_code"] = shard.exit_code if type(shard.exit_code) is int else 0
            return EffectOutcome(
                state="succeeded",
                provider_handle=execution_id,
                result=result,
            )
        if outcome == "unknown" or shard.state in ("unknown", "reconciling"):
            unknown = self._unknown(execution_id)
            return unknown.model_copy(
                update={
                    "result": self._shard_result_payload(
                        execution_id, shard, shard_id_hint=shard_id
                    )
                }
            )
        if (
            classification == ErrorClass.SECURITY_SIGNAL.value
            or shard.egress_denials > 0
            or outcome == "quarantined"
        ):
            error_class = ErrorClass.SECURITY_SIGNAL
        elif classification == ErrorClass.TEST_FAILURE.value:
            error_class = ErrorClass.TEST_FAILURE
        elif classification == ErrorClass.PRODUCT_FAILURE.value:
            error_class = ErrorClass.PRODUCT_FAILURE
        elif classification == ErrorClass.MISSING_CONTEXT.value:
            error_class = ErrorClass.MISSING_CONTEXT
        elif classification == ErrorClass.PROVIDER_THROTTLE.value:
            error_class = ErrorClass.PROVIDER_THROTTLE
        elif outcome == "failed":
            error_class = ErrorClass.PRODUCT_FAILURE
        else:
            error_class = ErrorClass.INFRASTRUCTURE_FAILURE
        if shard.error_code:
            code = shard.error_code
        elif shard.egress_denials > 0:
            code = "EGRESS_DENIALS_QUARANTINED"
        elif outcome == "quarantined":
            code = "SHARD_QUARANTINED"
        elif shard.missing_evidence:
            code = "MISSING_REQUIRED_EVIDENCE"
        elif outcome == "passed":
            code = "SHARD_INCOMPLETE"
        else:
            code = f"SHARD_{outcome.upper()}"
        message = shard.message or (
            f"shard finished with outcome {outcome}; "
            f"missing_evidence={shard.missing_evidence}"
        )
        return failed_outcome(
            error_class,
            code,
            _redact(message, self._token),
            retryable=error_class == ErrorClass.PROVIDER_THROTTLE,
            handle=execution_id,
            result=self._shard_result_payload(
                execution_id, shard, shard_id_hint=shard_id
            ),
        )

    def _post_dispatch_outcome(
        self, exc: _BrokerCallError, handle: str | None
    ) -> EffectOutcome:
        """Treat transient read failures after dispatch as unknown outcomes."""
        error = exc.outcome.error
        if exc.outcome.state == "failed" and (
            error is None
            or error.error_class
            in (
                ErrorClass.INFRASTRUCTURE_FAILURE,
                ErrorClass.MALFORMED_RESPONSE,
                ErrorClass.PROVIDER_THROTTLE,
            )
        ):
            return self._unknown(handle)
        return exc.outcome

    async def provision_sandbox(
        self,
        *,
        identity: IdempotencyIdentity,
        run_spec: dict[str, Any],
        shard_id: str,
    ) -> EffectOutcome:
        """Start or adopt the broker execution for this run attempt."""
        del shard_id
        if isinstance(run_spec, dict) and (
            "parameters" in run_spec or "shard_parameters" in run_spec
        ):
            return failed_outcome(
                ErrorClass.MALFORMED_RESPONSE,
                "invalid_shard_parameters",
                "RunSpec forbids inline parameters; use provider shard_parameters",
                retryable=False,
            )
        try:
            spec = RunSpec.model_validate(run_spec)
        except ValidationError:
            return failed_outcome(
                ErrorClass.PRODUCT_FAILURE,
                "invalid_run_spec",
                "run_spec failed canonical validation before broker dispatch",
                retryable=False,
            )
        try:
            result = await self._ensure_execution(identity=identity, spec=spec)
        except _BrokerCallError as exc:
            return exc.outcome
        assert result.provider_handle is not None
        return EffectOutcome(
            state="succeeded",
            provider_handle=result.provider_handle,
            result={
                "sandbox_vm_id": result.provider_handle,
                "execution_id": result.provider_handle,
                "request_sha256": run_spec_sha256(spec),
                "image_digest": spec.runner_image_digest,
                "broker_managed": True,
            },
        )

    async def issue_credentials(
        self,
        *,
        identity: IdempotencyIdentity,
        shard_id: str,
        audience: str,
        ttl_seconds: int,
    ) -> EffectOutcome:
        """Bind broker-managed destination-scoped credentials to the shard."""
        try:
            execution_id, status, _ = await self._resolve_execution(identity)
            if (
                execution_id is not None
                and status is not None
                and status.state in ("failed", "cancelled")
            ):
                shards = await self._get_shards(execution_id)
                own_shard = self._find_shard(shards, identity, shard_id)
                if own_shard is None or own_shard.terminal:
                    return self._shard_test_outcome(
                        execution_id, own_shard, shard_id=shard_id
                    )
        except _BrokerCallError as exc:
            return exc.outcome
        if execution_id is None or status is None:
            return failed_outcome(
                ErrorClass.MISSING_CONTEXT,
                "execution_not_found",
                "no broker execution exists for credential identity",
                retryable=False,
            )
        if status.state == "unknown":
            return self._unknown(execution_id)
        cred_id = deterministic_id(
            "credential",
            identity.instance_id,
            identity.run_id,
            str(identity.attempt),
            shard_id,
        )
        return EffectOutcome(
            state="succeeded",
            provider_handle=cred_id,
            result={
                "credential_id": cred_id,
                "audience": audience,
                "ttl_seconds": ttl_seconds,
                "secret_ref": ephemeral_secret_ref(cred_id),
                "execution_id": execution_id,
                "broker_managed": True,
            },
        )

    async def start_command(
        self,
        *,
        identity: IdempotencyIdentity,
        sandbox_vm_id: str,
        command: str,
        term_grace_seconds: int,
    ) -> EffectOutcome:
        """Admit the signed runner command on an active broker execution."""
        if command != "signed-runner-profile":
            return failed_outcome(
                ErrorClass.SECURITY_SIGNAL,
                "arbitrary_command_forbidden",
                "broker only executes signed runner profile commands",
                retryable=False,
            )
        try:
            execution_id, status, _ = await self._resolve_execution(
                identity, sandbox_vm_id, fallback_on_missing=False
            )
            if execution_id is None or status is None:
                return failed_outcome(
                    ErrorClass.INFRASTRUCTURE_FAILURE,
                    "sandbox_not_running",
                    "broker execution is not running",
                    retryable=True,
                )
            if status.state == "unknown":
                return self._unknown(execution_id)
            shards = await self._get_shards(execution_id)
            shard = self._find_shard(shards, identity)
            if status.state in ("failed", "cancelled") and (
                shard is None or shard.terminal
            ):
                return self._shard_test_outcome(
                    execution_id, shard, shard_id=identity.shard_id
                )
        except _BrokerCallError as exc:
            return exc.outcome
        partial_refs = await self._partial_evidence_refs(
            execution_id, shard.shard_key if shard else None
        )
        return EffectOutcome(
            state="succeeded",
            provider_handle=execution_id,
            result={
                "command_handle": execution_id,
                "execution_id": execution_id,
                "term_grace_seconds": term_grace_seconds,
                "partial_evidence_refs": partial_refs,
                "broker_managed": True,
            },
        )

    async def execute_tests(
        self,
        *,
        identity: IdempotencyIdentity,
        sandbox_vm_id: str,
        shard_id: str,
    ) -> EffectOutcome:
        """Poll broker status until this shard reaches a terminal classification.

        Returns as soon as *this* shard is terminal even while sibling shards
        of the same broker execution are still running. Transient broker read
        failures after dispatch map to ``unknown`` for identity reconciliation.
        """
        deadline = self._clock.monotonic() + self.config.execution_timeout_seconds
        handle = sandbox_vm_id
        while True:
            if temporal_activity.in_activity():
                with contextlib.suppress(RuntimeError):
                    temporal_activity.heartbeat(
                        {
                            "phase": "broker_execute_poll",
                            "shard_id": shard_id,
                            "handle": handle,
                        }
                    )
            try:
                execution_id, status, _ = await self._resolve_execution(
                    identity, sandbox_vm_id, fallback_on_missing=False
                )
                if execution_id is None or status is None:
                    return failed_outcome(
                        ErrorClass.INFRASTRUCTURE_FAILURE,
                        "execution_not_found",
                        "broker execution disappeared while awaiting shard result",
                        retryable=False,
                    )
                handle = execution_id
                if status.state == "unknown":
                    return self._unknown(execution_id)
                shards = await self._get_shards(execution_id)
                shard = self._find_shard(shards, identity, shard_id)
                if (shard is not None and shard.terminal) or (
                    status.state not in _ACTIVE_OPERATION_STATES
                ):
                    return self._shard_test_outcome(
                        execution_id, shard, shard_id=shard_id
                    )
            except _BrokerCallError as exc:
                return self._post_dispatch_outcome(exc, handle)
            if self._clock.monotonic() >= deadline:
                return self._unknown(
                    handle,
                    "broker execution did not reach terminal state before deadline",
                )
            await asyncio.sleep(self.config.poll_interval_seconds)

    async def finalize_artifacts(
        self,
        *,
        identity: IdempotencyIdentity,
        shards: list[dict[str, Any]],
    ) -> EffectOutcome:
        """Collect broker artifact manifests once every shard is terminal.

        Cancels and briefly polls active stragglers after cancellation grace;
        still-active shards return a retryable ``infrastructure_failure``
        outcome rather than ``unknown`` so callers can retry boundedly and
        never strand run finalization.
        """
        try:
            execution_id, status, _ = await self._resolve_execution(identity)
            if execution_id is None or status is None:
                return failed_outcome(
                    ErrorClass.MISSING_CONTEXT,
                    "execution_not_found",
                    "no broker execution exists to finalize",
                    retryable=False,
                )
            if status.state == "unknown":
                return self._unknown(execution_id)
            broker_shards = await self._get_shards(execution_id)
            if any(not s.terminal for s in broker_shards):
                with contextlib.suppress(Exception):
                    await self.cancel_execution(
                        identity=identity,
                        reason="finalize_cancel_active_shards",
                        term_grace_seconds=0,
                        provider_handle=execution_id,
                    )
                grace = min(
                    max(self.config.teardown_confirm_timeout_seconds, 0.5), 10.0
                )
                deadline = self._clock.monotonic() + grace
                while (
                    any(not s.terminal for s in broker_shards)
                    and self._clock.monotonic() < deadline
                ):
                    await asyncio.sleep(
                        max(
                            0.02,
                            min(self.config.poll_interval_seconds, 0.25),
                        )
                    )
                    broker_shards = await self._get_shards(execution_id)
            view = await self._get_execution(
                execution_id,
                expected_run_id=identity.run_id,
                expected_attempt=identity.attempt,
            )
        except _BrokerCallError as exc:
            return exc.outcome

        shard_details: list[dict[str, Any]] = []
        for s in broker_shards:
            derived_id = (
                f"shard-{s.ordinal:03d}-{s.shard_key.removeprefix('sha256:')[:12]}"
            )
            shard_details.append(
                {
                    "shard_id": derived_id,
                    "shard_key": s.shard_key,
                    "ordinal": s.ordinal,
                    "railway_sandbox_id": s.sandbox_id,
                    "exit_code": s.exit_code,
                    "classification": s.classification or _terminal_shard_status(s),
                    "broker_classification": s.classification,
                    "terminal_classification": _terminal_shard_status(s),
                    "outcome": s.outcome,
                    "state": s.state,
                    "artifacts": [dict(a) for a in s.artifacts],
                    "egress_denials": s.egress_denials,
                    "provenance": (
                        dict(s.provenance)
                        if s.provenance is not None
                        else {"destroyed": s.destroyed}
                    ),
                    "complete": (
                        s.outcome == "passed"
                        and s.state == "passed"
                        and not s.missing_evidence
                        and s.egress_denials == 0
                        and not s.timed_out
                        and not s.truncated
                    ),
                    "missing_required": list(s.missing_evidence),
                    "missing_evidence": list(s.missing_evidence),
                    "timed_out": s.timed_out,
                    "truncated": s.truncated,
                }
            )
        active_count = sum(1 for s in broker_shards if not s.terminal)
        manifest_id = deterministic_id(
            "manifest", identity.instance_id, identity.run_id, str(identity.attempt)
        )
        artifacts = [
            {
                **artifact,
                "shard_key": s.shard_key,
                "shard_id": shard_details[idx]["shard_id"],
            }
            for idx, s in enumerate(broker_shards)
            for artifact in s.artifacts
        ]
        if active_count:
            return failed_outcome(
                ErrorClass.INFRASTRUCTURE_FAILURE,
                "broker_shards_still_active",
                f"{active_count} broker shards still active after cancellation grace",
                retryable=True,
                handle=execution_id,
                result={
                    "execution_id": execution_id,
                    "complete": False,
                    "shards": shard_details,
                    "artifacts": artifacts,
                    "manifest_id": manifest_id,
                },
            )

        expected_total = (
            len(shards) if shards else (broker_shards[0].total if broker_shards else 0)
        )
        ordinals = [s.ordinal for s in broker_shards]
        shard_keys = [s.shard_key for s in broker_shards]
        shard_set_valid = (
            expected_total >= 1
            and len(broker_shards) == expected_total
            and sorted(ordinals) == list(range(1, expected_total + 1))
            and len(set(shard_keys)) == len(shard_keys)
            and all(s.total == expected_total for s in broker_shards)
        )
        missing = list(
            dict.fromkeys(
                [
                    *(view.missing_required if view else []),
                    *(
                        f"{s.shard_key}:{item}"
                        for s in broker_shards
                        for item in s.missing_evidence
                    ),
                    *([] if shard_set_valid else ["broker_shard_set_mismatch"]),
                ]
            )
        )
        base_complete = (bool(view.complete) if view else not missing) and (
            shard_set_valid
        )
        complete = base_complete and (
            all(item["complete"] for item in shard_details)
            if shard_details
            else base_complete
        )
        return EffectOutcome(
            state="succeeded",
            provider_handle=manifest_id,
            result={
                "manifest_id": manifest_id,
                "execution_id": execution_id,
                "shard_count": len(shards) if shards else len(broker_shards),
                "complete": complete,
                "missing_required": missing,
                "artifacts": artifacts,
                "shards": shard_details,
                "broker_outcome": view.outcome if view else status.state,
            },
        )

    async def notify(
        self, *, identity: IdempotencyIdentity, event: str, summary: str
    ) -> EffectOutcome:
        """Delegate to a configured notifier, or fail closed without retry."""
        if self._notifier is not None:
            return await self._notifier(identity, event, summary)
        return failed_outcome(
            ErrorClass.MISSING_CONTEXT,
            "notifier_unconfigured",
            "no notification channel is configured for the broker EffectProvider",
            retryable=False,
        )

    async def cancel_execution(
        self,
        *,
        identity: IdempotencyIdentity,
        reason: str,
        term_grace_seconds: int | None = None,
        provider_handle: str | None = None,
    ) -> EffectOutcome:
        """Cancel the broker execution by original RunSpec identity (Gap D)."""
        try:
            execution_id, status, key_authoritative = await self._resolve_execution(
                identity, provider_handle
            )
            if status is None and not key_authoritative:
                return self._unknown(provider_handle)
            if execution_id is None or status is None:
                return EffectOutcome(
                    state="succeeded",
                    provider_handle=provider_handle,
                    result={
                        "cancelled": True,
                        "already_absent": True,
                        "terminated": True,
                    },
                )
            if status.state in ("succeeded", "failed", "cancelled"):
                return EffectOutcome(
                    state="succeeded",
                    provider_handle=execution_id,
                    result={
                        "cancelled": True,
                        "already_terminal": True,
                        "broker_state": status.state,
                        "terminated": True,
                    },
                )
            original, original_authoritative = await self._resolve_original_identity(
                identity, execution_id
            )
            request = CancelRequest(
                contract_version=CONTRACT_VERSION,
                identity=original,
                reason=reason,
                term_grace_seconds=(
                    self.config.term_grace_seconds
                    if term_grace_seconds is None
                    else max(0, min(300, term_grace_seconds))
                ),
            )
            raw = await self._call(
                "POST",
                "/execution/cancel",
                body=_dump_spi_request(request),
                dispatched=True,
                handle=execution_id,
            )
            cancelled = self._parse_operation_result(raw, dispatched=True)
            self._verify_result_identity(
                cancelled,
                expected=original,
                expected_handle=execution_id,
                verify_key=original_authoritative,
            )
        except _BrokerCallError as exc:
            return exc.outcome
        if cancelled.state == "unknown":
            return self._unknown(execution_id)
        if cancelled.state == "failed":
            return self._operation_error_outcome(cancelled, execution_id)
        terminated = cancelled.state in ("succeeded", "failed", "cancelled")
        return EffectOutcome(
            state="succeeded",
            provider_handle=execution_id,
            result={
                "cancelled": True,
                "broker_state": cancelled.state,
                "reason": reason,
                "terminated": terminated,
            },
        )

    async def terminate_command(
        self,
        *,
        identity: IdempotencyIdentity,
        command_handle: str,
        signal: Literal["TERM", "KILL"],
    ) -> EffectOutcome:
        """Request TERM (grace) or KILL; ``terminated`` only once broker stops work."""
        grace = self.config.term_grace_seconds if signal == "TERM" else 0
        outcome = await self.cancel_execution(
            identity=identity,
            reason=f"terminate_command_{signal}",
            term_grace_seconds=grace,
            provider_handle=command_handle,
        )
        if outcome.state != "succeeded":
            return outcome
        return outcome.model_copy(
            update={
                "provider_handle": command_handle,
                "result": {
                    **outcome.result,
                    "terminated": bool(outcome.result.get("terminated", False)),
                    "signal": signal,
                },
            }
        )

    async def wait_command_stopped(
        self, *, command_handle: str, timeout_seconds: float
    ) -> bool:
        """Poll the broker until the execution is terminal or timeout elapses."""
        async with self._state_lock:
            handle = self._sandbox_to_execution.get(command_handle, command_handle)
            expected = next(
                (
                    (iid, rid, att)
                    for (iid, rid, att), exec_id in self._executions.items()
                    if exec_id == handle and iid == self.instance_id
                ),
                None,
            )
            known = expected is not None or handle.startswith("exec_")
        if not known:
            return False
        deadline = time.monotonic() + max(0.0, timeout_seconds)
        while True:
            try:
                view = await self._get_execution(
                    handle,
                    expected_run_id=expected[1] if expected else None,
                    expected_attempt=expected[2] if expected else None,
                )
            except _BrokerCallError:
                return False
            if (
                view is None
                or view.state == "terminal"
                or all(s.terminal for s in view.shards)
            ):
                return True
            if time.monotonic() >= deadline:
                return False
            await asyncio.sleep(
                min(
                    0.25,
                    self.config.poll_interval_seconds,
                    deadline - time.monotonic(),
                )
            )

    @staticmethod
    def _shard_terminal(view: _ExecutionView, shard: _ShardView | None) -> bool:
        return view.state == "terminal" or (shard is not None and shard.terminal)

    @staticmethod
    def _vm_confirmed_destroyed(
        view: _ExecutionView | None, shard: _ShardView | None
    ) -> bool:
        """Require broker ``provenance.destroyed`` ground truth for bound VMs."""
        if view is None:
            return True
        targets = [shard] if shard is not None else view.shards
        if not targets:
            return view.state == "terminal"
        for item in targets:
            if item.destroyed:
                continue
            if item.terminal and item.sandbox_id is None:
                # Cancelled before a VM was ever bound to the shard attempt.
                continue
            return False
        return True

    async def destroy_sandbox(
        self, *, identity: IdempotencyIdentity, sandbox_vm_id: str, reason: str
    ) -> EffectOutcome:
        """Confirm broker VM teardown via ``provenance.destroyed`` ground truth.

        Never treats ``shard.terminal`` or command-stop as VM destruction: PRD-004
        marks shards terminal before ``finally`` teardown and swallows destroy
        network errors with ``provenance.destroyed=False``. Unconfirmed teardown
        returns retryable failure so callers preserve handles and retry.
        """
        try:
            execution_id, status, key_authoritative = await self._resolve_execution(
                identity, sandbox_vm_id
            )
            if status is None and not key_authoritative:
                return self._unknown(sandbox_vm_id)
            if execution_id is None or status is None:
                return EffectOutcome(
                    state="succeeded",
                    provider_handle=sandbox_vm_id,
                    result={"destroyed": True, "already_absent": True},
                )
            view = await self._get_execution(
                execution_id,
                expected_run_id=identity.run_id,
                expected_attempt=identity.attempt,
            )
            if view is None:
                return EffectOutcome(
                    state="succeeded",
                    provider_handle=sandbox_vm_id,
                    result={"destroyed": True, "already_absent": True},
                )
            shard = self._find_shard(view.shards, identity)
            cancel_requested = False
            if self._vm_confirmed_destroyed(view, shard):
                return EffectOutcome(
                    state="succeeded",
                    provider_handle=sandbox_vm_id,
                    result={"destroyed": True, "broker_managed": True},
                )
            if not self._shard_terminal(view, shard):
                cancelled = await self.cancel_execution(
                    identity=identity,
                    reason=reason,
                    term_grace_seconds=0,
                    provider_handle=execution_id,
                )
                if cancelled.state != "succeeded":
                    return cancelled
                cancel_requested = True
        except _BrokerCallError as exc:
            return exc.outcome

        start = self._clock.monotonic()
        deadline = start + self.config.teardown_confirm_timeout_seconds
        grace_deadline = start + min(
            0.25, self.config.teardown_confirm_timeout_seconds / 2
        )
        nudged = False
        while True:
            await asyncio.sleep(self.config.poll_interval_seconds)
            try:
                view = await self._get_execution(
                    execution_id,
                    expected_run_id=identity.run_id,
                    expected_attempt=identity.attempt,
                )
            except _BrokerCallError as exc:
                return exc.outcome
            if view is None:
                return EffectOutcome(
                    state="succeeded",
                    provider_handle=sandbox_vm_id,
                    result={"destroyed": True, "already_absent": True},
                )
            shard = self._find_shard(view.shards, identity)
            if self._vm_confirmed_destroyed(view, shard):
                return EffectOutcome(
                    state="succeeded",
                    provider_handle=sandbox_vm_id,
                    result={
                        "destroyed": True,
                        "broker_managed": True,
                        "cancel_requested": cancel_requested,
                    },
                )
            now = self._clock.monotonic()
            if not nudged and (now >= grace_deadline or now >= deadline):
                try:
                    await self._nudge_teardown(
                        identity, execution_id, view, shard, orphan_sweep=True
                    )
                except _BrokerCallError as exc:
                    return exc.outcome
                nudged = True
            if now >= deadline:
                return failed_outcome(
                    ErrorClass.INFRASTRUCTURE_FAILURE,
                    "sandbox_destroy_unconfirmed",
                    "broker VM teardown is not confirmed (provenance.destroyed=False)",
                    retryable=True,
                    handle=sandbox_vm_id,
                )

    async def revoke_credentials(
        self, *, identity: IdempotencyIdentity, credential_id: str, reason: str
    ) -> EffectOutcome:
        """Confirm broker credential revocation only once work is terminal."""
        try:
            execution_id, status, key_authoritative = await self._resolve_execution(
                identity
            )
            if status is None and not key_authoritative:
                return self._unknown(credential_id)
            if execution_id is None or status is None:
                return EffectOutcome(
                    state="succeeded",
                    provider_handle=credential_id,
                    result={"revoked": True, "already_absent": True},
                )
            view = await self._get_execution(
                execution_id,
                expected_run_id=identity.run_id,
                expected_attempt=identity.attempt,
            )
            if view is None:
                return EffectOutcome(
                    state="succeeded",
                    provider_handle=credential_id,
                    result={"revoked": True, "already_absent": True},
                )
            shard = self._find_shard(view.shards, identity)
            cancel_requested = False
            if self._shard_terminal(view, shard):
                return EffectOutcome(
                    state="succeeded",
                    provider_handle=credential_id,
                    result={"revoked": True, "broker_managed": True},
                )
            # cancellation_requested alone only means cancellation was initiated;
            # drive/await terminal teardown before confirming revocation.
            cancelled = await self.cancel_execution(
                identity=identity,
                reason=reason,
                provider_handle=execution_id,
            )
            if cancelled.state != "succeeded":
                return cancelled
            cancel_requested = True
        except _BrokerCallError as exc:
            return exc.outcome

        deadline = (
            self._clock.monotonic() + self.config.teardown_confirm_timeout_seconds
        )
        while True:
            try:
                view = await self._get_execution(
                    execution_id,
                    expected_run_id=identity.run_id,
                    expected_attempt=identity.attempt,
                )
            except _BrokerCallError as exc:
                return exc.outcome
            if view is None:
                return EffectOutcome(
                    state="succeeded",
                    provider_handle=credential_id,
                    result={"revoked": True, "already_absent": True},
                )
            shard = self._find_shard(view.shards, identity)
            if self._shard_terminal(view, shard):
                return EffectOutcome(
                    state="succeeded",
                    provider_handle=credential_id,
                    result={
                        "revoked": True,
                        "broker_managed": True,
                        "cancel_requested": cancel_requested,
                    },
                )
            if self._clock.monotonic() >= deadline:
                return failed_outcome(
                    ErrorClass.INFRASTRUCTURE_FAILURE,
                    "credential_revoke_unconfirmed",
                    "broker shard is still active; credential revocation "
                    "is not yet confirmed",
                    retryable=True,
                    handle=credential_id,
                )
            await asyncio.sleep(self.config.poll_interval_seconds)

    async def _reconcile_orphans(self, execution_id: str, reason: str) -> None:
        """Invoke broker ``POST /v1/reconcile`` orphan sweep for an execution.

        Tolerates older brokers without the REST route (404); subsequent
        ``GET /v1/executions/{id}`` ground truth remains authoritative.
        """
        try:
            await self._call(
                "POST",
                "/v1/reconcile",
                body={
                    "instance_id": self.instance_id,
                    "execution_id": execution_id,
                    "include_orphans": True,
                    "reason": reason,
                },
                dispatched=True,
                allow_not_found=True,
                handle=execution_id,
            )
        except _BrokerCallError as exc:
            if (
                exc.outcome.error is not None
                and exc.outcome.error.error_class == ErrorClass.MISSING_CONTEXT
            ):
                return
            raise

    async def _nudge_teardown(
        self,
        identity: IdempotencyIdentity,
        execution_id: str,
        view: _ExecutionView,
        shard: _ShardView | None,
        *,
        orphan_sweep: bool,
    ) -> None:
        """Actively trigger broker teardown retry for terminal undestroyed VMs."""
        await self._reconcile_execution(
            identity, execution_id, "destroy_unconfirmed_retry"
        )
        if orphan_sweep and self._shard_terminal(view, shard):
            await self._reconcile_orphans(execution_id, "destroy_unconfirmed")

    async def _reconcile_execution(
        self, identity: IdempotencyIdentity, execution_id: str, reason: str
    ) -> OperationResult:
        original, key_authoritative = await self._resolve_original_identity(
            identity, execution_id
        )
        request = ReconcileRequest(
            contract_version=CONTRACT_VERSION,
            identity=original,
            provider_handle=execution_id,
            reason=reason,
        )
        raw = await self._call(
            "POST",
            "/execution/reconcile",
            body=_dump_spi_request(request),
            dispatched=True,
            handle=execution_id,
        )
        reconciled = self._parse_operation_result(raw, dispatched=True)
        self._verify_result_identity(
            reconciled,
            expected=original,
            expected_handle=execution_id,
            verify_key=key_authoritative,
        )
        return reconciled

    async def _notification_recorded(
        self, identity: IdempotencyIdentity
    ) -> EffectOutcome:
        """Verify notification audit persistence without consulting the broker."""
        list_audits = (
            getattr(self._store, "list_audits", None)
            if self._store is not None
            else None
        )
        if callable(list_audits):
            try:
                audits = await list_audits(self.instance_id, identity.run_id)
            except Exception:
                return self._unknown(identity.idempotency_key)
            for entry in audits:
                if entry.action == "run.notify" and is_notification_audit_for(
                    entry.reason, identity.idempotency_key
                ):
                    return EffectOutcome(
                        state="succeeded",
                        provider_handle=entry.audit_id,
                        result={
                            "found": True,
                            "applied": True,
                            "recorded": "audit_log",
                        },
                    )
        return self._unknown(identity.idempotency_key)

    async def query_by_identity(
        self,
        *,
        identity: IdempotencyIdentity,
        kind: SideEffectKind,
        provider_handle: str | None = None,
    ) -> EffectOutcome:
        """Read broker state by original identity without creating resources."""
        if kind == SideEffectKind.NOTIFICATION:
            return await self._notification_recorded(identity)
        if kind in (SideEffectKind.INFERENCE, SideEffectKind.PROPOSAL_WRITE):
            return failed_outcome(
                ErrorClass.SECURITY_SIGNAL,
                "feature_disabled_fail_closed",
                f"{kind.value} is disabled in M0/M1",
                retryable=False,
            )
        try:
            execution_id, status, _key_authoritative = await self._resolve_execution(
                identity, provider_handle
            )
            if (
                execution_id is not None
                and status is not None
                and status.state == "unknown"
            ):
                reconciled = await self._reconcile_execution(
                    identity, execution_id, f"reconcile_{kind.value}"
                )
                if reconciled.state != "unknown":
                    status = reconciled
        except _BrokerCallError as exc:
            return self._post_dispatch_outcome(exc, provider_handle)

        if execution_id is None or status is None:
            applied = kind in (
                SideEffectKind.SANDBOX_DESTROY,
                SideEffectKind.CREDENTIAL_REVOKE,
            )
            return EffectOutcome(
                state="succeeded",
                provider_handle=provider_handle,
                result={"found": False, "applied": applied},
            )

        try:
            if kind == SideEffectKind.SANDBOX_CREATE:
                return EffectOutcome(
                    state="succeeded",
                    provider_handle=execution_id,
                    result={
                        "found": True,
                        "applied": True,
                        "sandbox_vm_id": execution_id,
                        "execution_id": execution_id,
                        "recovered_from": "unknown",
                    },
                )
            if kind == SideEffectKind.CREDENTIAL_ISSUE:
                shard_id = identity.shard_id or ""
                cred_id = deterministic_id(
                    "credential",
                    identity.instance_id,
                    identity.run_id,
                    str(identity.attempt),
                    shard_id,
                )
                applied = status.state not in ("failed", "cancelled")
                return EffectOutcome(
                    state="succeeded",
                    provider_handle=cred_id,
                    result={
                        "found": True,
                        "applied": applied,
                        "credential_id": cred_id,
                        "audience": "artifact-upload",
                        "secret_ref": ephemeral_secret_ref(cred_id),
                        "broker_managed": True,
                    },
                )
            if kind == SideEffectKind.COMMAND_START:
                shards = await self._get_shards(execution_id)
                shard = self._find_shard(shards, identity)
                applied = shard is not None and shard.state != "queued"
                return EffectOutcome(
                    state="succeeded",
                    provider_handle=execution_id if applied else provider_handle,
                    result={
                        "found": True,
                        "applied": applied,
                        "command_handle": execution_id if applied else None,
                        "partial_evidence_refs": (
                            await self._partial_evidence_refs(
                                execution_id, shard.shard_key
                            )
                            if applied and shard is not None
                            else []
                        ),
                    },
                )
            if kind == SideEffectKind.TEST_EXECUTE:
                shards = await self._get_shards(execution_id)
                shard = self._find_shard(shards, identity)
                if shard is None or not shard.terminal:
                    return self._unknown(execution_id)
                classification = _terminal_shard_status(shard)
                return EffectOutcome(
                    state="succeeded",
                    provider_handle=execution_id,
                    result={
                        **self._shard_result_payload(execution_id, shard),
                        "found": True,
                        "applied": True,
                        "classification": classification,
                        "exit_code": (
                            0 if classification == "passed" else shard.exit_code
                        ),
                        "recovered_from": "unknown",
                    },
                )
            if kind in (
                SideEffectKind.SANDBOX_DESTROY,
                SideEffectKind.CREDENTIAL_REVOKE,
            ):
                view = await self._get_execution(
                    execution_id,
                    expected_run_id=identity.run_id,
                    expected_attempt=identity.attempt,
                )
                if view is None:
                    return EffectOutcome(
                        state="succeeded",
                        provider_handle=execution_id,
                        result={"found": False, "applied": True},
                    )
                shard = self._find_shard(view.shards, identity)
                if kind == SideEffectKind.SANDBOX_DESTROY:
                    destroyed = self._vm_confirmed_destroyed(view, shard)
                    if not destroyed and (
                        status.state == "unknown" or view.state == "reconciling"
                    ):
                        await self._reconcile_execution(
                            identity, execution_id, "reconcile_sandbox_destroy"
                        )
                        refreshed = await self._get_execution(
                            execution_id,
                            expected_run_id=identity.run_id,
                            expected_attempt=identity.attempt,
                        )
                        if refreshed is None or self._vm_confirmed_destroyed(
                            refreshed, self._find_shard(refreshed.shards, identity)
                        ):
                            destroyed = True
                        else:
                            return self._unknown(execution_id)
                    elif not destroyed and self._shard_terminal(view, shard):
                        await self._nudge_teardown(
                            identity, execution_id, view, shard, orphan_sweep=True
                        )
                        refreshed = await self._get_execution(
                            execution_id,
                            expected_run_id=identity.run_id,
                            expected_attempt=identity.attempt,
                        )
                        destroyed = refreshed is None or self._vm_confirmed_destroyed(
                            refreshed, self._find_shard(refreshed.shards, identity)
                        )
                    return EffectOutcome(
                        state="succeeded",
                        provider_handle=execution_id,
                        result={
                            "found": True,
                            "applied": destroyed,
                            "destroyed": destroyed,
                            "broker_state": status.state,
                        },
                    )
                revoked = self._shard_terminal(view, shard)
                return EffectOutcome(
                    state="succeeded",
                    provider_handle=execution_id,
                    result={
                        "found": True,
                        "applied": revoked,
                        "revoked": revoked,
                        "broker_state": status.state,
                    },
                )
            if kind == SideEffectKind.ARTIFACT_FINALIZE:
                if status.state in _ACTIVE_OPERATION_STATES:
                    return self._unknown(execution_id)
                return await self.finalize_artifacts(identity=identity, shards=[])
        except _BrokerCallError as exc:
            return self._post_dispatch_outcome(exc, provider_handle)

    async def _candidate_execution_ids(self, instance_id: str) -> list[str]:
        """Collect tracked execution handles from memory and durable shards."""
        async with self._state_lock:
            candidates = {
                exec_id
                for (iid, _run_id, _attempt), exec_id in self._executions.items()
                if iid == instance_id
            }
        if self._store is not None:
            for shard in await self._store.list_shards(instance_id):
                for handle in (shard.sandbox_vm_id, shard.command_handle):
                    if not handle:
                        continue
                    resolved = self._sandbox_to_execution.get(handle, handle)
                    if resolved.startswith("exec_"):
                        candidates.add(resolved)
        return sorted(candidates)

    @staticmethod
    def _shard_credential_handle(view: _ExecutionView, shard: _ShardView) -> str:
        shard_id = (
            f"shard-{shard.ordinal:03d}-{shard.shard_key.removeprefix('sha256:')[:12]}"
        )
        return deterministic_id(
            "credential",
            view.instance_id,
            view.run_id,
            str(view.attempt),
            shard_id,
        )

    async def list_active_resources(self, *, instance_id: str) -> ActiveResources:
        """List live execution-scoped handles matching persisted shard handles.

        Includes executions with active shards or terminal shards whose broker
        ``provenance.destroyed`` is still False so orphan sweeps never lose
        track of un-destroyed VMs.
        """
        if instance_id != self.instance_id:
            return ActiveResources()
        execution_ids = await self._candidate_execution_ids(instance_id)
        vms: list[str] = []
        commands: list[str] = []
        credentials: list[str] = []
        for execution_id in execution_ids:
            try:
                view = await self._get_execution(execution_id)
            except _BrokerCallError:
                continue
            if view is None:
                continue
            live_shards = [
                s
                for s in view.shards
                if not s.terminal or not self._vm_confirmed_destroyed(view, s)
            ]
            if view.state != "terminal" and not live_shards:
                live_shards = list(view.shards)
            if not live_shards:
                continue
            vms.append(execution_id)
            if view.state != "terminal":
                commands.append(execution_id)
            for shard in live_shards:
                if not shard.terminal:
                    credentials.append(self._shard_credential_handle(view, shard))
        return ActiveResources(
            sandbox_vm_ids=sorted(set(vms)),
            command_handles=sorted(set(commands)),
            credential_ids=sorted(set(credentials)),
        )

    async def list_resource_owners(self, *, instance_id: str) -> dict[str, str]:
        """Map live canonical resource handles to their owning run IDs."""
        if instance_id != self.instance_id:
            return {}
        execution_ids = await self._candidate_execution_ids(instance_id)
        owners: dict[str, str] = {}
        for execution_id in execution_ids:
            try:
                view = await self._get_execution(execution_id)
            except _BrokerCallError:
                continue
            if view is None:
                continue
            live_shards = [
                s
                for s in view.shards
                if not s.terminal or not self._vm_confirmed_destroyed(view, s)
            ]
            if not live_shards:
                continue
            owners[execution_id] = view.run_id
            for shard in live_shards:
                if not shard.terminal:
                    cred_id = self._shard_credential_handle(view, shard)
                    owners[cred_id] = view.run_id
        return owners

    async def resolve_resource_attempt(self, resource_id: str) -> int | None:
        """Return the broker execution attempt for a tracked resource handle."""
        async with self._state_lock:
            resolved = self._sandbox_to_execution.get(resource_id, resource_id)
            for (iid, _rid, attempt), exec_id in self._executions.items():
                if exec_id == resolved and iid == self.instance_id:
                    return attempt
        if resolved.startswith("exec_"):
            try:
                view = await self._get_execution(resolved)
            except _BrokerCallError:
                return None
            return view.attempt if view is not None else None
        return None

    async def health(self, contract_version: str = CONTRACT_VERSION) -> HealthResult:
        """Query the broker's authenticated SPI health endpoint."""
        check_adapter_version(contract_version)
        payload = await self._call(
            "GET", "/health", params={"contract_version": contract_version}
        )
        try:
            return HealthResult.model_validate(payload)
        except ValidationError as exc:
            raise _BrokerCallError(
                self._malformed("invalid healthResult", dispatched=False)
            ) from exc


def _error_class_for_shard(shard: _ShardView | None) -> ErrorClass:
    if shard is None:
        return ErrorClass.INFRASTRUCTURE_FAILURE
    classification = shard.classification or ""
    try:
        parsed = ErrorClass(classification)
        if parsed != ErrorClass.UNKNOWN:
            return parsed
    except ValueError:
        pass
    if shard.egress_denials > 0 or shard.outcome == "quarantined":
        return ErrorClass.SECURITY_SIGNAL
    if shard.outcome == "failed":
        return ErrorClass.PRODUCT_FAILURE
    return ErrorClass.INFRASTRUCTURE_FAILURE


def _terminal_shard_status(shard: _ShardView) -> str:
    outcome = shard.outcome or shard.state
    if (
        outcome == "passed"
        and shard.state == "passed"
        and not shard.missing_evidence
        and shard.egress_denials == 0
        and not shard.timed_out
        and not shard.truncated
    ):
        return "passed"
    if shard.egress_denials > 0 or outcome == "quarantined":
        return "quarantined"
    if outcome == "failed":
        return "failed"
    if outcome == "passed":
        # Passed process exit without complete mandatory evidence never passes.
        return "incomplete"
    if outcome in _TERMINAL_SHARD_STATES:
        return outcome
    return "incomplete"


_EFFECT_PROVIDER_PROTOCOL_CHECK: type[EffectProvider] = HttpBrokerEffectProvider

__all__ = [
    "DEFAULT_BROKER_TOKEN_REF",
    "BrokerProviderConfig",
    "BrokerProviderError",
    "HttpBrokerEffectProvider",
    "constant_time_token_equals",
    "normalize_policy_checked_by",
    "resolve_broker_token",
]
