"""Production HTTP ``EffectProvider`` bridge to the PRD-004 sandbox broker.

Maps PRD-003's fine-grained per-shard ``EffectProvider`` SPI onto the broker's
authenticated, execution-scoped HTTP API (``/execution/start``,
``/execution/status``, ``/execution/cancel``, ``/execution/reconcile``, and
``/v1/executions/{id}``). Bearer credentials are resolved exclusively from
``env-ref://`` or ``secret://`` references and never logged or persisted.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import os
import re
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any, Literal

import httpx
from pydantic import Field, ValidationError, field_validator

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
from qaas.orchestration.models import (
    Clock,
    SideEffectKind,
    SystemClock,
    deterministic_id,
    ephemeral_secret_ref,
)
from qaas.orchestration.ports import (
    ActiveResources,
    EffectOutcome,
    EffectProvider,
    failed_outcome,
    unknown_timeout_outcome,
)

DEFAULT_BROKER_TOKEN_REF = "env-ref://BROKER_SERVICE_TOKEN"
_ENV_REF_RE = re.compile(r"^env-ref://[A-Za-z_][A-Za-z0-9_]*$")
_ORDINAL_RE = re.compile(r"^shard-([1-9][0-9]*)-")
_SUBKEY_SUFFIXES = (":cred", ":exec", ":test", ":revoke", ":destroy")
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
    for suffix in _SUBKEY_SUFFIXES:
        if idempotency_key.endswith(suffix):
            return idempotency_key[: -len(suffix)]
    return idempotency_key


def _ordinal_from_shard_id(shard_id: str | None) -> int | None:
    if not shard_id:
        return None
    match = _ORDINAL_RE.match(shard_id)
    return int(match.group(1)) if match else None


def _redact(message: str, token: str) -> str:
    return redact_text(message, [token])[:512]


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
        self._run_specs: dict[tuple[str, str], RunSpec] = {}
        self._run_idem_keys: dict[tuple[str, str, int], str] = {}
        self._executions: dict[tuple[str, str, int], str] = {}
        self._shard_plans: dict[tuple[str, str, int], int] = {}
        self._start_locks: dict[tuple[str, str, int], asyncio.Lock] = {}
        self._state_lock = asyncio.Lock()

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
            ) from exc
        except (httpx.TimeoutException, httpx.TransportError) as exc:
            if dispatched:
                raise _BrokerCallError(self._unknown(handle)) from exc
            raise _BrokerCallError(
                failed_outcome(
                    ErrorClass.INFRASTRUCTURE_FAILURE,
                    "broker_transport_error",
                    f"broker transport error: {type(exc).__name__}",
                    retryable=True,
                    handle=handle,
                )
            ) from exc

        if response.status_code == 404 and allow_not_found:
            return None
        try:
            payload: Any = response.json()
        except ValueError as exc:
            if response.status_code >= 400 and not (
                response.status_code == 404 and allow_not_found
            ):
                outcome = self._http_error_outcome(
                    response.status_code, {}, dispatched=dispatched, handle=handle
                )
                raise _BrokerCallError(outcome) from exc
            raise _BrokerCallError(
                self._malformed("response body is not JSON", dispatched=dispatched)
            ) from exc

        if response.status_code >= 400:
            raise _BrokerCallError(
                self._http_error_outcome(
                    response.status_code, payload, dispatched=dispatched, handle=handle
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

    async def _ensure_execution(
        self, *, identity: IdempotencyIdentity, spec: RunSpec
    ) -> OperationResult:
        if denial := self._validate_instance(identity.instance_id):
            raise _BrokerCallError(denial)
        digest = run_spec_sha256(spec)
        if identity.request_sha256 and identity.request_sha256 != digest:
            raise _BrokerCallError(
                failed_outcome(
                    ErrorClass.SECURITY_SIGNAL,
                    "idempotency_conflict",
                    "identity.request_sha256 does not match canonical RunSpec digest",
                    retryable=False,
                )
            )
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
            profile_digest = spec.execution_profile.sha256 or spec.runner_image_digest
            suite_digest = spec.source.suite_digest or digest
            wire_spec = spec.canonical_wire_dict()
            parameters = self._shard_parameters.get(
                spec.execution_profile.profile_id
            ) or self._shard_parameters.get(spec.playbook)

            if parameters is not None:
                payload = await self._call(
                    "POST",
                    "/v1/executions",
                    body={
                        "run_spec": wire_spec,
                        "identity": run_identity.model_dump(mode="json"),
                        "shards": [
                            {
                                "ordinal": ordinal,
                                "total": total,
                                "parameters": dict(parameters.get(ordinal, {})),
                            }
                            for ordinal in range(1, total + 1)
                        ],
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
                shard_keys = [
                    compute_shard_key(
                        spec.run_id, profile_digest, suite_digest, ordinal, total
                    )
                    for ordinal in range(1, total + 1)
                ]
                body = {
                    "contract_version": CONTRACT_VERSION,
                    "identity": run_identity.model_dump(mode="json"),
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
    ) -> IdempotencyIdentity:
        key = (identity.instance_id, identity.run_id, identity.attempt)
        stripped = _strip_subkey(identity.idempotency_key)
        async with self._state_lock:
            known_key = self._run_idem_keys.get(key)
            cached_spec = self._run_specs.get((identity.instance_id, identity.run_id))
        if known_key is None and cached_spec is not None:
            known_key = cached_spec.idempotency_key
        if known_key is None and self._run_spec_loader is not None:
            raw_spec = await self._run_spec_loader(
                identity.instance_id, identity.run_id
            )
            if raw_spec is not None:
                loaded = RunSpec.model_validate(raw_spec)
                self._remember_spec(loaded, identity.attempt)
                known_key = loaded.idempotency_key
        if known_key is None and execution_id is not None:
            view = await self._get_execution(execution_id)
            if view is not None:
                known_key = view.idempotency_key
        if known_key is None and not stripped.startswith("idem:"):
            known_key = stripped
        return IdempotencyIdentity(
            instance_id=identity.instance_id,
            run_id=identity.run_id,
            attempt=identity.attempt,
            idempotency_key=known_key or identity.idempotency_key,
            request_sha256=identity.request_sha256,
        )

    async def _resolve_execution(
        self,
        identity: IdempotencyIdentity,
        provider_handle: str | None = None,
    ) -> tuple[str | None, OperationResult | None]:
        if denial := self._validate_instance(identity.instance_id):
            raise _BrokerCallError(denial)
        key = (identity.instance_id, identity.run_id, identity.attempt)
        async with self._state_lock:
            execution_id = provider_handle or self._executions.get(key)
        original = await self._resolve_original_identity(identity, execution_id)
        request = StatusRequest(
            contract_version=CONTRACT_VERSION,
            identity=original,
            provider_handle=execution_id,
        )
        payload = await self._call(
            "POST",
            "/execution/status",
            body=request.model_dump(mode="json"),
            allow_not_found=True,
            handle=execution_id,
        )
        if payload is None:
            return execution_id, None
        result = self._parse_operation_result(payload, dispatched=False)
        resolved_id = result.provider_handle or execution_id
        async with self._state_lock:
            if resolved_id is not None:
                self._executions[key] = resolved_id
            self._run_idem_keys[key] = result.identity.idempotency_key
        return resolved_id, result

    async def _get_execution(self, execution_id: str) -> _ExecutionView | None:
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
        async with self._state_lock:
            self._executions[(view.instance_id, view.run_id, view.attempt)] = (
                view.execution_id
            )
            self._run_idem_keys[(view.instance_id, view.run_id, view.attempt)] = (
                view.idempotency_key
            )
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
            return [_parse_shard(s) for s in raw_shards]
        except ValueError as exc:
            raise _BrokerCallError(self._malformed(str(exc), dispatched=False)) from exc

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

    def _shard_test_outcome(
        self, execution_id: str, shard: _ShardView | None
    ) -> EffectOutcome:
        if shard is None or not shard.terminal:
            return failed_outcome(
                ErrorClass.INFRASTRUCTURE_FAILURE,
                "shard_result_missing",
                "broker execution reached terminal state without this shard result",
                retryable=False,
                handle=execution_id,
            )
        outcome = shard.outcome or shard.state
        classification = shard.classification or ""
        if outcome == "passed" and not shard.missing_evidence:
            return EffectOutcome(
                state="succeeded",
                provider_handle=execution_id,
                result={
                    "classification": "passed",
                    "evidence_refs": self._evidence_refs(execution_id, shard),
                    "artifacts": shard.artifacts,
                    "exit_code": 0,
                    "sandbox_id": shard.sandbox_id,
                },
            )
        if outcome == "unknown" or shard.state in ("unknown", "reconciling"):
            return self._unknown(execution_id)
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
        code = shard.error_code or (
            "MISSING_REQUIRED_EVIDENCE"
            if shard.missing_evidence
            else f"SHARD_{outcome.upper()}"
        )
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
            execution_id, status = await self._resolve_execution(identity)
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
        if status.state in ("failed", "cancelled"):
            return self._operation_error_outcome(status, execution_id)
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
            execution_id, status = await self._resolve_execution(
                identity, sandbox_vm_id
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
            if status.state in ("failed", "cancelled"):
                return self._operation_error_outcome(status, execution_id)
            shards = await self._get_shards(execution_id)
        except _BrokerCallError as exc:
            return exc.outcome
        shard = self._find_shard(shards, identity)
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
            try:
                execution_id, status = await self._resolve_execution(
                    identity, sandbox_vm_id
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
                    return self._shard_test_outcome(execution_id, shard)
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
        """Collect broker artifact manifests once every shard is terminal."""
        try:
            execution_id, status = await self._resolve_execution(identity)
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
                return self._unknown(
                    execution_id,
                    "broker shards are still active; cannot finalize artifacts",
                )
            view = await self._get_execution(execution_id)
        except _BrokerCallError as exc:
            return exc.outcome
        artifacts = [
            {"shard_key": s.shard_key, **artifact}
            for s in broker_shards
            for artifact in s.artifacts
        ]
        missing = list(
            dict.fromkeys(
                [
                    *(view.missing_required if view else []),
                    *(
                        f"{s.shard_key}:{item}"
                        for s in broker_shards
                        for item in s.missing_evidence
                    ),
                ]
            )
        )
        manifest_id = deterministic_id(
            "manifest", identity.instance_id, identity.run_id, str(identity.attempt)
        )
        return EffectOutcome(
            state="succeeded",
            provider_handle=manifest_id,
            result={
                "evidence_id": manifest_id,
                "execution_id": execution_id,
                "shard_count": len(shards),
                "complete": bool(view.complete) if view else not missing,
                "missing_required": missing,
                "artifacts": artifacts,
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
            execution_id, status = await self._resolve_execution(
                identity, provider_handle
            )
            if execution_id is None or status is None:
                return EffectOutcome(
                    state="succeeded",
                    provider_handle=provider_handle,
                    result={"cancelled": True, "already_absent": True},
                )
            if status.state in ("succeeded", "failed", "cancelled"):
                return EffectOutcome(
                    state="succeeded",
                    provider_handle=execution_id,
                    result={
                        "cancelled": True,
                        "already_terminal": True,
                        "broker_state": status.state,
                    },
                )
            original = await self._resolve_original_identity(identity, execution_id)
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
                body=request.model_dump(mode="json"),
                dispatched=True,
                handle=execution_id,
            )
            cancelled = self._parse_operation_result(raw, dispatched=True)
        except _BrokerCallError as exc:
            return exc.outcome
        if cancelled.state == "unknown":
            return self._unknown(execution_id)
        if cancelled.state == "failed":
            return self._operation_error_outcome(cancelled, execution_id)
        return EffectOutcome(
            state="succeeded",
            provider_handle=execution_id,
            result={
                "cancelled": True,
                "broker_state": cancelled.state,
                "reason": reason,
            },
        )

    async def terminate_command(
        self,
        *,
        identity: IdempotencyIdentity,
        command_handle: str,
        signal: Literal["TERM", "KILL"],
    ) -> EffectOutcome:
        """Request broker TERM (with grace) or immediate KILL escalation."""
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
                    "terminated": True,
                    "signal": signal,
                },
            }
        )

    async def wait_command_stopped(
        self, *, command_handle: str, timeout_seconds: float
    ) -> bool:
        """Poll the broker until the execution is terminal or timeout elapses."""
        async with self._state_lock:
            known = command_handle in self._executions.values()
        if not known and not command_handle.startswith("exec_"):
            return False
        deadline = time.monotonic() + max(0.0, timeout_seconds)
        while True:
            try:
                view = await self._get_execution(command_handle)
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

    async def _shard_inactive(
        self, execution_id: str, identity: IdempotencyIdentity
    ) -> tuple[bool, _ExecutionView | None]:
        view = await self._get_execution(execution_id)
        if view is None:
            return True, None
        shard = self._find_shard(view.shards, identity)
        if shard is None:
            return view.state == "terminal", view
        return view.state == "terminal" or shard.terminal, view

    async def destroy_sandbox(
        self, *, identity: IdempotencyIdentity, sandbox_vm_id: str, reason: str
    ) -> EffectOutcome:
        """Confirm broker VM teardown without cancelling active sibling shards."""
        try:
            execution_id, status = await self._resolve_execution(
                identity, sandbox_vm_id
            )
            if execution_id is None or status is None:
                return EffectOutcome(
                    state="succeeded",
                    provider_handle=sandbox_vm_id,
                    result={"destroyed": True, "already_absent": True},
                )
            inactive, _view = await self._shard_inactive(execution_id, identity)
            if inactive:
                return EffectOutcome(
                    state="succeeded",
                    provider_handle=sandbox_vm_id,
                    result={"destroyed": True, "broker_managed": True},
                )
        except _BrokerCallError as exc:
            return exc.outcome
        cancelled = await self.cancel_execution(
            identity=identity,
            reason=reason,
            term_grace_seconds=0,
            provider_handle=execution_id,
        )
        if cancelled.state != "succeeded":
            return cancelled
        return EffectOutcome(
            state="succeeded",
            provider_handle=sandbox_vm_id,
            result={"destroyed": True, "cancel_requested": True},
        )

    async def revoke_credentials(
        self, *, identity: IdempotencyIdentity, credential_id: str, reason: str
    ) -> EffectOutcome:
        """Confirm broker credential revocation or cancel an active execution."""
        try:
            execution_id, status = await self._resolve_execution(identity)
            if execution_id is None or status is None:
                return EffectOutcome(
                    state="succeeded",
                    provider_handle=credential_id,
                    result={"revoked": True, "already_absent": True},
                )
            view = await self._get_execution(execution_id)
            inactive, _ = await self._shard_inactive(execution_id, identity)
            if inactive or (view is not None and view.cancellation_requested):
                return EffectOutcome(
                    state="succeeded",
                    provider_handle=credential_id,
                    result={"revoked": True, "broker_managed": True},
                )
        except _BrokerCallError as exc:
            return exc.outcome
        cancelled = await self.cancel_execution(
            identity=identity,
            reason=reason,
            provider_handle=execution_id,
        )
        if cancelled.state != "succeeded":
            return cancelled
        return EffectOutcome(
            state="succeeded",
            provider_handle=credential_id,
            result={"revoked": True, "cancel_requested": True},
        )

    async def query_by_identity(
        self,
        *,
        identity: IdempotencyIdentity,
        kind: SideEffectKind,
        provider_handle: str | None = None,
    ) -> EffectOutcome:
        """Read broker state by original identity without creating resources."""
        try:
            execution_id, status = await self._resolve_execution(
                identity, provider_handle
            )
            if (
                execution_id is not None
                and status is not None
                and status.state == "unknown"
            ):
                original = await self._resolve_original_identity(identity, execution_id)
                reconcile_req = ReconcileRequest(
                    contract_version=CONTRACT_VERSION,
                    identity=original,
                    provider_handle=execution_id,
                    reason=f"reconcile_{kind.value}",
                )
                raw = await self._call(
                    "POST",
                    "/execution/reconcile",
                    body=reconcile_req.model_dump(mode="json"),
                    dispatched=True,
                    handle=execution_id,
                )
                reconciled = self._parse_operation_result(raw, dispatched=True)
                if reconciled.state != "unknown":
                    status = reconciled
        except _BrokerCallError as exc:
            if exc.outcome.state == "failed" and kind in (
                SideEffectKind.SANDBOX_CREATE,
                SideEffectKind.CREDENTIAL_ISSUE,
                SideEffectKind.COMMAND_START,
                SideEffectKind.TEST_EXECUTE,
            ):
                return self._unknown(provider_handle)
            return exc.outcome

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
                outcome = shard.outcome or shard.state
                classification = (
                    "passed"
                    if outcome == "passed" and not shard.missing_evidence
                    else _terminal_shard_status(shard)
                )
                return EffectOutcome(
                    state="succeeded",
                    provider_handle=execution_id,
                    result={
                        "found": True,
                        "applied": True,
                        "classification": classification,
                        "evidence_refs": self._evidence_refs(execution_id, shard),
                        "artifacts": shard.artifacts,
                        "recovered_from": "unknown",
                    },
                )
            if kind == SideEffectKind.ARTIFACT_FINALIZE:
                if status.state in _ACTIVE_OPERATION_STATES:
                    return self._unknown(execution_id)
                return await self.finalize_artifacts(identity=identity, shards=[])
        except _BrokerCallError as exc:
            return exc.outcome

        applied = status.state in ("succeeded", "failed", "cancelled")
        return EffectOutcome(
            state="succeeded",
            provider_handle=execution_id,
            result={
                "found": True,
                "applied": applied,
                "broker_state": status.state,
            },
        )

    async def list_active_resources(self, *, instance_id: str) -> ActiveResources:
        """List un-destroyed VMs, active commands, and credentials for tracked runs."""
        if instance_id != self.instance_id:
            return ActiveResources()
        async with self._state_lock:
            execution_ids = sorted(
                {
                    exec_id
                    for (iid, _run_id, _attempt), exec_id in self._executions.items()
                    if iid == instance_id
                }
            )
        vms: list[str] = []
        commands: list[str] = []
        credentials: list[str] = []
        for execution_id in execution_ids:
            try:
                view = await self._get_execution(execution_id)
            except _BrokerCallError:
                continue
            if view is None or view.state == "terminal":
                continue
            for shard in view.shards:
                if shard.terminal:
                    continue
                if shard.sandbox_id and not shard.destroyed:
                    vms.append(shard.sandbox_id)
                commands.append(execution_id)
                cred_id = deterministic_id(
                    "credential",
                    view.instance_id,
                    view.run_id,
                    str(view.attempt),
                    f"shard-{shard.ordinal:03d}-{shard.shard_key.removeprefix('sha256:')[:12]}",
                )
                credentials.append(cred_id)
        return ActiveResources(
            sandbox_vm_ids=sorted(set(vms)),
            command_handles=sorted(set(commands)),
            credential_ids=sorted(set(credentials)),
        )

    async def list_resource_owners(self, *, instance_id: str) -> dict[str, str]:
        """Map tracked live broker resource IDs to their owning run IDs."""
        if instance_id != self.instance_id:
            return {}
        async with self._state_lock:
            execution_ids = sorted(
                {
                    exec_id
                    for (iid, _run_id, _attempt), exec_id in self._executions.items()
                    if iid == instance_id
                }
            )
        owners: dict[str, str] = {}
        for execution_id in execution_ids:
            try:
                view = await self._get_execution(execution_id)
            except _BrokerCallError:
                continue
            if view is None or view.state == "terminal":
                continue
            for shard in view.shards:
                if shard.terminal:
                    continue
                if shard.sandbox_id and not shard.destroyed:
                    owners[shard.sandbox_id] = view.run_id
                owners[execution_id] = view.run_id
        return owners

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
    if shard.outcome == "passed" and not shard.missing_evidence:
        return "passed"
    if shard.egress_denials > 0 or shard.outcome == "quarantined":
        return "quarantined"
    if shard.outcome == "failed":
        return "failed"
    if shard.outcome in _TERMINAL_SHARD_STATES:
        return shard.outcome
    return "incomplete"


_EFFECT_PROVIDER_PROTOCOL_CHECK: type[EffectProvider] = HttpBrokerEffectProvider

__all__ = [
    "DEFAULT_BROKER_TOKEN_REF",
    "BrokerProviderConfig",
    "HttpBrokerEffectProvider",
    "constant_time_token_equals",
    "normalize_policy_checked_by",
    "resolve_broker_token",
]
