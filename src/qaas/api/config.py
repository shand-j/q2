"""Fail-closed runtime configuration shared by the API and Temporal worker."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import ValidationError
from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import ArgumentError
from sqlalchemy.ext.asyncio import AsyncEngine

from qaas.api.providers import UnavailableEffectProvider
from qaas.contracts.models import InstanceConfig
from qaas.contracts.redaction import redact_text
from qaas.deployment.errors import (
    ConfigValidationError,
    CrossEngagementError,
    PlaintextSecretError,
)
from qaas.deployment.migrations import build_database_url
from qaas.deployment.render import load_instance_config
from qaas.deployment.secrets import SigningContext, collect_config_secret_refs
from qaas.orchestration.api import HmacBearerAuthenticator
from qaas.orchestration.broker_provider import (
    DEFAULT_BROKER_TOKEN_REF,
    BrokerProviderConfig,
    HttpBrokerEffectProvider,
    RunSpecLoader,
    resolve_broker_token,
)
from qaas.orchestration.db import (
    OrchestrationStore,
    SqlAlchemyOrchestrationStore,
    build_async_engine,
    build_session_factory,
)
from qaas.orchestration.evidence_bridge import (
    EVIDENCE_MODE_REQUIRED,
    EvidenceRunRecorder,
    EvidenceRuntime,
    build_evidence_runtime,
    resolve_evidence_mode,
    validate_required_s3_env,
)
from qaas.orchestration.notifications import AuditLogNotifier
from qaas.orchestration.ports import (
    DeterministicFakeProvider,
    EffectProvider,
)
from qaas.orchestration.service import (
    TemporalOrchestrationService,
    WorkflowStarter,
)
from qaas.orchestration.telemetry import OrchestrationTelemetry

DEFAULT_TASK_QUEUE = "qaas-deterministic"
DEFAULT_TEMPORAL_ADDRESS = "127.0.0.1:7233"
DEFAULT_TEMPORAL_NAMESPACE = "default"
DEFAULT_DATABASE_NAME = "qaas_app"

_TEST_ENVIRONMENTS = frozenset({"test", "fake"})
_DISABLED_FLAG_ENVS = ("AGENT_AUTHORING", "EVENT_ACTIVATION", "INGESTION")
_DEFAULT_HMAC_ENV = "QAAS_INVENTORY_HMAC_KEY"
_FALLBACK_HMAC_ENV = "QAAS_INSTANCE_HMAC_KEY"
_HMAC_REF_KEYS = frozenset(
    {"hmac_key", "inventory_hmac_key", "control_api_hmac_key", "signing_key"}
)
_MIN_DISTINCT_KEY_BYTES = 4
_URL_USERINFO_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^:/\s@]+:)[^@\s]+(@)")


def redact_log_text(text: str, extra_secrets: Iterable[str] = ()) -> str:
    """Redact URL userinfo passwords and known token shapes from log text."""
    without_url_secrets = _URL_USERINFO_RE.sub(r"\1[REDACTED]\2", text)
    return redact_text(without_url_secrets, extra_secrets)


class RuntimeConfigError(ConfigValidationError):
    """Raised when an orchestration entrypoint refuses invalid configuration."""

    code = "runtime_config_invalid"


@dataclass(frozen=True)
class RuntimeSettings:
    """Validated, fail-closed runtime settings for one engagement instance."""

    instance_config: InstanceConfig
    database_url: URL
    environment: str
    test_mode: bool
    evidence_mode: str = "disabled"

    @property
    def instance_id(self) -> str:
        """Return the owning engagement instance identifier."""
        return self.instance_config.instance_id

    @property
    def secret_values(self) -> tuple[str, ...]:
        """Return literal secrets that must never appear in diagnostics."""
        password = self.database_url.password
        return (password,) if password else ()

    def redacted_database_url(self) -> str:
        """Render the database URL with its password masked for logging."""
        return self.database_url.render_as_string(hide_password=True)


def is_test_environment(env: Mapping[str, str]) -> bool:
    """Return True only when ``QAAS_ENV`` explicitly selects ``test`` or ``fake``."""
    return env.get("QAAS_ENV", "").strip().lower() in _TEST_ENVIRONMENTS


def resolve_task_queue(env: Mapping[str, str]) -> str:
    """Return the Temporal task queue shared by the API and worker."""
    return env.get("TEMPORAL_TASK_QUEUE", "").strip() or DEFAULT_TASK_QUEUE


def temporal_client_options(env: Mapping[str, str], *, lazy: bool) -> dict[str, Any]:
    """Build keyword arguments for ``temporalio.client.Client.connect``."""
    address = env.get("TEMPORAL_ADDRESS", "").strip() or DEFAULT_TEMPORAL_ADDRESS
    namespace = env.get("TEMPORAL_NAMESPACE", "").strip() or DEFAULT_TEMPORAL_NAMESPACE
    tls = env.get("TEMPORAL_TLS", "").strip().lower() == "true"
    api_key = env.get("TEMPORAL_API_KEY", "").strip() or None
    return {
        "target_host": address,
        "namespace": namespace,
        "tls": tls,
        "api_key": api_key,
        "lazy": lazy,
    }


def _check_disabled_flags(env: Mapping[str, str]) -> None:
    for name in _DISABLED_FLAG_ENVS:
        if name in env and env[name].strip().lower() != "false":
            msg = f"{name} must be false in M0/M1"
            raise RuntimeConfigError(msg)
    if (
        "INFERENCE_ENABLED" in env
        and env["INFERENCE_ENABLED"].strip().lower() != "false"
    ):
        msg = "INFERENCE_ENABLED must be false in M0/M1"
        raise RuntimeConfigError(msg)
    policy = env.get("QAAS_INFERENCE_FALLBACK_POLICY")
    if policy is not None and policy.strip() != "fail_closed":
        msg = "QAAS_INFERENCE_FALLBACK_POLICY must be fail_closed"
        raise RuntimeConfigError(msg)
    deterministic = env.get("QAAS_DETERMINISTIC_EXECUTION")
    if deterministic is not None and deterministic.strip().lower() != "true":
        msg = "QAAS_DETERMINISTIC_EXECUTION must be true for PRD-003"
        raise RuntimeConfigError(msg)


def _load_instance_config(env: Mapping[str, str]) -> InstanceConfig:
    raw_json = env.get("QAAS_INSTANCE_CONFIG_JSON", "").strip()
    raw_path = env.get("QAAS_INSTANCE_CONFIG_PATH", "").strip()
    if raw_json and raw_path:
        msg = "set only one of QAAS_INSTANCE_CONFIG_JSON or QAAS_INSTANCE_CONFIG_PATH"
        raise RuntimeConfigError(msg)
    if not raw_json and not raw_path:
        msg = (
            "missing InstanceConfig: set QAAS_INSTANCE_CONFIG_JSON "
            "or QAAS_INSTANCE_CONFIG_PATH"
        )
        raise RuntimeConfigError(msg)
    if raw_path:
        path = Path(raw_path)
        try:
            raw_json = path.read_text(encoding="utf-8")
        except OSError as exc:
            msg = f"cannot read InstanceConfig file: {path}"
            raise RuntimeConfigError(msg) from exc
    try:
        parsed: Any = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        msg = "InstanceConfig is not valid JSON"
        raise RuntimeConfigError(msg) from exc
    if not isinstance(parsed, dict):
        msg = "InstanceConfig must be a JSON object"
        raise RuntimeConfigError(msg)

    config = load_instance_config(parsed)
    collect_config_secret_refs(config)

    if config.feature_flags.agent_authoring:
        msg = "feature_flags.agent_authoring must be false in M0/M1"
        raise RuntimeConfigError(msg)
    if not config.feature_flags.deterministic_execution:
        msg = "feature_flags.deterministic_execution must be true"
        raise RuntimeConfigError(msg)
    if (
        config.inference_profile.enabled
        or config.inference_profile.fallback_policy != "fail_closed"
    ):
        msg = "inference must be disabled with fail_closed fallback in M0/M1"
        raise RuntimeConfigError(msg)

    expected_instance = env.get("QAAS_INSTANCE_ID", "").strip()
    if expected_instance and expected_instance != config.instance_id:
        msg = "QAAS_INSTANCE_ID does not match InstanceConfig.instance_id"
        raise CrossEngagementError(msg)
    return config


def _resolve_database_url(env: Mapping[str, str], *, test_mode: bool) -> URL:
    explicit = (
        env.get("QAAS_DATABASE_URL", "").strip() or env.get("DATABASE_URL", "").strip()
    )
    expected_db = env.get("QAAS_DATABASE_NAME", "").strip()
    if explicit:
        try:
            url = make_url(explicit)
            driver = url.drivername
            if driver in ("postgres", "postgresql"):
                url = url.set(drivername="postgresql+asyncpg")
            elif driver in ("sqlite", "sqlite+aiosqlite"):
                if not test_mode:
                    msg = "SQLite database URLs require explicit QAAS_ENV=test or fake"
                    raise RuntimeConfigError(msg)
                url = url.set(drivername="sqlite+aiosqlite")
            elif driver != "postgresql+asyncpg":
                msg = f"unsupported database driver: {driver}"
                raise RuntimeConfigError(msg)
        except (ArgumentError, ValueError):
            msg = "invalid database URL"
            raise RuntimeConfigError(msg) from None
        if url.drivername == "sqlite+aiosqlite":
            return url
        if not url.database:
            msg = "database URL must include a logical database name"
            raise RuntimeConfigError(msg)
        if expected_db and url.database != expected_db:
            msg = "database URL name does not match QAAS_DATABASE_NAME"
            raise RuntimeConfigError(msg)
        return url

    if not env.get("PGHOST", "").strip():
        msg = "missing database URL: set DATABASE_URL/QAAS_DATABASE_URL or PGHOST"
        raise RuntimeConfigError(msg)
    if not test_mode and (
        not env.get("PGUSER", "").strip() or not env.get("PGPASSWORD", "").strip()
    ):
        msg = "PGUSER and PGPASSWORD are required outside QAAS_ENV=test/fake"
        raise RuntimeConfigError(msg)
    return build_database_url(env, database=expected_db or DEFAULT_DATABASE_NAME)


def load_runtime_settings(
    env: Mapping[str, str] | None = None,
) -> RuntimeSettings:
    """Validate environment configuration, failing closed on any violation.

    Args:
        env: Environment mapping (defaults to ``os.environ``).

    Returns:
        Validated :class:`RuntimeSettings` with a PostgreSQL app database URL.

    Raises:
        ConfigValidationError: If flags, InstanceConfig, or database settings
            are missing, plaintext, cross-engagement, or unsafe for M0/M1.
    """
    source = os.environ if env is None else env
    test_mode = is_test_environment(source)
    _check_disabled_flags(source)
    evidence_mode = resolve_evidence_mode(source)
    if evidence_mode == EVIDENCE_MODE_REQUIRED:
        validate_required_s3_env(source)
    config = _load_instance_config(source)
    database_url = _resolve_database_url(source, test_mode=test_mode)
    environment = (
        source.get("QAAS_ENVIRONMENT", "").strip()
        or source.get("QAAS_ENV", "").strip()
        or config.hosting.environment
        or config.hosting.stage
        or "validation"
    )
    return RuntimeSettings(
        instance_config=config,
        database_url=database_url,
        environment=environment,
        test_mode=test_mode,
        evidence_mode=evidence_mode,
    )


def _hmac_ref_from_secret_refs(raw: str) -> str:
    if not raw.strip():
        return ""
    try:
        parsed: Any = json.loads(raw)
    except json.JSONDecodeError as exc:
        msg = "QAAS_SECRET_REFS_JSON is not valid JSON"
        raise RuntimeConfigError(msg) from exc
    if not isinstance(parsed, dict):
        msg = "QAAS_SECRET_REFS_JSON must be a JSON object"
        raise RuntimeConfigError(msg)
    for key, value in parsed.items():
        if key in _HMAC_REF_KEYS and isinstance(value, str) and value.strip():
            ref = value.strip()
            if not ref.startswith("env-ref://"):
                msg = f"secretRefs.{key} must use env-ref:// for HMAC signing"
                raise RuntimeConfigError(msg)
            return ref
    return ""


def load_authenticator(
    settings: RuntimeSettings,
    env: Mapping[str, str] | None = None,
) -> HmacBearerAuthenticator:
    """Build an instance-scoped HMAC bearer authenticator from ``env-ref://``.

    Args:
        settings: Validated runtime settings for this engagement instance.
        env: Environment mapping (defaults to ``os.environ``).

    Returns:
        :class:`HmacBearerAuthenticator` bound to the instance HMAC key.

    Raises:
        PlaintextSecretError: If a literal HMAC secret is supplied.
        MissingScopedTokenError: If the referenced key is missing or not 32-byte hex.
        RuntimeConfigError: If the resolved key is degenerate outside test mode.
    """
    source = os.environ if env is None else env
    for plain_name in ("QAAS_HMAC_SECRET", "QAAS_HMAC_KEY"):
        if plain_name in source and not source[plain_name].startswith("env-ref://"):
            msg = f"{plain_name} must be an env-ref:// reference, never plaintext"
            raise PlaintextSecretError(msg)

    ref = source.get("QAAS_HMAC_KEY_REF", "").strip()
    if not ref:
        ref = _hmac_ref_from_secret_refs(source.get("QAAS_SECRET_REFS_JSON", ""))
    if not ref:
        for candidate in (_DEFAULT_HMAC_ENV, _FALLBACK_HMAC_ENV):
            if candidate in source:
                ref = f"env-ref://{candidate}"
                break
    if not ref:
        ref = f"env-ref://{_DEFAULT_HMAC_ENV}"

    signing = SigningContext.from_env_ref(
        ref,
        env=source,
        key_id=f"qaas-orchestration-{settings.instance_id}-v1",
        allow_synthetic=settings.test_mode,
    )
    if not settings.test_mode:
        key_bytes = bytes.fromhex(signing.key_hex)
        if len(set(key_bytes)) < _MIN_DISTINCT_KEY_BYTES:
            msg = "HMAC signing key is too weak for production use"
            raise RuntimeConfigError(msg)
    return HmacBearerAuthenticator(
        signing,
        expected_instance_id=settings.instance_id,
    )


def _broker_token_ref_from_secret_refs(raw: str) -> str:
    if not raw.strip():
        return ""
    try:
        parsed: Any = json.loads(raw)
    except json.JSONDecodeError as exc:
        msg = "QAAS_SECRET_REFS_JSON is not valid JSON"
        raise RuntimeConfigError(msg) from exc
    if not isinstance(parsed, dict):
        msg = "QAAS_SECRET_REFS_JSON must be a JSON object"
        raise RuntimeConfigError(msg)
    for key in ("broker_service_token", "broker_token"):
        value = parsed.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def load_broker_provider_config(
    settings: RuntimeSettings,
    env: Mapping[str, str] | None = None,
) -> BrokerProviderConfig | None:
    """Validate broker URL and referenced bearer token without network I/O.

    Returns ``None`` when no broker URL is configured (plaintext token env vars
    are still rejected). When a URL is configured, validates ``BrokerProviderConfig``
    and resolves the bearer token from its reference, raising
    ``PlaintextSecretError`` or ``MissingScopedTokenError`` on invalid/missing
    credentials so callers can fail closed before connecting to Temporal.
    """
    source = os.environ if env is None else env
    for plain_name in ("BROKER_TOKEN", "QAAS_BROKER_TOKEN"):
        if plain_name in source:
            msg = (
                f"{plain_name} is forbidden; configure BROKER_TOKEN_REF "
                "as an env-ref:// or secret:// reference"
            )
            raise PlaintextSecretError(msg)
    base_url = (
        source.get("BROKER_BASE_URL", "").strip()
        or source.get("QAAS_BROKER_URL", "").strip()
        or source.get("SANDBOX_BROKER_URL", "").strip()
    )
    if not base_url:
        return None
    token_ref = (
        source.get("BROKER_TOKEN_REF", "").strip()
        or _broker_token_ref_from_secret_refs(source.get("QAAS_SECRET_REFS_JSON", ""))
        or DEFAULT_BROKER_TOKEN_REF
    )
    try:
        config = BrokerProviderConfig(
            base_url=base_url,
            instance_id=settings.instance_id,
            token_ref=token_ref,
        )
    except ValidationError as exc:
        msg = f"invalid broker configuration ({exc.error_count()} field error(s))"
        raise RuntimeConfigError(msg) from exc
    resolve_broker_token(config.token_ref, env=source)
    return config


def load_broker_provider(
    settings: RuntimeSettings,
    env: Mapping[str, str] | None = None,
    *,
    store: OrchestrationStore | None = None,
) -> EffectProvider | None:
    """Build the HTTP broker provider when ``BROKER_BASE_URL`` (or alias) is set.

    Returns ``None`` when no broker endpoint is configured so callers keep the
    fail-closed ``UnavailableEffectProvider`` default. When an endpoint is
    configured, missing or plaintext bearer tokens fail closed at startup, and
    completion notifications are wired to the M1 ``AuditLogNotifier`` (durable
    audit record with explicit ``outbound_enabled=False``).
    """
    source = os.environ if env is None else env
    config = load_broker_provider_config(settings, source)
    if config is None:
        return None

    run_spec_loader: RunSpecLoader | None = None
    if store is not None:

        async def _load_run_spec(
            instance_id: str, run_id: str
        ) -> dict[str, Any] | None:
            run = await store.get_run(instance_id, run_id)
            return run.run_spec if run is not None else None

        run_spec_loader = _load_run_spec

    return HttpBrokerEffectProvider(
        config,
        env=source,
        run_spec_loader=run_spec_loader,
        notifier=AuditLogNotifier(store),
        store=store,
    )


def build_evidence_runtime_for_settings(
    settings: RuntimeSettings,
    *,
    engine: AsyncEngine | None = None,
    env: Mapping[str, str] | None = None,
    provider: EffectProvider | None = None,
) -> EvidenceRuntime | None:
    """Build shared production ``EvidenceRuntime`` when mode is ``required``.

    Both control-api and workflow-worker call this helper so S3, SQL store,
    export root, and activity recorder wiring are identical. Returns ``None``
    when ``QAAS_EVIDENCE_MODE`` is ``disabled``.
    """
    if settings.evidence_mode != EVIDENCE_MODE_REQUIRED:
        return None
    source = os.environ if env is None else env
    return build_evidence_runtime(
        instance_id=settings.instance_id,
        database_url=settings.database_url,
        env=source,
        engine=engine,
        provider=provider,
    )


def build_orchestration_service(
    settings: RuntimeSettings,
    *,
    engine: AsyncEngine | None = None,
    env: Mapping[str, str] | None = None,
    provider: EffectProvider | None = None,
    workflow_starter: WorkflowStarter | None = None,
    telemetry: OrchestrationTelemetry | None = None,
    evidence_recorder: EvidenceRunRecorder | None = None,
    evidence_runtime: EvidenceRuntime | None = None,
) -> TemporalOrchestrationService:
    """Construct a PostgreSQL-backed ``TemporalOrchestrationService``.

    Args:
        settings: Validated runtime settings.
        engine: Optional pre-built async engine (otherwise created from settings).
        env: Optional environment mapping used to resolve broker configuration.
        provider: Optional ``EffectProvider`` override. Defaults to the PRD-004
            HTTP broker client when ``BROKER_BASE_URL`` is configured,
            ``DeterministicFakeProvider`` in ``QAAS_ENV=test``/``fake`` without
            a broker URL, and ``UnavailableEffectProvider`` otherwise.
        workflow_starter: Optional Temporal workflow starter override.
        telemetry: Optional telemetry override.
        evidence_recorder: Optional pre-built evidence recorder override.
        evidence_runtime: Optional pre-built evidence runtime to share.

    Returns:
        Configured :class:`TemporalOrchestrationService`.
    """
    source = os.environ if env is None else env
    resolved_engine = engine or build_async_engine(settings.database_url)
    store = SqlAlchemyOrchestrationStore(build_session_factory(resolved_engine))
    broker_provider = (
        load_broker_provider(settings, env, store=store) if provider is None else None
    )
    resolved_provider: EffectProvider = (
        provider
        or broker_provider
        or (
            DeterministicFakeProvider()
            if settings.test_mode
            else UnavailableEffectProvider()
        )
    )
    runtime = evidence_runtime or build_evidence_runtime_for_settings(
        settings, engine=resolved_engine, env=source, provider=resolved_provider
    )
    resolved_recorder = evidence_recorder or (
        runtime.recorder if runtime is not None else None
    )
    service = TemporalOrchestrationService(
        instance_config=settings.instance_config,
        store=store,
        provider=resolved_provider,
        telemetry=telemetry or OrchestrationTelemetry.noop(),
        workflow_starter=workflow_starter,
        evidence_recorder=resolved_recorder,
    )
    if runtime is not None:
        service.evidence_runtime = runtime
        service.evidence_service = runtime.service
    return service


def redacted_runtime_summary(
    settings: RuntimeSettings, env: Mapping[str, str]
) -> dict[str, Any]:
    """Return non-secret startup fields safe for structured logs."""
    options = temporal_client_options(env, lazy=True)
    return {
        "instance_id": settings.instance_id,
        "environment": settings.environment,
        "test_mode": settings.test_mode,
        "database": settings.redacted_database_url(),
        "database_driver": settings.database_url.drivername,
        "temporal_address": options["target_host"],
        "temporal_namespace": options["namespace"],
        "temporal_tls": options["tls"],
        "task_queue": resolve_task_queue(env),
        "agent_authoring": settings.instance_config.feature_flags.agent_authoring,
        "inference_enabled": settings.instance_config.inference_profile.enabled,
    }


__all__ = [
    "DEFAULT_DATABASE_NAME",
    "DEFAULT_TASK_QUEUE",
    "DEFAULT_TEMPORAL_ADDRESS",
    "DEFAULT_TEMPORAL_NAMESPACE",
    "RuntimeConfigError",
    "RuntimeSettings",
    "build_evidence_runtime_for_settings",
    "build_orchestration_service",
    "is_test_environment",
    "load_authenticator",
    "load_broker_provider",
    "load_broker_provider_config",
    "load_runtime_settings",
    "redact_log_text",
    "redacted_runtime_summary",
    "resolve_task_queue",
    "temporal_client_options",
]
