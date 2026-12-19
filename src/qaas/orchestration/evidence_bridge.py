"""PRD-005 evidence runtime factory and orchestration-to-evidence bridge.

Side effects (S3 uploads, evidence SQL store writes, broker staged-artifact
downloads) are performed ONLY by callers inside Temporal activities through
``EvidenceRunRecorder``. This module never runs DDL (Alembic ``0003_evidence``
owns schema ``evidence``) and constructs S3 clients with explicit credentials so
startup performs zero IMDS or network calls.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast
from urllib.parse import urlsplit
from uuid import NAMESPACE_URL, uuid5

import boto3
from botocore.config import Config as BotocoreConfig
from sqlalchemy.engine import URL
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker
from temporalio import activity as temporal_activity
from temporalio.exceptions import CancelledError as TemporalCancelledError

from qaas.contracts.adapter_spi import Deadline, IdempotencyIdentity
from qaas.contracts.canonical import canonical_sha256, run_spec_sha256
from qaas.contracts.common import (
    DIGEST_RE,
    PINNED_IMAGE_RE,
    DataClassification,
    ErrorClass,
    RunState,
    RunStatus,
    ShardStatus,
    parse_utc_timestamp,
)
from qaas.contracts.models import (
    EvidenceBundle,
    EvidenceEnvironment,
    RunSpec,
    RuntimeInfo,
)
from qaas.deployment.errors import ConfigValidationError
from qaas.evidence.completeness import CompletenessEvaluator
from qaas.evidence.errors import (
    CompletenessViolationError,
    EvidenceError,
    EvidenceImmutableError,
)
from qaas.evidence.models import ArtifactStatus
from qaas.evidence.registry import FINALIZE_PERMISSION, READ_PERMISSION
from qaas.evidence.service import (
    BUNDLE_READ_PERMISSION,
    FINALIZE_ARTIFACT_PERMISSION,
    PLAN_PERMISSION,
    WRITE_PERMISSION,
    EvidenceService,
)
from qaas.evidence.specs import (
    ArtifactRequirement,
    ArtifactUploadSpec,
    RunEvidencePlan,
    ShardExecutionResult,
    ShardRequirement,
    StoredArtifact,
)
from qaas.evidence.storage import S3BlobStore, S3StorageConfig
from qaas.evidence.store import SqlAlchemyEvidenceStore
from qaas.orchestration.broker_provider import (
    DEFAULT_BROKER_TOKEN_REF,
    BrokerProviderConfig,
    BrokerProviderError,
    HttpBrokerEffectProvider,
)
from qaas.orchestration.db import build_async_engine
from qaas.orchestration.errors import OrchestrationError, ProfileResolutionError
from qaas.orchestration.models import RunRecord, deterministic_id
from qaas.orchestration.sharding import shard_identity_parts

logger = logging.getLogger("qaas.orchestration.evidence_bridge")

EVIDENCE_MODE_ENV = "QAAS_EVIDENCE_MODE"
EVIDENCE_MODE_REQUIRED = "required"
EVIDENCE_MODE_DISABLED = "disabled"
EVIDENCE_MODES = frozenset({EVIDENCE_MODE_REQUIRED, EVIDENCE_MODE_DISABLED})

REQUIRED_ARTIFACT_MEDIA_TYPES = [
    "application/json",
    "application/xml",
    "application/zip",
    "text/plain",
]
DEFAULT_BROKER_ARTIFACT_MAX_BYTES = 64 * 1024 * 1024
UPLOAD_CHUNK_TARGET_BYTES = 4 * 1024 * 1024

INTERNAL_PERMISSIONS = frozenset(
    {
        PLAN_PERMISSION,
        WRITE_PERMISSION,
        FINALIZE_ARTIFACT_PERMISSION,
        FINALIZE_PERMISSION,
        BUNDLE_READ_PERMISSION,
        READ_PERMISSION,
    }
)
INTERNAL_EVIDENCE_PERMISSIONS = INTERNAL_PERMISSIONS

_METADATA_HOSTS = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "metadata.google.internal",
        "metadata.google",
    }
)


class EvidenceBridgeError(OrchestrationError):
    """Typed bridge failure with evidence-safe taxonomy and retry flag."""

    code = "evidence_bridge_error"

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        error_class: ErrorClass = ErrorClass.INFRASTRUCTURE_FAILURE,
        retryable: bool = True,
    ) -> None:
        super().__init__(message, code=code)
        self.error_class = error_class
        self.retryable = retryable


class EvidencePlanConfigError(EvidenceBridgeError):
    """Non-retryable fail-closed evidence plan or profile contract violation."""

    code = "evidence_plan_config_invalid"

    def __init__(
        self,
        message: str,
        *,
        code: str = "evidence_plan_config_invalid",
        error_class: ErrorClass = ErrorClass.MISSING_CONTEXT,
    ) -> None:
        super().__init__(message, code=code, error_class=error_class, retryable=False)


@dataclass
class EvidenceRuntime:
    """Constructed evidence service, activity recorder, and ownership scope."""

    service: EvidenceService
    recorder: EvidenceRunRecorder
    instance_id: str
    export_root: Path | None
    engine: AsyncEngine
    owns_engine: bool = False
    _owned_provider: HttpBrokerEffectProvider | None = field(default=None, repr=False)
    _closed: bool = field(default=False, init=False, repr=False)

    async def aclose(self) -> None:
        """Dispose only engines and HTTP providers owned by this runtime."""
        if self._closed:
            return
        self._closed = True
        if self._owned_provider is not None:
            await self._owned_provider.aclose()
        if self.owns_engine:
            await self.engine.dispose()


def resolve_evidence_mode(env: Mapping[str, str] | None = None) -> str:
    """Parse ``QAAS_EVIDENCE_MODE`` (``required``/``disabled``; default disabled).

    Raises:
        ConfigValidationError: On any non-empty value other than the two modes.
    """
    source = os.environ if env is None else env
    raw = source.get(EVIDENCE_MODE_ENV)
    value = (raw or "").strip().lower()
    if not value:
        return EVIDENCE_MODE_DISABLED
    if value not in EVIDENCE_MODES:
        msg = f"{EVIDENCE_MODE_ENV} must be 'required' or 'disabled'"
        raise ConfigValidationError(msg)
    return value


def validate_required_s3_env(env: Mapping[str, str]) -> S3StorageConfig:
    """Validate required S3 bucket/endpoint/credential env without network I/O."""
    try:
        cfg = S3StorageConfig.from_env(env)
    except ValueError as exc:
        msg = f"S3 configuration required for {EVIDENCE_MODE_REQUIRED} mode is invalid"
        raise ConfigValidationError(msg) from exc
    access_key = (
        cfg.access_key_id.get_secret_value().strip() if cfg.access_key_id else ""
    )
    secret_key = (
        cfg.secret_access_key.get_secret_value().strip()
        if cfg.secret_access_key
        else ""
    )
    if not cfg.bucket.strip() or not access_key or not secret_key:
        msg = (
            "S3 bucket, access key id, and secret access key are all required "
            f"when {EVIDENCE_MODE_ENV}={EVIDENCE_MODE_REQUIRED}"
        )
        raise ConfigValidationError(msg)
    endpoint = (cfg.endpoint_url or "").strip()
    if not endpoint:
        msg = "S3 endpoint URL is required in QAAS_EVIDENCE_MODE=required"
        raise ConfigValidationError(msg)
    try:
        parsed = urlsplit(endpoint)
    except ValueError as exc:
        raise ConfigValidationError("S3 endpoint URL is invalid") from exc
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        msg = "S3 endpoint URL must be an http:// or https:// URL with a host"
        raise ConfigValidationError(msg)
    if parsed.hostname.strip("[]").lower() in _METADATA_HOSTS:
        msg = "S3 endpoint URL must not target instance metadata hosts"
        raise ConfigValidationError(msg)
    return cfg


def build_s3_blob_store(config: S3StorageConfig) -> S3BlobStore:
    """Build ``S3BlobStore`` with an explicit-credential boto3 client (no IMDS)."""
    if (
        config.access_key_id is None
        or config.secret_access_key is None
        or not config.endpoint_url
    ):
        msg = "S3 access key, secret key, and endpoint_url are required"
        raise ConfigValidationError(msg)
    addressing = "path" if config.path_style else "virtual"
    boto_config = BotocoreConfig(
        s3=cast(Any, {"addressing_style": addressing}),
        signature_version="s3v4",
        connect_timeout=config.connect_timeout,
        read_timeout=config.read_timeout,
        retries={"max_attempts": 3, "mode": "standard"},
    )
    session = boto3.Session(
        aws_access_key_id=config.access_key_id.get_secret_value(),
        aws_secret_access_key=config.secret_access_key.get_secret_value(),
        aws_session_token=(
            config.session_token.get_secret_value() if config.session_token else None
        ),
        region_name=config.region,
    )
    client = session.client(
        "s3",
        endpoint_url=config.endpoint_url,
        use_ssl=config.use_ssl,
        config=boto_config,
    )
    return S3BlobStore(config, client=client)


def _artifact_max_bytes_from_env(env: Mapping[str, str]) -> int:
    raw = env.get("BROKER_ARTIFACT_MAX_BYTES", "").strip()
    if raw.isdigit():
        parsed = int(raw)
        if parsed >= 1024:
            return min(parsed, DEFAULT_BROKER_ARTIFACT_MAX_BYTES)
    return DEFAULT_BROKER_ARTIFACT_MAX_BYTES


def build_evidence_runtime(
    *,
    instance_id: str,
    database_url: URL,
    env: Mapping[str, str],
    engine: AsyncEngine | None = None,
    provider: Any | None = None,
    broker_provider: HttpBrokerEffectProvider | None = None,
    export_root_override: Path | str | None = None,
) -> EvidenceRuntime:
    """Construct identical production evidence wiring for API and worker.

    Pure object/config construction: creates no tables, performs no DB, S3, or
    broker network calls, and passes explicit credentials to boto3 so client
    creation never contacts instance metadata services. The ``evidence`` schema
    and its 11 tables on ``settings.database_url`` are owned by Alembic.
    """
    cfg = validate_required_s3_env(env)
    if not instance_id.strip():
        msg = "evidence runtime requires non-empty instance_id"
        raise ConfigValidationError(msg)
    expected_instance = env.get("QAAS_INSTANCE_ID", "").strip()
    if expected_instance and expected_instance != instance_id:
        msg = "QAAS_INSTANCE_ID does not match evidence runtime instance_id"
        raise ConfigValidationError(msg)

    raw_export = env.get("QAAS_EXPORT_ROOT", "").strip()
    if export_root_override is not None and str(export_root_override).strip():
        export_root: Path | None = Path(export_root_override)
    elif raw_export:
        export_root = Path(raw_export)
    else:
        export_root = None
    if export_root is not None:
        try:
            export_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        except OSError as exc:
            msg = "configured QAAS_EXPORT_ROOT directory cannot be created"
            raise ConfigValidationError(msg) from exc

    blobs = build_s3_blob_store(cfg)
    resolved_engine = engine or build_async_engine(database_url)
    owns_engine = engine is None
    store = SqlAlchemyEvidenceStore(
        async_sessionmaker(resolved_engine, expire_on_commit=False)
    )
    service = EvidenceService(
        store,
        blobs,
        export_root=export_root,
    )

    owned_provider: HttpBrokerEffectProvider | None = None
    bridge: Any | None = broker_provider
    if bridge is None and _is_broker_bridge(provider):
        bridge = provider
    if bridge is None:
        base_url = (
            env.get("BROKER_BASE_URL", "").strip()
            or env.get("QAAS_BROKER_URL", "").strip()
            or env.get("SANDBOX_BROKER_URL", "").strip()
        )
        if base_url:
            token_ref = (
                env.get("BROKER_TOKEN_REF", "").strip() or DEFAULT_BROKER_TOKEN_REF
            )
            owned_provider = HttpBrokerEffectProvider(
                BrokerProviderConfig(
                    base_url=base_url,
                    instance_id=instance_id,
                    token_ref=token_ref,
                ),
                env=env,
            )
            bridge = owned_provider

    recorder = EvidenceRunRecorder(
        service=service,
        broker=bridge,
        instance_id=instance_id,
        artifact_max_bytes=_artifact_max_bytes_from_env(env),
    )
    return EvidenceRuntime(
        service=service,
        recorder=recorder,
        instance_id=instance_id,
        export_root=service.export_root,
        engine=resolved_engine,
        owns_engine=owns_engine,
        _owned_provider=owned_provider,
    )


def _is_broker_bridge(obj: Any | None) -> bool:
    if obj is None:
        return False
    return all(
        callable(getattr(obj, name, None))
        for name in (
            "get_execution_record",
            "fetch_staged_artifact",
            "resolve_profile_metadata",
        )
    )


def _deterministic_artifact_id(
    *,
    instance_id: str,
    run_id: str,
    attempt: int,
    shard_id: str,
    index: int,
    kind: str,
    filename: str,
    staged_digest: str,
) -> str:
    """Derive a deterministic UUID ``Identifier`` with content digest suffix."""
    base = str(
        uuid5(
            NAMESPACE_URL,
            f"{instance_id}\x1f{run_id}\x1f{attempt}\x1f{shard_id}\x1f{index}"
            f"\x1f{kind}\x1f{filename}\x1f{staged_digest}",
        )
    )
    digest_suffix = staged_digest.removeprefix("sha256:")[:12]
    return f"{base[:24]}{digest_suffix}"


def _safe_filename(raw: Any, fallback: str) -> str:
    name = str(raw or "").strip() or fallback
    cleaned = "".join(ch if 0x20 <= ord(ch) < 0x7F else "_" for ch in name).strip()
    return (cleaned or fallback)[:255]


def _pinned_image_ref(raw: Any) -> str | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    candidate = raw.strip()
    if PINNED_IMAGE_RE.fullmatch(candidate):
        return candidate
    repo, sep, digest = candidate.partition("@")
    if not sep or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        return None
    slash_idx = repo.rfind("/")
    colon_idx = repo.rfind(":")
    if colon_idx > slash_idx:
        repo = repo[:colon_idx]
    if not repo or repo.endswith("/"):
        return None
    if "/" not in repo:
        repo = f"docker.io/library/{repo}"
    else:
        first, _, remainder = repo.partition("/")
        if "." not in first and ":" not in first and first != "localhost" and remainder:
            repo = f"docker.io/{repo}"
    normalized = f"{repo}@{digest}"
    return normalized if PINNED_IMAGE_RE.fullmatch(normalized) else None


def _real_vm_id(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    value = raw.strip()
    if (
        not value
        or len(value) > 256
        or value.startswith("exec_")
        or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)
    ):
        return None
    return value


def _normalize_digest_str(raw: Any) -> str | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip().lower()
    normalized = text if text.startswith("sha256:") else f"sha256:{text}"
    return normalized if DIGEST_RE.match(normalized) else None


def _utc_iso_z(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _activity_heartbeat(*details: Any) -> None:
    if temporal_activity.in_activity():
        with contextlib.suppress(RuntimeError):
            temporal_activity.heartbeat(*details)


def _coerce_nonpass_classification(
    outcome: str | None,
    state: str | None,
    broker_classification: str | None,
    *,
    egress_denials: int,
    quarantined_artifact: bool = False,
) -> ShardStatus:
    if (
        egress_denials > 0
        or quarantined_artifact
        or outcome == "quarantined"
        or broker_classification == ErrorClass.SECURITY_SIGNAL.value
    ):
        return ShardStatus.QUARANTINED
    if outcome == "cancelled" or state == "cancelled":
        return ShardStatus.CANCELLED
    if (
        outcome == "failed"
        or broker_classification == ErrorClass.TEST_FAILURE.value
        or broker_classification == ErrorClass.PRODUCT_FAILURE.value
    ):
        return ShardStatus.FAILED
    if (
        outcome == "infrastructure_failed"
        or broker_classification == ErrorClass.INFRASTRUCTURE_FAILURE.value
    ):
        return ShardStatus.INFRASTRUCTURE_FAILED
    return ShardStatus.INCOMPLETE


class EvidenceRunRecorder:
    """Idempotent plan, per-shard ingestion, and bundle finalization bridge.

    Invoked only from Temporal activities (``provision_shard``, ``execute_shard``,
    ``finalize_run``) via injected optional dependency on ``ActivityDeps``.
    Never imports or runs inside workflow sandbox code.
    """

    def __init__(
        self,
        *,
        service: EvidenceService,
        broker: Any | None,
        instance_id: str,
        artifact_max_bytes: int = DEFAULT_BROKER_ARTIFACT_MAX_BYTES,
        permissions: frozenset[str] = INTERNAL_PERMISSIONS,
    ) -> None:
        """Bind recorder to an ``EvidenceService`` and broker bridge."""
        self._service = service
        self._broker = broker
        self.instance_id = instance_id
        self.artifact_max_bytes = min(
            max(1, int(artifact_max_bytes)), DEFAULT_BROKER_ARTIFACT_MAX_BYTES
        )
        self.permissions = permissions
        self._evaluator = CompletenessEvaluator()

    def _require_broker(self) -> Any:
        if not _is_broker_bridge(self._broker):
            raise EvidenceBridgeError(
                "no broker bridge configured for evidence ingestion",
                code="broker_bridge_unavailable",
                error_class=ErrorClass.INFRASTRUCTURE_FAILURE,
                retryable=True,
            )
        return self._broker

    def _check_instance(self, run: RunRecord, spec: RunSpec) -> None:
        if (
            run.instance_id != self.instance_id
            or spec.instance_id != self.instance_id
            or run.run_id != spec.run_id
        ):
            raise EvidencePlanConfigError(
                "run/spec instance or run_id mismatch for evidence bridge",
                code="cross_instance_access_denied",
                error_class=ErrorClass.SECURITY_SIGNAL,
            )

    def _build_environment(
        self, spec: RunSpec, profile_item: Mapping[str, Any]
    ) -> EvidenceEnvironment:
        toolchain_raw = profile_item.get("toolchain")
        toolchain = toolchain_raw if isinstance(toolchain_raw, dict) else {}
        runtime_name = str(toolchain.get("runtime") or "python")[:64] or "python"
        runtime_version = (
            str(toolchain.get("runtime_version") or "unknown")[:64] or "unknown"
        )
        browser_raw = toolchain.get("browser_version")
        browser = (
            browser_raw[:128]
            if isinstance(browser_raw, str) and browser_raw.strip()
            else "none"
        )
        runner_image = _pinned_image_ref(profile_item.get("image"))
        if runner_image is None:
            raise EvidencePlanConfigError(
                "broker profile image is missing a valid digest pin",
                code="environment_image_missing",
            )
        profile_image_digest = runner_image.rsplit("@", 1)[1]
        if profile_image_digest != spec.runner_image_digest:
            raise EvidencePlanConfigError(
                "broker profile image digest mismatches RunSpec runner_image_digest",
                code="runner_image_digest_mismatch",
                error_class=ErrorClass.SECURITY_SIGNAL,
            )
        images = [runner_image]
        for dep in spec.environment.dependencies:
            dep_image = _pinned_image_ref(dep.image)
            if dep_image is None:
                raise EvidencePlanConfigError(
                    f"dependency {dep.name} image is not digest-pinned",
                    code="environment_image_missing",
                )
            if dep_image not in images:
                images.append(dep_image)
        snapshot = _normalize_digest_str(toolchain.get("synthetic_data_snapshot"))
        return EvidenceEnvironment(
            images=images,
            image_digest=runner_image,
            dependencies=[dep.image for dep in spec.environment.dependencies],
            runtime=RuntimeInfo(
                language=runtime_name,
                version=runtime_version,
                browser=browser,
            ),
            network_policy=spec.environment.resolved_egress_policy_ref,
            data_snapshot=snapshot or spec.context_manifest,
            region=spec.environment.region,
            resource_size=spec.environment.resource_size,
            network_mode=spec.environment.network_isolation,
        )

    async def _profile_metadata(
        self, spec: RunSpec, broker: Any | None
    ) -> dict[str, Any]:
        resolved_broker = broker or self._require_broker()
        try:
            item = await resolved_broker.resolve_profile_metadata(spec)
        except ProfileResolutionError as exc:
            raise EvidenceBridgeError(
                str(exc),
                code=exc.code,
                error_class=exc.error_class,
                retryable=exc.retryable,
            ) from exc
        if not isinstance(item, dict):
            raise EvidenceBridgeError(
                "broker profile metadata must be an object",
                code="malformed_profile_metadata",
                error_class=ErrorClass.MALFORMED_RESPONSE,
                retryable=False,
            )
        return item

    async def ensure_plan(
        self,
        run: RunRecord,
        spec: RunSpec,
        *,
        attempt: int,
        total: int,
        shard_ids: list[str] | None = None,
        resolved_profile_digest: str | None = None,
        profile_item: Mapping[str, Any] | None = None,
    ) -> RunEvidencePlan:
        """Create (idempotently) the canonical ``RunEvidencePlan`` for an attempt.

        Verifies ``run_spec_sha256`` equals ``run.input_digest``, computes exact
        ``shard_identity_parts`` shard IDs for ``1..total`` using the same
        resolved profile digest as ``provision_shard``, and fails closed when
        profile ``required_evidence`` is missing/empty.
        """
        self._check_instance(run, spec)
        if attempt < 1 or total < 1:
            raise EvidencePlanConfigError(
                "evidence plan attempt and total must be >= 1",
                code="invalid_plan_dimensions",
            )
        digest = run_spec_sha256(spec)
        if digest != run.input_digest:
            raise EvidencePlanConfigError(
                "canonical run_spec_sha256 does not match durable run.input_digest",
                code="run_spec_digest_mismatch",
                error_class=ErrorClass.SECURITY_SIGNAL,
            )

        existing_bundle = await self._service.store.get_bundle_for_attempt(
            self.instance_id, run.run_id, attempt
        )
        existing_plan = await self._service.store.get_plan(
            self.instance_id, run.run_id, attempt
        )
        if existing_plan is not None:
            if existing_plan.run_spec_sha256 != run.input_digest:
                raise EvidencePlanConfigError(
                    "stored evidence plan RunSpec digest mismatch",
                    code="run_spec_digest_mismatch",
                    error_class=ErrorClass.SECURITY_SIGNAL,
                )
            if (
                existing_bundle is None
                and shard_ids is not None
                and [s.shard_id for s in existing_plan.shards] != list(shard_ids)
            ):
                raise EvidencePlanConfigError(
                    "planned shard_ids do not match stored evidence plan",
                    code="planned_shard_ids_mismatch",
                    error_class=ErrorClass.SECURITY_SIGNAL,
                )
            return existing_plan
        if existing_bundle is not None:
            raise EvidencePlanConfigError(
                "bundle finalized without a retrievable evidence plan",
                code="plan_missing_after_finalize",
            )

        metadata: Mapping[str, Any] = (
            dict(profile_item)
            if profile_item is not None
            else await self._profile_metadata(spec, self._broker)
        )
        profile_digest = _normalize_digest_str(metadata.get("digest"))
        if profile_digest is None:
            profile_digest = _normalize_digest_str(resolved_profile_digest)
        if profile_digest is None:
            raise EvidencePlanConfigError(
                "profile metadata missing a valid signed sha256 digest",
                code="profile_digest_missing",
            )
        if (
            spec.execution_profile.sha256
            and spec.execution_profile.sha256 != profile_digest
        ):
            raise EvidencePlanConfigError(
                "profile metadata digest mismatches execution_profile.sha256",
                code="profile_digest_mismatch",
                error_class=ErrorClass.SECURITY_SIGNAL,
            )

        raw_required = metadata.get("required_evidence")
        if (
            not isinstance(raw_required, list)
            or not raw_required
            or any(not isinstance(k, str) or not k or len(k) > 64 for k in raw_required)
        ):
            profile_ref = (
                f"{spec.execution_profile.profile_id}@{spec.execution_profile.version}"
            )
            raise EvidencePlanConfigError(
                f"profile {profile_ref} required_evidence must be a "
                "non-empty list of kinds in required mode",
                code="required_evidence_missing",
            )
        kinds = list(dict.fromkeys(raw_required))

        max_size = min(self.artifact_max_bytes, DEFAULT_BROKER_ARTIFACT_MAX_BYTES)
        computed_ids: list[str] = []
        shard_reqs: list[ShardRequirement] = []
        for ordinal in range(1, total + 1):
            _key, _idem, computed_id = shard_identity_parts(
                spec,
                attempt=attempt,
                ordinal=ordinal,
                total=total,
                resolved_profile_digest=profile_digest,
            )
            computed_ids.append(computed_id)
            shard_reqs.append(
                ShardRequirement(
                    shard_id=computed_id,
                    ordinal=ordinal,
                    required_artifacts=[
                        ArtifactRequirement(
                            artifact_type=kind,
                            media_types=list(REQUIRED_ARTIFACT_MEDIA_TYPES),
                            min_count=1,
                            max_size_bytes=max_size,
                            required=True,
                        )
                        for kind in kinds
                    ],
                )
            )
        if shard_ids is not None and list(shard_ids) != computed_ids:
            raise EvidencePlanConfigError(
                "caller shard_ids do not match canonical shard_identity_parts plan",
                code="planned_shard_ids_mismatch",
                error_class=ErrorClass.SECURITY_SIGNAL,
            )

        plan = RunEvidencePlan(
            instance_id=self.instance_id,
            run_id=run.run_id,
            attempt=attempt,
            run_spec=spec.canonical_wire_dict(),
            run_spec_sha256=digest,
            acceptance_profile_id=spec.acceptance_profile.profile_id,
            acceptance_profile_version=spec.acceptance_profile.version,
            shards=shard_reqs,
            environment=self._build_environment(spec, metadata),
            retention="90d",
            started_at=run.created_at,
        )
        created = await self._service.create_plan(
            plan, instance_id=self.instance_id, permissions=self.permissions
        )
        return created

    async def _ensure_failure_plan(
        self,
        run: RunRecord,
        spec: RunSpec,
        *,
        attempt: int,
        total: int,
    ) -> RunEvidencePlan:
        """Persist a strictly non-pass plan when profile resolution failed.

        Requires an unsatisfiable artifact kind so ``completeness.complete`` is
        always ``False`` and ``derive_status`` can never yield ``passed``.
        """
        runner_image = _pinned_image_ref(
            f"qaas-unresolved-runner@{spec.runner_image_digest}"
        )
        if runner_image is None:
            raise EvidencePlanConfigError(
                "RunSpec runner_image_digest cannot form a pinned failure image",
                code="environment_image_missing",
                error_class=ErrorClass.SECURITY_SIGNAL,
            )
        existing = await self._service.store.get_plan(
            self.instance_id, run.run_id, attempt
        )
        if existing is not None:
            return existing
        environment = EvidenceEnvironment(
            images=[runner_image],
            image_digest=runner_image,
            dependencies=[dep.image for dep in spec.environment.dependencies],
            runtime=RuntimeInfo(language="python", version="unknown", browser="none"),
            network_policy=spec.environment.resolved_egress_policy_ref,
            data_snapshot=spec.context_manifest,
            region=spec.environment.region,
            resource_size=spec.environment.resource_size,
            network_mode=spec.environment.network_isolation,
        )
        shard_reqs = [
            ShardRequirement(
                shard_id=shard_identity_parts(
                    spec, attempt=attempt, ordinal=ordinal, total=total
                )[2],
                ordinal=ordinal,
                required_artifacts=[
                    ArtifactRequirement(
                        artifact_type="unresolved_plan_evidence",
                        media_types=list(REQUIRED_ARTIFACT_MEDIA_TYPES),
                        min_count=1,
                        max_size_bytes=self.artifact_max_bytes,
                        required=True,
                    )
                ],
            )
            for ordinal in range(1, total + 1)
        ]
        failure_plan = RunEvidencePlan(
            instance_id=self.instance_id,
            run_id=run.run_id,
            attempt=attempt,
            run_spec=spec.canonical_wire_dict(),
            run_spec_sha256=run.input_digest,
            acceptance_profile_id=spec.acceptance_profile.profile_id,
            acceptance_profile_version=spec.acceptance_profile.version,
            shards=shard_reqs,
            environment=environment,
            retention="90d",
            started_at=run.created_at,
        )
        return await self._service.create_plan(
            failure_plan, instance_id=self.instance_id, permissions=self.permissions
        )

    def _match_broker_shard(
        self,
        broker_shards: Any,
        *,
        spec: RunSpec,
        attempt: int,
        shard_req: ShardRequirement,
        plan_total: int,
        profile_digest: str,
    ) -> dict[str, Any] | None:
        if not isinstance(broker_shards, list):
            return None
        expected_key, _idem, expected_sid = shard_identity_parts(
            spec,
            attempt=attempt,
            ordinal=shard_req.ordinal,
            total=plan_total,
            resolved_profile_digest=profile_digest,
        )
        dict_shards = [s for s in broker_shards if isinstance(s, dict)]
        for item in dict_shards:
            if (
                item.get("shard_key") == expected_key
                and item.get("ordinal") == shard_req.ordinal
            ):
                return item
        for item in dict_shards:
            skey = str(item.get("shard_key") or "")
            formula_id = (
                f"shard-{item.get('ordinal'):03d}-{skey.removeprefix('sha256:')[:12]}"
                if type(item.get("ordinal")) is int and skey
                else ""
            )
            if item.get("ordinal") == shard_req.ordinal and (
                formula_id == shard_req.shard_id
                or skey == expected_key
                or item.get("shard_id") == expected_sid
            ):
                return item
        for item in dict_shards:
            if item.get("ordinal") == shard_req.ordinal:
                return item
        return None

    @staticmethod
    def _attempt_record(shard: Mapping[str, Any], exec_attempt: int) -> dict[str, Any]:
        attempts = shard.get("attempts")
        if not isinstance(attempts, list) or not attempts:
            raise EvidenceBridgeError(
                "broker shard record has no attempts",
                code="missing_shard_attempts",
                error_class=ErrorClass.MALFORMED_RESPONSE,
                retryable=False,
            )
        dict_attempts = [a for a in attempts if isinstance(a, dict)]
        if not dict_attempts:
            raise EvidenceBridgeError(
                "broker shard attempts must be objects",
                code="malformed_shard_attempts",
                error_class=ErrorClass.MALFORMED_RESPONSE,
                retryable=False,
            )
        matching = [a for a in dict_attempts if a.get("attempt") == exec_attempt]
        return dict((matching or dict_attempts)[-1])

    async def _upload_bytes(
        self,
        *,
        data: bytes,
        spec: ArtifactUploadSpec,
        run_id: str,
        attempt: int,
    ) -> StoredArtifact:
        spec_payload = spec.model_dump(mode="json")
        identity_key = "evup:" + deterministic_id(
            self.instance_id, run_id, str(attempt), spec.shard_id, spec.artifact_id
        )
        identity = IdempotencyIdentity(
            instance_id=self.instance_id,
            run_id=run_id,
            attempt=attempt,
            shard_id=spec.shard_id,
            idempotency_key=identity_key,
            request_sha256=canonical_sha256(spec_payload),
        )
        now = datetime.now(UTC)
        deadline = Deadline(
            timeout_seconds=300,
            deadline_at=_utc_iso_z(now + timedelta(seconds=300)),
        )
        started = await self._service.start_upload(
            instance_id=self.instance_id,
            identity=identity,
            deadline=deadline,
            payload=spec_payload,
            permissions=self.permissions,
        )
        handle = started.provider_handle
        if not handle:
            raise EvidenceBridgeError(
                "evidence start_upload returned no provider handle",
                code="upload_start_missing_handle",
                error_class=ErrorClass.INFRASTRUCTURE_FAILURE,
                retryable=True,
            )
        upload_id = handle.removeprefix("upl_")
        max_chunk = self._service.uploads.policy.max_chunk_bytes
        chunk_size = max(1, min(UPLOAD_CHUNK_TARGET_BYTES, int(max_chunk)))
        offset = 0
        while offset < len(data):
            _activity_heartbeat({"phase": "evidence_upload_chunk", "offset": offset})
            chunk = data[offset : offset + chunk_size]
            progress = await self._service.write_chunk(
                instance_id=self.instance_id,
                upload_id=upload_id,
                offset=offset,
                data=chunk,
                permissions=self.permissions,
            )
            if progress.next_offset <= offset:
                raise EvidenceBridgeError(
                    "upload chunk cursor did not advance",
                    code="upload_cursor_stalled",
                    error_class=ErrorClass.INFRASTRUCTURE_FAILURE,
                    retryable=True,
                )
            offset = progress.next_offset
        return await self._service.finalize_upload(
            instance_id=self.instance_id,
            upload_id=upload_id,
            permissions=self.permissions,
        )

    async def _record_fallback_result(
        self,
        *,
        run: RunRecord,
        attempt: int,
        shard_req: ShardRequirement,
        local: Mapping[str, Any] | None,
        run_state: str,
    ) -> ShardExecutionResult:
        local_cls = str((local or {}).get("classification") or "")
        if run_state == RunState.QUARANTINED.value or local_cls == "quarantined":
            status = ShardStatus.QUARANTINED
        elif run_state == RunState.CANCELLED.value or local_cls == "cancelled":
            status = ShardStatus.CANCELLED
        elif local_cls == "failed":
            status = ShardStatus.FAILED
        elif local_cls == "infrastructure_failed":
            status = ShardStatus.INFRASTRUCTURE_FAILED
        else:
            status = ShardStatus.INCOMPLETE
        raw_exit = (local or {}).get("cleanup_stats", {})
        local_exit = raw_exit.get("exit_code") if isinstance(raw_exit, dict) else None
        exit_code = local_exit if type(local_exit) is int and local_exit != 0 else 1
        result = ShardExecutionResult(
            shard_id=shard_req.shard_id,
            attempt=attempt,
            terminal_classification=status,
            previous_attempt_id=None,
            sandbox_vm_id=None,
            exit_code=exit_code,
            runner_identity="qaas-runner",
        )
        with contextlib.suppress(EvidenceImmutableError):
            await self._service.record_shard_result(
                instance_id=self.instance_id,
                run_id=run.run_id,
                attempt=attempt,
                result=result,
                permissions=self.permissions,
            )
        return result

    async def record_shard(
        self,
        *,
        run: RunRecord,
        spec: RunSpec,
        attempt: int,
        shard_id: str,
        execution_id: str,
        ordinal: int | None = None,
        total: int | None = None,
        plan: RunEvidencePlan | None = None,
    ) -> dict[str, Any]:
        """Ingest one terminal shard from broker ground truth into evidence.

        Downloads staged bytes with size + SHA-256 verification, uploads via
        ``EvidenceService.start_upload``/``write_chunk``/``finalize_upload``
        only (never direct ``VERIFIED`` insertion), then records exactly one
        ``ShardExecutionResult`` per planned shard unless already recorded or
        the attempt bundle is already finalized.
        """
        self._check_instance(run, spec)
        broker = self._require_broker()
        resolved_plan = plan or await self._service.store.get_plan(
            self.instance_id, run.run_id, attempt
        )
        if resolved_plan is None:
            resolved_plan = await self.ensure_plan(
                run,
                spec,
                attempt=attempt,
                total=total or max(1, ordinal or 1),
            )
        shard_req = next(
            (
                r
                for r in resolved_plan.shards
                if r.shard_id == shard_id
                or (ordinal is not None and r.ordinal == ordinal)
            ),
            None,
        )
        if shard_req is None:
            raise EvidencePlanConfigError(
                f"shard {shard_id} is not declared in evidence plan",
                code="unplanned_shard",
                error_class=ErrorClass.SECURITY_SIGNAL,
            )
        ordinal = shard_req.ordinal
        shard_id = shard_req.shard_id

        existing_bundle = await self._service.store.get_bundle_for_attempt(
            self.instance_id, run.run_id, attempt
        )
        if existing_bundle is not None:
            return {
                "shard_id": shard_id,
                "already_finalized": True,
                "evidence_id": existing_bundle.evidence_id,
            }
        recorded_map = {
            r.shard_id: r
            for r in await self._service.store.list_shard_results(
                self.instance_id, run.run_id, attempt
            )
        }
        prior_result = recorded_map.get(shard_id)
        if prior_result is not None:
            prior_artifacts = await self._service.store.list_artifacts(
                self.instance_id, run_id=run.run_id, attempt=attempt
            )
            prior_quarantined = any(
                a.shard_id == shard_id and a.status == ArtifactStatus.QUARANTINED
                for a in prior_artifacts
            )
            return {
                "shard_id": shard_id,
                "already_recorded": True,
                "complete": (
                    prior_result.terminal_classification == ShardStatus.PASSED
                    and prior_result.sandbox_vm_id is not None
                    and not prior_quarantined
                ),
            }

        try:
            raw_exec = await broker.get_execution_record(
                execution_id,
                expected_run_id=run.run_id,
                expected_attempt=attempt,
            )
            rest_shards: list[dict[str, Any]] | None = None
            get_rest_shards = getattr(broker, "get_execution_shards", None)
            if callable(get_rest_shards):
                rest_shards = await get_rest_shards(
                    execution_id,
                    expected_run_id=run.run_id,
                    expected_attempt=attempt,
                )
        except BrokerProviderError as exc:
            raise EvidenceBridgeError(
                str(exc),
                code=exc.code,
                error_class=exc.error_class,
                retryable=exc.retryable,
            ) from exc
        if not isinstance(raw_exec, dict):
            raise EvidenceBridgeError(
                "broker execution record must be an object",
                code="malformed_execution",
                error_class=ErrorClass.MALFORMED_RESPONSE,
                retryable=False,
            )

        plan_total = len(resolved_plan.shards)
        profile_digest = spec.execution_profile.sha256 or str(
            raw_exec.get("profile_digest") or ""
        )
        broker_shard = self._match_broker_shard(
            raw_exec.get("shards"),
            spec=spec,
            attempt=attempt,
            shard_req=shard_req,
            plan_total=plan_total,
            profile_digest=profile_digest,
        )
        if broker_shard is None:
            raise EvidenceBridgeError(
                "broker shard matching planned shard_id/ordinal not found",
                code="broker_shard_not_found",
                error_class=ErrorClass.INFRASTRUCTURE_FAILURE,
                retryable=True,
            )
        exec_attempt_raw = raw_exec.get("attempt")
        exec_attempt = exec_attempt_raw if type(exec_attempt_raw) is int else attempt
        att = self._attempt_record(broker_shard, exec_attempt)

        att_state = str(att.get("state") or broker_shard.get("state") or "")
        outcome = str(att.get("outcome") or broker_shard.get("outcome") or att_state)
        broker_cls_raw = att.get("classification") or broker_shard.get("classification")
        broker_cls = str(broker_cls_raw) if broker_cls_raw else None
        timed_out = bool(att.get("timed_out", False))
        exit_raw = att.get("exit_code")
        exit_code_val = exit_raw if type(exit_raw) is int else None
        missing_ev = att.get("missing_evidence")
        missing_evidence = (
            [str(x) for x in missing_ev] if isinstance(missing_ev, list) else []
        )
        provenance_raw = att.get("provenance")
        provenance = dict(provenance_raw) if isinstance(provenance_raw, dict) else {}
        raw_attempt_sbx = att.get("sandbox_id")
        prov_sbx = provenance.get("sandbox_id")
        railway_sandbox_id = (
            raw_attempt_sbx if isinstance(raw_attempt_sbx, str) else None
        )
        attempt_vm = _real_vm_id(raw_attempt_sbx)
        prov_vm = _real_vm_id(prov_sbx)
        sandbox_vm_id = prov_vm or attempt_vm
        runner_uid = provenance.get("runner_uid")
        runner_identity = (
            f"uid:{runner_uid}"
            if type(runner_uid) is int or (isinstance(runner_uid, str) and runner_uid)
            else "qaas-runner"
        )

        entries = [a for a in (att.get("artifacts") or []) if isinstance(a, dict)]
        entries.sort(
            key=lambda a: (
                str(a.get("evidence_kind") or ""),
                str(a.get("name") or ""),
                str(a.get("staged_sha256") or a.get("sha256") or ""),
                str(a.get("staged_size_bytes", a.get("size_bytes"))),
            )
        )
        required_kinds = {
            req.artifact_type for req in shard_req.required_artifacts if req.required
        }
        problems: list[str] = []
        quarantined_artifact = False
        truncated_required = False
        uploaded_verified = 0

        if sandbox_vm_id is None:
            problems.append("sandbox_vm_id_missing_or_invalid")
        elif attempt_vm is not None and prov_vm is not None and attempt_vm != prov_vm:
            problems.append("sandbox_vm_id_source_mismatch")

        rest_attempt: dict[str, Any] | None = None
        if rest_shards is not None:
            rest_shard = next(
                (
                    s
                    for s in rest_shards
                    if s.get("shard_key") == broker_shard.get("shard_key")
                    and s.get("ordinal") == ordinal
                ),
                None,
            )
            if rest_shard is None:
                problems.append("rest_shard_missing")
            else:
                rest_attempt = self._attempt_record(rest_shard, exec_attempt)

        egress_values: list[int] = []
        egress_invalid = False
        for source_att in (att, rest_attempt):
            if source_att is None:
                continue
            raw_egress = source_att.get("egress_denials")
            if type(raw_egress) is not int or raw_egress < 0:
                egress_invalid = True
            else:
                egress_values.append(raw_egress)
        egress_denials = max(egress_values, default=0)
        if egress_invalid:
            problems.append("egress_denials_invalid")
        if len(set(egress_values)) > 1:
            problems.append("egress_denials_source_mismatch")
        if egress_denials > 0:
            problems.append(f"egress_denials_nonzero:{egress_denials}")
        if (
            run.state == RunState.QUARANTINED
            or broker_cls == ErrorClass.SECURITY_SIGNAL.value
            or outcome == "quarantined"
        ):
            problems.append("security_quarantine_classification")

        exec_terminal = (
            raw_exec.get("state") == "terminal" or raw_exec.get("outcome") is not None
        )
        if exec_terminal and raw_exec.get("complete") is False:
            problems.append("broker_execution_incomplete")
        if broker_shard.get("complete") is False:
            problems.append("broker_shard_incomplete")
        raw_broker_shards = raw_exec.get("shards")
        if isinstance(raw_broker_shards, list):
            broker_ordinals = [
                s.get("ordinal") for s in raw_broker_shards if isinstance(s, dict)
            ]
            broker_keys = [
                s.get("shard_key") for s in raw_broker_shards if isinstance(s, dict)
            ]
            if (
                len(raw_broker_shards) != plan_total
                or sorted(o for o in broker_ordinals if type(o) is int)
                != sorted(r.ordinal for r in resolved_plan.shards)
                or len(set(broker_keys)) != len(broker_keys)
            ):
                problems.append("broker_shard_set_mismatch")

        for index, entry in enumerate(entries):
            _activity_heartbeat(
                {"phase": "evidence_ingest_artifact", "shard_id": shard_id}
            )
            kind = str(entry.get("evidence_kind") or "")
            is_required = kind in required_kinds
            truncated = bool(entry.get("truncated", False))
            if truncated and is_required:
                truncated_required = True
                problems.append(f"required_artifact_truncated:{kind}")
                continue

            download_path = entry.get("download_path")
            if not isinstance(download_path, str) or not download_path.strip():
                if is_required:
                    problems.append(f"download_path_missing:{kind}")
                continue

            staged_digest = _normalize_digest_str(
                entry.get("staged_sha256")
                or (entry.get("sha256") if not truncated else None)
            )
            raw_size = entry.get("staged_size_bytes")
            if type(raw_size) is not int:
                raw_size = entry.get("size_bytes") if not truncated else None
            staged_size = raw_size if type(raw_size) is int else -1
            if staged_digest is None or staged_size < 0:
                problems.append(f"staged_metadata_invalid:{kind}")
                continue

            try:
                data = await broker.fetch_staged_artifact(
                    download_path,
                    expected_size_bytes=staged_size,
                    staged_sha256=staged_digest,
                    max_size_bytes=self.artifact_max_bytes,
                )
            except BrokerProviderError as exc:
                if exc.retryable:
                    raise EvidenceBridgeError(
                        str(exc),
                        code=exc.code,
                        error_class=exc.error_class,
                        retryable=True,
                    ) from exc
                problems.append(f"download_unverified:{kind}:{exc.code}")
                continue

            filename = _safe_filename(entry.get("name"), "artifact.bin")
            media_type = str(entry.get("media_type") or "text/plain")[:128]
            artifact_id = _deterministic_artifact_id(
                instance_id=self.instance_id,
                run_id=run.run_id,
                attempt=attempt,
                shard_id=shard_id,
                index=index,
                kind=kind,
                filename=filename,
                staged_digest=staged_digest,
            )
            upload_spec = ArtifactUploadSpec(
                artifact_id=artifact_id,
                shard_id=shard_id,
                artifact_type=(kind or "other")[:64],
                filename=filename,
                media_type=media_type,
                size_bytes=staged_size,
                digest=staged_digest,
                classification=DataClassification.INTERNAL,
                retention=resolved_plan.retention,
                runner_identity=runner_identity,
                sandbox_vm_id=sandbox_vm_id,
            )
            try:
                stored = await self._upload_bytes(
                    data=data,
                    spec=upload_spec,
                    run_id=run.run_id,
                    attempt=attempt,
                )
            except EvidenceError as exc:
                problems.append(f"upload_rejected:{kind}:{exc.code}")
                continue
            if stored.status != ArtifactStatus.VERIFIED:
                if stored.status == ArtifactStatus.QUARANTINED:
                    quarantined_artifact = True
                problems.append(
                    f"artifact_status_not_verified:{kind}:{stored.status.value}"
                )
            else:
                uploaded_verified += 1

        stored_artifacts = await self._service.store.list_artifacts(
            self.instance_id, run_id=run.run_id, attempt=attempt
        )
        requirements_satisfied = True
        for req_art in shard_req.required_artifacts:
            if not req_art.required:
                continue
            verified_count = sum(
                1
                for art in stored_artifacts
                if art.shard_id == shard_id
                and art.artifact_type == req_art.artifact_type
                and art.status == ArtifactStatus.VERIFIED
                and art.media_type in req_art.media_types
                and art.size_bytes <= req_art.max_size_bytes
                and bool(DIGEST_RE.match(art.digest))
            )
            if verified_count < req_art.min_count:
                requirements_satisfied = False
                problems.append(f"required_unverified:{req_art.artifact_type}")

        evidence_pass = (
            outcome == "passed"
            and att_state == "passed"
            and exit_code_val == 0
            and egress_denials == 0
            and not egress_invalid
            and sandbox_vm_id is not None
            and not timed_out
            and not missing_evidence
            and requirements_satisfied
            and not truncated_required
            and not quarantined_artifact
            and not problems
        )
        if evidence_pass:
            classification = ShardStatus.PASSED
        else:
            classification = _coerce_nonpass_classification(
                outcome,
                att_state,
                broker_cls,
                egress_denials=egress_denials,
                quarantined_artifact=quarantined_artifact,
            )
        prev_exec = raw_exec.get("previous_execution_id")
        shard_result = ShardExecutionResult(
            shard_id=shard_id,
            attempt=attempt,
            terminal_classification=classification,
            previous_attempt_id=prev_exec if isinstance(prev_exec, str) else None,
            sandbox_vm_id=sandbox_vm_id,
            exit_code=(
                0
                if evidence_pass
                else (
                    exit_code_val
                    if type(exit_code_val) is int and exit_code_val != 0
                    else 1
                )
            ),
            runner_identity=runner_identity,
        )
        with contextlib.suppress(EvidenceImmutableError):
            await self._service.record_shard_result(
                instance_id=self.instance_id,
                run_id=run.run_id,
                attempt=attempt,
                result=shard_result,
                permissions=self.permissions,
            )

        return {
            "shard_id": shard_id,
            "ordinal": ordinal,
            "railway_sandbox_id": railway_sandbox_id or sandbox_vm_id,
            "exit_code": shard_result.exit_code,
            "classification": classification.value,
            "broker_classification": broker_cls,
            "outcome": outcome,
            "artifacts": [dict(a) for a in entries],
            "uploaded_verified_count": uploaded_verified,
            "egress_denials": egress_denials,
            "provenance": provenance,
            "complete": evidence_pass,
            "missing_required": problems,
        }

    async def finalize(
        self,
        *,
        run: RunRecord,
        spec: RunSpec,
        attempt: int,
        total: int,
        local_shards: list[dict[str, Any]],
        local_all_passed: bool,
        execution_ids: Mapping[str, str] | None = None,
        fallback_execution_id: str | None = None,
        run_state: str | None = None,
    ) -> dict[str, Any]:
        """Ingest unrecorded planned shards and finalize the EvidenceBundle.

        Idempotent per attempt: reuses an existing bundle if present and never
        records shard results or finalizes artifacts after bundle commit. First
        call computes truthful ``requested_status`` via ``derive_status`` so
        ``finalize_bundle`` never receives an invalid passing request on
        incomplete evidence (``registry.py`` also asserts existing bundles
        before returning them and never partially saves on pass violations).

        ``local_all_passed`` is the caller's full run-pass gate (all planned
        shards verified AND all non-evidence orchestration gates satisfied:
        ``ARTIFACT_FINALIZE`` ledger effect complete, not cancelled/dormant,
        run in ``EVALUATING``). ``RunStatus.PASSED`` is requested only when
        ``local_all_passed`` is True, so a non-``PROPOSED`` run never leaves an
        immutable passing bundle usable by ``assert_passing`` or export/restore.
        """
        self._check_instance(run, spec)
        plan_total = max(1, total)
        plan = await self._service.store.get_plan(self.instance_id, run.run_id, attempt)
        if plan is not None:
            plan_total = len(plan.shards)
        else:
            try:
                plan = await self.ensure_plan(
                    run, spec, attempt=attempt, total=plan_total
                )
            except EvidencePlanConfigError as exc:
                if exc.error_class == ErrorClass.SECURITY_SIGNAL or local_all_passed:
                    raise
                logger.warning(
                    "evidence plan unavailable for non-pass finalize run=%s code=%s",
                    run.run_id,
                    exc.code,
                )
                plan = await self._ensure_failure_plan(
                    run, spec, attempt=attempt, total=plan_total
                )
            plan_total = len(plan.shards)

        current_run_state = run_state or run.state.value
        bundle_model: EvidenceBundle | None = None
        bundle_rec = await self._service.store.get_bundle_for_attempt(
            self.instance_id, run.run_id, attempt
        )
        if bundle_rec is not None:
            bundle_model = await self._service.get_bundle(
                instance_id=self.instance_id,
                evidence_id=bundle_rec.evidence_id,
                permissions=self.permissions,
            )
        summaries: list[dict[str, Any]] = []
        if bundle_model is None:
            recorded_map = {
                r.shard_id: r
                for r in await self._service.store.list_shard_results(
                    self.instance_id, run.run_id, attempt
                )
            }
            local_by_id = {
                str(s.get("shard_id")): s for s in local_shards if s.get("shard_id")
            }
            exec_map = dict(execution_ids or {})

            for shard_req in sorted(plan.shards, key=lambda r: r.ordinal):
                sid = shard_req.shard_id
                local = local_by_id.get(sid)
                prior = recorded_map.get(sid)
                if prior is not None:
                    summaries.append(
                        {
                            "shard_id": sid,
                            "ordinal": shard_req.ordinal,
                            "classification": prior.terminal_classification.value,
                            "exit_code": prior.exit_code,
                            "railway_sandbox_id": prior.sandbox_vm_id,
                            "complete": (
                                prior.terminal_classification == ShardStatus.PASSED
                            ),
                        }
                    )
                    continue

                exec_id = exec_map.get(sid) or fallback_execution_id
                ingested_summary: dict[str, Any] | None = None
                if exec_id:
                    for try_no in range(3):
                        try:
                            ingested_summary = await self.record_shard(
                                run=run,
                                spec=spec,
                                attempt=attempt,
                                shard_id=sid,
                                ordinal=shard_req.ordinal,
                                total=plan_total,
                                execution_id=exec_id,
                                plan=plan,
                            )
                            break
                        except EvidenceBridgeError as exc:
                            if exc.retryable and try_no < 2:
                                await asyncio.sleep(min(0.05 * (try_no + 1), 0.25))
                                continue
                            if exc.retryable:
                                raise
                            logger.warning(
                                "evidence shard ingest failed run=%s shard=%s %s",
                                run.run_id,
                                sid,
                                exc.code,
                            )
                            break
                        except (asyncio.CancelledError, TemporalCancelledError):
                            raise
                        except EvidenceError as exc:
                            if exc.retryable:
                                raise EvidenceBridgeError(
                                    f"transient evidence ingest error ({exc.code})",
                                    code=exc.code,
                                    error_class=exc.error_class,
                                    retryable=True,
                                ) from exc
                            logger.warning(
                                "evidence shard ingest error run=%s shard=%s %s",
                                run.run_id,
                                sid,
                                type(exc).__name__,
                            )
                            break
                        except ValueError as exc:
                            logger.warning(
                                "evidence shard ingest error run=%s shard=%s %s",
                                run.run_id,
                                sid,
                                type(exc).__name__,
                            )
                            break
                        except Exception as exc:
                            raise EvidenceBridgeError(
                                "unexpected evidence ingest error "
                                f"({type(exc).__name__})",
                                code="evidence_ingest_transient",
                                error_class=ErrorClass.INFRASTRUCTURE_FAILURE,
                                retryable=True,
                            ) from None

                if (
                    ingested_summary is not None
                    and not ingested_summary.get("already_recorded")
                    and not ingested_summary.get("already_finalized")
                ) or (
                    ingested_summary is not None
                    and ingested_summary.get("already_recorded")
                ):
                    summaries.append(ingested_summary)
                else:
                    fallback = await self._record_fallback_result(
                        run=run,
                        attempt=attempt,
                        shard_req=shard_req,
                        local=local,
                        run_state=current_run_state,
                    )
                    summaries.append(
                        {
                            "shard_id": sid,
                            "ordinal": shard_req.ordinal,
                            "classification": fallback.terminal_classification.value,
                            "exit_code": fallback.exit_code,
                            "railway_sandbox_id": None,
                            "complete": False,
                        }
                    )

            results_list = await self._service.store.list_shard_results(
                self.instance_id, run.run_id, attempt
            )
            results_map = {r.shard_id: r for r in results_list}
            artifacts_all = await self._service.store.list_artifacts(
                self.instance_id, run_id=run.run_id, attempt=attempt
            )
            completeness = self._evaluator.evaluate(plan, results_map, artifacts_all)
            materialized = self._evaluator.materialize_shards(
                plan, results_map, artifacts_all
            )
            has_quar = any(
                a.status == ArtifactStatus.QUARANTINED for a in artifacts_all
            )
            quarantine_requested = (
                current_run_state == RunState.QUARANTINED.value or has_quar
            )
            cancelled_requested = current_run_state == RunState.CANCELLED.value
            if quarantine_requested:
                candidate_status = RunStatus.QUARANTINED
            elif cancelled_requested:
                candidate_status = RunStatus.CANCELLED
            elif local_all_passed and completeness.complete:
                candidate_status = RunStatus.PASSED
            else:
                candidate_status = RunStatus.FAILED
            derived_status = self._evaluator.derive_status(
                requested_status=candidate_status,
                completeness=completeness,
                shards=materialized,
                has_quarantined_artifacts=has_quar,
            )
            if derived_status == RunStatus.PASSED and not local_all_passed:
                derived_status = RunStatus.FAILED

            plan_for_ts = await self._service.store.get_plan(
                self.instance_id, run.run_id, attempt
            )
            started_dt = (
                parse_utc_timestamp(plan_for_ts.started_at)
                if plan_for_ts is not None
                else parse_utc_timestamp(run.created_at)
            )
            now_dt = datetime.now(UTC)
            end_dt = now_dt if now_dt >= started_dt else started_dt
            ended_at = _utc_iso_z(end_dt)

            try:
                bundle_model = await self._service.finalize_run(
                    instance_id=self.instance_id,
                    run_id=run.run_id,
                    attempt=attempt,
                    ended_at=ended_at,
                    requested_status=derived_status,
                    permissions=self.permissions,
                )
            except CompletenessViolationError:
                existing_rec = await self._service.store.get_bundle_for_attempt(
                    self.instance_id, run.run_id, attempt
                )
                if existing_rec is not None:
                    bundle_model = await self._service.get_bundle(
                        instance_id=self.instance_id,
                        evidence_id=existing_rec.evidence_id,
                        permissions=self.permissions,
                    )
                else:
                    bundle_model = await self._service.finalize_run(
                        instance_id=self.instance_id,
                        run_id=run.run_id,
                        attempt=attempt,
                        ended_at=ended_at,
                        requested_status=RunStatus.INCOMPLETE,
                        permissions=self.permissions,
                    )

        if bundle_model is None:
            raise EvidenceBridgeError(
                "evidence bundle finalization produced no bundle",
                code="bundle_finalize_missing",
                error_class=ErrorClass.INFRASTRUCTURE_FAILURE,
                retryable=True,
            )
        model_bundle = bundle_model
        bundle_pass = (
            model_bundle.status == RunStatus.PASSED
            and model_bundle.completeness.complete
            and not model_bundle.completeness.missing_required
        )
        if bundle_pass:
            try:
                await self._service.assert_passing(model_bundle)
            except CompletenessViolationError:
                bundle_pass = False
        evidence_ok = bool(bundle_pass and local_all_passed)
        return {
            "evidence_id": model_bundle.evidence_id,
            "bundle_sha256": model_bundle.bundle_sha256,
            "bundle_status": model_bundle.status.value,
            "complete": model_bundle.completeness.complete,
            "missing_required": list(model_bundle.completeness.missing_required),
            "all_passed": evidence_ok,
            "evidence_pass_ok": evidence_ok,
            "shards": summaries,
        }


__all__ = [
    "DEFAULT_BROKER_ARTIFACT_MAX_BYTES",
    "EVIDENCE_MODES",
    "EVIDENCE_MODE_DISABLED",
    "EVIDENCE_MODE_ENV",
    "EVIDENCE_MODE_REQUIRED",
    "INTERNAL_EVIDENCE_PERMISSIONS",
    "INTERNAL_PERMISSIONS",
    "REQUIRED_ARTIFACT_MEDIA_TYPES",
    "EvidenceBridgeError",
    "EvidencePlanConfigError",
    "EvidenceRunRecorder",
    "EvidenceRuntime",
    "build_evidence_runtime",
    "build_s3_blob_store",
    "resolve_evidence_mode",
    "validate_required_s3_env",
]
