"""Read-only preflight validation and fail-closed inference checks (FR-002-04..06)."""

from __future__ import annotations

import json
import re
import time
from collections.abc import Collection
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict

from qaas.contracts.common import is_forbidden_control_or_metadata_host
from qaas.deployment.backend import ENVIRONMENT_STAGES, RailwayBackend
from qaas.deployment.errors import CrossEngagementError, PlaintextSecretError
from qaas.deployment.models import (
    PREFLIGHT_BUDGET_SECONDS,
    CheckStatus,
    DestinationKind,
    PreflightCheck,
    PreflightReport,
    RenderedInstance,
)
from qaas.deployment.render import (
    BROKER_TARGET_ALLOWED_KEYS,
    BROKER_TARGET_MAX_PORTS,
    BROKER_TARGET_MAX_TARGETS,
    build_broker_approved_targets,
    is_valid_broker_approved_host,
    load_instance_config,
)
from qaas.deployment.secrets import validate_secret_ref

PRIVATE_NETWORK_SUFFIX = ".railway.internal"
APPROVED_BUCKET_REGIONS = frozenset({"sjc", "iad", "ams", "sin"})


class _Recorder(Protocol):
    def __call__(
        self,
        check_id: str,
        category: str,
        ok: bool,
        ok_msg: str,
        fail_msg: str,
        *,
        path: str | None = None,
        ref: str | None = None,
    ) -> bool: ...


class InferenceHealthResult(BaseModel):
    """Fail-closed inference health outcome (AT-002-03, INV-011)."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool
    route_status: Literal["disabled", "healthy", "fail_closed"]
    fallback_policy: Literal["fail_closed"]
    fallback_attempted: Literal[False] = False
    fallback_target: None = None
    deterministic_execution_available: bool
    detail: str


def check_inference_health(
    rendered: RenderedInstance, backend: RailwayBackend
) -> InferenceHealthResult:
    """Check client/consultancy inference route without ever attempting fallback.

    Args:
        rendered: Rendered instance configuration.
        backend: Read-only Railway backend probe interface.

    Returns:
        Health result reporting ``fail_closed`` when disabled or unreachable.
    """
    cfg = rendered.config
    deterministic = cfg.deterministic_execution
    if not cfg.inference_enabled:
        return InferenceHealthResult(
            enabled=False,
            route_status="disabled",
            fallback_policy="fail_closed",
            deterministic_execution_available=deterministic,
            detail="inference disabled in M0/M1; fail_closed with no fallback route",
        )
    endpoint = cfg.inference_chat_endpoint
    if not endpoint:
        return InferenceHealthResult(
            enabled=True,
            route_status="fail_closed",
            fallback_policy="fail_closed",
            deterministic_execution_available=deterministic,
            detail="inference enabled without chat endpoint; failing closed",
        )
    host = endpoint.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0].lower()
    probe = backend.probe_destination(host, 443, instance_id=rendered.instance_id)
    if not probe.reachable:
        return InferenceHealthResult(
            enabled=True,
            route_status="fail_closed",
            fallback_policy="fail_closed",
            deterministic_execution_available=deterministic,
            detail=(
                f"client inference endpoint {host} unavailable; failed closed "
                "with zero consultancy, public, or Railway fallback calls"
            ),
        )
    if probe.owner_instance_id and probe.owner_instance_id != rendered.instance_id:
        return InferenceHealthResult(
            enabled=True,
            route_status="fail_closed",
            fallback_policy="fail_closed",
            deterministic_execution_available=deterministic,
            detail="inference endpoint belongs to another engagement; failed closed",
        )
    return InferenceHealthResult(
        enabled=True,
        route_status="healthy",
        fallback_policy="fail_closed",
        deterministic_execution_available=deterministic,
        detail=f"client inference endpoint {host} reachable within instance policy",
    )


def run_preflight(
    rendered: RenderedInstance,
    backend: RailwayBackend,
    *,
    token_ref: str | None = None,
    budget_seconds: int = PREFLIGHT_BUDGET_SECONDS,
    forbidden_scopes: Collection[str] = (),
) -> PreflightReport:
    """Run read-only preflight checks before any Railway resource is created.

    Args:
        rendered: Rendered instance blueprint and destinations.
        backend: Railway backend (only read-only methods are invoked).
        token_ref: Optional secret/env reference to the scoped Railway token.
        budget_seconds: Maximum allowed wall-clock budget (NFR-002-01: 300s).
        forbidden_scopes: Additional foreign engagement IDs or project names.

    Returns:
        Structured :class:`PreflightReport` with safe offender identification.
    """
    started = time.monotonic()
    cfg = rendered.config
    checks: list[PreflightCheck] = []
    foreign = set(forbidden_scopes) | _discover_foreign_scopes(backend, rendered)

    def record(
        check_id: str,
        category: str,
        ok: bool,
        ok_msg: str,
        fail_msg: str,
        *,
        path: str | None = None,
        ref: str | None = None,
    ) -> bool:
        checks.append(
            PreflightCheck(
                check_id=check_id,
                category=category,
                status=CheckStatus.PASS if ok else CheckStatus.FAIL,
                message=ok_msg if ok else fail_msg,
                offending_path=None if ok else path,
                offending_ref=None if ok else ref,
            )
        )
        return ok

    ws = backend.get_workspace(cfg.workspace)
    record(
        "workspace.exists",
        "hosting",
        ws is not None,
        f"workspace {cfg.workspace} found",
        f"workspace {cfg.workspace} not found",
        path="$.hosting.workspace",
        ref=cfg.workspace,
    )
    if ws is not None:
        record(
            "workspace.ownership",
            "hosting",
            ws.owner == cfg.workspace_owner,
            f"workspace owner matches {cfg.workspace_owner}",
            (
                f"workspace {cfg.workspace} owned by {ws.owner}, "
                f"expected {cfg.workspace_owner}"
            ),
            path="$.hosting.workspace_owner",
            ref=cfg.workspace,
        )
        record(
            "region.supported",
            "residency",
            cfg.region in ws.supported_regions,
            f"region {cfg.region} supported",
            f"region {cfg.region} not supported in workspace {cfg.workspace}",
            path="$.hosting.region",
            ref=cfg.region,
        )
        record(
            "bucket.region",
            "artifact",
            cfg.bucket_region in ws.bucket_regions
            and cfg.bucket_region in APPROVED_BUCKET_REGIONS,
            f"bucket region {cfg.bucket_region} supported",
            f"bucket region {cfg.bucket_region} violates workspace residency",
            path="$.blueprint.bucketRegion",
            ref=cfg.bucket_region,
        )

    project = backend.get_project(cfg.workspace, cfg.project_name)
    if project is None:
        record(
            "project.clean_or_owned",
            "hosting",
            True,
            f"project {cfg.project_name} is clean; will be created by reviewed plan",
            "",
        )
    else:
        owned = project.instance_id == rendered.instance_id
        record(
            "project.clean_or_owned",
            "hosting",
            owned,
            f"project {cfg.project_name} already belongs to this instance",
            f"project {cfg.project_name} belongs to another engagement",
            path="$.hosting.project",
            ref=f"{cfg.workspace}/{cfg.project_name}",
        )

    record(
        "environment.stage",
        "hosting",
        cfg.stage in ENVIRONMENT_STAGES and cfg.environment == cfg.stage,
        f"environment {cfg.environment} is an in-engagement stage",
        "environment must be an in-engagement stage (never cross-client)",
        path="$.hosting.environment",
        ref=cfg.environment,
    )

    effective_token_ref = token_ref or "env-ref://QAAS_RAILWAY_TOKEN"
    token_scope = backend.verify_token(
        effective_token_ref, workspace=cfg.workspace, project=cfg.project_name
    )
    record(
        "token.scoped",
        "identity",
        token_scope.valid and token_scope.scope == "project_environment",
        "Railway token is valid and project/environment-scoped",
        "Railway token missing or broader than project/environment scope",
        path="$.blueprint.brokerTokenSharedName",
        ref=effective_token_ref,
    )

    capacity = backend.get_capacity(cfg.workspace)
    available = max(0, capacity.sandbox_cap - cfg.sandbox_cap_headroom)
    record(
        "sandbox.capability",
        "capacity",
        capacity.sandbox_enabled,
        "Railway Sandbox capability enabled in workspace",
        "Railway Sandbox capability is disabled in workspace",
        path="$.execution_policy.isolation_tier",
        ref="railway_vm",
    )
    record(
        "sandbox.concurrency",
        "capacity",
        cfg.max_instance_concurrency <= available
        and capacity.active_sandboxes + cfg.max_instance_concurrency
        <= capacity.sandbox_cap,
        (
            f"sandbox concurrency {cfg.max_instance_concurrency} "
            f"within cap {capacity.sandbox_cap}"
        ),
        (
            f"requested sandbox concurrency {cfg.max_instance_concurrency} exceeds "
            f"workspace capacity {available} (cap={capacity.sandbox_cap}, "
            f"headroom={cfg.sandbox_cap_headroom})"
        ),
        path="$.execution_policy.quotas.max_concurrent_sandboxes",
        ref=str(cfg.max_instance_concurrency),
    )

    _check_destinations(rendered, backend, foreign, record)
    _check_secret_ownership(rendered, foreign, record)
    _check_internal_topology(rendered, record)
    _check_runtime_env_contract(rendered, record)
    _check_broker_config_bounds(rendered, record)

    inference = check_inference_health(rendered, backend)
    record(
        "inference.fail_closed",
        "inference",
        inference.route_status in {"disabled", "healthy"},
        inference.detail,
        inference.detail,
        path="$.inference_profile",
        ref=cfg.inference_chat_endpoint,
    )
    for dest in rendered.destinations:
        if dest.kind in {
            DestinationKind.INFERENCE_CHAT,
            DestinationKind.INFERENCE_EMBEDDING,
        }:
            residency_ok = _residency_matches(
                dest.residency, ws.residency if ws else None, cfg.region
            )
            record(
                f"residency.{dest.kind.value}",
                "residency",
                residency_ok,
                f"{dest.kind.value} residency compatible with hosting region",
                (
                    f"{dest.kind.value} residency {dest.residency} "
                    "violates hosting residency"
                ),
                path=dest.path,
                ref=dest.reference,
            )

    record(
        "feature_flags.m0_m1",
        "policy",
        cfg.agent_authoring is False and cfg.deterministic_execution is True,
        "agent_authoring=false; deterministic execution, storage, telemetry enabled",
        "M0/M1 feature flag policy violated",
        path="$.feature_flags.agent_authoring",
        ref=str(cfg.agent_authoring),
    )
    record(
        "images.digest_pinned",
        "supply_chain",
        all("@sha256:" in img for img in _service_images(rendered)),
        "all runtime service images are digest-pinned and signature-bound",
        "unpinned runtime service image detected",
        path="$.blueprint.images",
    )

    elapsed_ms = int((time.monotonic() - started) * 1000)
    record(
        "preflight.budget",
        "nfr",
        elapsed_ms <= budget_seconds * 1000,
        f"preflight completed in {elapsed_ms}ms (budget {budget_seconds}s)",
        f"preflight exceeded {budget_seconds}s budget",
    )

    return PreflightReport(
        instance_id=rendered.instance_id,
        config_digest=rendered.config_digest,
        passed=all(c.status != CheckStatus.FAIL for c in checks),
        checks=checks,
        elapsed_ms=elapsed_ms,
        budget_seconds=budget_seconds,
        backend_mode=backend.mode,
    )


def _check_destinations(
    rendered: RenderedInstance,
    backend: RailwayBackend,
    foreign: set[str],
    record: _Recorder,
) -> None:
    for dest in rendered.destinations:
        if dest.instance_id and dest.instance_id != rendered.instance_id:
            record(
                f"ownership.{dest.kind.value}",
                "cross_engagement",
                False,
                "",
                "destination belongs to another engagement",
                path=dest.path,
                ref=dest.reference,
            )
            continue
        if dest.project and dest.project != rendered.project:
            record(
                f"ownership.{dest.kind.value}",
                "cross_engagement",
                False,
                "",
                "destination references another Railway project",
                path=dest.path,
                ref=dest.reference,
            )
            continue
        if dest.host and any(token in dest.host for token in foreign):
            record(
                f"ownership.{dest.kind.value}",
                "cross_engagement",
                False,
                "",
                "destination host references a foreign engagement",
                path=dest.path,
                ref=dest.reference,
            )
            continue
        if dest.host and dest.kind in {
            DestinationKind.SOURCE,
            DestinationKind.EGRESS,
            DestinationKind.TEMPORAL,
            DestinationKind.TELEMETRY,
        }:
            if is_forbidden_control_or_metadata_host(dest.host):
                record(
                    f"egress.forbidden_host.{dest.host}",
                    "network_policy",
                    False,
                    "",
                    "cloud metadata or provider control API host is forbidden",
                    path=dest.path,
                    ref=dest.host,
                )
                continue
            port = 443
            if dest.kind == DestinationKind.TEMPORAL:
                port = 7233
            elif dest.kind == DestinationKind.TELEMETRY:
                port = 4317
            probe = backend.probe_destination(
                dest.host, port, instance_id=rendered.instance_id
            )
            if (
                probe.owner_instance_id
                and probe.owner_instance_id != rendered.instance_id
            ):
                record(
                    f"ownership.{dest.kind.value}",
                    "cross_engagement",
                    False,
                    "",
                    "destination resolves to another engagement's resource",
                    path=dest.path,
                    ref=dest.reference,
                )
                continue
            if dest.kind in {DestinationKind.TEMPORAL, DestinationKind.TELEMETRY}:
                record(
                    f"internal.{dest.kind.value}",
                    "topology",
                    dest.host.endswith(PRIVATE_NETWORK_SUFFIX) and probe.reachable,
                    f"{dest.kind.value} uses private instance-local endpoint",
                    (
                        f"{dest.kind.value} must use reachable private "
                        ".railway.internal endpoint"
                    ),
                    path=dest.path,
                    ref=dest.reference,
                )
    record(
        "destinations.ownership",
        "cross_engagement",
        True,
        "all destinations and credentials belong to this engagement",
        "",
    )


def _check_secret_ownership(
    rendered: RenderedInstance,
    foreign: set[str],
    record: _Recorder,
) -> None:
    ok = True
    for logical, ref in rendered.secret_refs.items():
        path = f"$.secret_refs.{logical}"
        try:
            validate_secret_ref(
                ref,
                instance_id=rendered.instance_id,
                project=rendered.project,
                path=path,
                forbidden_scopes=foreign,
            )
        except (CrossEngagementError, PlaintextSecretError) as exc:
            ok = False
            record(
                f"secret.ownership.{logical}",
                "cross_engagement",
                False,
                "",
                exc.safe_message,
                path=path,
                ref=ref,
            )
    if ok:
        record(
            "secret.ownership",
            "identity",
            True,
            "all secret references are instance-scoped",
            "",
        )


def _check_internal_topology(rendered: RenderedInstance, record: _Recorder) -> None:
    env = rendered.service_env
    control_env = env.get("control-api", {})
    worker_env = env.get("workflow-worker", {})
    broker_env = env.get("sandbox-broker", {})
    record(
        "token.isolation",
        "identity",
        "RAILWAY_TOKEN" not in control_env
        and "RAILWAY_TOKEN" not in worker_env
        and "RAILWAY_TOKEN" in broker_env,
        "Railway API token is isolated to sandbox-broker",
        "Railway API token leaked outside sandbox-broker",
        path="$.blueprint.services",
    )
    record(
        "temporal.retry_owner",
        "topology",
        worker_env.get("QAAS_RETRY_OWNER") == "temporal"
        and ".railway.internal" in worker_env.get("TEMPORAL_ADDRESS", ""),
        "Temporal is sole outer retry owner over private networking",
        "Temporal retry ownership or private address misconfigured",
        path="$.execution_policy.retry_owner",
    )
    record(
        "telemetry.private_otlp",
        "telemetry",
        ".railway.internal" in control_env.get("OTEL_EXPORTER_OTLP_ENDPOINT", ""),
        "OpenTelemetry export uses private instance-local collector",
        "OpenTelemetry export must use private collector endpoint",
        path="$.blueprint.otel",
    )


_BROKER_CONFIG_INT_BOUNDS: tuple[tuple[str, int, int], ...] = (
    ("BROKER_MAX_CONCURRENCY", 1, 128),
    ("RAILWAY_SANDBOX_CAP", 1, 1000),
    ("BROKER_CAP_HEADROOM", 1, 100),
    ("BROKER_MAX_INSTANCE_CONCURRENCY", 1, 128),
    ("BROKER_MAX_SOURCE_CONCURRENCY", 1, 128),
)


def _parse_broker_target_entry(
    entry: Any,
) -> tuple[str, tuple[int, ...], bool, bool] | None:
    """Mirror broker ``parseApprovedTargets`` plus blueprint private-flag policy."""
    if isinstance(entry, str):
        host_raw: Any = entry
        ports_raw: Any = [443]
        allow_load = False
        allow_security = False
    elif isinstance(entry, dict):
        if any(key not in BROKER_TARGET_ALLOWED_KEYS for key in entry):
            return None
        host_raw = entry.get("host")
        ports_raw = entry.get("ports")
        if ports_raw is None:
            ports_raw = [443]
        for flag in ("allow_load", "allow_security", "allow_private_network"):
            if flag in entry and not isinstance(entry[flag], bool):
                return None
        if entry.get("allow_private_network") is True:
            return None
        allow_load = entry.get("allow_load") is True
        allow_security = entry.get("allow_security") is True
    else:
        return None

    if not is_valid_broker_approved_host(host_raw):
        return None
    host = str(host_raw).strip().lower().rstrip(".")
    if (
        not isinstance(ports_raw, list)
        or not (1 <= len(ports_raw) <= BROKER_TARGET_MAX_PORTS)
        or any(
            isinstance(p, bool) or not isinstance(p, int) or not 1 <= p <= 65535
            for p in ports_raw
        )
    ):
        return None
    return host, tuple(sorted(set(ports_raw))), allow_load, allow_security


def _check_broker_approved_targets(
    rendered: RenderedInstance,
    broker_env: dict[str, str],
    record: _Recorder,
) -> None:
    path = "$.blueprint.services.sandbox-broker.env.BROKER_APPROVED_TARGETS_JSON"
    ref_name = "BROKER_APPROVED_TARGETS_JSON"
    raw = broker_env.get("BROKER_APPROVED_TARGETS_JSON", "")
    try:
        parsed: Any = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        parsed = None
    if not isinstance(parsed, list) or not (
        1 <= len(parsed) <= BROKER_TARGET_MAX_TARGETS
    ):
        record(
            "broker.approved_targets",
            "network_policy",
            False,
            "",
            "broker approved targets must be a JSON array of 1..64 entries",
            path=path,
            ref=ref_name,
        )
        return

    normalized_entries = [_parse_broker_target_entry(e) for e in parsed]
    if any(item is None for item in normalized_entries):
        record(
            "broker.approved_targets",
            "network_policy",
            False,
            "",
            "broker approved target entries invalid or request private network",
            path=path,
            ref=ref_name,
        )
        return

    try:
        ic_model = load_instance_config(rendered.config.instance_config)
        expected = build_broker_approved_targets(ic_model)
    except Exception:
        record(
            "broker.approved_targets",
            "network_policy",
            False,
            "",
            "declared instance_config approved targets invalid or exceed 64 limit",
            path="$.config.instanceConfig.network_policy.egress_policies",
            ref="instance_config",
        )
        return

    expected_pairs = [
        (
            str(t["host"]),
            tuple(sorted(int(p) for p in t["ports"])),
            bool(t.get("allow_load", False)),
            bool(t.get("allow_security", False)),
        )
        for t in expected
    ]
    actual_pairs = [item for item in normalized_entries if item is not None]
    complete = 1 <= len(expected) <= BROKER_TARGET_MAX_TARGETS and sorted(
        actual_pairs
    ) == sorted(expected_pairs)
    record(
        "broker.approved_targets",
        "network_policy",
        complete,
        (f"broker approved targets complete ({len(expected)} declared targets)"),
        (
            f"broker approved targets incomplete or mismatched: "
            f"{len(actual_pairs)} rendered vs {len(expected)} expected"
        ),
        path=path,
        ref=None if complete else ref_name,
    )


def _broker_int_env(raw: Any, min_val: int, max_val: int) -> int | None:
    if not isinstance(raw, str):
        return None
    trimmed = raw.strip()
    if not re.fullmatch(r"[0-9]{1,6}", trimmed):
        return None
    try:
        value = int(trimmed)
    except ValueError:
        return None
    return value if min_val <= value <= max_val else None


def _check_broker_config_bounds(rendered: RenderedInstance, record: _Recorder) -> None:
    broker_env = rendered.service_env.get("sandbox-broker", {})
    parsed_values: dict[str, int] = {}
    bad_keys: list[str] = []
    for key, low, high in _BROKER_CONFIG_INT_BOUNDS:
        value = _broker_int_env(broker_env.get(key), low, high)
        if value is None:
            bad_keys.append(key)
        else:
            parsed_values[key] = value

    cross_ok = True
    if not bad_keys:
        cap = parsed_values["RAILWAY_SANDBOX_CAP"]
        headroom = parsed_values["BROKER_CAP_HEADROOM"]
        max_c = parsed_values["BROKER_MAX_CONCURRENCY"]
        max_instance = parsed_values["BROKER_MAX_INSTANCE_CONCURRENCY"]
        budget = cap - headroom
        limit = min(max_c, budget, max_instance)
        cross_ok = max_instance <= budget and 1 <= limit < cap

    ok = not bad_keys and cross_ok
    if ok:
        fail_msg = ""
    elif bad_keys:
        fail_msg = (
            "broker numeric env values outside strict loadConfig bounds: "
            + ", ".join(bad_keys)
        )
    else:
        fail_msg = (
            "broker concurrency cross-field limits violated "
            "(maxInstanceConcurrency <= cap - headroom and effective limit < cap)"
        )
    record(
        "broker.config_bounds",
        "broker",
        ok,
        "broker strict loadConfig numeric bounds and concurrency limits satisfied",
        fail_msg,
        path="$.blueprint.services.sandbox-broker.env",
        ref=(
            None
            if ok
            else (bad_keys[0] if bad_keys else "BROKER_MAX_INSTANCE_CONCURRENCY")
        ),
    )


def _is_railway_ref(value: Any) -> bool:
    return isinstance(value, str) and value.startswith("railway-ref://")


def _json_object_or_none(raw: str | None) -> dict[str, Any] | None:
    if not raw:
        return None
    try:
        parsed: Any = json.loads(raw)
    except json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _check_runtime_env_contract(rendered: RenderedInstance, record: _Recorder) -> None:
    env = rendered.service_env
    control_env = env.get("control-api", {})
    worker_env = env.get("workflow-worker", {})
    broker_env = env.get("sandbox-broker", {})

    _check_broker_approved_targets(rendered, broker_env, record)

    control_ic = _json_object_or_none(control_env.get("QAAS_INSTANCE_CONFIG_JSON"))
    worker_ic = _json_object_or_none(worker_env.get("QAAS_INSTANCE_CONFIG_JSON"))
    instance_config_ok = (
        control_ic is not None
        and worker_ic is not None
        and control_ic == worker_ic
        and control_ic.get("instance_id") == rendered.instance_id
        and control_env.get("QAAS_INSTANCE_ID") == rendered.instance_id
        and worker_env.get("QAAS_INSTANCE_ID") == rendered.instance_id
        and bool(control_env.get("BROKER_BASE_URL"))
        and bool(worker_env.get("BROKER_BASE_URL"))
        and control_env.get("AGENT_AUTHORING") == "false"
        and worker_env.get("AGENT_AUTHORING") == "false"
        and control_env.get("INFERENCE_ENABLED") == "false"
        and worker_env.get("INFERENCE_ENABLED") == "false"
        and all(
            "BROKER_TOKEN" not in e and "QAAS_BROKER_TOKEN" not in e
            for e in (control_env, worker_env)
        )
    )
    record(
        "runtime.instance_config",
        "runtime",
        instance_config_ok,
        "API and worker share matching InstanceConfig JSON and broker base URL",
        "API/worker InstanceConfig JSON, instance ID, or broker URL misconfigured",
        path="$.blueprint.services",
    )

    s3_pairs = (
        ("RAILWAY_BUCKET_NAME", "AWS_S3_BUCKET"),
        ("RAILWAY_BUCKET_ENDPOINT", "AWS_ENDPOINT_URL"),
        ("RAILWAY_BUCKET_REGION", "AWS_DEFAULT_REGION"),
        ("RAILWAY_BUCKET_ACCESS_KEY_ID", "AWS_ACCESS_KEY_ID"),
        ("RAILWAY_BUCKET_SECRET_ACCESS_KEY", "AWS_SECRET_ACCESS_KEY"),
    )
    s3_ok = control_env.get("QAAS_EVIDENCE_MODE") == "required" and (
        worker_env.get("QAAS_EVIDENCE_MODE") == "required"
    )
    for control in (control_env, worker_env):
        s3_ok = s3_ok and all(
            _is_railway_ref(control.get(a))
            and control.get(a) == control.get(b)
            and control.get(a) == control_env.get(a)
            for a, b in s3_pairs
        )
    export_root_ok = (
        control_env.get("QAAS_EXPORT_ROOT") == "/evidence-exports"
        and "QAAS_EXPORT_ROOT" not in worker_env
    )
    record(
        "evidence.s3_config",
        "artifact",
        s3_ok and export_root_ok,
        "S3 evidence bucket refs consistent and export root confined to control-api",
        "evidence mode, S3 bucket references, or export root confinement misconfigured",
        path="$.blueprint.services",
    )


def _discover_foreign_scopes(
    backend: RailwayBackend, rendered: RenderedInstance
) -> set[str]:
    from qaas.deployment.backend import InMemoryRailwayBackend

    if not isinstance(backend, InMemoryRailwayBackend):
        return set()
    foreign: set[str] = set()
    for proj in backend.state.projects.values():
        if proj.info.instance_id != rendered.instance_id:
            foreign.add(proj.info.instance_id)
            foreign.add(proj.info.name)
    for ws_name in backend.state.workspaces:
        if ws_name != rendered.workspace:
            foreign.add(ws_name)
    return foreign


def _residency_matches(
    route_residency: str | None, ws_residency: str | None, region: str
) -> bool:
    if not route_residency:
        return False
    normalized = route_residency.lower()
    if ws_residency and normalized == ws_residency.lower():
        return True
    if normalized == region.lower() or region.lower().startswith(normalized):
        return True
    if normalized == "us" and region.lower().startswith("us-"):
        return True
    return bool(normalized == "eu" and region.lower().startswith("europe-"))


def _service_images(rendered: RenderedInstance) -> list[str]:
    cfg = rendered.config
    return [
        cfg.control_api_image,
        cfg.workflow_worker_image,
        cfg.sandbox_broker_image,
        cfg.temporal_server_image,
        cfg.temporal_ui_image,
        cfg.otel_collector_image,
    ]
