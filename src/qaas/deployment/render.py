"""Deterministic rendering of InstanceConfig + OFS + Railway TypeScript IaC."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from collections.abc import Mapping
from ipaddress import ip_address
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from qaas.contracts import (
    InstanceConfig,
    canonical_sha256,
    sha256_digest,
    validate_contract,
    validate_ofs_factory_references,
)
from qaas.contracts.common import is_forbidden_control_or_metadata_host
from qaas.deployment.errors import (
    BlueprintEvaluationError,
    ConfigValidationError,
    CrossEngagementError,
)
from qaas.deployment.images import (
    DEFAULT_IMAGE_SIGNATURES,
    DEFAULT_PLATFORM_IMAGES,
    verify_image_pin,
)
from qaas.deployment.models import (
    BLUEPRINT_VERSION,
    MANAGED_BY,
    BlueprintConfig,
    DestinationKind,
    OwnedResourceSpec,
    RenderedDestination,
    RenderedInstance,
    ResourceKind,
)
from qaas.deployment.secrets import (
    assert_no_plaintext_secrets,
    collect_config_secret_refs,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_BLUEPRINT_PATH = REPO_ROOT / ".railway" / "railway.ts"
DEFAULT_EVALUATOR_PATH = REPO_ROOT / ".railway" / "testing" / "evaluate.mjs"

UUID_LITERAL_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
GENERATED_DOMAIN_RE = re.compile(r"\b[a-z0-9-]+\.up\.railway\.app\b", re.IGNORECASE)
PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
BLUEPRINT_VERSION_RE = re.compile(r'BLUEPRINT_VERSION\s*=\s*"([^"]+)"')
BROKER_TARGET_HOST_RE = re.compile(r"^[a-z0-9][a-z0-9.-]*$")
BROKER_TARGET_MAX_TARGETS = 64
BROKER_TARGET_MAX_PORTS = 16
BROKER_TARGET_ALLOWED_KEYS = frozenset(
    {"host", "ports", "allow_load", "allow_security", "allow_private_network"}
)
BROKER_TARGET_FORBIDDEN_HOSTS = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "100.100.100.200",
        "168.63.129.16",
        "fd00:ec2::254",
        "metadata.google.internal",
        "metadata.google",
        "instance-data",
        "instance-data.ec2.internal",
        "metadata",
        "api.railway.app",
        "backboard.railway.app",
        "backboard.railway.com",
        "railway.app",
        "railway.com",
        "ssh.railway.app",
        "ssh.railway.com",
        "kubernetes.default",
        "kubernetes.default.svc",
        "kubernetes.default.svc.cluster.local",
        "host.docker.internal",
        "gateway.docker.internal",
        "localhost",
        "railway.internal",
    }
)
BROKER_TARGET_FORBIDDEN_SUFFIXES = (
    ".railway.app",
    ".railway.com",
    ".rlwy.net",
    ".railway-registry.com",
    ".railway.internal",
    ".localhost",
    ".local",
)


class RenderOptions(BaseModel):
    """Optional deployment overrides that do not alter the InstanceConfig contract."""

    model_config = ConfigDict(extra="forbid")

    blueprint_path: Path = DEFAULT_BLUEPRINT_PATH
    ofs_template_dir: Path | None = None
    image_overrides: dict[str, str] = Field(default_factory=dict)
    image_signatures: dict[str, str] = Field(default_factory=dict)
    enable_public_control_domain: bool = False
    public_control_domain: str | None = None
    public_control_approved: bool = False
    postgres_volume_size_mb: int = Field(default=10240, ge=1024)
    broker_volume_size_mb: int = Field(default=1024, ge=256)
    export_volume_size_mb: int = Field(default=1024, ge=256, le=1048576)
    sandbox_cap: int = Field(default=50, ge=1, le=1000)
    sandbox_cap_headroom: int = Field(default=2, ge=1, le=100)
    max_source_concurrency: int = Field(default=4, ge=1, le=128)
    replicas: int = Field(default=1, ge=1, le=8)
    bucket_region: str | None = None
    source_build_mode: Literal["image", "github"] | None = None
    source_build_commit_sha: str | None = None


def load_instance_config(raw: InstanceConfig | Mapping[str, Any]) -> InstanceConfig:
    """Validate a raw mapping or model through both JSON Schema and Pydantic.

    Args:
        raw: Candidate InstanceConfig payload or model.

    Returns:
        Validated :class:`InstanceConfig`.

    Raises:
        CrossEngagementError: If any field references another engagement/project.
        ConfigValidationError: If schema or cross-field validation fails.
    """
    if isinstance(raw, InstanceConfig):
        assert_no_plaintext_secrets(
            raw.model_dump(mode="json"), context="InstanceConfig"
        )
        return raw
    assert_no_plaintext_secrets(raw, context="InstanceConfig")
    result = validate_contract("InstanceConfig", dict(raw))
    if not result.valid:
        messages = [f"{e.path}: {e.message}" for e in result.errors]
        combined = "; ".join(messages)
        if any("cross-engagement" in m or "cross-project" in m for m in messages):
            raise CrossEngagementError(combined)
        raise ConfigValidationError(f"InstanceConfig validation failed: {combined}")
    try:
        return InstanceConfig.model_validate(result.data)
    except ValidationError as exc:
        raise ConfigValidationError(
            f"InstanceConfig rejected: {exc.error_count()} errors"
        ) from exc


def validate_blueprint_source(source: str, *, path: Path) -> str:
    """Statically verify the TypeScript blueprint version, pins, and secret hygiene.

    Args:
        source: Raw ``railway.ts`` source text.
        path: Blueprint file path for diagnostics.

    Returns:
        ``sha256:<hex>`` digest of the blueprint source.

    Raises:
        BlueprintEvaluationError: If UUIDs, generated domains, plaintext keys, or
            unpinned default images are found, or the version mismatches.
    """
    if UUID_LITERAL_RE.search(source):
        msg = f"{path}: hardcoded Railway UUIDs are forbidden in blueprint source"
        raise BlueprintEvaluationError(msg)
    if GENERATED_DOMAIN_RE.search(source):
        msg = f"{path}: generated *.up.railway.app domains must not be hardcoded"
        raise BlueprintEvaluationError(msg)
    if PRIVATE_KEY_RE.search(source):
        msg = f"{path}: private key material is forbidden in blueprint source"
        raise BlueprintEvaluationError(msg)
    match = BLUEPRINT_VERSION_RE.search(source)
    if not match or match.group(1) != BLUEPRINT_VERSION:
        msg = f"{path}: expected BLUEPRINT_VERSION={BLUEPRINT_VERSION!r}"
        raise BlueprintEvaluationError(msg)
    for key, image in DEFAULT_PLATFORM_IMAGES.items():
        if image not in source:
            msg = f"{path}: default image for {key} is not digest-pinned to release"
            raise BlueprintEvaluationError(msg)
    return sha256_digest(source)


def is_valid_broker_approved_host(host: Any) -> bool:
    """Return True for non-private DNS hosts accepted by broker target parsing.

    Broker strict mode rejects IP literals, localhost, cloud metadata hosts,
    provider control hosts (including ``.railway.app``/``.railway.com``/``.rlwy.net``
    suffixes), and empty/malformed names. Blueprint IaC additionally excludes
    ``.railway.internal`` and other private local suffixes from the sandbox target
    allowlist.
    """
    if not isinstance(host, str):
        return False
    normalized = host.strip().lower().rstrip(".")
    if not BROKER_TARGET_HOST_RE.fullmatch(normalized):
        return False
    try:
        ip_address(normalized)
    except ValueError:
        pass
    else:
        return False
    if normalized in BROKER_TARGET_FORBIDDEN_HOSTS:
        return False
    if is_forbidden_control_or_metadata_host(normalized):
        return False
    return not any(
        normalized.endswith(suffix) for suffix in BROKER_TARGET_FORBIDDEN_SUFFIXES
    )


def build_broker_approved_targets(
    config: InstanceConfig,
) -> list[dict[str, Any]]:
    """Build deterministic ``{host, ports}`` entries from egress policies.

    Only non-private public DNS hostnames owned by (or unscoped for) this instance
    are included; private/loopback/link-local IPs, Railway internal hosts, metadata,
    and provider control hosts are filtered out. Ports are unioned per host,
    deduplicated, and sorted; results are sorted by host. Exactly 1..64 distinct
    valid hosts are emitted in full; more than 64 raises ``ConfigValidationError``
    (never truncates or drops declared hosts).
    """
    ports_by_host: dict[str, set[int]] = {}
    for policy in config.network_policy.egress_policies:
        for dest in policy.destinations:
            if dest.instance_id and dest.instance_id != config.instance_id:
                continue
            if dest.project and dest.project != config.hosting.project:
                continue
            host = dest.host.strip().lower().rstrip(".")
            if not is_valid_broker_approved_host(host):
                continue
            bucket = ports_by_host.setdefault(host, set())
            for port in dest.ports:
                if isinstance(port, bool) or not 1 <= port <= 65535:
                    raise ConfigValidationError(
                        "egress destination port outside 1..65535"
                    )
                bucket.add(port)
    if len(ports_by_host) > BROKER_TARGET_MAX_TARGETS:
        raise ConfigValidationError(
            f"distinct approved DNS targets ({len(ports_by_host)}) exceed broker "
            f"BROKER_APPROVED_TARGETS_JSON hard limit of {BROKER_TARGET_MAX_TARGETS}; "
            "narrow network_policy.egress_policies destinations explicitly"
        )
    targets: list[dict[str, Any]] = []
    for host in sorted(ports_by_host):
        ports = sorted(ports_by_host[host])
        if not 1 <= len(ports) <= BROKER_TARGET_MAX_PORTS:
            raise ConfigValidationError(
                f"broker approved target {host} must have 1..16 ports"
            )
        targets.append({"host": host, "ports": ports})
    return targets


def render_broker_approved_targets_json(config: InstanceConfig) -> str:
    """Serialize non-empty broker approved targets JSON, failing closed if empty."""
    targets = build_broker_approved_targets(config)
    if not targets:
        raise ConfigValidationError(
            "network_policy.egress_policies produced zero non-private DNS approved "
            "targets for strict broker BROKER_APPROVED_TARGETS_JSON"
        )
    return json.dumps(targets, sort_keys=True, separators=(",", ":"))


def default_bucket_region(region: str) -> str:
    """Map a Railway compute region to its default S3-compatible bucket region."""
    normalized = region.lower()
    if normalized.startswith("europe"):
        return "ams"
    if normalized.startswith(("asia", "sin")):
        return "sin"
    return "iad"


def render_instance(
    raw_config: InstanceConfig | Mapping[str, Any],
    options: RenderOptions | None = None,
) -> RenderedInstance:
    """Render a validated InstanceConfig into a deterministic Railway deployment spec.

    Args:
        raw_config: InstanceConfig model or raw JSON mapping.
        options: Optional blueprint/OFS/image/region overrides.

    Returns:
        Rendered instance with evaluated resource graph, manifest, destinations,
        redacted service environments, and canonical configuration digest.
    """
    opts = options or RenderOptions()
    config = load_instance_config(raw_config)
    hosting = config.hosting
    if hosting.provider != "railway":
        msg = f"PRD-002 Railway blueprint cannot render provider {hosting.provider!r}"
        raise ConfigValidationError(msg)
    if not (
        hosting.workspace
        and hosting.project
        and hosting.environment
        and hosting.stage
        and hosting.workspace_owner
    ):
        msg = (
            "Railway hosting requires workspace, project, environment, "
            "stage, workspace_owner"
        )
        raise ConfigValidationError(msg)

    blueprint_path = opts.blueprint_path.resolve()
    source = blueprint_path.read_text(encoding="utf-8")
    blueprint_digest = validate_blueprint_source(source, path=blueprint_path)

    for profile in config.runner_profiles:
        verify_image_pin(profile.image, profile.signature_ref)

    if opts.ofs_template_dir is not None:
        _validate_ofs_template(opts.ofs_template_dir, config)

    images = {**DEFAULT_PLATFORM_IMAGES, **opts.image_overrides}
    signatures = {**DEFAULT_IMAGE_SIGNATURES, **opts.image_signatures}
    for key, image in images.items():
        verify_image_pin(image, signatures.get(key))

    source_build_mode = opts.source_build_mode or "image"
    source_build_commit_sha = opts.source_build_commit_sha
    if source_build_mode == "github":
        if not source_build_commit_sha:
            msg = "source_build_mode=github requires source_build_commit_sha"
            raise ConfigValidationError(msg)
        if not re.fullmatch(r"[0-9a-f]{40}", source_build_commit_sha.lower()):
            msg = (
                "source_build_commit_sha must be a 40-character lowercase hex "
                "commit SHA"
            )
            raise ConfigValidationError(msg)

    secret_refs = collect_config_secret_refs(config)
    bucket_region = opts.bucket_region or default_bucket_region(hosting.region)
    instance_config_json = config.model_dump(
        mode="json", by_alias=True, exclude_unset=True
    )
    load_instance_config(instance_config_json)

    blueprint_config = BlueprintConfig(
        instance_id=config.instance_id,
        workspace=hosting.workspace,
        workspace_owner=hosting.workspace_owner,
        project_name=hosting.project,
        environment=hosting.environment,
        stage=hosting.stage,
        region=hosting.region,
        bucket_region=bucket_region,  # type: ignore[arg-type]
        enable_public_control_domain=opts.enable_public_control_domain,
        public_control_domain=opts.public_control_domain,
        public_control_approved=opts.public_control_approved,
        postgres_volume_size_mb=opts.postgres_volume_size_mb,
        broker_volume_size_mb=opts.broker_volume_size_mb,
        export_volume_size_mb=opts.export_volume_size_mb,
        control_api_image=images["controlApiImage"],
        workflow_worker_image=images["workflowWorkerImage"],
        sandbox_broker_image=images["sandboxBrokerImage"],
        temporal_server_image=images["temporalServerImage"],
        temporal_ui_image=images["temporalUiImage"],
        otel_collector_image=images["otelCollectorImage"],
        image_signatures=signatures,
        inference_enabled=config.inference_profile.enabled,
        inference_chat_endpoint=(
            config.inference_profile.chat_route.endpoint
            if config.inference_profile.chat_route
            else None
        ),
        inference_embedding_endpoint=(
            config.inference_profile.embedding_route.endpoint
            if config.inference_profile.embedding_route
            else None
        ),
        inference_fallback_policy="fail_closed",
        agent_authoring=False,
        deterministic_execution=config.feature_flags.deterministic_execution,
        secret_refs=secret_refs,
        instance_config=instance_config_json,
        broker_approved_targets_json=render_broker_approved_targets_json(config),
        sandbox_cap=opts.sandbox_cap,
        sandbox_cap_headroom=opts.sandbox_cap_headroom,
        max_instance_concurrency=(
            config.execution_policy.quotas.max_concurrent_sandboxes
        ),
        max_source_concurrency=opts.max_source_concurrency,
        replicas=opts.replicas,
        source_build_mode=source_build_mode,
        source_build_commit_sha=source_build_commit_sha,
    )

    evaluation = evaluate_blueprint(blueprint_path, blueprint_config)
    manifest = evaluation["manifest"]
    resources = [OwnedResourceSpec.model_validate(r) for r in manifest["resources"]]
    _enforce_resource_invariants(evaluation["project"], resources)

    instance_config_digest = canonical_sha256(config.model_dump(mode="json"))
    config_digest = canonical_sha256(
        {
            "blueprint_version": BLUEPRINT_VERSION,
            "blueprint_digest": blueprint_digest,
            "instance_config_digest": instance_config_digest,
            "blueprint_config": blueprint_config.model_dump(mode="json", by_alias=True),
        }
    )

    return RenderedInstance(
        blueprint_version=BLUEPRINT_VERSION,
        blueprint_digest=blueprint_digest,
        instance_id=config.instance_id,
        workspace=hosting.workspace,
        project=hosting.project,
        environment=hosting.environment,
        config=blueprint_config,
        instance_config_digest=instance_config_digest,
        config_digest=config_digest,
        resources=resources,
        destinations=extract_destinations(config),
        secret_refs=secret_refs,
        service_env=_extract_service_env(evaluation["project"]),
        graph=evaluation["project"],
    )


def evaluate_blueprint(blueprint_path: Path, config: BlueprintConfig) -> dict[str, Any]:
    """Evaluate ``railway.ts`` via Node 22 type-stripping or Python fallback."""
    node = shutil.which("node")
    evaluator = DEFAULT_EVALUATOR_PATH
    if node and evaluator.is_file():
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": os.environ.get("HOME", ""),
            "QAAS_BLUEPRINT_CONFIG_JSON": json.dumps(
                config.model_dump(mode="json", by_alias=True)
            ),
            "RAILWAY_IAC_CONTEXT": json.dumps(
                {
                    "command": "plan",
                    "environment": config.environment,
                    "environmentName": config.environment,
                }
            ),
        }
        proc = subprocess.run(
            [
                node,
                "--no-warnings",
                "--experimental-strip-types",
                str(evaluator),
                str(blueprint_path),
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
            check=False,
        )
        if proc.returncode != 0:
            raise BlueprintEvaluationError(
                f"railway.ts evaluation failed: {proc.stderr.strip()[:400]}"
            )
        loaded: dict[str, Any] = json.loads(proc.stdout)
        if loaded.get("errors"):
            raise BlueprintEvaluationError(
                f"railway.ts graph invalid: {loaded['errors']}"
            )
        return loaded
    return _evaluate_blueprint_python(blueprint_path, config)


def extract_destinations(config: InstanceConfig) -> list[RenderedDestination]:
    """Extract every source, egress, inference, storage, and secret binding."""
    project = config.hosting.project
    destinations: list[RenderedDestination] = [
        RenderedDestination(
            kind=DestinationKind.HOSTING,
            path="$.hosting",
            reference=f"{config.hosting.workspace}/{project}",
            instance_id=config.instance_id,
            project=project,
            residency=config.hosting.region,
        )
    ]
    for idx, source in enumerate(config.sources):
        host = (
            _host_of(source.endpoint)
            if source.endpoint
            else source.repository_or_project
        )
        destinations.append(
            RenderedDestination(
                kind=DestinationKind.SOURCE,
                path=f"$.sources[{idx}]",
                reference=f"{source.source_id}:{host}",
                instance_id=source.instance_id,
                project=source.project,
                host=host,
            )
        )
        if source.secret_ref:
            destinations.append(
                RenderedDestination(
                    kind=DestinationKind.SECRET,
                    path=f"$.sources[{idx}].secret_ref",
                    reference=source.secret_ref,
                    instance_id=config.instance_id,
                    project=project,
                )
            )
    for idx, connector in enumerate(config.connectors):
        destinations.append(
            RenderedDestination(
                kind=DestinationKind.SECRET,
                path=f"$.connectors[{idx}].secret_ref",
                reference=connector.secret_ref,
                instance_id=connector.instance_id or config.instance_id,
                project=project,
            )
        )
    for p_idx, policy in enumerate(config.network_policy.egress_policies):
        for d_idx, dest in enumerate(policy.destinations):
            destinations.append(
                RenderedDestination(
                    kind=DestinationKind.EGRESS,
                    path=(
                        f"$.network_policy.egress_policies[{p_idx}]"
                        f".destinations[{d_idx}]"
                    ),
                    reference=f"{policy.policy_id}:{dest.host}",
                    instance_id=dest.instance_id,
                    project=dest.project,
                    host=dest.host,
                )
            )
    for kind, route, label in (
        (
            DestinationKind.INFERENCE_CHAT,
            config.inference_profile.chat_route,
            "chat_route",
        ),
        (
            DestinationKind.INFERENCE_EMBEDDING,
            config.inference_profile.embedding_route,
            "embedding_route",
        ),
    ):
        if route is not None:
            destinations.append(
                RenderedDestination(
                    kind=kind,
                    path=f"$.inference_profile.{label}",
                    reference=f"{route.provider}:{_host_of(route.endpoint)}",
                    instance_id=config.instance_id,
                    project=project,
                    host=_host_of(route.endpoint),
                    residency=route.residency,
                    required=config.inference_profile.enabled,
                )
            )
    destinations.append(
        RenderedDestination(
            kind=DestinationKind.TEMPORAL,
            path="$.blueprint.temporal",
            reference="temporal-server.railway.internal:7233",
            instance_id=config.instance_id,
            project=project,
            host="temporal-server.railway.internal",
        )
    )
    destinations.append(
        RenderedDestination(
            kind=DestinationKind.TELEMETRY,
            path="$.blueprint.otel",
            reference="otel-collector.railway.internal:4317",
            instance_id=config.instance_id,
            project=project,
            host="otel-collector.railway.internal",
        )
    )
    return destinations


def _validate_ofs_template(template_dir: Path, config: InstanceConfig) -> None:
    from qaas.ofs import load_factory, render_factory

    root = template_dir
    if (root / "factory.yaml").is_file() or (root / "ofs.yaml").is_file():
        templates_dir = root.parent
    else:
        profile = config.hosting.workspace_owner or "consultancy"
        candidate = root / f"{profile}-hosted"
        if not candidate.is_dir():
            raise ConfigValidationError(
                f"OFS template directory {root} lacks {profile}-hosted profile"
            )
        templates_dir = root
        root = candidate
    try:
        loaded = load_factory(root)
        rendered_factory = render_factory(loaded, templates_dir=templates_dir)
        factory_config = rendered_factory.config
    except Exception as exc:
        raise ConfigValidationError(
            f"OFS template {root} failed to load/render: {type(exc).__name__}"
        ) from exc
    issues = validate_ofs_factory_references(factory_config, config)
    if issues:
        summary = "; ".join(f"{i.path}: {i.code}" for i in issues)
        raise ConfigValidationError(f"OFS template binding failed: {summary}")


def _host_of(endpoint: str) -> str:
    parts = urlsplit(endpoint if "://" in endpoint else f"https://{endpoint}")
    return (parts.hostname or endpoint).lower().rstrip(".")


def _enforce_resource_invariants(
    graph: dict[str, Any], resources: list[OwnedResourceSpec]
) -> None:
    services = {
        r["name"]: r for r in graph.get("resources", []) if r.get("kind") == "service"
    }
    for name, svc in services.items():
        env = svc.get("config", {}).get("env", {})
        if name != "sandbox-broker" and "RAILWAY_TOKEN" in env:
            msg = f"RAILWAY_TOKEN is restricted to sandbox-broker; found on {name}"
            raise BlueprintEvaluationError(msg)
        if env.get("AGENT_AUTHORING") != "false":
            msg = f"{name} must keep AGENT_AUTHORING=false"
            raise BlueprintEvaluationError(msg)
    control = services.get("control-api", {}).get("config", {})
    pre_deploy = control.get("preDeploy") or []
    if "python -m qaas.deployment.migrations" not in pre_deploy:
        msg = "control-api preDeploy must run Alembic migrations"
        raise BlueprintEvaluationError(msg)
    covered = {r.address for r in resources}
    for svc_name in services:
        if f"service.{svc_name}" not in covered:
            msg = f"blueprint manifest missing service.{svc_name}"
            raise BlueprintEvaluationError(msg)


def _extract_service_env(graph: dict[str, Any]) -> dict[str, dict[str, str]]:
    result: dict[str, dict[str, str]] = {}
    for node in graph.get("resources", []):
        if node.get("kind") != "service":
            continue
        env = node.get("config", {}).get("env", {})
        safe: dict[str, str] = {}
        for key, value in env.items():
            if isinstance(value, str):
                safe[key] = value
            elif isinstance(value, dict) and "$shared" in value:
                safe[key] = f"shared-ref://{value['$shared']}"
            elif isinstance(value, dict) and "$ref" in value:
                safe[key] = f"railway-ref://{value['$ref']}"
            elif isinstance(value, dict) and value.get("$preserve"):
                safe[key] = "preserve()"
        result[str(node["name"])] = safe
    return result


def _evaluate_blueprint_python(
    blueprint_path: Path, config: BlueprintConfig
) -> dict[str, Any]:
    from qaas.deployment.models import LOGICAL_DATABASES

    if config.source_build_mode == "github":
        msg = (
            "source_build_mode=github requires Node.js evaluation of the "
            "TypeScript blueprint; Python fallback only supports image mode"
        )
        raise BlueprintEvaluationError(msg)

    resources: list[dict[str, Any]] = []
    for name, key in (
        ("control-api", "control_api_image"),
        ("workflow-worker", "workflow_worker_image"),
        ("sandbox-broker", "sandbox_broker_image"),
        ("temporal-server", "temporal_server_image"),
        ("temporal-ui", "temporal_ui_image"),
        ("otel-collector", "otel_collector_image"),
    ):
        resources.append(
            {
                "kind": "service",
                "name": name,
                "group": "Control",
                "config": {
                    "source": {"type": "image", "image": getattr(config, key)},
                    "preDeploy": (
                        ["python -m qaas.deployment.migrations"]
                        if name == "control-api"
                        else []
                    ),
                    "env": {
                        "QAAS_MANAGED_BY": MANAGED_BY,
                        "QAAS_BLUEPRINT_VERSION": BLUEPRINT_VERSION,
                        "AGENT_AUTHORING": "false",
                        "EVENT_ACTIVATION": "false",
                        "INGESTION": "false",
                        **(
                            {
                                "RAILWAY_TOKEN": {
                                    "$shared": config.broker_token_shared_name
                                }
                            }
                            if name == "sandbox-broker"
                            else {}
                        ),
                    },
                },
            }
        )
    resources.append(
        {
            "kind": "database",
            "engine": "postgres",
            "name": "postgres",
            "group": "Data",
            "config": {"region": config.region},
        }
    )
    for db in LOGICAL_DATABASES:
        resources.append(
            {
                "kind": "database",
                "name": db,
                "group": "Data",
                "config": {"parent": "postgres"},
            }
        )
    resources.append(
        {
            "kind": "bucket",
            "name": "artifacts",
            "region": config.bucket_region,
            "group": "Data",
            "config": {"region": config.bucket_region},
        }
    )
    resources.append(
        {
            "kind": "volume",
            "name": "broker-state",
            "group": "Data",
            "config": {"region": config.region, "sizeMB": config.broker_volume_size_mb},
        }
    )
    resources.append(
        {
            "kind": "volume",
            "name": "control-evidence-export",
            "group": "Data",
            "config": {"region": config.region, "sizeMB": config.export_volume_size_mb},
        }
    )
    return {
        "blueprintVersion": BLUEPRINT_VERSION,
        "project": {
            "name": config.project_name,
            "environments": ["validation", "development", "staging", "production"],
            "resources": resources,
            "variables": {"managed": True, "ignore": ["RAILWAY_*"]},
        },
        "manifest": {
            "schemaVersion": "1.1.0",
            "blueprintVersion": BLUEPRINT_VERSION,
            "managedBy": MANAGED_BY,
            "resources": [r.model_dump(mode="json") for r in _fallback_manifest()],
        },
        "errors": [],
    }


def _fallback_manifest() -> list[OwnedResourceSpec]:
    from qaas.deployment.models import LOGICAL_DATABASES

    specs = [
        OwnedResourceSpec(
            address="database.postgres",
            kind=ResourceKind.DATABASE,
            name="postgres",
            stateful=True,
            privileged=True,
        ),
        OwnedResourceSpec(
            address="bucket.artifacts",
            kind=ResourceKind.BUCKET,
            name="artifacts",
            stateful=True,
            privileged=True,
        ),
        OwnedResourceSpec(
            address="volume.postgres",
            kind=ResourceKind.VOLUME,
            name="postgres-volume",
            stateful=True,
            privileged=True,
            parent="database.postgres",
        ),
        OwnedResourceSpec(
            address="volume.broker-state",
            kind=ResourceKind.VOLUME,
            name="broker-state",
            stateful=True,
            privileged=False,
            parent="service.sandbox-broker",
        ),
        OwnedResourceSpec(
            address="volume.control-evidence-export",
            kind=ResourceKind.VOLUME,
            name="control-evidence-export",
            stateful=True,
            privileged=False,
            parent="service.control-api",
        ),
    ]
    for db in LOGICAL_DATABASES:
        specs.append(
            OwnedResourceSpec(
                address=f"database.postgres/{db}",
                kind=ResourceKind.DATABASE,
                name=db,
                stateful=True,
                privileged=True,
                parent="database.postgres",
            )
        )
    for name in (
        "control-api",
        "workflow-worker",
        "sandbox-broker",
        "temporal-server",
        "temporal-ui",
        "otel-collector",
    ):
        specs.append(
            OwnedResourceSpec(
                address=f"service.{name}",
                kind=ResourceKind.SERVICE,
                name=name,
                stateful=False,
                privileged=name in {"control-api", "workflow-worker", "sandbox-broker"},
            )
        )
    return specs
