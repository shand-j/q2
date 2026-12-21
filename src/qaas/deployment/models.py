"""Pydantic models for PRD-002 rendering, preflight, plans, and inventory."""

from __future__ import annotations

from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field
from pydantic.alias_generators import to_camel

BLUEPRINT_VERSION = "1.0.0"
MANAGED_BY = "qaas-blueprint"
OWNERSHIP_LABEL = "x-qaas-instance-id"
LOGICAL_DATABASES = ("qaas_app", "qaas_evidence", "temporal", "temporal_visibility")
PREFLIGHT_BUDGET_SECONDS = 300
M0_M1_DISABLED_FLAG_ENVS = ("AGENT_AUTHORING", "EVENT_ACTIVATION", "INGESTION")


class DeploymentModel(BaseModel):
    """Base model with camelCase wire aliases matching ``.railway/railway.ts``."""

    model_config = ConfigDict(
        alias_generator=to_camel,
        populate_by_name=True,
        extra="forbid",
    )


class ResourceKind(StrEnum):
    """Railway resource classes tracked in the instance inventory."""

    SERVICE = "service"
    DATABASE = "database"
    BUCKET = "bucket"
    VOLUME = "volume"
    VARIABLE = "variable"
    DOMAIN = "domain"
    TOKEN = "token"
    SCHEDULE = "schedule"
    SANDBOX = "sandbox"
    CHECKPOINT = "checkpoint"
    DEPLOYMENT = "deployment"
    IDENTITY = "identity"


class DestinationKind(StrEnum):
    """Categories of external or instance-local destinations checked in preflight."""

    HOSTING = "hosting"
    SOURCE = "source"
    CONNECTOR = "connector"
    EGRESS = "egress"
    INFERENCE_CHAT = "inference_chat"
    INFERENCE_EMBEDDING = "inference_embedding"
    TELEMETRY = "telemetry"
    TEMPORAL = "temporal"
    ARTIFACT = "artifact"
    DATABASE = "database"
    SECRET = "secret"


class OwnedResourceSpec(BaseModel):
    """Blueprint-declared resource and its stateful/privileged classification."""

    model_config = ConfigDict(extra="forbid")

    address: str = Field(min_length=1)
    kind: ResourceKind
    name: str = Field(min_length=1)
    stateful: bool
    privileged: bool
    parent: str | None = None
    public: bool = False


class BlueprintConfig(DeploymentModel):
    """Validated parameters consumed by ``.railway/railway.ts``."""

    instance_id: str = Field(min_length=1, max_length=128)
    workspace: str = Field(min_length=1)
    workspace_owner: Literal["consultancy", "client"]
    project_name: str = Field(min_length=1, max_length=128)
    environment: str = Field(min_length=1)
    stage: Literal["validation", "development", "staging", "production"]
    region: str = Field(min_length=1)
    bucket_region: Literal["sjc", "iad", "ams", "sin"]
    enable_public_control_domain: bool = False
    public_control_domain: str | None = None
    public_control_approved: bool = False
    postgres_volume_size_mb: int = Field(default=10240, ge=1024, le=1048576)
    broker_volume_size_mb: int = Field(default=1024, ge=256, le=1048576)
    control_api_image: str
    workflow_worker_image: str
    sandbox_broker_image: str
    temporal_server_image: str
    temporal_ui_image: str
    otel_collector_image: str
    image_signatures: dict[str, str]
    inference_enabled: bool = False
    inference_chat_endpoint: str | None = None
    inference_embedding_endpoint: str | None = None
    inference_fallback_policy: Literal["fail_closed"] = "fail_closed"
    agent_authoring: Literal[False] = False
    deterministic_execution: bool = True
    broker_token_shared_name: str = "RAILWAY_BROKER_TOKEN"
    broker_service_token_shared_name: str = "QAAS_BROKER_SERVICE_TOKEN"
    control_api_token_shared_name: str = "QAAS_CONTROL_API_TOKEN"
    inventory_hmac_key_shared_name: str = "QAAS_INSTANCE_HMAC_KEY"
    broker_signing_keys_shared_name: str = "QAAS_BROKER_SIGNING_KEYS"
    secret_refs: dict[str, str] = Field(default_factory=dict)
    instance_config: dict[str, Any] = Field(default_factory=dict)
    broker_approved_targets_json: str = ""
    export_volume_size_mb: int = Field(default=1024, ge=256, le=1048576)
    sandbox_cap: int = Field(default=50, ge=1, le=1000)
    sandbox_cap_headroom: int = Field(default=2, ge=1, le=100)
    max_instance_concurrency: int = Field(default=8, ge=1, le=128)
    max_source_concurrency: int = Field(default=4, ge=1, le=128)
    replicas: int = Field(default=1, ge=1, le=8)
    source_build_mode: Literal["image", "github"] = "image"
    source_build_commit_sha: str | None = None


class RenderedDestination(BaseModel):
    """One destination or credential binding extracted from InstanceConfig."""

    model_config = ConfigDict(extra="forbid")

    kind: DestinationKind
    path: str
    reference: str
    instance_id: str | None = None
    project: str | None = None
    host: str | None = None
    residency: str | None = None
    required: bool = True


class RenderedInstance(BaseModel):
    """Deterministic render output binding InstanceConfig to the Railway blueprint."""

    model_config = ConfigDict(extra="forbid")

    blueprint_version: str
    blueprint_digest: str
    instance_id: str
    workspace: str
    project: str
    environment: str
    config: BlueprintConfig
    instance_config_digest: str
    config_digest: str
    resources: list[OwnedResourceSpec]
    destinations: list[RenderedDestination]
    secret_refs: dict[str, str]
    service_env: dict[str, dict[str, str]]
    graph: dict[str, Any]


class CheckStatus(StrEnum):
    """Preflight check outcome."""

    PASS = "pass"
    FAIL = "fail"
    WARN = "warn"


class PreflightCheck(BaseModel):
    """One read-only preflight check with safe identification of offenders."""

    model_config = ConfigDict(extra="forbid")

    check_id: str
    category: str
    status: CheckStatus
    message: str
    offending_path: str | None = None
    offending_ref: str | None = None


class PreflightReport(BaseModel):
    """Structured read-only preflight report (NFR-002-01 budget: 300s)."""

    model_config = ConfigDict(extra="forbid")

    instance_id: str
    config_digest: str
    passed: bool
    checks: list[PreflightCheck]
    elapsed_ms: int
    budget_seconds: int = PREFLIGHT_BUDGET_SECONDS
    backend_mode: str


class PlanAction(StrEnum):
    """Declarative diff action for a resource address."""

    CREATE = "create"
    UPDATE = "update"
    REPLACE = "replace"
    DELETE = "delete"
    NO_OP = "no_op"


class PlanChange(BaseModel):
    """One resource change in a saved Railway plan."""

    model_config = ConfigDict(extra="forbid")

    address: str
    kind: ResourceKind
    action: PlanAction
    destructive: bool
    reason: str
    before_digest: str | None = None
    after_digest: str | None = None


class SavedPlan(BaseModel):
    """Redacted, digest-pinned Railway plan artifact."""

    model_config = ConfigDict(extra="forbid")

    plan_id: str
    plan_digest: str
    instance_id: str
    rendered_config_digest: str
    blueprint_digest: str
    base_state_digest: str
    changes: list[PlanChange]
    destructive: bool
    desired: dict[str, dict[str, Any]]
    redacted_diff: list[dict[str, Any]]
    created_at: str
    native_plan_id: str | None = None
    native_plan_etag: str | None = None
    native_plan_path: str | None = None


class PlanApproval(BaseModel):
    """Reviewer-signed approval bound to one exact saved plan digest."""

    model_config = ConfigDict(extra="forbid")

    plan_digest: str
    reviewer_id: str
    reviewer_identity: str
    approved_destructive: bool
    signature: str
    signed_at: str


class DeploymentStatus(StrEnum):
    """Railway deployment lifecycle states."""

    PENDING = "PENDING"
    QUEUED = "QUEUED"
    INITIALIZING = "INITIALIZING"
    BUILDING = "BUILDING"
    DEPLOYING = "DEPLOYING"
    WAITING = "WAITING"
    REMOVING = "REMOVING"
    SUCCESS = "SUCCESS"
    FAILED = "FAILED"
    CRASHED = "CRASHED"
    REMOVED = "REMOVED"
    CANCELLED = "CANCELLED"
    SKIPPED = "SKIPPED"


class DeploymentRecord(BaseModel):
    """Deployment handle returned by Railway and polled by ID."""

    model_config = ConfigDict(extra="forbid")

    deployment_id: str
    service: str
    status: DeploymentStatus
    image: str
    plan_digest: str
    previous_deployment_id: str | None = None
    env_flags: dict[str, str] = Field(default_factory=dict)
    meta: dict[str, Any] = Field(default_factory=dict)


class InventoryResource(BaseModel):
    """One live instance-owned resource reconciled into the signed inventory."""

    model_config = ConfigDict(extra="forbid")

    resource_id: str
    address: str
    kind: ResourceKind
    name: str
    instance_id: str
    project: str
    environment: str
    stateful: bool
    privileged: bool
    provider_id: str | None = None
    digest: str


class SignedInventory(BaseModel):
    """Signed instance resource inventory with 100% stateful/privileged coverage."""

    model_config = ConfigDict(extra="forbid")

    instance_id: str
    workspace: str
    project: str
    environment: str
    blueprint_version: str
    rendered_config_digest: str
    plan_digest: str
    resources: list[InventoryResource]
    stateful_privileged_total: int
    stateful_privileged_covered: int
    coverage_complete: bool
    signature: str
    signed_at: str


class LifecycleResult(BaseModel):
    """Result of applying a reviewed plan (install or upgrade)."""

    model_config = ConfigDict(extra="forbid")

    operation: Literal["install", "upgrade", "rollback"]
    instance_id: str
    plan_digest: str
    deployments: list[DeploymentRecord]
    inventory: SignedInventory
    history_preserved: bool


class TeardownReport(BaseModel):
    """Verified teardown result; ``orphans`` must be empty on success."""

    model_config = ConfigDict(extra="forbid")

    instance_id: str
    plan_digest: str
    deleted: list[str]
    orphans: list[str]
    verified_clean: bool
