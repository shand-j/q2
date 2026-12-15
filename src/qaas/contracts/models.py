"""Pydantic v2 models and cross-field validators for the seven QaaS v1 contracts."""

from __future__ import annotations

from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import Field, model_validator

from qaas.contracts.common import (
    ContractModel,
    ContractVersion,
    DataClassification,
    EnvironmentClass,
    GitRevision,
    Identifier,
    JsonInt,
    NetworkIsolation,
    PinnedImage,
    PortInt,
    ResourceSize,
    RunStatus,
    SecretRef,
    SemVer,
    Sha256Digest,
    ShardStatus,
    StrictBool,
    UriString,
    UtcTimestamp,
    is_forbidden_control_or_metadata_host,
    parse_utc_timestamp,
)

_NULL_DEFAULT_FIELDS = frozenset({"event_id", "context_manifest", "authoring_profile"})


class ProfileRef(ContractModel):
    """Versioned reference to a runner, execution, authoring, or acceptance profile."""

    profile_id: str = Field(min_length=1, max_length=128)
    version: SemVer
    sha256: Sha256Digest | None = None


class WriteScope(ContractModel):
    """Proposal-only external write scope for a run or proposal."""

    type: Literal[
        "none",
        "report_only",
        "issue_only",
        "pull_request_only",
        "test_paths",
        "branch",
    ]
    allowed_paths: list[str] = Field(default_factory=list, max_length=64)

    @model_validator(mode="after")
    def _check_paths(self) -> WriteScope:
        if self.type == "none" and self.allowed_paths:
            msg = "write_scope.allowed_paths must be empty when type is 'none'"
            raise ValueError(msg)
        if self.type in ("pull_request_only", "test_paths", "branch") and (
            not self.allowed_paths
        ):
            msg = f"write_scope.allowed_paths is required for {self.type}"
            raise ValueError(msg)
        for path in self.allowed_paths:
            if (
                len(path) > 256
                or path.startswith("/")
                or "\\" in path
                or ".." in path.split("/")
                or not path
            ):
                msg = "write_scope.allowed_paths must be repository-relative"
                raise ValueError(msg)
        return self


class Hosting(ContractModel):
    """Hosting target for one engagement instance (Railway default)."""

    provider: Literal["railway", "kubernetes", "aws", "gcp", "azure", "on_prem"]
    workspace: str | None = Field(default=None, min_length=1)
    project: str | None = Field(default=None, min_length=1)
    environment: str | None = Field(default=None, min_length=1)
    region: str = Field(min_length=1)
    stage: Literal["validation", "development", "staging", "production"] | None = None
    workspace_owner: Literal["consultancy", "client"] | None = None
    cluster_or_namespace: str | None = Field(default=None, min_length=1)
    node_pools: list[str] | None = None

    @model_validator(mode="after")
    def _require_provider_fields(self) -> Hosting:
        if self.provider == "railway":
            missing = [
                name
                for name in ("workspace", "project", "environment", "stage")
                if not getattr(self, name)
            ]
            if missing:
                msg = f"Railway hosting requires: {', '.join(missing)}"
                raise ValueError(msg)
        if self.provider == "kubernetes" and not self.cluster_or_namespace:
            msg = "kubernetes hosting requires cluster_or_namespace"
            raise ValueError(msg)
        return self


class SourceDefinition(ContractModel):
    """Allowed source-control, CI, issue, deployment, incident, or schedule source."""

    source_id: str = Field(min_length=1)
    kind: Literal["source_control", "ci", "issue", "deployment", "incident", "schedule"]
    instance_id: Identifier
    project: str | None = Field(default=None, min_length=1)
    repository_or_project: str = Field(min_length=1)
    endpoint: str | None = Field(default=None, min_length=1)
    secret_ref: SecretRef | None = None
    allowed_events: list[str] | None = None
    allowed_actions: list[str] | None = None


class ConnectorDefinition(ContractModel):
    """Read-only ingestion connector bound to an approved source."""

    connector_id: str = Field(min_length=1)
    type: str = Field(min_length=1)
    source_id: str = Field(min_length=1)
    instance_id: Identifier | None = None
    scope: str = Field(min_length=1)
    checkpoint_policy: str = Field(min_length=1)
    filters: dict[str, str | int | float | bool | list[str] | None] = Field(
        default_factory=dict
    )
    secret_ref: SecretRef


class RunnerProfile(ContractModel):
    """Signed, digest-pinned runner profile."""

    profile_id: str = Field(min_length=1)
    version: SemVer
    workload: Literal[
        "unit",
        "integration",
        "api_contract",
        "browser_e2e",
        "performance",
        "security",
        "exploratory",
    ]
    image: PinnedImage
    image_digest: Sha256Digest
    signature_ref: str = Field(min_length=1)
    command_template: str = Field(min_length=1)
    resource_size: ResourceSize
    timeout_seconds: JsonInt = Field(ge=1)
    egress_policy_ref: str = Field(min_length=1)
    network_isolation: NetworkIsolation = NetworkIsolation.ISOLATED
    evidence_requirements: list[str]

    @model_validator(mode="after")
    def _image_matches_digest(self) -> RunnerProfile:
        _, _, digest = self.image.partition("@")
        if digest != self.image_digest:
            msg = "runner_profiles.image digest must equal image_digest"
            raise ValueError(msg)
        return self


class EgressDestination(ContractModel):
    """Explicitly permitted egress destination."""

    host: str = Field(min_length=1)
    ports: list[PortInt] = Field(min_length=1)
    purpose: str = Field(min_length=1)
    instance_id: Identifier | None = None
    project: str | None = Field(default=None, min_length=1)

    @model_validator(mode="after")
    def _check_forbidden_host(self) -> EgressDestination:
        if is_forbidden_control_or_metadata_host(self.host):
            msg = (
                "egress destination host is a forbidden cloud metadata or "
                "provider control API endpoint"
            )
            raise ValueError(msg)
        return self


class EgressPolicy(ContractModel):
    """Named destination-specific egress policy."""

    policy_id: str = Field(min_length=1)
    destinations: list[EgressDestination]


class NetworkPolicy(ContractModel):
    """Default-deny sandbox network policy."""

    default_deny: Literal[True]
    sandbox_profile: NetworkIsolation = NetworkIsolation.ISOLATED
    deny_metadata: Literal[True]
    deny_provider_control_apis: Literal[True]
    egress_policies: list[EgressPolicy]


class MinimizationPolicy(ContractModel):
    """Data minimization rules applied before persistence or context assembly."""

    redact_credentials: Literal[True]
    retain_raw_payloads: StrictBool


class DataPolicy(ContractModel):
    """Allowed data classifications and forbidden payload classes."""

    allowed_classifications: list[DataClassification] = Field(min_length=1)
    minimization: MinimizationPolicy
    forbidden_payload_classes: list[str]


class InferenceRoute(ContractModel):
    """Approved provider endpoint and credential reference."""

    provider: str = Field(min_length=1)
    endpoint: str = Field(min_length=1)
    model: str = Field(min_length=1)
    secret_ref: SecretRef
    residency: str = Field(min_length=1)


class InferenceBudgets(ContractModel):
    """Token and spend ceilings for inference."""

    max_tokens_per_run: JsonInt = Field(ge=0)
    max_spend_usd_per_day: float = Field(ge=0, strict=True)


class InferenceProfile(ContractModel):
    """Fail-closed per-instance chat and embedding route policy."""

    enabled: StrictBool
    chat_route: InferenceRoute | None
    embedding_route: InferenceRoute | None
    fallback_policy: Literal["fail_closed"]
    allowed_data_classes: list[DataClassification]
    budgets: InferenceBudgets

    @model_validator(mode="after")
    def _routes_when_enabled(self) -> InferenceProfile:
        if self.enabled and self.chat_route is None:
            msg = "inference_profile.chat_route is required when enabled is true"
            raise ValueError(msg)
        return self


class ExecutionQuotas(ContractModel):
    """Per-instance sandbox, browser, and load-generator concurrency caps."""

    max_concurrent_sandboxes: JsonInt = Field(ge=1)
    max_concurrent_browsers: JsonInt = Field(ge=1)
    max_concurrent_load_generators: JsonInt = Field(ge=1)


class CancellationPolicy(ContractModel):
    """Command termination and VM destruction policy."""

    term_grace_seconds: JsonInt = Field(ge=0)
    destroy_vm_on_cancel: Literal[True]


class ExecutionPolicy(ContractModel):
    """Deterministic execution quotas, isolation, and Temporal retry ownership."""

    quotas: ExecutionQuotas
    isolation_tier: Literal["railway_vm", "gvisor", "kata"]
    sandbox_profile: NetworkIsolation = NetworkIsolation.ISOLATED
    timeout_seconds: JsonInt = Field(ge=1)
    cancellation: CancellationPolicy
    retry_owner: Literal["temporal"]


class Reviewer(ContractModel):
    """Authorized reviewer identity and decision scopes."""

    reviewer_id: str = Field(min_length=1)
    identity: str = Field(min_length=1)
    scopes: list[str] = Field(min_length=1)


class RetentionPolicy(ContractModel):
    """Retention periods in days per evidence and audit class."""

    metadata_days: JsonInt = Field(ge=1)
    artifact_days: JsonInt = Field(ge=1)
    knowledge_days: JsonInt = Field(ge=1)
    quarantine_days: JsonInt = Field(ge=1)
    audit_days: JsonInt = Field(ge=1)


class ResourceInventoryItem(ContractModel):
    """Expected instance-owned Railway resource or identity destination."""

    resource_id: str = Field(min_length=1)
    kind: Literal[
        "service",
        "database",
        "bucket",
        "volume",
        "variable",
        "domain",
        "token",
        "schedule",
        "sandbox",
        "checkpoint",
        "deployment",
        "identity",
        "queue",
        "cache",
        "kubernetes",
    ]
    instance_id: Identifier
    project: str | None = Field(default=None, min_length=1)
    name: str = Field(min_length=1)
    digest: Sha256Digest | None = None


class FeatureFlags(ContractModel):
    """Progressive activation flags; agent authoring is disabled in M0/M1."""

    deterministic_execution: StrictBool
    event_activation: StrictBool
    ingestion: StrictBool
    agent_authoring: StrictBool = False


class InstanceConfig(ContractModel):
    """Versioned deployment values and policy for one independent instance."""

    schema_version: ContractVersion
    instance_id: Identifier
    profile_version: SemVer
    hosting: Hosting
    sources: list[SourceDefinition]
    connectors: list[ConnectorDefinition]
    runner_profiles: list[RunnerProfile] = Field(min_length=1)
    network_policy: NetworkPolicy
    data_policy: DataPolicy
    inference_profile: InferenceProfile
    execution_policy: ExecutionPolicy
    reviewers: list[Reviewer] = Field(min_length=1)
    retention: RetentionPolicy
    resource_inventory: list[ResourceInventoryItem]
    feature_flags: FeatureFlags

    def _check_profile_references(self) -> None:
        policy_ids = {p.policy_id for p in self.network_policy.egress_policies}
        for profile in self.runner_profiles:
            if profile.egress_policy_ref not in policy_ids:
                msg = f"unknown egress_policy_ref: {profile.egress_policy_ref}"
                raise ValueError(msg)
        source_ids = {s.source_id for s in self.sources}
        for connector in self.connectors:
            if connector.source_id not in source_ids:
                msg = f"unknown connector source_id: {connector.source_id}"
                raise ValueError(msg)

    def _check_source_and_inventory_ownership(self) -> None:
        for source in self.sources:
            if source.instance_id != self.instance_id:
                msg = f"cross-engagement source instance_id: {source.source_id}"
                raise ValueError(msg)
            if source.project and source.project != self.hosting.project:
                msg = f"cross-project source reference: {source.source_id}"
                raise ValueError(msg)
        for connector in self.connectors:
            if connector.instance_id and connector.instance_id != self.instance_id:
                msg = (
                    f"cross-engagement connector instance_id: {connector.connector_id}"
                )
                raise ValueError(msg)
        for item in self.resource_inventory:
            if item.instance_id != self.instance_id:
                msg = (
                    "cross-engagement resource_inventory instance_id: "
                    f"{item.resource_id}"
                )
                raise ValueError(msg)
            if item.project and item.project != self.hosting.project:
                msg = f"cross-project resource_inventory reference: {item.resource_id}"
                raise ValueError(msg)

    def _check_egress_ownership(self) -> None:
        is_private = self.network_policy.sandbox_profile == NetworkIsolation.PRIVATE
        for policy in self.network_policy.egress_policies:
            for dest in policy.destinations:
                if dest.instance_id and dest.instance_id != self.instance_id:
                    msg = f"cross-engagement egress destination in {policy.policy_id}"
                    raise ValueError(msg)
                if dest.project and dest.project != self.hosting.project:
                    msg = f"cross-project egress destination in {policy.policy_id}"
                    raise ValueError(msg)
                if is_private and (
                    dest.instance_id != self.instance_id
                    or "private" not in dest.purpose.lower()
                ):
                    msg = (
                        "PRIVATE sandbox_profile requires instance-owned "
                        "destinations tagged with an approved private purpose"
                    )
                    raise ValueError(msg)

    @model_validator(mode="after")
    def _validate_cross_fields(self) -> InstanceConfig:
        if self.feature_flags.agent_authoring:
            msg = "feature_flags.agent_authoring must be false in M0/M1"
            raise ValueError(msg)
        if (
            self.hosting.provider == "railway"
            and self.execution_policy.isolation_tier != "railway_vm"
        ):
            msg = "Railway hosting requires isolation_tier='railway_vm'"
            raise ValueError(msg)
        if self.network_policy.sandbox_profile != self.execution_policy.sandbox_profile:
            msg = "network_policy and execution_policy sandbox_profile must match"
            raise ValueError(msg)
        self._check_profile_references()
        self._check_source_and_inventory_ownership()
        self._check_egress_ownership()
        return self


class EventSource(ContractModel):
    """Origin connection of an accepted event."""

    kind: Literal[
        "source_control", "ci", "issue", "deployment", "incident", "schedule", "manual"
    ]
    connection_id: str = Field(min_length=1)
    repository_or_project: str = Field(min_length=1)
    instance_id: Identifier | None = None


class EventSubject(ContractModel):
    """Normalized subject identifiers carried by an event."""

    revision: str | None = Field(default=None, min_length=1)
    pull_request: JsonInt | None = Field(default=None, ge=1)
    pipeline: str | None = Field(default=None, min_length=1)
    deployment: str | None = Field(default=None, min_length=1)
    incident: str | None = Field(default=None, min_length=1)
    environment: str | None = Field(default=None, min_length=1)
    schedule: str | None = Field(default=None, min_length=1)


class EventVerification(ContractModel):
    """Signature or token verification outcome."""

    status: Literal["verified", "failed", "skipped"]
    method: Literal["hmac_sha256", "bearer_token", "oidc", "manual"]
    policy_version: SemVer
    signature: Sha256Digest | None = None
    signed_at: UtcTimestamp | None = None

    @model_validator(mode="after")
    def _require_signature(self) -> EventVerification:
        if (
            self.status == "verified"
            and self.method == "hmac_sha256"
            and (self.signature is None or self.signed_at is None)
        ):
            msg = "verified hmac_sha256 events require signature and signed_at"
            raise ValueError(msg)
        return self


class NormalizedIntent(ContractModel):
    """Policy-normalized factory intent extracted from an event."""

    intent_id: Identifier
    type: str = Field(min_length=1)
    parameters: dict[str, str | int | float | bool | list[str] | None]
    requested_action: str = Field(min_length=1)


class EventEnvelope(ContractModel):
    """Accepted source event and normalized factory intent."""

    schema_version: ContractVersion
    event_id: Identifier
    instance_id: Identifier
    source: EventSource
    event_type: str = Field(min_length=1)
    provider_delivery_id: str | None
    payload_sha256: Sha256Digest
    observed_at: UtcTimestamp
    received_at: UtcTimestamp
    subject: EventSubject
    verification: EventVerification
    payload_classification: DataClassification
    normalized_intent: NormalizedIntent
    dedupe_key: str = Field(min_length=1)
    raw_payload_ref: str | None = None

    @model_validator(mode="after")
    def _check_event_fields(self) -> EventEnvelope:
        if parse_utc_timestamp(self.received_at) < parse_utc_timestamp(
            self.observed_at
        ):
            msg = "received_at must be greater than or equal to observed_at"
            raise ValueError(msg)
        if self.source.instance_id and self.source.instance_id != self.instance_id:
            msg = "source.instance_id must match envelope instance_id"
            raise ValueError(msg)
        return self


class SourceRevision(ContractModel):
    """Pinned repository revision."""

    repository: str = Field(min_length=1)
    revision: GitRevision
    instance_id: Identifier | None = None


class ContextKnowledgeRef(ContractModel):
    """Versioned knowledge reference included in a ContextBundle."""

    knowledge_id: Identifier
    version: JsonInt = Field(ge=1)
    verification_state: Literal[
        "unverified", "verified", "disputed", "expired", "superseded"
    ]
    valid_from: UtcTimestamp
    valid_to: UtcTimestamp | None
    provenance: list[str] = Field(min_length=1)

    @model_validator(mode="after")
    def _check_validity(self) -> ContextKnowledgeRef:
        if self.valid_to and parse_utc_timestamp(self.valid_to) <= parse_utc_timestamp(
            self.valid_from
        ):
            msg = "knowledge valid_to must be after valid_from"
            raise ValueError(msg)
        return self


class SourceObject(ContractModel):
    """Digest-pinned source or specification object."""

    uri: str = Field(min_length=1)
    digest: Sha256Digest
    media_type: str | None = Field(default=None, min_length=1)
    classification: DataClassification


class ContextContradiction(ContractModel):
    """Unresolved contradiction between knowledge records."""

    record_refs: list[str] = Field(min_length=1)
    summary: str = Field(min_length=1)


class OmittedContext(ContractModel):
    """Material context omitted due to budget, scope, or connector health."""

    scope: str = Field(min_length=1)
    reason: str = Field(min_length=1)


class ContextBundle(ContractModel):
    """Bounded, revision-pinned source and curated knowledge for a worker."""

    schema_version: ContractVersion
    context_id: Identifier
    instance_id: Identifier
    task_id: Identifier
    source_revisions: list[SourceRevision] = Field(min_length=1)
    knowledge_records: list[ContextKnowledgeRef]
    source_objects: list[SourceObject]
    unresolved_contradictions: list[ContextContradiction]
    omitted_context: list[OmittedContext]
    token_budget: JsonInt = Field(ge=0)
    created_at: UtcTimestamp
    bundle_sha256: Sha256Digest

    @model_validator(mode="after")
    def _check_sources(self) -> ContextBundle:
        for rev in self.source_revisions:
            if rev.instance_id and rev.instance_id != self.instance_id:
                msg = "cross-engagement source revision in ContextBundle"
                raise ValueError(msg)
        return self


class RunSource(ContractModel):
    """Target repository, immutable git revision, and optional suite digest."""

    repository: str = Field(min_length=1, max_length=512)
    revision: GitRevision
    suite_digest: Sha256Digest | None = None
    project: str | None = Field(default=None, min_length=1, max_length=256)
    instance_id: Identifier | None = None


class DependencySpec(ContractModel):
    """Pinned ephemeral dependency image."""

    name: str = Field(min_length=1, max_length=128)
    image: PinnedImage


class RunEnvironment(ContractModel):
    """Execution environment, data class, sandbox profile, and egress policy."""

    environment_class: EnvironmentClass = Field(alias="class")
    data_class: DataClassification
    dependencies: list[DependencySpec] = Field(default_factory=list, max_length=64)
    egress_policy_ref: str | None = Field(default=None, min_length=1, max_length=128)
    egress_policy: str | None = Field(default=None, min_length=1, max_length=128)
    region: str | None = Field(default=None, min_length=1, max_length=64)
    network_isolation: NetworkIsolation = NetworkIsolation.ISOLATED
    resource_size: ResourceSize | None = None
    sandbox_profile: NetworkIsolation | None = None
    approved_targets: list[UriString] = Field(default_factory=list, max_length=16)
    external_target_approved: StrictBool = False
    authorization_ref: str | None = Field(default=None, min_length=1, max_length=128)

    model_config = ContractModel.model_config | {"populate_by_name": True}

    @model_validator(mode="after")
    def _check_environment_policy(self) -> RunEnvironment:
        if not (self.egress_policy_ref or self.egress_policy):
            msg = "environment requires egress_policy_ref or egress_policy"
            raise ValueError(msg)
        if (
            self.egress_policy_ref
            and self.egress_policy
            and self.egress_policy_ref != self.egress_policy
        ):
            msg = "environment.egress_policy must equal egress_policy_ref when both set"
            raise ValueError(msg)
        if self.sandbox_profile and self.sandbox_profile != self.network_isolation:
            msg = "environment.sandbox_profile must match network_isolation"
            raise ValueError(msg)
        if self.data_class not in (
            DataClassification.SYNTHETIC,
            DataClassification.INTERNAL,
        ):
            msg = (
                "RunSpec environment.data_class must be synthetic or internal in M0/M1"
            )
            raise ValueError(msg)
        if self.approved_targets and not self.authorization_ref:
            msg = "environment.approved_targets requires authorization_ref"
            raise ValueError(msg)
        if self.external_target_approved and not self.authorization_ref:
            msg = "external_target_approved requires authorization_ref"
            raise ValueError(msg)
        for target in self.approved_targets:
            if is_forbidden_control_or_metadata_host(urlsplit(target).hostname or ""):
                msg = (
                    "approved_targets must not target cloud metadata or "
                    "provider control APIs"
                )
                raise ValueError(msg)
        return self

    @property
    def resolved_egress_policy_ref(self) -> str:
        """Return the canonical egress policy reference."""
        value = self.egress_policy_ref or self.egress_policy
        if value is None:
            raise ValueError("missing egress policy reference")
        return value


class RunResources(ContractModel):
    """Deadline, repair, model-spend, and concurrency budgets."""

    deadline_seconds: JsonInt | None = Field(default=None, ge=1)
    deadline: UtcTimestamp | None = None
    max_repair_iterations: JsonInt = Field(default=0, ge=0, le=20)
    repair_limit: JsonInt | None = Field(default=None, ge=0, le=20)
    model_budget_usd: float = Field(default=0, ge=0, strict=True)
    model_budget: float | None = Field(default=None, ge=0, strict=True)
    max_concurrent_shards: JsonInt | None = Field(default=None, ge=1, le=64)
    shard_limit: JsonInt | None = Field(default=None, ge=1, le=64)

    @model_validator(mode="after")
    def _check_resource_aliases(self) -> RunResources:
        if self.deadline_seconds is None and self.deadline is None:
            msg = "resources requires deadline_seconds or deadline"
            raise ValueError(msg)
        if self.max_concurrent_shards is None and self.shard_limit is None:
            msg = "resources requires max_concurrent_shards or shard_limit"
            raise ValueError(msg)
        for canonical, alias in (
            ("max_repair_iterations", "repair_limit"),
            ("model_budget_usd", "model_budget"),
            ("max_concurrent_shards", "shard_limit"),
        ):
            if (
                canonical in self.model_fields_set
                and alias in self.model_fields_set
                and getattr(self, canonical) != getattr(self, alias)
            ):
                msg = f"resources.{alias} must match {canonical} when both are set"
                raise ValueError(msg)
        return self

    @property
    def resolved_shard_limit(self) -> int:
        """Return the effective shard concurrency ceiling."""
        limit = self.max_concurrent_shards or self.shard_limit
        if limit is None:
            raise ValueError("missing shard limit")
        return limit

    @property
    def resolved_max_repair_iterations(self) -> int:
        """Return the effective repair iteration ceiling."""
        if "max_repair_iterations" in self.model_fields_set:
            return self.max_repair_iterations
        if self.repair_limit is not None:
            return self.repair_limit
        return self.max_repair_iterations

    @property
    def resolved_model_budget_usd(self) -> float:
        """Return the effective model budget in USD."""
        if "model_budget_usd" in self.model_fields_set:
            return self.model_budget_usd
        if self.model_budget is not None:
            return self.model_budget
        return self.model_budget_usd


class PolicyDecision(ContractModel):
    """Embedded deterministic policy authorization snapshot."""

    decision: Literal["allow"]
    policy_version: SemVer
    checked_by: str = Field(min_length=1, max_length=128)
    checked_at: UtcTimestamp | None = None


class RunSpec(ContractModel):
    """Canonical immutable execution request shared with the sandbox broker."""

    schema_version: ContractVersion
    instance_id: Identifier
    event_id: Identifier | None = None
    intent_id: Identifier
    run_id: Identifier
    idempotency_key: str = Field(min_length=8, max_length=256)
    playbook: str = Field(min_length=1, max_length=128)
    source: RunSource
    context_manifest: Sha256Digest | None = None
    authoring_profile: ProfileRef | None = None
    execution_profile: ProfileRef
    acceptance_profile: ProfileRef
    environment: RunEnvironment
    resources: RunResources
    write_scope: WriteScope
    runner_image_digest: Sha256Digest
    policy_ref: str | None = Field(default=None, min_length=1, max_length=256)
    policy: PolicyDecision | None = None

    @model_validator(mode="after")
    def _check_run_scope(self) -> RunSpec:
        if self.source.instance_id and self.source.instance_id != self.instance_id:
            msg = "cross-engagement source.instance_id in RunSpec"
            raise ValueError(msg)
        if self.policy_ref and self.policy:
            _, sep, ref_version = self.policy_ref.rpartition("@v")
            if sep and ref_version != self.policy.policy_version:
                msg = "policy_ref version must match policy.policy_version"
                raise ValueError(msg)
        return self

    def canonical_wire_dict(self) -> dict[str, Any]:
        """Return the broker wire mapping matching PRD-004 Zod ``.parse()`` output.

        Explicitly supplied keys (including ``null``) are preserved; Zod defaults
        are materialized; unset ``.optional()`` fields are omitted to match
        JavaScript ``undefined`` filtering in ``canonicalJson``.
        """
        data = self.model_dump(mode="json", by_alias=True, exclude_unset=True)
        for field in _NULL_DEFAULT_FIELDS:
            data.setdefault(field, None)
        env = data["environment"]
        env.setdefault("dependencies", [])
        env.setdefault("network_isolation", NetworkIsolation.ISOLATED.value)
        env.setdefault("approved_targets", [])
        env.setdefault("external_target_approved", False)
        data["write_scope"].setdefault("allowed_paths", [])
        return data


class ShardResult(ContractModel):
    """Terminal classification and attempt lineage for one shard."""

    shard_id: str = Field(min_length=1)
    attempt: JsonInt = Field(ge=1)
    terminal_classification: ShardStatus
    required_artifacts_present: StrictBool
    previous_attempt_id: str | None


class ArtifactManifest(ContractModel):
    """Integrity-protected artifact entry."""

    artifact_id: Identifier
    uri: str = Field(min_length=1)
    media_type: str = Field(min_length=1)
    size_bytes: JsonInt = Field(ge=0)
    digest: Sha256Digest
    classification: DataClassification
    retention: str = Field(min_length=1)


class RuntimeInfo(ContractModel):
    """Runtime language and browser versions."""

    language: str = Field(min_length=1)
    version: str = Field(min_length=1)
    browser: str | None = Field(default=None, min_length=1)


class EvidenceEnvironment(ContractModel):
    """Sandbox VM, image, region, sizing, and network provenance."""

    images: list[PinnedImage] = Field(min_length=1)
    dependencies: list[str]
    runtime: RuntimeInfo
    network_policy: str = Field(min_length=1)
    data_snapshot: Sha256Digest | None
    sandbox_vm_id: str | None = Field(default=None, min_length=1)
    image_digest: PinnedImage | None = None
    region: str | None = Field(default=None, min_length=1)
    resource_size: ResourceSize | None = None
    network_mode: NetworkIsolation | None = None
    node_pool: str | None = Field(default=None, min_length=1)

    @model_validator(mode="after")
    def _check_image(self) -> EvidenceEnvironment:
        if self.image_digest and self.image_digest not in self.images:
            msg = "environment.image_digest must be listed in environment.images"
            raise ValueError(msg)
        return self


class Completeness(ContractModel):
    """Completeness decision over required shards and artifacts."""

    complete: StrictBool
    missing_required: list[str]
    reasons: list[str]


class EvidenceBundle(ContractModel):
    """Integrity-protected index of execution results and provenance."""

    schema_version: ContractVersion
    evidence_id: Identifier
    instance_id: Identifier
    run_id: Identifier
    attempt: JsonInt = Field(ge=1)
    run_spec_sha256: Sha256Digest
    status: RunStatus
    shards: list[ShardResult] = Field(min_length=1)
    artifacts: list[ArtifactManifest]
    environment: EvidenceEnvironment
    started_at: UtcTimestamp
    ended_at: UtcTimestamp | None
    completeness: Completeness
    bundle_sha256: Sha256Digest

    @model_validator(mode="after")
    def _check_completeness(self) -> EvidenceBundle:
        if self.ended_at and parse_utc_timestamp(self.ended_at) < parse_utc_timestamp(
            self.started_at
        ):
            msg = "ended_at must be greater than or equal to started_at"
            raise ValueError(msg)
        all_artifacts = all(s.required_artifacts_present for s in self.shards)
        all_passed = all(
            s.terminal_classification == ShardStatus.PASSED for s in self.shards
        )
        if self.completeness.complete and (
            self.completeness.missing_required or not all_artifacts or not self.ended_at
        ):
            msg = "complete evidence requires all artifacts present and ended_at"
            raise ValueError(msg)
        if self.status == RunStatus.PASSED and (
            not self.completeness.complete or not all_passed
        ):
            msg = "passed status requires complete evidence and all shards passed"
            raise ValueError(msg)
        return self


class QualityGate(ContractModel):
    """Independent acceptance gate result."""

    gate_id: str = Field(min_length=1)
    status: Literal["pending", "passed", "failed", "waived"]
    evidence_ref: str | None
    evaluator_version: SemVer


class ReviewerDecision(ContractModel):
    """Immutable reviewer decision."""

    reviewer: str = Field(min_length=1)
    decision: Literal["approved", "rejected", "changes_requested"]
    reason: str = Field(min_length=1)
    decided_at: UtcTimestamp


class Proposal(ContractModel):
    """Reviewable patch, finding, or recommendation linked to evidence."""

    schema_version: ContractVersion
    proposal_id: Identifier
    instance_id: Identifier
    run_id: Identifier
    proposal_type: Literal["patch", "finding", "recommendation", "reproduction"]
    context_bundle_sha256: Sha256Digest
    evidence_ids: list[Identifier] = Field(min_length=1)
    content_ref: str = Field(min_length=1)
    uncertainty: list[str]
    quality_gates: list[QualityGate]
    status: Literal[
        "draft",
        "validated",
        "qualified",
        "accepted",
        "rejected",
        "promoted",
        "quarantined",
    ]
    write_scope: WriteScope
    reviewer_decisions: list[ReviewerDecision]

    @model_validator(mode="after")
    def _check_gates_and_acceptance(self) -> Proposal:
        if self.status in ("qualified", "accepted", "promoted") and (
            not self.quality_gates
            or any(g.status not in ("passed", "waived") for g in self.quality_gates)
        ):
            msg = f"{self.status} proposal requires all quality gates passed"
            raise ValueError(msg)
        if self.status in ("accepted", "promoted") and not any(
            d.decision == "approved" for d in self.reviewer_decisions
        ):
            msg = f"{self.status} proposal requires an approving reviewer decision"
            raise ValueError(msg)
        return self


class KnowledgeProvenance(ContractModel):
    """Source and connector lineage for a knowledge record."""

    source: str = Field(min_length=1)
    source_version: str = Field(min_length=1)
    connector_version: SemVer
    evidence_ref: str | None = None


class KnowledgeLink(ContractModel):
    """Typed relationship to another knowledge record."""

    relationship: Literal[
        "depends_on", "contradicts", "supports", "supersedes", "derived_from"
    ]
    knowledge_id: Identifier


class SupersedesRef(ContractModel):
    """Reference to a superseded knowledge record version."""

    knowledge_id: Identifier
    version: JsonInt = Field(ge=1)


class KnowledgeRecord(ContractModel):
    """Internal instance-local knowledge record."""

    schema_version: ContractVersion
    knowledge_id: Identifier
    instance_id: Identifier
    version: JsonInt = Field(ge=1)
    record_group: Literal["domain", "technical", "qe_practice", "signals", "outcomes"]
    knowledge_kind: Literal["curated", "episodic", "candidate", "consultancy_heuristic"]
    verification_state: Literal[
        "unverified", "verified", "disputed", "expired", "superseded"
    ]
    provenance: list[KnowledgeProvenance] = Field(min_length=1)
    observed_at: UtcTimestamp
    valid_from: UtcTimestamp
    valid_to: UtcTimestamp | None
    confidence: float = Field(ge=0, le=1, strict=True)
    owner: str = Field(min_length=1)
    classification: DataClassification
    retention: str = Field(min_length=1)
    links: list[KnowledgeLink]
    content_ref: str = Field(min_length=1)
    supersedes: SupersedesRef | None

    @model_validator(mode="after")
    def _check_stewardship(self) -> KnowledgeRecord:
        if self.valid_to and parse_utc_timestamp(self.valid_to) <= parse_utc_timestamp(
            self.valid_from
        ):
            msg = "valid_to must be after valid_from"
            raise ValueError(msg)
        if self.supersedes and self.supersedes.knowledge_id == self.knowledge_id:
            msg = "KnowledgeRecord cannot supersede itself"
            raise ValueError(msg)
        if self.knowledge_kind == "candidate" and self.verification_state == "verified":
            msg = "candidate KnowledgeRecord cannot be verified before promotion"
            raise ValueError(msg)
        return self
