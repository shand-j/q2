"""Pydantic models for the PRD-008 inference adapter."""

from __future__ import annotations

from enum import StrEnum
from typing import Any
from urllib.parse import urlparse, urlunparse

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from qaas.contracts.common import DataClassification, SecretRef, UriString


class RouteKind(StrEnum):
    """Distinct inference route kinds owned by the profile."""

    CHAT = "chat"
    EMBEDDING = "embedding"


class FinishClass(StrEnum):
    """Classified outcome of an inference call."""

    SUCCESS = "success"
    TIMEOUT = "timeout"
    THROTTLE = "throttle"
    MALFORMED_RESPONSE = "malformed_response"
    CONTENT_REJECTION = "content_rejection"
    PROVIDER_FAILURE = "provider_failure"
    KILLED = "killed"
    BUDGET_EXCEEDED = "budget_exceeded"
    SECURITY_DENIAL = "security_denial"


class BudgetScope(StrEnum):
    """Budget ceiling scopes enforced by the adapter."""

    TASK = "task"
    RUN = "run"
    INSTANCE_DAY = "instance_day"
    CAMPAIGN = "campaign"


class KillSwitchConfig(BaseModel):
    """Kill switches that disable inference without affecting deterministic work."""

    model_config = ConfigDict(extra="forbid")

    instance: bool = False
    task_types: set[str] = Field(default_factory=set)


class BudgetCeilings(BaseModel):
    """Token/cost/time ceilings for one budget scope."""

    model_config = ConfigDict(extra="forbid")

    max_tokens: int | None = Field(default=None, ge=0)
    max_cost_usd: float | None = Field(default=None, ge=0.0)
    max_time_seconds: float | None = Field(default=None, ge=0.0)


class RateCard(BaseModel):
    """Per-token cost schedule for a route."""

    model_config = ConfigDict(extra="forbid")

    input_token_cost_usd: float = Field(default=0.0, ge=0.0)
    output_token_cost_usd: float = Field(default=0.0, ge=0.0)
    embedding_token_cost_usd: float = Field(default=0.0, ge=0.0)


class ModelRoute(BaseModel):
    """A single approved chat or embedding route."""

    model_config = ConfigDict(extra="forbid")

    provider: str = Field(min_length=1)
    endpoint: UriString
    model: str = Field(min_length=1)
    credential_ref: SecretRef
    residency: str = Field(min_length=1)
    allowed_data_classes: list[DataClassification] = Field(min_length=1)
    timeout_seconds: float = Field(default=30.0, ge=1.0)
    max_retries: int = Field(default=2, ge=0)
    structured_output_enabled: bool = True
    embedding_dimensions: int | None = Field(default=None, ge=1)
    route_budget: BudgetCeilings | None = None
    rate_card: RateCard | None = None

    @model_validator(mode="after")
    def _route_declares_allowed_data_classes(self) -> ModelRoute:
        if not self.allowed_data_classes:
            msg = "route must declare at least one allowed data class"
            raise ValueError(msg)
        return self

    @field_validator("endpoint")
    @classmethod
    def _endpoint_must_not_contain_userinfo(cls, value: str) -> str:
        parsed = urlparse(value)
        if parsed.username is not None or parsed.password is not None:
            msg = "endpoint must not contain userinfo"
            raise ValueError(msg)
        return value

    @field_validator("endpoint")
    @classmethod
    def _endpoint_must_not_contain_query_or_fragment(cls, value: str) -> str:
        parsed = urlparse(value)
        if parsed.query or parsed.fragment:
            msg = "endpoint must not contain query or fragment"
            raise ValueError(msg)
        return value


class InferenceProfile(BaseModel):
    """Instance-owned inference policy."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(default="1.0.0", pattern=r"^1\.[0-9]+\.[0-9]+$")
    profile_version: str = Field(min_length=1)
    enabled: bool = False
    residency: str = Field(min_length=1)
    chat_route: ModelRoute | None = None
    embedding_route: ModelRoute | None = None
    fallback_policy: str = Field(default="fail_closed")
    allowed_data_classes: list[DataClassification] = Field(default_factory=list)
    budgets: dict[BudgetScope, BudgetCeilings] = Field(default_factory=dict)
    kill_switches: KillSwitchConfig = Field(default_factory=KillSwitchConfig)
    qualification_ref: str | None = None

    @model_validator(mode="after")
    def _fail_closed_only(self) -> InferenceProfile:
        if self.fallback_policy != "fail_closed":
            msg = "inference fallback_policy must be fail_closed"
            raise ValueError(msg)
        return self

    @model_validator(mode="after")
    def _enabled_profile_requires_routes(self) -> InferenceProfile:
        if self.enabled and (self.chat_route is None or self.embedding_route is None):
            msg = "enabled profile must declare both chat_route and embedding_route"
            raise ValueError(msg)
        return self


class StructuredOutputRequest(BaseModel):
    """Request for a bounded structured chat completion."""

    model_config = ConfigDict(extra="forbid")

    task_id: str = Field(min_length=1)
    run_id: str = Field(min_length=1)
    task_type: str = Field(min_length=1)
    context_bundle_digest: str | None = None
    data_class: DataClassification
    output_schema: dict[str, Any]
    messages: list[dict[str, Any]] = Field(default_factory=list)
    max_output_tokens: int = Field(default=2048, ge=1, le=65536)
    estimated_input_tokens: int = Field(default=0, ge=0)
    estimated_cost_usd: float = Field(default=0.0, ge=0.0)
    estimated_time_seconds: float = Field(default=1.0, ge=0.0)
    caller_endpoint: str | None = None
    caller_model: str | None = None
    caller_credential_ref: str | None = None


class StructuredOutputResult(BaseModel):
    """Result of a structured chat completion."""

    model_config = ConfigDict(extra="forbid")

    content: dict[str, Any] | None = None
    finish_class: FinishClass
    provider: str
    model: str
    route_kind: RouteKind
    input_tokens: int
    output_tokens: int
    cost_usd: float
    latency_seconds: float
    retry_count: int
    record_id: str
    profile_version: str


class EmbeddingRequest(BaseModel):
    """Request for embedding vectors."""

    model_config = ConfigDict(extra="forbid")

    task_id: str = Field(min_length=1)
    run_id: str = Field(min_length=1)
    task_type: str = Field(min_length=1)
    context_bundle_digest: str | None = None
    data_class: DataClassification
    texts: list[str] = Field(min_length=1)
    estimated_input_tokens: int = Field(default=0, ge=0)
    estimated_cost_usd: float = Field(default=0.0, ge=0.0)
    estimated_time_seconds: float = Field(default=1.0, ge=0.0)
    caller_endpoint: str | None = None
    caller_model: str | None = None
    caller_credential_ref: str | None = None


class EmbeddingResult(BaseModel):
    """Result of an embedding call."""

    model_config = ConfigDict(extra="forbid")

    vectors: list[list[float]] | None = None
    finish_class: FinishClass
    provider: str
    model: str
    route_kind: RouteKind
    input_tokens: int
    cost_usd: float
    latency_seconds: float
    retry_count: int
    record_id: str
    profile_version: str


class HealthStatus(BaseModel):
    """Adapter health report for one route."""

    model_config = ConfigDict(extra="forbid")

    route_kind: RouteKind
    healthy: bool
    reachable: bool
    authorized: bool
    reason: str | None = None


def sanitize_endpoint(url: str) -> str:
    """Return an endpoint safe for telemetry: no userinfo, query, or fragment."""
    parsed = urlparse(url)
    if parsed.username is not None or parsed.password is not None:
        msg = "endpoint must not contain userinfo"
        raise ValueError(msg)
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", "", ""))
