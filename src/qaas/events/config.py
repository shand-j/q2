"""Versioned deterministic event-routing policy and schedule configuration."""

from __future__ import annotations

from typing import Literal

from pydantic import Field, model_validator

from qaas.contracts.common import (
    ContractModel,
    DataClassification,
    EnvironmentClass,
    Identifier,
    JsonInt,
    SemVer,
)
from qaas.contracts.models import InstanceConfig
from qaas.events.errors import EventScopeDeniedError
from qaas.events.providers import EventSourceConnection

DETERMINISTIC_M2_ACTIONS = frozenset({"run_deterministic_tests"})

DEFAULT_RUNNER_BY_WORKLOAD: dict[str, tuple[str, ...]] = {
    "unit": ("unit-pytest", "unit-python", "unit"),
    "integration": ("integration", "unit-pytest", "unit-python"),
    "api_contract": ("api-contract", "unit-pytest", "unit-python"),
    "browser_e2e": ("browser-playwright", "browser", "playwright"),
    "performance": ("performance", "load"),
    "security": ("security", "unit-pytest", "unit-python"),
}


class ActionMapping(ContractModel):
    """Deterministic mapping from a verified provider event to a factory intent.

    The mapping key is ``(provider_event, provider_action)`` configured by the
    instance operator; free-text fields inside event payloads (PR titles, issue
    bodies, commit messages, labels) are never consulted for authorization.
    """

    provider_event: str = Field(min_length=1, max_length=128)
    provider_action: str = Field(default="", max_length=128)
    event_type: str = Field(min_length=1, max_length=128)
    requested_action: str = Field(min_length=1, max_length=128)
    intent_type: str = Field(default="deterministic_test", min_length=1, max_length=64)
    playbook: str = Field(default="deterministic-unit", min_length=1, max_length=128)
    workload: str = Field(default="unit", min_length=1, max_length=64)
    runner_profile_id: str | None = Field(default=None, min_length=1, max_length=128)
    environment_class: EnvironmentClass = EnvironmentClass.EPHEMERAL_NONPROD
    data_classification: DataClassification = DataClassification.INTERNAL
    shard_limit: JsonInt = Field(default=1, ge=1, le=16)
    max_concurrent_runs: JsonInt = Field(default=1, ge=1, le=16)


class ScheduleSpec(ContractModel):
    """Deterministic schedule definition bound to an instance source."""

    schedule_id: str = Field(min_length=1, max_length=128)
    connection_id: str = Field(min_length=1, max_length=128)
    repository_or_project: str = Field(min_length=1, max_length=512)
    requested_action: str = Field(default="run_deterministic_tests", min_length=1)
    cron: str | None = Field(default=None, min_length=1, max_length=128)
    interval_seconds: JsonInt | None = Field(default=None, ge=1)
    environment_class: EnvironmentClass = EnvironmentClass.EPHEMERAL_NONPROD
    enabled: bool = True


class RateLimitPolicy(ContractModel):
    """Per-source token bucket and sliding-window ceiling."""

    burst_capacity: JsonInt = Field(default=20, ge=1, le=10000)
    refill_per_second: float = Field(default=5.0, ge=0.0, le=10000.0)
    window_seconds: JsonInt = Field(default=10, ge=1, le=3600)
    max_events_per_window: JsonInt = Field(default=50, ge=1, le=100000)
    instance_max_events_per_window: JsonInt = Field(default=200, ge=1, le=100000)
    on_exceed: Literal["group", "queue", "reject"] = "group"


class StormPolicy(ContractModel):
    """Event-storm grouping dimensions and per-group concurrency ceilings."""

    enabled: bool = True
    group_by: tuple[
        Literal[
            "incident",
            "deployment",
            "pull_request",
            "revision",
            "failure_signature",
            "repository",
        ],
        ...,
    ] = ("incident", "deployment", "revision", "failure_signature", "repository")
    window_seconds: float = Field(default=60.0, gt=0.0, le=86400.0)
    max_runs_per_group: JsonInt = Field(default=1, ge=1, le=64)
    max_grouped_events: JsonInt = Field(default=500, ge=1, le=100000)


class RevisionPolicy(ContractModel):
    """Out-of-order pull-request / CI revision handling."""

    out_of_order: Literal["suppress", "dead_letter", "allow"] = "suppress"


class EventPolicyBundle(ContractModel):
    """Immutable, versioned event-to-intent policy for one engagement instance."""

    policy_version: SemVer = "1.1.0"
    instance_id: Identifier
    mappings: tuple[ActionMapping, ...] = ()
    schedules: tuple[ScheduleSpec, ...] = ()
    allowed_environments: tuple[EnvironmentClass, ...] = (
        EnvironmentClass.EPHEMERAL_NONPROD,
        EnvironmentClass.INSTANCE_LOCAL_INTEGRATION,
        EnvironmentClass.STAGING,
        EnvironmentClass.SYNTHETIC,
    )
    allowed_data_classifications: tuple[DataClassification, ...] = (
        DataClassification.SYNTHETIC,
        DataClassification.INTERNAL,
    )
    rate_limit: RateLimitPolicy = Field(default_factory=RateLimitPolicy)
    storm: StormPolicy = Field(default_factory=StormPolicy)
    revision_policy: RevisionPolicy = Field(default_factory=RevisionPolicy)
    max_outbox_attempts: JsonInt = Field(default=5, ge=1, le=50)
    outbox_concurrency: JsonInt = Field(default=4, ge=1, le=32)

    @model_validator(mode="after")
    def _unique_mappings(self) -> EventPolicyBundle:
        keys = [(m.provider_event, m.provider_action) for m in self.mappings]
        if len(keys) != len(set(keys)):
            msg = "duplicate (provider_event, provider_action) mapping in policy bundle"
            raise ValueError(msg)
        schedule_ids = [s.schedule_id for s in self.schedules]
        if len(schedule_ids) != len(set(schedule_ids)):
            msg = "duplicate schedule_id in policy bundle"
            raise ValueError(msg)
        return self

    def find_mapping(
        self, provider_event: str, provider_action: str
    ) -> ActionMapping | None:
        """Return the exact or wildcard deterministic mapping for an event."""
        fallback: ActionMapping | None = None
        for mapping in self.mappings:
            if mapping.provider_event != provider_event:
                continue
            if mapping.provider_action == provider_action:
                return mapping
            if mapping.provider_action == "*":
                fallback = mapping
        return fallback


def default_action_mappings() -> tuple[ActionMapping, ...]:
    """Return the built-in deterministic M2 mappings for supported providers."""
    return (
        ActionMapping(
            provider_event="pull_request",
            provider_action="opened",
            event_type="pull_request.opened",
            requested_action="run_deterministic_tests",
            workload="unit",
        ),
        ActionMapping(
            provider_event="pull_request",
            provider_action="synchronize",
            event_type="pull_request.synchronize",
            requested_action="run_deterministic_tests",
            workload="unit",
        ),
        ActionMapping(
            provider_event="pull_request",
            provider_action="reopened",
            event_type="pull_request.reopened",
            requested_action="run_deterministic_tests",
            workload="unit",
        ),
        ActionMapping(
            provider_event="pull_request",
            provider_action="ready_for_review",
            event_type="pull_request.ready_for_review",
            requested_action="run_deterministic_tests",
            workload="unit",
        ),
        ActionMapping(
            provider_event="pull_request",
            provider_action="closed",
            event_type="pull_request.closed",
            requested_action="run_deterministic_tests",
            workload="unit",
        ),
        ActionMapping(
            provider_event="push",
            provider_action="",
            event_type="push",
            requested_action="run_deterministic_tests",
            workload="unit",
        ),
        ActionMapping(
            provider_event="workflow_run",
            provider_action="completed",
            event_type="ci.completed",
            requested_action="run_deterministic_tests",
            workload="unit",
        ),
        ActionMapping(
            provider_event="check_run",
            provider_action="completed",
            event_type="ci.completed",
            requested_action="run_deterministic_tests",
            workload="unit",
        ),
        ActionMapping(
            provider_event="deployment",
            provider_action="",
            event_type="deployment.created",
            requested_action="run_deterministic_tests",
            workload="unit",
        ),
        ActionMapping(
            provider_event="deployment_status",
            provider_action="success",
            event_type="deployment.completed",
            requested_action="run_deterministic_tests",
            workload="unit",
        ),
        ActionMapping(
            provider_event="deployment_status",
            provider_action="failure",
            event_type="deployment.failed",
            requested_action="run_deterministic_tests",
            workload="unit",
        ),
        ActionMapping(
            provider_event="generic",
            provider_action="ci.completed",
            event_type="ci.completed",
            requested_action="run_deterministic_tests",
            workload="unit",
        ),
        ActionMapping(
            provider_event="generic",
            provider_action="ci.failed",
            event_type="ci.failed",
            requested_action="run_deterministic_tests",
            workload="unit",
        ),
        ActionMapping(
            provider_event="generic",
            provider_action="deployment.completed",
            event_type="deployment.completed",
            requested_action="run_deterministic_tests",
            workload="unit",
        ),
        ActionMapping(
            provider_event="generic",
            provider_action="deployment.failed",
            event_type="deployment.failed",
            requested_action="run_deterministic_tests",
            workload="unit",
        ),
        ActionMapping(
            provider_event="generic",
            provider_action="incident.opened",
            event_type="incident.opened",
            requested_action="run_deterministic_tests",
            workload="unit",
        ),
        ActionMapping(
            provider_event="generic",
            provider_action="incident.updated",
            event_type="incident.updated",
            requested_action="run_deterministic_tests",
            workload="unit",
        ),
        ActionMapping(
            provider_event="generic",
            provider_action="incident.resolved",
            event_type="incident.resolved",
            requested_action="run_deterministic_tests",
            workload="unit",
        ),
        ActionMapping(
            provider_event="schedule",
            provider_action="triggered",
            event_type="schedule.triggered",
            requested_action="run_deterministic_tests",
            workload="unit",
        ),
        ActionMapping(
            provider_event="manual",
            provider_action="requested",
            event_type="manual.requested",
            requested_action="run_deterministic_tests",
            workload="unit",
        ),
        ActionMapping(
            provider_event="cdevents",
            provider_action="dev.cdevents.scm.pull-request.opened.v1",
            event_type="pull_request.opened",
            requested_action="run_deterministic_tests",
            workload="unit",
        ),
        ActionMapping(
            provider_event="cdevents",
            provider_action="dev.cdevents.scm.pull-request.updated.v1",
            event_type="pull_request.synchronize",
            requested_action="run_deterministic_tests",
            workload="unit",
        ),
        ActionMapping(
            provider_event="cdevents",
            provider_action="dev.cdevents.scm.commit.pushed.v1",
            event_type="push",
            requested_action="run_deterministic_tests",
            workload="unit",
        ),
        ActionMapping(
            provider_event="cdevents",
            provider_action="dev.cdevents.ci.pipeline-run.finished.v1",
            event_type="ci.completed",
            requested_action="run_deterministic_tests",
            workload="unit",
        ),
        ActionMapping(
            provider_event="cdevents",
            provider_action="dev.cdevents.cd.deployment.finished.v1",
            event_type="deployment.completed",
            requested_action="run_deterministic_tests",
            workload="unit",
        ),
        ActionMapping(
            provider_event="cdevents",
            provider_action="dev.cdevents.incident.opened.v1",
            event_type="incident.opened",
            requested_action="run_deterministic_tests",
            workload="unit",
        ),
        ActionMapping(
            provider_event="cdevents",
            provider_action="dev.cdevents.incident.resolved.v1",
            event_type="incident.resolved",
            requested_action="run_deterministic_tests",
            workload="unit",
        ),
    )


def build_default_policy_bundle(
    config: InstanceConfig,
    connections: dict[str, EventSourceConnection] | None = None,
) -> EventPolicyBundle:
    """Derive a fail-closed deterministic M2 policy bundle from ``InstanceConfig``.

    ``event_activation`` must be explicitly enabled for the M2 milestone; agent
    authoring and inference remain fail-closed regardless of bundle overrides.
    """
    if config.feature_flags.agent_authoring:
        msg = "agent_authoring must remain false in M0/M1/M2"
        raise EventScopeDeniedError(msg)
    if (
        config.inference_profile.enabled
        or config.inference_profile.fallback_policy != "fail_closed"
    ):
        msg = "inference must remain disabled with fail_closed fallback"
        raise EventScopeDeniedError(msg)
    if not config.feature_flags.event_activation:
        msg = "feature_flags.event_activation is false for this instance"
        raise EventScopeDeniedError(msg)

    known_workloads: dict[str, str] = {
        p.workload: p.profile_id for p in config.runner_profiles
    }
    allowed_actions = {
        action
        for source in config.sources
        for action in (source.allowed_actions or ["run_deterministic_tests"])
    }
    allowed_event_types = {
        event_type
        for source in config.sources
        for event_type in (source.allowed_events or [])
    }
    mappings: list[ActionMapping] = []
    for mapping in default_action_mappings():
        if allowed_event_types and mapping.event_type not in allowed_event_types:
            continue
        if mapping.requested_action not in allowed_actions:
            continue
        runner_id = known_workloads.get(mapping.workload)
        if runner_id is None:
            continue
        mappings.append(mapping)

    schedules = tuple(
        ScheduleSpec(
            schedule_id=source.source_id,
            connection_id=source.source_id,
            repository_or_project=source.repository_or_project,
            requested_action=(
                (source.allowed_actions or ["run_deterministic_tests"])[0]
            ),
        )
        for source in config.sources
        if source.kind == "schedule"
    )
    return EventPolicyBundle(
        policy_version=config.profile_version,
        instance_id=config.instance_id,
        mappings=tuple(mappings),
        schedules=schedules,
    )


__all__ = [
    "ActionMapping",
    "EventPolicyBundle",
    "RateLimitPolicy",
    "RevisionPolicy",
    "ScheduleSpec",
    "StormPolicy",
    "build_default_policy_bundle",
    "default_action_mappings",
]
