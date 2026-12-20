"""Deterministic event-to-intent authorization and canonical RunSpec compilation."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Literal

from pydantic import Field

from qaas.contracts.adapter_spi import (
    Deadline,
    IdempotencyIdentity,
    StartRequest,
)
from qaas.contracts.canonical import canonical_sha256, run_spec_sha256, sha256_hex
from qaas.contracts.common import (
    CONTRACT_VERSION,
    ContractModel,
    EnvironmentClass,
    NetworkIsolation,
)
from qaas.contracts.models import (
    EventEnvelope,
    InstanceConfig,
    PolicyDecision,
    ProfileRef,
    RunEnvironment,
    RunnerProfile,
    RunResources,
    RunSource,
    RunSpec,
    WriteScope,
)
from qaas.events.config import (
    DETERMINISTIC_M2_ACTIONS,
    ActionMapping,
    EventPolicyBundle,
)
from qaas.events.errors import EventMappingError
from qaas.events.normalize import subject_identity_key
from qaas.events.providers import EventSourceConnection
from qaas.orchestration.models import Clock, SystemClock, deterministic_id, parse_iso

_GIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")

Disposition = Literal["allow", "reject", "dead_letter", "suppress_stale"]


class SubjectRevisionState(ContractModel):
    """Latest observed revision watermark for a pull-request or CI subject."""

    revision: str = Field(min_length=1, max_length=64)
    observed_at: str = Field(min_length=1, max_length=40)
    event_id: str = Field(min_length=1, max_length=64)


class PolicyEvaluation(ContractModel):
    """Deterministic policy verdict for an accepted or replayed event."""

    disposition: Disposition
    reason_code: str = Field(min_length=1, max_length=128)
    reason_detail: str = Field(min_length=1, max_length=512)
    retryable: bool = False
    mapping: ActionMapping | None = None


class EventPolicyEngine:
    """Evaluates instance allowlists and compiles deterministic RunSpec intents."""

    def __init__(
        self,
        *,
        instance_config: InstanceConfig,
        bundle: EventPolicyBundle,
        connections: Mapping[str, EventSourceConnection],
        clock: Clock | None = None,
    ) -> None:
        """Bind the policy engine to one instance's config and policy bundle."""
        if bundle.instance_id != instance_config.instance_id:
            msg = "policy bundle instance_id does not match InstanceConfig"
            raise ValueError(msg)
        self.instance_config = instance_config
        self.bundle = bundle
        self.connections = connections
        self.clock = clock or SystemClock()

    def evaluate(
        self,
        envelope: EventEnvelope,
        *,
        latest_revision: SubjectRevisionState | None = None,
    ) -> PolicyEvaluation:
        """Authorize an event against current allowlists and revision watermarks."""
        iid = self.instance_id
        if envelope.instance_id != iid:
            return PolicyEvaluation(
                disposition="reject",
                reason_code="cross_instance_event",
                reason_detail="event instance_id does not match this engagement",
            )
        if self.instance_config.feature_flags.agent_authoring:
            return PolicyEvaluation(
                disposition="reject",
                reason_code="agent_authoring_forbidden",
                reason_detail="agent_authoring must remain false",
            )
        if (
            self.instance_config.inference_profile.enabled
            or self.instance_config.inference_profile.fallback_policy != "fail_closed"
        ):
            return PolicyEvaluation(
                disposition="reject",
                reason_code="inference_fail_closed",
                reason_detail=(
                    "inference must remain disabled with fail_closed fallback"
                ),
            )
        if not self.instance_config.feature_flags.event_activation:
            return PolicyEvaluation(
                disposition="reject",
                reason_code="event_activation_disabled",
                reason_detail="feature_flags.event_activation is false",
            )
        connection = self.connections.get(envelope.source.connection_id)
        if connection is None or connection.instance_id != iid:
            return PolicyEvaluation(
                disposition="reject",
                reason_code="unknown_connection",
                reason_detail="source connection is not allowlisted for this instance",
            )
        if not connection.enabled:
            return PolicyEvaluation(
                disposition="reject",
                reason_code="source_disabled",
                reason_detail="source connection is disabled by kill switch",
                retryable=True,
            )
        if envelope.source.instance_id and envelope.source.instance_id != iid:
            return PolicyEvaluation(
                disposition="reject",
                reason_code="cross_instance_source",
                reason_detail="source.instance_id crosses engagement boundary",
            )
        if envelope.source.repository_or_project != connection.repository_or_project:
            return PolicyEvaluation(
                disposition="reject",
                reason_code="repository_out_of_scope",
                reason_detail=(
                    "repository_or_project is not allowlisted on this connection"
                ),
            )
        if (
            connection.project
            and self.instance_config.hosting.project
            and connection.project != self.instance_config.hosting.project
        ):
            return PolicyEvaluation(
                disposition="reject",
                reason_code="project_out_of_scope",
                reason_detail="source project does not match engagement project",
            )
        if (
            connection.allowed_events
            and envelope.event_type not in connection.allowed_events
        ):
            return PolicyEvaluation(
                disposition="reject",
                reason_code="event_type_out_of_scope",
                reason_detail="event_type is not in the connection allowed_events list",
            )

        mapping = self.bundle.find_mapping(
            _provider_event_of(envelope), _provider_action_of(envelope)
        )
        if mapping is None:
            return PolicyEvaluation(
                disposition="dead_letter",
                reason_code="unmapped_event",
                reason_detail="no deterministic action mapping for this event",
                retryable=True,
            )
        if envelope.subject.environment:
            try:
                EnvironmentClass(envelope.subject.environment.strip().lower())
            except ValueError:
                return PolicyEvaluation(
                    disposition="dead_letter",
                    reason_code="environment_not_allowed",
                    reason_detail=(
                        "target environment is not an allowed non-production class"
                    ),
                    retryable=False,
                )
        requested_action = envelope.normalized_intent.requested_action
        if (
            requested_action != mapping.requested_action
            or requested_action not in DETERMINISTIC_M2_ACTIONS
            or (
                bool(connection.allowed_actions)
                and (
                    mapping.requested_action not in connection.allowed_actions
                    or requested_action not in connection.allowed_actions
                )
            )
        ):
            is_direct_api = envelope.event_type in (
                "manual.requested",
                "schedule.triggered",
            )
            return PolicyEvaluation(
                disposition="reject" if is_direct_api else "dead_letter",
                reason_code="action_not_allowed",
                reason_detail="normalized action is not allowlisted for this source",
                retryable=not is_direct_api,
            )
        environment = self._resolve_environment(envelope, mapping)
        if environment not in self.bundle.allowed_environments:
            return PolicyEvaluation(
                disposition="dead_letter",
                reason_code="environment_not_allowed",
                reason_detail=(
                    "target environment class is not allowed by current policy"
                ),
                retryable=True,
            )
        if environment not in connection.allowed_environments:
            return PolicyEvaluation(
                disposition="dead_letter",
                reason_code="environment_not_allowed",
                reason_detail=(
                    "target environment class is not allowed on this connection"
                ),
                retryable=True,
            )
        if mapping.data_classification not in self.bundle.allowed_data_classifications:
            return PolicyEvaluation(
                disposition="dead_letter",
                reason_code="data_classification_not_allowed",
                reason_detail="payload classification is not allowed by data policy",
                retryable=False,
            )
        if (
            mapping.data_classification
            not in self.instance_config.data_policy.allowed_classifications
        ):
            return PolicyEvaluation(
                disposition="dead_letter",
                reason_code="data_classification_not_allowed",
                reason_detail="payload classification is rejected by InstanceConfig",
                retryable=False,
            )
        try:
            self._select_runner_profile(mapping)
            self._require_revision(envelope)
        except EventMappingError as exc:
            return PolicyEvaluation(
                disposition="dead_letter",
                reason_code="mapping_failed",
                reason_detail=str(exc)[:512],
                retryable=True,
            )

        stale = self._is_stale_revision(envelope, latest_revision)
        if stale and self.bundle.revision_policy.out_of_order == "suppress":
            return PolicyEvaluation(
                disposition="suppress_stale",
                reason_code="stale_revision",
                reason_detail="older pull-request revision superseded by newer head",
                retryable=False,
            )
        if stale and self.bundle.revision_policy.out_of_order == "dead_letter":
            return PolicyEvaluation(
                disposition="dead_letter",
                reason_code="stale_revision",
                reason_detail="older pull-request revision superseded by newer head",
                retryable=False,
            )
        return PolicyEvaluation(
            disposition="allow",
            reason_code="allowed",
            reason_detail="event matches deterministic policy allowlists",
            mapping=mapping,
        )

    @property
    def instance_id(self) -> str:
        """Return the owning engagement instance identifier."""
        return self.instance_config.instance_id

    def _is_stale_revision(
        self,
        envelope: EventEnvelope,
        latest: SubjectRevisionState | None,
    ) -> bool:
        if latest is None or envelope.subject.pull_request is None:
            return False
        incoming_rev = (envelope.subject.revision or "").lower()
        latest_rev = latest.revision.lower()
        if incoming_rev == latest_rev:
            return False
        authoritative = envelope.normalized_intent.parameters.get(
            "observed_at_authoritative", True
        )
        if authoritative is False:
            return True
        return parse_iso(envelope.observed_at) <= parse_iso(latest.observed_at)

    def _resolve_environment(
        self, envelope: EventEnvelope, mapping: ActionMapping
    ) -> EnvironmentClass:
        raw = (envelope.subject.environment or "").strip().lower()
        if not raw:
            return mapping.environment_class
        try:
            requested = EnvironmentClass(raw)
        except ValueError:
            return mapping.environment_class
        return requested

    def _select_runner_profile(self, mapping: ActionMapping) -> RunnerProfile:
        profiles = self.instance_config.runner_profiles
        if mapping.runner_profile_id:
            for profile in profiles:
                if profile.profile_id == mapping.runner_profile_id:
                    return profile
            msg = f"configured runner profile not found: {mapping.runner_profile_id}"
            raise EventMappingError(msg)
        for profile in profiles:
            if profile.workload == mapping.workload:
                return profile
        msg = f"no runner profile configured for workload: {mapping.workload}"
        raise EventMappingError(msg)

    @staticmethod
    def _require_revision(envelope: EventEnvelope) -> str:
        revision = (envelope.subject.revision or "").lower()
        if not _GIT_SHA_RE.match(revision):
            msg = "event subject requires a 40-character lowercase git revision"
            raise EventMappingError(msg)
        return revision

    def compile_run_spec(
        self,
        envelope: EventEnvelope,
        mapping: ActionMapping,
    ) -> RunSpec:
        """Compile a canonical deterministic ``RunSpec`` for an allowed event."""
        if mapping.data_classification.value not in ("synthetic", "internal"):
            msg = "RunSpec data_class must be synthetic or internal"
            raise EventMappingError(msg)
        revision = self._require_revision(envelope)
        profile = self._select_runner_profile(mapping)
        environment = self._resolve_environment(envelope, mapping)
        intent_id = envelope.normalized_intent.intent_id
        idempotency_key = f"{self.instance_id}:{intent_id}:event-v1"
        run_id = deterministic_id("run", self.instance_id, intent_id, idempotency_key)
        profile_digest = canonical_sha256(profile.model_dump(mode="json"))
        quotas = self.instance_config.execution_policy.quotas
        shard_limit = max(1, min(mapping.shard_limit, quotas.max_concurrent_sandboxes))
        isolation = (
            profile.network_isolation
            if profile.network_isolation
            == self.instance_config.network_policy.sandbox_profile
            else NetworkIsolation.ISOLATED
        )
        policy_version = self.bundle.policy_version
        return RunSpec(
            schema_version=CONTRACT_VERSION,
            instance_id=self.instance_id,
            event_id=envelope.event_id,
            intent_id=intent_id,
            run_id=run_id,
            idempotency_key=idempotency_key,
            playbook=mapping.playbook,
            source=RunSource(
                repository=envelope.source.repository_or_project,
                revision=revision,
                project=self.instance_config.hosting.project,
                instance_id=self.instance_id,
            ),
            authoring_profile=None,
            execution_profile=ProfileRef(
                profile_id=profile.profile_id,
                version=profile.version,
                sha256=profile_digest,
            ),
            acceptance_profile=ProfileRef(
                profile_id="unit-deterministic-gate",
                version="1.0.0",
            ),
            environment=RunEnvironment.model_validate(
                {
                    "class": environment,
                    "data_class": mapping.data_classification,
                    "egress_policy_ref": profile.egress_policy_ref,
                    "region": self.instance_config.hosting.region,
                    "network_isolation": isolation,
                    "resource_size": profile.resource_size,
                    "sandbox_profile": isolation,
                }
            ),
            resources=RunResources(
                deadline_seconds=min(
                    profile.timeout_seconds,
                    self.instance_config.execution_policy.timeout_seconds,
                ),
                max_repair_iterations=0,
                model_budget_usd=0,
                max_concurrent_shards=shard_limit,
            ),
            write_scope=WriteScope(type="report_only", allowed_paths=[]),
            runner_image_digest=profile.image_digest,
            policy_ref=f"qaas://policy-bundles/event-gateway@v{policy_version}",
            policy=PolicyDecision(
                decision="allow",
                policy_version=policy_version,
                checked_by="qaas-event-policy",
                checked_at=self.clock.now_iso(),
            ),
        )

    def compile_start_request(
        self,
        envelope: EventEnvelope,
        mapping: ActionMapping,
    ) -> StartRequest:
        """Compile the strict PRD-001 ``OrchestrationAdapter.start`` request."""
        spec = self.compile_run_spec(envelope, mapping)
        return StartRequest(
            contract_version=CONTRACT_VERSION,
            identity=IdempotencyIdentity(
                instance_id=self.instance_id,
                run_id=spec.run_id,
                attempt=1,
                idempotency_key=spec.idempotency_key,
                request_sha256=run_spec_sha256(spec),
            ),
            deadline=Deadline(
                timeout_seconds=min(
                    300, self.instance_config.execution_policy.timeout_seconds
                )
            ),
            payload={
                "intent_id": spec.intent_id,
                "run_spec": spec.canonical_wire_dict(),
            },
        )


def _provider_event_of(envelope: EventEnvelope) -> str:
    provider = envelope.normalized_intent.parameters.get("provider_event")
    if isinstance(provider, str) and provider:
        return provider
    if envelope.event_type.startswith("pull_request."):
        return "pull_request"
    if envelope.event_type in ("ci.completed", "ci.failed"):
        return "workflow_run"
    if envelope.event_type.startswith("deployment."):
        return "deployment_status"
    if envelope.event_type == "push":
        return "push"
    if envelope.event_type.startswith("schedule."):
        return "schedule"
    if envelope.event_type.startswith("manual."):
        return "manual"
    return "generic"


def _provider_action_of(envelope: EventEnvelope) -> str:
    action = envelope.normalized_intent.parameters.get("provider_action")
    if isinstance(action, str):
        return action
    if envelope.event_type.startswith("pull_request."):
        return envelope.event_type.split(".", 1)[1]
    if envelope.event_type == "workflow_run":
        return "completed"
    if envelope.event_type in ("ci.completed", "ci.failed"):
        return "completed"
    if envelope.event_type.startswith("deployment."):
        return envelope.event_type.split(".", 1)[1]
    if envelope.event_type == "push":
        return ""
    if envelope.event_type.startswith("schedule."):
        return "triggered"
    if envelope.event_type.startswith("manual."):
        return "requested"
    return envelope.event_type


def deterministic_group_id(instance_id: str, group_key: str, window_start: str) -> str:
    """Derive the deterministic storm-group identifier for a window."""
    return deterministic_id("storm", instance_id, sha256_hex(group_key), window_start)


__all__ = [
    "EventPolicyEngine",
    "PolicyEvaluation",
    "SubjectRevisionState",
    "deterministic_group_id",
    "subject_identity_key",
]
