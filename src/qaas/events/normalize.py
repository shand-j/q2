"""Normalization of verified provider, CDEvents, schedule, manual, and poll events."""

from __future__ import annotations

from typing import Any

from pydantic import Field, ValidationError

from qaas.contracts.canonical import canonical_sha256, sha256_hex
from qaas.contracts.common import (
    CONTRACT_VERSION,
    ContractModel,
    DataClassification,
    Identifier,
    UtcTimestamp,
)
from qaas.contracts.models import (
    EventEnvelope,
    EventSource,
    EventSubject,
    EventVerification,
    NormalizedIntent,
)
from qaas.events.errors import (
    EventAuthenticationError,
    EventMappingError,
    EventPayloadValidationError,
)
from qaas.events.providers import EventSourceConnection, ExtractedDelivery, ProviderKind
from qaas.events.redaction import DEFAULT_REDACTOR
from qaas.events.verify import parse_event_timestamp
from qaas.orchestration.models import deterministic_id, to_utc_iso


class NormalizedEventData(ContractModel):
    """Minimal provider-neutral event fields extracted before policy evaluation."""

    provider_event: str = Field(min_length=1, max_length=128)
    provider_action: str = Field(default="", max_length=128)
    event_type: str = Field(min_length=1, max_length=128)
    repository_or_project: str = Field(min_length=1, max_length=512)
    subject: EventSubject = Field(default_factory=EventSubject)
    observed_at: UtcTimestamp
    observed_at_authoritative: bool = True
    clock_skew_clamped: bool = False
    failure_signature: str | None = Field(default=None, max_length=256)
    attributes: dict[str, str | int | float | bool | list[str] | None] = Field(
        default_factory=dict
    )


class ManualEventInput(ContractModel):
    """Authenticated consultant manual test-activation request."""

    connection_id: str = Field(min_length=1, max_length=128)
    repository_or_project: str = Field(min_length=1, max_length=512)
    revision: str = Field(min_length=7, max_length=64)
    requested_action: str = Field(default="run_deterministic_tests", min_length=1)
    environment: str | None = Field(default=None, min_length=1, max_length=128)
    pull_request: int | None = Field(default=None, ge=1)
    idempotency_key: str | None = Field(default=None, min_length=8, max_length=128)
    reason: str = Field(
        default="consultant manual activation", min_length=1, max_length=512
    )


class ScheduleTriggerInput(ContractModel):
    """Manual or timer trigger for a configured deterministic schedule."""

    trigger_id: str | None = Field(default=None, min_length=1, max_length=128)
    observed_at: UtcTimestamp | None = None
    revision: str | None = Field(default=None, min_length=7, max_length=64)
    environment: str | None = Field(default=None, min_length=1, max_length=128)
    reason: str = Field(default="schedule trigger", min_length=1, max_length=512)


def _require_mapping(value: Any, field: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        msg = f"missing or invalid object field: {field}"
        raise EventMappingError(msg)
    return value


def _require_str(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        msg = f"missing or invalid string field: {field}"
        raise EventMappingError(msg)
    return value.strip()


def _optional_str(value: Any) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


MAX_CLOCK_SKEW_SECONDS = 30.0


def _observed_iso(value: Any, fallback: str) -> tuple[str, bool, bool]:
    """Return ``(observed_at, authoritative, skew_clamped)`` with bounded skew."""
    raw = _optional_str(value)
    if raw is None:
        return fallback, False, False
    try:
        observed_dt = parse_event_timestamp(raw)
    except EventAuthenticationError as exc:
        msg = "embedded event timestamp is malformed"
        raise EventPayloadValidationError(msg) from exc
    received_dt = parse_event_timestamp(fallback)
    skew = (observed_dt - received_dt).total_seconds()
    if skew > MAX_CLOCK_SKEW_SECONDS:
        msg = "event observed_at exceeds permitted clock-skew tolerance"
        raise EventPayloadValidationError(msg)
    if skew > 0:
        return fallback, True, True
    return to_utc_iso(observed_dt), True, False


def _observed_fields(value: Any, fallback: str) -> dict[str, Any]:
    iso, authoritative, clamped = _observed_iso(value, fallback)
    return {
        "observed_at": iso,
        "observed_at_authoritative": authoritative,
        "clock_skew_clamped": clamped,
    }


def _pr_number_from_workflow_run(run: dict[str, Any]) -> int | None:
    prs = run.get("pull_requests")
    if isinstance(prs, list) and prs:
        first = prs[0]
        if isinstance(first, dict) and isinstance(first.get("number"), int):
            return int(first["number"])
    return None


def normalize_github_event(
    delivery: ExtractedDelivery,
    payload: dict[str, Any],
    *,
    received_at: str,
) -> NormalizedEventData:
    """Normalize a verified GitHub webhook payload."""
    provider_event = _require_str(delivery.provider_event, "X-GitHub-Event")
    repository = _require_str(
        _require_mapping(payload.get("repository"), "repository").get("full_name"),
        "repository.full_name",
    )
    if provider_event == "pull_request":
        action = _require_str(payload.get("action"), "action")
        pr = _require_mapping(payload.get("pull_request"), "pull_request")
        head = _require_mapping(pr.get("head"), "pull_request.head")
        revision = _require_str(head.get("sha"), "pull_request.head.sha")
        number = payload.get("number")
        if not isinstance(number, int) or isinstance(number, bool) or number < 1:
            msg = "pull_request number must be a positive integer"
            raise EventMappingError(msg)
        return NormalizedEventData(
            provider_event=provider_event,
            provider_action=action,
            event_type=f"pull_request.{action}",
            repository_or_project=repository,
            subject=EventSubject(revision=revision, pull_request=number),
            **_observed_fields(
                pr.get("updated_at") or pr.get("created_at"), received_at
            ),
            attributes={"pull_request": number, "revision": revision},
        )
    if provider_event in ("workflow_run", "check_run"):
        action = _require_str(payload.get("action"), "action")
        run = _require_mapping(
            payload.get("workflow_run") or payload.get("check_run"),
            "workflow_run",
        )
        revision = _require_str(run.get("head_sha"), "workflow_run.head_sha")
        conclusion = _optional_str(run.get("conclusion"))
        pipeline = _optional_str(run.get("name")) or str(run.get("id") or "pipeline")
        failure_signature = (
            f"ci:{pipeline}:{conclusion}"
            if conclusion in ("failure", "timed_out", "cancelled")
            else None
        )
        return NormalizedEventData(
            provider_event=provider_event,
            provider_action=action,
            event_type="ci.failed" if failure_signature else f"ci.{action}",
            repository_or_project=repository,
            subject=EventSubject(
                revision=revision,
                pipeline=pipeline,
                pull_request=_pr_number_from_workflow_run(run),
            ),
            **_observed_fields(run.get("updated_at"), received_at),
            failure_signature=failure_signature,
            attributes={"pipeline": pipeline, "conclusion": conclusion},
        )
    if provider_event in ("deployment", "deployment_status"):
        dep = _require_mapping(payload.get("deployment"), "deployment")
        raw_status = payload.get("deployment_status")
        status: dict[str, Any] = raw_status if isinstance(raw_status, dict) else {}
        action = (
            _optional_str(status.get("state"))
            or _optional_str(payload.get("action"))
            or "created"
        )
        environment = _optional_str(dep.get("environment"))
        deployment_id = str(dep.get("id") or "")
        if not deployment_id:
            msg = "deployment.id is required"
            raise EventMappingError(msg)
        revision = _require_str(dep.get("sha"), "deployment.sha")
        failure_signature = (
            f"deployment:{deployment_id}:{action}"
            if action in ("failure", "error")
            else None
        )
        return NormalizedEventData(
            provider_event=provider_event,
            provider_action=action,
            event_type=f"deployment.{action}",
            repository_or_project=repository,
            subject=EventSubject(
                revision=revision,
                deployment=deployment_id,
                environment=environment,
            ),
            **_observed_fields(
                status.get("updated_at")
                or dep.get("updated_at")
                or dep.get("created_at"),
                received_at,
            ),
            failure_signature=failure_signature,
            attributes={"deployment": deployment_id, "environment": environment},
        )
    if provider_event == "push":
        revision = _require_str(payload.get("after"), "after")
        raw_commit = payload.get("head_commit")
        head_commit: dict[str, Any] = raw_commit if isinstance(raw_commit, dict) else {}
        return NormalizedEventData(
            provider_event=provider_event,
            provider_action="",
            event_type="push",
            repository_or_project=repository,
            subject=EventSubject(revision=revision),
            **_observed_fields(head_commit.get("timestamp"), received_at),
            attributes={"revision": revision},
        )
    msg = f"unsupported GitHub event: {provider_event}"
    raise EventMappingError(msg)


def normalize_cdevents_event(
    payload: dict[str, Any],
    *,
    received_at: str,
) -> NormalizedEventData:
    """Normalize a CloudEvents 1.0 CDEvents payload into the canonical model."""
    cde_type = _require_str(payload.get("type"), "type")
    data = _require_mapping(payload.get("data"), "data")
    source = _require_str(payload.get("source"), "source")
    observed_fields = _observed_fields(
        payload.get("time") or data.get("timestamp"), received_at
    )
    repo = (
        _optional_str(data.get("repository"))
        or _optional_str(data.get("repo"))
        or _optional_str(data.get("repoUrl"))
        or source.removeprefix("https://").removeprefix("http://")
    )
    revision = (
        _optional_str(data.get("revision"))
        or _optional_str(data.get("commitSha"))
        or _optional_str(data.get("headSha"))
        or _optional_str(data.get("after"))
        or _optional_str(data.get("sha"))
    )
    if not revision:
        head = data.get("head")
        if isinstance(head, dict):
            revision = _optional_str(head.get("sha"))
    pr_raw = (
        data.get("pullRequestNumber")
        or data.get("pull_request_number")
        or data.get("number")
    )
    pr_number = (
        int(pr_raw)
        if isinstance(pr_raw, int) and not isinstance(pr_raw, bool) and pr_raw >= 1
        else None
    )
    subject = EventSubject(revision=revision, pull_request=pr_number)

    if cde_type == "dev.cdevents.scm.pull-request.opened.v1":
        return NormalizedEventData(
            provider_event="cdevents",
            provider_action=cde_type,
            event_type="pull_request.opened",
            repository_or_project=repo,
            subject=subject,
            **observed_fields,
        )
    if cde_type == "dev.cdevents.scm.pull-request.updated.v1":
        return NormalizedEventData(
            provider_event="cdevents",
            provider_action=cde_type,
            event_type="pull_request.synchronize",
            repository_or_project=repo,
            subject=subject,
            **observed_fields,
        )
    if cde_type == "dev.cdevents.scm.commit.pushed.v1":
        return NormalizedEventData(
            provider_event="cdevents",
            provider_action=cde_type,
            event_type="push",
            repository_or_project=repo,
            subject=subject,
            **observed_fields,
        )
    if cde_type == "dev.cdevents.ci.pipeline-run.finished.v1":
        status = _optional_str(data.get("status")) or "success"
        pipeline = (
            _optional_str(data.get("pipelineRunName"))
            or _optional_str(data.get("name"))
            or _optional_str(data.get("id"))
            or "pipeline"
        )
        failure = f"ci:{pipeline}:{status}" if status in ("failure", "error") else None
        return NormalizedEventData(
            provider_event="cdevents",
            provider_action=cde_type,
            event_type="ci.failed" if failure else "ci.completed",
            repository_or_project=repo,
            subject=EventSubject(
                revision=revision, pipeline=pipeline, pull_request=pr_number
            ),
            **observed_fields,
            failure_signature=failure,
            attributes={"pipeline": pipeline, "status": status},
        )
    if cde_type == "dev.cdevents.cd.deployment.finished.v1":
        status = _optional_str(data.get("status")) or "success"
        deployment_id = (
            _optional_str(data.get("deploymentId"))
            or _optional_str(data.get("id"))
            or _optional_str(payload.get("subject"))
            or "deployment"
        )
        environment = _optional_str(data.get("environment")) or _optional_str(
            data.get("targetEnvironment")
        )
        failure = (
            f"deployment:{deployment_id}:{status}"
            if status in ("failure", "error")
            else None
        )
        return NormalizedEventData(
            provider_event="cdevents",
            provider_action=cde_type,
            event_type="deployment.failed" if failure else "deployment.completed",
            repository_or_project=repo,
            subject=EventSubject(
                revision=revision,
                deployment=deployment_id,
                environment=environment,
            ),
            **observed_fields,
            failure_signature=failure,
            attributes={"deployment": deployment_id, "environment": environment},
        )
    if cde_type in (
        "dev.cdevents.incident.opened.v1",
        "dev.cdevents.incident.resolved.v1",
    ):
        incident_id = (
            _optional_str(data.get("incidentId"))
            or _optional_str(data.get("id"))
            or _optional_str(payload.get("subject"))
            or "incident"
        )
        state = "opened" if cde_type.endswith(".opened.v1") else "resolved"
        return NormalizedEventData(
            provider_event="cdevents",
            provider_action=cde_type,
            event_type=f"incident.{state}",
            repository_or_project=repo,
            subject=EventSubject(revision=revision, incident=incident_id),
            **observed_fields,
            failure_signature=(
                f"incident:{incident_id}" if state == "opened" else None
            ),
            attributes={"incident": incident_id},
        )
    msg = f"unsupported CDEvents type: {cde_type}"
    raise EventMappingError(msg)


def normalize_generic_event(
    payload: dict[str, Any],
    *,
    received_at: str,
) -> NormalizedEventData:
    """Normalize a generic HMAC/bearer JSON event payload."""
    event_type = _require_str(payload.get("event_type"), "event_type")
    repo = (
        _optional_str(payload.get("repository"))
        or _optional_str(payload.get("repository_or_project"))
        or _optional_str(payload.get("project"))
    )
    if repo is None:
        msg = "generic event requires repository, repository_or_project, or project"
        raise EventMappingError(msg)
    raw_subj = payload.get("subject")
    raw_subject: dict[str, Any] = raw_subj if isinstance(raw_subj, dict) else {}
    raw_data = payload.get("data")
    data: dict[str, Any] = raw_data if isinstance(raw_data, dict) else {}

    def _field(name: str) -> Any:
        return raw_subject.get(name, data.get(name, payload.get(name)))

    pr_raw = _field("pull_request")
    pr_number = (
        int(pr_raw)
        if isinstance(pr_raw, int) and not isinstance(pr_raw, bool) and pr_raw >= 1
        else None
    )
    subject = EventSubject(
        revision=_optional_str(_field("revision") or _field("sha")),
        pull_request=pr_number,
        pipeline=_optional_str(_field("pipeline")),
        deployment=_optional_str(_field("deployment")),
        incident=_optional_str(_field("incident")),
        environment=_optional_str(_field("environment")),
        schedule=_optional_str(_field("schedule")),
    )
    status = _optional_str(_field("status") or _field("conclusion"))
    failure_signature = _optional_str(_field("failure_signature"))
    if failure_signature is None and status in ("failure", "failed", "error"):
        dimension = (
            subject.incident
            or subject.deployment
            or subject.pipeline
            or subject.revision
            or "unknown"
        )
        failure_signature = f"{event_type}:{dimension}:{status}"
    return NormalizedEventData(
        provider_event="generic",
        provider_action=event_type,
        event_type=event_type,
        repository_or_project=repo,
        subject=subject,
        **_observed_fields(
            payload.get("observed_at") or payload.get("timestamp"), received_at
        ),
        failure_signature=failure_signature,
        attributes={
            k: v
            for k, v in {
                "status": status,
                "pipeline": subject.pipeline,
                "environment": subject.environment,
            }.items()
            if v is not None
        },
    )


def normalize_schedule_event(
    *,
    schedule_id: str,
    repository_or_project: str,
    trigger_id: str,
    observed_at: str,
    requested_action: str,
    revision: str | None = None,
    environment: str | None = None,
) -> NormalizedEventData:
    """Normalize a schedule trigger into the shared canonical event path."""
    return NormalizedEventData(
        provider_event="schedule",
        provider_action="triggered",
        event_type="schedule.triggered",
        repository_or_project=repository_or_project,
        subject=EventSubject(
            schedule=schedule_id, revision=revision, environment=environment
        ),
        observed_at=observed_at,
        attributes={
            "schedule": schedule_id,
            "trigger_id": trigger_id,
            "requested_action": requested_action,
        },
    )


def normalize_manual_event(
    request: ManualEventInput,
    *,
    received_at: str,
) -> NormalizedEventData:
    """Normalize an authenticated manual request into the shared canonical path."""
    return NormalizedEventData(
        provider_event="manual",
        provider_action="requested",
        event_type="manual.requested",
        repository_or_project=request.repository_or_project,
        subject=EventSubject(
            revision=request.revision,
            pull_request=request.pull_request,
            environment=request.environment,
        ),
        observed_at=received_at,
        attributes={
            "requested_action": request.requested_action,
            "reason": request.reason,
            **({"environment": request.environment} if request.environment else {}),
        },
    )


def normalize_provider_event(
    connection: EventSourceConnection,
    delivery: ExtractedDelivery,
    payload: dict[str, Any],
    *,
    received_at: str,
) -> NormalizedEventData:
    """Dispatch normalization by connection provider kind."""
    if connection.provider == ProviderKind.CDEVENTS or (
        isinstance(payload.get("type"), str)
        and payload["type"].startswith("dev.cdevents.")
        and "specversion" in payload
    ):
        return normalize_cdevents_event(payload, received_at=received_at)
    if connection.provider == ProviderKind.GITHUB:
        return normalize_github_event(delivery, payload, received_at=received_at)
    if connection.provider in (
        ProviderKind.GENERIC_HMAC,
        ProviderKind.BEARER,
        ProviderKind.POLLING,
    ):
        return normalize_generic_event(payload, received_at=received_at)
    msg = f"provider {connection.provider} does not accept direct webhook payloads"
    raise EventMappingError(msg)


def subject_identity_key(subject: EventSubject) -> str:
    """Return the canonical identity of the normalized event subject."""
    if subject.pull_request is not None:
        return f"pr:{subject.pull_request}"
    if subject.deployment is not None:
        return f"deployment:{subject.deployment}"
    if subject.incident is not None:
        return f"incident:{subject.incident}"
    if subject.schedule is not None:
        return f"schedule:{subject.schedule}"
    if subject.pipeline is not None:
        return f"pipeline:{subject.pipeline}:{subject.revision or ''}"
    if subject.revision is not None:
        return f"revision:{subject.revision}"
    return "subject:none"


def compute_content_dedupe_key(
    *,
    instance_id: str,
    connection_id: str,
    event_type: str,
    payload_sha256: str,
    subject: EventSubject,
) -> str:
    """Compute the canonical dedupe key from payload hash and normalized subject.

    Used both when a provider delivery ID is present (in addition to the unique
    ``(instance_id, source_connection, provider_delivery_id)`` constraint) and as
    the documented fallback when delivery IDs are absent.
    """
    digest = canonical_sha256(
        {
            "instance_id": instance_id,
            "source_connection": connection_id,
            "event_type": event_type,
            "payload_sha256": payload_sha256,
            "subject": subject.model_dump(mode="json", exclude_none=True),
        }
    )
    return f"dedupe:{digest}"


def build_event_envelope(
    *,
    connection: EventSourceConnection,
    data: NormalizedEventData,
    payload_sha256: str,
    provider_delivery_id: str | None,
    received_at: str,
    verification_method: str,
    policy_version: str,
    signature: str | None = None,
    signed_at: str | None = None,
    payload_classification: DataClassification = DataClassification.INTERNAL,
    requested_action: str,
    intent_type: str = "deterministic_test",
    provider_event: str | None = None,
    provider_action: str | None = None,
    intent_parameters: dict[str, str | int | float | bool | list[str] | None]
    | None = None,
) -> EventEnvelope:
    """Build and validate the canonical minimal ``EventEnvelope``.

    ``event_id`` and ``normalized_intent.intent_id`` are deterministically
    derived from the dedupe key and normalized subject identity so retries,
    replays, and outbox reconciliation converge on the same factory identities.
    """
    if provider_delivery_id is not None and len(provider_delivery_id) > 256:
        msg = "provider_delivery_id exceeds maximum length of 256 characters"
        raise EventPayloadValidationError(msg)
    dedupe_key = compute_content_dedupe_key(
        instance_id=connection.instance_id,
        connection_id=connection.connection_id,
        event_type=data.event_type,
        payload_sha256=payload_sha256,
        subject=data.subject,
    )
    event_id = deterministic_id("event", connection.instance_id, dedupe_key)
    action_identity = canonical_sha256(
        {
            "instance_id": connection.instance_id,
            "connection_id": connection.connection_id,
            "subject": subject_identity_key(data.subject),
            "revision": data.subject.revision,
            "environment": data.subject.environment,
            "action": requested_action,
        }
    )
    intent_id = deterministic_id("intent", connection.instance_id, action_identity)
    parameters: dict[str, str | int | float | bool | list[str] | None] = {
        "connection_id": connection.connection_id,
        "event_type": data.event_type,
        "provider_event": provider_event or data.provider_event,
        "provider_action": (
            provider_action if provider_action is not None else data.provider_action
        ),
        "observed_at_authoritative": data.observed_at_authoritative,
        "clock_skew_clamped": data.clock_skew_clamped,
        **(intent_parameters or {}),
    }
    try:
        verification = EventVerification(
            status="verified",
            method=verification_method,  # type: ignore[arg-type]
            policy_version=policy_version,
            signature=signature,
            signed_at=signed_at,
        )
        return EventEnvelope(
            schema_version=CONTRACT_VERSION,
            event_id=event_id,
            instance_id=connection.instance_id,
            source=EventSource(
                kind=connection.kind,
                connection_id=connection.connection_id,
                repository_or_project=data.repository_or_project,
                instance_id=connection.instance_id,
            ),
            event_type=data.event_type,
            provider_delivery_id=provider_delivery_id,
            payload_sha256=payload_sha256,
            observed_at=data.observed_at,
            received_at=received_at,
            subject=data.subject,
            verification=verification,
            payload_classification=payload_classification,
            normalized_intent=NormalizedIntent(
                intent_id=intent_id,
                type=intent_type,
                parameters=parameters,
                requested_action=requested_action,
            ),
            dedupe_key=dedupe_key,
            raw_payload_ref=None,
        )
    except ValidationError as exc:
        detail = DEFAULT_REDACTOR.redact(str(exc))[:256]
        msg = f"event envelope contract validation failed: {detail}"
        raise EventPayloadValidationError(msg) from exc


def canonical_payload_digest(payload: dict[str, Any]) -> str:
    """Return the canonical SHA-256 digest of a parsed JSON payload."""
    return canonical_sha256(payload)


def subject_hash(subject: EventSubject) -> str:
    """Return a short stable hash of the normalized subject."""
    return sha256_hex(subject.model_dump_json(exclude_none=True))[:16]


def intent_id_for(instance_id: Identifier, action_identity: str) -> Identifier:
    """Derive the deterministic intent identifier for an action identity."""
    return deterministic_id("intent", instance_id, action_identity)


__all__ = [
    "ManualEventInput",
    "NormalizedEventData",
    "ScheduleTriggerInput",
    "build_event_envelope",
    "canonical_payload_digest",
    "compute_content_dedupe_key",
    "normalize_cdevents_event",
    "normalize_generic_event",
    "normalize_github_event",
    "normalize_manual_event",
    "normalize_provider_event",
    "normalize_schedule_event",
    "subject_identity_key",
]
