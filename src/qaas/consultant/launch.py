"""Interactive client launch configuration and Railway artifact generation."""

from __future__ import annotations

import copy
import json
import os
import re
import subprocess
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal

import typer
from pydantic import BaseModel, ConfigDict, Field, field_serializer, field_validator

from qaas.contracts.models import InstanceConfig
from qaas.deployment.backend import InMemoryRailwayBackend, WorkspaceInfo
from qaas.deployment.errors import PreflightFailedError
from qaas.deployment.plan import create_plan
from qaas.deployment.preflight import run_preflight
from qaas.deployment.render import RenderOptions, load_instance_config, render_instance

Prompt = Callable[..., Any]
_SECRET_REF_PATTERN = r"^env-ref://[A-Za-z_][A-Za-z0-9_]*$"
_SLUG_PATTERN = r"^[a-z0-9][a-z0-9-]{0,62}$"


class LaunchInputs(BaseModel):
    """Secret-safe inputs required to prepare or resume one client launch."""

    model_config = ConfigDict(extra="forbid")

    client_slug: str = Field(pattern=_SLUG_PATTERN)
    instance_config: InstanceConfig
    source_build_commit_sha: str = Field(pattern=r"^[0-9a-f]{40}$")
    railway_project_id: str | None = None
    railway_environment_id: str | None = None
    railway_token_ref: str = Field(default="env-ref://QAAS_RAILWAY_TOKEN")
    signing_key_ref: str = Field(default="env-ref://QAAS_INSTANCE_SIGNING_KEY")

    @field_serializer("instance_config")
    def _serialize_instance_config(self, value: InstanceConfig) -> dict[str, Any]:
        return value.model_dump(mode="json", by_alias=True, exclude_unset=True)

    @field_validator("railway_token_ref", "signing_key_ref")
    @classmethod
    def _environment_secret_ref(cls, value: str) -> str:
        if not re.match(_SECRET_REF_PATTERN, value):
            msg = "launch credentials must use an env-ref:// reference"
            raise ValueError(msg)
        return value


class LaunchArtifacts(BaseModel):
    """Paths and digests produced by the launch preparation stage."""

    model_config = ConfigDict(extra="forbid")

    instance_id: str
    output_dir: Path
    config_path: Path
    inputs_path: Path
    rendered_path: Path
    graph_path: Path
    offline_plan_path: Path
    handoff_path: Path
    config_digest: str
    blueprint_digest: str
    preflight_passed: bool
    deployment_status: Literal["prepared", "deployed"] = "prepared"


def _write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = (
        payload.model_dump(mode="json", by_alias=True)
        if hasattr(payload, "model_dump")
        else payload
    )
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _replace_scope(value: Any, replacements: dict[str, str]) -> Any:
    if isinstance(value, dict):
        return {key: _replace_scope(item, replacements) for key, item in value.items()}
    if isinstance(value, list):
        return [_replace_scope(item, replacements) for item in value]
    if isinstance(value, str):
        result = value
        for old, new in replacements.items():
            result = result.replace(old, new)
        return result
    return value


def _csv(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


def _destinations(
    value: str,
    *,
    instance_id: str,
    project: str,
    purpose: str,
    scoped: bool,
) -> list[dict[str, Any]]:
    destinations: list[dict[str, Any]] = []
    for item in _csv(value):
        host, separator, raw_port = item.rpartition(":")
        if not separator:
            host = item
            raw_port = "443"
        port = int(raw_port)
        if not host or not 1 <= port <= 65535:
            msg = f"invalid destination: {item}; expected host:port"
            raise ValueError(msg)
        destination: dict[str, Any] = {
            "host": host,
            "ports": [port],
            "purpose": purpose,
        }
        if scoped:
            destination["instance_id"] = instance_id
            destination["project"] = project
        destinations.append(destination)
    if not destinations:
        msg = "at least one destination is required"
        raise ValueError(msg)
    return destinations


def _current_commit(repo_root: Path) -> str:
    result = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=repo_root,
        check=True,
        capture_output=True,
        text=True,
        timeout=10,
    )
    return result.stdout.strip()


def collect_launch_inputs(
    *,
    repo_root: Path,
    prompt: Prompt = typer.prompt,
    apply: bool = False,
) -> LaunchInputs:
    """Interactively collect all client-specific launch configuration values."""
    client_slug = prompt("Client short name (lowercase letters, numbers, hyphens)")
    generated_id = str(uuid.uuid4())
    instance_id = prompt("Engagement instance UUID", default=generated_id)
    workspace_owner = prompt(
        "Railway workspace owner (consultancy/client)", default="consultancy"
    )
    template_name = f"instance-{workspace_owner}-hosted.json"
    template_path = repo_root / "templates" / "deployment" / template_name
    if not template_path.is_file():
        msg = f"unknown workspace owner: {workspace_owner}"
        raise ValueError(msg)
    template = json.loads(template_path.read_text(encoding="utf-8"))
    old_instance_id = template["instance_id"]
    old_project = template["hosting"]["project"]
    project = prompt("Dedicated Railway project name", default=f"q2-{client_slug}")
    config = _replace_scope(
        copy.deepcopy(template),
        {old_instance_id: instance_id, old_project: project},
    )

    workspace = prompt("Railway workspace name")
    environment = prompt("Railway environment name", default="production")
    stage = prompt(
        "Stage (validation/development/staging/production)", default=environment
    )
    region = prompt("Railway region (sjc/iad/ams/sin)", default="sjc")
    config["hosting"] = {
        "provider": "railway",
        "workspace": workspace,
        "project": project,
        "environment": environment,
        "stage": stage,
        "region": region,
        "workspace_owner": workspace_owner,
    }

    source_id = prompt("Source ID", default="client-repository")
    repository = prompt("Client repository or project (owner/repository)")
    endpoint = prompt("Read-only repository HTTPS endpoint")
    source_secret_ref = prompt(
        "Source credential secret reference",
        default=f"secret://railway/{instance_id}/source-read-token",
    )
    allowed_events = _csv(
        prompt(
            "Allowed source events (comma-separated)",
            default="pull_request.opened,pull_request.synchronize",
        )
    )
    allowed_actions = _csv(
        prompt(
            "Allowed source actions (comma-separated)",
            default="run_deterministic_tests",
        )
    )
    config["sources"] = [
        {
            "source_id": source_id,
            "kind": "source_control",
            "instance_id": instance_id,
            "project": project,
            "repository_or_project": repository,
            "endpoint": endpoint,
            "secret_ref": source_secret_ref,
            "allowed_events": allowed_events,
            "allowed_actions": allowed_actions,
        }
    ]

    connector_id = prompt("Read-only connector ID", default="client-repository-read")
    connector_scope = prompt(
        "Connector file scopes (comma-separated)", default="src/**,tests/**"
    )
    connector_secret_ref = prompt(
        "Connector credential secret reference",
        default=f"secret://railway/{instance_id}/connector-read-token",
    )
    config["connectors"] = [
        {
            "connector_id": connector_id,
            "type": "git_readonly",
            "source_id": source_id,
            "instance_id": instance_id,
            "scope": ",".join(_csv(connector_scope)),
            "checkpoint_policy": "commit_sha",
            "secret_ref": connector_secret_ref,
            "filters": {"exclude": ["**/*.pem", "**/.env*"]},
        }
    ]

    package_destinations = prompt(
        "Approved package registry destinations (comma-separated host:port)",
        default="pypi.org:443,files.pythonhosted.org:443",
    )
    test_destinations = prompt(
        "Approved client test destinations (comma-separated host:port)"
    )
    config["network_policy"] = {
        "default_deny": True,
        "deny_metadata": True,
        "deny_provider_control_apis": True,
        "sandbox_profile": "ISOLATED",
        "egress_policies": [
            {
                "policy_id": "egress-runner",
                "destinations": [
                    *_destinations(
                        package_destinations,
                        instance_id=instance_id,
                        project=project,
                        purpose="approved package registry",
                        scoped=False,
                    ),
                    *_destinations(
                        test_destinations,
                        instance_id=instance_id,
                        project=project,
                        purpose="approved client test target",
                        scoped=True,
                    ),
                ],
            }
        ],
    }

    runner_profile_id = prompt("Runner profile ID", default="client-unit")
    runner_version = prompt("Runner profile version", default="1.0.0")
    workload = prompt(
        "Runner workload "
        "(unit/integration/api_contract/browser_e2e/performance/security)",
        default="unit",
    )
    runner_image = prompt("Approved runner image with @sha256: digest")
    signature_ref = prompt("Runner signature reference (sigstore:// or hmac://)")
    command_template = prompt(
        "Runner command template",
        default="pytest --junitxml=/qaas/out/junit.xml",
    )
    resource_size = prompt("Runner resource size (small/medium/large)", default="small")
    runner_timeout = int(prompt("Runner timeout seconds", default="600"))
    evidence_requirements = _csv(
        prompt(
            "Required runner evidence (comma-separated)",
            default="junit_xml,stdout_log,environment_provenance",
        )
    )
    config["runner_profiles"] = [
        {
            "profile_id": runner_profile_id,
            "version": runner_version,
            "workload": workload,
            "image": runner_image,
            "image_digest": runner_image.rsplit("@", 1)[-1],
            "signature_ref": signature_ref,
            "command_template": command_template,
            "resource_size": resource_size,
            "timeout_seconds": runner_timeout,
            "egress_policy_ref": "egress-runner",
            "evidence_requirements": evidence_requirements,
            "network_isolation": "ISOLATED",
        }
    ]

    reviewer_id = prompt("Deployment reviewer ID")
    reviewer_identity = prompt("Deployment reviewer identity")
    reviewer_scopes = _csv(
        prompt(
            "Reviewer scopes (comma-separated)",
            default="deployment:approve,proposal:review,run:cancel",
        )
    )
    config["reviewers"] = [
        {
            "reviewer_id": reviewer_id,
            "identity": reviewer_identity,
            "scopes": reviewer_scopes,
        }
    ]

    config["data_policy"]["allowed_classifications"] = _csv(
        prompt("Allowed data classifications (comma-separated)", default="internal")
    )
    config["data_policy"]["forbidden_payload_classes"] = _csv(
        prompt(
            "Forbidden payload classes (comma-separated)",
            default="production_pii,production_credentials",
        )
    )
    config["retention"] = {
        "metadata_days": int(prompt("Metadata retention days", default="365")),
        "artifact_days": int(prompt("Artifact retention days", default="90")),
        "knowledge_days": int(prompt("Knowledge retention days", default="365")),
        "quarantine_days": int(prompt("Quarantine retention days", default="730")),
        "audit_days": int(prompt("Audit retention days", default="730")),
    }
    config["execution_policy"]["quotas"] = {
        "max_concurrent_sandboxes": int(
            prompt("Maximum concurrent sandboxes", default="8")
        ),
        "max_concurrent_browsers": int(
            prompt("Maximum concurrent browsers", default="4")
        ),
        "max_concurrent_load_generators": int(
            prompt("Maximum concurrent load generators", default="2")
        ),
    }
    config["execution_policy"]["timeout_seconds"] = int(
        prompt("Overall execution timeout seconds", default="3600")
    )
    config["execution_policy"]["sandbox_profile"] = "ISOLATED"
    config["execution_policy"]["retry_owner"] = "temporal"
    config["execution_policy"]["isolation_tier"] = "railway_vm"
    config["feature_flags"] = {
        "agent_authoring": False,
        "deterministic_execution": True,
        "event_activation": False,
        "ingestion": False,
    }
    config["inference_profile"] = {
        "enabled": False,
        "chat_route": None,
        "embedding_route": None,
        "fallback_policy": "fail_closed",
        "allowed_data_classes": ["synthetic"],
        "budgets": {"max_tokens_per_run": 0, "max_spend_usd_per_day": 0},
    }
    for index, item in enumerate(config["resource_inventory"], start=1):
        item["resource_id"] = f"declared-{index:03d}"

    parsed = load_instance_config(config)
    commit = prompt(
        "Reviewed GitHub source commit SHA", default=_current_commit(repo_root)
    )
    railway_project_id = None
    railway_environment_id = None
    railway_token_ref = "env-ref://QAAS_RAILWAY_TOKEN"
    signing_key_ref = "env-ref://QAAS_INSTANCE_SIGNING_KEY"
    if apply:
        railway_project_id = prompt(
            "Railway project ID", default=os.environ.get("RAILWAY_PROJECT_ID")
        )
        railway_environment_id = prompt(
            "Railway environment ID", default=os.environ.get("RAILWAY_ENVIRONMENT_ID")
        )
        railway_token_ref = prompt(
            "Railway token environment reference", default=railway_token_ref
        )
        signing_key_ref = prompt(
            "Plan signing-key environment reference", default=signing_key_ref
        )
    return LaunchInputs(
        client_slug=client_slug,
        instance_config=parsed,
        source_build_commit_sha=commit,
        railway_project_id=railway_project_id,
        railway_environment_id=railway_environment_id,
        railway_token_ref=railway_token_ref,
        signing_key_ref=signing_key_ref,
    )


def load_launch_inputs(path: Path) -> LaunchInputs:
    """Load and validate a secret-safe launch answers file."""
    return LaunchInputs.model_validate(json.loads(path.read_text(encoding="utf-8")))


def default_launch_output_dir(inputs: LaunchInputs) -> Path:
    """Return an instance-unique, git-ignored launch artifact directory."""
    return Path(".qaas/client") / (
        f"{inputs.client_slug}-{inputs.instance_config.instance_id[:8]}"
    )


def _handoff_prompt(inputs: LaunchInputs, output_dir: Path) -> str:
    instance_id = inputs.instance_config.instance_id
    answers_path = output_dir / "launch-inputs.json"
    return f"""Continue the Q2 Railway client launch for instance {instance_id}.

Work from repository commit {inputs.source_build_commit_sha}. Read
`docs/consultant/launch.md` and the secret-safe inputs at `{answers_path}`.
The generated InstanceConfig, Railway blueprint inputs, rendered graph, offline
preflight, and offline plan are in `{output_dir}`. Ensure `railway_project_id` and
`railway_environment_id` in the answers file identify the intended empty,
dedicated client project before using `--apply`.

Generate the live reviewed plan without applying it:

  uv run qaas-consultant launch --answers {answers_path} \
    --output-dir {output_dir} --live-preflight --yes

Inspect `live-preflight.json`, `saved-plan.json`, and `native-plan.json` in
`{output_dir}`. Confirm the exact target and changes, then apply using the
`plan_digest` shown by live preflight:

  uv run qaas-consultant launch --answers {answers_path} \
    --output-dir {output_dir} --apply --yes \
    --confirm-instance-id {instance_id} \
    --confirm-plan-digest <reviewed-plan-digest>

Before live preflight, set `QAAS_CONSULTANT_ID` to the engagement identity and
obtain `QAAS_CONSULTANT_MASTER_KEY`, the project/environment-scoped Railway token,
and the instance signing key from the approved secret manager. Apply additionally
requires the four Railway shared secret values. Never print or commit secrets.
Any failed or blocked readiness check must stop the launch. After apply, verify
all returned deployment IDs reach SUCCESS, then run live health, migration,
evidence, and sandbox-isolation checks. Derive `QAAS_CONSULTANT_TOKEN` from the
master key as shown in the launch guide and record the seeded-secret confirmation:

  uv run qaas-consultant configure --area identity \
    --instance {instance_id} --consultant "$QAAS_CONSULTANT_ID" \
    --token "$QAAS_CONSULTANT_TOKEN" \
    --state {output_dir / "launch-state.json"}

Report the instance ID, deployment IDs, evidence paths, and any remaining blocker.
"""


def prepare_launch(
    inputs: LaunchInputs,
    output_dir: Path,
    *,
    repo_root: Path,
) -> LaunchArtifacts:
    """Write validated client configuration, Railway IaC, and AI handoff artifacts."""
    output_dir.mkdir(parents=True, exist_ok=True)
    config_path = output_dir / "instance-config.json"
    inputs_path = output_dir / "launch-inputs.json"
    raw_config = inputs.instance_config.model_dump(
        mode="json", by_alias=True, exclude_unset=True
    )
    parsed = load_instance_config(raw_config)
    render_options = RenderOptions(
        blueprint_path=repo_root / ".railway/railway.ts",
        source_build_mode="github",
        source_build_commit_sha=inputs.source_build_commit_sha,
    )
    rendered = render_instance(parsed, render_options)

    backend = InMemoryRailwayBackend()
    backend.register_workspace(
        WorkspaceInfo(
            name=rendered.workspace,
            owner=parsed.hosting.workspace_owner or "consultancy",
            supported_regions=[
                "us-west1",
                "us-west2",
                "us-east1",
                "europe-west1",
                "sjc",
                "iad",
                "ams",
                "sin",
            ],
            bucket_regions=["sjc", "iad", "ams", "sin"],
            residency="offline-client-approved",
            sandbox_enabled=True,
            sandbox_cap=50,
        )
    )
    preflight = run_preflight(rendered, backend, token_ref=inputs.railway_token_ref)

    _write_json(config_path, raw_config)
    _write_json(inputs_path, inputs)
    _write_json(output_dir / "blueprint-config.json", rendered.config)
    _write_json(output_dir / "rendered-instance.json", rendered)
    _write_json(output_dir / "railway-graph.json", rendered.graph)
    _write_json(output_dir / "offline-preflight.json", preflight)
    if not preflight.passed:
        failures = ", ".join(
            check.check_id for check in preflight.checks if check.status == "fail"
        )
        msg = f"offline preflight failed: {failures}"
        raise PreflightFailedError(msg)
    offline_plan = create_plan(rendered, backend, preflight)
    _write_json(output_dir / "offline-plan.json", offline_plan)
    handoff_path = output_dir / "ai-handoff.txt"
    handoff_path.write_text(_handoff_prompt(inputs, output_dir), encoding="utf-8")

    return LaunchArtifacts(
        instance_id=parsed.instance_id,
        output_dir=output_dir,
        config_path=config_path,
        inputs_path=inputs_path,
        rendered_path=output_dir / "rendered-instance.json",
        graph_path=output_dir / "railway-graph.json",
        offline_plan_path=output_dir / "offline-plan.json",
        handoff_path=handoff_path,
        config_digest=rendered.config_digest,
        blueprint_digest=rendered.blueprint_digest,
        preflight_passed=preflight.passed,
    )
