"""Railway backend interface, in-memory fake, and fail-closed live client."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Literal, NoReturn, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field

from qaas.contracts.canonical import canonical_sha256, sha256_hex
from qaas.deployment.errors import (
    DeploymentError,
    DeploymentVerificationError,
    MissingScopedTokenError,
)
from qaas.deployment.models import (
    M0_M1_DISABLED_FLAG_ENVS,
    DeploymentRecord,
    DeploymentStatus,
    PlanAction,
    RenderedInstance,
    ResourceKind,
    SavedPlan,
)

ENVIRONMENT_STAGES = ("validation", "development", "staging", "production")


class BackendModel(BaseModel):
    """Base model for backend state records."""

    model_config = ConfigDict(extra="forbid")


class WorkspaceInfo(BackendModel):
    """Read-only Railway workspace metadata and residency."""

    name: str
    owner: Literal["consultancy", "client"]
    supported_regions: list[str]
    bucket_regions: list[str]
    residency: str
    sandbox_enabled: bool = True
    sandbox_cap: int = 50


class ProjectInfo(BackendModel):
    """Read-only Railway project metadata."""

    name: str
    workspace: str
    instance_id: str
    environments: list[str]


class CapacityInfo(BackendModel):
    """Workspace sandbox capability and concurrency headroom."""

    sandbox_enabled: bool
    sandbox_cap: int
    active_sandboxes: int


class TokenScope(BackendModel):
    """Verified scope of a Railway API token."""

    valid: bool
    scope: Literal["project_environment", "workspace", "account", "missing"]
    workspace: str | None = None
    project: str | None = None


class DestinationProbe(BackendModel):
    """Read-only reachability and ownership probe for a destination."""

    host: str
    reachable: bool
    owner_instance_id: str | None = None
    residency: str | None = None
    detail: str = ""


class ResourceRecord(BackendModel):
    """One live resource in the fake Railway environment."""

    address: str
    kind: ResourceKind
    name: str
    spec_digest: str
    provider_id: str
    stateful: bool
    privileged: bool
    config: dict[str, Any] = Field(default_factory=dict)


class HistorySnapshot(BackendModel):
    """Immutable evidence of PostgreSQL and bucket history for preservation checks."""

    postgres_runs: list[str] = Field(default_factory=list)
    bucket_objects: dict[str, str] = Field(default_factory=dict)
    volume_bytes: int = 0

    @property
    def digest(self) -> str:
        """Return canonical SHA-256 digest of the preserved stateful history."""
        return canonical_sha256(self.model_dump(mode="json"))


class EnvironmentState(BackendModel):
    """Mutable state of one Railway environment inside the fake backend."""

    name: str
    resources: dict[str, ResourceRecord] = Field(default_factory=dict)
    deployments: dict[str, DeploymentRecord] = Field(default_factory=dict)
    history: HistorySnapshot = Field(default_factory=HistorySnapshot)
    sequence: int = 0


class ProjectState(BackendModel):
    """Mutable state of one Railway project in the fake backend."""

    info: ProjectInfo
    environments: dict[str, EnvironmentState] = Field(default_factory=dict)


class FakeState(BackendModel):
    """Serializable state of :class:`InMemoryRailwayBackend`."""

    workspaces: dict[str, WorkspaceInfo] = Field(default_factory=dict)
    projects: dict[str, ProjectState] = Field(default_factory=dict)
    known_tokens: dict[str, TokenScope] = Field(default_factory=dict)
    destinations: dict[str, DestinationProbe] = Field(default_factory=dict)
    unavailable_hosts: list[str] = Field(default_factory=list)
    fail_next_deployment: bool = False


@runtime_checkable
class RailwayBackend(Protocol):
    """Interface through which all Railway reads and mutations flow."""

    mode: str

    def get_workspace(self, workspace: str) -> WorkspaceInfo | None:
        """Return workspace metadata, or None if absent."""
        ...

    def get_project(self, workspace: str, project: str) -> ProjectInfo | None:
        """Return project metadata, or None if absent."""
        ...

    def list_resources(
        self, workspace: str, project: str, environment: str
    ) -> list[ResourceRecord]:
        """List live resources in a project environment."""
        ...

    def list_deployments(
        self, workspace: str, project: str, environment: str
    ) -> list[DeploymentRecord]:
        """List deployments in a project environment."""
        ...

    def get_capacity(self, workspace: str) -> CapacityInfo:
        """Return sandbox capability and concurrency capacity."""
        ...

    def verify_token(
        self, token_ref: str, *, workspace: str, project: str
    ) -> TokenScope:
        """Verify token presence and project/environment scope without mutating."""
        ...

    def probe_destination(
        self, host: str, port: int, *, instance_id: str
    ) -> DestinationProbe:
        """Probe destination reachability and ownership without mutating."""
        ...

    def ensure_project(
        self,
        workspace: str,
        project: str,
        *,
        instance_id: str,
        environments: list[str],
    ) -> ProjectInfo:
        """Create or return the engagement project (mutating)."""
        ...

    def apply_plan(
        self, plan: SavedPlan, rendered: RenderedInstance
    ) -> list[DeploymentRecord]:
        """Apply one exact saved plan (mutating)."""
        ...

    def get_deployment(self, deployment_id: str) -> DeploymentRecord:
        """Fetch current deployment status by ID."""
        ...

    def snapshot_history(
        self, workspace: str, project: str, environment: str
    ) -> HistorySnapshot:
        """Capture PostgreSQL and bucket history markers."""
        ...

    def delete_resource(
        self, workspace: str, project: str, environment: str, address: str
    ) -> None:
        """Delete one resource by address (mutating)."""
        ...

    def delete_project(self, workspace: str, project: str) -> None:
        """Delete an empty engagement project (mutating)."""
        ...


DEFAULT_WORKSPACES: tuple[WorkspaceInfo, ...] = (
    WorkspaceInfo(
        name="synthetic-consultancy-ws",
        owner="consultancy",
        supported_regions=["us-west1", "us-west2", "us-east1", "europe-west1"],
        bucket_regions=["sjc", "iad", "ams"],
        residency="us",
        sandbox_enabled=True,
        sandbox_cap=50,
    ),
    WorkspaceInfo(
        name="synthetic-client-ws",
        owner="client",
        supported_regions=["us-west1", "us-east1", "europe-west1"],
        bucket_regions=["iad", "ams", "sin"],
        residency="us",
        sandbox_enabled=True,
        sandbox_cap=24,
    ),
)


class InMemoryRailwayBackend:
    """Deterministic offline Railway backend with persistent stateful history."""

    mode = "fake"

    def __init__(self, state: FakeState | None = None) -> None:
        """Initialize with optional pre-existing state or synthetic defaults."""
        self.state = state or FakeState(
            workspaces={w.name: w for w in DEFAULT_WORKSPACES},
            known_tokens={
                "secret://railway/broker-env-token": TokenScope(
                    valid=True, scope="project_environment"
                ),
                "env-ref://QAAS_RAILWAY_TOKEN": TokenScope(
                    valid=True, scope="project_environment"
                ),
            },
        )
        self.read_log: list[str] = []
        self.mutation_log: list[str] = []

    def get_workspace(self, workspace: str) -> WorkspaceInfo | None:
        """Return workspace metadata, or None if absent."""
        self.read_log.append(f"get_workspace:{workspace}")
        return self.state.workspaces.get(workspace)

    def get_project(self, workspace: str, project: str) -> ProjectInfo | None:
        """Return project metadata, or None if absent."""
        self.read_log.append(f"get_project:{workspace}/{project}")
        state = self.state.projects.get(self._project_key(workspace, project))
        return state.info if state else None

    def list_resources(
        self, workspace: str, project: str, environment: str
    ) -> list[ResourceRecord]:
        """List live resources in a project environment."""
        self.read_log.append(f"list_resources:{workspace}/{project}/{environment}")
        env = self._environment(workspace, project, environment)
        return sorted(env.resources.values(), key=lambda r: r.address) if env else []

    def list_deployments(
        self, workspace: str, project: str, environment: str
    ) -> list[DeploymentRecord]:
        """List deployments in a project environment."""
        self.read_log.append(f"list_deployments:{workspace}/{project}/{environment}")
        env = self._environment(workspace, project, environment)
        if not env:
            return []
        return sorted(env.deployments.values(), key=lambda d: d.deployment_id)

    def get_capacity(self, workspace: str) -> CapacityInfo:
        """Return sandbox capability and concurrency capacity."""
        self.read_log.append(f"get_capacity:{workspace}")
        ws = self.state.workspaces.get(workspace)
        if ws is None:
            return CapacityInfo(
                sandbox_enabled=False, sandbox_cap=0, active_sandboxes=0
            )
        active = sum(
            1
            for proj in self.state.projects.values()
            if proj.info.workspace == workspace
            for env in proj.environments.values()
            for res in env.resources.values()
            if res.kind == ResourceKind.SANDBOX
        )
        return CapacityInfo(
            sandbox_enabled=ws.sandbox_enabled,
            sandbox_cap=ws.sandbox_cap,
            active_sandboxes=active,
        )

    def verify_token(
        self, token_ref: str, *, workspace: str, project: str
    ) -> TokenScope:
        """Verify token presence and project/environment scope without mutating."""
        self.read_log.append(f"verify_token:{workspace}/{project}")
        scope = self.state.known_tokens.get(token_ref)
        if scope is None:
            return TokenScope(valid=False, scope="missing")
        if scope.scope == "project_environment":
            return TokenScope(
                valid=True,
                scope="project_environment",
                workspace=workspace,
                project=project,
            )
        return scope

    def probe_destination(
        self, host: str, port: int, *, instance_id: str
    ) -> DestinationProbe:
        """Probe destination reachability and ownership without mutating."""
        self.read_log.append(f"probe_destination:{host}:{port}")
        normalized = host.lower().rstrip(".")
        if normalized in self.state.unavailable_hosts:
            return DestinationProbe(
                host=normalized, reachable=False, detail="endpoint unavailable"
            )
        if normalized in self.state.destinations:
            return self.state.destinations[normalized]
        owner: str | None = None
        for proj in self.state.projects.values():
            for env in proj.environments.values():
                for res in env.resources.values():
                    if normalized in {
                        res.name.lower(),
                        f"{res.name.lower()}.railway.internal",
                    }:
                        owner = proj.info.instance_id
        return DestinationProbe(
            host=normalized,
            reachable=True,
            owner_instance_id=owner,
            detail="offline-synthetic",
        )

    def ensure_project(
        self,
        workspace: str,
        project: str,
        *,
        instance_id: str,
        environments: list[str],
    ) -> ProjectInfo:
        """Create or return the engagement project (mutating)."""
        self.mutation_log.append(f"ensure_project:{workspace}/{project}")
        key = self._project_key(workspace, project)
        existing = self.state.projects.get(key)
        if existing:
            return existing.info
        info = ProjectInfo(
            name=project,
            workspace=workspace,
            instance_id=instance_id,
            environments=list(environments),
        )
        self.state.projects[key] = ProjectState(
            info=info,
            environments={name: EnvironmentState(name=name) for name in environments},
        )
        return info

    def apply_plan(
        self, plan: SavedPlan, rendered: RenderedInstance
    ) -> list[DeploymentRecord]:
        """Apply one exact saved plan (mutating)."""
        self.mutation_log.append(f"apply_plan:{plan.plan_digest}")
        cfg = rendered.config
        self.ensure_project(
            cfg.workspace,
            cfg.project_name,
            instance_id=rendered.instance_id,
            environments=list(ENVIRONMENT_STAGES),
        )
        env = self._environment(cfg.workspace, cfg.project_name, cfg.environment)
        if env is None:
            msg = f"environment {cfg.environment} not found in {cfg.project_name}"
            raise DeploymentError(msg)

        spec_names = {s.address: s.name for s in rendered.resources}
        changed_services: set[str] = set()
        for change in plan.changes:
            if change.action == PlanAction.NO_OP:
                continue
            if change.action == PlanAction.DELETE:
                self._delete_in_env(env, change.address)
                if change.address.startswith("service."):
                    changed_services.add(change.address.removeprefix("service."))
                continue
            resource_cfg = plan.desired.get(change.address)
            if resource_cfg is None:
                continue
            if change.action == PlanAction.REPLACE:
                self._delete_in_env(env, change.address)
            env.sequence += 1
            resource_record = ResourceRecord(
                address=change.address,
                kind=change.kind,
                name=spec_names.get(change.address, change.address.split(".", 1)[1]),
                spec_digest=change.after_digest or canonical_sha256(resource_cfg),
                provider_id=f"{change.kind}-{env.sequence:04d}-{sha256_hex(change.address)[:8]}",
                stateful=self._is_stateful(change.address),
                privileged=self._is_privileged(change.address),
                config=resource_cfg,
            )
            env.resources[change.address] = resource_record
            if change.kind == ResourceKind.SERVICE:
                changed_services.add(resource_record.name)

        submitted: list[DeploymentRecord] = []
        for service_name in sorted(changed_services):
            svc = env.resources.get(f"service.{service_name}")
            if svc is None:
                continue
            image = str(svc.config.get("image", ""))
            raw_env = svc.config.get("env", {})
            env_flags = {
                flag: str(raw_env.get(flag, "false"))
                for flag in M0_M1_DISABLED_FLAG_ENVS
            }
            previous = self._latest_deployment(env, service_name)
            env.sequence += 1
            dep_hash = sha256_hex(plan.plan_digest + service_name)[:10]
            dep_id = f"dep-{env.sequence:04d}-{dep_hash}"
            status = (
                DeploymentStatus.FAILED
                if self.state.fail_next_deployment
                else DeploymentStatus.SUCCESS
            )
            self.state.fail_next_deployment = False
            deployment_record = DeploymentRecord(
                deployment_id=dep_id,
                service=service_name,
                status=DeploymentStatus.PENDING,
                image=image,
                plan_digest=plan.plan_digest,
                previous_deployment_id=(previous.deployment_id if previous else None),
                env_flags=env_flags,
            )
            env.deployments[dep_id] = deployment_record
            env.deployments[dep_id] = deployment_record.model_copy(
                update={"status": status}
            )
            submitted.append(env.deployments[dep_id])
        return submitted

    def get_deployment(self, deployment_id: str) -> DeploymentRecord:
        """Fetch current deployment status by ID."""
        self.read_log.append(f"get_deployment:{deployment_id}")
        for proj in self.state.projects.values():
            for env in proj.environments.values():
                if deployment_id in env.deployments:
                    return env.deployments[deployment_id]
        msg = f"unknown deployment ID: {deployment_id}"
        raise DeploymentVerificationError(msg)

    def snapshot_history(
        self, workspace: str, project: str, environment: str
    ) -> HistorySnapshot:
        """Capture PostgreSQL and bucket history markers."""
        self.read_log.append(f"snapshot_history:{workspace}/{project}/{environment}")
        env = self._environment(workspace, project, environment)
        if env is None:
            return HistorySnapshot()
        return env.history.model_copy(deep=True)

    def seed_run_history(
        self, workspace: str, project: str, environment: str, run_id: str
    ) -> None:
        """Seed synthetic run metadata and an evidence object (test harness helper)."""
        env = self._environment(workspace, project, environment)
        if env is None:
            msg = f"environment not found: {environment}"
            raise DeploymentError(msg)
        env.history.postgres_runs.append(run_id)
        env.history.bucket_objects[f"evidence/{run_id}/bundle.json"] = sha256_hex(
            run_id
        )
        env.history.volume_bytes += 4096

    def register_workspace(self, workspace: WorkspaceInfo) -> None:
        """Register a synthetic workspace in the offline backend."""
        self.state.workspaces[workspace.name] = workspace

    def register_token(self, token_ref: str, scope: TokenScope) -> None:
        """Register a synthetic token scope in the offline backend."""
        self.state.known_tokens[token_ref] = scope

    def set_destination(self, probe: DestinationProbe) -> None:
        """Register a synthetic destination probe result."""
        self.state.destinations[probe.host.lower().rstrip(".")] = probe

    def delete_resource(
        self, workspace: str, project: str, environment: str, address: str
    ) -> None:
        """Delete one resource by address (mutating)."""
        self.mutation_log.append(f"delete_resource:{address}")
        env = self._environment(workspace, project, environment)
        if env is not None:
            self._delete_in_env(env, address)

    def delete_project(self, workspace: str, project: str) -> None:
        """Delete an engagement project once all resources are removed (mutating)."""
        self.mutation_log.append(f"delete_project:{workspace}/{project}")
        key = self._project_key(workspace, project)
        state = self.state.projects.get(key)
        if state and any(env.resources for env in state.environments.values()):
            msg = f"refusing to delete non-empty project {project}"
            raise DeploymentError(msg)
        self.state.projects.pop(key, None)

    def save(self, path: Path) -> None:
        """Persist fake backend state to JSON for multi-command CLI runs."""
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(self.state.model_dump(mode="json"), indent=2, sort_keys=True)
            + "\n",
            encoding="utf-8",
        )

    @classmethod
    def load(cls, path: Path) -> InMemoryRailwayBackend:
        """Load fake backend state from JSON, or initialize defaults if absent."""
        if not path.exists():
            return cls()
        data = json.loads(path.read_text(encoding="utf-8"))
        return cls(FakeState.model_validate(data))

    @staticmethod
    def _project_key(workspace: str, project: str) -> str:
        return f"{workspace}/{project}"

    def _environment(
        self, workspace: str, project: str, environment: str
    ) -> EnvironmentState | None:
        state = self.state.projects.get(self._project_key(workspace, project))
        if state is None:
            return None
        return state.environments.get(environment)

    @staticmethod
    def _delete_in_env(env: EnvironmentState, address: str) -> None:
        env.resources.pop(address, None)
        if address == "database.postgres":
            for child in [
                key
                for key in env.resources
                if key.startswith("database.postgres/") or key == "volume.postgres"
            ]:
                env.resources.pop(child, None)
        if address.startswith("service."):
            name = address.removeprefix("service.")
            for dep_id in [
                d.deployment_id for d in env.deployments.values() if d.service == name
            ]:
                dep = env.deployments[dep_id]
                env.deployments[dep_id] = dep.model_copy(
                    update={"status": DeploymentStatus.REMOVED}
                )

    @staticmethod
    def _latest_deployment(
        env: EnvironmentState, service: str
    ) -> DeploymentRecord | None:
        matches = [
            d
            for d in env.deployments.values()
            if d.service == service and d.status == DeploymentStatus.SUCCESS
        ]
        return max(matches, key=lambda d: d.deployment_id) if matches else None

    @staticmethod
    def _is_stateful(address: str) -> bool:
        return address.startswith(("database.", "bucket.", "volume."))

    @staticmethod
    def _is_privileged(address: str) -> bool:
        return address.startswith(
            ("database.", "bucket.", "volume.postgres", "token.", "schedule.")
        ) or address in {
            "service.control-api",
            "service.workflow-worker",
            "service.sandbox-broker",
        }


class LiveRailwayBackend:
    """Fail-closed Railway CLI backend requiring an explicit scoped token."""

    mode = "live"

    def __init__(
        self,
        *,
        token_ref: str | None = None,
        env: Mapping[str, str] | None = None,
        cli_binary: str = "railway",
    ) -> None:
        """Initialize the live backend without performing any network calls."""
        self.token_ref = token_ref or "env-ref://QAAS_RAILWAY_TOKEN"
        self.env = os.environ if env is None else env
        self.cli_binary = cli_binary

    def require_scoped_token(self) -> str:
        """Resolve and validate a project/environment-scoped Railway token.

        Returns:
            The resolved token string (kept in memory only).

        Raises:
            MissingScopedTokenError: If no token is configured, or scope is not
                explicitly attested as ``project_environment``.
        """
        if not self.token_ref.startswith("env-ref://"):
            msg = "live Railway token must be referenced via env-ref://VAR"
            raise MissingScopedTokenError(msg)
        var = self.token_ref.removeprefix("env-ref://")
        token = self.env.get(var, "").strip()
        scope = self.env.get("QAAS_RAILWAY_TOKEN_SCOPE", "").strip()
        if not token:
            msg = f"live Railway execution requires scoped token env-ref {var}"
            raise MissingScopedTokenError(msg)
        if scope != "project_environment":
            msg = (
                "live Railway token must attest "
                "QAAS_RAILWAY_TOKEN_SCOPE=project_environment"
            )
            raise MissingScopedTokenError(msg)
        if re.fullmatch(r"[A-Za-z0-9_-]{20,}", token) is None:
            msg = "live Railway token format is invalid"
            raise MissingScopedTokenError(msg)
        return token

    def _blocked(self, operation: str) -> NoReturn:
        self.require_scoped_token()
        msg = (
            f"live Railway operation '{operation}' requires CTO-approved live "
            "qualification; refusing unreviewed mutation"
        )
        raise DeploymentError(msg)

    def get_workspace(self, workspace: str) -> WorkspaceInfo | None:
        """Fail closed when no scoped token is present."""
        self._blocked(f"get_workspace:{workspace}")

    def get_project(self, workspace: str, project: str) -> ProjectInfo | None:
        """Fail closed when no scoped token is present."""
        self._blocked(f"get_project:{workspace}/{project}")

    def list_resources(
        self, workspace: str, project: str, environment: str
    ) -> list[ResourceRecord]:
        """Fail closed when no scoped token is present."""
        self._blocked(f"list_resources:{workspace}/{project}/{environment}")

    def list_deployments(
        self, workspace: str, project: str, environment: str
    ) -> list[DeploymentRecord]:
        """Fail closed when no scoped token is present."""
        self._blocked(f"list_deployments:{workspace}/{project}/{environment}")

    def get_capacity(self, workspace: str) -> CapacityInfo:
        """Fail closed when no scoped token is present."""
        self._blocked(f"get_capacity:{workspace}")

    def verify_token(
        self, token_ref: str, *, workspace: str, project: str
    ) -> TokenScope:
        """Verify scoped token presence without mutating Railway state."""
        self.require_scoped_token()
        if token_ref != self.token_ref:
            return TokenScope(valid=False, scope="missing")
        return TokenScope(
            valid=True,
            scope="project_environment",
            workspace=workspace,
            project=project,
        )

    def probe_destination(
        self, host: str, port: int, *, instance_id: str
    ) -> DestinationProbe:
        """Fail closed when no scoped token is present."""
        self._blocked(f"probe_destination:{host}:{port}")

    def ensure_project(
        self,
        workspace: str,
        project: str,
        *,
        instance_id: str,
        environments: list[str],
    ) -> ProjectInfo:
        """Fail closed when no scoped token is present."""
        self._blocked(f"ensure_project:{workspace}/{project}")

    def apply_plan(
        self, plan: SavedPlan, rendered: RenderedInstance
    ) -> list[DeploymentRecord]:
        """Fail closed when no scoped token is present."""
        self._blocked(f"apply_plan:{plan.plan_digest}")

    def get_deployment(self, deployment_id: str) -> DeploymentRecord:
        """Fail closed when no scoped token is present."""
        self._blocked(f"get_deployment:{deployment_id}")

    def snapshot_history(
        self, workspace: str, project: str, environment: str
    ) -> HistorySnapshot:
        """Fail closed when no scoped token is present."""
        self._blocked(f"snapshot_history:{workspace}/{project}/{environment}")

    def delete_resource(
        self, workspace: str, project: str, environment: str, address: str
    ) -> None:
        """Fail closed when no scoped token is present."""
        self._blocked(f"delete_resource:{address}")

    def delete_project(self, workspace: str, project: str) -> None:
        """Fail closed when no scoped token is present."""
        self._blocked(f"delete_project:{workspace}/{project}")


def backend_state_digest(resources: list[ResourceRecord]) -> str:
    """Compute canonical digest of live resource specs for optimistic concurrency."""
    return canonical_sha256(
        [
            {"address": r.address, "spec_digest": r.spec_digest}
            for r in sorted(resources, key=lambda r: r.address)
        ]
    )
