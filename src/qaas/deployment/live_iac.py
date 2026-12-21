"""Thin live Railway IaC CLI driver (beta).

This module implements the :class:`qaas.deployment.backend.RailwayBackend`
protocol using only the official ``railway`` CLI:

- ``railway config plan --out <ARTIFACT>`` to produce a native pinned plan
  artifact (read-only; no ``--project``/``--environment``/``--yes`` flags).
- ``railway config apply --plan <ARTIFACT> --yes`` to apply that exact
  artifact (no ``--project``/``--environment`` flags).
- ``railway environment config --json`` and ``railway service list --json`` for
  genuine live resource/drift reads.
- ``railway deployment list --service <name> --json`` for deployment metadata.

Operations that cannot be performed genuinely through the CLI fail closed
rather than returning synthetic data.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import re
import subprocess
import tempfile
from collections.abc import Collection, Mapping
from pathlib import Path
from typing import Any, NoReturn

from qaas.contracts.canonical import canonical_sha256
from qaas.contracts.redaction import redact_text
from qaas.deployment.backend import (
    CapacityInfo,
    DestinationProbe,
    HistorySnapshot,
    ProjectInfo,
    ResourceRecord,
    TokenScope,
    WorkspaceInfo,
)
from qaas.deployment.errors import (
    DeploymentError,
    DeploymentVerificationError,
    MissingScopedTokenError,
    PlanApprovalError,
)
from qaas.deployment.models import (
    DeploymentRecord,
    DeploymentStatus,
    PlanApproval,
    RenderedInstance,
    ResourceKind,
    SavedPlan,
)

logger = logging.getLogger("qaas.deployment.live_iac")

SUPPORTED_LIVE_READS = frozenset(
    {
        "verify_token",
        "apply_plan",
        "get_deployment",
        "list_deployments",
        "list_resources",
    }
)

REQUIRED_SCOPE_VARS = ("RAILWAY_PROJECT_ID", "RAILWAY_ENVIRONMENT_ID")
PASSTHROUGH_ENV_VARS = (
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "LANG",
    "LC_ALL",
    "TMPDIR",
    "TEMP",
    "TMP",
    "SYSTEMROOT",
    "COMSPEC",
    "PATHEXT",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_DATA_HOME",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "NODE_EXTRA_CA_CERTS",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "RAILWAY_CALLER",
    "RAILWAY_AGENT_SESSION",
)

PRIVILEGED_SERVICES = frozenset({"control-api", "workflow-worker", "sandbox-broker"})

APPLIED_STATUSES = frozenset({"applied", "staged"})


class LiveIacDriver:
    """Beta live Railway backend driven by the official ``railway`` CLI.

    This driver deliberately implements only the narrow surface needed for
    reviewed IaC plan/apply and deployment verification. All other reads and
    mutations fail closed so the driver never invents live state.

    Project and environment scope are carried through ``RAILWAY_PROJECT_ID`` and
    ``RAILWAY_ENVIRONMENT_ID`` in the subprocess environment. Explicit
    ``--project``/``--environment`` flags are only used on commands that support
    them (``service list``, ``deployment list``, ``volume list``).
    """

    mode = "live"

    def __init__(
        self,
        *,
        token_ref: str | None = None,
        env: Mapping[str, str] | None = None,
        cli_binary: str = "railway",
        project_id: str | None = None,
        environment_id: str | None = None,
        timeout_seconds: float = 120.0,
        apply_timeout_seconds: float = 300.0,
    ) -> None:
        """Initialize without performing any network calls."""
        self.token_ref = token_ref or "env-ref://QAAS_RAILWAY_TOKEN"
        self.env = os.environ if env is None else env
        self.cli_binary = cli_binary
        self.project_id = project_id
        self.environment_id = environment_id
        self.timeout_seconds = timeout_seconds
        self.apply_timeout_seconds = apply_timeout_seconds
        self._log: list[dict[str, Any]] = []
        self._deployment_service_map: dict[str, str] = {}

    def require_scoped_token(self) -> str:
        """Resolve and validate a project/environment-scoped Railway token."""
        if not self.token_ref.startswith("env-ref://"):
            msg = "live Railway token must be referenced via env-ref://VAR"
            raise MissingScopedTokenError(msg)
        var = self.token_ref.removeprefix("env-ref://")
        token = self.env.get(var, "").strip()
        if not token:
            msg = f"live Railway execution requires scoped token env-ref {var}"
            raise MissingScopedTokenError(msg)
        scope = self.env.get("QAAS_RAILWAY_TOKEN_SCOPE", "").strip()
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

    def _require_scope(self) -> tuple[str, str]:
        """Return explicit (project_id, environment_id) from constructor or env."""
        project_id = self.project_id or self.env.get("RAILWAY_PROJECT_ID", "").strip()
        environment_id = (
            self.environment_id or self.env.get("RAILWAY_ENVIRONMENT_ID", "").strip()
        )
        if not project_id:
            msg = "live Railway calls require explicit RAILWAY_PROJECT_ID"
            raise MissingScopedTokenError(msg)
        if not environment_id:
            msg = "live Railway calls require explicit RAILWAY_ENVIRONMENT_ID"
            raise MissingScopedTokenError(msg)
        return project_id, environment_id

    def _scope_args(self) -> list[str]:
        """Return explicit --project/--environment args for scoped commands."""
        project_id, environment_id = self._require_scope()
        return ["--project", project_id, "--environment", environment_id]

    def _redact(self, text: str | bytes | None) -> str:
        """Redact the Railway token and any obvious secret-looking values."""
        if text is None:
            return ""
        if isinstance(text, bytes):
            text = text.decode("utf-8", errors="replace")
        try:
            token = self.require_scoped_token()
        except MissingScopedTokenError:
            return redact_text(text)
        return redact_text(text, extra_secrets=(token,))

    def _subprocess_env(self) -> dict[str, str]:
        """Build an environment dict for Railway CLI subprocesses."""
        token = self.require_scoped_token()
        project_id, environment_id = self._require_scope()
        base = {key: self.env[key] for key in PASSTHROUGH_ENV_VARS if key in self.env}
        base["RAILWAY_TOKEN"] = token
        base["RAILWAY_PROJECT_ID"] = project_id
        base["RAILWAY_ENVIRONMENT_ID"] = environment_id
        return base

    def _run(
        self,
        args: list[str],
        *,
        timeout: float | None = None,
        env: Mapping[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        """Run a Railway CLI subprocess with bounded timeout and redacted logs."""
        timeout = timeout if timeout is not None else self.timeout_seconds
        cmd = [self.cli_binary, *args]
        redacted_cmd = self._redact(" ".join(cmd))
        self._log.append({"cmd": redacted_cmd, "timeout": timeout})
        logger.info("railway cli: %s", redacted_cmd)
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                env=env or self._subprocess_env(),
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            safe = self._redact(exc.stderr or "")
            msg = f"railway CLI timed out after {timeout}s: {safe[:200]}"
            raise DeploymentError(msg) from exc
        if proc.returncode != 0:
            safe_stdout = self._redact(proc.stdout or "")[:400]
            safe_stderr = self._redact(proc.stderr or "")[:400]
            msg = (
                f"railway CLI failed ({proc.returncode}): stdout={safe_stdout} "
                f"stderr={safe_stderr}"
            )
            raise DeploymentError(msg)
        logger.debug(
            "railway cli output: %s",
            self._redact(proc.stdout or "")[:400],
        )
        return proc

    def _blocked(self, operation: str) -> NoReturn:
        """Fail closed for unsupported live operations."""
        self.require_scoped_token()
        msg = (
            f"live Railway operation '{operation}' is not supported by the beta "
            "IaC CLI driver; refusing fake data"
        )
        raise DeploymentError(msg)

    def verify_token(
        self, token_ref: str, *, workspace: str, project: str
    ) -> TokenScope:
        """Verify token scope by performing a real read against Railway.

        Uses ``railway environment config --json`` because it is a genuine
        project/environment-scoped read that works for empty targets.
        ``railway deployment list`` requires a service selector and fails on
        empty or multi-service projects in CLI 5.57.9.
        """
        try:
            self.require_scoped_token()
        except MissingScopedTokenError:
            return TokenScope(valid=False, scope="missing")
        if token_ref != self.token_ref:
            return TokenScope(valid=False, scope="missing")
        try:
            self._environment_config()
        except DeploymentError as exc:
            self._redact(str(exc))
            return TokenScope(
                valid=False,
                scope="missing",
                workspace=workspace,
                project=project,
            )
        return TokenScope(
            valid=True,
            scope="project_environment",
            workspace=workspace,
            project=project,
        )

    def get_workspace(self, workspace: str) -> WorkspaceInfo | None:
        """Fail closed: workspace metadata is not available via the beta CLI."""
        self._blocked(f"get_workspace:{workspace}")

    def get_project(self, workspace: str, project: str) -> ProjectInfo | None:
        """Fail closed: project metadata is not available via the beta CLI."""
        self._blocked(f"get_project:{workspace}/{project}")

    def is_target_empty(
        self,
        workspace: str,
        project: str,
        environment: str,
        *,
        allowed_shared_variables: Collection[str] = (),
    ) -> bool:
        """Return True when no resources or unapproved shared variables exist.

        Uses ``railway environment config --json`` so the check is genuine even
        when nothing has been deployed yet. ``allowed_shared_variables`` is
        restricted to variables explicitly seeded by the launch wizard.
        """
        self._log.append(
            {"op": "is_target_empty", "workspace": workspace, "project": project}
        )
        config = self._environment_config()
        return _environment_config_is_empty(
            config, allowed_shared_variables=allowed_shared_variables
        )

    def list_resources(
        self, workspace: str, project: str, environment: str
    ) -> list[ResourceRecord]:
        """List live resources using ``railway environment config`` and helpers.

        Returns service, volume, bucket, and shared-variable records mapped to
        the addresses used by the q2 blueprint. Resources the CLI cannot expose
        (domains, per-service variables, tokens, schedules, identities) are
        omitted rather than invented.
        """
        self._log.append(
            {"op": "list_resources", "workspace": workspace, "project": project}
        )
        config = self._environment_config()
        service_names = self._service_names()
        volume_names = self._volume_names()
        bucket_names = self._bucket_names()
        return _resource_records_from_environment_config(
            config, service_names, volume_names, bucket_names
        )

    def get_capacity(self, workspace: str) -> CapacityInfo:
        """Fail closed: sandbox capacity is not available via the beta CLI."""
        self._blocked(f"get_capacity:{workspace}")

    def probe_destination(
        self, host: str, port: int, *, instance_id: str
    ) -> DestinationProbe:
        """Fail closed: destination probes are not available via the beta CLI."""
        self._blocked(f"probe_destination:{host}:{port}")

    def snapshot_history(
        self, workspace: str, project: str, environment: str
    ) -> HistorySnapshot:
        """Fail closed: PostgreSQL/bucket history is not readable via the CLI."""
        self._blocked(f"snapshot_history:{workspace}/{project}/{environment}")

    def ensure_project(
        self,
        workspace: str,
        project: str,
        *,
        instance_id: str,
        environments: list[str],
    ) -> ProjectInfo:
        """Fail closed: project creation is not performed by the beta CLI."""
        self._blocked(f"ensure_project:{workspace}/{project}")

    def delete_resource(
        self, workspace: str, project: str, environment: str, address: str
    ) -> None:
        """Fail closed: per-resource deletion is not supported by the beta CLI."""
        self._blocked(f"delete_resource:{address}")

    def delete_project(self, workspace: str, project: str) -> None:
        """Fail closed: project deletion is not supported by the beta CLI."""
        self._blocked(f"delete_project:{workspace}/{project}")

    def list_deployments(
        self, workspace: str, project: str, environment: str
    ) -> list[DeploymentRecord]:
        """List deployments by iterating services and filtering deployments.

        ``railway deployment list`` requires a service selector in CLI 5.57.9,
        so the driver queries each service in scope.
        """
        self._log.append(
            {"op": "list_deployments", "workspace": workspace, "project": project}
        )
        services = self._service_names()
        records: list[DeploymentRecord] = []
        for service_name in services.values():
            for item in self._list_deployments_for_service(service_name, limit=250):
                records.append(_parse_deployment_record(item, service_name))
        return records

    def get_deployment(self, deployment_id: str) -> DeploymentRecord:
        """Fetch one deployment by listing the service it belongs to.

        The driver keeps an internal deployment-id -> service-name map populated
        during apply. If the mapping is missing, it enumerates services.
        """
        self._log.append({"op": "get_deployment", "deployment_id": deployment_id})
        service_name = self._deployment_service_map.get(deployment_id)
        if service_name is None:
            service_name = self._find_service_for_deployment(deployment_id)
        for item in self._list_deployments_for_service(service_name, limit=250):
            if str(item.get("id") or "") == deployment_id:
                return _parse_deployment_record(item, service_name)
        msg = f"deployment {deployment_id} not found for service {service_name}"
        raise DeploymentVerificationError(msg)

    def _find_service_for_deployment(self, deployment_id: str) -> str:
        """Enumerate service deployment lists to find which service owns an ID."""
        for service_name in self._service_names().values():
            for item in self._list_deployments_for_service(service_name, limit=250):
                if str(item.get("id") or "") == deployment_id:
                    return service_name
        msg = f"deployment {deployment_id} not found in any service"
        raise DeploymentVerificationError(msg)

    def _list_deployments_for_service(
        self, service_name: str, limit: int
    ) -> list[dict[str, Any]]:
        """Run ``railway deployment list --service <name>`` and return raw items."""
        proc = self._run(
            [
                "deployment",
                "list",
                *self._scope_args(),
                "--service",
                service_name,
                "--limit",
                str(limit),
                "--json",
            ],
            timeout=self.timeout_seconds,
        )
        parsed = _parse_json(proc.stdout)
        if isinstance(parsed, dict):
            parsed = parsed.get("deployments", [parsed])
        if not isinstance(parsed, list):
            msg = "railway deployment list output did not contain a deployments list"
            raise DeploymentVerificationError(msg)
        return [item for item in parsed if isinstance(item, dict)]

    def _environment_config(self) -> dict[str, Any]:
        """Run ``railway environment config --json`` and return the parsed config."""
        _, environment_id = self._require_scope()
        proc = self._run(
            ["environment", "config", "--environment", environment_id, "--json"],
            timeout=self.timeout_seconds,
        )
        parsed = _parse_json(proc.stdout)
        if not isinstance(parsed, dict):
            msg = "railway environment config output is not a JSON object"
            raise DeploymentVerificationError(msg)
        return parsed

    def _service_names(self) -> dict[str, str]:
        """Return service id -> name mapping from ``railway service list --json``."""
        proc = self._run(
            ["service", "list", *self._scope_args(), "--json"],
            timeout=self.timeout_seconds,
        )
        parsed = _parse_json(proc.stdout)
        if not isinstance(parsed, list):
            msg = "railway service list output is not a JSON array"
            raise DeploymentVerificationError(msg)
        mapping: dict[str, str] = {}
        for item in parsed:
            if not isinstance(item, dict):
                continue
            sid = item.get("id")
            name = item.get("name")
            if isinstance(sid, str) and isinstance(name, str) and sid and name:
                mapping[sid] = name
        return mapping

    def _volume_names(self) -> dict[str, str]:
        """Return volume id -> name mapping from ``railway volume list --json``."""
        proc = self._run(["volume", "list", "--json"], timeout=self.timeout_seconds)
        parsed = _parse_json(proc.stdout)
        items: list[Any] = []
        if isinstance(parsed, dict):
            items = parsed.get("volumes", [])
        elif isinstance(parsed, list):
            items = parsed
        mapping: dict[str, str] = {}
        for item in items:
            if not isinstance(item, dict):
                continue
            vid = item.get("id")
            name = item.get("name")
            if isinstance(vid, str) and isinstance(name, str) and vid and name:
                mapping[vid] = name
        return mapping

    def _bucket_names(self) -> dict[str, str]:
        """Return bucket id -> name mapping from ``railway bucket list --json``."""
        _, environment_id = self._require_scope()
        proc = self._run(
            ["bucket", "list", "--environment", environment_id, "--json"],
            timeout=self.timeout_seconds,
        )
        parsed = _parse_json(proc.stdout)
        if not isinstance(parsed, list):
            msg = "railway bucket list output is not a JSON array"
            raise DeploymentVerificationError(msg)
        mapping: dict[str, str] = {}
        for item in parsed:
            if not isinstance(item, dict):
                continue
            bid = item.get("id")
            name = item.get("name")
            if isinstance(bid, str) and isinstance(name, str) and bid and name:
                mapping[bid] = name
        return mapping

    def generate_native_plan(self, plan: SavedPlan, rendered: RenderedInstance) -> Path:
        """Produce a native Railway plan artifact and bind it to ``plan``.

        Runs ``railway config plan --file <blueprint> --json --out <artifact>``.
        The artifact's ``configEtag`` becomes ``native_plan_etag`` and its
        deterministic ``changeSetHash`` (or a content digest) becomes
        ``native_plan_id``. The caller is responsible for cleaning up the
        returned path after apply or on abort.
        """
        self._log.append(
            {"op": "generate_native_plan", "plan_digest": plan.plan_digest}
        )
        if plan.rendered_config_digest != rendered.config_digest:
            msg = "saved plan rendered_config_digest does not match rendered instance"
            raise PlanApprovalError(msg)

        env = self._subprocess_env()
        env["QAAS_BLUEPRINT_CONFIG_JSON"] = json.dumps(
            rendered.config.model_dump(mode="json", by_alias=True)
        )
        env["RAILWAY_IAC_CONTEXT"] = json.dumps(
            {
                "command": "plan",
                "environment": rendered.environment,
                "environmentName": rendered.environment,
            }
        )

        blueprint_path = rendered.config.instance_config.get(
            "_blueprint_path", ".railway/railway.ts"
        )
        if not isinstance(blueprint_path, str):
            blueprint_path = ".railway/railway.ts"

        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=".railway-plan.json",
            prefix="qaas-native-plan-",
            delete=False,
        ) as plan_file:
            native_plan_path = Path(plan_file.name)

        try:
            self._run(
                [
                    "config",
                    "plan",
                    "--file",
                    blueprint_path,
                    "--json",
                    "--out",
                    str(native_plan_path),
                ],
                timeout=self.apply_timeout_seconds,
                env=env,
            )
            native_id, native_etag = _parse_native_plan_identity(native_plan_path)
            plan.native_plan_id = native_id
            plan.native_plan_etag = native_etag
            plan.native_plan_path = str(native_plan_path)
        except Exception:
            with contextlib.suppress(OSError):
                native_plan_path.unlink(missing_ok=True)
            raise

        return native_plan_path

    def apply_plan(
        self, plan: SavedPlan, rendered: RenderedInstance
    ) -> list[DeploymentRecord]:
        """Apply the already-bound native Railway plan artifact.

        ``generate_native_plan`` must have produced and bound ``plan`` before
        approval. This method only runs ``railway config apply --plan <path>
        --json --yes`` and reconciles the exact new deployment IDs by comparing
        before/after per-service deployment lists.
        """
        self._log.append({"op": "apply_plan", "plan_digest": plan.plan_digest})
        if plan.rendered_config_digest != rendered.config_digest:
            msg = "saved plan rendered_config_digest does not match rendered instance"
            raise PlanApprovalError(msg)

        native_plan_path_str = plan.native_plan_path
        if not native_plan_path_str:
            msg = "saved plan has no bound native Railway plan artifact"
            raise PlanApprovalError(msg)
        native_plan_path = Path(native_plan_path_str)
        if not native_plan_path.is_file():
            msg = f"bound native Railway plan artifact is missing: {native_plan_path}"
            raise PlanApprovalError(msg)

        try:
            artifact_id, artifact_etag = _parse_native_plan_identity(native_plan_path)
        except DeploymentVerificationError:
            with contextlib.suppress(OSError):
                native_plan_path.unlink(missing_ok=True)
            raise

        if plan.native_plan_id and plan.native_plan_id != artifact_id:
            msg = "bound native plan identity does not match the artifact on disk"
            raise PlanApprovalError(msg)
        if plan.native_plan_etag and plan.native_plan_etag != artifact_etag:
            msg = (
                "bound native plan configEtag does not match the artifact on disk; "
                "the environment may have drifted since the plan was generated"
            )
            raise PlanApprovalError(msg)

        before = self._deployment_ids_by_service()

        env = self._subprocess_env()
        apply_args = [
            "config",
            "apply",
            "--plan",
            str(native_plan_path),
            "--json",
            "--yes",
        ]
        if plan.destructive:
            apply_args.append("--confirm-destructive")

        try:
            apply_proc = self._run(
                apply_args,
                timeout=self.apply_timeout_seconds,
                env=env,
            )
            apply_result = _parse_json(apply_proc.stdout)
            _assert_apply_result_success(apply_result)
            candidate_ids = _candidate_deployment_ids_from_apply(apply_result)

            after = self._deployment_ids_by_service()
            new_ids = _reconcile_new_deployment_ids(before, after)

            if candidate_ids and not candidate_ids.issubset(new_ids):
                msg = (
                    "apply result reported deployment IDs that do not match "
                    "the reconciled before/after deployment lists"
                )
                raise DeploymentVerificationError(msg)

            if not new_ids:
                msg = (
                    "railway config apply succeeded but no new "
                    "deployments were observed"
                )
                raise DeploymentVerificationError(msg)

            records = self._records_for_new_deployments(new_ids, after)
            for record in records:
                record.plan_digest = plan.plan_digest
        finally:
            with contextlib.suppress(OSError):
                native_plan_path.unlink(missing_ok=True)

        return records

    def _deployment_ids_by_service(self) -> dict[str, set[str]]:
        """Return service-name -> set of deployment IDs observed right now."""
        services = self._service_names()
        result: dict[str, set[str]] = {}
        for service_name in services.values():
            ids: set[str] = set()
            for item in self._list_deployments_for_service(service_name, limit=250):
                did = str(item.get("id") or "")
                if did:
                    ids.add(did)
            result[service_name] = ids
        return result

    def _records_for_new_deployments(
        self,
        new_ids: set[str],
        ids_by_service: dict[str, set[str]],
    ) -> list[DeploymentRecord]:
        """Build deployment records for the reconciled new IDs."""
        records: list[DeploymentRecord] = []
        for service_name, ids in ids_by_service.items():
            for did in ids & new_ids:
                self._deployment_service_map[did] = service_name
                records.append(
                    DeploymentRecord(
                        deployment_id=did,
                        service=service_name,
                        status=DeploymentStatus.PENDING,
                        image="",
                        plan_digest="",
                    )
                )
        return records

    def supported_live_reads(self) -> set[str]:
        """Return the set of live reads this beta driver genuinely supports."""
        return set(SUPPORTED_LIVE_READS)


def _parse_json(text: str) -> Any:
    """Parse CLI JSON output, returning the parsed object or an empty list."""
    text = text.strip()
    if not text:
        return []
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        logger.warning("railway CLI returned non-JSON output: %s", exc)
        return []


def _optional_str(value: Any) -> str | None:
    """Return a string value, or None if missing/empty."""
    if value is None or value == "":
        return None
    return str(value)


def _parse_deployment_status(value: Any) -> DeploymentStatus | None:
    """Map Railway deployment status strings to DeploymentStatus enum."""
    if value is None:
        return None
    status = str(value).upper()
    try:
        return DeploymentStatus(status)
    except ValueError:
        return None


def _parse_deployment_record(
    item: dict[str, Any], service_name: str
) -> DeploymentRecord:
    """Parse one deployment object from ``railway deployment list`` output."""
    deployment_id = _optional_str(item.get("id"))
    if not deployment_id:
        msg = "railway deployment list item missing deployment id"
        raise DeploymentVerificationError(msg)
    status = _parse_deployment_status(item.get("status"))
    if status is None:
        status = DeploymentStatus.FAILED
    meta = item.get("meta")
    if not isinstance(meta, dict):
        meta = {}
    return DeploymentRecord(
        deployment_id=deployment_id,
        service=service_name,
        status=status,
        image="",
        plan_digest="",
        previous_deployment_id=None,
        env_flags={},
        meta=meta,
    )


def _parse_native_plan_identity(plan_path: Path) -> tuple[str, str]:
    """Read a native Railway plan artifact and return (identity, configEtag).

    CLI 5.57.9 artifacts have no ``planId``; they use ``changeSetHash`` as their
    deterministic identity. If that field is missing, the artifact content is
    hashed instead. ``configEtag`` is required.
    """
    try:
        text = plan_path.read_text(encoding="utf-8")
    except OSError as exc:
        msg = f"native Railway plan artifact is unreadable: {exc}"
        raise DeploymentVerificationError(msg) from exc
    parsed = _parse_json(text)
    if not isinstance(parsed, dict):
        msg = "native Railway plan artifact is not a JSON object"
        raise DeploymentVerificationError(msg)
    if parsed.get("kind") != "railway.config.plan":
        msg = "native Railway plan artifact has unexpected kind"
        raise DeploymentVerificationError(msg)
    config_etag = parsed.get("configEtag")
    if not isinstance(config_etag, str) or not config_etag:
        msg = "native Railway plan artifact missing configEtag"
        raise DeploymentVerificationError(msg)
    native_id = parsed.get("changeSetHash")
    if not isinstance(native_id, str) or not native_id:
        native_id = canonical_sha256(parsed)
    return native_id, config_etag


def _assert_apply_result_success(apply_result: Any) -> None:
    """Fail closed if the apply JSON result is not a successful applied/staged shape."""
    if not isinstance(apply_result, dict):
        msg = "railway config apply output is not a JSON object"
        raise DeploymentVerificationError(msg)
    status = apply_result.get("status")
    if not isinstance(status, str):
        msg = "railway config apply output missing status"
        raise DeploymentVerificationError(msg)
    if status not in APPLIED_STATUSES:
        diagnostics = apply_result.get("diagnostics")
        diag_text = ""
        if isinstance(diagnostics, list):
            diag_text = "; ".join(
                str(d.get("message", d)) for d in diagnostics if isinstance(d, dict)
            )
        msg = f"railway config apply did not succeed (status={status})"
        if diag_text:
            msg = f"{msg}: {diag_text}"
        raise DeploymentVerificationError(msg)
    changes = apply_result.get("changes", [])
    if isinstance(changes, list):
        failed = [
            str(c.get("path") or c.get("summary") or c.get("kind") or "change")
            for c in changes
            if isinstance(c, dict)
            and str(c.get("status")).lower() in {"failed", "error"}
        ]
        if failed:
            msg = f"railway config apply contained failed changes: {', '.join(failed)}"
            raise DeploymentVerificationError(msg)


def _candidate_deployment_ids_from_apply(apply_result: dict[str, Any]) -> set[str]:
    """Extract candidate deployment IDs from an apply result, if any are present."""
    candidates: set[str] = set()
    top_deployment_id = apply_result.get("deploymentId")
    if isinstance(top_deployment_id, str) and top_deployment_id:
        candidates.add(top_deployment_id)
    for change in apply_result.get("changes", []):
        if not isinstance(change, dict):
            continue
        outputs = change.get("outputs")
        if isinstance(outputs, dict):
            for _key, value in outputs.items():
                if isinstance(value, str) and re.fullmatch(
                    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                    value,
                ):
                    candidates.add(value)
                if isinstance(value, dict):
                    for nested in value.values():
                        if isinstance(nested, str) and re.fullmatch(
                            r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                            nested,
                        ):
                            candidates.add(nested)
    return candidates


def _reconcile_new_deployment_ids(
    before: dict[str, set[str]], after: dict[str, set[str]]
) -> set[str]:
    """Return deployment IDs that appeared between ``before`` and ``after``."""
    new_ids: set[str] = set()
    for service_name, after_ids in after.items():
        before_ids = before.get(service_name, set())
        new_ids.update(after_ids - before_ids)
    return new_ids


def _environment_config_is_empty(
    config: dict[str, Any], *, allowed_shared_variables: Collection[str] = ()
) -> bool:
    """Return True when no resources or unapproved shared variables exist."""
    for key in ("services", "volumes", "buckets"):
        section = config.get(key)
        if not isinstance(section, dict):
            continue
        for item in section.values():
            if isinstance(item, dict) and not item.get("isDeleted"):
                return False
    shared = config.get("sharedVariables")
    if not isinstance(shared, dict):
        return True
    return set(shared).issubset(set(allowed_shared_variables))


def _resource_records_from_environment_config(
    config: dict[str, Any],
    service_names: dict[str, str],
    volume_names: dict[str, str],
    bucket_names: dict[str, str],
) -> list[ResourceRecord]:
    """Build q2 ResourceRecords from CLI environment config output."""
    records: list[ResourceRecord] = []
    services = config.get("services")
    if isinstance(services, dict):
        for sid, svc in services.items():
            if not isinstance(svc, dict) or svc.get("isDeleted"):
                continue
            name = service_names.get(sid)
            if not name:
                logger.warning("live service %s has no name mapping; skipping", sid)
                continue
            spec = _service_spec_digest_payload(svc)
            records.append(
                ResourceRecord(
                    address=f"service.{name}",
                    kind=ResourceKind.SERVICE,
                    name=name,
                    spec_digest=canonical_sha256(spec),
                    provider_id=sid,
                    stateful=False,
                    privileged=name in PRIVILEGED_SERVICES,
                    config={"source": spec.get("source"), "build": spec.get("build")},
                )
            )

    volumes = config.get("volumes")
    if isinstance(volumes, dict):
        for vid, vol in volumes.items():
            if not isinstance(vol, dict) or vol.get("isDeleted"):
                continue
            name = volume_names.get(vid) or vid
            spec = {"size_mb": vol.get("sizeMb"), "region": vol.get("region")}
            records.append(
                ResourceRecord(
                    address=f"volume.{name}",
                    kind=ResourceKind.VOLUME,
                    name=name,
                    spec_digest=canonical_sha256(spec),
                    provider_id=vid,
                    stateful=True,
                    privileged=name == "postgres-volume",
                    config=spec,
                )
            )

    buckets = config.get("buckets")
    if isinstance(buckets, dict):
        for bid, bkt in buckets.items():
            if not isinstance(bkt, dict) or bkt.get("isDeleted"):
                continue
            name = bucket_names.get(bid) or bid
            spec = {"region": bkt.get("region")}
            records.append(
                ResourceRecord(
                    address=f"bucket.{name}",
                    kind=ResourceKind.BUCKET,
                    name=name,
                    spec_digest=canonical_sha256(spec),
                    provider_id=bid,
                    stateful=True,
                    privileged=True,
                    config=spec,
                )
            )

    return records


def _service_spec_digest_payload(svc: dict[str, Any]) -> dict[str, Any]:
    """Return a deterministic, non-secret payload describing a live service."""
    source = svc.get("source")
    if isinstance(source, dict):
        source_payload = {
            k: source.get(k)
            for k in ("image", "repo", "branch", "commitSha", "rootDirectory")
        }
    else:
        source_payload = {}
    build = svc.get("build")
    build_payload: dict[str, Any] = {}
    if isinstance(build, dict):
        build_payload = {
            k: build.get(k) for k in ("builder", "dockerfilePath", "buildCommand")
        }
    deploy = svc.get("deploy")
    deploy_payload: dict[str, Any] = {}
    if isinstance(deploy, dict):
        deploy_payload = {
            "startCommand": deploy.get("startCommand"),
            "numReplicas": deploy.get("numReplicas"),
        }
    return {
        "source": source_payload,
        "build": build_payload,
        "deploy": deploy_payload,
    }


def write_saved_plan_artifacts(
    plan: SavedPlan,
    approval: PlanApproval,
    out_dir: Path,
    *,
    cleanup_source: bool = False,
) -> dict[str, Path]:
    """Write plan evidence and optionally remove the temporary native source.

    Returns:
        Mapping of artifact names to written file paths.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    plan_path = out_dir / "saved-plan.json"
    approval_path = out_dir / "plan-approval.json"
    native_path = out_dir / "native-plan.json"
    source = Path(plan.native_plan_path) if plan.native_plan_path else None
    plan_data = plan.model_dump(mode="json")
    if source and source.is_file():
        if source != native_path:
            native_path.write_bytes(source.read_bytes())
        plan_data["native_plan_path"] = str(native_path)
        if cleanup_source:
            if source != native_path:
                source.unlink(missing_ok=True)
            plan.native_plan_path = str(native_path)
    elif source is not None:
        native_path = source
    plan_path.write_text(
        json.dumps(plan_data, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    approval_path.write_text(
        json.dumps(approval.model_dump(mode="json"), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return {"plan": plan_path, "approval": approval_path, "native_plan": native_path}
