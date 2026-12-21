"""Authenticated live Railway execution for the interactive client launch."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import typer

from qaas.consultant.credentials import MasterKeyCredentialProvider
from qaas.consultant.launch import LaunchArtifacts, LaunchInputs
from qaas.deployment.errors import DeploymentError

_ENV_REF_RE = re.compile(r"^env-ref://(?P<name>[A-Za-z_][A-Za-z0-9_]*)$")
_SHARED_SECRET_NAMES = (
    "RAILWAY_BROKER_TOKEN",
    "QAAS_BROKER_SERVICE_TOKEN",
    "QAAS_INSTANCE_HMAC_KEY",
    "QAAS_CONTROL_API_TOKEN",
)


def _environment_name(reference: str) -> str:
    match = _ENV_REF_RE.match(reference)
    if match is None:
        msg = f"unsupported environment secret reference: {reference}"
        raise DeploymentError(msg)
    return match.group("name")


def _required_value(name: str, *, interactive: bool, secret: bool = True) -> str:
    value = os.environ.get(name, "")
    if not value and interactive:
        value = typer.prompt(name, hide_input=secret)
    if not value:
        msg = f"required launch value {name} is missing from the environment"
        raise DeploymentError(msg)
    return value


def _validate_secrets(secrets: dict[str, str], *, include_shared: bool) -> None:
    if len(secrets["QAAS_CONSULTANT_MASTER_KEY"].encode("utf-8")) < 16:
        msg = "QAAS_CONSULTANT_MASTER_KEY must contain at least 16 bytes"
        raise DeploymentError(msg)
    if not secrets["QAAS_RAILWAY_TOKEN"].strip():
        msg = "the Railway operator token must not be empty"
        raise DeploymentError(msg)
    if not re.fullmatch(r"[0-9a-fA-F]{64}", secrets["QAAS_INSTANCE_SIGNING_KEY"]):
        msg = "QAAS_INSTANCE_SIGNING_KEY must contain exactly 64 hex characters"
        raise DeploymentError(msg)
    if not include_shared:
        return
    if not secrets["RAILWAY_BROKER_TOKEN"].strip():
        msg = "RAILWAY_BROKER_TOKEN must not be empty"
        raise DeploymentError(msg)
    broker_token = secrets["QAAS_BROKER_SERVICE_TOKEN"]
    if not re.fullmatch(r"\S{24,512}", broker_token):
        msg = "QAAS_BROKER_SERVICE_TOKEN must contain 24-512 non-whitespace characters"
        raise DeploymentError(msg)
    for name in ("QAAS_INSTANCE_HMAC_KEY", "QAAS_INSTANCE_SIGNING_KEY"):
        if not re.fullmatch(r"[0-9a-fA-F]{64}", secrets[name]):
            msg = f"{name} must contain exactly 64 hex characters"
            raise DeploymentError(msg)
    if not secrets["QAAS_CONTROL_API_TOKEN"].strip():
        msg = "QAAS_CONTROL_API_TOKEN must not be empty"
        raise DeploymentError(msg)


def _redact(text: str, secrets: dict[str, str]) -> str:
    result = text
    for value in secrets.values():
        if value:
            result = result.replace(value, "<redacted>")
    return result


def _safe_string(payload: dict[str, Any], key: str) -> str | None:
    value = payload.get(key)
    return value if isinstance(value, str) else None


def _safe_deployments(payload: dict[str, Any]) -> list[dict[str, str]]:
    raw = payload.get("deployments", [])
    if not isinstance(raw, list):
        return []
    deployments: list[dict[str, str]] = []
    for item in raw:
        if isinstance(item, str):
            deployments.append({"deployment_id": item})
        elif isinstance(item, dict):
            record = {
                key: item[key]
                for key in ("deployment_id", "service", "status")
                if isinstance(item.get(key), str)
            }
            if record:
                deployments.append(record)
    return deployments


def _safe_issues(value: Any) -> list[dict[str, str]]:
    if not isinstance(value, list):
        return []
    issues: list[dict[str, str]] = []
    for item in value:
        if not isinstance(item, dict):
            continue
        issue = {
            key: item[key]
            for key in ("check_id", "category", "status", "message")
            if isinstance(item.get(key), str)
        }
        if issue:
            issues.append(issue)
    return issues


def _safe_readiness(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, dict):
        return None
    return {
        "passed": value.get("passed") is True,
        "deployment_ready": value.get("deployment_ready") is True,
        "issues": _safe_issues(value.get("issues")),
    }


def _process_text(value: str | bytes | None) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value or ""


def _run(
    command: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    secrets: dict[str, str],
    input_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
    try:
        result = subprocess.run(
            command,
            cwd=cwd,
            env=env,
            input=input_text,
            capture_output=True,
            text=True,
            timeout=1800,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        output = _redact(_process_text(exc.stdout) + _process_text(exc.stderr), secrets)
        msg = f"launch command timed out: {command[0]} {output[-2000:]}"
        raise DeploymentError(msg) from exc
    if result.returncode != 0:
        output = _redact(result.stdout + result.stderr, secrets)
        msg = f"launch command failed ({result.returncode}): {output[-4000:]}"
        raise DeploymentError(msg)
    return result


def _base_environment() -> dict[str, str]:
    env = os.environ.copy()
    for name in (
        "RAILWAY_TOKEN",
        "QAAS_RAILWAY_TOKEN",
        "QAAS_RAILWAY_TOKEN_SCOPE",
        "QAAS_CONSULTANT_MASTER_KEY",
        "QAAS_CONSULTANT_TOKEN",
        "QAAS_INSTANCE_SIGNING_KEY",
        *_SHARED_SECRET_NAMES,
    ):
        env.pop(name, None)
    return env


def _railway_env(
    inputs: LaunchInputs, operator_token: str, instance_id: str
) -> dict[str, str]:
    env = _base_environment()
    env["RAILWAY_TOKEN"] = operator_token
    env["RAILWAY_PROJECT_ID"] = inputs.railway_project_id or ""
    env["RAILWAY_ENVIRONMENT_ID"] = inputs.railway_environment_id or ""
    env["RAILWAY_CALLER"] = "qaas-consultant-launch"
    env["RAILWAY_AGENT_SESSION"] = f"qaas-launch-{instance_id}"
    return env


def _consultant_env(
    inputs: LaunchInputs,
    secrets: dict[str, str],
    *,
    token_name: str,
    signing_name: str,
) -> dict[str, str]:
    env = _base_environment()
    env[token_name] = secrets[token_name]
    env[signing_name] = secrets[signing_name]
    env["QAAS_CONSULTANT_MASTER_KEY"] = secrets["QAAS_CONSULTANT_MASTER_KEY"]
    env["QAAS_CONSULTANT_TOKEN"] = secrets["QAAS_CONSULTANT_TOKEN"]
    env["QAAS_RAILWAY_TOKEN_SCOPE"] = "project_environment"
    env["RAILWAY_PROJECT_ID"] = inputs.railway_project_id or ""
    env["RAILWAY_ENVIRONMENT_ID"] = inputs.railway_environment_id or ""
    return env


def _railway_scope(inputs: LaunchInputs) -> list[str]:
    if not inputs.railway_project_id or not inputs.railway_environment_id:
        msg = "Railway project and environment IDs are required for live launch"
        raise DeploymentError(msg)
    return [
        "railway",
        "environment",
        "--project",
        inputs.railway_project_id,
        "--environment",
        inputs.railway_environment_id,
    ]


def _read_shared_variables(
    scope: list[str], *, repo_root: Path, env: dict[str, str], secrets: dict[str, str]
) -> dict[str, Any]:
    readback = _run(
        [*scope[:2], "config", *scope[2:], "--json"],
        cwd=repo_root,
        env=env,
        secrets=secrets,
    )
    try:
        config = json.loads(readback.stdout)
    except json.JSONDecodeError as exc:
        msg = "Railway shared-variable readback was not valid JSON"
        raise DeploymentError(msg) from exc
    shared = config.get("sharedVariables", {})
    if not isinstance(shared, dict):
        msg = "Railway shared-variable readback has an unsupported shape"
        raise DeploymentError(msg)
    return shared


def _edit_shared_variables(
    scope: list[str],
    payload: dict[str, Any],
    *,
    repo_root: Path,
    env: dict[str, str],
    secrets: dict[str, str],
) -> None:
    _run(
        [*scope[:2], "edit", *scope[2:], "--json"],
        cwd=repo_root,
        env=env,
        secrets=secrets,
        input_text=json.dumps(payload),
    )


def _remove_shared_variables(
    inputs: LaunchInputs,
    *,
    repo_root: Path,
    env: dict[str, str],
    secrets: dict[str, str],
) -> None:
    payload = {"sharedVariables": dict.fromkeys(_SHARED_SECRET_NAMES)}
    _edit_shared_variables(
        _railway_scope(inputs), payload, repo_root=repo_root, env=env, secrets=secrets
    )
    remaining = _read_shared_variables(
        _railway_scope(inputs), repo_root=repo_root, env=env, secrets=secrets
    )
    residual = [name for name in _SHARED_SECRET_NAMES if name in remaining]
    if residual:
        msg = f"shared-variable cleanup did not remove: {', '.join(residual)}"
        raise DeploymentError(msg)


def _seed_shared_variables(
    inputs: LaunchInputs,
    *,
    repo_root: Path,
    env: dict[str, str],
    secrets: dict[str, str],
) -> None:
    scope = _railway_scope(inputs)
    existing = _read_shared_variables(
        scope, repo_root=repo_root, env=env, secrets=secrets
    )
    conflicts = [name for name in _SHARED_SECRET_NAMES if name in existing]
    if conflicts:
        msg = (
            "clean launch refuses to overwrite existing Railway shared variables: "
            f"{', '.join(conflicts)}"
        )
        raise DeploymentError(msg)
    payload = {
        "sharedVariables": {
            name: {"value": secrets[name]} for name in _SHARED_SECRET_NAMES
        }
    }
    _edit_shared_variables(
        scope, payload, repo_root=repo_root, env=env, secrets=secrets
    )
    try:
        committed = _read_shared_variables(
            scope, repo_root=repo_root, env=env, secrets=secrets
        )
        missing = [name for name in _SHARED_SECRET_NAMES if name not in committed]
        if missing:
            msg = f"Railway shared variables were not committed: {', '.join(missing)}"
            raise DeploymentError(msg)
    except Exception:
        _remove_shared_variables(inputs, repo_root=repo_root, env=env, secrets=secrets)
        raise


def _consultant_command(
    command: str,
    inputs: LaunchInputs,
    artifacts: LaunchArtifacts,
    consultant_id: str,
    *,
    preflight_only: bool = False,
    expected_plan_digest: str | None = None,
) -> list[str]:
    instance_id = inputs.instance_config.instance_id
    state_path = artifacts.output_dir / "launch-state.json"
    base = [
        sys.executable,
        "-m",
        "qaas.consultant.cli",
        command,
        "--instance",
        instance_id,
        "--consultant",
        consultant_id,
        "--state",
        str(state_path),
    ]
    if command == "init":
        return [*base, "--config", str(artifacts.config_path)]
    reviewer = inputs.instance_config.reviewers[0].reviewer_id
    command_line = [
        *base,
        "--instance-config",
        str(artifacts.config_path),
        "--railway-backend",
        "live",
        "--token-ref",
        inputs.railway_token_ref,
        "--reviewer",
        reviewer,
        "--signing-key-ref",
        inputs.signing_key_ref,
        "--confirm",
        "--confirm-instance-id",
        instance_id,
        "--plan-out",
        str(artifacts.output_dir),
        "--source-build-mode",
        "github",
        "--source-build-commit-sha",
        inputs.source_build_commit_sha,
    ]
    if preflight_only:
        command_line.append("--preflight-only")
    elif expected_plan_digest is not None:
        command_line.extend(
            [
                "--expected-plan-digest",
                expected_plan_digest,
                "--allow-seeded-shared-variables",
            ]
        )
    return command_line


def apply_launch(
    inputs: LaunchInputs,
    artifacts: LaunchArtifacts,
    *,
    repo_root: Path,
    interactive: bool,
    preflight_only: bool = False,
    expected_plan_digest: str | None = None,
) -> str:
    """Run live preflight, then seed secrets and apply only the reviewed plan."""
    if not inputs.railway_project_id or not inputs.railway_environment_id:
        msg = "Railway project and environment IDs are required for live launch"
        raise DeploymentError(msg)
    token_name = _environment_name(inputs.railway_token_ref)
    signing_name = _environment_name(inputs.signing_key_ref)
    consultant_id = _required_value(
        "QAAS_CONSULTANT_ID", interactive=interactive, secret=False
    )
    names = (
        "QAAS_CONSULTANT_MASTER_KEY",
        token_name,
        signing_name,
        *(_SHARED_SECRET_NAMES if not preflight_only else ()),
    )
    secrets = {name: _required_value(name, interactive=interactive) for name in names}
    if token_name != "QAAS_RAILWAY_TOKEN":
        secrets["QAAS_RAILWAY_TOKEN"] = secrets[token_name]
    if signing_name != "QAAS_INSTANCE_SIGNING_KEY":
        secrets["QAAS_INSTANCE_SIGNING_KEY"] = secrets[signing_name]
    _validate_secrets(secrets, include_shared=not preflight_only)
    instance_id = inputs.instance_config.instance_id
    secrets["QAAS_CONSULTANT_TOKEN"] = MasterKeyCredentialProvider(
        secrets["QAAS_CONSULTANT_MASTER_KEY"]
    ).expected_token(instance_id)
    railway_env = _railway_env(inputs, secrets["QAAS_RAILWAY_TOKEN"], instance_id)
    consultant_env = _consultant_env(
        inputs, secrets, token_name=token_name, signing_name=signing_name
    )

    state_path = artifacts.output_dir / "launch-state.json"
    if not state_path.exists():
        _run(
            _consultant_command("init", inputs, artifacts, consultant_id),
            cwd=repo_root,
            env=consultant_env,
            secrets=secrets,
        )
    preflight_result = _run(
        _consultant_command(
            "install", inputs, artifacts, consultant_id, preflight_only=True
        ),
        cwd=repo_root,
        env=consultant_env,
        secrets=secrets,
    )
    preflight_text = _redact(preflight_result.stdout, secrets)
    try:
        preflight_payload = json.loads(preflight_text)
        plan_digest = preflight_payload["plan_digest"]
    except (json.JSONDecodeError, KeyError, TypeError) as exc:
        msg = "live preflight did not return a plan digest"
        raise DeploymentError(msg) from exc
    if not isinstance(plan_digest, str) or not plan_digest.startswith("sha256:"):
        msg = "live preflight returned an invalid plan digest"
        raise DeploymentError(msg)
    safe_preflight = {
        "instance_id": inputs.instance_config.instance_id,
        "plan_digest": plan_digest,
        "preflight_only": True,
        "applied": False,
    }
    config_digest = _safe_string(preflight_payload, "config_digest")
    if config_digest:
        safe_preflight["config_digest"] = config_digest
    readiness = _safe_readiness(preflight_payload.get("readiness"))
    if readiness is not None:
        safe_preflight["readiness"] = readiness
    (artifacts.output_dir / "live-preflight.json").write_text(
        json.dumps(safe_preflight, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    if preflight_only:
        return plan_digest
    if expected_plan_digest is None and interactive:
        expected_plan_digest = typer.prompt(
            f"Type live plan digest {plan_digest} to authorize apply"
        )
    if expected_plan_digest != plan_digest:
        msg = "reviewed live plan digest does not match; Railway apply cancelled"
        raise DeploymentError(msg)

    _seed_shared_variables(
        inputs, repo_root=repo_root, env=railway_env, secrets=secrets
    )
    try:
        result = _run(
            _consultant_command(
                "install",
                inputs,
                artifacts,
                consultant_id,
                expected_plan_digest=plan_digest,
            ),
            cwd=repo_root,
            env=consultant_env,
            secrets=secrets,
        )
    except Exception as exc:
        try:
            _remove_shared_variables(
                inputs, repo_root=repo_root, env=railway_env, secrets=secrets
            )
        except DeploymentError as cleanup_exc:
            msg = f"{exc}; shared-variable cleanup also failed: {cleanup_exc}"
            raise DeploymentError(msg) from exc
        raise
    try:
        parsed_result = json.loads(_redact(result.stdout, secrets))
    except json.JSONDecodeError:
        parsed_result = {}
    if not isinstance(parsed_result, dict):
        parsed_result = {}
    safe_result = {
        "instance_id": inputs.instance_config.instance_id,
        "plan_digest": plan_digest,
        "applied": True,
        "deployments": _safe_deployments(parsed_result),
    }
    for key in ("native_plan_id", "native_plan_etag"):
        value = _safe_string(parsed_result, key)
        if value:
            safe_result[key] = value
    health = parsed_result.get("health_evidence")
    if isinstance(health, dict):
        safe_result["health_evidence"] = {
            "status": _safe_string(health, "status"),
            "source_build_issues": _safe_issues(health.get("source_build_issues")),
        }
    (artifacts.output_dir / "live-result.json").write_text(
        json.dumps(safe_result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return plan_digest
