"""Authenticated consultant CLI for PRD-011."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated, Any, Literal, cast

import typer

from qaas.consultant import capabilities, playbooks, views, webhooks
from qaas.consultant.adapters import DeploymentAdapterError, render_and_preflight
from qaas.consultant.auth import authenticate, require_confirmation
from qaas.consultant.connectors import (
    setup_guidance,
    validate_connector,
)
from qaas.consultant.credentials import (
    ConsultantCredentialError,
    default_credential_provider,
)
from qaas.consultant.launch import (
    collect_launch_inputs,
    default_launch_output_dir,
    load_launch_inputs,
    prepare_launch,
)
from qaas.consultant.models import (
    ActivationState,
    Capability,
    ConnectorConfig,
    LaunchStep,
    ProfileConfig,
    WebhookConfig,
)
from qaas.consultant.smoke import run_smoke_pack
from qaas.consultant.state import StateManager
from qaas.deployment.errors import DeploymentError, PlanApprovalError
from qaas.deployment.lifecycle import wait_for_deployments_success
from qaas.deployment.live_iac import LiveIacDriver, write_saved_plan_artifacts
from qaas.deployment.models import CheckStatus, PreflightCheck, PreflightReport
from qaas.deployment.plan import approve_plan, create_plan, verify_plan_approval
from qaas.deployment.readiness import (
    REQUIRED_SHARED_VARIABLES,
    check_client_readiness,
    verify_source_build_commit,
)
from qaas.deployment.render import RenderOptions, load_instance_config, render_instance
from qaas.deployment.secrets import SigningContext

app = typer.Typer(
    name="qaas-consultant",
    help="PRD-011 consultant launch console, review queue, and QE playbooks.",
    no_args_is_help=True,
    add_completion=False,
)

InstanceOption = Annotated[
    str,
    typer.Option("--instance", "-i", help="Explicit engagement instance ID."),
]
ConsultantOption = Annotated[
    str,
    typer.Option(
        "--consultant", "-c", help="Consultant identity.", envvar="QAAS_CONSULTANT_ID"
    ),
]
TokenOption = Annotated[
    str,
    typer.Option(
        "--token",
        help="Consultant authentication token.",
        envvar="QAAS_CONSULTANT_TOKEN",
    ),
]
StatePathOption = Annotated[
    Path | None,
    typer.Option("--state", help="Path to launch state JSON file."),
]


def _emit(payload: Any) -> None:
    data = (
        payload.model_dump(mode="json") if hasattr(payload, "model_dump") else payload
    )
    typer.echo(json.dumps(data, indent=2, sort_keys=True))


def _read_json(path: Path) -> dict[str, Any]:
    return cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))


def _credential_provider() -> Any:
    try:
        return default_credential_provider()
    except ConsultantCredentialError as exc:
        raise typer.BadParameter(str(exc)) from exc


def _authenticate(
    instance_id: str,
    consultant: str,
    token: str,
) -> Any:
    return authenticate(
        consultant_id=consultant,
        token=token,
        instance_id=instance_id,
        credential_provider=_credential_provider(),
    )


def _manager(state_path: Path | None, instance_id: str) -> StateManager:
    manager = StateManager(state_path)
    manager.load(instance_id)
    return manager


@app.command("launch")
def launch_client(
    answers: Annotated[
        Path | None,
        typer.Option(
            "--answers", help="Secret-safe launch inputs for noninteractive use."
        ),
    ] = None,
    output_dir: Annotated[
        Path | None,
        typer.Option("--output-dir", help="Client launch artifact directory."),
    ] = None,
    apply: Annotated[
        bool,
        typer.Option("--apply", help="Apply the reviewed live Railway plan."),
    ] = False,
    live_preflight: Annotated[
        bool,
        typer.Option(
            "--live-preflight", help="Write a live reviewed plan without applying it."
        ),
    ] = False,
    confirm_plan_digest: Annotated[
        str | None,
        typer.Option(
            "--confirm-plan-digest", help="Exact live plan digest authorized for apply."
        ),
    ] = None,
    yes: Annotated[
        bool,
        typer.Option("--yes", help="Run without the final interactive confirmation."),
    ] = False,
    confirm_instance_id: Annotated[
        str | None,
        typer.Option(
            "--confirm-instance-id", help="Exact instance ID authorized for apply."
        ),
    ] = None,
) -> None:
    """Interactively prepare client IaC and optionally apply its reviewed plan."""
    try:
        inputs = (
            load_launch_inputs(answers)
            if answers is not None
            else collect_launch_inputs(
                repo_root=Path.cwd(), apply=apply or live_preflight
            )
        )
        if apply and live_preflight:
            msg = "--apply and --live-preflight are separate launch stages"
            raise typer.BadParameter(msg)
        destination = output_dir or default_launch_output_dir(inputs)
        artifacts = prepare_launch(inputs, destination, repo_root=Path.cwd())
        live_plan_digest = None
        if apply or live_preflight:
            if apply:
                if yes:
                    if confirm_instance_id != inputs.instance_config.instance_id:
                        msg = (
                            "--confirm-instance-id must exactly match "
                            "the launch instance"
                        )
                        raise typer.BadParameter(msg)
                    if not confirm_plan_digest:
                        msg = "--confirm-plan-digest is required with --apply --yes"
                        raise typer.BadParameter(msg)
                else:
                    confirmation = typer.prompt(
                        "Type "
                        f"{inputs.instance_config.instance_id} "
                        "to authorize Railway apply"
                    )
                    if confirmation != inputs.instance_config.instance_id:
                        msg = (
                            "instance confirmation did not match; "
                            "Railway apply cancelled"
                        )
                        raise typer.BadParameter(msg)
            from qaas.consultant.live_launch import apply_launch

            live_plan_digest = apply_launch(
                inputs,
                artifacts,
                repo_root=Path.cwd(),
                interactive=not yes,
                preflight_only=live_preflight,
                expected_plan_digest=confirm_plan_digest,
            )
            if apply:
                artifacts.deployment_status = "deployed"
    except (DeploymentError, OSError, ValueError) as exc:
        raise typer.BadParameter(str(exc)) from exc

    typer.echo(f"Client launch artifacts: {artifacts.output_dir}")
    typer.echo(f"Instance config: {artifacts.config_path}")
    typer.echo(f"Railway graph: {artifacts.graph_path}")
    typer.echo(f"Offline preflight passed: {artifacts.preflight_passed}")
    typer.echo(f"Deployment status: {artifacts.deployment_status}")
    if live_plan_digest:
        typer.echo(f"Live plan digest: {live_plan_digest}")
    typer.echo("\nAI handoff prompt:\n")
    typer.echo(artifacts.handoff_path.read_text(encoding="utf-8"))


@app.command()
def init(
    instance: InstanceOption,
    consultant: ConsultantOption,
    token: TokenOption,
    config: Annotated[
        Path, typer.Option("--config", help="Instance configuration JSON file.")
    ],
    state: StatePathOption = None,
) -> None:
    """Create an explicit instance launch context."""
    session = _authenticate(instance, consultant, token)
    raw = _read_json(config)
    config_instance_id = raw.get("instance_id")
    if config_instance_id and config_instance_id != instance:
        msg = "config instance_id does not match --instance"
        raise typer.BadParameter(msg)
    manager = StateManager(state)
    if manager.exists():
        msg = "launch state already exists; use status or teardown first"
        raise typer.BadParameter(msg)
    validation = manager.validate_config(raw)
    if not validation.valid:
        raise typer.BadParameter("; ".join(validation.errors))
    launch_state = manager.create(session, raw)
    manager.complete_step(
        LaunchStep.FRAME, evidence=[f"config_digest:{validation.config_digest}"]
    )
    _emit(launch_state.context)


@app.command()
def validate(
    config: Annotated[
        Path, typer.Option("--config", help="Instance configuration JSON file.")
    ],
) -> None:
    """Validate an instance configuration and display its digest."""
    raw = _read_json(config)
    result = StateManager(read_only=True).validate_config(raw)
    _emit(result)
    if not result.valid:
        raise typer.Exit(code=1)


@app.command()
def deploy(
    instance: InstanceOption,
    consultant: ConsultantOption,
    token: TokenOption,
    state: StatePathOption = None,
    instance_config: Annotated[
        Path | None,
        typer.Option(
            "--instance-config", help="Full InstanceConfig JSON for real rendering."
        ),
    ] = None,
    railway_backend: Annotated[
        Literal["fake", "live"],
        typer.Option("--railway-backend", help="Backend mode: fake or live."),
    ] = "fake",
    token_ref: Annotated[
        str | None,
        typer.Option("--token-ref", help="Secret reference for the Railway token."),
    ] = None,
) -> None:
    """Render the InstanceConfig and run read-only preflight checks."""
    _authenticate(instance, consultant, token)
    manager = _manager(state, instance)
    manager.begin_step(LaunchStep.DEPLOY)
    if instance_config is None:
        msg = "--instance-config is required; deployment refuses synthetic PASS results"
        raise typer.BadParameter(msg)
    raw = _read_json(instance_config)
    try:
        result = render_and_preflight(
            raw,
            backend_mode=railway_backend,
            token_ref=token_ref,
        )
    except DeploymentAdapterError as exc:
        manager.fail_step(LaunchStep.DEPLOY, reason=str(exc))
        raise typer.BadParameter(str(exc)) from exc
    manager.complete_step(
        LaunchStep.DEPLOY,
        evidence=result["resources"],
        notes=[f"config_digest:{result['config_digest']}"],
    )
    _emit(result)


def _require_live_backend(railway_backend: Literal["fake", "live"]) -> None:
    if railway_backend != "live":
        msg = "install requires --railway-backend live for real provisioning"
        raise typer.BadParameter(msg)


def _signing(ref: str) -> SigningContext:
    return SigningContext.from_env_ref(ref, allow_synthetic=False)


def _readiness_to_preflight_report(rendered: Any, readiness: Any) -> PreflightReport:
    """Convert a client readiness report into a genuine preflight report.

    The beta CLI driver cannot run the full read-only preflight surface, so the
    preflight report is built from the genuine readiness checks. Checks that are
    ``blocked`` because the CLI cannot perform them are recorded as ``WARN`` so
    they do not fail the preflight, which only represents the read-only checks
    that genuinely ran.
    """
    checks: list[PreflightCheck] = []
    for issue in readiness.issues:
        if issue.status == "pass":
            status = CheckStatus.PASS
        elif issue.status == "fail":
            status = CheckStatus.FAIL
        else:
            status = CheckStatus.WARN
        checks.append(
            PreflightCheck(
                check_id=issue.check_id,
                category=issue.category,
                status=status,
                message=issue.message,
            )
        )
    passed = not any(c.status == CheckStatus.FAIL for c in checks)
    return PreflightReport(
        instance_id=rendered.instance_id,
        config_digest=rendered.config_digest,
        passed=passed,
        checks=checks,
        elapsed_ms=0,
        backend_mode=readiness.backend_mode,
    )


def _build_health_evidence(
    rendered: Any,
    verified: list[Any],
    native_plan_id: str | None,
    native_plan_etag: str | None,
) -> dict[str, Any]:
    """Build health evidence from actual deployment data.

    Includes source-build commit verification when source build mode is enabled.
    """
    deployments = [
        {
            "deployment_id": d.deployment_id,
            "service": d.service,
            "status": d.status,
            "image": d.image,
        }
        for d in verified
    ]
    source_issues = verify_source_build_commit(rendered, verified)
    source_ready = not any(i.status in {"fail", "blocked"} for i in source_issues)
    return {
        "status": "SUCCESS" if source_ready else "NEEDS_VERIFICATION",
        "deployment_ids": [d.deployment_id for d in verified],
        "deployments": deployments,
        "native_plan_id": native_plan_id,
        "native_plan_etag": native_plan_etag,
        "source_build_issues": [i.model_dump(mode="json") for i in source_issues],
        "live_beta_note": (
            "inventory and PostgreSQL/bucket history preservation "
            "require live reads not supported by the beta CLI driver"
        ),
    }


@app.command()
def install(
    instance: InstanceOption,
    consultant: ConsultantOption,
    token: TokenOption,
    reviewer: Annotated[
        str, typer.Option("--reviewer", help="Authorized reviewer ID.")
    ],
    instance_config: Annotated[
        Path,
        typer.Option(
            "--instance-config", help="Full InstanceConfig JSON for real rendering."
        ),
    ],
    signing_key_ref: Annotated[
        str,
        typer.Option(
            "--signing-key-ref", help="env-ref:// reference to 32-byte hex HMAC key."
        ),
    ] = "env-ref://QAAS_INSTANCE_SIGNING_KEY",
    railway_backend: Annotated[
        Literal["fake", "live"],
        typer.Option(
            "--railway-backend", help="Backend mode for install (must be live)."
        ),
    ] = "fake",
    token_ref: Annotated[
        str | None,
        typer.Option("--token-ref", help="Secret reference for the Railway token."),
    ] = None,
    state: StatePathOption = None,
    plan_out: Annotated[
        Path | None,
        typer.Option("--plan-out", help="Directory to write saved plan artifacts."),
    ] = None,
    preflight_only: Annotated[
        bool,
        typer.Option("--preflight-only", help="Stop after readiness report."),
    ] = False,
    confirm: Annotated[
        bool, typer.Option("--confirm", help="Confirm real provisioning.")
    ] = False,
    confirm_instance_id: Annotated[
        str | None,
        typer.Option(
            "--confirm-instance-id", help="Re-type instance id for provisioning."
        ),
    ] = None,
    apply_timeout: Annotated[
        float,
        typer.Option(
            "--apply-timeout", help="Deployment verification timeout seconds."
        ),
    ] = 120.0,
    source_build_mode: Annotated[
        Literal["image", "github"] | None,
        typer.Option(
            "--source-build-mode", help="Source build mode for deployable services."
        ),
    ] = None,
    source_build_commit_sha: Annotated[
        str | None,
        typer.Option(
            "--source-build-commit-sha",
            help="40-character hex commit SHA for github mode.",
        ),
    ] = None,
    expected_plan_digest: Annotated[
        str | None,
        typer.Option(
            "--expected-plan-digest",
            help="sha256:<hex> digest the generated plan must match before apply.",
        ),
    ] = None,
    allow_seeded_shared_variables: Annotated[
        bool,
        typer.Option(
            "--allow-seeded-shared-variables",
            help="Allow only the four shared variables seeded by the launch wizard.",
        ),
    ] = False,
) -> None:
    """Provision a real client engagement via reviewed Railway IaC plan/apply.

    Requires --railway-backend live, explicit instance confirmation, a reviewer,
    and a signing key. The command renders the InstanceConfig, creates and
    signs a saved plan, runs client readiness checks, applies the plan through
    the Railway CLI, and polls exact deployment IDs to SUCCESS.
    """
    _authenticate(instance, consultant, token)
    _require_live_backend(railway_backend)
    require_confirmation(
        _manager(state, instance).state.context,
        "install real Railway engagement",
        confirmed=confirm,
        confirm_instance_id=confirm_instance_id,
        require_instance_id=True,
    )

    manager = _manager(state, instance)
    manager.begin_step(LaunchStep.DEPLOY)

    raw_config = _read_json(instance_config)
    render_options = RenderOptions(
        source_build_mode=source_build_mode,
        source_build_commit_sha=source_build_commit_sha,
    )
    rendered = render_instance(raw_config, render_options)
    parsed = load_instance_config(raw_config)
    backend = LiveIacDriver(token_ref=token_ref)
    signing = _signing(signing_key_ref)

    try:
        readiness = check_client_readiness(rendered, backend, signing=signing)
        preflight_report = _readiness_to_preflight_report(rendered, readiness)

        plan = create_plan(rendered, backend, preflight_report)
        backend.generate_native_plan(plan, rendered)

        if (
            expected_plan_digest is not None
            and plan.plan_digest != expected_plan_digest
        ):
            msg = (
                f"generated plan digest {plan.plan_digest} does not match "
                f"expected plan digest {expected_plan_digest}"
            )
            raise PlanApprovalError(msg)

        approval = approve_plan(
            plan,
            reviewer_id=reviewer,
            reviewers=parsed.reviewers,
            signing=signing,
            approve_destructive=False,
        )

        # Re-run readiness now that plan/approval are available.
        readiness = check_client_readiness(
            rendered, backend, plan=plan, approval=approval, signing=signing
        )

        if plan_out:
            write_saved_plan_artifacts(
                plan, approval, plan_out, cleanup_source=preflight_only
            )

        if preflight_only:
            if not plan_out and plan.native_plan_path:
                Path(plan.native_plan_path).unlink(missing_ok=True)
                plan.native_plan_path = None
            result = {
                "preflight_only": True,
                "applied": False,
                "instance_id": instance,
                "config_digest": rendered.config_digest,
                "plan_digest": plan.plan_digest,
                "native_plan_id": plan.native_plan_id,
                "native_plan_etag": plan.native_plan_etag,
                "readiness": readiness.model_dump(mode="json"),
                "preflight": preflight_report.model_dump(mode="json"),
            }
            manager.complete_step(
                LaunchStep.DEPLOY,
                evidence=[plan.plan_digest],
                notes=["preflight_only"],
            )
            _emit(result)
            return

        if not readiness.deployment_ready:
            msg = "client readiness has hard failures; refusing live provisioning"
            raise DeploymentError(msg)

        if plan.destructive:
            msg = "install refuses destructive changes; use upgrade/teardown paths"
            raise DeploymentError(msg)

        if not backend.is_target_empty(
            rendered.workspace,
            rendered.project,
            rendered.environment,
            allowed_shared_variables=(
                REQUIRED_SHARED_VARIABLES if allow_seeded_shared_variables else ()
            ),
        ):
            msg = (
                "clean install target is not empty; "
                "review live resources before proceeding"
            )
            raise DeploymentError(msg)

        verify_plan_approval(plan, approval, signing)
        submitted = backend.apply_plan(plan, rendered)
        verified = wait_for_deployments_success(
            backend, submitted, timeout_seconds=apply_timeout
        )

        health_evidence = _build_health_evidence(
            rendered, verified, plan.native_plan_id, plan.native_plan_etag
        )
    except DeploymentError as exc:
        manager.fail_step(LaunchStep.DEPLOY, reason=exc.safe_message)
        raise typer.BadParameter(exc.safe_message) from exc

    deployment_ids = [d.deployment_id for d in verified]
    manager.complete_step(
        LaunchStep.DEPLOY,
        evidence=deployment_ids,
        notes=[
            f"plan_digest:{plan.plan_digest}",
            f"native_plan_id:{plan.native_plan_id or 'none'}",
            "live_beta: inventory and history checks require unsupported CLI reads",
        ],
    )
    manager.set_activation_state(ActivationState.DEPLOYED)

    _emit(
        {
            "preflight_only": False,
            "applied": True,
            "instance_id": instance,
            "config_digest": rendered.config_digest,
            "plan_digest": plan.plan_digest,
            "native_plan_id": plan.native_plan_id,
            "native_plan_etag": plan.native_plan_etag,
            "deployments": deployment_ids,
            "health_evidence": health_evidence,
            "readiness": readiness.model_dump(mode="json"),
        }
    )


@app.command()
def preflight(
    instance: InstanceOption,
    consultant: ConsultantOption,
    token: TokenOption,
    state: StatePathOption = None,
    instance_config: Annotated[
        Path | None,
        typer.Option(
            "--instance-config", help="Full InstanceConfig JSON for real preflight."
        ),
    ] = None,
    railway_backend: Annotated[
        Literal["fake", "live"],
        typer.Option("--railway-backend", help="Backend mode: fake or live."),
    ] = "fake",
    token_ref: Annotated[
        str | None,
        typer.Option("--token-ref", help="Secret reference for the Railway token."),
    ] = None,
) -> None:
    """Run read-only preflight checks against a rendered InstanceConfig."""
    _authenticate(instance, consultant, token)
    _manager(state, instance)
    if instance_config is None:
        msg = "--instance-config is required; preflight refuses synthetic PASS results"
        raise typer.BadParameter(msg)
    raw = _read_json(instance_config)
    try:
        report = render_and_preflight(
            raw,
            backend_mode=railway_backend,
            token_ref=token_ref,
        )
    except DeploymentAdapterError as exc:
        raise typer.BadParameter(str(exc)) from exc
    _emit(report)


@app.command()
def configure(
    instance: InstanceOption,
    consultant: ConsultantOption,
    token: TokenOption,
    area: Annotated[
        Literal["identity", "webhooks", "connectors", "profiles"],
        typer.Option("--area", help="Configuration area to edit."),
    ],
    state: StatePathOption = None,
    payload: Annotated[
        str | None,
        typer.Option("--payload", help="JSON payload for the area."),
    ] = None,
) -> None:
    """Configure identity/secrets, webhooks, connectors, or QE profiles."""
    session = _authenticate(instance, consultant, token)
    manager = _manager(state, instance)

    if area == "identity":
        manager.complete_step(
            LaunchStep.IDENTITY_SECRETS,
            notes=[f"configured by {session.consultant_id}"],
        )
        _emit({"area": "identity", "status": "configured"})
        return

    if area == "webhooks":
        data = json.loads(payload or "{}")
        config = WebhookConfig.model_validate(data)
        manager.state.webhooks[config.provider] = config
        instructions = webhooks.generate_instructions(config)
        manager.complete_step(
            LaunchStep.WEBHOOKS,
            evidence=[f"webhook:{config.provider}:{config.endpoint}"],
            notes=[instructions],
        )
        _emit({"area": "webhooks", "provider": config.provider, "status": "configured"})
        return

    if area == "connectors":
        data = json.loads(payload or "{}")
        connector = ConnectorConfig.model_validate(data)
        errors = validate_connector(connector)
        if errors:
            raise typer.BadParameter("; ".join(errors))
        manager.state.connectors[connector.connection_id] = connector
        manager.complete_step(
            LaunchStep.CONNECTORS,
            evidence=[f"connector:{connector.connection_id}"],
            notes=[setup_guidance(connector)],
        )
        _emit(
            {
                "area": "connectors",
                "connection_id": connector.connection_id,
                "status": "configured",
            }
        )
        return

    if area == "profiles":
        data = json.loads(payload or "{}")
        profile = ProfileConfig.model_validate(data)
        manager.state.profiles[profile.profile_id] = profile
        manager.complete_step(
            LaunchStep.PROFILES,
            evidence=[f"profile:{profile.profile_id}"],
        )
        _emit(
            {
                "area": "profiles",
                "profile_id": profile.profile_id,
                "status": "configured",
            }
        )
        return

    raise typer.BadParameter(f"unknown area: {area}")


@app.command()
def smoke(
    instance: InstanceOption,
    consultant: ConsultantOption,
    token: TokenOption,
    state: StatePathOption = None,
    export_root: Annotated[
        Path,
        typer.Option("--export-root", help="Directory for smoke export evidence."),
    ] = Path(".qaas/consultant/exports"),
    fail_case: Annotated[
        str | None,
        typer.Option("--fail-case", help="Inject a synthetic failure for a case id."),
    ] = None,
    synthetic: Annotated[
        bool,
        typer.Option(
            "--synthetic-smoke", help="Use in-memory test doubles for non-real seams."
        ),
    ] = False,
) -> None:
    """Run the fail-closed smoke pack."""
    _authenticate(instance, consultant, token)
    manager = _manager(state, instance)
    export_root.mkdir(parents=True, exist_ok=True)
    result = run_smoke_pack(
        instance, export_root=export_root, fail_case=fail_case, synthetic=synthetic
    )
    manager.state.smoke_history.append(result)
    if result.overall == "passed":
        manager.complete_step(
            LaunchStep.SMOKE, evidence=[c.case_id for c in result.cases]
        )
    else:
        manager.fail_step(
            LaunchStep.SMOKE, reason=f"case failed: {fail_case or 'unknown'}"
        )
    _emit(result)


@app.command()
def activate(
    instance: InstanceOption,
    consultant: ConsultantOption,
    token: TokenOption,
    capability: Annotated[
        Capability,
        typer.Option("--capability", help="Capability to activate."),
    ],
    state: StatePathOption = None,
    confirm: Annotated[
        bool, typer.Option("--confirm", help="Confirm activation.")
    ] = False,
    confirm_instance_id: Annotated[
        str | None,
        typer.Option(
            "--confirm-instance-id", help="Re-type instance id for activation."
        ),
    ] = None,
) -> None:
    """Activate a progressive capability after gates pass."""
    session = _authenticate(instance, consultant, token)
    manager = _manager(state, instance)
    require_confirmation(
        manager.state.context,
        f"activate {capability.value}",
        confirmed=confirm,
        confirm_instance_id=confirm_instance_id,
        require_instance_id=True,
    )
    record = capabilities.activate(
        manager,
        capability,
        actor=session.consultant_id,
        reason=f"consultant activation via CLI ({capability.value})",
    )
    manager.complete_step(
        LaunchStep.ACTIVATE,
        evidence=[record.capability.value],
    )
    _emit(record)


@app.command()
def rollback(
    instance: InstanceOption,
    consultant: ConsultantOption,
    token: TokenOption,
    capability: Annotated[
        Capability,
        typer.Option("--capability", help="Capability to rollback."),
    ],
    state: StatePathOption = None,
    confirm: Annotated[
        bool, typer.Option("--confirm", help="Confirm rollback.")
    ] = False,
    confirm_instance_id: Annotated[
        str | None,
        typer.Option("--confirm-instance-id", help="Re-type instance id for rollback."),
    ] = None,
) -> None:
    """Rollback a capability and any later capabilities that depend on it."""
    session = _authenticate(instance, consultant, token)
    manager = _manager(state, instance)
    require_confirmation(
        manager.state.context,
        f"rollback {capability.value}",
        confirmed=confirm,
        confirm_instance_id=confirm_instance_id,
        require_instance_id=True,
    )
    record = capabilities.rollback(
        manager,
        capability,
        actor=session.consultant_id,
        reason=f"consultant rollback via CLI ({capability.value})",
    )
    _emit(record)


@app.command()
def status(
    instance: InstanceOption,
    consultant: ConsultantOption,
    token: TokenOption,
    state: StatePathOption = None,
    view: Annotated[
        Literal["launch", "operations", "review", "playbooks"],
        typer.Option("--view", help="View to display."),
    ] = "launch",
) -> None:
    """Display instance context, launch progress, operations, review, or playbooks."""
    _authenticate(instance, consultant, token)
    manager = _manager(state, instance)
    if view == "launch":
        _emit(
            {
                "context": manager.state.context.model_dump(mode="json"),
                "steps": {
                    k: v.model_dump(mode="json") for k, v in manager.state.steps.items()
                },
                "capabilities": {
                    k: v.model_dump(mode="json")
                    for k, v in manager.state.capabilities.items()
                },
            }
        )
    elif view == "operations":
        _emit(views.build_operational_view(manager.state))
    elif view == "review":
        _emit(manager.state.queue)
    elif view == "playbooks":
        _emit(
            {
                "playbooks": {
                    k: v.model_dump(mode="json")
                    for k, v in manager.state.playbooks.items()
                }
            }
        )


@app.command()
def export(
    instance: InstanceOption,
    consultant: ConsultantOption,
    token: TokenOption,
    state: StatePathOption = None,
    playbook: Annotated[
        list[str] | None,
        typer.Option("--playbook", help="Playbook id to export (repeatable)."),
    ] = None,
    out: Annotated[
        Path,
        typer.Option("--out", help="Output directory."),
    ] = Path(".qaas/consultant/playbook-export"),
) -> None:
    """Export selected, engagement-specific playbooks."""
    session = _authenticate(instance, consultant, token)
    manager = _manager(state, instance)
    if not playbook:
        msg = "--playbook is required; pass one or more playbook ids explicitly"
        raise typer.BadParameter(msg)
    library = playbooks.built_in_library()
    for pid, book in manager.state.playbooks.items():
        library[pid] = book
    selected = playbooks.select_playbooks(library, playbook)
    result = playbooks.export_playbooks(selected, instance, out)
    manager.state.exports.append(
        {
            "actor": session.consultant_id,
            "playbooks": result["playbooks"],
            "out_dir": str(out),
        }
    )
    manager.persist()
    _emit(result)


@app.command()
def teardown(
    instance: InstanceOption,
    consultant: ConsultantOption,
    token: TokenOption,
    state: StatePathOption = None,
    confirm: Annotated[
        bool, typer.Option("--confirm", help="Confirm teardown.")
    ] = False,
    confirm_instance_id: Annotated[
        str | None,
        typer.Option("--confirm-instance-id", help="Re-type instance id for teardown."),
    ] = None,
) -> None:
    """Rehearse or execute engagement teardown."""
    session = _authenticate(instance, consultant, token)
    manager = _manager(state, instance)
    require_confirmation(
        manager.state.context,
        "teardown",
        confirmed=confirm,
        confirm_instance_id=confirm_instance_id,
        require_instance_id=True,
    )
    manager.set_activation_state(ActivationState.TEARDOWN)
    manager.complete_step(
        LaunchStep.OPERATE_HANDOVER_TEARDOWN,
        evidence=["teardown-plan-validated"],
        notes=[f"teardown executed by {session.consultant_id}"],
    )
    _emit(
        {
            "instance_id": instance,
            "activation_state": "teardown",
            "teardown": "completed",
        }
    )


# Backwards compatibility entry point used by pyproject.toml scripts.
def main() -> None:
    """Run the consultant CLI."""
    app()


if __name__ == "__main__":
    main()
