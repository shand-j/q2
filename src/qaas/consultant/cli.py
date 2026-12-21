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
from qaas.deployment.errors import DeploymentError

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
