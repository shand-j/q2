"""Typer CLI for PRD-002 independent Railway instance lifecycle."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated, Any, Literal

import typer

from qaas.deployment.backend import (
    InMemoryRailwayBackend,
    LiveRailwayBackend,
)
from qaas.deployment.errors import DeploymentError
from qaas.deployment.inventory import build_inventory, verify_inventory
from qaas.deployment.lifecycle import (
    apply_reviewed_plan,
    build_teardown_plan,
    rollback_instance,
    teardown_instance,
    upgrade_instance,
)
from qaas.deployment.models import PlanApproval, RenderedInstance, SavedPlan
from qaas.deployment.plan import approve_plan, create_plan
from qaas.deployment.preflight import run_preflight
from qaas.deployment.render import (
    DEFAULT_BLUEPRINT_PATH,
    RenderOptions,
    load_instance_config,
    render_instance,
)
from qaas.deployment.secrets import SigningContext

DEFAULT_STATE_PATH = Path(".qaas/deployment-state.json")

app = typer.Typer(
    name="qaas-deployment",
    help="Render, preflight, plan, apply, inventory, upgrade, rollback, and teardown.",
    no_args_is_help=True,
    add_completion=False,
)

BackendOption = Annotated[
    Literal["fake", "live"],
    typer.Option(help="Railway backend (fake is offline; live requires scoped token)."),
]
ConfigOption = Annotated[
    Path, typer.Option("--config", "-c", help="InstanceConfig JSON path.")
]
StateOption = Annotated[
    Path, typer.Option("--state", help="Offline fake backend state JSON path.")
]
TokenRefOption = Annotated[
    str,
    typer.Option("--token-ref", help="env-ref:// reference to scoped Railway token."),
]
SigningKeyOption = Annotated[
    str,
    typer.Option(
        "--signing-key-ref", help="env-ref:// reference to 32-byte hex HMAC key."
    ),
]


def _emit(payload: Any) -> None:
    if hasattr(payload, "model_dump"):
        data = payload.model_dump(mode="json")
    else:
        data = payload
    typer.echo(json.dumps(data, indent=2, sort_keys=True))


def _write_json(path: Path, payload: Any) -> None:
    data = (
        payload.model_dump(mode="json") if hasattr(payload, "model_dump") else payload
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _read_json(path: Path) -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return loaded


def _make_backend(
    kind: Literal["fake", "live"], state: Path, token_ref: str
) -> InMemoryRailwayBackend | LiveRailwayBackend:
    if kind == "live":
        return LiveRailwayBackend(token_ref=token_ref)
    return InMemoryRailwayBackend.load(state)


def _persist_backend(
    backend: InMemoryRailwayBackend | LiveRailwayBackend, state: Path
) -> None:
    if isinstance(backend, InMemoryRailwayBackend):
        backend.save(state)


def _signing(ref: str, *, live: bool) -> SigningContext:
    return SigningContext.from_env_ref(ref, allow_synthetic=not live)


def _render_options(
    blueprint: Path,
    ofs_template: Path | None,
    image_overrides: list[str] | None = None,
    *,
    enable_public: bool = False,
    public_domain: str | None = None,
    public_approved: bool = False,
) -> RenderOptions:
    overrides: dict[str, str] = {}
    for item in image_overrides or []:
        key, sep, value = item.partition("=")
        if not sep:
            msg = f"--image-override must be key=image, got {item!r}"
            raise DeploymentError(msg)
        overrides[key] = value
    return RenderOptions(
        blueprint_path=blueprint,
        ofs_template_dir=ofs_template,
        image_overrides=overrides,
        enable_public_control_domain=enable_public,
        public_control_domain=public_domain,
        public_control_approved=public_approved,
    )


@app.command()
def render(
    config: ConfigOption,
    out: Annotated[Path, typer.Option("--out", "-o", help="Output directory.")],
    blueprint: Annotated[
        Path, typer.Option("--blueprint", help="Railway TypeScript blueprint path.")
    ] = DEFAULT_BLUEPRINT_PATH,
    ofs_template: Annotated[
        Path | None,
        typer.Option("--ofs-template", help="Optional OFS v0.2.0 factory directory."),
    ] = None,
    image_override: Annotated[
        list[str] | None,
        typer.Option("--image-override", help="Override key=image@sha256:... ."),
    ] = None,
    enable_public_control_domain: Annotated[
        bool, typer.Option("--enable-public-control-domain")
    ] = False,
    public_control_domain: Annotated[
        str | None, typer.Option("--public-control-domain")
    ] = None,
    public_control_approved: Annotated[
        bool, typer.Option("--public-control-approved")
    ] = False,
) -> None:
    """Render InstanceConfig + Railway blueprint into deterministic artifacts."""
    opts = _render_options(
        blueprint,
        ofs_template,
        image_override,
        enable_public=enable_public_control_domain,
        public_domain=public_control_domain,
        public_approved=public_control_approved,
    )
    rendered = render_instance(_read_json(config), opts)
    _write_json(out / "rendered-instance.json", rendered)
    _write_json(
        out / "blueprint-config.json",
        rendered.config.model_dump(mode="json", by_alias=True),
    )
    _emit(
        {
            "instance_id": rendered.instance_id,
            "blueprint_version": rendered.blueprint_version,
            "blueprint_digest": rendered.blueprint_digest,
            "config_digest": rendered.config_digest,
            "resource_count": len(rendered.resources),
            "out": str(out),
        }
    )


@app.command()
def preflight(
    config: ConfigOption,
    backend: BackendOption = "fake",
    state: StateOption = DEFAULT_STATE_PATH,
    token_ref: TokenRefOption = "env-ref://QAAS_RAILWAY_TOKEN",
    report: Annotated[
        Path | None, typer.Option("--report", help="Write report JSON.")
    ] = None,
) -> None:
    """Run read-only preflight checks before any resource creation."""
    rb = _make_backend(backend, state, token_ref)
    rendered = render_instance(_read_json(config))
    result = run_preflight(rendered, rb, token_ref=token_ref)
    if report:
        _write_json(report, result)
    _emit(result)
    if not result.passed:
        raise typer.Exit(code=1)


@app.command()
def plan(
    config: ConfigOption,
    out: Annotated[
        Path, typer.Option("--out", "-o", help="Saved plan JSON output path.")
    ],
    backend: BackendOption = "fake",
    state: StateOption = DEFAULT_STATE_PATH,
    token_ref: TokenRefOption = "env-ref://QAAS_RAILWAY_TOKEN",
    signing_key_ref: SigningKeyOption = "env-ref://QAAS_INSTANCE_SIGNING_KEY",
    reviewer: Annotated[
        str | None,
        typer.Option("--reviewer", help="Reviewer ID to sign the saved plan."),
    ] = None,
    approve_destructive: Annotated[
        bool,
        typer.Option("--approve-destructive", help="Approve destructive plan actions."),
    ] = False,
) -> None:
    """Run preflight and save a redacted, digest-pinned Railway plan."""
    rb = _make_backend(backend, state, token_ref)
    raw = _read_json(config)
    parsed = load_instance_config(raw)
    rendered = render_instance(parsed)
    pre = run_preflight(rendered, rb, token_ref=token_ref)
    saved = create_plan(rendered, rb, pre)
    _write_json(out, saved)
    summary: dict[str, Any] = {
        "plan_id": saved.plan_id,
        "plan_digest": saved.plan_digest,
        "destructive": saved.destructive,
        "changes": len(saved.changes),
        "out": str(out),
    }
    if reviewer:
        approval = approve_plan(
            saved,
            reviewer_id=reviewer,
            reviewers=parsed.reviewers,
            signing=_signing(signing_key_ref, live=backend == "live"),
            approve_destructive=approve_destructive,
        )
        approval_path = out.with_suffix(".approval.json")
        _write_json(approval_path, approval)
        summary["approval_out"] = str(approval_path)
    _emit(summary)


@app.command()
def apply(
    config: ConfigOption,
    plan_path: Annotated[
        Path, typer.Option("--plan", help="Reviewed SavedPlan JSON path.")
    ],
    approval_path: Annotated[
        Path, typer.Option("--approval", help="Signed PlanApproval JSON path.")
    ],
    backend: BackendOption = "fake",
    state: StateOption = DEFAULT_STATE_PATH,
    token_ref: TokenRefOption = "env-ref://QAAS_RAILWAY_TOKEN",
    signing_key_ref: SigningKeyOption = "env-ref://QAAS_INSTANCE_SIGNING_KEY",
    operation: Annotated[
        Literal["install", "upgrade", "rollback"],
        typer.Option("--operation"),
    ] = "install",
) -> None:
    """Apply only the exact reviewed saved plan digest and verify SUCCESS by ID."""
    rb = _make_backend(backend, state, token_ref)
    if isinstance(rb, LiveRailwayBackend):
        rb.require_scoped_token()
    rendered = render_instance(_read_json(config))
    saved = SavedPlan.model_validate(_read_json(plan_path))
    approval = PlanApproval.model_validate(_read_json(approval_path))
    result = apply_reviewed_plan(
        rendered,
        saved,
        approval,
        rb,
        signing=_signing(signing_key_ref, live=backend == "live"),
        operation=operation,
    )
    _persist_backend(rb, state)
    _emit(result)


@app.command()
def inventory(
    config: ConfigOption,
    plan_digest: Annotated[
        str, typer.Option("--plan-digest", help="Applied plan digest.")
    ],
    out: Annotated[
        Path, typer.Option("--out", "-o", help="Signed inventory output path.")
    ],
    backend: BackendOption = "fake",
    state: StateOption = DEFAULT_STATE_PATH,
    token_ref: TokenRefOption = "env-ref://QAAS_RAILWAY_TOKEN",
    signing_key_ref: SigningKeyOption = "env-ref://QAAS_INSTANCE_SIGNING_KEY",
) -> None:
    """Export and verify the signed instance resource inventory."""
    rb = _make_backend(backend, state, token_ref)
    rendered = render_instance(_read_json(config))
    signing = _signing(signing_key_ref, live=backend == "live")
    inv = build_inventory(rendered, rb, plan_digest=plan_digest, signing=signing)
    if not verify_inventory(inv, signing):
        msg = "generated inventory failed self-verification"
        raise DeploymentError(msg)
    _write_json(out, inv)
    _emit(
        {
            "instance_id": inv.instance_id,
            "resources": len(inv.resources),
            "coverage_complete": inv.coverage_complete,
            "signature": inv.signature,
            "out": str(out),
        }
    )


@app.command()
def upgrade(
    config: ConfigOption,
    previous_config: Annotated[
        Path,
        typer.Option(
            "--previous-config", help="Previously deployed InstanceConfig JSON."
        ),
    ],
    reviewer: Annotated[
        str, typer.Option("--reviewer", help="Authorized reviewer ID.")
    ],
    backend: BackendOption = "fake",
    state: StateOption = DEFAULT_STATE_PATH,
    token_ref: TokenRefOption = "env-ref://QAAS_RAILWAY_TOKEN",
    signing_key_ref: SigningKeyOption = "env-ref://QAAS_INSTANCE_SIGNING_KEY",
    approve_destructive: Annotated[bool, typer.Option("--approve-destructive")] = False,
) -> None:
    """Upgrade without deleting PostgreSQL/bucket history or broadening flags."""
    rb = _make_backend(backend, state, token_ref)
    result = upgrade_instance(
        _read_json(previous_config),
        _read_json(config),
        rb,
        reviewer_id=reviewer,
        signing=_signing(signing_key_ref, live=backend == "live"),
        approve_destructive=approve_destructive,
        token_ref=token_ref,
    )
    _persist_backend(rb, state)
    _emit(result)


@app.command()
def rollback(
    config: ConfigOption,
    deployment_id: Annotated[
        str,
        typer.Option("--deployment-id", help="Prior SUCCESS deployment ID to restore."),
    ],
    reviewer: Annotated[
        str, typer.Option("--reviewer", help="Authorized reviewer ID.")
    ],
    backend: BackendOption = "fake",
    state: StateOption = DEFAULT_STATE_PATH,
    token_ref: TokenRefOption = "env-ref://QAAS_RAILWAY_TOKEN",
    signing_key_ref: SigningKeyOption = "env-ref://QAAS_INSTANCE_SIGNING_KEY",
) -> None:
    """Roll back a service by deployment ID while preserving database/bucket history."""
    rb = _make_backend(backend, state, token_ref)
    result = rollback_instance(
        _read_json(config),
        deployment_id,
        rb,
        reviewer_id=reviewer,
        signing=_signing(signing_key_ref, live=backend == "live"),
    )
    _persist_backend(rb, state)
    _emit(result)


@app.command()
def teardown(
    config: ConfigOption,
    reviewer: Annotated[
        str, typer.Option("--reviewer", help="Authorized reviewer ID.")
    ],
    approve_destructive: Annotated[
        bool,
        typer.Option("--approve-destructive", help="Required to confirm teardown."),
    ] = False,
    backend: BackendOption = "fake",
    state: StateOption = DEFAULT_STATE_PATH,
    token_ref: TokenRefOption = "env-ref://QAAS_RAILWAY_TOKEN",
    signing_key_ref: SigningKeyOption = "env-ref://QAAS_INSTANCE_SIGNING_KEY",
) -> None:
    """Tear down all instance resources and verify zero orphans remain."""
    rb = _make_backend(backend, state, token_ref)
    parsed = load_instance_config(_read_json(config))
    rendered: RenderedInstance = render_instance(parsed)
    saved = build_teardown_plan(rendered, rb)
    approval = approve_plan(
        saved,
        reviewer_id=reviewer,
        reviewers=parsed.reviewers,
        signing=_signing(signing_key_ref, live=backend == "live"),
        approve_destructive=approve_destructive,
    )
    report = teardown_instance(
        rendered,
        saved,
        approval,
        rb,
        signing=_signing(signing_key_ref, live=backend == "live"),
    )
    _persist_backend(rb, state)
    _emit(report)


def main() -> int:
    """Run the Typer CLI with redacted error reporting."""
    try:
        app()
    except DeploymentError as exc:
        typer.echo(
            json.dumps({"error": exc.code, "message": exc.safe_message}),
            err=True,
        )
        return 1
    except Exception as exc:
        from qaas.contracts.redaction import redact_text

        typer.echo(
            json.dumps(
                {
                    "error": "deployment_cli_error",
                    "message": redact_text(f"{type(exc).__name__}: {exc}"),
                }
            ),
            err=True,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
