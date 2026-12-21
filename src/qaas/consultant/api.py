"""Optional instance-local web console API for PRD-011.

This router is intentionally not wired into ``qaas.api.main``; the control-plane
integration seam is documented in ``docs/architecture/consultant-launch.md``.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException

from qaas.consultant import capabilities, playbooks, views
from qaas.consultant.auth import ConsultantAuthError, authenticate, require_confirmation
from qaas.consultant.credentials import (
    ConsultantCredentialError,
    CredentialProvider,
    default_credential_provider,
)
from qaas.consultant.models import Capability
from qaas.consultant.smoke import run_smoke_pack
from qaas.consultant.state import ConsultantStateError, StateManager

router = APIRouter(prefix="/consultant", tags=["consultant"])


def _manager(instance_id: str) -> StateManager:
    manager = StateManager()
    try:
        manager.load(instance_id)
    except ConsultantStateError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return manager


def _credential_provider() -> CredentialProvider:
    try:
        return default_credential_provider()
    except ConsultantCredentialError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


async def _auth(
    instance_id: str,
    x_consultant_token: str = Header(default=""),
    x_consultant_id: str = Header(default=""),
    provider: CredentialProvider = Depends(_credential_provider),  # noqa: B008
) -> Any:
    try:
        return authenticate(
            consultant_id=x_consultant_id,
            token=x_consultant_token,
            instance_id=instance_id,
            credential_provider=provider,
        )
    except ConsultantAuthError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc


@router.get("/{instance_id}/status")
async def get_status(
    instance_id: str,
    session: Any = Depends(_auth),  # noqa: B008
    manager: StateManager = Depends(_manager),  # noqa: B008
) -> dict[str, Any]:
    """Return launch context, steps, and capabilities."""
    return {
        "context": manager.state.context.model_dump(mode="json"),
        "steps": {k: v.model_dump(mode="json") for k, v in manager.state.steps.items()},
        "capabilities": {
            k: v.model_dump(mode="json") for k, v in manager.state.capabilities.items()
        },
    }


@router.get("/{instance_id}/operations")
async def get_operations(
    instance_id: str,
    session: Any = Depends(_auth),  # noqa: B008
    manager: StateManager = Depends(_manager),  # noqa: B008
) -> Any:
    """Return actionable operational view."""
    return views.build_operational_view(manager.state).model_dump(mode="json")


@router.post("/{instance_id}/smoke")
async def post_smoke(
    instance_id: str,
    session: Any = Depends(_auth),  # noqa: B008
    export_root: str = ".qaas/consultant/exports",
    synthetic: bool = False,
    manager: StateManager = Depends(_manager),  # noqa: B008
) -> Any:
    """Run the fail-closed smoke pack."""
    result = run_smoke_pack(
        instance_id, export_root=Path(export_root), synthetic=synthetic
    )
    manager.state.smoke_history.append(result)
    manager.persist()
    return result.model_dump(mode="json")


@router.post("/{instance_id}/activate/{capability}")
async def post_activate(
    instance_id: str,
    capability: Capability,
    confirm: bool = False,
    confirm_instance_id: str | None = None,
    session: Any = Depends(_auth),  # noqa: B008
    manager: StateManager = Depends(_manager),  # noqa: B008
) -> Any:
    """Activate a progressive capability."""
    try:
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
            reason="consultant activation via API",
        )
    except ConsultantAuthError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    return record.model_dump(mode="json")


@router.get("/playbooks")
async def list_playbooks(
    x_instance_id: str = Header(default=""),
    x_consultant_token: str = Header(default=""),
    x_consultant_id: str = Header(default=""),
    provider: CredentialProvider = Depends(_credential_provider),  # noqa: B008
) -> dict[str, Any]:
    """List built-in playbooks."""
    try:
        authenticate(
            consultant_id=x_consultant_id,
            token=x_consultant_token,
            instance_id=x_instance_id,
            credential_provider=provider,
        )
    except ConsultantAuthError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    return {
        k: v.model_dump(mode="json") for k, v in playbooks.built_in_library().items()
    }
