"""Fail-closed adapters around qaas.deployment, events, and evidence seams.

These adapters let the consultant CLI exercise real verification and rendering
paths while defaulting to fail-closed behaviour when live dependencies are not
explicitly configured.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

from qaas.contracts import InstanceConfig
from qaas.deployment.backend import InMemoryRailwayBackend, LiveRailwayBackend
from qaas.deployment.errors import ConfigValidationError, DeploymentError
from qaas.deployment.models import PreflightReport
from qaas.deployment.preflight import run_preflight
from qaas.deployment.render import render_instance


class DeploymentAdapterError(Exception):
    """Raised when a deployment adapter operation fails."""


def _build_backend(
    mode: Literal["fake", "live"],
    backend_state_path: Path | None,
    token_ref: str | None = None,
) -> InMemoryRailwayBackend | LiveRailwayBackend:
    if mode == "live":
        return LiveRailwayBackend(token_ref=token_ref)
    backend = InMemoryRailwayBackend()
    if backend_state_path is not None and backend_state_path.is_file():
        backend = InMemoryRailwayBackend.load(backend_state_path)
    return backend


def render_and_preflight(
    raw_config: InstanceConfig | dict[str, Any],
    *,
    backend_mode: Literal["fake", "live"] = "fake",
    backend_state_path: Path | None = None,
    token_ref: str | None = None,
) -> dict[str, Any]:
    """Render an InstanceConfig and run read-only preflight checks.

    Args:
        raw_config: A validated InstanceConfig model or raw JSON mapping.
        backend_mode: ``fake`` for the in-memory backend, ``live`` for the
            fail-closed Railway CLI backend.
        backend_state_path: Optional path to load/save fake backend state.
        token_ref: Optional secret reference for the Railway token.

    Returns:
        A dictionary with the rendered instance digest, preflight report, and
        a list of resource addresses.

    Raises:
        DeploymentAdapterError: If rendering or preflight fails.
    """
    try:
        rendered = render_instance(raw_config)
    except ConfigValidationError as exc:
        msg = f"instance config rendering failed: {exc}"
        raise DeploymentAdapterError(msg) from exc

    backend = _build_backend(backend_mode, backend_state_path, token_ref=token_ref)
    try:
        preflight = run_preflight(rendered, backend, token_ref=token_ref)
    except DeploymentError as exc:
        msg = f"preflight failed: {exc}"
        raise DeploymentAdapterError(msg) from exc

    if (
        backend_state_path is not None
        and backend_mode == "fake"
        and isinstance(backend, InMemoryRailwayBackend)
    ):
        backend.save(backend_state_path)

    return {
        "instance_id": rendered.instance_id,
        "config_digest": rendered.config_digest,
        "passed": preflight.passed,
        "checks": [c.model_dump(mode="json") for c in preflight.checks],
        "resources": [r.address for r in rendered.resources],
        "backend_mode": backend.mode,
    }


def run_preflight_only(
    raw_config: InstanceConfig | dict[str, Any],
    *,
    backend_mode: Literal["fake", "live"] = "fake",
    backend_state_path: Path | None = None,
    token_ref: str | None = None,
) -> PreflightReport:
    """Run preflight checks against a rendered instance.

    Raises:
        DeploymentAdapterError: If rendering or preflight fails.
    """
    try:
        rendered = render_instance(raw_config)
    except ConfigValidationError as exc:
        msg = f"instance config rendering failed: {exc}"
        raise DeploymentAdapterError(msg) from exc

    backend = _build_backend(backend_mode, backend_state_path, token_ref=token_ref)
    try:
        return run_preflight(rendered, backend, token_ref=token_ref)
    except DeploymentError as exc:
        msg = f"preflight failed: {exc}"
        raise DeploymentAdapterError(msg) from exc


__all__ = [
    "DeploymentAdapterError",
    "render_and_preflight",
    "run_preflight_only",
]
