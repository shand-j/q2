"""Regression tests for PRD-011 deployment adapters."""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from qaas.consultant.adapters import (
    DeploymentAdapterError,
    render_and_preflight,
)
from qaas.deployment.errors import PreflightFailedError


@pytest.mark.at("AT-011-01")
def test_live_backend_receives_token_ref() -> None:
    """Regression: caller token_ref must reach LiveRailwayBackend."""
    token_ref = "env-ref://CUSTOM_RAILWAY_TOKEN"
    raw_config: dict[str, Any] = {
        "instance_id": "11111111-1111-4111-8111-111111111111",
        "project": "p",
        "environment": "e",
        "blueprint_version": "1.0.0",
        "resources": [],
    }

    with (
        patch("qaas.consultant.adapters.render_instance") as mock_render,
        patch("qaas.consultant.adapters.LiveRailwayBackend") as mock_backend_cls,
        patch("qaas.consultant.adapters.run_preflight") as mock_preflight,
    ):
        rendered = MagicMock()
        rendered.instance_id = raw_config["instance_id"]
        rendered.config_digest = "sha256:abc"
        rendered.resources = []
        mock_render.return_value = rendered
        backend = MagicMock()
        backend.mode = "live"
        mock_backend_cls.return_value = backend
        report = MagicMock()
        report.passed = True
        report.checks = []
        mock_preflight.return_value = report

        render_and_preflight(raw_config, backend_mode="live", token_ref=token_ref)

        mock_backend_cls.assert_called_once_with(token_ref=token_ref)
        mock_preflight.assert_called_once_with(rendered, backend, token_ref=token_ref)


@pytest.mark.at("AT-011-01")
def test_preflight_catch_narrows_to_deployment_errors() -> None:
    """Regression: unexpected exceptions must not be swallowed as preflight failures."""
    raw_config: dict[str, Any] = {
        "instance_id": "11111111-1111-4111-8111-111111111111",
        "project": "p",
        "environment": "e",
        "blueprint_version": "1.0.0",
        "resources": [],
    }

    with (
        patch("qaas.consultant.adapters.render_instance") as mock_render,
        patch("qaas.consultant.adapters.run_preflight") as mock_preflight,
    ):
        rendered = MagicMock()
        rendered.instance_id = raw_config["instance_id"]
        rendered.config_digest = "sha256:abc"
        rendered.resources = []
        mock_render.return_value = rendered
        mock_preflight.side_effect = PreflightFailedError("domain preflight failure")

        with pytest.raises(DeploymentAdapterError, match="domain preflight failure"):
            render_and_preflight(raw_config, backend_mode="fake")


def test_preflight_does_not_swallow_unexpected_errors() -> None:
    """A bare ValueError from a bug must propagate, not be masked."""
    raw_config: dict[str, Any] = {
        "instance_id": "11111111-1111-4111-8111-111111111111",
        "project": "p",
        "environment": "e",
        "blueprint_version": "1.0.0",
        "resources": [],
    }

    with (
        patch("qaas.consultant.adapters.render_instance") as mock_render,
        patch("qaas.consultant.adapters.run_preflight") as mock_preflight,
    ):
        rendered = MagicMock()
        rendered.instance_id = raw_config["instance_id"]
        rendered.config_digest = "sha256:abc"
        rendered.resources = []
        mock_render.return_value = rendered
        mock_preflight.side_effect = ValueError("unexpected bug")

        with pytest.raises(ValueError, match="unexpected bug"):
            render_and_preflight(raw_config, backend_mode="fake")
