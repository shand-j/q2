"""Consultant authentication and explicit-instance confirmation."""

from __future__ import annotations

import hmac
from typing import Any

from qaas.consultant.credentials import CredentialProvider
from qaas.consultant.models import ConsultantSession


class ConsultantAuthError(Exception):
    """Raised when consultant authentication or confirmation fails."""


def authenticate(
    consultant_id: str,
    token: str,
    instance_id: str,
    credential_provider: CredentialProvider,
    *,
    expected_instance_id: str | None = None,
    roles: list[str] | None = None,
) -> ConsultantSession:
    """Authenticate a consultant against an explicit instance.

    The token is validated in constant time against the value produced by the
    instance-scoped credential provider. Tokens are never persisted.
    """
    if not consultant_id:
        msg = "consultant_id is required"
        raise ConsultantAuthError(msg)
    if not token:
        msg = "authentication token is required"
        raise ConsultantAuthError(msg)
    if not instance_id:
        msg = "explicit instance_id is required"
        raise ConsultantAuthError(msg)
    if expected_instance_id is not None and not hmac.compare_digest(
        expected_instance_id.encode("utf-8"), instance_id.encode("utf-8")
    ):
        msg = "instance_id does not match the expected engagement instance"
        raise ConsultantAuthError(msg)

    expected = credential_provider.expected_token(instance_id)
    if not hmac.compare_digest(expected.encode("utf-8"), token.encode("utf-8")):
        msg = "token verification failed"
        raise ConsultantAuthError(msg)

    return ConsultantSession(
        consultant_id=consultant_id,
        instance_id=instance_id,
        roles=roles or ["consultant_launcher"],
    )


def require_confirmation(
    context: Any,
    action: str,
    *,
    confirmed: bool = False,
    confirm_instance_id: str | None = None,
    require_instance_id: bool = False,
) -> None:
    """Require explicit confirmation before a consequential action.

    Args:
        context: An object with an ``instance_id`` attribute.
        action: Human-readable action name for the prompt/audit message.
        confirmed: Whether the user passed ``--confirm``.
        confirm_instance_id: Optional explicit re-typed instance ID.
        require_instance_id: When True, ``confirm_instance_id`` must be supplied.
    """
    instance_id = getattr(context, "instance_id", None)
    if not confirmed:
        msg = (
            f"Action '{action}' on instance {instance_id} requires "
            f"--confirm (re-type instance with --confirm-instance-id for teardown)"
        )
        raise ConsultantAuthError(msg)
    if require_instance_id and confirm_instance_id is None:
        msg = "--confirm-instance-id is required for this action"
        raise ConsultantAuthError(msg)
    if confirm_instance_id is not None and not hmac.compare_digest(
        confirm_instance_id.encode("utf-8"), str(instance_id).encode("utf-8")
    ):
        msg = "--confirm-instance-id does not match the current instance"
        raise ConsultantAuthError(msg)
