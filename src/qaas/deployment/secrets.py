"""Instance-scoped secret-reference validation and HMAC signing (FR-002-06)."""

from __future__ import annotations

import os
import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from typing import Any

from qaas.contracts.canonical import hmac_sha256_hex, verify_hmac_sha256_hex
from qaas.contracts.common import IDENTIFIER_PATTERN
from qaas.contracts.models import InstanceConfig
from qaas.contracts.redaction import collect_literal_secrets
from qaas.deployment.errors import (
    CrossEngagementError,
    MissingScopedTokenError,
    PlaintextSecretError,
)

SECRET_REF_RE = re.compile(
    r"^(secret|vault|env-ref)://(?P<scope>[a-zA-Z0-9._-]+)(?P<name>/[a-zA-Z0-9._/-]+)$"
)
IDENTIFIER_RE = re.compile(IDENTIFIER_PATTERN)
ALLOWED_PROVIDER_SCOPES = frozenset({"railway", "instance", "qaas"})


def assert_no_plaintext_secrets(raw: Any, *, context: str = "config") -> None:
    """Reject any literal credential values under sensitive keys.

    Args:
        raw: Parsed JSON-like payload to inspect.
        context: Human-readable label used in the error message.

    Raises:
        PlaintextSecretError: If literal credential values are present. Only the
            count of offending fields is reported, never their values.
    """
    secrets = collect_literal_secrets(raw)
    if secrets:
        msg = f"{context} contains {len(secrets)} plaintext credential value(s)"
        raise PlaintextSecretError(msg)


def validate_secret_ref(
    ref: str,
    *,
    instance_id: str,
    project: str,
    path: str,
    forbidden_scopes: Collection[str] = (),
) -> str:
    """Validate that a secret reference is well-formed and instance-scoped.

    Args:
        ref: Candidate ``secret://``, ``vault://``, or ``env-ref://`` reference.
        instance_id: Owning engagement instance identifier.
        project: Owning Railway project name.
        path: JSON path of the field, used to identify offenders safely.
        forbidden_scopes: Known foreign engagement IDs or project names.

    Returns:
        The validated secret reference string.

    Raises:
        PlaintextSecretError: If ``ref`` is not a valid secret reference URI.
        CrossEngagementError: If the reference scope or path names another engagement.
    """
    match = SECRET_REF_RE.match(ref)
    if not match:
        msg = f"invalid secret reference at {path}; expected secret://, vault://, or env-ref://"
        raise PlaintextSecretError(msg)

    scope = match.group("scope")
    name = match.group("name").lstrip("/")
    foreign = {s for s in forbidden_scopes if s and s not in {instance_id, project}}

    if IDENTIFIER_RE.match(scope) and scope != instance_id:
        msg = f"cross-engagement secret scope at {path}: {ref}"
        raise CrossEngagementError(msg)
    if scope in foreign or any(tok in name for tok in foreign):
        msg = f"cross-engagement secret reference at {path}: {ref}"
        raise CrossEngagementError(msg)
    if scope not in ALLOWED_PROVIDER_SCOPES and scope not in {instance_id, project}:
        msg = f"unrecognized secret scope at {path}: {scope}"
        raise CrossEngagementError(msg)
    return ref


def collect_config_secret_refs(
    config: InstanceConfig, *, forbidden_scopes: Collection[str] = ()
) -> dict[str, str]:
    """Collect and validate all secret references declared in an InstanceConfig.

    Args:
        config: Validated instance configuration.
        forbidden_scopes: Known foreign engagement IDs or project names.

    Returns:
        Mapping of logical binding names to validated secret references.
    """
    refs: dict[str, str] = {}
    for source in config.sources:
        if source.secret_ref:
            refs[f"source:{source.source_id}"] = validate_secret_ref(
                source.secret_ref,
                instance_id=config.instance_id,
                project=config.hosting.project or "",
                path=f"$.sources[{source.source_id}].secret_ref",
                forbidden_scopes=forbidden_scopes,
            )
    for connector in config.connectors:
        refs[f"connector:{connector.connector_id}"] = validate_secret_ref(
            connector.secret_ref,
            instance_id=config.instance_id,
            project=config.hosting.project or "",
            path=f"$.connectors[{connector.connector_id}].secret_ref",
            forbidden_scopes=forbidden_scopes,
        )
    if config.inference_profile.chat_route:
        refs["inference:chat"] = validate_secret_ref(
            config.inference_profile.chat_route.secret_ref,
            instance_id=config.instance_id,
            project=config.hosting.project or "",
            path="$.inference_profile.chat_route.secret_ref",
            forbidden_scopes=forbidden_scopes,
        )
    if config.inference_profile.embedding_route:
        refs["inference:embedding"] = validate_secret_ref(
            config.inference_profile.embedding_route.secret_ref,
            instance_id=config.instance_id,
            project=config.hosting.project or "",
            path="$.inference_profile.embedding_route.secret_ref",
            forbidden_scopes=forbidden_scopes,
        )
    return refs


@dataclass(frozen=True)
class SigningContext:
    """In-memory HMAC-SHA256 signing key for plans and resource inventories."""

    key_id: str
    key_hex: str
    test_only: bool = False

    def sign(self, payload: str) -> str:
        """Return hex-encoded HMAC-SHA256 over ``payload``."""
        return hmac_sha256_hex(self.key_hex, payload)

    def verify(self, payload: str, signature: str) -> bool:
        """Verify a hex-encoded HMAC-SHA256 signature in constant time."""
        return verify_hmac_sha256_hex(self.key_hex, payload, signature)

    @classmethod
    def from_env_ref(
        cls,
        ref: str,
        *,
        env: Mapping[str, str] | None = None,
        key_id: str = "qaas-instance-inventory-v1",
        allow_synthetic: bool = False,
    ) -> SigningContext:
        """Resolve an ``env-ref://VAR`` signing key without persisting it.

        Args:
            ref: Environment variable reference holding a 64-char hex key.
            env: Optional environment mapping (defaults to ``os.environ``).
            key_id: Logical key identifier recorded in signed artifacts.
            allow_synthetic: Permit non-production synthetic keys for offline tests.

        Returns:
            An in-memory :class:`SigningContext`.

        Raises:
            MissingScopedTokenError: If the reference is invalid or unset.
        """
        if not ref.startswith("env-ref://"):
            msg = "signing key must be supplied via env-ref://VAR"
            raise MissingScopedTokenError(msg)
        var = ref.removeprefix("env-ref://")
        source = os.environ if env is None else env
        value = source.get(var, "")
        if not re.fullmatch(r"[0-9a-fA-F]{64}", value):
            msg = f"signing key env-ref {var} is missing or not 32-byte hex"
            raise MissingScopedTokenError(msg)
        return cls(key_id=key_id, key_hex=value.lower(), test_only=allow_synthetic)
