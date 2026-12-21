"""Security boundary tests for the PRD-011 consultant console."""

from __future__ import annotations

import pytest

from qaas.consultant.auth import ConsultantAuthError, authenticate, require_confirmation
from qaas.consultant.credentials import (
    MasterKeyCredentialProvider,
    StaticCredentialProvider,
    derive_test_token,
    synthetic_credential_provider,
)
from qaas.consultant.digest import ConfigDigestError, config_digest
from qaas.consultant.models import InstanceContext


class FakeContext:
    def __init__(self, instance_id: str) -> None:
        self.instance_id = instance_id


def test_authenticate_rejects_empty_credentials() -> None:
    provider = StaticCredentialProvider("synthetic-token-with-enough-bytes-for-auth")
    with pytest.raises(ConsultantAuthError):
        authenticate("", "token", "instance", provider)
    with pytest.raises(ConsultantAuthError):
        authenticate("c", "", "instance", provider)
    with pytest.raises(ConsultantAuthError):
        authenticate("c", "token", "", provider)


def test_authenticate_rejects_wrong_instance() -> None:
    provider = synthetic_credential_provider()
    token = derive_test_token(provider, "instance-a")
    with pytest.raises(ConsultantAuthError, match="does not match"):
        authenticate(
            "c",
            token,
            "instance-a",
            provider,
            expected_instance_id="instance-b",
        )


def test_authenticate_accepts_matching_instance() -> None:
    provider = synthetic_credential_provider()
    token = derive_test_token(provider, "instance-a")
    session = authenticate(
        "c",
        token,
        "instance-a",
        provider,
        expected_instance_id="instance-a",
    )
    assert session.instance_id == "instance-a"
    assert session.consultant_id == "c"


def test_authenticate_rejects_wrong_token() -> None:
    provider = MasterKeyCredentialProvider("a-different-master-key-32bytes")
    with pytest.raises(ConsultantAuthError, match="token verification failed"):
        authenticate(
            "c",
            "wrong-token",
            "instance-a",
            provider,
        )


def test_require_confirmation_requires_flag() -> None:
    ctx = InstanceContext(
        instance_id="i-1",
        config_digest="sha256:abc",
        consultant_id="c",
    )
    with pytest.raises(ConsultantAuthError, match="requires --confirm"):
        require_confirmation(ctx, "teardown")


def test_require_confirmation_checks_instance_id() -> None:
    ctx = FakeContext("i-1")
    with pytest.raises(ConsultantAuthError, match="does not match"):
        require_confirmation(
            ctx,
            "teardown",
            confirmed=True,
            confirm_instance_id="i-2",
        )


def test_config_digest_rejects_plaintext_secrets() -> None:
    with pytest.raises(ConfigDigestError, match="plaintext credential"):
        config_digest({"instance_id": "i-1", "api_key": "secret-value"})


def test_config_digest_allows_secret_refs() -> None:
    digest = config_digest({"instance_id": "i-1", "api_key_ref": "secret://api-key"})
    assert digest.startswith("sha256:")
