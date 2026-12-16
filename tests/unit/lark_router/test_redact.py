"""Tests for diagnostic redaction."""

from __future__ import annotations

from qaas.lark_router.redact import new_correlation_id, redact_diagnostic


def test_redacts_root_paths_and_tokens() -> None:
    raw = (
        "failed reading /root/.kimi-code/config.toml and /home/ubuntu/.ssh/id_ed25519 "
        "token=ghp_abcdefghijklmnopqrstuvwxyz123456 "
        "Authorization: Bearer sk-abcdefghijklmnop"
    )
    out = redact_diagnostic(raw)
    assert "/root" not in out
    assert "/home" not in out
    assert "ghp_" not in out
    assert "sk-abcdef" not in out
    assert "<path>" in out
    assert "<redacted>" in out


def test_redacts_json_secret_fields() -> None:
    out = redact_diagnostic('{"app_secret": "super-secret-value", "ok": false}')
    assert "super-secret-value" not in out
    assert "<redacted>" in out


def test_bounds_length() -> None:
    out = redact_diagnostic("x" * 1000, max_length=100)
    assert len(out) <= 120
    assert out.endswith("...[truncated]")


def test_empty_and_correlation_id() -> None:
    assert redact_diagnostic("") == ""
    cid = new_correlation_id()
    assert len(cid) == 12
    assert cid != new_correlation_id()
