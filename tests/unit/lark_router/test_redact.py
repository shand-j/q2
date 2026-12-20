"""Tests for diagnostic redaction."""

from __future__ import annotations

import signal
import time
from collections.abc import Iterator

import pytest

from qaas.lark_router.redact import new_correlation_id, redact_diagnostic

CANARY = "canary-9f8e7d6c5b4a3210"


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


@pytest.mark.parametrize(
    "template",
    [
        "client_secret={secret}",
        "access_token={secret}",
        "refresh_token={secret}",
        "tenant_access_token={secret}",
        "appSecret={secret}",
        "aPp_SeCrEt={secret}",
        "aPpSeCrEt={secret}",
        "tOkEn={secret}",
        "sEcReT={secret}",
        "clientSecret={secret}",
        "accessToken={secret}",
        "refreshToken={secret}",
        "app-secret={secret}",
        "--client-secret={secret}",
        "--access-token={secret}",
        "GH_TOKEN={secret}",
        "GITHUB_TOKEN={secret}",
        "KIMI_API_KEY={secret}",
        "AWS_SECRET_ACCESS_KEY={secret}",
        "private_key={secret}",
        "signingKey={secret}",
        '{{"client_secret": "{secret}", "ok": true}}',
        '{{"appSecret": "{secret}", "ok": false}}',
        "app_secret {secret}",
        "client_secret {secret}",
        "access_token {secret}",
        "refresh_token {secret}",
        "appSecret {secret}",
        "--app-secret {secret}",
        "--token {secret}",
        'app_secret "{secret}"',
    ],
)
def test_redacts_compound_and_camelcase_secret_keys(template: str) -> None:
    raw = f"diagnostic start {template.format(secret=CANARY)} diagnostic end"
    out = redact_diagnostic(raw)
    assert CANARY not in out
    assert "<redacted>" in out
    assert "diagnostic start" in out
    assert "diagnostic end" in out


@pytest.mark.parametrize(
    "text",
    [
        "token rotation policy and secret scanning documentation",
        "tokenizer=fast monkey=banana notasecret=1 mytoken=2 token_bucket=10",
        "Starting lark-cli event consumer: lark-cli event consume "
        "im.message.receive_v1 --as bot",
        "Dispatch failed for om_123 (attempt 1/3, ref=abcdef123456, transient=True)",
        "app_secret --verbose",
        "what is the deployment status?",
    ],
)
def test_preserves_non_secret_text(text: str) -> None:
    assert redact_diagnostic(text) == text


@pytest.mark.parametrize(
    "template",
    [
        'app_secret="{c}',
        "app_secret='{c}",
        'app_secret = "{c}',
        "app_secret = '{c}",
        'app_secret="prefix {c}',
        '{{\\"app_secret\\": \\"{c}\\"}}',
        'payload={{\\"credentials\\": {{\\"app_secret\\": \\"{c}\\"}}}}',
        '{{\\"appSecret\\":\\"{c}\\"}}',
        '{{"app_secret": "prefix\\"{c}"}}',
        "{{'app_secret': 'prefix\\'{c}'}}",
        "https://user:{c}@example.com/path",
        "https://x-access-token:{c}@github.com/shand-j/q2.git",
        "postgres://bot:{c}@db.internal:5432/q2",
        "DATABASE_URL=postgres://bot:{c}@db.internal:5432/q2",
        'webhook_url="https://user:{c}@example.com/hook"',
        "rediss://cache:{c}@redis.internal:6380/0",
    ],
)
def test_adversarial_quote_json_and_url_userinfo_redacted(template: str) -> None:
    raw = f"ctx {template.format(c=CANARY)} end"
    out = redact_diagnostic(raw, max_length=5000)
    assert CANARY not in out, f"canary leaked for {template!r}: {out!r}"
    assert "<redacted>" in out


def test_unclosed_quoted_secret_does_not_consume_next_line() -> None:
    out = redact_diagnostic(f'app_secret="prefix {CANARY}\nnext: ok', max_length=5000)
    assert CANARY not in out
    assert "next: ok" in out


@pytest.mark.parametrize(
    "text",
    [
        "keys=10 keyboard=qwerty secrets_manager=enabled",
        "Author=Alice Tokenizer=fast",
        "access token lifecycle and private key rotation",
        "https://example.com/@user/path",
        "http://localhost:8080/healthz",
        "https://user@example.com/profile",
    ],
)
def test_additional_non_secret_text_preserved(text: str) -> None:
    assert redact_diagnostic(text, max_length=5000) == text


class _RedosTimeoutError(Exception):
    pass


@pytest.fixture
def redos_alarm() -> Iterator[None]:
    def _raise(signum: int, frame: object) -> None:
        raise _RedosTimeoutError

    previous = signal.signal(signal.SIGALRM, _raise)
    signal.setitimer(signal.ITIMER_REAL, 0.5)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


@pytest.mark.parametrize(
    "payload",
    [
        "aA" * 40 + "=",
        "aAbB" * 20 + "x=",
        "aA" * 200 + "=",
        "Error processing "
        + "".join(
            [
                "get",
                "User",
                "Account",
                "Profile",
                "Settings",
                "For",
                "Current",
                "Active",
                "Session",
                "From",
                "Remote",
                "Cache",
                "With",
                "Default",
                "Fallback",
                "Options",
                "And",
                "Retry",
                "Policy",
                "Values",
            ]
            * 3
        )
        + " in handler",
        "a_" * 1000 + "=",
        "a-" * 1000 + "=",
        "a-" * 2000 + "=",
        "\\" * 10000 + "x",
        "a" * 4000 + "=",
        "getUserAccountProfileSettings" * 120 + " done",
    ],
)
def test_redact_diagnostic_runs_in_linear_time(payload: str, redos_alarm: None) -> None:
    start = time.perf_counter()
    try:
        out = redact_diagnostic(payload, max_length=len(payload) + 100)
    except _RedosTimeoutError:
        pytest.fail("redact_diagnostic exceeded 500 ms ReDoS guard")
    elapsed = time.perf_counter() - start
    assert elapsed < 0.050, f"redact_diagnostic took {elapsed * 1000:.1f} ms (>=50 ms)"
    assert out == payload


@pytest.mark.parametrize("text", ["--=value", "___=value", "---=value", "-- --verbose"])
def test_degenerate_non_secret_keys_preserved(text: str) -> None:
    assert redact_diagnostic(text, max_length=5000) == text


@pytest.mark.parametrize(
    "prefix",
    ["", "app_", "my-", "tenant_", "AWS_", "aws_", "client_", "user_", "v2_", "GH_"],
)
@pytest.mark.parametrize(
    "noun",
    [
        "accessToken",
        "clientSecret",
        "privateKey",
        "secretKey",
        "signingKey",
        "encryptionKey",
        "accessKey",
        "accessKeyId",
        "access_key_id",
        "secretAccessKey",
        "sshKey",
    ],
)
@pytest.mark.parametrize("fmt", ["{k}={c}", "{k} {c}"])
def test_prefixed_camel_and_access_key_id_variants_redacted(
    prefix: str, noun: str, fmt: str
) -> None:
    raw = "ctx " + fmt.format(k=prefix + noun, c=CANARY) + " end"
    out = redact_diagnostic(raw, max_length=5000)
    assert CANARY not in out, f"canary leaked for {prefix + noun!r} ({fmt!r})"
    assert "<redacted>" in out


@pytest.mark.parametrize(
    "template",
    [
        "mysql://root:{c}@127.0.0.1:3306/q2",
        "postgres://root:{c}@localhost:5432/db",
        "https://root:{c}@example.com/path",
        "mongodb://root:{c}@mongo:27017/admin",
        "redis://:{c}@127.0.0.1:6379/0",
        "rediss://:{c}@cache.internal:6380/0",
        "https://:{c}@example.com/path",
        '{{\\\\\\"app_secret\\\\\\": \\\\\\"{c}\\\\\\"}}',
        '{{\\"outer\\": \\"{{\\\\\\"app_secret\\\\\\": \\\\\\"{c}\\\\\\"}}\\"}}',
        '{{"app_secret": "prefix\\\\\\"{c}"}}',
        '{{{{\\\\\\\\"app_secret\\\\\\\\": \\\\\\\\"{c}\\\\\\\\}}}}',
    ],
)
def test_r3_url_userinfo_and_multi_escape_json_redacted(template: str) -> None:
    raw = f"LOG {template.format(c=CANARY)} END"
    out = redact_diagnostic(raw, max_length=5000)
    assert CANARY not in out, f"canary leaked for {template!r}: {out!r}"
    assert "<redacted>" in out


@pytest.mark.parametrize(
    "text",
    [
        "well-known=1 my_monkey=1 my_hockey=1 my_turnkey=1 state-of-the-art=fast",
        "postgres://db.internal:5432/q2",
        "redis://127.0.0.1:6379/0",
        "mysql://root@127.0.0.1:3306/q2",
        "https://example.com/path",
    ],
)
def test_r3_non_secret_neighbors_and_passwordless_urls_preserved(text: str) -> None:
    assert redact_diagnostic(text, max_length=5000) == text


def test_absolute_paths_still_redacted_alongside_urls() -> None:
    out = redact_diagnostic(
        f"reading /root/.kimi-code/config.toml and mysql://root:{CANARY}@localhost/db",
        max_length=5000,
    )
    assert "/root/.kimi-code" not in out
    assert "config.toml" not in out
    assert CANARY not in out
    assert "<path>" in out
    assert "mysql://root:<redacted>@localhost/db" in out


def test_bounds_length() -> None:
    out = redact_diagnostic("x" * 1000, max_length=100)
    assert len(out) <= 120
    assert out.endswith("...[truncated]")


def test_empty_and_correlation_id() -> None:
    assert redact_diagnostic("") == ""
    cid = new_correlation_id()
    assert len(cid) == 12
    assert cid != new_correlation_id()
