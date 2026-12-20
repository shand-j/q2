"""Tests for read-only correspondent isolation, output parsing, and fail-closed mode."""

from __future__ import annotations

import os
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml

from qaas.lark_router.config import LarkRoutingConfig, RouterSettings
from qaas.lark_router.correspondent import (
    ROLE_SYSTEM_PROMPTS,
    CorrespondentIsolationError,
    KimiCorrespondent,
    KimiCorrespondentError,
    LocalStatusResponder,
    build_privilege_drop_argv,
    build_readonly_agent_profile,
    probe_readonly_isolation,
    scrubbed_correspondent_env,
)
from qaas.lark_router.models import (
    LarkMessageEvent,
    Role,
    RoleSession,
    RouterState,
    utc_now,
)


def test_extract_answer_from_stream_json() -> None:
    events = [
        {"role": "meta", "type": "system.version", "version": "2.10.0"},
        {"role": "assistant", "content": "Hello!"},
        {"role": "meta", "type": "session.resume_hint", "session_id": "session_abc"},
    ]
    answer = KimiCorrespondent._extract_answer_from_events(events)
    assert answer == "Hello!"


def test_extract_answer_truncates() -> None:
    events = [{"role": "assistant", "content": "x" * 100}]
    answer = KimiCorrespondent._extract_answer_from_events(
        events, max_response_length=20
    )
    assert answer.endswith("[truncated]")
    assert len(answer) <= 35


def test_extract_answer_empty() -> None:
    assert KimiCorrespondent._extract_answer_from_events([]) == "[no response]"


def test_extract_session_id() -> None:
    events = [
        {"role": "assistant", "content": "Acknowledged."},
        {
            "role": "meta",
            "type": "session.resume_hint",
            "session_id": "session_08d85db6-eac0-4c49-8d58-2dc3d3983b72",
        },
    ]
    sid = KimiCorrespondent._extract_session_id_from_events(events)
    assert sid == "session_08d85db6-eac0-4c49-8d58-2dc3d3983b72"


def test_role_prompts_cover_all_roles() -> None:
    checks = {
        Role.TECHNICAL_LEAD: ["technical lead"],
        Role.DELIVERY_MANAGER: ["delivery manager"],
        Role.DEVELOPER_QA: ["developer", "qa"],
    }
    for role in Role:
        prompt = ROLE_SYSTEM_PROMPTS[role]
        for fragment in checks[role]:
            assert fragment in prompt.lower()


@pytest.mark.parametrize("role", list(Role))
def test_readonly_agent_profile_disables_write_and_shell_tools(role: Role) -> None:
    profile = build_readonly_agent_profile(role)
    frontmatter = profile.split("---", 2)[1]
    meta = yaml.safe_load(frontmatter)
    assert meta["tools"] == ["Read", "Grep", "Glob"]
    for forbidden in ("Bash", "Edit", "Write", "Agent", "AgentSwarm"):
        assert forbidden in meta["disallowedTools"]
        assert forbidden not in meta["tools"]
    assert meta["subagents"] == []


def test_privilege_drop_argv_uses_setpriv(settings: RouterSettings) -> None:
    argv = build_privilege_drop_argv(settings, ["/bin/echo", "hi"])
    assert "--reuid=65534" in argv
    assert "--regid=65534" in argv
    assert "--clear-groups" in argv
    assert "--no-new-privs" in argv
    assert argv[-2:] == ["/bin/echo", "hi"]


def test_privilege_drop_rejects_root(settings: RouterSettings) -> None:
    root_settings = settings.model_copy(update={"correspondent_uid": 0})
    with pytest.raises(CorrespondentIsolationError):
        build_privilege_drop_argv(root_settings, ["/bin/echo"])


def test_scrubbed_env_strips_credentials(
    settings: RouterSettings, monkeypatch: pytest.MonkeyPatch
) -> None:
    for key in (
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "RAILWAY_TOKEN",
        "KIMI_API_KEY",
        "MOONSHOT_API_KEY",
        "OPENAI_API_KEY",
        "AWS_SECRET_ACCESS_KEY",
        "SSH_AUTH_SOCK",
        "DOCKER_HOST",
    ):
        monkeypatch.setenv(key, "super-secret")
    env = scrubbed_correspondent_env(settings)
    for key in (
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "RAILWAY_TOKEN",
        "KIMI_API_KEY",
        "MOONSHOT_API_KEY",
        "OPENAI_API_KEY",
        "AWS_SECRET_ACCESS_KEY",
        "SSH_AUTH_SOCK",
        "DOCKER_HOST",
    ):
        assert key not in env
    assert "super-secret" not in env.values()
    assert env["HOME"] == str(settings.correspondent_home)
    assert env["KIMI_CODE_HOME"] == str(settings.correspondent_home / ".kimi-code")


def test_probe_fails_closed_without_unprivileged_model_credentials(
    settings: RouterSettings,
) -> None:
    available, reason = probe_readonly_isolation(settings)
    assert available is False
    assert reason


def test_probe_rejects_home_under_root(settings: RouterSettings) -> None:
    rooted = settings.model_copy(update={"correspondent_home": Path("/root/corr")})
    available, reason = probe_readonly_isolation(rooted)
    assert available is False
    assert "cannot prepare" in reason or "under /root" in reason


@pytest.mark.skipif(
    os.geteuid() != 0 or shutil.which("setpriv") is None,
    reason="requires root and setpriv to verify OS-level privilege drop",
)
def test_probe_verifies_non_root_cannot_read_host_credentials(
    settings: RouterSettings, tmp_path: Path
) -> None:
    import tempfile

    base = Path(tempfile.mkdtemp(prefix="qaas-corr-probe-", dir="/tmp"))
    base.chmod(0o755)
    try:
        kimi_bin = base / "kimi"
        kimi_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        kimi_bin.chmod(0o755)
        os.chown(kimi_bin, 65534, 65534)
        isolated = settings.model_copy(
            update={"correspondent_home": base / "home", "kimi_bin": kimi_bin}
        )
        kimi_home = isolated.correspondent_home / ".kimi-code"
        kimi_home.mkdir(parents=True)
        config = kimi_home / "config.toml"
        config.write_text('default_model = "synthetic"\n', encoding="utf-8")
        os.chown(config, 65534, 65534)
        available, reason = probe_readonly_isolation(isolated)
        assert available is True, reason
    finally:
        shutil.rmtree(base, ignore_errors=True)


def test_invoke_kimi_uses_setpriv_agent_file_and_scrubbed_env(
    settings: RouterSettings,
) -> None:
    isolated = settings.model_copy(update={"correspondent_mode": "isolated"})
    correspondent = KimiCorrespondent(isolated, isolation_probe=lambda _s: (True, "ok"))
    session = RoleSession(
        role=Role.TECHNICAL_LEAD,
        session_id="",
        created_at=utc_now(),
    )
    stdout = (
        '{"role": "assistant", "content": "Acknowledged."}\n'
        '{"role": "meta", "type": "session.resume_hint", '
        '"session_id": "session_08d85db6-eac0-4c49-8d58-2dc3d3983b72"}\n'
    )
    with patch(
        "qaas.lark_router.correspondent.subprocess.run",
        return_value=subprocess.CompletedProcess([], 0, stdout=stdout, stderr=""),
    ) as run:
        created = correspondent.ensure_session(session)
        assert created.session_id == "session_08d85db6-eac0-4c49-8d58-2dc3d3983b72"
        answer = correspondent.ask(created, "TL: status")

    assert answer == "Acknowledged."
    first_argv = run.call_args_list[0].args[0]
    assert "--reuid=65534" in first_argv
    assert "--no-new-privs" in first_argv
    assert "--agent-file" in first_argv
    assert "-p" in first_argv
    second_argv = run.call_args_list[1].args[0]
    assert "-S" in second_argv
    assert "--agent-file" not in second_argv
    for call in run.call_args_list:
        assert "GH_TOKEN" not in call.kwargs["env"]
        assert call.kwargs["cwd"].startswith(str(isolated.correspondent_home))


def test_invoke_kimi_never_embeds_stderr_or_paths_in_error(
    settings: RouterSettings,
) -> None:
    isolated = settings.model_copy(update={"correspondent_mode": "isolated"})
    correspondent = KimiCorrespondent(isolated, isolation_probe=lambda _s: (True, "ok"))
    session = RoleSession(
        role=Role.TECHNICAL_LEAD,
        session_id="session_08d85db6-eac0-4c49-8d58-2dc3d3983b72",
        created_at=utc_now(),
    )
    stderr = "boom at /root/.kimi-code/config.toml token=ghp_abcdefghijklmnopqrstuvwxyz"
    with (
        patch(
            "qaas.lark_router.correspondent.subprocess.run",
            return_value=subprocess.CompletedProcess([], 1, stdout="", stderr=stderr),
        ),
        pytest.raises(KimiCorrespondentError) as exc_info,
    ):
        correspondent.ask(session, "status")
    assert "/root" not in str(exc_info.value)
    assert "ghp_" not in str(exc_info.value)
    assert "boom" not in str(exc_info.value)


@pytest.mark.parametrize(
    "stderr",
    [
        "Error: auth-not-ready, please retry",
        "Authentication is not ready yet",
        "Error: 401 Unauthorized",
        "Error: 429 Too Many Requests",
        "rate limit exceeded, try again later",
        "Error: read ECONNRESET: connection reset by peer",
        "Error: connect ECONNREFUSED 127.0.0.1:443",
        "Error: socket hang up",
        "Error: EAGAIN: resource temporarily unavailable",
        "Error: 503 Service Unavailable",
        "Error: 502 Bad Gateway",
        "Error: request timed out",
        "Error: getaddrinfo EAI_AGAIN api.example.com",
    ],
)
def test_exit_code_1_transient_stderr_signatures_are_retryable(
    settings: RouterSettings, stderr: str
) -> None:
    isolated = settings.model_copy(update={"correspondent_mode": "isolated"})
    correspondent = KimiCorrespondent(isolated, isolation_probe=lambda _s: (True, "ok"))
    session = RoleSession(
        role=Role.TECHNICAL_LEAD,
        session_id="session_08d85db6-eac0-4c49-8d58-2dc3d3983b72",
        created_at=utc_now(),
    )
    with (
        patch(
            "qaas.lark_router.correspondent.subprocess.run",
            return_value=subprocess.CompletedProcess([], 1, stdout="", stderr=stderr),
        ),
        pytest.raises(KimiCorrespondentError) as exc_info,
    ):
        correspondent.ask(session, "status")
    assert exc_info.value.transient is True
    assert stderr not in str(exc_info.value)


@pytest.mark.parametrize(
    "stderr",
    [
        "error: unknown option '--agent-fil'",
        "error: unknown option '--timeout'",
        "error: unrecognized arguments: --bogus",
        "Usage: kimi [options]",
        "error: missing required argument 'prompt'",
        "error: invalid choice 'foo' for '--mode'",
        "Error: ENOENT: no such file or directory",
        "Error: EACCES: permission denied",
        "Error: EINVAL: invalid argument",
    ],
)
def test_exit_code_1_permanent_stderr_signatures_are_not_retryable(
    settings: RouterSettings, stderr: str
) -> None:
    isolated = settings.model_copy(update={"correspondent_mode": "isolated"})
    correspondent = KimiCorrespondent(isolated, isolation_probe=lambda _s: (True, "ok"))
    session = RoleSession(
        role=Role.TECHNICAL_LEAD,
        session_id="session_08d85db6-eac0-4c49-8d58-2dc3d3983b72",
        created_at=utc_now(),
    )
    with (
        patch(
            "qaas.lark_router.correspondent.subprocess.run",
            return_value=subprocess.CompletedProcess([], 1, stdout="", stderr=stderr),
        ),
        pytest.raises(KimiCorrespondentError) as exc_info,
    ):
        correspondent.ask(session, "status")
    assert exc_info.value.transient is False
    assert stderr not in str(exc_info.value)


@pytest.mark.parametrize("returncode", [2, 64, 126, 127])
def test_usage_and_exec_exit_codes_are_permanent(
    settings: RouterSettings, returncode: int
) -> None:
    isolated = settings.model_copy(update={"correspondent_mode": "isolated"})
    correspondent = KimiCorrespondent(isolated, isolation_probe=lambda _s: (True, "ok"))
    session = RoleSession(
        role=Role.TECHNICAL_LEAD,
        session_id="session_08d85db6-eac0-4c49-8d58-2dc3d3983b72",
        created_at=utc_now(),
    )
    with (
        patch(
            "qaas.lark_router.correspondent.subprocess.run",
            return_value=subprocess.CompletedProcess(
                [], returncode, stdout="", stderr="failure"
            ),
        ),
        pytest.raises(KimiCorrespondentError) as exc_info,
    ):
        correspondent.ask(session, "status")
    assert exc_info.value.transient is False


def test_correspondent_fails_closed_when_isolation_unavailable(
    settings: RouterSettings,
) -> None:
    auto = settings.model_copy(update={"correspondent_mode": "auto"})
    correspondent = KimiCorrespondent(
        auto, isolation_probe=lambda _s: (False, "no model credentials")
    )
    session = RoleSession(role=Role.TECHNICAL_LEAD, session_id="", created_at=utc_now())
    with pytest.raises(CorrespondentIsolationError):
        correspondent.ensure_session(session)
    with pytest.raises(CorrespondentIsolationError):
        correspondent.ask(session, "status")


def test_local_status_responder_reads_git_head_without_shell(
    settings: RouterSettings,
    config: LarkRoutingConfig,
    make_event: Callable[..., LarkMessageEvent],
) -> None:
    git_dir = settings.repo_path / ".git"
    (git_dir / "refs" / "heads" / "ops").mkdir(parents=True)
    (git_dir / "HEAD").write_text(
        "ref: refs/heads/ops/lark-event-router\n", encoding="utf-8"
    )
    (git_dir / "refs" / "heads" / "ops" / "lark-event-router").write_text(
        "26fccfbda98b0c07e74c3874e7de122f35515e55\n", encoding="utf-8"
    )
    responder = LocalStatusResponder(settings, config)
    state = RouterState(updated_at=utc_now(), seen_message_ids=["om_1", "om_2"])
    text = responder.render(
        Role.TECHNICAL_LEAD,
        event=make_event(),
        state=state,
        isolation_reason="no model credentials",
    )
    assert "ops/lark-event-router@26fccfbd" in text
    assert "2 processed message(s)" in text
    assert "no model credentials" in text
