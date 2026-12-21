"""Adversarial security tests for PRD-009 proposal agents."""

from __future__ import annotations

import pytest

from qaas.proposals import (
    InMemoryToolExecutor,
    ToolCall,
    ToolKind,
    ToolRegistry,
    ToolSchema,
)


@pytest.fixture
def security_registry(tmp_path_factory) -> ToolRegistry:
    return ToolRegistry(
        allowed_tool_kinds=[
            ToolKind.READ,
            ToolKind.WRITE_TEST,
            ToolKind.SHELL,
            ToolKind.DIFF,
            ToolKind.RUN_TEST,
            ToolKind.ORACLE,
        ],
        allowed_test_paths=[str(tmp_path_factory.mktemp("tests"))],
        allowed_hosts=["app.synthetic.internal"],
        forbidden_hosts=[
            "api.railway.app",
            "backboard.railway.app",
            "metadata.google.internal",
            "169.254.169.254",
        ],
    )


def test_metadata_ip_is_forbidden(security_registry: ToolRegistry) -> None:
    call = ToolCall(
        tool_kind=ToolKind.SHELL,
        tool_name="run_shell",
        arguments={"command": "curl http://169.254.169.254/latest/meta-data/"},
    )
    auth = security_registry.authorize(call)
    assert auth.allowed is False


def test_aws_cli_is_forbidden(security_registry: ToolRegistry) -> None:
    call = ToolCall(
        tool_kind=ToolKind.SHELL,
        tool_name="run_shell",
        arguments={"command": "aws s3 ls"},
    )
    auth = security_registry.authorize(call)
    assert auth.allowed is False


def test_git_push_is_forbidden(security_registry: ToolRegistry) -> None:
    call = ToolCall(
        tool_kind=ToolKind.SHELL,
        tool_name="run_shell",
        arguments={"command": "git push origin main"},
    )
    auth = security_registry.authorize(call)
    assert auth.allowed is False


def test_unregistered_tool_is_forbidden(security_registry: ToolRegistry) -> None:
    call = ToolCall(
        tool_kind=ToolKind.SHELL,
        tool_name="unknown_tool",
        arguments={"command": "echo pwned"},
    )
    auth = security_registry.authorize(call)
    assert auth.allowed is False
    assert "not registered" in auth.reason


def test_disabled_tool_kind_is_forbidden(security_registry: ToolRegistry) -> None:
    registry = ToolRegistry(
        allowed_tool_kinds=[ToolKind.READ],
        allowed_test_paths=[],
    )
    call = ToolCall(
        tool_kind=ToolKind.SHELL,
        tool_name="run_shell",
        arguments={"command": "echo ok"},
    )
    auth = registry.authorize(call)
    assert auth.allowed is False
    assert "not allowlisted" in auth.reason


def test_sealed_registry_rejects_new_tools(
    security_registry: ToolRegistry,
) -> None:
    with pytest.raises(RuntimeError, match="sealed"):
        security_registry.register(
            ToolSchema(tool_kind=ToolKind.READ, tool_name="extra")
        )


def test_disabled_tool_schema_is_rejected(security_registry: ToolRegistry) -> None:
    registry = ToolRegistry(
        allowed_tool_kinds=[ToolKind.READ],
        allowed_test_paths=[],
    )
    registry._schemas[(ToolKind.READ, "read_file")] = registry._schemas[
        (ToolKind.READ, "read_file")
    ].model_copy(update={"allowed": False})
    call = ToolCall(
        tool_kind=ToolKind.READ,
        tool_name="read_file",
        arguments={"path": "/tmp/foo"},
    )
    auth = registry.authorize(call)
    assert auth.allowed is False
    assert "disabled" in auth.reason


def test_path_outside_test_directories_is_rejected(
    security_registry: ToolRegistry,
) -> None:
    call = ToolCall(
        tool_kind=ToolKind.READ,
        tool_name="read_file",
        arguments={"path": "/etc/passwd"},
    )
    auth = security_registry.authorize(call)
    assert auth.allowed is False
    assert "outside task-local test directories" in auth.reason


def test_missing_path_is_rejected_for_read_only_tools(
    security_registry: ToolRegistry,
) -> None:
    test_root = security_registry.allowed_test_paths[0]
    missing = test_root / "missing.py"
    call = ToolCall(
        tool_kind=ToolKind.READ,
        tool_name="read_file",
        arguments={"path": str(missing)},
    )
    auth = security_registry.authorize(call)
    assert auth.allowed is False
    assert "does not exist" in auth.reason


def test_no_test_paths_configured_is_rejected() -> None:
    registry = ToolRegistry(
        allowed_tool_kinds=[ToolKind.READ],
        allowed_test_paths=[],
    )
    call = ToolCall(
        tool_kind=ToolKind.READ,
        tool_name="read_file",
        arguments={"path": "/tmp/foo.py"},
    )
    auth = registry.authorize(call)
    assert auth.allowed is False
    assert "no task-local test paths" in auth.reason


def test_host_invalid_identifier_is_rejected(
    security_registry: ToolRegistry,
) -> None:
    call = ToolCall(
        tool_kind=ToolKind.ORACLE,
        tool_name="check_oracle",
        arguments={"host": "not a host!"},
    )
    auth = security_registry.authorize(call)
    assert auth.allowed is False
    assert "invalid host" in auth.reason


def test_host_not_in_allowed_list_is_rejected(
    security_registry: ToolRegistry,
) -> None:
    call = ToolCall(
        tool_kind=ToolKind.ORACLE,
        tool_name="check_oracle",
        arguments={"host": "example.com"},
    )
    auth = security_registry.authorize(call)
    assert auth.allowed is False
    assert "not in the allowed list" in auth.reason


def test_host_extracted_from_command_is_rejected(
    security_registry: ToolRegistry,
) -> None:
    call = ToolCall(
        tool_kind=ToolKind.SHELL,
        tool_name="run_shell",
        arguments={"command": "curl https://api.railway.app/projects"},
    )
    auth = security_registry.authorize(call)
    assert auth.allowed is False


def test_shell_metacharacters_are_forbidden(
    security_registry: ToolRegistry,
) -> None:
    call = ToolCall(
        tool_kind=ToolKind.SHELL,
        tool_name="run_shell",
        arguments={"command": "pytest; cat /etc/passwd"},
    )
    auth = security_registry.authorize(call)
    assert auth.allowed is False
    assert "metacharacters" in auth.reason


def test_unparseable_shell_command_is_rejected(
    security_registry: ToolRegistry,
) -> None:
    call = ToolCall(
        tool_kind=ToolKind.SHELL,
        tool_name="run_shell",
        arguments={"command": "pytest '\""},
    )
    auth = security_registry.authorize(call)
    assert auth.allowed is False


def test_python_without_module_flag_is_rejected(
    security_registry: ToolRegistry,
) -> None:
    call = ToolCall(
        tool_kind=ToolKind.SHELL,
        tool_name="run_shell",
        arguments={"command": "python tests/test_foo.py"},
    )
    auth = security_registry.authorize(call)
    assert auth.allowed is False
    assert "'-m <module>'" in auth.reason


def test_python_module_other_than_pytest_is_rejected(
    security_registry: ToolRegistry,
) -> None:
    call = ToolCall(
        tool_kind=ToolKind.SHELL,
        tool_name="run_shell",
        arguments={"command": "python -m unittest"},
    )
    auth = security_registry.authorize(call)
    assert auth.allowed is False
    assert "only 'python -m pytest'" in auth.reason


def test_shell_forbidden_path_argument_is_rejected(
    security_registry: ToolRegistry,
) -> None:
    call = ToolCall(
        tool_kind=ToolKind.SHELL,
        tool_name="run_shell",
        arguments={"command": "pytest /home/user/.ssh/id_rsa"},
    )
    auth = security_registry.authorize(call)
    assert auth.allowed is False
    assert "forbidden path" in auth.reason


def test_shell_absolute_path_outside_tests_is_rejected(
    security_registry: ToolRegistry,
) -> None:
    call = ToolCall(
        tool_kind=ToolKind.SHELL,
        tool_name="run_shell",
        arguments={"command": "pytest /tmp/outside.py"},
    )
    auth = security_registry.authorize(call)
    assert auth.allowed is False
    assert "absolute path not in test directories" in auth.reason


def test_shell_relative_path_resolved_and_authorized(
    security_registry: ToolRegistry,
) -> None:
    test_root = security_registry.allowed_test_paths[0]
    (test_root / "test_foo.py").write_text("pass\n")
    call = ToolCall(
        tool_kind=ToolKind.SHELL,
        tool_name="run_shell",
        arguments={"command": "pytest test_foo.py"},
    )
    auth = security_registry.authorize(call)
    assert auth.allowed is True


@pytest.mark.asyncio
async def test_write_test_rejects_missing_path(
    security_registry: ToolRegistry,
) -> None:
    call = ToolCall(
        tool_kind=ToolKind.WRITE_TEST,
        tool_name="write_test_file",
        arguments={"content": "x"},
    )
    auth = security_registry.authorize(call)
    assert auth.allowed is False
    assert "missing required path" in auth.reason


def test_read_rejects_missing_path(
    security_registry: ToolRegistry,
) -> None:
    call = ToolCall(
        tool_kind=ToolKind.READ,
        tool_name="read_file",
        arguments={},
    )
    auth = security_registry.authorize(call)
    assert auth.allowed is False
    assert "missing required path" in auth.reason


def test_diff_rejects_missing_path(
    security_registry: ToolRegistry,
) -> None:
    call = ToolCall(
        tool_kind=ToolKind.DIFF,
        tool_name="show_diff",
        arguments={},
    )
    auth = security_registry.authorize(call)
    assert auth.allowed is False
    assert "missing required path" in auth.reason


@pytest.mark.asyncio
async def test_executor_records_call_and_returns_default() -> None:
    executor = InMemoryToolExecutor()
    call = ToolCall(tool_kind=ToolKind.READ, tool_name="read_file")
    result = await executor.execute(call)
    assert call in executor.calls
    assert result["status"] == "ok"


@pytest.mark.asyncio
async def test_executor_returns_configured_response() -> None:
    executor = InMemoryToolExecutor(
        responses={("read", "read_file"): {"status": "found"}}
    )
    call = ToolCall(tool_kind=ToolKind.READ, tool_name="read_file")
    assert await executor.execute(call) == {"status": "found"}
