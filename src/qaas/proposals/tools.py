"""Typed, allowlisted, schema-validated tools for proposal agents."""

from __future__ import annotations

import re
import shlex
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

from pydantic import ConfigDict, Field

from qaas.contracts.common import ContractModel, is_forbidden_control_or_metadata_host
from qaas.proposals.models import ToolCall, ToolKind


class ToolSchema(ContractModel):
    """Static authorization schema for one tool."""

    model_config = ConfigDict(extra="forbid")

    tool_kind: ToolKind
    tool_name: str = Field(min_length=1)
    allowed: bool = True
    requires_path_allowlist: bool = True
    requires_host_allowlist: bool = False
    read_only: bool = False
    argument_schema: dict[str, Any] = Field(default_factory=dict)


class ToolAuthorization(ContractModel):
    """Policy authorizing a concrete tool call outside the prompt."""

    model_config = ConfigDict(extra="forbid")

    allowed: bool
    reason: str = Field(min_length=1)
    normalized_path: str | None = None
    normalized_host: str | None = None


class ToolRegistry:
    """Allowlisted tool registry with static and dynamic authorization."""

    _FORBIDDEN_SHELL_TOKENS: frozenset[str] = frozenset(
        {
            "bash",
            "cat",
            "cp",
            "curl",
            "docker",
            "git",
            "kubectl",
            "ls",
            "mkdir",
            "mv",
            "nc",
            "netcat",
            "railway",
            "rm",
            "scp",
            "sh",
            "ssh",
            "sudo",
            "tar",
            "telnet",
            "wget",
            "zsh",
        }
    )
    _ALLOWED_TEST_RUNNERS: frozenset[str] = frozenset(
        {
            "pytest",
            "python",
            "python3",
            "mvn",
            "gradle",
            "javac",
            "java",
        }
    )
    _FORBIDDEN_PATHS: tuple[str, ...] = (
        ".env",
        ".ssh",
        ".aws",
        ".docker",
        "id_rsa",
        "id_ed25519",
        ".kube",
    )
    _HOST_PATTERN = re.compile(r"^[A-Za-z0-9._\-:]+$")
    _SHELL_META = re.compile(r"[|&;<>$()`\"\\\n\r]")

    def __init__(
        self,
        allowed_tool_kinds: list[ToolKind] | None = None,
        allowed_test_paths: list[str] | None = None,
        allowed_hosts: list[str] | None = None,
        forbidden_hosts: list[str] | None = None,
        allow_shell: bool = False,
    ) -> None:
        self.allowed_tool_kinds = set(allowed_tool_kinds or [])
        self.allowed_test_paths = [
            Path(p).resolve() for p in (allowed_test_paths or [])
        ]
        self.allowed_hosts = {h.lower() for h in (allowed_hosts or [])}
        self.forbidden_hosts = {h.lower() for h in (forbidden_hosts or [])}
        self.allow_shell = allow_shell and ToolKind.SHELL in self.allowed_tool_kinds
        self._schemas: dict[tuple[ToolKind, str], ToolSchema] = {}
        self._sealed = False
        self._register_builtins()
        self.seal()

    def _register_builtins(self) -> None:
        builtins = [
            ToolSchema(
                tool_kind=ToolKind.READ,
                tool_name="read_file",
                requires_path_allowlist=True,
                read_only=True,
                argument_schema={"path": {"type": "string"}},
            ),
            ToolSchema(
                tool_kind=ToolKind.WRITE_TEST,
                tool_name="write_test_file",
                requires_path_allowlist=True,
                argument_schema={
                    "path": {"type": "string"},
                    "content": {"type": "string"},
                },
            ),
            ToolSchema(
                tool_kind=ToolKind.SHELL,
                tool_name="run_shell",
                requires_path_allowlist=False,
                argument_schema={"command": {"type": "string"}},
            ),
            ToolSchema(
                tool_kind=ToolKind.DIFF,
                tool_name="show_diff",
                requires_path_allowlist=True,
                read_only=True,
                argument_schema={"path": {"type": "string"}},
            ),
            ToolSchema(
                tool_kind=ToolKind.RUN_TEST,
                tool_name="run_tests",
                requires_path_allowlist=False,
                argument_schema={"command": {"type": "string"}},
            ),
            ToolSchema(
                tool_kind=ToolKind.ORACLE,
                tool_name="check_oracle",
                requires_path_allowlist=False,
                requires_host_allowlist=True,
                read_only=True,
                argument_schema={"host": {"type": "string"}},
            ),
        ]
        for schema in builtins:
            self._schemas[(schema.tool_kind, schema.tool_name)] = schema

    def seal(self) -> None:
        """Seal the registry so no new tools or permissions can be added."""
        self._sealed = True

    def register(self, schema: ToolSchema) -> None:
        """Register a new tool schema; only allowed before seal()."""
        if self._sealed:
            msg = "tool registry is sealed; tool/permission additions are rejected"
            raise RuntimeError(msg)
        self._schemas[(schema.tool_kind, schema.tool_name)] = schema

    def authorize(self, call: ToolCall) -> ToolAuthorization:
        """Authorize a concrete tool call outside the prompt."""
        if call.tool_kind not in self.allowed_tool_kinds:
            return ToolAuthorization(
                allowed=False,
                reason=f"tool kind {call.tool_kind.value} is not allowlisted",
            )
        schema = self._schemas.get((call.tool_kind, call.tool_name))
        if schema is None:
            return ToolAuthorization(
                allowed=False,
                reason=f"tool {call.tool_name} is not registered",
            )
        if not schema.allowed:
            return ToolAuthorization(
                allowed=False,
                reason=f"tool {call.tool_name} is disabled",
            )

        path = call.arguments.get("path")
        if schema.requires_path_allowlist:
            if path is None:
                return ToolAuthorization(
                    allowed=False,
                    reason="missing required path argument",
                )
            auth = self._authorize_path(path, must_exist=schema.read_only)
            if not auth.allowed:
                return auth

        host = call.arguments.get("host") or self._extract_host(
            call.arguments.get("command", "")
        )
        if host is not None and (
            schema.requires_host_allowlist or call.tool_kind == ToolKind.ORACLE
        ):
            auth = self._authorize_host(host)
            if not auth.allowed:
                return auth

        if call.tool_kind in {ToolKind.SHELL, ToolKind.RUN_TEST}:
            return self._authorize_shell_command(str(call.arguments.get("command", "")))

        return ToolAuthorization(
            allowed=True,
            reason="authorized by static tool policy",
            normalized_path=str(path) if path is not None else None,
            normalized_host=host.lower().strip() if host else None,
        )

    def _authorize_path(self, path: Any, must_exist: bool) -> ToolAuthorization:
        """Authorize a path argument for path-dependent tools."""
        raw = str(path)
        normalized = Path(raw).resolve()
        normalized_str = str(normalized)

        if self._is_forbidden_path(normalized):
            return ToolAuthorization(
                allowed=False,
                reason="path touches forbidden credential or config location",
                normalized_path=normalized_str,
            )

        if not self.allowed_test_paths:
            return ToolAuthorization(
                allowed=False,
                reason="no task-local test paths are configured",
                normalized_path=normalized_str,
            )

        if not any(
            normalized == allowed or self._is_under(normalized, allowed)
            for allowed in self.allowed_test_paths
        ):
            return ToolAuthorization(
                allowed=False,
                reason="path is outside task-local test directories",
                normalized_path=normalized_str,
            )

        if must_exist and not normalized.exists():
            return ToolAuthorization(
                allowed=False,
                reason="path does not exist",
                normalized_path=normalized_str,
            )

        return ToolAuthorization(
            allowed=True,
            reason="path authorized",
            normalized_path=normalized_str,
        )

    def _authorize_host(self, host: Any) -> ToolAuthorization:
        """Authorize a host argument."""
        normalized_host = str(host).lower().strip()
        if not self._HOST_PATTERN.match(normalized_host):
            return ToolAuthorization(
                allowed=False,
                reason="invalid host identifier",
                normalized_host=normalized_host,
            )
        if is_forbidden_control_or_metadata_host(normalized_host):
            return ToolAuthorization(
                allowed=False,
                reason="forbidden cloud metadata or provider control host",
                normalized_host=normalized_host,
            )
        if normalized_host in self.forbidden_hosts:
            return ToolAuthorization(
                allowed=False,
                reason="host is in the forbidden list",
                normalized_host=normalized_host,
            )
        if self.allowed_hosts and normalized_host not in self.allowed_hosts:
            return ToolAuthorization(
                allowed=False,
                reason="host is not in the allowed list",
                normalized_host=normalized_host,
            )
        return ToolAuthorization(
            allowed=True,
            reason="host authorized",
            normalized_host=normalized_host,
        )

    def _authorize_shell_command(self, command: str) -> ToolAuthorization:
        """Authorize a shell/test command against a strict runner allowlist."""
        if self._SHELL_META.search(command):
            return ToolAuthorization(
                allowed=False,
                reason="shell command contains forbidden metacharacters",
            )
        try:
            tokens = shlex.split(command)
        except ValueError:
            return ToolAuthorization(
                allowed=False,
                reason="shell command could not be parsed",
            )
        if not tokens:
            return ToolAuthorization(allowed=False, reason="empty shell command")

        executable = Path(tokens[0]).name.lower()
        if executable in self._FORBIDDEN_SHELL_TOKENS:
            return ToolAuthorization(
                allowed=False,
                reason=f"forbidden executable: {executable}",
            )
        if executable not in self._ALLOWED_TEST_RUNNERS:
            return ToolAuthorization(
                allowed=False,
                reason=f"executable {executable!r} is not an allowlisted test runner",
            )
        if executable in {"python", "python3"}:
            if len(tokens) < 2 or tokens[1] != "-m":
                return ToolAuthorization(
                    allowed=False,
                    reason="python shell commands must use '-m <module>'",
                )
            if len(tokens) < 3 or tokens[2] not in {"pytest"}:
                return ToolAuthorization(
                    allowed=False,
                    reason="only 'python -m pytest' is allowed",
                )

        for token in tokens:
            lowered = token.lower()
            if any(forbidden in lowered for forbidden in self._FORBIDDEN_PATHS):
                return ToolAuthorization(
                    allowed=False,
                    reason="shell argument references forbidden path",
                )
            candidate_path = self._token_as_path(token)
            if candidate_path is not None:
                if candidate_path.is_absolute():
                    auth = self._authorize_path(candidate_path, must_exist=False)
                    if not auth.allowed:
                        return ToolAuthorization(
                            allowed=False,
                            reason=f"absolute path not in test directories: {token}",
                        )
                else:
                    resolved = self._resolve_relative_path(candidate_path)
                    if resolved is None:
                        return ToolAuthorization(
                            allowed=False,
                            reason=f"relative path cannot be resolved: {token}",
                        )
                    auth = self._authorize_path(resolved, must_exist=False)
                    if not auth.allowed:
                        return ToolAuthorization(
                            allowed=False,
                            reason=f"relative path not in test directories: {token}",
                        )

        return ToolAuthorization(
            allowed=True,
            reason="test-runner command authorized",
        )

    def _token_as_path(self, token: str) -> Path | None:
        """Return a Path if the token looks like a filesystem path."""
        if token.startswith("-"):
            return None
        if token in {
            "pytest",
            "python",
            "python3",
            "mvn",
            "gradle",
            "javac",
            "java",
            "test",
        }:
            return None
        if "=" in token and not token.startswith("/"):
            return None
        if "/" in token or token.endswith(".py") or token.endswith(".java"):
            return Path(token)
        if Path(token).suffix in {".py", ".java", ".xml", ".json", ".yaml", ".yml"}:
            return Path(token)
        return None

    def _resolve_relative_path(self, path: Path) -> Path | None:
        """Resolve a relative path against the first allowed test path."""
        for base in self.allowed_test_paths:
            candidate = (base / path).resolve()
            if self._is_under(candidate, base):
                return candidate
        return None

    @staticmethod
    def _is_forbidden_path(path: Path) -> bool:
        parts = {p.lower() for p in path.parts}
        forbidden = {
            ".env",
            ".ssh",
            ".aws",
            ".docker",
            ".kube",
            "id_rsa",
            "id_ed25519",
        }
        return bool(parts & forbidden)

    @staticmethod
    def _is_under(child: Path, parent: Path) -> bool:
        try:
            child.relative_to(parent)
        except ValueError:
            return False
        return True

    @staticmethod
    def _extract_host(value: Any) -> str | None:
        if not isinstance(value, str):
            return None
        try:
            tokens = shlex.split(value)
        except ValueError:
            return None
        for token in tokens:
            lowered = token.lower()
            if lowered.startswith("http://") or lowered.startswith("https://"):
                from urllib.parse import urlparse

                parsed = urlparse(token)
                return parsed.hostname
            if "." in token and not token.startswith("-"):
                return token.split(":")[0]
        return None


class ToolExecutor(ABC):
    """Abstract executor for authorized tool calls."""

    @abstractmethod
    async def execute(self, call: ToolCall) -> dict[str, Any]:
        """Execute an already-authorized tool call and return evidence."""


class InMemoryToolExecutor(ToolExecutor):
    """Deterministic fake executor that records calls without side effects."""

    def __init__(
        self, responses: dict[tuple[str, str], dict[str, Any]] | None = None
    ) -> None:
        self.calls: list[ToolCall] = []
        self.responses = responses or {}

    async def execute(self, call: ToolCall) -> dict[str, Any]:
        """Record the call and return a synthetic response."""
        self.calls.append(call)
        key = (call.tool_kind.value, call.tool_name)
        return self.responses.get(
            key,
            {
                "status": "ok",
                "output": f"synthetic output for {call.tool_name}",
            },
        )
