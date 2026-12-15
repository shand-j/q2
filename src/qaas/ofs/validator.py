"""Validation of Open Factory Spec v0.2.0 trees and QaaS M0/M1 invariants.

Validates every resource against the vendored upstream JSON Schemas and the
`x-qaas` extension schema, scans for plaintext credentials with redacted
findings, verifies vendored upstream provenance, and enforces every cross-file
invariant in SPEC.md sections 2-5.
"""

import hashlib
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from qaas.ofs.loader import resolve_factory_path
from qaas.ofs.models import (
    FrontmatterDocument,
    JsonDict,
    LoadedFactory,
    OFLLoadError,
    OFSValidationError,
    SecretFinding,
    ValidationIssue,
)

_EXPECTED_PROVENANCE = {
    "repo": "https://github.com/warpdotdev/open-factory-spec",
    "tag": "v0.2.0",
    "revision": "cc7327b088b68f45a84b41153f2b9d6882b5b4cd",
    "spdx": "MIT",
}
_UPSTREAM_SCHEMA_FILES = (
    "automation.schema.json",
    "benchmark-suite.schema.json",
    "benchmark-task.schema.json",
    "common.schema.json",
    "factory.schema.json",
    "runner.schema.json",
    "scorer.schema.json",
    "webhook.schema.json",
    "worker.schema.json",
)
_EXTENSION_SCHEMA_FILE = "x-qaas-extension.schema.json"
_SHA256_IMAGE_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
_SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_SECRET_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,127}$")
_HTTP_HEADER_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_WINDOWS_ABS_RE = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\)")
_SHORTHAND_REF_RE = re.compile(
    r"^(?P<host>[^\s/:@]+):(?P<owner>[^\s/:@]+(?:/[^\s/:@]+)*)/"
    r"(?P<repo>[^\s/:@]+)@(?P<sha>[0-9a-fA-F]{40})$"
)
_HOST_FORGE_ALIASES = {
    "github.com": "github",
    "gitlab.com": "gitlab",
    "bitbucket.org": "bitbucket",
}
_CREDENTIAL_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-access-token",
        "x-amz-security-token",
    }
)
_FORBIDDEN_VALUE_KEYS = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "secretvalue",
        "token",
        "apitoken",
        "apikey",
        "accesstoken",
        "refreshtoken",
        "authtoken",
        "privatekey",
        "clientsecret",
        "signingkey",
        "credential",
        "credentials",
        "authorization",
        "proxyauthorization",
        "cookie",
        "setcookie",
    }
)
_PER_RUN_STAGE_OVERRIDES = (
    "model",
    "harness",
    "runner",
    "secrets",
    "mcpServers",
    "requiredRepos",
)
_TOKEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "private_key",
        re.compile(
            r"-----BEGIN (?:RSA |EC |OPENSSH |PGP |DSA |ENCRYPTED )?"
            r"PRIVATE KEY(?: BLOCK)?-----"
        ),
    ),
    (
        "github_token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    ("api_secret_key", re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{20,}\b")),
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    (
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    ),
    (
        "bearer_token",
        re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{16,}", re.IGNORECASE),
    ),
    (
        "url_basic_auth",
        re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:[^/\s:@]+@"),
    ),
    (
        "credential_assignment",
        re.compile(
            r"\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|"
            r"private[_-]?key|client[_-]?secret|signing[_-]?key)\s*[:=]\s*"
            r"[\"']?(?!\$\{|\$|<|null\b|none\b|true\b|false\b)[A-Za-z0-9+/=._-]{8,}",
            re.IGNORECASE,
        ),
    ),
)


def default_templates_dir() -> Path:
    """Return the repository's `templates/ofs/v0.2.0` directory."""
    return Path(__file__).resolve().parents[3] / "templates" / "ofs" / "v0.2.0"


def _issue(issues: list[ValidationIssue], path: str, code: str, message: str) -> None:
    issues.append(ValidationIssue(path=path, code=code, message=message))


def _as_dict(value: Any) -> JsonDict:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _load_json(path: Path) -> JsonDict:
    data: Any = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise OFLLoadError(f"Schema file must contain a JSON object: {path}")
    return data


def _build_registry(templates_dir: Path) -> Registry[Any]:
    registry: Registry[Any] = Registry()
    schema_dir = templates_dir / "upstream" / "schemas"
    for filename in _UPSTREAM_SCHEMA_FILES:
        schema = _load_json(schema_dir / filename)
        Draft202012Validator.check_schema(schema)
        registry = registry.with_resource(filename, Resource.from_contents(schema))
    extension = _load_json(templates_dir / _EXTENSION_SCHEMA_FILE)
    Draft202012Validator.check_schema(extension)
    extended: Registry[Any] = registry.with_resource(
        _EXTENSION_SCHEMA_FILE, Resource.from_contents(extension)
    )
    return extended


def _validate_against(
    registry: Registry[Any],
    ref: str,
    instance: Any,
    target: tuple[str, str],
    issues: list[ValidationIssue],
) -> bool:
    path, code = target
    validator = Draft202012Validator({"$ref": ref}, registry=registry)
    errors = sorted(
        validator.iter_errors(instance),
        key=lambda err: tuple(str(part) for part in err.absolute_path),
    )
    for error in errors:
        suffix = ".".join(str(part) for part in error.absolute_path)
        location = f"{path}:{suffix}" if suffix else path
        _issue(issues, location, code, error.message)
    return not errors


def _line_number(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _scan_value_tree(
    value: Any, *, path: str, key_path: str, findings: list[SecretFinding]
) -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            key_str = str(key)
            normalized = key_str.lower().replace("_", "").replace("-", "")
            child_path = f"{key_path}.{key_str}" if key_path else key_str
            if (
                normalized in _FORBIDDEN_VALUE_KEYS
                and child is not None
                and child not in ("", [], {})
            ):
                findings.append(
                    SecretFinding(
                        path=path,
                        line=1,
                        kind="plaintext_credential_key",
                        detail=(
                            f"Field '{child_path}' must reference a secret name "
                            "rather than store a credential value (value redacted)"
                        ),
                    )
                )
            if key_str == "secrets" and isinstance(child, list):
                for item in child:
                    if not isinstance(item, str) or not _SECRET_NAME_RE.fullmatch(item):
                        findings.append(
                            SecretFinding(
                                path=path,
                                line=1,
                                kind="invalid_secret_name",
                                detail=(
                                    f"Entry in '{child_path}' must be an uppercase "
                                    "logical secret name, not a secret value"
                                ),
                            )
                        )
            if key_str in {"env", "headers"} and isinstance(child, dict):
                for env_key, env_val in child.items():
                    if (
                        isinstance(env_val, str)
                        and not env_val.startswith(("${", "$"))
                        and "://" not in env_val
                        and re.fullmatch(r"[A-Za-z0-9+/=_-]{32,}", env_val)
                    ):
                        findings.append(
                            SecretFinding(
                                path=path,
                                line=1,
                                kind="embedded_env_secret",
                                detail=(
                                    f"'{child_path}.{env_key}' looks like an inline "
                                    "credential; use a ${SECRET_NAME} reference"
                                ),
                            )
                        )
            _scan_value_tree(child, path=path, key_path=child_path, findings=findings)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _scan_value_tree(
                item, path=path, key_path=f"{key_path}[{index}]", findings=findings
            )


def scan_for_secrets(
    source: LoadedFactory | dict[str, bytes],
) -> list[SecretFinding]:
    """Scan all files in an OFS tree for plaintext credentials.

    Findings are redacted and never include the matched credential material.

    Args:
        source: A loaded factory or a mapping of relative paths to raw bytes.

    Returns:
        Sorted list of redacted secret findings.
    """
    raw_files = source.raw_files if isinstance(source, LoadedFactory) else source
    findings: list[SecretFinding] = []
    for rel_path, data in sorted(raw_files.items()):
        if rel_path == "upstream/PROVENANCE.json" or rel_path.endswith(".schema.json"):
            continue
        text = data.decode("utf-8", errors="replace")
        for kind, pattern in _TOKEN_PATTERNS:
            for match in pattern.finditer(text):
                line = _line_number(text, match.start())
                findings.append(
                    SecretFinding(
                        path=rel_path,
                        line=line,
                        kind=kind,
                        detail=(
                            f"Detected {kind} pattern at line {line} (value redacted)"
                        ),
                    )
                )
    if isinstance(source, LoadedFactory):
        for rel_path, doc in source.json_documents():
            _scan_value_tree(doc, path=rel_path, key_path="", findings=findings)
    unique = {(f.path, f.line, f.kind, f.detail): f for f in findings}
    return [unique[key] for key in sorted(unique)]


def verify_provenance(upstream_dir: str | Path | None = None) -> list[ValidationIssue]:
    """Verify vendored OFS upstream files against `PROVENANCE.json` SHA-256 digests.

    Args:
        upstream_dir: Path to `templates/ofs/v0.2.0/upstream`.

    Returns:
        A list of provenance validation issues (empty when intact).
    """
    base = (
        Path(upstream_dir)
        if upstream_dir is not None
        else default_templates_dir() / "upstream"
    )
    issues: list[ValidationIssue] = []
    prov_path = base / "PROVENANCE.json"
    if not prov_path.is_file():
        _issue(
            issues, "PROVENANCE.json", "provenance.missing", "Missing PROVENANCE.json"
        )
        return issues
    try:
        provenance = _load_json(prov_path)
    except (OSError, ValueError, OFLLoadError) as exc:
        _issue(issues, "PROVENANCE.json", "provenance.invalid", str(exc))
        return issues
    for key, expected in _EXPECTED_PROVENANCE.items():
        if provenance.get(key) != expected:
            _issue(
                issues,
                "PROVENANCE.json",
                "provenance.metadata",
                f"Expected {key}={expected!r}, got {provenance.get(key)!r}",
            )
    files = _as_dict(provenance.get("files"))
    expected_files = (
        "LICENSE",
        "SPEC.md",
        *(f"schemas/{n}" for n in _UPSTREAM_SCHEMA_FILES),
    )
    for filename in expected_files:
        entry = _as_dict(files.get(filename))
        expected_sha = entry.get("sha256")
        file_path = base / filename
        if not file_path.is_file():
            _issue(issues, filename, "provenance.file_missing", "Vendored file missing")
            continue
        digest = hashlib.sha256(file_path.read_bytes()).hexdigest()
        if digest != expected_sha:
            _issue(
                issues,
                filename,
                "provenance.sha256_mismatch",
                f"SHA-256 {digest} does not match PROVENANCE.json",
            )
    for recorded in files:
        if not (base / recorded).is_file():
            _issue(
                issues,
                recorded,
                "provenance.file_missing",
                "File recorded in PROVENANCE.json is missing",
            )
    return issues


def _effective_forge(repo: JsonDict, forges: list[str]) -> str | None:
    forge = repo.get("codeForge")
    if isinstance(forge, str):
        return forge
    if len(forges) == 1:
        return forges[0]
    return None


def _factory_repos(factory: JsonDict) -> list[tuple[str | None, JsonDict]]:
    forges = [f for f in _as_list(factory.get("codeForges")) if isinstance(f, str)]
    return [
        (_effective_forge(_as_dict(r), forges), _as_dict(r))
        for r in _as_list(factory.get("repositories"))
    ]


def _match_repo(
    ref_owner: Any,
    ref_name: Any,
    ref_forge: Any,
    repos: list[tuple[str | None, JsonDict]],
) -> tuple[str | None, JsonDict | None]:
    if not isinstance(ref_owner, str) or not isinstance(ref_name, str):
        return None, None
    candidates = [
        (forge, repo)
        for forge, repo in repos
        if repo.get("owner") == ref_owner and repo.get("name") == ref_name
    ]
    if isinstance(ref_forge, str):
        candidates = [(f, r) for f, r in candidates if f == ref_forge]
    unique = {
        (forge, str(repo.get("owner")), str(repo.get("name"))): (forge, repo)
        for forge, repo in candidates
    }
    if len(unique) == 1:
        return next(iter(unique.values()))
    return None, None


def _check_factory_and_repos(
    factory: JsonDict,
    repos: list[tuple[str | None, JsonDict]],
    issues: list[ValidationIssue],
) -> None:
    forges = [f for f in _as_list(factory.get("codeForges")) if isinstance(f, str)]
    raw_repos = [_as_dict(r) for r in _as_list(factory.get("repositories"))]
    if len(forges) > 1:
        for index, repo in enumerate(raw_repos):
            if not isinstance(repo.get("codeForge"), str):
                _issue(
                    issues,
                    f"factory.yaml:repositories.{index}",
                    "factory.repo_codeforge_required",
                    "codeForge is required when multiple codeForges are declared",
                )
    for index, repo in enumerate(raw_repos):
        forge = repo.get("codeForge")
        if isinstance(forge, str) and forges and forge not in forges:
            _issue(
                issues,
                f"factory.yaml:repositories.{index}.codeForge",
                "factory.repo_codeforge_unknown",
                f"codeForge {forge!r} is not listed in codeForges",
            )
    seen: set[tuple[str | None, str, str]] = set()
    for forge, repo in repos:
        key = (forge, str(repo.get("owner")), str(repo.get("name")))
        if key in seen:
            _issue(
                issues,
                "factory.yaml:repositories",
                "factory.duplicate_repo",
                f"Repository {key[1]}/{key[2]} on forge {key[0]!r} is declared twice",
            )
        seen.add(key)


def _check_required_repos(
    tree: LoadedFactory,
    repos: list[tuple[str | None, JsonDict]],
    issues: list[ValidationIssue],
) -> None:
    owners: Iterable[tuple[str, JsonDict]] = [
        (f"workers/{name}/worker.md", doc.frontmatter)
        for name, doc in tree.workers.items()
    ] + [
        (f"automations/{name}/automation.md", doc.frontmatter)
        for name, doc in tree.automations.items()
    ]
    for path, doc in owners:
        for index, raw_ref in enumerate(_as_list(doc.get("requiredRepos"))):
            ref = _as_dict(raw_ref)
            _, matched = _match_repo(
                ref.get("owner"), ref.get("name"), ref.get("codeForge"), repos
            )
            if matched is None:
                _issue(
                    issues,
                    f"{path}:requiredRepos.{index}",
                    "repo.required_unknown",
                    "requiredRepos entry must match an unambiguous repository "
                    "declared in factory.yaml (specify codeForge if ambiguous)",
                )


def _check_spawn_graph(
    workers: dict[str, JsonDict], issues: list[ValidationIssue]
) -> None:
    graph: dict[str, list[str]] = {}
    for name, fm in workers.items():
        if "spawnableBy" not in fm:
            continue
        allowlist = [w for w in _as_list(fm.get("spawnableBy")) if isinstance(w, str)]
        for target in allowlist:
            if target == name:
                _issue(
                    issues,
                    f"workers/{name}/worker.md:spawnableBy",
                    "worker.spawn_cycle",
                    f"Worker {name!r} must not spawn itself",
                )
            elif target not in workers:
                _issue(
                    issues,
                    f"workers/{name}/worker.md:spawnableBy",
                    "worker.spawnable_by_unknown",
                    f"spawnableBy references unknown worker {target!r}",
                )
            else:
                graph.setdefault(target, []).append(name)

    state: dict[str, int] = {}

    def visit(node: str, trail: list[str]) -> None:
        state[node] = 1
        for nxt in graph.get(node, []):
            if state.get(nxt) == 1:
                cycle = " -> ".join([*trail, node, nxt])
                _issue(
                    issues,
                    "workers",
                    "worker.spawn_cycle",
                    f"spawnableBy cycle detected: {cycle}",
                )
            elif state.get(nxt) is None:
                visit(nxt, [*trail, node])
        state[node] = 2

    for worker_name in workers:
        if state.get(worker_name) is None:
            visit(worker_name, [])


def _is_safe_relative(path: str) -> bool:
    if not path or path.startswith(("/", "\\")) or "\\" in path or ":" in path:
        return False
    return all(part not in {"", ".", ".."} for part in path.split("/"))


def _is_absolute_for_os(path: str, os_name: str) -> bool:
    if ".." in path.replace("\\", "/").split("/"):
        return False
    if os_name == "windows":
        return bool(_WINDOWS_ABS_RE.match(path))
    return path.startswith("/") and not path.startswith("//")


@dataclass(frozen=True, slots=True)
class _HookContext:
    repos: list[tuple[str | None, JsonDict]]
    supported_formats: list[str] | None
    issues: list[ValidationIssue]


def _check_hook_source(
    hook: JsonDict, hpath: str, os_name: str, ctx: _HookContext
) -> None:
    hpath_value = hook.get("path")
    repo_ref = hook.get("repository")
    if repo_ref is not None:
        ref = _as_dict(repo_ref)
        _, matched = _match_repo(
            ref.get("owner"), ref.get("name"), ref.get("codeForge"), ctx.repos
        )
        if matched is None:
            _issue(
                ctx.issues,
                hpath,
                "hook.repo_unknown",
                "Hook repository must match an unambiguous attached factory repository",
            )
        if not isinstance(hpath_value, str) or not _is_safe_relative(hpath_value):
            _issue(
                ctx.issues,
                f"{hpath}.path",
                "hook.path_invalid",
                "Repository hook path must be relative with '/' separators "
                "and no '..' segments",
            )
    else:
        if not isinstance(hpath_value, str) or not _is_absolute_for_os(
            hpath_value, os_name
        ):
            _issue(
                ctx.issues,
                f"{hpath}.path",
                "hook.path_not_absolute",
                "Hook path without repository must be absolute for runner OS "
                f"{os_name!r}",
            )
        if hook.get("allowDeferred") is True:
            _issue(
                ctx.issues,
                f"{hpath}.allowDeferred",
                "hook.deferred_requires_repo",
                "allowDeferred: true requires a repository reference",
            )
    fmt = hook.get("format")
    if ctx.supported_formats is not None and fmt not in ctx.supported_formats:
        _issue(
            ctx.issues,
            f"{hpath}.format",
            "hook.unsupported_format",
            f"Hook format {fmt!r} is not supported by the runtime profile",
        )


def _check_hooks(
    tree: LoadedFactory,
    repos: list[tuple[str | None, JsonDict]],
    runner_os: dict[str, str],
    supported_formats: list[str] | None,
    issues: list[ValidationIssue],
) -> None:
    defaults = _as_dict(tree.factory.get("workerDefaults"))
    default_runner = defaults.get("runner")
    factory_hooks = _as_list(tree.factory.get("hooks"))
    ctx = _HookContext(repos, supported_formats, issues)
    for name, doc in tree.workers.items():
        fm = doc.frontmatter
        path = f"workers/{name}/worker.md"
        effective_runner = fm.get("runner")
        if not isinstance(effective_runner, str):
            effective_runner = (
                default_runner if isinstance(default_runner, str) else None
            )
        os_name = runner_os.get(effective_runner or "", "linux")
        worker_hooks = (
            _as_list(fm.get("hooks"))
            if "hooks" in fm
            else _as_list(defaults.get("hooks"))
        )
        for index, raw_hook in enumerate([*worker_hooks, *factory_hooks]):
            _check_hook_source(
                _as_dict(raw_hook), f"{path}:hooks.{index}", os_name, ctx
            )


def _edge_targets(edges: Any) -> list[str]:
    if isinstance(edges, str):
        return [edges]
    targets: list[str] = []
    for item in _as_list(edges):
        stage = _as_dict(item).get("stage")
        if isinstance(stage, str):
            targets.append(stage)
    return targets


def _check_scope_reachability(
    scope: JsonDict, scope_path: str, issues: list[ValidationIssue]
) -> None:
    stages = _as_dict(scope.get("stages"))
    start_targets = _edge_targets(_as_dict(scope.get("start")).get("to"))
    for target in start_targets:
        if target == "end" or target not in stages:
            _issue(
                issues,
                f"{scope_path}:start.to",
                "blueprint.start_edge_invalid",
                f"start.to must target a sibling stage (never 'end'); got {target!r}",
            )
    for stage_name, raw_stage in stages.items():
        stage = _as_dict(raw_stage)
        for target in _edge_targets(stage.get("to")):
            if target != "end" and target not in stages:
                _issue(
                    issues,
                    f"{scope_path}.stages.{stage_name}.to",
                    "blueprint.edge_invalid",
                    f"Stage edge must target a sibling stage or 'end'; got {target!r}",
                )
    reachable: set[str] = set()
    queue = [t for t in start_targets if t in stages]
    reaches_end = False
    while queue:
        current = queue.pop(0)
        if current in reachable:
            continue
        reachable.add(current)
        for target in _edge_targets(_as_dict(stages.get(current)).get("to")):
            if target == "end":
                reaches_end = True
            elif target in stages and target not in reachable:
                queue.append(target)
    if not reaches_end:
        _issue(
            issues,
            scope_path,
            "blueprint.end_unreachable",
            "Stage 'end' must be reachable from 'start' in every blueprint scope",
        )


def _check_containment_acyclic(
    graph: dict[str, set[str]], path: str, issues: list[ValidationIssue]
) -> None:
    state: dict[str, int] = {}

    def visit(node: str, trail: list[str]) -> None:
        state[node] = 1
        for child in sorted(graph.get(node, ())):
            if child == node or state.get(child) == 1:
                cycle = " -> ".join([*trail, node, child])
                _issue(
                    issues,
                    path,
                    "blueprint.containment_cycle",
                    f"Worker containment must be acyclic: {cycle}",
                )
            elif state.get(child) is None:
                visit(child, [*trail, node])
        state[node] = 2

    for node in sorted(graph):
        if state.get(node) is None:
            visit(node, [])


def _check_prompt_file(
    tree: LoadedFactory, prompt: Any, stage_path: str, issues: list[ValidationIssue]
) -> None:
    if isinstance(prompt, dict) and isinstance(prompt.get("file"), str):
        try:
            resolve_factory_path(tree.root, prompt["file"])
        except OFLLoadError as exc:
            _issue(
                issues, f"{stage_path}.prompt.file", "blueprint.prompt_file", str(exc)
            )


@dataclass(slots=True)
class _BlueprintContext:
    tree: LoadedFactory
    foreman: str | None
    valid_workers: set[str]
    issues: list[ValidationIssue]
    stage_names: set[str] = field(default_factory=set)
    containment: dict[str, set[str]] = field(default_factory=dict)


def _check_blueprint_stage(
    ctx: _BlueprintContext,
    entry: tuple[str, Any],
    scope_path: str,
    enclosing_worker: Any,
    is_root: bool,
) -> bool:
    stage_name, raw_stage = entry
    stage_path = f"{scope_path}.stages.{stage_name}"
    if stage_name in ctx.stage_names:
        _issue(
            ctx.issues,
            stage_path,
            "blueprint.duplicate_stage",
            f"Stage name {stage_name!r} must be globally unique across the blueprint",
        )
    ctx.stage_names.add(stage_name)
    stage = _as_dict(raw_stage)
    stage_worker = stage.get("worker")
    if isinstance(stage_worker, str) and stage_worker not in ctx.valid_workers:
        _issue(
            ctx.issues,
            f"{stage_path}.worker",
            "blueprint.unknown_worker",
            f"Stage references unknown worker {stage_worker!r}",
        )
    staffs_foreman_nested = (
        not is_root and ctx.foreman is not None and stage_worker == ctx.foreman
    )
    if (
        isinstance(enclosing_worker, str)
        and isinstance(stage_worker, str)
        and enclosing_worker != stage_worker
    ):
        ctx.containment.setdefault(enclosing_worker, set()).add(stage_worker)
    _check_prompt_file(ctx.tree, stage.get("prompt"), stage_path, ctx.issues)
    stage_ext = _as_dict(stage.get("x-qaas"))
    if stage_ext.get("outerRetryOwner", "temporal") != "temporal":
        _issue(
            ctx.issues,
            f"{stage_path}.x-qaas.outerRetryOwner",
            "blueprint.retry_ownership",
            "Blueprint stages never own outer retries; outerRetryOwner must be "
            "'temporal'",
        )
    if stage_ext.get("directProductionDeployAllowed") is True:
        _issue(
            ctx.issues,
            f"{stage_path}.x-qaas.directProductionDeployAllowed",
            "blueprint.external_effects",
            "Blueprint stages cannot authorize direct production deployment",
        )
    if stage_ext.get("sideEffectClass") == "proposal_only" and not _as_dict(
        stage.get("gates")
    ):
        _issue(
            ctx.issues,
            f"{stage_path}.gates",
            "blueprint.missing_human_gate",
            "Stages performing proposal actions must declare a human gate",
        )
    if isinstance(stage.get("start"), dict) and isinstance(stage.get("stages"), dict):
        if stage_ext.get("authorizesExternalEffects") is True:
            _issue(
                ctx.issues,
                f"{stage_path}.x-qaas.authorizesExternalEffects",
                "blueprint.external_effects",
                "Nested blueprint scopes cannot authorize external effects",
            )
        nested_foreman = _walk_blueprint_scope(
            ctx, stage, stage_path, stage_worker, False
        )
        return nested_foreman or staffs_foreman_nested
    return staffs_foreman_nested


def _walk_blueprint_scope(
    ctx: _BlueprintContext,
    scope: JsonDict,
    scope_path: str,
    enclosing_worker: Any,
    is_root: bool,
) -> bool:
    stages = _as_dict(scope.get("stages"))
    _check_scope_reachability(scope, scope_path, ctx.issues)
    foreman_nested = False
    for entry in stages.items():
        if _check_blueprint_stage(ctx, entry, scope_path, enclosing_worker, is_root):
            foreman_nested = True
    return foreman_nested


def _check_blueprint(
    tree: LoadedFactory,
    foreman: str | None,
    valid_workers: set[str],
    valid_workers_fm: dict[str, JsonDict],
    issues: list[ValidationIssue],
) -> set[str]:
    blueprint = tree.factory.get("blueprint")
    if blueprint is None:
        return set()
    bp = _as_dict(blueprint)
    bp_path = "factory.yaml:blueprint"
    if foreman is not None and bp.get("worker") != foreman:
        _issue(
            issues,
            f"{bp_path}.worker",
            "blueprint.root_not_foreman",
            f"Blueprint root worker {bp.get('worker')!r} must be the foreman "
            f"{foreman!r}",
        )
    bp_ext = _as_dict(bp.get("x-qaas"))
    if bp_ext.get("outerRetryOwner", "temporal") != "temporal":
        _issue(
            issues,
            f"{bp_path}.x-qaas.outerRetryOwner",
            "blueprint.retry_ownership",
            "Blueprints never own outer retries; outerRetryOwner must be 'temporal'",
        )
    if bp_ext.get("sideEffectOwner", "temporal") != "temporal":
        _issue(
            issues,
            f"{bp_path}.x-qaas.sideEffectOwner",
            "blueprint.side_effect_ownership",
            "Blueprints never own side effects; sideEffectOwner must be 'temporal'",
        )
    if bp_ext.get("authorizesExternalEffects") is True:
        _issue(
            issues,
            f"{bp_path}.x-qaas.authorizesExternalEffects",
            "blueprint.external_effects",
            "Blueprints cannot authorize external effects",
        )

    ctx = _BlueprintContext(tree, foreman, valid_workers, issues)
    if _walk_blueprint_scope(ctx, bp, bp_path, bp.get("worker"), True):
        _issue(
            issues,
            bp_path,
            "blueprint.foreman_in_nested_scope",
            "The root foreman worker must not be staffed inside a nested "
            "blueprint scope",
        )
    _check_containment_acyclic(ctx.containment, bp_path, issues)
    for worker_name in valid_workers:
        if "spawnableBy" in valid_workers_fm[worker_name]:
            _issue(
                issues,
                f"workers/{worker_name}/worker.md:spawnableBy",
                "worker.spawnable_by_with_blueprint",
                "spawnableBy must not be declared when factory.yaml defines a "
                "blueprint",
            )
    return ctx.stage_names


def _check_automation_triggers(
    tree: LoadedFactory, triggers: list[Any], path: str, issues: list[ValidationIssue]
) -> None:
    if not triggers:
        _issue(
            issues,
            f"{path}:triggers",
            "automation.no_triggers",
            "At least one trigger is required",
        )
    unnamed_schedules = 0
    for index, raw_trigger in enumerate(triggers):
        trigger = _as_dict(raw_trigger)
        tpath = f"{path}:triggers.{index}"
        if (
            trigger.get("provider") == "schedule"
            and trigger.get("event") == "cron_fired"
        ):
            schedule = trigger.get("schedule")
            if not isinstance(schedule, dict) or not schedule.get("cron"):
                _issue(
                    issues,
                    f"{tpath}.schedule",
                    "automation.missing_cron",
                    "Scheduled triggers must declare schedule.cron (UTC)",
                )
            elif not schedule.get("name"):
                unnamed_schedules += 1
        elif "schedule" in trigger:
            _issue(
                issues,
                f"{tpath}.schedule",
                "automation.non_schedule_cron",
                "Non-schedule triggers must not declare schedule",
            )
        source = _as_dict(trigger.get("filter")).get("source")
        if (
            trigger.get("provider") == "webhook"
            and isinstance(source, str)
            and source not in tree.webhooks
        ):
            _issue(
                issues,
                f"{tpath}.filter.source",
                "automation.unknown_webhook",
                f"Webhook trigger references unknown webhook {source!r}",
            )
    if unnamed_schedules > 1:
        _issue(
            issues,
            f"{path}:triggers",
            "automation.unnamed_schedule",
            "At most one inline schedule per automation may omit schedule.name",
        )


def _check_automations(
    tree: LoadedFactory,
    valid_workers: set[str],
    foreman: str | None,
    stage_names: set[str],
    issues: list[ValidationIssue],
) -> None:
    has_blueprint = tree.factory.get("blueprint") is not None
    for name, auto_doc in tree.automations.items():
        fm = auto_doc.frontmatter
        path = f"automations/{name}/automation.md"
        _check_automation_triggers(tree, _as_list(fm.get("triggers")), path, issues)
        target_worker = fm.get("worker")
        stage = fm.get("stage")
        if target_worker is not None and stage is not None:
            _issue(
                issues,
                path,
                "automation.target_conflict",
                "Automation must target either 'worker' or 'stage', not both",
            )
        if stage is not None:
            if not has_blueprint:
                _issue(
                    issues,
                    f"{path}:stage",
                    "automation.stage_requires_blueprint",
                    "Stage-targeted automations require a blueprint in factory.yaml",
                )
            elif stage not in stage_names:
                _issue(
                    issues,
                    f"{path}:stage",
                    "automation.unknown_stage",
                    f"Automation references unknown blueprint stage {stage!r}",
                )
            for override in _PER_RUN_STAGE_OVERRIDES:
                if override in fm:
                    _issue(
                        issues,
                        f"{path}:{override}",
                        "automation.stage_overrides",
                        f"Stage-targeted automations must not declare '{override}'",
                    )
        else:
            effective_worker = (
                target_worker if isinstance(target_worker, str) else foreman
            )
            if effective_worker not in valid_workers:
                _issue(
                    issues,
                    f"{path}:worker",
                    "automation.unknown_worker",
                    f"Automation targets unknown worker {effective_worker!r}",
                )


def _check_runners(
    tree: LoadedFactory, issues: list[ValidationIssue]
) -> dict[str, str]:
    runner_os: dict[str, str] = {}
    for name, runner_doc in tree.runners.items():
        path = f"runners/{name}.yaml"
        platform = _as_dict(runner_doc.get("platform"))
        os_name = platform.get("os", "linux")
        runner_os[name] = os_name if isinstance(os_name, str) else "linux"
        linux = platform.get("linux")
        mac = platform.get("mac")
        if os_name == "linux":
            if not isinstance(linux, dict) or not linux.get("dockerImage"):
                _issue(
                    issues,
                    f"{path}:platform.linux.dockerImage",
                    "runner.missing_image",
                    "Linux runners must declare platform.linux.dockerImage",
                )
            if mac is not None:
                _issue(
                    issues,
                    f"{path}:platform.mac",
                    "runner.os_conflict",
                    "Linux runners must not declare platform.mac",
                )
        elif os_name == "macos" and linux is not None:
            _issue(
                issues,
                f"{path}:platform.linux",
                "runner.os_conflict",
                "macOS runners must not declare platform.linux",
            )
        elif os_name == "windows" and (linux is not None or mac is not None):
            _issue(
                issues,
                f"{path}:platform",
                "runner.os_conflict",
                "Windows runners must not declare platform.linux or platform.mac",
            )
        if isinstance(linux, dict):
            image = linux.get("dockerImage")
            if isinstance(image, str) and not _SHA256_IMAGE_RE.search(image):
                _issue(
                    issues,
                    f"{path}:platform.linux.dockerImage",
                    "runner.unpinned_image",
                    "Linux dockerImage must be pinned by digest (@sha256:<64 hex>)",
                )
        ext = _as_dict(runner_doc.get("x-qaas"))
        if ext:
            for ext_field, expected in (
                ("networkIsolation", "ISOLATED"),
                ("defaultDenyEgress", True),
                ("nonRootUser", True),
                ("freshVmPerShard", True),
                ("checkpointCredentials", False),
                ("allowProviderControlAccess", False),
                ("allowCloudMetadataAccess", False),
            ):
                if ext.get(ext_field, expected) != expected:
                    _issue(
                        issues,
                        f"{path}:x-qaas.{ext_field}",
                        "runner.m0_invariant",
                        f"Railway Sandbox M0/M1 requires {ext_field}={expected!r}",
                    )
    return runner_os


def _check_webhooks(
    tree: LoadedFactory,
    factory_secrets: set[str] | None,
    issues: list[ValidationIssue],
) -> None:
    for name, hook_doc in tree.webhooks.items():
        path = f"webhooks/{name}.yaml"
        auth_mode = hook_doc.get("authMode", "token")
        scheme = hook_doc.get("signatureScheme")
        if auth_mode == "signature" and not scheme:
            _issue(
                issues,
                f"{path}:signatureScheme",
                "webhook.auth_rules",
                "signatureScheme is required when authMode is 'signature'",
            )
        elif auth_mode != "signature" and scheme is not None:
            _issue(
                issues,
                f"{path}:signatureScheme",
                "webhook.auth_rules",
                "signatureScheme is forbidden unless authMode is 'signature'",
            )
        header = hook_doc.get("deliveryIdHeader")
        if header is not None:
            if not isinstance(header, str) or not _HTTP_HEADER_RE.fullmatch(header):
                _issue(
                    issues,
                    f"{path}:deliveryIdHeader",
                    "webhook.invalid_header",
                    "deliveryIdHeader must be a valid HTTP header name",
                )
            elif header.lower() in _CREDENTIAL_HEADERS:
                _issue(
                    issues,
                    f"{path}:deliveryIdHeader",
                    "webhook.credential_header",
                    "deliveryIdHeader must not name a credential-bearing header",
                )
        secret_name = hook_doc.get("secretName")
        if (
            isinstance(secret_name, str)
            and factory_secrets is not None
            and secret_name not in factory_secrets
        ):
            _issue(
                issues,
                f"{path}:secretName",
                "webhook.undeclared_secret",
                f"secretName {secret_name!r} is not declared in factory.yaml secrets",
            )


def _check_scorer_labels(
    fm: JsonDict, path: str, issues: list[ValidationIssue]
) -> None:
    labels = [_as_dict(label) for label in _as_list(fm.get("labels"))]
    values = [label.get("value") for label in labels]
    if len(values) != len(set(values)):
        _issue(
            issues,
            f"{path}:labels",
            "scorer.duplicate_label",
            "Scorer label values must be unique",
        )
    passing = fm.get("passingScore")
    if isinstance(passing, (int, float)) and not isinstance(passing, bool):
        scores: list[float] = []
        for label in labels:
            score = label.get("score")
            if isinstance(score, (int, float)) and not isinstance(score, bool):
                scores.append(float(score))
        if not any(s >= passing for s in scores) or not any(
            s < passing for s in scores
        ):
            _issue(
                issues,
                f"{path}:labels",
                "scorer.passing_score_span",
                "Labels must include at least one score >= passingScore and one "
                "< passingScore",
            )


@dataclass(frozen=True, slots=True)
class _ScorerContext:
    has_blueprint: bool
    valid_workers: set[str]
    stage_names: set[str]
    agents_enabled: bool
    issues: list[ValidationIssue]


def _check_single_scorer(
    doc: FrontmatterDocument, path: str, ctx: _ScorerContext
) -> None:
    fm = doc.frontmatter
    if not doc.body.strip():
        _issue(
            ctx.issues,
            path,
            "scorer.empty_rubric",
            "Scorer Markdown body must contain a non-empty evaluation rubric",
        )
    for worker in _as_list(fm.get("workers")):
        if worker not in ctx.valid_workers:
            _issue(
                ctx.issues,
                f"{path}:workers",
                "scorer.unknown_worker",
                f"Scorer targets unknown worker {worker!r}",
            )
    if "stages" in fm:
        if not ctx.has_blueprint:
            _issue(
                ctx.issues,
                f"{path}:stages",
                "scorer.stage_requires_blueprint",
                "Stage scorers require a blueprint in factory.yaml",
            )
        for stage in _as_list(fm.get("stages")):
            if stage not in ctx.stage_names:
                _issue(
                    ctx.issues,
                    f"{path}:stages",
                    "scorer.unknown_stage",
                    f"Scorer targets unknown blueprint stage {stage!r}",
                )
    _check_scorer_labels(fm, path, ctx.issues)
    sampling = fm.get("samplingRate", 100)
    if not ctx.agents_enabled and sampling != 0:
        _issue(
            ctx.issues,
            f"{path}:samplingRate",
            "scorer.sampling_enabled",
            "LLM-as-a-judge scorers must set samplingRate: 0 when agentsEnabled "
            "is false",
        )
    ext = _as_dict(fm.get("x-qaas"))
    if ext:
        if (
            ext.get("grantsAcceptance") is not False
            or ext.get("advisoryOnly") is not True
        ):
            _issue(
                ctx.issues,
                f"{path}:x-qaas.grantsAcceptance",
                "scorer.acceptance_escalation",
                "Scorers never grant QE acceptance; grantsAcceptance must be "
                "false and advisoryOnly true",
            )
        if ext.get("authorizesExternalEffects") is not False:
            _issue(
                ctx.issues,
                f"{path}:x-qaas.authorizesExternalEffects",
                "scorer.acceptance_escalation",
                "Scorers never authorize external effects",
            )
        if ext.get("llmJudgeEnabled") is not False:
            _issue(
                ctx.issues,
                f"{path}:x-qaas.llmJudgeEnabled",
                "scorer.sampling_enabled",
                "llmJudgeEnabled must be false in M0/M1",
            )


def _check_scorers(
    tree: LoadedFactory,
    valid_workers: set[str],
    stage_names: set[str],
    agents_enabled: bool,
    issues: list[ValidationIssue],
) -> None:
    ctx = _ScorerContext(
        tree.factory.get("blueprint") is not None,
        valid_workers,
        stage_names,
        agents_enabled,
        issues,
    )
    seen_names: set[str] = set()
    for slug, scorer_doc in tree.scorers.items():
        path = f"scorers/{slug}/scorer.md"
        name = scorer_doc.frontmatter.get("name")
        if isinstance(name, str):
            if name in seen_names:
                _issue(
                    issues,
                    f"{path}:name",
                    "scorer.duplicate_name",
                    f"Scorer name {name!r} is not unique across the factory",
                )
            seen_names.add(name)
        _check_single_scorer(scorer_doc, path, ctx)


def _parse_starting_ref(
    ref: Any,
) -> tuple[str | None, str | None, str | None, str | None]:
    if isinstance(ref, str):
        match = _SHORTHAND_REF_RE.match(ref)
        if not match:
            return None, None, None, None
        host = match.group("host").lower()
        forge = _HOST_FORGE_ALIASES.get(host)
        return forge, match.group("owner"), match.group("repo"), match.group("sha")
    if isinstance(ref, dict):
        return (
            ref.get("codeForge") if isinstance(ref.get("codeForge"), str) else None,
            ref.get("owner") if isinstance(ref.get("owner"), str) else None,
            ref.get("repo") if isinstance(ref.get("repo"), str) else None,
            ref.get("ref") if isinstance(ref.get("ref"), str) else None,
        )
    return None, None, None, None


def _check_configurations(
    suite: JsonDict, path: str, valid_workers: set[str], issues: list[ValidationIssue]
) -> None:
    config_names: set[str] = set()
    for c_index, raw_cfg in enumerate(_as_list(suite.get("configurations"))):
        cfg = _as_dict(raw_cfg)
        cfg_name = cfg.get("name")
        if isinstance(cfg_name, str):
            if cfg_name in config_names:
                _issue(
                    issues,
                    f"{path}:configurations.{c_index}.name",
                    "benchmark.duplicate_configuration",
                    f"Configuration name {cfg_name!r} must be unique within the suite",
                )
            config_names.add(cfg_name)
        for w_index, raw_override in enumerate(_as_list(cfg.get("workers"))):
            override = _as_dict(raw_override)
            if override.get("worker") not in valid_workers:
                _issue(
                    issues,
                    f"{path}:configurations.{c_index}.workers.{w_index}.worker",
                    "benchmark.unknown_worker",
                    "Configuration references unknown worker "
                    f"{override.get('worker')!r}",
                )


def _check_task_refs(
    tasks: dict[str, JsonDict],
    suite_path: str,
    repos: list[tuple[str | None, JsonDict]],
    issues: list[ValidationIssue],
) -> None:
    for task_slug, task in tasks.items():
        tpath = f"{suite_path.rsplit('/', 1)[0]}/tasks/{task_slug}.yaml"
        for r_index, raw_ref in enumerate(_as_list(task.get("startingRepoRefs"))):
            forge, owner, repo_name, sha = _parse_starting_ref(raw_ref)
            rpath = f"{tpath}:startingRepoRefs.{r_index}"
            if sha is None or not _SHA40_RE.fullmatch(sha):
                _issue(
                    issues,
                    rpath,
                    "benchmark.unpinned_sha",
                    "startingRepoRefs must pin an exact 40-character hex commit SHA",
                )
                continue
            _, matched = _match_repo(owner, repo_name, forge, repos)
            if matched is None:
                _issue(
                    issues,
                    rpath,
                    "benchmark.unknown_repo",
                    "startingRepoRefs entry must match an attached factory repository",
                )
                continue
            pinned = _as_dict(matched.get("x-qaas")).get("pinnedCommitSha")
            if isinstance(pinned, str) and sha.lower() != pinned.lower():
                _issue(
                    issues,
                    rpath,
                    "benchmark.sha_mismatch",
                    "startingRepoRefs SHA does not match the repository's "
                    "pinnedCommitSha",
                )


@dataclass(frozen=True, slots=True)
class _TargetContext:
    valid_workers: set[str]
    stage_names: set[str]
    issues: list[ValidationIssue]


def _check_benchmarks(
    tree: LoadedFactory,
    ctx: _TargetContext,
    repos: list[tuple[str | None, JsonDict]],
    all_tasks: dict[str, dict[str, JsonDict]],
) -> None:
    valid_workers = ctx.valid_workers
    stage_names = ctx.stage_names
    issues = ctx.issues
    has_blueprint = tree.factory.get("blueprint") is not None
    seen_suite_names: set[str] = set()
    for slug, suite in tree.benchmark_suites.items():
        path = f"benchmarks/{slug}/suite.yaml"
        name = suite.get("name")
        if isinstance(name, str):
            if name in seen_suite_names:
                _issue(
                    issues,
                    f"{path}:name",
                    "benchmark.duplicate_suite_name",
                    f"Benchmark suite name {name!r} must be unique across the factory",
                )
            seen_suite_names.add(name)
        worker = suite.get("worker")
        stage = suite.get("stage")
        if isinstance(worker, str) and worker not in valid_workers:
            _issue(
                issues,
                f"{path}:worker",
                "benchmark.unknown_worker",
                f"Benchmark suite targets unknown worker {worker!r}",
            )
        if stage is not None:
            if not has_blueprint:
                _issue(
                    issues,
                    f"{path}:stage",
                    "benchmark.stage_requires_blueprint",
                    "Stage benchmarks require a blueprint in factory.yaml",
                )
            elif stage not in stage_names:
                _issue(
                    issues,
                    f"{path}:stage",
                    "benchmark.unknown_stage",
                    f"Benchmark suite targets unknown blueprint stage {stage!r}",
                )
        declared_tasks = [t for t in _as_list(suite.get("tasks")) if isinstance(t, str)]
        disk_tasks = all_tasks.get(slug, {})
        if len(declared_tasks) != len(set(declared_tasks)) or set(
            declared_tasks
        ) != set(disk_tasks):
            _issue(
                issues,
                f"{path}:tasks",
                "benchmark.task_bijection",
                "suite.yaml tasks must be a 1:1 bijection with tasks/<task-slug>.yaml "
                "files",
            )
        _check_configurations(suite, path, valid_workers, issues)
        _check_task_refs(disk_tasks, path, repos, issues)


def _check_runner_refs(
    tree: LoadedFactory, valid_runners: set[str], issues: list[ValidationIssue]
) -> None:
    defaults = _as_dict(tree.factory.get("workerDefaults"))
    scorer_defaults = _as_dict(tree.factory.get("scorerDefaults"))
    candidates: list[tuple[str, Any]] = [
        ("factory.yaml:workerDefaults.runner", defaults.get("runner")),
        ("factory.yaml:scorerDefaults.runner", scorer_defaults.get("runner")),
    ]
    candidates.extend(
        (f"workers/{n}/worker.md:runner", d.frontmatter.get("runner"))
        for n, d in tree.workers.items()
    )
    candidates.extend(
        (f"automations/{n}/automation.md:runner", d.frontmatter.get("runner"))
        for n, d in tree.automations.items()
    )
    candidates.extend(
        (f"scorers/{s}/scorer.md:runner", d.frontmatter.get("runner"))
        for s, d in tree.scorers.items()
    )
    for slug, suite in tree.benchmark_suites.items():
        candidates.append(
            (
                f"benchmarks/{slug}/suite.yaml:correctnessScorer.runner",
                _as_dict(suite.get("correctnessScorer")).get("runner"),
            )
        )
    for path, ref in candidates:
        if ref is not None and ref not in valid_runners:
            _issue(
                issues,
                path,
                "runner.unknown",
                f"Referenced runner {ref!r} does not exist under runners/",
            )


def _check_repo_x_qaas(
    registry: Registry[Any],
    factory: JsonDict,
    ext: JsonDict,
    schema_failed: set[str],
    issues: list[ValidationIssue],
) -> None:
    engagement_ref = ext.get("engagementRef")
    workspace_ref = _as_dict(ext.get("railway")).get("workspaceRef")
    for index, raw_repo in enumerate(_as_list(factory.get("repositories"))):
        repo_path = f"factory.yaml:repositories.{index}"
        if repo_path in schema_failed:
            continue
        repo_ext = _as_dict(_as_dict(raw_repo).get("x-qaas"))
        _validate_against(
            registry,
            f"{_EXTENSION_SCHEMA_FILE}#/$defs/repositoryExtension",
            repo_ext,
            (f"{repo_path}:x-qaas", "xqaas.repo_schema"),
            issues,
        )
        if repo_ext.get("engagementRef") != engagement_ref:
            _issue(
                issues,
                f"{repo_path}:x-qaas.engagementRef",
                "xqaas.cross_engagement",
                "Repository engagementRef belongs to a different engagement",
            )
        allowed_ws = _as_list(repo_ext.get("allowedWorkspaceRefs"))
        if allowed_ws != [workspace_ref]:
            _issue(
                issues,
                f"{repo_path}:x-qaas.allowedWorkspaceRefs",
                "xqaas.cross_engagement",
                "Repository allowedWorkspaceRefs must contain only this "
                "engagement's workspaceRef",
            )


def _check_factory_x_qaas(
    tree: LoadedFactory,
    registry: Registry[Any],
    schema_failed: set[str],
    issues: list[ValidationIssue],
) -> JsonDict:
    ext = _as_dict(tree.factory.get("x-qaas"))
    if not ext:
        _issue(
            issues,
            "factory.yaml:x-qaas",
            "xqaas.missing",
            "factory.yaml must declare the x-qaas extension block",
        )
        return {}
    _validate_against(
        registry,
        f"{_EXTENSION_SCHEMA_FILE}#/$defs/factoryExtension",
        ext,
        ("factory.yaml:x-qaas", "xqaas.schema"),
        issues,
    )
    if (
        ext.get("outerRetryOwner") != "temporal"
        or ext.get("sideEffectOwner") != "temporal"
    ):
        _issue(
            issues,
            "factory.yaml:x-qaas.outerRetryOwner",
            "xqaas.retry_ownership",
            "outerRetryOwner and sideEffectOwner must both be 'temporal'",
        )
    if ext.get("agentsEnabled") is not False:
        _issue(
            issues,
            "factory.yaml:x-qaas.agentsEnabled",
            "xqaas.agents_enabled",
            "agentsEnabled must be false in M0/M1",
        )
    railway = _as_dict(ext.get("railway"))
    inference = _as_dict(ext.get("inference"))
    isolation = _as_dict(ext.get("stateIsolation"))
    if ext.get("profile") == "client_hosted":
        if railway.get("ownership") != "client":
            _issue(
                issues,
                "factory.yaml:x-qaas.railway.ownership",
                "xqaas.client_ownership",
                "client_hosted profile requires client Railway workspace/project "
                "ownership",
            )
        if (
            inference.get("mode") not in {"disabled", "fail_closed"}
            or inference.get("allowFallback") is not False
            or inference.get("allowConsultancyFallback") is not False
            or inference.get("allowPublicFallback") is not False
        ):
            _issue(
                issues,
                "factory.yaml:x-qaas.inference",
                "xqaas.client_inference_fallback",
                "client_hosted inference must be disabled/fail_closed with no "
                "consultancy or public fallback",
            )
        if any(
            isolation.get(flag) is not False
            for flag in (
                "sharedRuntimeState",
                "sharedMemory",
                "shareCheckpointsAcrossEngagements",
            )
        ):
            _issue(
                issues,
                "factory.yaml:x-qaas.stateIsolation",
                "xqaas.shared_state",
                "client_hosted profile forbids shared consultancy runtime state",
            )
    if (
        railway.get("sharedControlPlane") is not False
        or railway.get("crossEngagementRefsAllowed") is not False
    ):
        _issue(
            issues,
            "factory.yaml:x-qaas.railway",
            "xqaas.cross_engagement",
            "Shared control planes and cross-engagement references are forbidden",
        )
    if "factory.yaml" not in schema_failed:
        _check_repo_x_qaas(registry, tree.factory, ext, schema_failed, issues)
    return ext


def _check_worker_x_qaas(
    registry: Registry[Any],
    workers: dict[str, FrontmatterDocument],
    foreman: str | None,
    factory_ext: JsonDict,
    issues: list[ValidationIssue],
) -> None:
    for name, worker_doc in workers.items():
        wpath = f"workers/{name}/worker.md"
        wext = _as_dict(worker_doc.frontmatter.get("x-qaas"))
        _validate_against(
            registry,
            f"{_EXTENSION_SCHEMA_FILE}#/$defs/workerExtension",
            wext,
            (f"{wpath}:x-qaas", "xqaas.worker_schema"),
            issues,
        )
        if wext.get("engagementRef") != factory_ext.get("engagementRef"):
            _issue(
                issues,
                f"{wpath}:x-qaas.engagementRef",
                "xqaas.cross_engagement",
                "Worker engagementRef does not match factory engagementRef",
            )
        if (
            wext.get("outerRetryOwner") != "temporal"
            or wext.get("sideEffectOwner") != "temporal"
        ):
            _issue(
                issues,
                f"{wpath}:x-qaas.outerRetryOwner",
                "xqaas.retry_ownership",
                "Workers never own outer retries or side effects outside Temporal",
            )
        if name == foreman and (
            wext.get("executionMode") != "routing_only"
            or wext.get("directSideEffectsAllowed") is not False
            or "runnerProfileRef" in wext
        ):
            _issue(
                issues,
                f"{wpath}:x-qaas",
                "xqaas.foreman_side_effects",
                "Foreman must be routing_only with no direct side effects or "
                "runner profile",
            )
        for ref_field in (
            "runnerProfileRef",
            "acceptanceProfileRef",
            "egressPolicyRef",
            "evidenceProfileRef",
        ):
            if ref_field in wext and wext[ref_field] != factory_ext.get(ref_field):
                _issue(
                    issues,
                    f"{wpath}:x-qaas.{ref_field}",
                    "xqaas.profile_ref_mismatch",
                    f"Worker {ref_field} must match factory.yaml x-qaas.{ref_field}",
                )


def _check_component_x_qaas(
    tree: LoadedFactory,
    registry: Registry[Any],
    factory_ext: JsonDict,
    issues: list[ValidationIssue],
) -> None:
    specs: list[tuple[str, str, Any]] = [
        (
            f"runners/{n}/x-qaas",
            "runnerExtension",
            d.get("x-qaas"),
        )
        for n, d in tree.runners.items()
    ]
    specs += [
        (
            f"automations/{n}/automation.md:x-qaas",
            "automationExtension",
            d.frontmatter.get("x-qaas"),
        )
        for n, d in tree.automations.items()
    ]
    specs += [
        (
            f"scorers/{s}/scorer.md:x-qaas",
            "scorerExtension",
            d.frontmatter.get("x-qaas"),
        )
        for s, d in tree.scorers.items()
    ]
    specs += [
        (
            f"webhooks/{w}.yaml:x-qaas",
            "webhookExtension",
            d.get("x-qaas"),
        )
        for w, d in tree.webhooks.items()
    ]
    for slug, suite in tree.benchmark_suites.items():
        specs.append(
            (
                f"benchmarks/{slug}/suite.yaml:x-qaas",
                "benchmarkExtension",
                suite.get("x-qaas"),
            )
        )
        for task_slug, task in tree.benchmark_tasks.get(slug, {}).items():
            specs.append(
                (
                    f"benchmarks/{slug}/tasks/{task_slug}.yaml:x-qaas",
                    "benchmarkExtension",
                    task.get("x-qaas"),
                )
            )
    for path, def_name, value in specs:
        _validate_against(
            registry,
            f"{_EXTENSION_SCHEMA_FILE}#/$defs/{def_name}",
            _as_dict(value),
            (path, "xqaas.component_schema"),
            issues,
        )
    for name, runner_doc in tree.runners.items():
        rext = _as_dict(runner_doc.get("x-qaas"))
        rpath = f"runners/{name}.yaml:x-qaas"
        if rext.get("engagementRef") != factory_ext.get("engagementRef"):
            _issue(
                issues,
                f"{rpath}.engagementRef",
                "xqaas.cross_engagement",
                "Runner engagementRef does not match factory engagementRef",
            )
        for ref_field in ("runnerProfileRef", "egressPolicyRef"):
            if rext.get(ref_field) != factory_ext.get(ref_field):
                _issue(
                    issues,
                    f"{rpath}.{ref_field}",
                    "xqaas.profile_ref_mismatch",
                    f"Runner {ref_field} must match factory.yaml x-qaas.{ref_field}",
                )
    for name, auto_doc in tree.automations.items():
        aext = _as_dict(auto_doc.frontmatter.get("x-qaas"))
        if aext.get("engagementRef") != factory_ext.get("engagementRef"):
            _issue(
                issues,
                f"automations/{name}/automation.md:x-qaas.engagementRef",
                "xqaas.cross_engagement",
                "Automation engagementRef does not match factory engagementRef",
            )


def _check_x_qaas(
    tree: LoadedFactory,
    registry: Registry[Any],
    foreman: str | None,
    schema_failed: set[str],
    issues: list[ValidationIssue],
) -> JsonDict:
    if "factory.yaml" in schema_failed:
        return {}
    factory_ext = _check_factory_x_qaas(tree, registry, schema_failed, issues)
    if factory_ext:
        _check_worker_x_qaas(registry, tree.workers, foreman, factory_ext, issues)
        _check_component_x_qaas(tree, registry, factory_ext, issues)
    return factory_ext


def _check_skills(tree: LoadedFactory, issues: list[ValidationIssue]) -> None:
    seen_global_names: set[str] = set()
    for rel_path, skill_doc in tree.skills.items():
        parts = rel_path.split("/")
        expected_name = parts[-2]
        name = skill_doc.frontmatter.get("name")
        if not isinstance(name, str) or not name.strip():
            _issue(
                issues,
                f"{rel_path}:name",
                "skill.invalid_name",
                "Skill name is required",
            )
        elif name != expected_name:
            _issue(
                issues,
                f"{rel_path}:name",
                "skill.name_mismatch",
                f"Skill name {name!r} must match its directory name {expected_name!r}",
            )
        elif parts[0] == "skills":
            if name in seen_global_names:
                _issue(
                    issues,
                    f"{rel_path}:name",
                    "skill.duplicate_name",
                    f"Factory-wide skill name {name!r} is duplicated",
                )
            seen_global_names.add(name)
        description = skill_doc.frontmatter.get("description")
        if not isinstance(description, str) or not description.strip():
            _issue(
                issues,
                f"{rel_path}:description",
                "skill.missing_description",
                "Skill description must be non-empty",
            )
        if not skill_doc.body.strip():
            _issue(
                issues,
                rel_path,
                "skill.empty_body",
                "Skill Markdown body must be non-empty",
            )


def _filter_schema_valid(
    tree: LoadedFactory, registry: Registry[Any], issues: list[ValidationIssue]
) -> tuple[LoadedFactory, set[str]]:
    schema_failed: set[str] = set()

    def check(ref: str, instance: Any, path: str, code: str) -> bool:
        ok = _validate_against(registry, ref, instance, (path, code), issues)
        if not ok:
            schema_failed.add(path)
        return ok

    check("factory.schema.json", tree.factory, "factory.yaml", "schema.factory")
    workers = {
        n: d
        for n, d in tree.workers.items()
        if check(
            "worker.schema.json",
            d.frontmatter,
            f"workers/{n}/worker.md",
            "schema.worker",
        )
    }
    automations = {
        n: d
        for n, d in tree.automations.items()
        if check(
            "automation.schema.json",
            d.frontmatter,
            f"automations/{n}/automation.md",
            "schema.automation",
        )
    }
    runners = {
        n: d
        for n, d in tree.runners.items()
        if check("runner.schema.json", d, f"runners/{n}.yaml", "schema.runner")
    }
    webhooks = {
        n: d
        for n, d in tree.webhooks.items()
        if check("webhook.schema.json", d, f"webhooks/{n}.yaml", "schema.webhook")
    }
    scorers = {
        s: d
        for s, d in tree.scorers.items()
        if check(
            "scorer.schema.json",
            d.frontmatter,
            f"scorers/{s}/scorer.md",
            "schema.scorer",
        )
    }
    suites = {
        s: d
        for s, d in tree.benchmark_suites.items()
        if check(
            "benchmark-suite.schema.json",
            d,
            f"benchmarks/{s}/suite.yaml",
            "schema.benchmark_suite",
        )
    }
    tasks: dict[str, dict[str, JsonDict]] = {}
    for slug, suite_tasks in tree.benchmark_tasks.items():
        tasks[slug] = {
            t: d
            for t, d in suite_tasks.items()
            if check(
                "benchmark-task.schema.json",
                d,
                f"benchmarks/{slug}/tasks/{t}.yaml",
                "schema.benchmark_task",
            )
        }
    filtered = LoadedFactory(
        root=tree.root,
        factory=tree.factory,
        workers=workers,
        automations=automations,
        runners=runners,
        webhooks=webhooks,
        scorers=scorers,
        benchmark_suites=suites,
        benchmark_tasks=tasks,
        skills=tree.skills,
        raw_files=tree.raw_files,
    )
    return filtered, schema_failed


def _check_network_and_inheritance(
    tree: LoadedFactory, issues: list[ValidationIssue]
) -> None:
    defaults = _as_dict(tree.factory.get("workerDefaults"))
    factory_policy = (
        _as_dict(tree.factory.get("networkPolicy"))
        if isinstance(tree.factory.get("networkPolicy"), dict)
        else None
    )
    default_deny_required = any(
        _as_dict(r.get("x-qaas")).get("defaultDenyEgress") is True
        for r in tree.runners.values()
    )
    for name, worker_doc in tree.workers.items():
        fm = worker_doc.frontmatter
        policy = (
            _as_dict(fm.get("networkPolicy"))
            if isinstance(fm.get("networkPolicy"), dict)
            else factory_policy
        )
        if default_deny_required and policy is None:
            _issue(
                issues,
                f"workers/{name}/worker.md:networkPolicy",
                "network.default_deny_required",
                "Effective networkPolicy allows all egress; declare "
                "networkPolicy: {{}} or explicit host rules",
            )
        _check_model_harness_override(name, fm, defaults, issues)


def _check_model_harness_override(
    name: str, fm: JsonDict, defaults: JsonDict, issues: list[ValidationIssue]
) -> None:
    if "model" in fm and "harness" in fm:
        _issue(
            issues,
            f"workers/{name}/worker.md",
            "inheritance.model_harness_conflict",
            "model and harness are mutually exclusive",
        )
        return
    harness = fm.get("harness")
    if isinstance(harness, dict):
        parent_harness = _as_dict(defaults.get("harness"))
        if harness.get("type") is None and not parent_harness.get("type"):
            _issue(
                issues,
                f"workers/{name}/worker.md:harness.type",
                "inheritance.harness_type_unresolved",
                "harness.type cannot inherit because workerDefaults uses model "
                "shorthand",
            )
        parent_model = defaults.get("model") or parent_harness.get("model")
        if harness.get("model") is None and not parent_model:
            _issue(
                issues,
                f"workers/{name}/worker.md:harness.model",
                "inheritance.harness_model_unresolved",
                "harness.model cannot be resolved from workerDefaults",
            )


def collect_issues(
    tree: LoadedFactory, *, templates_dir: str | Path | None = None
) -> list[ValidationIssue]:
    """Collect all schema, secret, provenance, and cross-file validation issues.

    Args:
        tree: A loaded OFS v0.2.0 factory tree.
        templates_dir: Override for `templates/ofs/v0.2.0`.

    Returns:
        Deterministically ordered list of validation issues (empty if valid).
    """
    base = Path(templates_dir) if templates_dir is not None else default_templates_dir()
    registry = _build_registry(base)
    issues: list[ValidationIssue] = []

    for finding in scan_for_secrets(tree):
        _issue(
            issues,
            f"{finding.path}:{finding.line}",
            f"secret.{finding.kind}",
            finding.detail,
        )

    valid_tree, schema_failed = _filter_schema_valid(tree, registry, issues)
    repos = _factory_repos(tree.factory)
    _check_factory_and_repos(tree.factory, repos, issues)
    if "factory.yaml" not in schema_failed:
        _check_required_repos(valid_tree, repos, issues)

    foreman_names = [
        name
        for name, worker_doc in valid_tree.workers.items()
        if worker_doc.frontmatter.get("workerRole") == "foreman"
    ]
    foreman = foreman_names[0] if len(foreman_names) == 1 else None
    if not valid_tree.workers:
        _issue(issues, "workers", "worker.none", "At least one worker must be declared")
    elif len(foreman_names) != 1:
        _issue(
            issues,
            "workers",
            "worker.foreman_count",
            "Exactly one worker must declare workerRole: foreman "
            f"(found {len(foreman_names)})",
        )

    valid_worker_fm = {
        name: worker_doc.frontmatter for name, worker_doc in valid_tree.workers.items()
    }
    if valid_tree.factory.get("blueprint") is None:
        _check_spawn_graph(valid_worker_fm, issues)

    stage_names = _check_blueprint(
        valid_tree, foreman, set(valid_tree.workers), valid_worker_fm, issues
    )
    _check_automations(
        replace(valid_tree, automations=tree.automations, webhooks=tree.webhooks),
        set(valid_tree.workers),
        foreman,
        stage_names,
        issues,
    )
    runner_os = _check_runners(replace(valid_tree, runners=tree.runners), issues)
    factory_secrets = (
        {s for s in _as_list(valid_tree.factory.get("secrets")) if isinstance(s, str)}
        if "factory.yaml" not in schema_failed
        else None
    )
    _check_webhooks(
        replace(valid_tree, webhooks=tree.webhooks), factory_secrets, issues
    )

    factory_ext = _check_x_qaas(valid_tree, registry, foreman, schema_failed, issues)
    agents_enabled = factory_ext.get("agentsEnabled") is True
    _check_scorers(
        valid_tree, set(valid_tree.workers), stage_names, agents_enabled, issues
    )
    _check_benchmarks(
        valid_tree,
        _TargetContext(set(valid_tree.workers), stage_names, issues),
        repos,
        tree.benchmark_tasks,
    )
    _check_runner_refs(valid_tree, set(tree.runners), issues)
    _check_network_and_inheritance(valid_tree, issues)

    supported_formats = (
        [
            f
            for f in _as_list(factory_ext.get("supportedHookFormats"))
            if isinstance(f, str)
        ]
        if "supportedHookFormats" in factory_ext
        else None
    )
    _check_hooks(valid_tree, repos, runner_os, supported_formats, issues)
    _check_skills(valid_tree, issues)
    return sorted(issues, key=lambda i: (i.path, i.code, i.message))


def validate_factory(
    tree: LoadedFactory, *, templates_dir: str | Path | None = None
) -> None:
    """Validate a loaded factory tree, raising `OFSValidationError` on any issue.

    Args:
        tree: A loaded OFS v0.2.0 factory tree.
        templates_dir: Override for `templates/ofs/v0.2.0`.

    Raises:
        OFSValidationError: If schema, secret, or cross-file checks fail.
    """
    issues = collect_issues(tree, templates_dir=templates_dir)
    if issues:
        raise OFSValidationError(issues)
