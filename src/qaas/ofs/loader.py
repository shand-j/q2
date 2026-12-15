"""Safe loader for Open Factory Spec v0.2.0 directory trees.

Rejects duplicate YAML mapping keys, YAML merge keys, non-string keys, symlinks,
path traversal, unrecognized layout paths, and malformed frontmatter blocks while
normalizing CRLF/CR line endings to LF.
"""

import os
import re
from collections.abc import Hashable
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

import yaml

from qaas.ofs.models import (
    FrontmatterDocument,
    JsonDict,
    LoadedFactory,
    OFLLoadError,
)

_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")


class _UniqueKeySafeLoader(yaml.SafeLoader):
    """Safe YAML loader that rejects duplicate and non-string mapping keys."""

    def construct_mapping(
        self, node: yaml.MappingNode, deep: bool = False
    ) -> dict[Hashable, Any]:
        """Construct a mapping, rejecting merge keys and duplicate keys."""
        if not isinstance(node, yaml.MappingNode):
            raise yaml.constructor.ConstructorError(
                None,
                None,
                f"expected a mapping node, but found {node.id}",
                node.start_mark,
            )
        mapping: dict[Hashable, Any] = {}
        for key_node, value_node in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    "YAML merge keys ('<<') are not permitted in OFS files",
                    key_node.start_mark,
                )
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str):
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    f"mapping keys must be strings, got {type(key).__name__}",
                    key_node.start_mark,
                )
            if key in mapping:
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    f"found duplicate key {key!r}",
                    key_node.start_mark,
                )
            value = self.construct_object(value_node, deep=deep)
            mapping[key] = value
        return mapping


def normalize_newlines(text: str) -> str:
    """Normalize CRLF and CR line endings to LF."""
    return text.replace("\r\n", "\n").replace("\r", "\n")


def loads_yaml_mapping(
    text: str, *, source: str, allow_empty: bool = False
) -> JsonDict:
    """Parse a single UTF-8 YAML mapping, rejecting duplicate keys and tags.

    Args:
        text: Raw YAML text.
        source: Human-readable path used in error messages.
        allow_empty: Whether an empty document may resolve to an empty mapping.

    Returns:
        The parsed string-keyed mapping.

    Raises:
        OFLLoadError: If the YAML is invalid, multi-document, or not a mapping.
    """
    normalized = normalize_newlines(text)
    if allow_empty and not normalized.strip():
        return {}
    try:
        docs = list(yaml.load_all(normalized, Loader=_UniqueKeySafeLoader))
    except yaml.YAMLError as exc:
        raise OFLLoadError(f"{source}: invalid YAML: {exc}") from exc
    if len(docs) != 1:
        raise OFLLoadError(
            f"{source}: expected exactly one YAML document, found {len(docs)}"
        )
    doc = docs[0]
    if doc is None and allow_empty:
        return {}
    if not isinstance(doc, dict):
        raise OFLLoadError(f"{source}: expected a YAML mapping object")
    return {str(key): value for key, value in doc.items()}


def parse_frontmatter(text: str, *, source: str) -> tuple[JsonDict, str]:
    """Parse `---`-fenced YAML frontmatter followed by a raw Markdown body.

    Args:
        text: Raw Markdown document text.
        source: Human-readable path used in error messages.

    Returns:
        A `(frontmatter, body)` tuple with normalized LF line endings.

    Raises:
        OFLLoadError: If opening/closing fences are missing or YAML is invalid.
    """
    normalized = normalize_newlines(text)
    if normalized.startswith("\ufeff"):
        normalized = normalized[1:]
    lines = normalized.splitlines(keepends=True)
    if (
        not lines
        or lines[0].rstrip(" \t\n") != "---"
        or lines[0].startswith((" ", "\t"))
    ):
        raise OFLLoadError(
            f"{source}: must begin with an opening '---' frontmatter fence on line 1"
        )
    closing_index: int | None = None
    for index in range(1, len(lines)):
        line = lines[index]
        if line.rstrip(" \t\n") == "---" and not line.startswith((" ", "\t")):
            closing_index = index
            break
    if closing_index is None:
        raise OFLLoadError(f"{source}: missing closing '---' frontmatter fence")
    frontmatter_text = "".join(lines[1:closing_index])
    frontmatter = loads_yaml_mapping(
        frontmatter_text, source=f"{source} frontmatter", allow_empty=True
    )
    body = "".join(lines[closing_index + 1 :])
    return frontmatter, body


def _check_segment(segment: str, *, source: str) -> None:
    if not _SEGMENT_RE.fullmatch(segment) or segment in {".", ".."}:
        raise OFLLoadError(f"{source}: invalid OFS path segment {segment!r}")


def _check_no_symlink_components(root: Path, candidate: Path) -> None:
    current = candidate
    resolved_root = root.resolve()
    while True:
        if current.is_symlink():
            rel = current.relative_to(root).as_posix() if current != root else "."
            raise OFLLoadError(f"Symlinks are not permitted in OFS trees: {rel}")
        if current == root:
            break
        if (
            resolved_root not in current.resolve().parents
            and current.resolve() != resolved_root
        ):
            raise OFLLoadError(f"Path escapes factory root: {candidate}")
        parent = current.parent
        if parent == current:
            break
        current = parent


def resolve_factory_path(root: Path, relative_path: str) -> Path:
    """Resolve a factory-relative file path, rejecting traversal and symlinks.

    Args:
        root: Factory root directory.
        relative_path: POSIX-style relative path inside the factory root.

    Returns:
        The verified existing regular file path.

    Raises:
        OFLLoadError: If the path is absolute, traverses outside root, uses
            backslashes, crosses a symlink, or does not name a regular file.
    """
    if not relative_path or "\x00" in relative_path:
        raise OFLLoadError("Referenced file path must be a non-empty string")
    if "\\" in relative_path or _WINDOWS_DRIVE_RE.match(relative_path):
        raise OFLLoadError(
            f"Referenced file path must use POSIX '/' separators: {relative_path!r}"
        )
    pure = PurePosixPath(relative_path)
    if pure.is_absolute() or any(part in {"", ".", ".."} for part in pure.parts):
        raise OFLLoadError(
            f"Referenced file path must stay inside the factory root: {relative_path!r}"
        )
    if not root.is_dir() or root.is_symlink():
        raise OFLLoadError(f"Factory root is not a valid directory: {root}")
    candidate = root.joinpath(*pure.parts)
    _check_no_symlink_components(root, candidate)
    resolved_root = root.resolve()
    resolved_candidate = candidate.resolve()
    if not resolved_candidate.is_relative_to(resolved_root):
        raise OFLLoadError(f"Path escapes factory root: {relative_path!r}")
    if not resolved_candidate.is_file():
        raise OFLLoadError(f"Referenced file does not exist: {relative_path!r}")
    return candidate


def _decode_utf8(data: bytes, *, source: str) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise OFLLoadError(f"{source}: file must be valid UTF-8") from exc


def _read_tree_files(root: Path) -> dict[str, bytes]:
    if root.is_symlink():
        raise OFLLoadError(f"Factory root must not be a symlink: {root}")
    if not root.is_dir():
        raise OFLLoadError(f"Factory root must be an existing directory: {root}")
    files: dict[str, bytes] = {}
    for current, dirnames, filenames in os.walk(root, followlinks=False):
        current_path = Path(current)
        for dirname in dirnames:
            dir_path = current_path / dirname
            if dir_path.is_symlink():
                rel = dir_path.relative_to(root).as_posix()
                raise OFLLoadError(f"Symlinks are not permitted in OFS trees: {rel}")
        for filename in filenames:
            file_path = current_path / filename
            rel = file_path.relative_to(root).as_posix()
            if file_path.is_symlink():
                raise OFLLoadError(f"Symlinks are not permitted in OFS trees: {rel}")
            if not file_path.is_file():
                raise OFLLoadError(
                    f"Non-regular file is not permitted in OFS trees: {rel}"
                )
            files[rel] = file_path.read_bytes()
    return dict(sorted(files.items()))


def _parse_md(rel: str, data: bytes) -> FrontmatterDocument:
    fm, body = parse_frontmatter(_decode_utf8(data, source=rel), source=rel)
    return FrontmatterDocument(path=rel, frontmatter=fm, body=body)


def _parse_yaml(rel: str, data: bytes) -> JsonDict:
    return loads_yaml_mapping(_decode_utf8(data, source=rel), source=rel)


@dataclass
class _TreeAccumulator:
    factory: JsonDict = field(default_factory=dict)
    workers: dict[str, FrontmatterDocument] = field(default_factory=dict)
    automations: dict[str, FrontmatterDocument] = field(default_factory=dict)
    runners: dict[str, JsonDict] = field(default_factory=dict)
    webhooks: dict[str, JsonDict] = field(default_factory=dict)
    scorers: dict[str, FrontmatterDocument] = field(default_factory=dict)
    benchmark_suites: dict[str, JsonDict] = field(default_factory=dict)
    benchmark_tasks: dict[str, dict[str, JsonDict]] = field(default_factory=dict)
    skills: dict[str, FrontmatterDocument] = field(default_factory=dict)

    def add(self, rel: str, data: bytes) -> None:
        """Classify and parse one factory-relative file using OFS layout rules."""
        parts = rel.split("/")
        match parts:
            case ["factory.yaml"]:
                self.factory = _parse_yaml(rel, data)
            case ["stages", stage_file] if stage_file.endswith(".md"):
                _check_segment(stage_file[:-3], source=rel)
                _decode_utf8(data, source=rel)
            case ["workers", name, "worker.md"]:
                _check_segment(name, source=rel)
                self.workers[name] = _parse_md(rel, data)
            case ["workers", name, "skills", skill_name, *rest]:
                _check_segment(name, source=rel)
                self._add_skill(
                    rel, data, ("workers", name, "skills", skill_name, *rest)
                )
            case ["skills", skill_name, *rest]:
                self._add_skill(rel, data, ("skills", skill_name, *rest))
            case ["automations", name, "automation.md"]:
                _check_segment(name, source=rel)
                self.automations[name] = _parse_md(rel, data)
            case ["runners", runner_file] if runner_file.endswith(".yaml"):
                _check_segment(runner_file[:-5], source=rel)
                self.runners[runner_file[:-5]] = _parse_yaml(rel, data)
            case ["webhooks", webhook_file] if webhook_file.endswith(".yaml"):
                _check_segment(webhook_file[:-5], source=rel)
                self.webhooks[webhook_file[:-5]] = _parse_yaml(rel, data)
            case ["scorers", slug, "scorer.md"]:
                _check_segment(slug, source=rel)
                self.scorers[slug] = _parse_md(rel, data)
            case ["benchmarks", slug, "suite.yaml"]:
                _check_segment(slug, source=rel)
                self.benchmark_suites[slug] = _parse_yaml(rel, data)
            case ["benchmarks", slug, "tasks", task_file] if task_file.endswith(
                ".yaml"
            ):
                _check_segment(slug, source=rel)
                _check_segment(task_file[:-5], source=rel)
                self.benchmark_tasks.setdefault(slug, {})[task_file[:-5]] = _parse_yaml(
                    rel, data
                )
            case _:
                raise OFLLoadError(f"{rel}: unrecognized OFS factory path")

    def _add_skill(
        self, rel: str, data: bytes, parts: tuple[str, ...] | list[str]
    ) -> None:
        for segment in parts[1:-1]:
            _check_segment(segment, source=rel)
        if parts[-1] == "SKILL.md":
            self.skills[rel] = _parse_md(rel, data)

    def build(self, root: Path, raw_files: dict[str, bytes]) -> LoadedFactory:
        """Build an immutable sorted `LoadedFactory`."""
        return LoadedFactory(
            root=root,
            factory=self.factory,
            workers=dict(sorted(self.workers.items())),
            automations=dict(sorted(self.automations.items())),
            runners=dict(sorted(self.runners.items())),
            webhooks=dict(sorted(self.webhooks.items())),
            scorers=dict(sorted(self.scorers.items())),
            benchmark_suites=dict(sorted(self.benchmark_suites.items())),
            benchmark_tasks={
                slug: dict(sorted(tasks.items()))
                for slug, tasks in sorted(self.benchmark_tasks.items())
            },
            skills=dict(sorted(self.skills.items())),
            raw_files=raw_files,
        )


def load_factory(root: str | Path) -> LoadedFactory:
    """Load an OFS v0.2.0 factory tree from disk with strict layout checks.

    Args:
        root: Path to the directory containing `factory.yaml`.

    Returns:
        The loaded in-memory factory tree.

    Raises:
        OFLLoadError: If any file is unsafe, duplicated, malformed, or misplaced.
    """
    root_path = Path(root)
    raw_files = _read_tree_files(root_path)
    if "factory.yaml" not in raw_files:
        raise OFLLoadError(f"Missing required factory.yaml at {root_path}")
    accumulator = _TreeAccumulator()
    for rel, data in raw_files.items():
        accumulator.add(rel, data)
    return accumulator.build(root_path, raw_files)
