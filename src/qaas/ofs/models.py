"""Data models and exceptions for Open Factory Spec v0.2.0 operations."""

from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeAlias

JsonDict: TypeAlias = dict[str, Any]


class OFSError(Exception):
    """Base exception for QaaS Open Factory Spec operations."""


class OFLLoadError(OFSError):
    """Raised when an OFS factory tree cannot be safely loaded."""


@dataclass(frozen=True, slots=True)
class ValidationIssue:
    """A single schema, secret-scan, or cross-file validation finding."""

    path: str
    code: str
    message: str


class OFSValidationError(OFSError):
    """Raised when an OFS factory tree fails validation."""

    def __init__(
        self, issues: list[ValidationIssue] | tuple[ValidationIssue, ...]
    ) -> None:
        """Initialize the error with all collected validation issues."""
        self.issues: tuple[ValidationIssue, ...] = tuple(issues)
        lines = [f"OFS validation failed with {len(self.issues)} issue(s):"]
        lines.extend(
            f"  [{issue.code}] {issue.path}: {issue.message}" for issue in self.issues
        )
        super().__init__("\n".join(lines))

    def codes(self) -> frozenset[str]:
        """Return the set of stable issue codes in this error."""
        return frozenset(issue.code for issue in self.issues)


class OFSMappingError(OFSError):
    """Raised when internal mapping invariants would be violated."""


@dataclass(frozen=True, slots=True)
class SecretFinding:
    """A redacted plaintext-credential finding that never stores the secret."""

    path: str
    line: int
    kind: str
    detail: str


@dataclass(frozen=True, slots=True)
class FrontmatterDocument:
    """A Markdown document with YAML frontmatter and a raw Markdown body."""

    path: str
    frontmatter: JsonDict
    body: str


@dataclass(frozen=True, slots=True)
class LoadedFactory:
    """An in-memory representation of an OFS v0.2.0 factory tree."""

    root: Path
    factory: JsonDict
    workers: dict[str, FrontmatterDocument]
    automations: dict[str, FrontmatterDocument]
    runners: dict[str, JsonDict]
    webhooks: dict[str, JsonDict]
    scorers: dict[str, FrontmatterDocument]
    benchmark_suites: dict[str, JsonDict]
    benchmark_tasks: dict[str, dict[str, JsonDict]]
    skills: dict[str, FrontmatterDocument]
    raw_files: dict[str, bytes]

    def json_documents(self) -> list[tuple[str, JsonDict]]:
        """Return all parsed mapping documents keyed by factory-relative path."""
        docs: list[tuple[str, JsonDict]] = [("factory.yaml", self.factory)]
        docs.extend((doc.path, doc.frontmatter) for doc in self.workers.values())
        docs.extend((doc.path, doc.frontmatter) for doc in self.automations.values())
        docs.extend((f"runners/{name}.yaml", doc) for name, doc in self.runners.items())
        docs.extend(
            (f"webhooks/{name}.yaml", doc) for name, doc in self.webhooks.items()
        )
        docs.extend((doc.path, doc.frontmatter) for doc in self.scorers.values())
        docs.extend(
            (f"benchmarks/{slug}/suite.yaml", doc)
            for slug, doc in self.benchmark_suites.items()
        )
        for suite_slug, tasks in self.benchmark_tasks.items():
            docs.extend(
                (f"benchmarks/{suite_slug}/tasks/{task_slug}.yaml", doc)
                for task_slug, doc in tasks.items()
            )
        docs.extend((doc.path, doc.frontmatter) for doc in self.skills.values())
        return sorted(docs, key=lambda item: item[0])


@dataclass(frozen=True, slots=True)
class RenderedFactory:
    """A deterministic internal factory configuration and its canonical digest."""

    config: JsonDict
    canonical_json: str
    sha256: str
