"""Deterministic, convention-aware parsers and scaffolds for Python/Java tests."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from qaas.proposals.models import Language


class ScaffoldError(ValueError):
    """Raised when a scaffold cannot be produced for the given conventions."""


@dataclass
class TestLocation:
    """Where a generated test should live."""

    language: Language
    source_path: Path
    test_path: Path
    module_name: str
    test_class: str | None


@dataclass
class Scaffold:
    """Deterministic scaffold produced before or immediately after model output."""

    location: TestLocation
    imports: list[str]
    fixtures: list[str]
    header: str
    body_placeholder: str


class ConventionParser:
    """Detect repository conventions from existing files."""

    def __init__(self, repo_root: Path) -> None:
        self.repo_root = repo_root

    def detect_language(self, path: Path) -> Language:
        """Detect dominant language from a file or its neighbours."""
        if path.suffix == ".java":
            return Language.JAVA
        if path.suffix == ".py":
            return Language.PYTHON
        # Infer from sibling files in the same directory.
        directory = path.parent if path.is_file() else path
        counts: dict[str, int] = {}
        for child in directory.iterdir():
            if child.is_file():
                counts[child.suffix] = counts.get(child.suffix, 0) + 1
        if counts.get(".java", 0) >= counts.get(".py", 0):
            return Language.JAVA
        return Language.PYTHON

    def detect_test_root(self, language: Language) -> Path:
        """Return the conventional test root for the language."""
        candidates: dict[Language, list[str]] = {
            Language.PYTHON: ["tests", "test"],
            Language.JAVA: ["src/test/java"],
        }
        for candidate in candidates.get(language, []):
            root = self.repo_root / candidate
            if root.is_dir():
                return root
        return self.repo_root / candidates[language][0]

    def compute_test_path(self, source_path: Path, language: Language) -> Path:
        """Map a source file to its conventional test file path."""
        test_root = self.detect_test_root(language)
        if language == Language.PYTHON:
            relative = source_path.relative_to(self.repo_root)
            if relative.parts[0] in {"src", "app"}:
                relative = Path(*relative.parts[1:])
            test_name = f"test_{relative.stem}.py"
            return test_root / relative.parent / test_name
        if language == Language.JAVA:
            relative = source_path.relative_to(self.repo_root / "src" / "main" / "java")
            test_name = f"{relative.stem}Test.java"
            return test_root / relative.parent / test_name
        # Defensive fallback for future Language values.
        msg = f"unsupported language: {language}"  # type: ignore[unreachable]
        raise ScaffoldError(msg)

    def parse_existing_imports(
        self, source_path: Path, language: Language
    ) -> list[str]:
        """Extract a safe subset of imports from an existing source file."""
        if not source_path.exists():
            return []
        text = source_path.read_text(encoding="utf-8")
        if language == Language.PYTHON:
            try:
                tree = ast.parse(text)
            except SyntaxError:
                return []
            imports: list[str] = []
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        imports.append(f"import {alias.name}")
                elif isinstance(node, ast.ImportFrom):
                    module = node.module or ""
                    names = ", ".join(a.name for a in node.names)
                    imports.append(f"from {module} import {names}")
            return imports
        if language == Language.JAVA:
            return re.findall(r"^import .*?;", text, flags=re.MULTILINE)
        return []  # type: ignore[unreachable]


class ScaffoldGenerator:
    """Generate deterministic test scaffolds for supported languages."""

    def __init__(self, parser: ConventionParser) -> None:
        self.parser = parser

    def scaffold_for(
        self,
        source_path: Path,
        language: Language | None = None,
        function_name: str | None = None,
    ) -> Scaffold:
        """Produce a deterministic test scaffold for a source file."""
        language = language or self.parser.detect_language(source_path)
        test_path = self.parser.compute_test_path(source_path, language)
        location = TestLocation(
            language=language,
            source_path=source_path,
            test_path=test_path,
            module_name=test_path.stem,
            test_class=f"{source_path.stem}Test" if language == Language.JAVA else None,
        )
        imports = self._default_imports(language)
        fixtures = self._default_fixtures(language)
        header = self._header(location, function_name)
        body = self._body_placeholder(location, function_name)
        return Scaffold(
            location=location,
            imports=imports,
            fixtures=fixtures,
            header=header,
            body_placeholder=body,
        )

    def apply_patch(self, scaffold: Scaffold, generated_body: str) -> str:
        """Merge generated body into the deterministic scaffold."""
        lines: list[str] = []
        lines.extend(scaffold.imports)
        if scaffold.imports:
            lines.append("")
        lines.extend(scaffold.fixtures)
        if scaffold.fixtures:
            lines.append("")
        lines.append(scaffold.header)
        lines.append("")
        lines.append(generated_body)
        return "\n".join(lines) + "\n"

    @staticmethod
    def _default_imports(language: Language) -> list[str]:
        if language == Language.PYTHON:
            return ["import pytest"]
        if language == Language.JAVA:
            return [
                "import org.junit.jupiter.api.Test;",
                "import static org.junit.jupiter.api.Assertions.*;",
            ]
        msg = f"unsupported language: {language}"  # type: ignore[unreachable]
        raise ScaffoldError(msg)

    @staticmethod
    def _default_fixtures(language: Language) -> list[str]:
        if language == Language.PYTHON:
            return []
        if language == Language.JAVA:
            return []
        msg = f"unsupported language: {language}"  # type: ignore[unreachable]
        raise ScaffoldError(msg)

    @staticmethod
    def _header(location: TestLocation, function_name: str | None) -> str:
        if location.language == Language.PYTHON:
            return f"# Tests for {location.source_path}"
        if location.language == Language.JAVA:
            class_name = location.test_class or f"{location.source_path.stem}Test"
            return f"public class {class_name} {{"
        msg = f"unsupported language: {location.language}"  # type: ignore[unreachable]
        raise ScaffoldError(msg)

    @staticmethod
    def _body_placeholder(location: TestLocation, function_name: str | None) -> str:
        name = function_name or "example_behavior"
        if location.language == Language.PYTHON:
            return f"def test_{name}():\n    pass\n"
        if location.language == Language.JAVA:
            java_name = ScaffoldGenerator._to_camel_case(name)
            body = f"    @Test\n    void {java_name}ShouldSucceed() {{\n"
            body += "        // TODO\n    }\n"
            return body
        msg = f"unsupported language: {location.language}"  # type: ignore[unreachable]
        raise ScaffoldError(msg)

    @staticmethod
    def _to_camel_case(value: str) -> str:
        parts = value.split("_")
        return parts[0] + "".join(part.capitalize() for part in parts[1:])


class PatchValidator:
    """Validate that a patch is structurally sound and does not weaken assertions."""

    _ASSERT_WEAKENING_PATTERNS: tuple[re.Pattern[str], ...] = (
        re.compile(r"assert\s+True\s*==\s*True"),
        re.compile(r"assert\s+True\b"),
        re.compile(r"#\s*assert"),
        re.compile(r"assert\s+\w+\s*==\s*\w+\s*#\s*weak"),
    )

    def __init__(self, language: Language) -> None:
        self.language = language

    def validate(self, patch: str) -> dict[str, Any]:
        """Return validation result with structural and safety checks."""
        result: dict[str, Any] = {
            "valid": True,
            "errors": [],
            "warnings": [],
            "diff_lines": patch.count("\n"),
        }
        if self.language == Language.PYTHON:
            try:
                ast.parse(patch)
            except SyntaxError as exc:
                result["valid"] = False
                result["errors"].append(f"python syntax error: {exc}")
        if self._has_weakened_assertions(patch):
            result["valid"] = False
            result["errors"].append("patch contains weakened assertions")
        return result

    def _has_weakened_assertions(self, patch: str) -> bool:
        return any(pattern.search(patch) for pattern in self._ASSERT_WEAKENING_PATTERNS)
