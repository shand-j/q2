"""Tests for safe OFS v0.2.0 YAML/frontmatter loading and path safety."""

import os
from pathlib import Path

import pytest

from conftest import copy_tree
from qaas.ofs import (
    OFLLoadError,
    load_factory,
    loads_yaml_mapping,
    normalize_newlines,
    parse_frontmatter,
    resolve_factory_path,
)

EXPECTED_SKILL_COUNT = 2
EXPECTED_JSON_DOCUMENT_COUNT = 12


class TestYamlLoader:
    def test_rejects_duplicate_root_key(self, fixtures_dir: Path) -> None:
        with pytest.raises(OFLLoadError, match="duplicate key"):
            load_factory(fixtures_dir / "duplicate-yaml-keys")

    def test_rejects_duplicate_nested_key(self) -> None:
        text = "outer:\n  inner: 1\n  inner: 2\n"
        with pytest.raises(OFLLoadError, match="duplicate key 'inner'"):
            loads_yaml_mapping(text, source="test.yaml")

    def test_rejects_yaml_merge_key(self) -> None:
        text = "base: &b\n  a: 1\nchild:\n  <<: *b\n"
        with pytest.raises(OFLLoadError, match="merge keys"):
            loads_yaml_mapping(text, source="test.yaml")

    def test_rejects_non_string_key(self) -> None:
        with pytest.raises(OFLLoadError, match="keys must be strings"):
            loads_yaml_mapping("1: value\n", source="test.yaml")

    def test_rejects_multiple_documents(self) -> None:
        with pytest.raises(OFLLoadError, match="exactly one YAML document"):
            loads_yaml_mapping("a: 1\n---\nb: 2\n", source="test.yaml")

    def test_rejects_python_object_tag(self) -> None:
        with pytest.raises(OFLLoadError, match="invalid YAML"):
            loads_yaml_mapping(
                "payload: !!python/object/apply:os.system ['true']\n",
                source="test.yaml",
            )

    def test_rejects_non_mapping_document(self) -> None:
        with pytest.raises(OFLLoadError, match="expected a YAML mapping"):
            loads_yaml_mapping("- item\n", source="test.yaml")

    def test_normalizes_crlf_and_cr(self) -> None:
        assert normalize_newlines("a\r\nb\rc\n") == "a\nb\nc\n"
        doc = loads_yaml_mapping("a: 1\r\nb: 2\r\n", source="test.yaml")
        assert doc == {"a": 1, "b": 2}


class TestFrontmatter:
    def test_parses_frontmatter_and_body(self) -> None:
        fm, body = parse_frontmatter(
            "---\nname: sample\n---\n# Heading\n\nBody text.\n", source="worker.md"
        )
        assert fm == {"name": "sample"}
        assert body == "# Heading\n\nBody text.\n"

    def test_empty_frontmatter_is_empty_mapping(self) -> None:
        fm, body = parse_frontmatter("---\n---\nBody\n", source="worker.md")
        assert fm == {}
        assert body == "Body\n"

    def test_crlf_frontmatter_normalized(self) -> None:
        fm, body = parse_frontmatter(
            "---\r\nname: sample\r\n---\r\nBody\r\n", source="worker.md"
        )
        assert fm == {"name": "sample"}
        assert body == "Body\n"

    def test_missing_opening_fence(self) -> None:
        with pytest.raises(OFLLoadError, match="opening '---'"):
            parse_frontmatter("name: sample\n---\nBody\n", source="worker.md")

    def test_missing_closing_fence(self) -> None:
        with pytest.raises(OFLLoadError, match="missing closing '---'"):
            parse_frontmatter("---\nname: sample\nBody\n", source="worker.md")

    def test_duplicate_key_in_frontmatter(self) -> None:
        with pytest.raises(OFLLoadError, match="duplicate key 'name'"):
            parse_frontmatter("---\nname: a\nname: b\n---\nBody\n", source="worker.md")


class TestPathSafety:
    def test_rejects_on_disk_symlink(self, fixtures_dir: Path) -> None:
        with pytest.raises(OFLLoadError, match="Symlinks are not permitted"):
            load_factory(fixtures_dir / "symlink-traversal")

    def test_rejects_symlinked_worker_directory(
        self, minimal_tree: Path, tmp_path: Path
    ) -> None:
        target = minimal_tree / "workers/foreman"
        link = minimal_tree / "workers/linked-foreman"
        link.symlink_to(target, target_is_directory=True)
        with pytest.raises(OFLLoadError, match="Symlinks are not permitted"):
            load_factory(minimal_tree)

    def test_rejects_symlinked_root(self, minimal_tree: Path, tmp_path: Path) -> None:
        link = tmp_path / "root-link"
        link.symlink_to(minimal_tree, target_is_directory=True)
        with pytest.raises(OFLLoadError, match="root must not be a symlink"):
            load_factory(link)

    @pytest.mark.parametrize(
        "bad_path",
        [
            "../factory.yaml",
            "stages/../../factory.yaml",
            "/etc/hostname",
            "stages\\run.md",
            "C:/Windows/win.ini",
            "",
            "stages/missing.md",
        ],
    )
    def test_resolve_factory_path_rejects_traversal(
        self, minimal_tree: Path, bad_path: str
    ) -> None:
        with pytest.raises(OFLLoadError):
            resolve_factory_path(minimal_tree, bad_path)

    def test_resolve_factory_path_accepts_valid_file(self, minimal_tree: Path) -> None:
        resolved = resolve_factory_path(minimal_tree, "factory.yaml")
        assert resolved.name == "factory.yaml"
        assert resolved.is_file()

    def test_rejects_non_regular_file(self, minimal_tree: Path) -> None:
        os.mkfifo(minimal_tree / "workers/foreman/pipe")
        with pytest.raises(OFLLoadError, match="Non-regular file"):
            load_factory(minimal_tree)

    def test_rejects_invalid_utf8(self, minimal_tree: Path) -> None:
        (minimal_tree / "stages").mkdir(exist_ok=True)
        (minimal_tree / "stages/bad.md").write_bytes(b"\xff\xfe invalid")
        with pytest.raises(OFLLoadError, match="valid UTF-8"):
            load_factory(minimal_tree)

    @pytest.mark.parametrize(
        "rel_path",
        [
            "factory.yml",
            "workers/bad name/worker.md",
            "workers/foreman/prompt.md",
            "runners/nested/extra.yaml",
            "benchmarks/suite/tasks/bad.txt",
            "stages/notes.txt",
        ],
    )
    def test_rejects_unrecognized_layout(
        self, minimal_tree: Path, rel_path: str
    ) -> None:
        target = minimal_tree / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("x: 1\n", encoding="utf-8")
        with pytest.raises(OFLLoadError, match="OFS"):
            load_factory(minimal_tree)

    def test_missing_factory_yaml(self, tmp_path: Path) -> None:
        empty = tmp_path / "empty"
        empty.mkdir()
        with pytest.raises(OFLLoadError, match=r"Missing required factory\.yaml"):
            load_factory(empty)


class TestTemplateLoading:
    @pytest.mark.parametrize("profile", ["consultancy-hosted", "client-hosted"])
    def test_loads_shipped_templates(self, templates_dir: Path, profile: str) -> None:
        tree = load_factory(templates_dir / profile)
        assert tree.factory["schemaVersion"] == "0.2.0"
        assert set(tree.workers) == {"foreman", "qe-runner", "evidence-reviewer"}
        assert set(tree.runners) == {"railway-sandbox"}
        assert set(tree.webhooks) == {"synthetic-source"}
        assert set(tree.scorers) == {"evidence-quality"}
        assert set(tree.benchmark_suites) == {"qe-smoke"}
        assert set(tree.benchmark_tasks["qe-smoke"]) == {"unit-smoke"}
        assert len(tree.skills) == EXPECTED_SKILL_COUNT
        assert len(tree.json_documents()) == EXPECTED_JSON_DOCUMENT_COUNT

    def test_worker_skill_precedence_loaded(self, minimal_tree: Path) -> None:
        tree = load_factory(minimal_tree)
        assert "skills/shared-skill/SKILL.md" in tree.skills
        assert "workers/qe-runner/skills/shared-skill/SKILL.md" in tree.skills

    def test_copy_tree_preserves_files(
        self, minimal_tree: Path, tmp_path: Path
    ) -> None:
        clone = copy_tree(minimal_tree, tmp_path / "clone")
        assert (clone / "factory.yaml").read_bytes() == (
            minimal_tree / "factory.yaml"
        ).read_bytes()
