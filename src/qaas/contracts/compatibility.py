"""JSON Schema backward-compatibility checker for QaaS contract bundles."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from pydantic import BaseModel

BREAKING_KINDS = frozenset(
    {
        "schema_removed",
        "removed_field",
        "added_required_field",
        "type_changed",
        "narrowed_enum",
        "narrowed_const",
        "narrowed_pattern",
        "closed_object",
        "narrowed_nullable",
    }
)


class CompatibilityFinding(BaseModel):
    """One additive or breaking schema difference."""

    contract: str
    path: str
    kind: str
    breaking: bool
    detail: str


class CompatibilityReport(BaseModel):
    """Deterministic compatibility report between two schema bundles."""

    old_bundle: str
    new_bundle: str
    old_major: int
    new_major: int
    compatible: bool
    migration_record: str | None
    findings: list[CompatibilityFinding]


def _extract_major(schema_dir: Path) -> int:
    common_path = schema_dir / "common.json"
    if common_path.is_file():
        common = json.loads(common_path.read_text(encoding="utf-8"))
        schema_version = common.get("$defs", {}).get("schemaVersion", {})
        pattern = str(schema_version.get("pattern", ""))
        match = re.search(r"\^(\d+)\\?\.", pattern)
        if match:
            return int(match.group(1))
    match = re.search(r"v(\d+)$", schema_dir.resolve().name)
    if match:
        return int(match.group(1))
    return 1


class _Resolver:
    def __init__(self, schema_dir: Path) -> None:
        self.schema_dir = schema_dir
        self.documents: dict[str, dict[str, Any]] = {}
        for path in sorted(schema_dir.glob("*.json")):
            doc = json.loads(path.read_text(encoding="utf-8"))
            if "$id" in doc:
                self.documents[doc["$id"]] = doc
                self.documents[path.name] = doc

    def resolve(self, node: Any, base_id: str, seen: tuple[str, ...] = ()) -> Any:
        if isinstance(node, dict) and "$ref" in node:
            ref = str(node["$ref"])
            if ref in seen:
                return {"type": "object"}
            target_id, _, fragment = ref.partition("#")
            if target_id.startswith("../../v1/"):
                target_id = target_id.removeprefix("../../")
            doc = (
                self.documents.get(base_id)
                if not target_id
                else self.documents.get(target_id)
                or self.documents.get(Path(target_id).name)
            )
            if doc is None:
                return node
            target: Any = doc
            if fragment:
                for part in fragment.strip("/").split("/"):
                    target = target[part.replace("~1", "/").replace("~0", "~")]
            next_base = str(doc.get("$id") or Path(target_id).name or base_id)
            return self.resolve(target, next_base, (*seen, ref))
        if isinstance(node, dict):
            return {
                k: self.resolve(v, base_id, seen)
                for k, v in node.items()
                if k != "$defs"
            }
        if isinstance(node, list):
            return [self.resolve(item, base_id, seen) for item in node]
        return node


def _json_type_name(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    mapping: dict[type[Any], str] = {
        int: "integer",
        float: "number",
        str: "string",
        list: "array",
        dict: "object",
    }
    return mapping.get(type(value), type(value).__name__)


def _accepted_types(node: dict[str, Any]) -> set[str]:
    types: set[str] = set()
    if "type" in node:
        t = node["type"]
        if isinstance(t, list):
            types.update(str(x) for x in t)
        else:
            types.add(str(t))
    for option in node.get("anyOf", []):
        types.update(_accepted_types(option))
    for option in node.get("allOf", []):
        types.update(_accepted_types(option))
    if "const" in node and not types:
        types.add(_json_type_name(node["const"]))
    if "enum" in node and not types:
        types.update(_json_type_name(v) for v in node["enum"])
    return types


def _effective_enum(node: dict[str, Any]) -> set[Any] | None:
    if "enum" in node:
        return set(node["enum"])
    branch_enums = [
        values
        for branch in node.get("allOf", [])
        if isinstance(branch, dict) and (values := _effective_enum(branch)) is not None
    ]
    if not branch_enums:
        return None
    merged = branch_enums[0]
    for values in branch_enums[1:]:
        merged &= values
    return merged


def _compare_anyof(
    contract: str,
    path: str,
    old: dict[str, Any],
    new: dict[str, Any],
    findings: list[CompatibilityFinding],
) -> bool:
    if "anyOf" not in old or "anyOf" not in new:
        return False
    old_types = _accepted_types(old)
    new_types = _accepted_types(new)
    if not old_types <= new_types:
        findings.append(
            CompatibilityFinding(
                contract=contract,
                path=path,
                kind="type_changed",
                breaking=True,
                detail=(
                    f"accepted types narrowed from {sorted(old_types)} "
                    f"to {sorted(new_types)}"
                ),
            )
        )
    old_non_null = next((o for o in old["anyOf"] if o.get("type") != "null"), None)
    new_non_null = next((n for n in new["anyOf"] if n.get("type") != "null"), None)
    if old_non_null and new_non_null:
        _compare_node(contract, path, old_non_null, new_non_null, findings)
    elif old_non_null and not new_non_null and "null" in old_types:
        findings.append(
            CompatibilityFinding(
                contract=contract,
                path=path,
                kind="narrowed_nullable",
                breaking=True,
                detail="nullable field no longer accepts null",
            )
        )
    return True


def _compare_constraints(
    contract: str,
    path: str,
    old: dict[str, Any],
    new: dict[str, Any],
    findings: list[CompatibilityFinding],
) -> None:
    is_version = path.endswith(("schema_version", "contractVersion"))
    if "const" in old and "const" in new and old["const"] != new["const"]:
        findings.append(
            CompatibilityFinding(
                contract=contract,
                path=path,
                kind="narrowed_const",
                breaking=not is_version,
                detail=f"const changed from {old['const']} to {new['const']}",
            )
        )
    if "pattern" in old and "pattern" in new and old["pattern"] != new["pattern"]:
        same_major = is_version and str(new["pattern"]).startswith("^1\\.")
        findings.append(
            CompatibilityFinding(
                contract=contract,
                path=path,
                kind="narrowed_pattern",
                breaking=not same_major,
                detail=(
                    "pattern changed within supported version major"
                    if same_major
                    else f"pattern changed from {old['pattern']} to {new['pattern']}"
                ),
            )
        )
    old_enum = _effective_enum(old)
    if old_enum is None:
        return
    new_enum = _effective_enum(new)
    if new_enum is not None and not old_enum <= new_enum:
        findings.append(
            CompatibilityFinding(
                contract=contract,
                path=path,
                kind="narrowed_enum",
                breaking=True,
                detail=f"removed enum values: {sorted(old_enum - new_enum)}",
            )
        )
    elif new_enum is None and not is_version:
        findings.append(
            CompatibilityFinding(
                contract=contract,
                path=path,
                kind="narrowed_enum",
                breaking=True,
                detail="enum constraint added to previously unconstrained field",
            )
        )


def _compare_node(
    contract: str,
    path: str,
    old: Any,
    new: Any,
    findings: list[CompatibilityFinding],
) -> None:
    if not isinstance(old, dict) or not isinstance(new, dict):
        return
    if _compare_anyof(contract, path, old, new, findings):
        return

    old_types = _accepted_types(old)
    new_types = _accepted_types(new)
    if old_types and new_types and not old_types <= new_types:
        findings.append(
            CompatibilityFinding(
                contract=contract,
                path=path,
                kind="type_changed",
                breaking=True,
                detail=f"type changed from {sorted(old_types)} to {sorted(new_types)}",
            )
        )
    _compare_constraints(contract, path, old, new, findings)

    old_props = old.get("properties", {})
    new_props = new.get("properties", {})
    for key in sorted(old_props):
        child_path = f"{path}.{key}"
        if key not in new_props:
            findings.append(
                CompatibilityFinding(
                    contract=contract,
                    path=child_path,
                    kind="removed_field",
                    breaking=True,
                    detail="property removed or renamed",
                )
            )
        else:
            _compare_node(
                contract, child_path, old_props[key], new_props[key], findings
            )

    old_required = set(old.get("required", []))
    for key in sorted(set(new.get("required", [])) - old_required):
        findings.append(
            CompatibilityFinding(
                contract=contract,
                path=f"{path}.{key}",
                kind="added_required_field",
                breaking=True,
                detail="new required field breaks existing producers",
            )
        )

    old_open = old.get("additionalProperties", True) is not False
    new_closed = new.get("additionalProperties", True) is False
    if old_open and new_closed:
        findings.append(
            CompatibilityFinding(
                contract=contract,
                path=path,
                kind="closed_object",
                breaking=True,
                detail="object became closed (additionalProperties: false)",
            )
        )

    if "items" in old and "items" in new:
        _compare_node(contract, f"{path}[]", old["items"], new["items"], findings)


def compare_bundles(
    old_dir: Path,
    new_dir: Path,
    *,
    migration_record: str | None = None,
) -> CompatibilityReport:
    """Compare two contract schema directories for backward compatibility.

    Args:
        old_dir: Previously released schema directory (for example ``v1.0.0``).
        new_dir: Candidate schema directory (for example ``contracts/v1``).
        migration_record: Required changelog reference when major version increases.

    Returns:
        A deterministic :class:`CompatibilityReport`.
    """
    old_resolver = _Resolver(old_dir)
    new_resolver = _Resolver(new_dir)
    old_major = _extract_major(old_dir)
    new_major = _extract_major(new_dir)
    findings: list[CompatibilityFinding] = []

    old_files = {
        p.name: p
        for p in sorted(old_dir.glob("*.json"))
        if p.name != "common.json" or "$defs" not in json.loads(p.read_text())
    }
    for name in sorted(old_files):
        new_path = new_dir / name
        if not new_path.is_file():
            findings.append(
                CompatibilityFinding(
                    contract=name,
                    path="$",
                    kind="schema_removed",
                    breaking=True,
                    detail="schema file removed",
                )
            )
            continue
        old_doc = json.loads(old_files[name].read_text(encoding="utf-8"))
        new_doc = json.loads(new_path.read_text(encoding="utf-8"))
        old_base = str(old_doc.get("$id", name))
        new_base = str(new_doc.get("$id", name))
        old_resolved = old_resolver.resolve(old_doc, old_base)
        new_resolved = new_resolver.resolve(new_doc, new_base)
        _compare_node(name, "$", old_resolved, new_resolved, findings)

    breaking = [f for f in findings if f.breaking]
    if not breaking:
        compatible = True
    elif new_major > old_major:
        compatible = bool(migration_record)
        if not migration_record:
            findings.append(
                CompatibilityFinding(
                    contract="bundle",
                    path="$",
                    kind="missing_migration_record",
                    breaking=True,
                    detail="major version increment requires a migration record",
                )
            )
    else:
        compatible = False

    findings.sort(key=lambda f: (f.contract, f.path, f.kind))
    return CompatibilityReport(
        old_bundle=str(old_dir),
        new_bundle=str(new_dir),
        old_major=old_major,
        new_major=new_major,
        compatible=compatible,
        migration_record=migration_record,
        findings=findings,
    )
