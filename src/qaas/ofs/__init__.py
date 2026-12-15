"""Open Factory Spec v0.2.0 loading, validation, and deterministic QaaS mapping."""

from qaas.ofs.loader import (
    load_factory,
    loads_yaml_mapping,
    normalize_newlines,
    parse_frontmatter,
    resolve_factory_path,
)
from qaas.ofs.mapper import (
    build_factory_config,
    canonical_json,
    render_factory,
    render_factory_tree,
)
from qaas.ofs.models import (
    FrontmatterDocument,
    LoadedFactory,
    OFLLoadError,
    OFSError,
    OFSMappingError,
    OFSValidationError,
    RenderedFactory,
    SecretFinding,
    ValidationIssue,
)
from qaas.ofs.validator import (
    collect_issues,
    default_templates_dir,
    scan_for_secrets,
    validate_factory,
    verify_provenance,
)

__all__ = [
    "FrontmatterDocument",
    "LoadedFactory",
    "OFLLoadError",
    "OFSError",
    "OFSMappingError",
    "OFSValidationError",
    "RenderedFactory",
    "SecretFinding",
    "ValidationIssue",
    "build_factory_config",
    "canonical_json",
    "collect_issues",
    "default_templates_dir",
    "load_factory",
    "loads_yaml_mapping",
    "normalize_newlines",
    "parse_frontmatter",
    "render_factory",
    "render_factory_tree",
    "resolve_factory_path",
    "scan_for_secrets",
    "validate_factory",
    "verify_provenance",
]
