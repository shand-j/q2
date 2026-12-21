"""Authenticated instance-local documentation library."""

from qaas.documentation.library import DOCUMENT_CATALOG, DocumentationLibrary
from qaas.documentation.router import build_documentation_router

__all__ = [
    "DOCUMENT_CATALOG",
    "DocumentationLibrary",
    "build_documentation_router",
]
