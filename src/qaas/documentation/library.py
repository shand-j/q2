"""Catalog-listed, path-confined Markdown documents with sanitized HTML."""

from __future__ import annotations

import html
import posixpath
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import nh3
from markdown_it import MarkdownIt

_DEFAULT_ROOT = Path(__file__).resolve().parents[3] / "docs"
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,79}$")
_MAX_DOCUMENT_BYTES = 1024 * 1024


@dataclass(frozen=True)
class DocumentSpec:
    """Public metadata and repository path for one published document."""

    slug: str
    title: str
    category: str
    summary: str
    path: str

    def as_dict(self) -> dict[str, str]:
        """Return public catalog metadata and instance-local routes."""
        return {
            "slug": self.slug,
            "title": self.title,
            "category": self.category,
            "summary": self.summary,
            "href": f"/v1/docs/{self.slug}?format=html",
            "source_href": f"/v1/docs/{self.slug}/source",
        }


@dataclass(frozen=True)
class PublishedDocument:
    """Rendered document returned by the read-only library."""

    spec: DocumentSpec
    markdown: str
    html: str


DOCUMENT_CATALOG = (
    DocumentSpec(
        "consultant-start-here",
        "Consultant start here",
        "Consultant",
        "Documentation map, operating principles and first engagement checklist.",
        "consultant/index.md",
    ),
    DocumentSpec(
        "consultant-launch",
        "Launch an engagement",
        "Consultant",
        "Frame, render, preflight and launch one explicit client instance.",
        "consultant/launch.md",
    ),
    DocumentSpec(
        "consultant-launch-wizard-reference",
        "Launch wizard field reference",
        "Consultant",
        "Every wizard prompt, default, requirement, integration and live credential.",
        "consultant/launch-wizard-reference.md",
    ),
    DocumentSpec(
        "consultant-configuration",
        "Configure identities and integrations",
        "Consultant",
        "Secrets, webhooks, read-only connectors and QE profiles.",
        "consultant/configuration.md",
    ),
    DocumentSpec(
        "consultant-smoke-activation",
        "Smoke tests and progressive activation",
        "Consultant",
        "Evidence gates, capability activation and selective rollback.",
        "consultant/smoke-activation.md",
    ),
    DocumentSpec(
        "consultant-operations",
        "Operate runs and evidence",
        "Consultant",
        "Runs, evidence gaps, dead letters, checkpoints, alerts and budgets.",
        "consultant/operations.md",
    ),
    DocumentSpec(
        "consultant-review",
        "Review and accept proposals",
        "Consultant",
        "Independent review, raw evidence, quality gates and publication.",
        "consultant/review.md",
    ),
    DocumentSpec(
        "consultant-playbooks",
        "Use and export QE playbooks",
        "Consultant",
        "Discovery, planning, sprint, exploration, regression, triage and coaching.",
        "consultant/playbooks.md",
    ),
    DocumentSpec(
        "consultant-handover-teardown",
        "Hand over or close an engagement",
        "Consultant",
        "Export, restore, client handover, retention and verified teardown.",
        "consultant/handover-teardown.md",
    ),
    DocumentSpec(
        "consultant-security",
        "Security and data handling",
        "Consultant",
        "Instance isolation, credentials, untrusted content and approvals.",
        "consultant/security.md",
    ),
    DocumentSpec(
        "consultant-troubleshooting",
        "Troubleshooting and recovery",
        "Consultant",
        "Common failures, fail-closed states and safe recovery paths.",
        "consultant/troubleshooting.md",
    ),
    DocumentSpec(
        "consultant-api",
        "Consultant API and documentation access",
        "Reference",
        "Authentication, documentation endpoints and service integration.",
        "consultant/api.md",
    ),
    DocumentSpec(
        "technical-architecture",
        "Technical architecture",
        "Reference",
        "Components, trust boundaries and deeper engineering references.",
        "architecture/README.md",
    ),
)

_ALLOWED_TAGS = {
    "a",
    "blockquote",
    "br",
    "code",
    "del",
    "em",
    "h1",
    "h2",
    "h3",
    "h4",
    "hr",
    "li",
    "ol",
    "p",
    "pre",
    "strong",
    "table",
    "tbody",
    "td",
    "th",
    "thead",
    "tr",
    "ul",
}
_ALLOWED_ATTRIBUTES = {
    "a": {"href", "title"},
    "code": {"class"},
    "td": {"align"},
    "th": {"align"},
}
_PAGE_STYLE = """
body{
  font:16px/1.55 system-ui,sans-serif;max-width:1100px;margin:0 auto;
  padding:2rem;color:#172033;background:#f7f9fc
}
nav{margin-bottom:2rem}
a{color:#174ea6}
main{background:white;padding:2rem;border-radius:12px}
pre{
  overflow:auto;background:#101827;color:#e5edf8;padding:1rem;border-radius:8px
}
code{font-family:ui-monospace,monospace}
table{border-collapse:collapse;width:100%}
th,td{border:1px solid #ccd5e1;padding:.5rem;text-align:left}
.cards{display:grid;gap:1rem}
.card{border:1px solid #dce3ed;border-radius:8px;padding:1rem}
.meta{color:#526079;font-size:.9rem}
@media(max-width:700px){body{padding:1rem}main{padding:1rem}}
""".strip()


class DocumentationLibrary:
    """Load only catalog-listed UTF-8 documents from one confined directory."""

    def __init__(self, root: str | Path | None = None) -> None:
        self._root = Path(root) if root is not None else _DEFAULT_ROOT
        if not self._root.is_dir():
            raise ValueError("documentation root is not a directory")
        self._root = self._root.resolve()
        self._parser = MarkdownIt("commonmark", {"html": False}).enable("table")
        self._documents: dict[str, PublishedDocument] = {}
        slugs: set[str] = set()
        for spec in DOCUMENT_CATALOG:
            if not _SLUG_RE.fullmatch(spec.slug) or spec.slug in slugs:
                raise ValueError("documentation catalog contains an invalid slug")
            slugs.add(spec.slug)
            self._documents[spec.slug] = self._load(spec)

    @property
    def catalog(self) -> tuple[DocumentSpec, ...]:
        """Return the immutable public document catalog."""
        return DOCUMENT_CATALOG

    def get(self, slug: str) -> PublishedDocument | None:
        """Return a published document by exact slug."""
        return self._documents.get(slug)

    def _load(self, spec: DocumentSpec) -> PublishedDocument:
        raw_path = self._root / spec.path
        if raw_path.is_symlink():
            raise ValueError(f"documentation source may not be a symlink: {spec.slug}")
        path = raw_path.resolve()
        try:
            path.relative_to(self._root)
        except ValueError as exc:
            raise ValueError(
                f"documentation source escapes its root: {spec.slug}"
            ) from exc
        if not path.is_file() or path.stat().st_size > _MAX_DOCUMENT_BYTES:
            raise ValueError(
                f"documentation source is missing or too large: {spec.slug}"
            )
        source = path.read_text(encoding="utf-8")
        rendered = self._parser.render(source)
        safe_html = nh3.clean(
            rendered,
            tags=_ALLOWED_TAGS,
            attributes=_ALLOWED_ATTRIBUTES,
            url_schemes={"http", "https", "mailto"},
        )
        safe_html = _rewrite_links(safe_html, spec)
        return PublishedDocument(spec=spec, markdown=source, html=safe_html)

    def render_index(self) -> str:
        """Render the complete documentation catalog as a safe HTML page."""
        cards = []
        for spec in DOCUMENT_CATALOG:
            cards.append(
                '<section class="card">'
                f'<p class="meta">{html.escape(spec.category)}</p>'
                f'<h2><a href="/v1/docs/{spec.slug}?format=html">'
                f"{html.escape(spec.title)}</a></h2>"
                f"<p>{html.escape(spec.summary)}</p></section>"
            )
        return _page(
            "QaaS consultant documentation",
            "<h1>QaaS consultant documentation</h1>"
            "<p>Instance-local operating guides, references and recovery "
            "procedures.</p>"
            f'<div class="cards">{"".join(cards)}</div>',
            show_home=False,
        )

    def render_document(self, document: PublishedDocument) -> str:
        """Render one sanitized document with catalog navigation."""
        spec = document.spec
        content = (
            f'<p class="meta">{html.escape(spec.category)} · '
            f'<a href="/v1/docs/{spec.slug}/source">Markdown source</a></p>'
            f"{document.html}"
        )
        return _page(spec.title, content)


def _rewrite_links(rendered: str, current: DocumentSpec) -> str:
    by_path = {spec.path: spec for spec in DOCUMENT_CATALOG}

    def replace(match: re.Match[str]) -> str:
        raw = html.unescape(match.group(1))
        if not raw or raw.startswith(("#", "/")):
            return match.group(0)
        parsed = urlsplit(raw)
        if parsed.scheme or parsed.netloc:
            return match.group(0)
        target_path = posixpath.normpath(
            posixpath.join(posixpath.dirname(current.path), parsed.path)
        )
        if target_path.startswith("../"):
            return match.group(0)
        target = by_path.get(target_path)
        if target is not None:
            href = f"/v1/docs/{target.slug}?format=html"
        else:
            href = f"https://github.com/shand-j/q2/blob/main/docs/{target_path}"
        if parsed.fragment:
            href = f"{href}#{parsed.fragment}"
        return f'href="{html.escape(href, quote=True)}"'

    return re.sub(r'href="([^"]*)"', replace, rendered)


def _page(title: str, body: str, *, show_home: bool = True) -> str:
    home = (
        '<nav><a href="/v1/docs?format=html">← Documentation home</a></nav>'
        if show_home
        else ""
    )
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>{html.escape(title)}</title><style>{_PAGE_STYLE}</style></head>"
        f"<body>{home}<main>{body}</main></body></html>"
    )
