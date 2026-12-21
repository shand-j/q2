"""Authenticated HTML, JSON and Markdown documentation endpoints."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse

from qaas.documentation.library import DocumentationLibrary, PublishedDocument

DocumentationAuthenticate = Callable[[Request], Awaitable[Any]]
_SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; "
        "frame-ancestors 'none'; form-action 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
}


def build_documentation_router(
    library: DocumentationLibrary,
    *,
    instance_id: str,
    authenticate: DocumentationAuthenticate,
) -> APIRouter:
    """Build a read-only router using the control plane's bearer authenticator."""
    router = APIRouter(prefix="/v1/docs", tags=["documentation"])

    def _wants_html(request: Request) -> bool:
        return "text/html" in request.headers.get("accept", "").lower()

    def _html(content: str) -> HTMLResponse:
        return HTMLResponse(content, headers=_SECURITY_HEADERS)

    def _json(content: dict[str, Any]) -> JSONResponse:
        return JSONResponse(content, headers=_SECURITY_HEADERS)

    def _document(slug: str) -> PublishedDocument:
        document = library.get(slug)
        if document is None:
            raise HTTPException(status_code=404, detail="document not found")
        return document

    @router.get("", response_model=None)
    async def documentation_index(
        request: Request,
        response_format: Literal["html", "json"] | None = Query(
            default=None, alias="format"
        ),
        _: Any = Depends(authenticate),  # noqa: B008
    ) -> Response:
        """Return the document catalog as HTML or JSON."""
        if response_format == "html" or (
            response_format is None and _wants_html(request)
        ):
            return _html(library.render_index())
        return _json(
            {
                "instance_id": instance_id,
                "documents": [spec.as_dict() for spec in library.catalog],
            }
        )

    @router.get("/{slug}", response_model=None)
    async def read_document(
        slug: str,
        request: Request,
        response_format: Literal["html", "json"] | None = Query(
            default=None, alias="format"
        ),
        _: Any = Depends(authenticate),  # noqa: B008
    ) -> Response:
        """Return one document as HTML or JSON containing Markdown and HTML."""
        document = _document(slug)
        if response_format == "json" or (
            response_format is None
            and not _wants_html(request)
            and "application/json" in request.headers.get("accept", "").lower()
        ):
            return _json(
                {
                    **document.spec.as_dict(),
                    "instance_id": instance_id,
                    "markdown": document.markdown,
                    "html": document.html,
                }
            )
        return _html(library.render_document(document))

    @router.get("/{slug}/source", response_model=None)
    async def read_document_source(
        slug: str,
        _: Any = Depends(authenticate),  # noqa: B008
    ) -> Response:
        """Return the exact catalog-listed Markdown source."""
        document = _document(slug)
        return Response(
            document.markdown,
            media_type="text/markdown; charset=utf-8",
            headers=_SECURITY_HEADERS,
        )

    return router
