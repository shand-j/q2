# Consultant API and documentation access

The control API exposes a read-only documentation library at `/v1/docs`. This
page describes authentication, the three supported endpoints, and the roles that
can read them.

## Base URL

The documentation library is mounted on the Q2 control API:

```text
https://control-api.railway.internal:8080/v1/docs
```

Replace the host and port with your engagement-specific control API endpoint.

## Authentication

All endpoints require an instance-scoped bearer token in the `Authorization`
header:

```text
Authorization: Bearer <token>
```

The token must be scoped to the engagement `instance_id` served by this control
API. The library uses the same `Authenticator` as the orchestration and evidence
APIs. Missing, malformed, expired, or cross-instance tokens return HTTP 401 or
403.

## Roles

The documentation endpoints are read-only. Intended readers include any
authenticated caller with one of these standard instance-scoped roles:

- `viewer`
- `human_reviewer`
- `consultant_launcher`
- `ops_responder`
- `security_responder`
- `release_manager`
- `incident_commander`

The endpoints do not grant write access, orchestration control, or evidence
authoring privileges.

## Endpoints

### `GET /v1/docs` — Catalog

Returns the catalog of published documents. Content negotiation selects HTML or
JSON.

**Request:**

```bash
curl -s -H "Authorization: Bearer $QAAS_CONTROL_API_TOKEN" \
  -H "Accept: application/json" \
  "https://control-api.railway.internal:8080/v1/docs"
```

**JSON response shape:**

```json
{
  "instance_id": "synthetic-eng-alpha",
  "documents": [
    {
      "slug": "consultant-start-here",
      "title": "Consultant start here",
      "category": "Consultant",
      "summary": "Documentation map, operating principles and first engagement checklist.",
      "href": "/v1/docs/consultant-start-here?format=html",
      "source_href": "/v1/docs/consultant-start-here/source"
    }
  ]
}
```

### `GET /v1/docs/{slug}` — Document

Returns one document as HTML or JSON containing the rendered HTML and original
Markdown. Guide links include `?format=html` so they continue to return HTML even
when an API client's default `Accept` header is `application/json`. The optional
`format=html|json` query parameter overrides `Accept` on catalog and document
requests.

**Request:**

```bash
curl -s -H "Authorization: Bearer $QAAS_CONTROL_API_TOKEN" \
  -H "Accept: text/html" \
  "https://control-api.railway.internal:8080/v1/docs/consultant-start-here?format=html"
```

**JSON response shape (with `Accept: application/json`):**

```json
{
  "slug": "consultant-start-here",
  "title": "Consultant start here",
  "category": "Consultant",
  "summary": "Documentation map, operating principles and first engagement checklist.",
  "href": "/v1/docs/consultant-start-here",
  "source_href": "/v1/docs/consultant-start-here/source",
  "instance_id": "synthetic-eng-alpha",
  "markdown": "# Consultant start here\n...",
  "html": "<h1>Consultant start here</h1>..."
}
```

Rendered HTML is sanitized with an allowlist of safe tags and attributes. Unknown
slugs return HTTP 404.

### `GET /v1/docs/{slug}/source` — Source

Returns the exact catalog-listed Markdown source with `Content-Type: text/markdown`.

**Request:**

```bash
curl -s -H "Authorization: Bearer $QAAS_CONTROL_API_TOKEN" \
  "https://control-api.railway.internal:8080/v1/docs/consultant-start-here/source"
```

## Security headers

Responses include:

- `Cache-Control: no-store`
- `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; ...`
- `X-Content-Type-Options: nosniff`

## Catalog management

The catalog is defined in `src/qaas/documentation/library.py` and loaded from
files under `docs/` at control API startup. Only catalog-listed documents are
served; path traversal, symlinks, and oversized files are rejected. To add or
update a document, edit the Markdown source and the catalog entry, then
redeploy the control API.

## API checklist

- [ ] Token is scoped to the control API's `instance_id`.
- [ ] Requests include `Authorization: Bearer <token>`.
- [ ] Expected readers have one of the standard read-only roles.
- [ ] Clients handle `401`/`403`/`404` gracefully.
- [ ] HTML clients respect the `Content-Security-Policy`.
