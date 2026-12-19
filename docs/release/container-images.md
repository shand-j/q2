# Container Images, Supply Chain, and Rendered Runtime Env Contract (M1)

**Status:** Dockerfiles provided and verified offline; **images NOT built, published, or cryptographically signature-verified.** M1 image gate is **NOT** met.  
**Verified date:** 2026-12-19  
**Related docs:** [`docs/architecture/deployment.md`](../architecture/deployment.md), [ADR-007](../ADR/007-railway-instance-deployment.md)

## 1. Required service images and Dockerfile coverage

`.railway/railway.ts` renders six services. Three platform images are application-owned; three are upstream pinned images:

| Service | `railway.ts` source (default `DEFAULT_PLATFORM_IMAGES`) | Dockerfile | Build context | `start` in IaC / container `CMD` |
|---|---|---|---|---|
| `control-api` | `ghcr.io/shand-j/q2/control-api@sha256:14d8f7c0cde020cca9cf252635c1dbfb9fdf69eebb961be6b8055efc6db15c00` | `docker/control-api.Dockerfile` (NEW) | Repo root (`docker build -f docker/control-api.Dockerfile .`) | `uvicorn qaas.api.main:app --host 0.0.0.0 --port 8080` (exec-form Dockerfile `CMD` array `["uvicorn","qaas.api.main:app","--host","0.0.0.0","--port","8080"]`); `EXPOSE 8080` |
| `workflow-worker` | `ghcr.io/shand-j/q2/workflow-worker@sha256:0ac4634a23a28d9d44d222ae30b6eae7d6e548f6f0c6b116d8dbbbad18148ceb` | `docker/workflow-worker.Dockerfile` (NEW) | Repo root (`docker build -f docker/workflow-worker.Dockerfile .`) | `python -m qaas.workflows.worker` (exec-form `CMD ["python","-m","qaas.workflows.worker"]`; no HTTP server / no `EXPOSE`) |
| `sandbox-broker` | `ghcr.io/shand-j/q2/sandbox-broker@sha256:644076a77efbe2c651cafca6f31a55bb60143883b120a2ae05e0b6823fa23617` | `services/sandbox-broker/Dockerfile` (existing; owned by Author A in wave 1) | Repo root — `railway.ts` `image(cfg.sandboxBrokerImage)` has **no `rootDirectory`** | `/app/services/sandbox-broker/docker-entrypoint.sh` (Author A's entrypoint; compiled entry is `/app/services/sandbox-broker/dist/src/index.js` from `/app` cwd) |
| `temporal-server` | `docker.io/temporalio/auto-setup@sha256:0f8ea095...` (full digest in `images.py`) | Upstream image | n/a | Upstream default |
| `temporal-ui` | `docker.io/temporalio/ui@sha256:8ec1c7f5...` (full digest in `images.py`) | Upstream image | n/a | Upstream default |
| `otel-collector` | `docker.io/otel/opentelemetry-collector-contrib@sha256:6aa2160c...` (full digest in `images.py`) | Upstream image | n/a | `--config=/etc/otelcol-contrib/config.yaml` |

### Explicit image status (non-claims)

- The three `ghcr.io/shand-j/q2/*@sha256:...` strings in `DEFAULT_PLATFORM_IMAGES` (`images.py` and `railway.ts` constant map, kept verbatim so `validate_blueprint_source` and offline pin tests pass) are **unbuilt policy placeholder digests**. No container images exist at those digests in GHCR today.
- Re-confirmed **2026-12-19** via public unauthenticated GHCR token endpoint (`GET https://ghcr.io/token?service=ghcr.io&scope=repository:shand-j/q2/<repo>:pull`): HTTP **403** for all three repositories (`control-api`, `workflow-worker`, `sandbox-broker`). Private GHCR packages are also not anonymously pullable.
- **Signature verification is NOT cryptographic today.** No `cosign`/sigstore verifier binary is installed on this host, and `src/qaas/deployment/images.py` `verify_image_pin` performs **offline string policy only** (`ImageVerificationResult.mode == "offline-policy"`): it checks `@sha256:<64 hex>` format, `APPROVED_IMAGE_PREFIXES` repository prefix membership, and `signature_ref` prefix (`sigstore://`, `cosign://`, `hmac://`) plus absence of `placeholder`/`todo`. It never contacts a registry, never checks a cosign signature, and never verifies an SBOM or provenance attestation. `DEFAULT_IMAGE_SIGNATURES` (`sigstore://shand-j/q2/...`) are policy reference strings, not verified signatures.
- **M1 image gate is NOT met.** `RenderOptions.image_overrides` alone is not sufficient to declare image readiness until real built digests exist and real signatures are verified.

## 2. External blockers confirmed 2026-12-19

1. **GitHub App installation lacks publish/Actions permissions (HTTP 422).** Installation token mints requesting elevated repository permissions were rejected on 2026-12-19 with:
   - `permissions: { packages: "write" }` -> HTTP **422** (`permissions requested are not granted`)
   - `actions: "write"` -> HTTP **422**
   - `administration: "read"` -> HTTP **422**

   Consequences:
   - A GHCR publish workflow (`images.yml`) cannot push packages with current App credentials (`packages:write` missing). Per wave-1 contract and ownership rules, **no GHCR publish workflow was added** and `.github/**`, `pyproject.toml`, and `uv.lock` are untouched.
   - `gh workflow run` (needs `actions:write`) and repository/package visibility changes via `administration` (needs `administration:read`/`write`) cannot be performed with current App tokens.
2. **GHCR private pulls on Railway require registry credentials (Pro plan).** Railway external registry pulls from private registries use `registryCredentials`, which requires the **Pro plan** per spike documentation (`docs/release/railway-feasibility-spike.md`, item 9 "External image constraints"; `DeployConfig.registryCredentials` also exists in `railway@3.22.1` types). `registryCredentials` for a service would itself require operator/registry credential provisioning — no registry passwords are placed in IaC source.
3. **Anonymous GHCR token mint returns 403** on all three default repository names (see §1), consistent with packages not being published/public.

### Two concrete unblocking paths

#### Path (a): Grant GitHub App permissions + build/sign/digest-pin pipeline (recommended for immutable digest pins)

1. Repository owner grants the GitHub App installation:
   - `packages: write` (required to push GHCR packages) and `actions: write` (only if triggering workflows via `gh workflow run`), and optionally `administration: read`/`write` to configure package visibility via API.
   - Sets GHCR packages (`ghcr.io/shand-j/q2/{control-api,workflow-worker,sandbox-broker}`) to **public** visibility (so Railway can pull without Pro-plan `registryCredentials`), **or** keeps packages private and supplies Railway `registryCredentials` (Pro plan feature) from operator secrets outside IaC.
2. CI builds all three images from **repo-root build context**:
   - `docker build -f docker/control-api.Dockerfile .`
   - `docker build -f docker/workflow-worker.Dockerfile .`
   - `docker build -f services/sandbox-broker/Dockerfile .` (after Author A's broker Dockerfile/entrypoint changes merge)
3. CI signs pushed digests with cosign (keyless Sigstore or release key), verifies `cosign verify` in CI (cryptographic verification, not `verify_image_pin` offline policy), and records the **real multi-arch manifest digests**.
4. Render with real digests and matching signature references — `RenderOptions` now supports additive `image_signatures` overrides alongside `image_overrides`:
   - `RenderOptions(image_overrides={"controlApiImage": "ghcr.io/shand-j/q2/control-api@sha256:<real>", ...}, image_signatures={"controlApiImage": "cosign://shand-j/q2/control-api@sha256:<real>", ...})`
   - `render.py` merges `image_signatures` over `DEFAULT_IMAGE_SIGNATURES` (`render.py` already passes merged `signatures` into `BlueprintConfig.image_signatures` -> `railway.ts` `cfg.imageSignatures`, which `parseBlueprintConfig` validates and `verify_image_pin` offline policy checks). Default `image_signatures` remains `DEFAULT_IMAGE_SIGNATURES` so existing offline tests are unchanged.
   - `images.py` `APPROVED_IMAGE_PREFIXES` already includes `ghcr.io/shand-j/q2/`. Independent QA/CI must still run real `cosign verify` because `verify_image_pin` remains `mode="offline-policy"`.

#### Path (b): Railway `github()` source builds using Railway's existing GitHub integration (no GHCR needed)

Railway's existing GitHub integration for `shand-j/q2` can build directly from repository source without pushing to GHCR:

- `source: github("shand-j/q2", { commitSha: "<full 40-hex reviewed commit SHA>" })` (or `branch` + pinned `commitSha`; prefer immutable full `commitSha`, never floating branch alone for production).
- Top-level `build` on `service(...)`: `build: { builder: "DOCKERFILE", dockerfilePath: "docker/control-api.Dockerfile" }` (worker: `"docker/workflow-worker.Dockerfile"`; broker: `"services/sandbox-broker/Dockerfile"`).
- **Repo-root build context**: omit `root`/`rootDirectory` so Docker context is the repository root; each Dockerfile is invoked from repo root and expects `pyproject.toml`, `uv.lock`, `README.md`, `src/`, `contracts/` (or broker's root `package.json`, `package-lock.json`, `services/...`, `contracts/...`). Sibling BuildKit ignore files `docker/control-api.Dockerfile.dockerignore` and `docker/workflow-worker.Dockerfile.dockerignore` are used by BuildKit/Buildx for `<Dockerfile>.dockerignore` conventions.
- Rollback uses `rollback_instance` by prior `SUCCESS` deployment ID (`lifecycle.py`), reverting the deployment source to the previous deployment without touching PostgreSQL, volumes, or bucket objects.

**Current `render.py` / `plan.py` / `test_render.py` assumptions if path (b) is selected (follow-up required):**
- `railway.ts` currently uses `source: image(cfg.*Image)` and `parseBlueprintConfig` calls `requirePinnedImage` for all six image fields.
- `plan.py` `desired_resource_config` maps each service address to `"image": getattr(cfg, image_key)` (assumes `image` source, ignores `build`/`dockerfilePath`), and `test_render.py` asserts `github_sources == []`.
- Therefore path (b) is a **supported design option, not active in `railway.ts` today**; selecting it needs a coordinated follow-up updating `railway.ts`, `plan.py` (owned outside Author D's wave-1 scope), and `test_render.py` source expectations, plus preflight/image pin policy treatment for source-commit pins.

## 3. Python Dockerfiles details and offline verification

### Base image and layout

- Base reference in both Dockerfiles:
  `FROM python:3.11-slim-bookworm@sha256:ef56ae98435cc40d8a27020b0b32a9941515acd5840f0fba34858bb34dd362d1`
- **Digest resolution proof (public Docker Hub registry API, unauthenticated pull token, 2026-12-19):**
  - `GET https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/python:pull` -> HTTP 200 (token used in memory only, never logged/stored).
  - `HEAD` and `GET https://registry-1.docker.io/v2/library/python/manifests/3.11-slim-bookworm` with `Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json` -> HTTP **200**, `Docker-Content-Digest` **`sha256:ef56ae98435cc40d8a27020b0b32a9941515acd5840f0fba34858bb34dd362d1`**, `mediaType: application/vnd.oci.image.index.v1+json`, 10 manifest entries.
  - Platform manifests include `linux/amd64` `sha256:0f6686ddd2ccdb042d2b5b15f1cc6f015b2fdf5dc159fcccd9d4ad9d70904898` and `linux/arm64/v8` `sha256:8a0b046f63a9fb3f749a20e87478cdf76fc947f79fb884f2bc9e776772568adb` (multi-arch index digest is used in `FROM` so Buildx selects target platform automatically).
  - `GET` by digest `/v2/library/python/manifests/sha256:ef56ae...` also returned HTTP **200** with matching `Docker-Content-Digest`.
- `uv` install: `RUN pip install --no-cache-dir --disable-pip-version-check uv==0.13.16` (exact version pin, PyPI over TLS via pip).
- Single runtime stage (`WORKDIR /app`) avoiding cross-stage venv path/shebang drift:
  - `COPY pyproject.toml uv.lock README.md ./`, `COPY src ./src`, `COPY contracts ./contracts`
  - `RUN uv sync --frozen --no-dev ...` (creates `/app/.venv` with locked non-dev dependencies)
  - `ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 VIRTUAL_ENV=/app/.venv PYTHONPATH=/app/src UV_PYTHON=python3 PATH="/app/.venv/bin:${PATH}"`
- Why `contracts/` is copied and `prd/` is not:
  - `src/qaas/contracts/validation.py` computes `REPO_ROOT = Path(__file__).resolve().parents[3]` and `DEFAULT_SCHEMA_DIR = REPO_ROOT / "contracts" / "v1"`. With `PYTHONPATH=/app/src`, `validation.py` is `/app/src/qaas/contracts/validation.py` (`parents[0]`=`contracts`, `[1]`=`qaas`, `[2]`=`src`, `[3]`=`/app`), so `DEFAULT_SCHEMA_DIR` = `/app/contracts/v1` and `_schema_registry` also loads `/app/contracts/x-qaas/v1`. Copying the whole `contracts/` directory covers both.
  - Runtime grep across `src/qaas/api`, `src/qaas/orchestration`, `src/qaas/evidence`, `src/qaas/workflows`, `src/qaas/deployment` found no runtime dependency on a `prd/` directory. `tests/` is excluded from build context (`pyproject.toml` hatch wheel target packages only `["src/qaas"]`).
- Non-root runtime:
  - `groupadd --gid 10001 qaas` and `useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin qaas`; `USER 10001`.
  - `.venv` built as root with world-readable/executable permissions and `PYTHONDONTWRITEBYTECODE=1` so uid 10001 never needs to write `.pyc` files into `.venv`.
  - Sibling `.dockerignore` files (`docker/control-api.Dockerfile.dockerignore`, `docker/workflow-worker.Dockerfile.dockerignore`) follow BuildKit `<path/to/Dockerfile>.dockerignore` precedence (Docker Engine 20.10+/BuildKit). They exclude `.git`, `.venv`, `.env*`, `node_modules`, `__pycache__`/bytecode caches, `tests`, `docs`, `prd`, `services`, etc., and never exclude `src/`, `contracts/`, `pyproject.toml`, `uv.lock`, or `README.md`. No root `.dockerignore` was created (outside Author D ownership). Classic non-BuildKit legacy builders that ignore `<Dockerfile>.dockerignore` are not targeted by Railway/Buildx; if classic builder compatibility is ever needed, a root `.dockerignore` would need owner coordination.

### What was verified offline (and what was not)

Verified offline without Docker daemon and with zero Railway/S3/Postgres network calls:
1. `tsc --noEmit -p .railway/tsconfig.json` passes (`railway.ts` + `railway.d.ts` ambient types).
2. `railway.ts` also evaluated directly against the **real `railway@3.22.1` SDK module** (`dist/iac/index.js` loaded locally via Node module loader override, offline, no Railway CLI/network): `service()` produced `deploy.preDeployTimeoutSeconds: 600`, `preDeployCommand: ["python -m qaas.deployment.migrations"]`, `volumeAttachments` for `control-evidence-export` at `/evidence-exports` with `sizeMB: 1024`, broker `source` `{type: "image", image: ...}` without `rootDirectory`, broker `startCommand` `/app/services/sandbox-broker/docker-entrypoint.sh`, and all S3 env reference objects stringified to exact `${{artifacts.BUCKET}}` / `ENDPOINT` / `REGION` / `ACCESS_KEY_ID` / `SECRET_ACCESS_KEY` strings.
3. Static tests (`tests/unit/deployment/test_python_dockerfiles.py`): digest-pinned `FROM`, no `:latest`, `uv==0.13.16` pin, `uv sync --frozen --no-dev`, `COPY` set exists and is allowed by `.dockerignore`, non-root `USER 10001`, venv `PATH`/`VIRTUAL_ENV`/`PYTHONPATH`, no secret env vars, exact `CMD` arrays matching `railway.ts` `start` strings, `/evidence-exports` preparation and `EXPOSE 8080` on control-api, `src/` module AST entrypoints present.
4. Equivalent layout smoke (`tests/unit/deployment/test_python_dockerfiles.py::test_equivalent_uv_sync_layout_boots_config_schemas_and_apps`): reproduced exact Dockerfile `COPY` set into a temp `app/` on `/tmp`, ran real `uv sync --frozen --no-dev` into `app/.venv`, ran `app/.venv/bin/python` with Dockerfile `PYTHONPATH`/`PATH`/`VIRTUAL_ENV` semantics and rendered `QAAS_INSTANCE_CONFIG_JSON` plus required PG/broker/HMAC/S3 env:
   - `qaas.__file__` resolved to `<app>/src/qaas/__init__.py` (`sys.prefix` = `<app>/.venv`).
   - `validation.py` `parents[3]` == `<app>` (`/app` equivalent) and `DEFAULT_SCHEMA_DIR` == `<app>/contracts/v1`.
   - All 8 `CONTRACT_FILES` JSON Schemas exist and pass `Draft202012Validator.check_schema` (including `x-qaas` schema under `contracts/x-qaas/v1`).
   - `validate_contract("InstanceConfig", ...)` passed on serialized `QAAS_INSTANCE_CONFIG_JSON`.
   - `S3StorageConfig.from_env` succeeded and primary vs non-`RAILWAY_BUCKET_*` fallback resolved identical bucket/endpoint/region.
   - `import qaas.api.main` succeeded (`FastAPI` `app` created from env) and `app.openapi()` materialized `/healthz` and `/health` paths with schemas in memory (no DB query executed — `/healthz` handler itself calls `service.health` -> PostgreSQL, so HTTP liveness probe execution is left for post-deploy QA on a migrated DB).
   - `import qaas.workflows.worker` succeeded (`main` callable) and `qaas.deployment.migrations.__main__` spec is importable.
5. `rendered.service_env` fed into `load_runtime_settings`, `load_authenticator` (control-api), and `load_broker_provider` for both API and worker after substituting Railway refs with synthetic runtime values: settings load with `instance_id` matching, `database_url` on `qaas_app`, and broker provider is `HttpBrokerEffectProvider` (never `UnavailableEffectProvider`). Rendered broker env also passes the **actual compiled broker `parseApprovedTargets`, `loadConfig` (strict railway `project-token` mode), and `effectiveConcurrencyLimit`** compiled offline from `services/sandbox-broker/src/config.ts` via `tsc`.
6. `python -m qaas.deployment.migrations` command string is unchanged in `control-api` `preDeploy` (and `migrations/__main__.py` importability verified).

**Not done / not claimed:**
- `docker build` did **not** run (no Docker daemon on this host). Only static Dockerfile checks and equivalent `uv sync --frozen --no-dev` layout smoke ran.
- On base `main` before Author B merges, `src/qaas/api/config.py` does not yet read `QAAS_EVIDENCE_MODE` (so `required` is ignored on base and orchestration routes mount without evidence router). Our smoke proves new env vars and S3 keys load cleanly on base; full `QAAS_EVIDENCE_MODE=required` `EvidenceService` + S3 upload + `/v1/evidence` router smoke must run in integrated QA after Author B (and Author C migrations for DB tables) merges.

## 4. Railway bucket references and S3 env wiring

### Official reference syntax and `BUCKET` vs `RAILWAY_BUCKET_NAME` trap

Verified against official Railway docs <https://docs.railway.com/storage-buckets> ("Variable references" and "Railway-provided variables") and <https://docs.railway.com/reference/variables>:

- A Railway storage bucket exposes these reference variables to other services via `${{<bucket name>.<VAR>}}`:
  - `BUCKET` — **globally unique S3 API bucket name** (example `my-bucket-jdhhd8oe18xi`; display name plus short hash — not the literal resource label `"artifacts"`).
  - `ENDPOINT` — S3 API endpoint (example `https://t3.storageapi.dev`).
  - `REGION` — S3 API region for the bucket (docs example value: `auto`).
  - `ACCESS_KEY_ID` / `SECRET_ACCESS_KEY` — read-write S3 API credentials.
  - `READ_ONLY_ACCESS_KEY_ID` / `READ_ONLY_SECRET_ACCESS_KEY` — read-only credentials (not used here because evidence ingestion uploads objects).
- **Trap explicitly avoided:** Railway docs state for `RAILWAY_BUCKET_NAME`: *"This is not the bucket name to use for the S3 API. Use `BUCKET` instead."* Therefore `railway.ts` maps `RAILWAY_BUCKET_NAME` itself to `ref(artifacts, "BUCKET")` (`${{artifacts.BUCKET}}`), never `${{artifacts.RAILWAY_BUCKET_NAME}}` and never `artifacts.name` (`"artifacts"` label).

### Real SDK 3.22.1 `ref()` and mirror in shim / types

- Real `railway@3.22.1` `BucketNode` (`dist/iac/index.js`) is `{address: "bucket.artifacts", type: "bucket", name: "artifacts", config}` — **it has no `.env` helper** in 3.22.1 (`postgres()` database nodes do have `.env`). Real SDK exports `ref(resource, output)` (`ref` in `railway/iac`):
  - Returns `{type: "reference", resource: resource.address, output}` with non-enumerable `toString`/`Symbol.toPrimitive` returning `` `${{${resource.name}.${output}}}` ``.
  - Verified against real `dist/iac/index.js`: `ref(artifacts, "BUCKET")` -> JSON `{"type":"reference","resource":"bucket.artifacts","output":"BUCKET"}` and `String(...)` == `"${{artifacts.BUCKET}}"`. `service()` passes `{type:"reference"}` objects through into `variables` (same native reference mechanism as `pg.env.PGHOST`) and links graph variable edges; Railway resolves them to `${{artifacts.BUCKET}}` at runtime.
  - `preserve()` in real SDK returns `{type: "preserve"}` (compiled by Railway CLI to `preserveExisting: true`), and `ctx.shared[name]` returns `{type: "sharedReference", name}` -> `${{shared.<NAME>}}`.
- Mirrors (`Author D` owns `.railway/**`):
  - `.railway/railway.d.ts`: declares `ref(resource, output): VariableValue`, includes `{type:"reference"|"sharedReference"|"preserve"|"literal"}` in `VariableValue`, adds `DeployConfig` (`preDeployTimeoutSeconds?: number`) and `ServiceConfigInput.deploy?: DeployConfig`, and declares `BucketNode` without `.env` (matching 3.22.1).
  - `railway.ts` `bucketRef(node, variable)` typed helper wraps `ref(node, variable)` with `BucketVariable = "BUCKET" | "ENDPOINT" | "REGION" | "ACCESS_KEY_ID" | "SECRET_ACCESS_KEY"`.
  - `.railway/testing/iac-shim.mjs`: `ref(resource, output)` returns `{ $ref: "${address}.${output}" }` (consistent with shim `pg.env` refs) and `bucket()` node includes `address: "bucket.artifacts"`, `type: "bucket"`. Shim keeps `{kind: "service", config: {env, ...}, env}` node shape required by `render.py` (deliberately NOT switching shim to real SDK `kind: "docker-image"`/`variables` node shape).
  - `render.py` `_extract_service_env` converts `$ref` -> `railway-ref://bucket.artifacts.<VAR>`, `$shared` -> `shared-ref://<NAME>`, `$preserve` -> `"preserve()"` (used only on `otel-collector` `OTEL_EXPORTER_OTLP_ENDPOINT`). These flow straight into `rendered.service_env`, `plan.py` `desired_resource_config`, and `preflight.py` checks.

### S3 env keys on both `control-api` and `workflow-worker`

All 14 S3 reference keys plus `S3_PATH_STYLE` and `S3_PREFIX` are identical on `control-api` and `workflow-worker` and point to the same bucket, endpoint, region, and read-write credentials:

| Env key(s) set on BOTH API and worker | `railway.ts` ref target | Offline `rendered.service_env` string | Runtime value (Railway resolves `${{...}}`) |
|---|---|---|---|
| `RAILWAY_BUCKET_NAME`, `S3_BUCKET`, `AWS_S3_BUCKET`, `AWS_S3_BUCKET_NAME` | `ref(artifacts, "BUCKET")` | `railway-ref://bucket.artifacts.BUCKET` | `${{artifacts.BUCKET}}` (real S3 API bucket name) |
| `RAILWAY_BUCKET_ENDPOINT`, `S3_ENDPOINT_URL`, `AWS_ENDPOINT_URL` | `ref(artifacts, "ENDPOINT")` | `railway-ref://bucket.artifacts.ENDPOINT` | `${{artifacts.ENDPOINT}}` |
| `RAILWAY_BUCKET_REGION`, `AWS_DEFAULT_REGION`, `AWS_REGION` | `ref(artifacts, "REGION")` | `railway-ref://bucket.artifacts.REGION` | `${{artifacts.REGION}}` (e.g. `auto` per bucket) |
| `RAILWAY_BUCKET_ACCESS_KEY_ID`, `AWS_ACCESS_KEY_ID` | `ref(artifacts, "ACCESS_KEY_ID")` | `railway-ref://bucket.artifacts.ACCESS_KEY_ID` | `${{artifacts.ACCESS_KEY_ID}}` |
| `RAILWAY_BUCKET_SECRET_ACCESS_KEY`, `AWS_SECRET_ACCESS_KEY` | `ref(artifacts, "SECRET_ACCESS_KEY")` | `railway-ref://bucket.artifacts.SECRET_ACCESS_KEY` | `${{artifacts.SECRET_ACCESS_KEY}}` |

Non-reference bucket settings: `S3_PATH_STYLE: "true"` (matches `S3StorageConfig.path_style` default `True`; `S3BlobStore` builds boto3 `Config(s3={"addressing_style": "path"})`; if a specific bucket's Credentials tab requires virtual-hosted-only style, set `S3_PATH_STYLE: "false"` explicitly in service config) and `S3_PREFIX: "evidence"`.

Why all three naming families (`RAILWAY_BUCKET_*`, `S3_*`, `AWS_*`) are set to identical refs:
- `project.variables` keeps `ignore: ["RAILWAY_*"]` so IaC leaves Railway-managed system `RAILWAY_*` variables untouched. If CLI `ignore` skips IaC writes to `RAILWAY_BUCKET_*` service variables, `S3StorageConfig.from_env` (`src/qaas/evidence/storage.py:389-430`) still resolves every field from non-`RAILWAY_*` fallbacks (`S3_BUCKET` then `AWS_S3_BUCKET`; `S3_ENDPOINT_URL` then `AWS_ENDPOINT_URL`; `AWS_DEFAULT_REGION` then `AWS_REGION`; `AWS_ACCESS_KEY_ID`; `AWS_SECRET_ACCESS_KEY`). Setting all families to identical `ref(artifacts, ...)` targets guarantees primary and fallback paths resolve to the exact same bucket, endpoint, region, and credentials (tested both with and without `RAILWAY_BUCKET_*` present).
- Standard boto3 default credential resolution also finds `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY` pointing at the same bucket credentials.
- **Zero `preserve()` on API or worker env:** no S3 variable uses `preserve()` and `rendered.service_env` for `control-api` and `workflow-worker` contains no `"preserve()"` strings.

### What Railway injects vs what operator/deploy backend must seed

Railway provides automatically when IaC references exist and referenced nodes/variables exist:
- Bucket credentials and endpoint/region/name: provisioned by Railway for the `artifacts` bucket instance in the target environment (bucket must be applied/deployed so Railway has generated its read-write `ACCESS_KEY_ID`/`SECRET_ACCESS_KEY`, `ENDPOINT`, `BUCKET`, `REGION`). IaC references inject them into `control-api` and `workflow-worker` via Railway variable references.
- PostgreSQL connection vars: `PGHOST`, `PGPORT`, `PGUSER`, `PGPASSWORD` on `control-api` and `workflow-worker` come from `postgres` node `.env` refs (`pg.env.PGHOST` etc. -> `${{postgres.PGHOST}}` at runtime), with `QAAS_DATABASE_NAME: "qaas_app"` and `PGSSLMODE: "prefer"` set by IaC. `QAAS_DATABASE_URL`/`DATABASE_URL` are intentionally not set so `_resolve_database_url` builds `postgresql+asyncpg` URL for `qaas_app` via `build_database_url`.
- Non-secret runtime config set directly by IaC (not operator-seeded secrets): `QAAS_INSTANCE_ID`, `QAAS_INSTANCE_CONFIG_JSON`, `QAAS_EVIDENCE_MODE`, `QAAS_EXPORT_ROOT` (API only), `BROKER_BASE_URL`, `SANDBOX_BROKER_URL`, `AGENT_AUTHORING`/`EVENT_ACTIVATION`/`INGESTION`/`INFERENCE_ENABLED` (`"false"`), `QAAS_INFERENCE_FALLBACK_POLICY` (`"fail_closed"`), `QAAS_DETERMINISTIC_EXECUTION`, Temporal addresses/namespace/task queue, `QAAS_SECRET_REFS_JSON` (contains only `secret://`/`vault://`/`env-ref://` reference URIs — never plaintext).
- `RAILWAY_ENVIRONMENT_ID` on broker is `ctx.environmentId ?? ""`; Railway also auto-injects `RAILWAY_ENVIRONMENT_ID` on services (and `ignore: ["RAILWAY_*"]` leaves it untouched). In `project-token` mode broker `loadConfig` requires `RAILWAY_ENVIRONMENT_ID` only for `bearer` auth, not `project-token`.

## 5. Shared secret variables (`sharedRef`) — operator seeding table

In `railway.ts`, `sharedRef(ctx, name)` calls `ctx.shared[name]`, which real SDK serializes as `${{shared.<name>}}` (offline shim `rendered.service_env` value `shared-ref://<name>`). Railway only resolves `${{shared.<NAME>}}` if the **shared variable `<NAME>` exists in the target Railway environment** (shared variables are environment-scoped).

`railway.ts` `project.variables` only sets `{ managed: true, ignore: ["RAILWAY_*"] }` (real SDK `ProjectVariables` has `managed` and `ignore`, no `values` map), so **shared secret variables themselves are NOT created by `railway.ts`** — operator/deploy backend must seed them in Railway **project shared variables for the target environment** **before apply and before services start** (via Railway dashboard, Railway CLI `railway variables`, or deploy backend GraphQL shared-variable upsert with a properly scoped token outside IaC source).

Every `sharedRef` emitted by `railway.ts` and its required seed format:

| Service env var | Shared variable name to seed (`ctx.shared[...]` key) | `BlueprintConfig` field (default shared name) | Services holding it | Offline `rendered.service_env` value | Required format / constraints | Purpose / notes |
|---|---|---|---|---|---|---|
| `RAILWAY_TOKEN` | `RAILWAY_BROKER_TOKEN` | `broker_token_shared_name` (`brokerTokenSharedName`, default `"RAILWAY_BROKER_TOKEN"`) | **`sandbox-broker` ONLY** (absent on `control-api`, `workflow-worker`, and all other services — enforced by `_enforce_resource_invariants`, preflight `token.isolation`, and tests) | `shared-ref://RAILWAY_BROKER_TOKEN` | Non-empty Railway project/environment-scoped access token (`RAILWAY_AUTH_TYPE: "project-token"`; broker sends `project-access-token` header, not Bearer). Token string never committed or placed in `plan.py` desired values (`service_env` only holds `shared-ref://`). | Sole Railway API credential (broker-only, `INV-009`). Seed with project/environment-scoped Railway token. |
| `BROKER_SERVICE_TOKEN` | `QAAS_BROKER_SERVICE_TOKEN` | `broker_service_token_shared_name` (`brokerServiceTokenSharedName`, default `"QAAS_BROKER_SERVICE_TOKEN"`) | `sandbox-broker` (validates incoming Bearer), `workflow-worker` (client token via `env-ref://BROKER_SERVICE_TOKEN`), `control-api` (client token via `env-ref://BROKER_SERVICE_TOKEN`) | `shared-ref://QAAS_BROKER_SERVICE_TOKEN` | **24..512 non-whitespace characters** (`\S{24,512}`): enforced by broker `loadConfig` (`config.ts:202-205`) and Python `resolve_broker_token` (`broker_provider.py:161`). Strong random 32+ bytes base64url/hex recommended. | Because all three reference the SAME shared variable, broker and clients always use identical secret. Never set `BROKER_TOKEN` or `QAAS_BROKER_TOKEN` (plaintext secret rejection in `config.py`). |
| `QAAS_INVENTORY_HMAC_KEY` | `QAAS_INSTANCE_HMAC_KEY` | `inventory_hmac_key_shared_name` (`inventoryHmacKeySharedName`, default `"QAAS_INSTANCE_HMAC_KEY"`) | **`control-api` only** (`workflow-worker` intentionally does not hold it) | `shared-ref://QAAS_INSTANCE_HMAC_KEY` | **Exactly 64 hex characters** (`[0-9a-fA-F]{64}`, 32 random bytes hex) required by `SigningContext.from_env_ref`; `load_authenticator` additionally requires **>=4 distinct byte values** outside `QAAS_ENV=test`/`fake` (`_MIN_DISTINCT_KEY_BYTES = 4`). | Resolved via `env-ref://QAAS_INVENTORY_HMAC_KEY` by `load_authenticator` for HMAC-SHA256 API bearer authentication and by deployment signing contexts. Seed shared variable `QAAS_INSTANCE_HMAC_KEY`; service env var is `QAAS_INVENTORY_HMAC_KEY`. |
| `CONTROL_API_TOKEN` | `QAAS_CONTROL_API_TOKEN` | `control_api_token_shared_name` (`controlApiTokenSharedName`, default `"QAAS_CONTROL_API_TOKEN"`) | `control-api` | `shared-ref://QAAS_CONTROL_API_TOKEN` | Non-empty operator-generated secret token string (32+ random bytes hex/base64url recommended; store only in Railway shared variables). | Operator control API token binding retained per contract. Note: current `src/qaas/api/config.py` `load_authenticator` authenticates API callers with `QAAS_INVENTORY_HMAC_KEY` (HMAC), not `CONTROL_API_TOKEN`; both bindings are seeded separately. |

Retired shared variable reference:
- `QAAS_BROKER_SIGNING_KEYS` (`cfg.brokerSigningKeysSharedName`, default `"QAAS_BROKER_SIGNING_KEYS"`) is **no longer referenced by `sharedRef` in `railway.ts`** and `BROKER_SIGNING_KEYS_JSON` is removed from broker env and `SECRET_VARIABLES` manifest. `brokerSigningKeysSharedName` remains in `BlueprintConfig`/`parseBlueprintConfig` only for wire compatibility.
- Replacement: `BROKER_SIGNING_KEYS_PATH: "/data/keyring.json"` — a `0400` keyring file on the existing `broker-state` volume mounted at `/data`, generated atomically (umask 077) by Author A's `services/sandbox-broker/scripts/ensure-runtime-assets.mjs` invoked from `/app/services/sandbox-broker/docker-entrypoint.sh` if absent, using random `key_id` and 32-byte hex HMAC secret in exact `ProfileKeyring` format (no `synthetic`/`test-only` basename or key material). Base profile templates are signed into `BROKER_PROFILE_DIR: "/data/profiles"` with broker's own `profiles.js`/`keyring.js` code. Operators must NOT paste signing keys into env vars.

## 6. Broker strict runtime env and approved targets contract

Broker `railway.ts` `service("sandbox-broker", ...)` settings:
- `source: image(cfg.sandboxBrokerImage)` — no `rootDirectory` (broker Dockerfile requires repo-root build context for `image()` source overrides / source builds; prebuilt `image()` source uses the image digest).
- `start: "/app/services/sandbox-broker/docker-entrypoint.sh"` (Author A entrypoint prepares `/data` assets and drops to uid/gid 1000 `node` via `setpriv` after preparing `/data`).
- `volumeMounts: { "/data": brokerState }` on `volume.broker-state`.
- Strict env (broker `BROKER_RAILWAY_MODE` defaults to `"railway"` so `strictMode` is true):
  - `BROKER_SIGNING_KEYS_PATH: "/data/keyring.json"` (basename `keyring.json` passes `!/synthetic|test[-_]?only/i`; `BROKER_SIGNING_KEYS_JSON` omitted so no key material lives in env)
  - `BROKER_PROFILE_DIR: "/data/profiles"`
  - `BROKER_STATE_PATH: "/data/broker-state.json"`, `BROKER_STATE_REQUIRE_MOUNT: "true"` (canonical flag read by `config.ts`; legacy alias `BROKER_REQUIRE_MOUNT: "true"` also `"true"`)
  - `BROKER_APPROVED_TARGETS_JSON: cfg.brokerApprovedTargetsJson`
  - `RAILWAY_AUTH_TYPE: "project-token"`, `RAILWAY_TOKEN` from `RAILWAY_BROKER_TOKEN` shared ref (separate from `BROKER_SERVICE_TOKEN` — distinct shared names and distinct purposes), `BROKER_SERVICE_TOKEN` from `QAAS_BROKER_SERVICE_TOKEN` shared ref
  - `BROKER_ALLOW_PRIVATE_NETWORK: "false"`, `NODE_ENV: "production"`
  - `BROKER_CAP_HEADROOM: String(cfg.sandboxCapHeadroom)` — default `2`; broker `loadConfig` strict mode requires `BROKER_CAP_HEADROOM >= 1` (`config.ts:316-320`). `RenderOptions.sandbox_cap_headroom`, `BlueprintConfig.sandbox_cap_headroom`, and `railway.ts` `sandboxCapHeadroom` are all bounded to `[1, 100]` (`ge=1, le=100`) matching broker `parseIntEnv` `[0, 100]` plus strict `>= 1`.
  - Broker numeric bounds enforced at three layers (`RenderOptions`/`BlueprintConfig` Pydantic bounds, `railway.ts` `parseBlueprintConfig` `requireInt` bounds, and preflight `broker.config_bounds` check on `service_env` values):
    - `BROKER_MAX_CONCURRENCY`: `[1, 128]` (`config.ts:349`)
    - `RAILWAY_SANDBOX_CAP`: `[1, 1000]` (`config.ts:314`)
    - `BROKER_CAP_HEADROOM`: `[1, 100]` strict (`config.ts:315` `parseIntEnv` `[0, 100]` plus `config.ts:316-320` strict `>= 1`)
    - `BROKER_MAX_INSTANCE_CONCURRENCY`: `[1, 128]` (`config.ts:352`)
    - `BROKER_MAX_SOURCE_CONCURRENCY`: `[1, 128]` (`config.ts:353`)
    - Blueprint cross-field invariant `maxInstanceConcurrency <= sandboxCap - sandboxCapHeadroom` (enforced in `railway.ts` `parseBlueprintConfig` and mirrored in `broker.config_bounds` on broker env values as `BROKER_MAX_INSTANCE_CONCURRENCY <= RAILWAY_SANDBOX_CAP - BROKER_CAP_HEADROOM`).
    - Broker `effectiveConcurrencyLimit` invariant (`config.ts:417-427`): `limit = min(BROKER_MAX_CONCURRENCY, RAILWAY_SANDBOX_CAP - BROKER_CAP_HEADROOM, BROKER_MAX_INSTANCE_CONCURRENCY)` must satisfy `1 <= limit < RAILWAY_SANDBOX_CAP`.
    - `broker.config_bounds` never raises uncaught `ValueError` on non-numeric strings: values must match `^[0-9]{1,6}$` after `.strip()` (mirroring JS `parseIntEnv` `raw.trim()` `/^[0-9]+$/`) before bounded integer conversion. On failure `offending_ref` is the offending environment **variable name** (e.g. `BROKER_CAP_HEADROOM`), never its raw value.
    - Peer N1 repro options `sandbox_cap_headroom=0`, `sandbox_cap=2000`, `max_source_concurrency=200` now raise `pydantic.ValidationError` immediately at `RenderOptions(...)` construction, and if present in tampered `service_env` fail `run_preflight` (`broker.config_bounds` `status == "fail"`, `passed == False`) without raising. Boundary-valid `RenderOptions(sandbox_cap=1000, sandbox_cap_headroom=1, max_source_concurrency=128)` with `max_concurrent_sandboxes=128` passes both `broker.config_bounds` and real compiled broker `loadConfig` + `effectiveConcurrencyLimit` (limit `128`).

`BROKER_APPROVED_TARGETS_JSON` exact format (broker `config.ts` `parseApprovedTargets` lines 130-194 and `policy.ts` `authorizeTarget` lines 805-812):
- JSON array of **1..64** entries (strict `loadConfig` rejects empty array and >64 entries).
- Each entry is either a **string hostname** (`"pypi.org"`, converted by broker `config.ts:146-147` to `{host: entry}` with default `ports: [443]`) or an object with **ONLY** allowed keys `"host"`, `"ports"`, `"allow_load"`, `"allow_security"`, `"allow_private_network"`. Any extra key (including `instance_id`, `project`, `purpose`, `cidrs`, or arbitrary keys) throws `VALIDATION_FAILED`. `render.py` always emits canonical `{host, ports}` objects.
- `host` (string, required): trimmed, lowercased, trailing dot stripped; must match `^[a-z0-9][a-z0-9.-]*$`; **must have `isIP(host) === 0` (IP literals — IPv4 and IPv6 — are rejected by broker parser)**, and must not match broker `isForbiddenControlOrMetadataHost` (`METADATA_HOSTS`, `PROVIDER_CONTROL_HOSTS`, `metadata.*.google.internal`, suffixes `.railway.app`, `.railway.com`, `.rlwy.net`, `.railway-registry.com`).
- `ports` (array, optional default `[443]`): **1..16** integers each in `1..65535` (broker rejects empty array, >16 ports, non-integers, out-of-range ports); broker dedupes and sorts ascending.
- `allow_load` / `allow_security` / `allow_private_network` (optional booleans): omitted by `render.py` so they default to `false` (least privilege — broker `policy.ts` only honors `allow_load`/`allow_security` for `k6`/`security` workloads when RunSpec `external_target_approved` and `authorization_ref` are also set, and `allow_private_network` requires profile + broker `BROKER_ALLOW_PRIVATE_NETWORK` + RunSpec authorization, all off by default).

How `render.py` builds `broker_approved_targets_json` (`build_broker_approved_targets` + `is_valid_broker_approved_host` + `render_broker_approved_targets_json`):
- Reads `InstanceConfig.network_policy.egress_policies[].destinations[]` where `dest.instance_id` and `dest.project` are unset or match this instance/project (`InstanceConfig` validation also enforces this).
- Keeps only non-IP **public DNS hostnames** matching broker rules and additionally excludes `.railway.internal`/`railway.internal` Railway private service names, `localhost`/`.localhost`/`.local` names, and metadata/provider-control names/suffixes (using `qaas.contracts.common.is_forbidden_control_or_metadata_host` plus broker's explicit host set and suffix list so Python never emits a host that TS broker would reject). Because broker `parseApprovedTargets` rejects all IP literals, private/loopback/link-local/CGNAT IP filtering is enforced by excluding IPs outright; `is_valid_broker_approved_host` also excludes them directly when called standalone.
- Unions `ports` per normalized host across policies (so `pypi.org` referenced in multiple policies merges into one entry with deduped sorted ports), sorts ports ascending and entries by `host` ascending. **Fail-closed count rules — NEVER truncates:**
  - Exactly **1..64** distinct valid DNS hosts: **all are emitted in full** (`1..64` entries, complete set, sorted by host).
  - **More than 64 (`>64`) distinct valid DNS hosts:** `build_broker_approved_targets` raises **`ConfigValidationError`** with a safe count-only summary (distinct host count and limit `64`, no host list or secret dump) explaining broker `BROKER_APPROVED_TARGETS_JSON` hard limit is 64 and egress destinations must be narrowed explicitly. There is no silent cap or truncation — declared hosts such as `pypi.org` are never silently dropped.
  - **Zero (`0`)** valid approved DNS hosts after filtering, or any retained host with **>16** unioned ports: also raises `ConfigValidationError` at render (`render_broker_approved_targets_json` rejects empty set).
  - Exact boundary verified: 64 distinct valid hosts render 64 entries and pass preflight; 65 and 80 (including peer's fixture-replacement case, which yields 79 distinct valid DNS hosts because `egress_policies[0]` held `pypi-proxy.synthetic.example`, plus an 80-distinct variant) all raise `ConfigValidationError` with no partial render.
- `preflight.py` fail-closed check `broker.approved_targets` performs **both** entry validation **and completeness cross-checking** (so manual `RenderedInstance`/`BlueprintConfig` or `service_env` tampering fails `run_preflight` with `passed == False` and `check_id == "broker.approved_targets"` without raising):
  - Entry validation mirrors broker `parseApprovedTargets` (string entries or allowed-key objects, `ports` missing/`null` -> `[443]`, `1..16` integer ports `1..65535` rejecting booleans/floats/strings, non-IP non-private/non-internal DNS `host` matching `is_valid_broker_approved_host` including broker metadata/control suffixes) plus strict flag rules: any present `allow_load`/`allow_security`/`allow_private_network` key must be a **boolean** (`typeof` equivalent; strings `"true"`/`"false"`/`"yes"`, ints, `null` rejected) and **`allow_private_network: true` is rejected** by blueprint policy (`BROKER_ALLOW_PRIVATE_NETWORK` is `"false"` in blueprint — a per-target private-network grant is contradictory).
  - Completeness cross-check: inside `try/except Exception` (never raises uncaught out of `run_preflight`), calls `load_instance_config(rendered.config.instance_config)` and `build_broker_approved_targets(...)` from `render.py` to recompute the expected complete approved target set, and compares normalized `(host, sorted unique ports tuple, allow_load bool, allow_security bool)` lists (sorted, order-insensitive, exact set equality). `>64` declared valid hosts in `instance_config`, invalid/empty `instance_config`, or `0` expected targets also fail closed. Omitted single declared host, altered ports, added undeclared host, or added `allow_load`/`allow_security` flags all FAIL `broker.approved_targets`.
  - Failure reporting uses `offending_path = "$.blueprint.services.sandbox-broker.env.BROKER_APPROVED_TARGETS_JSON"` (or `$.config.instanceConfig.network_policy.egress_policies` for invalid/over-limit `instance_config`) and `offending_ref` `"BROKER_APPROVED_TARGETS_JSON"` / `"instance_config"` (fixed identifiers only — no host lists, target payloads, or secret values echoed; count-only numbers appear in safe messages).
- Broker enforcement note (`policy.ts:805`): broker allowlist gates RunSpec `target_url` hosts against `config.approvedTargets` when non-empty. Targets excluded by policy (e.g. `.railway.internal` app-under-test hosts in `egress-browser-test` policy) are not in the broker `target_url` allowlist; external public DNS egress targets from `InstanceConfig` (e.g. `pypi.org`, `files.pythonhosted.org`, `deb.debian.org`, `security.debian.org`, `pypi-proxy.synthetic.example`) are included. Pure-PRIVATE sandbox target configs that need `.railway.internal` `target_url` authorization require an explicit reviewed follow-up on broker target policy (not enabled here because private-network permissions stay off).

## 7. `InstanceConfig` JSON and `BlueprintConfig` additions

`BlueprintConfig` (`src/qaas/deployment/models.py`, camelCase aliases via `DeploymentModel` `to_camel`, `extra="forbid"`) adds:
- `instance_config: dict[str, Any] = Field(default_factory=dict)` -> alias `instanceConfig`
- `broker_approved_targets_json: str = ""` -> alias `brokerApprovedTargetsJson`
- `export_volume_size_mb: int = Field(default=1024, ge=256, le=1048576)` -> alias `exportVolumeSizeMb` (`RenderOptions.export_volume_size_mb` defaults to `1024` and populates it; `RenderOptions.image_signatures` defaults to `{}` and overrides `DEFAULT_IMAGE_SIGNATURES` additively)

Serialization rule for `instance_config` in `render_instance`:
`config.model_dump(mode="json", by_alias=True, exclude_unset=True)` (then round-trip validated with `load_instance_config`).
- `InstanceConfig` uses snake_case JSON keys (`instance_id`, `feature_flags`, `network_policy`, etc.; `by_alias=True` equals field names).
- **Why `exclude_unset=True` (neither plain dump nor `exclude_none=True`):**
  - Plain `model_dump(mode="json")` emits `null` for optional fields absent from input (e.g. `hosting.cluster_or_namespace: None`, `hosting.node_pools: None`, `EgressDestination.instance_id`/`project`), which `validate_contract("InstanceConfig", ...)` JSON Schema rejects (`expected type string/array, got null`).
  - `exclude_none=True` strips `null` from fields that ARE required keys in schema even though nullable (e.g. `inference_profile.chat_route` and `embedding_route` are listed in JSON Schema `required` with nullable type), so `exclude_none=True` fails with `missing required property`.
  - `exclude_unset=True` dumps **exactly the keys present in validated input** (including explicit `null` values that were explicitly present and omitting defaulted keys that were absent, which Pydantic/JSON Schema defaults restore identically). Verified to round-trip through both `load_instance_config` (JSON Schema + Pydantic) and `load_runtime_settings` across all valid `InstanceConfig` fixtures (`instance-consultancy-hosted.json`, `instance-client-hosted.json`, legacy `v1.0.0` fixture, OFS fixtures) with `keys match raw: True`.
- `railway.ts` `parseBlueprintConfig` validates `instanceConfig` is an object with `instance_id === cfg.instanceId`, `feature_flags.agent_authoring === false`, and `inference_profile.fallback_policy === "fail_closed"`; `requireBrokerApprovedTargets` mirrors broker `parseApprovedTargets` parity plus blueprint private-flag policy: accepts string or object entries, allowed keys only, `ports ?? [443]` default, `1..16` integer ports rejecting booleans, normalized host (`trim().toLowerCase().replace(/\.$/, "")`) checked with `isIpv4Literal` (4 decimal octets 0..255 without leading zeros, matching Python `ipaddress.ip_address` IPv4 rules) and `isBlueprintBrokerHostAllowed` (same 24 forbidden hosts, `metadata.*.google.internal`, and 7 forbidden suffixes as Python `is_valid_broker_approved_host` — now rejecting `api.railway.app`, `metadata.google.internal`, `.railway.app`, etc. directly in TS instead of relying on preflight), rejects non-boolean `allow_*` flags per broker (`!== undefined && typeof !== "boolean"`), and rejects `allow_private_network === true` (TS and Python preflight agree; blueprint is intentionally stricter than broker parser on `allow_private_network: true` because broker `loadConfig` alone accepts that field type while `BROKER_ALLOW_PRIVATE_NETWORK` is `"false"`). Note completeness vs `instance_config` is a preflight responsibility (`run_preflight`); `parseBlueprintConfig` validates JSON syntax/entry rules while preflight checks completeness.
- **`INFERENCE_ENABLED` runtime env is `"false"` unconditionally (M0/M1 invariant, R2 NB3):** `railway.ts` `disabledFlags` sets `INFERENCE_ENABLED: "false"` on **all 6 services** regardless of `cfg.inferenceEnabled` (`inference_profile.enabled`) or process env overrides. `parseBlueprintConfig` intentionally still allows `inferenceEnabled: true` (with `inferenceChatEndpoint`) so the committed AT-002-03 fixture `instance-client-inference.json` (`inference_profile.enabled: true`, `fallback_policy: "fail_closed"`) can be rendered and its configured client inference route evaluated by `run_preflight` / `check_inference_health`:
  - `check_inference_health` still reports `enabled: True`, `route_status: "fail_closed"`, `fallback_attempted: False`, `fallback_target: None`, `deterministic_execution_available: True` for an unreachable client inference endpoint, and `run_preflight` fails with `inference.fail_closed` (`status == "fail"`, `passed == False`) — AT-002-03 semantics and check IDs unchanged.
  - Preflight `runtime.instance_config` additionally requires `INFERENCE_ENABLED == "false"` on both `control-api` and `workflow-worker`, so tampered `service_env` with `INFERENCE_ENABLED="true"` fails preflight.
  - On `client_inference_config`, `load_runtime_settings` no longer fails on the `INFERENCE_ENABLED` env flag (`_check_disabled_flags` passes); it fails closed only on `_load_instance_config`'s `inference_profile.enabled` payload invariant (`inference must be disabled with fail_closed fallback in M0/M1`), as expected for an inference-enabled contract fixture in M0/M1. Swapping `QAAS_INSTANCE_CONFIG_JSON` to a disabled `InstanceConfig` (as in standard consultancy/client renders) builds `load_runtime_settings` cleanly — tested.
- `railway.ts` sets `QAAS_INSTANCE_CONFIG_JSON: JSON.stringify(cfg.instanceConfig)` and `QAAS_INSTANCE_ID: cfg.instanceId` on BOTH `control-api` and `workflow-worker` — `instanceConfig.instance_id` (snake_case key inside `InstanceConfig`) always equals `QAAS_INSTANCE_ID`, so `_load_instance_config` instance-match check (`config.instance_id == settings.instance_id`) passes. `InstanceConfig` contains only `secret://`/`vault://`/`env-ref://` secret references (plaintext secrets rejected by `assert_no_plaintext_secrets` and `collect_config_secret_refs` before render).

## 8. Evidence mode, export root volume, migrations order, and volume writability

### Evidence mode and S3

- `QAAS_EVIDENCE_MODE: "required"` is set on BOTH `control-api` and `workflow-worker`.
- Both services receive identical S3 bucket/endpoint/region/credential refs (`S3StorageConfig.from_env` keys above) so both can construct `S3BlobStore(S3StorageConfig.from_env(env))` on the same Railway `artifacts` bucket without local filesystem blob fallback.
- `QAAS_EXPORT_ROOT: "/evidence-exports"` is set **ONLY on `control-api`**, mounted to dedicated volume `volume("control-evidence-export")` (`volumeMounts: { "/evidence-exports": controlEvidenceExport }`, also added to `blueprintManifest.resources` as `volume.control-evidence-export` with `stateful: true`, `privileged: false`, `parent: "service.control-api"`, and grouped in `Data`).
- `QAAS_EXPORT_ROOT` is **omitted on `workflow-worker`** — worker performs evidence upload/finalize only, and `EvidenceService` with `export_root=None` keeps HTTP export/restore fail-closed (`403`) per contract §6/§8. Worker also has no `preDeploy` and no `healthcheck` HTTP path (`healthcheckTimeout` retained as before).

### Cold-start migration order and worker startup dependency

1. `control-api` `preDeploy` = `["python -m qaas.deployment.migrations"]` (unchanged string) and `deploy: { preDeployTimeoutSeconds: 600 }`.
   - `preDeployTimeoutSeconds` placement: real `railway@3.22.1` `normalizeDeploy` (`dist/iac/index.js:336-348`) spreads `...config.deploy` and maps `preDeploy` -> `preDeployCommand`, `start` -> `startCommand`, etc., and **does NOT map top-level `preDeployTimeoutSeconds`**. Real `DeployConfig` type includes `preDeployTimeoutSeconds?: number`. Setting `deploy: { preDeployTimeoutSeconds: 600 }` therefore works in real SDK (verified `service(...).deploy.preDeployTimeoutSeconds === 600` with real `index.js`) while `config.preDeploy` stays top-level for `render.py` `_enforce_resource_invariants`, `plan.py`, and tests.
   - `python -m qaas.deployment.migrations` uses venv `python` because `PATH` starts with `/app/.venv/bin` and Dockerfile sets `VIRTUAL_ENV=/app/.venv`.
   - Wave-1 migration chain (Author C contract §1): `0001_instance_baseline` -> `0002_orchestration` -> `0003_evidence`, single head, creating `public` orchestration tables and `evidence` schema tables (11 `EvidenceBase.metadata` tables) on **`qaas_app`** (same logical DB as `settings.database_url` — API/worker do NOT open a separate `qaas_evidence` connection for evidence in wave 1). Metadata upsert into `deployment_instance_metadata` runs when `QAAS_INSTANCE_ID` is set (it is set on `control-api` env). `migrations` connection settings use `PGHOST`/`PGPORT`/`PGUSER`/`PGPASSWORD` + `QAAS_DATABASE_NAME=qaas_app` (Author C's `build_database_url` hardening preserved).
2. `workflow-worker` has **no `preDeploy`** hook — it relies on migrations already applied by `control-api` `preDeploy` before activities read/write `orchestration_*` and `evidence` tables.
   - Worker `build_worker_runtime` validates `load_runtime_settings` and `load_broker_provider_config` before network I/O, then eagerly connects Temporal (`Client.connect` with `lazy=False`, 10s connect timeout) before polling activities. If Temporal is not yet reachable on clean install, worker startup fails fast and Railway restarts it per restart policy.
   - Railway does not inherently order cross-service deploys by `preDeploy` completion unless staged. Deploy backend / runbook clean-install staging order: `postgres` (and `artifacts` bucket credentials available) -> `temporal-server` (and `otel-collector`) -> `control-api` (`preDeploy` migrations must complete; rollout blocks on `preDeploy` success and `/healthz`) -> `workflow-worker` and `sandbox-broker`. On upgrades with existing schema, worker restarts converge via `preDeploy` schema idempotency; activities encountering transient DB readiness errors surface as activity errors/retries under Temporal rather than silent state corruption. Live cold-start ordering remains to be verified by QA on a clean project.

### Export volume writability prerequisite (explicit deployment requirement)

- `docker/control-api.Dockerfile` creates `/evidence-exports` and runs `chown -R 10001:10001 /evidence-exports` **before** `USER 10001`. Without a volume mount, uid 10001 owns the directory.
- **Caveat:** Railway mounts `volume.control-evidence-export` at `/evidence-exports` **over** the image directory. On first attach, Railway may initialize/mount the volume root as `root:root` with mode `0755` (not writable by uid `10001`). `EvidenceService` construction calls `export_root.mkdir(parents=True, exist_ok=True, mode=0o700)` which does not change ownership of an existing root-owned directory.
- Therefore it is an **explicit deployment prerequisite** that `/evidence-exports` be writable by uid `10001` before exports run:
  - Verify in live QA whether Railway's volume attachment preserves/chowns mount ownership for non-root `USER` containers; if mounted root-owned, perform a one-time root-owned volume initialization (`chown -R 10001:10001 /evidence-exports`, or run a one-off init deployment/job mounting `volume.control-evidence-export` that chowns and exits before returning control-api to `USER 10001`) — do not permanently run the API container as root (`USER 0`) just to work around mount ownership.
  - Until live QA confirms uid `10001` write access on `/evidence-exports`, do not claim export/restore live readiness (export/restore failing closed is safe; uploads to S3 and evidence bundle finalization do not require export root writes unless `export_root` is used by evidence service paths that call `mkdir` only).

## 9. `preflight.py` and `plan.py` boundaries / residuals

### `preflight.py` clean-install semantics (intentionally strict in wave 1)

- `preflight.py` destination checks were **not weakened**:
  - Cross-engagement ownership checks (`project.clean_or_owned`, `ownership.*`, foreign host tokens, `secret.ownership`, `token.scoped`, `token.isolation`), metadata/control host rejection (`is_forbidden_control_or_metadata_host`), and inference fail-closed checks remain unchanged and strict.
  - `internal.temporal` and `internal.telemetry` checks in `_check_destinations` still require `.railway.internal` suffix AND `backend.probe_destination(host, port, instance_id=...)` returning `reachable=True` and non-foreign `owner_instance_id`.
- Current behavior on backends:
  - `InMemoryRailwayBackend` (fake, offline): `probe_destination` returns `reachable=True` by default unless host is explicitly placed in `state.unavailable_hosts` or overridden via `set_destination`, so clean-install preflight passes offline and simulates post-deploy reachability.
  - `LiveRailwayBackend` today: every operation (including `get_workspace`, `probe_destination`) goes through `_blocked()` which calls `require_scoped_token()` (raising `MissingScopedTokenError` if absent) and then raises `DeploymentError` ("requires CTO-approved live qualification"). Live preflight/apply against real Railway is therefore blocked by design in wave 1 — not failing open and not silently weakened.
- Design for the future `LiveRailwayBackend` PR (documented, **not implemented** here):
  - **Pre-install phase (before services exist):** when `backend.get_project` returns `None` (clean install, not upgrade), `.railway.internal` service endpoints (`temporal-server.railway.internal:7233`, `otel-collector.railway.internal:4317`, `sandbox-broker.railway.internal:8080`, `control-api.railway.internal:8080`) cannot resolve/route yet because those Railway services do not exist yet. A live `probe_destination` doing direct TCP from the operator machine would both fail on non-existent services and fail because `.railway.internal` private DNS is only routable inside Railway's private network.
    - Pre-install checks for internal topology should validate **declarative topology + ownership**: `.railway.internal` suffix, expected ports, service names matching blueprint `service.*` names in the same engagement project, and zero foreign tokens; TCP reachability probes should run pre-install only against external pre-existing endpoints (hosting workspace API, external source/egress/inference endpoints), never weakening ownership/secret checks.
    - Distinguish `clean_install = project is None` from `upgrade = project is not None`: on `upgrade` to an already-deployed instance, keep live internal reachability checks (via private-network-capable probe) strict, or run them as post-deploy verification if topology is reconfigured.
  - **Post-deploy phase (after `apply_reviewed_plan` reaches deployment `SUCCESS`):**
    - Use Railway's own deployment `healthcheckPath` results (Railway healthchecks run inside Railway infrastructure — `/healthz` on `control-api` port 8080 and `sandbox-broker` port 8080) and an in-network probe (e.g. a broker exec/one-off task inside the project private network or a dedicated health endpoint) to verify `temporal-server.railway.internal:7233` TCP connect and `otel-collector.railway.internal:4317` OTLP TCP connect.
    - Note also `otel-collector` healthcheck mismatch: `railway.ts` sets `healthcheck: "/healthz"` while `OTELCOL_HEALTH_CHECK_PORT` is `13133` (`contrib` `health_check` extension serves `/` on `13133` by default; path is `/` unless configured with a `health_check` path). `DeployConfig` in `railway@3.22.1` supports `healthcheckPath` and `healthcheckTimeout` (no `healthcheckPort` field), so port-specific healthcheck path is not set via a non-existent IaC port option; revisit otel `start`/`healthcheck` config in a dedicated follow-up rather than weakening IaC types here.

### `plan.py` residuals (outside Author D ownership — not edited)

`src/qaas/deployment/plan.py` is not owned by Author D and was **not modified**. Two intentional offline `plan.py` assumptions diverge from live `railway.ts` node configs and need `plan.py` owner follow-up before live apply:

1. **`plan.py:61` hardcoded `healthcheck`:** `desired_resource_config` sets `"healthcheck": "/healthz" if name != "temporal-server" else None` for every non-temporal-server service — including `workflow-worker` (no HTTP server; `railway.ts` correctly omits `healthcheck` on worker) and `otel-collector` (`13133` collector health port vs `/healthz` path). Offline `plan.desired` and `rendered.graph` therefore differ on worker healthcheck (expected offline; real `railway config plan/apply` evaluates `railway.ts` directly, where worker has no `healthcheckPath`).
2. **`plan.py:83-89` volume `size_mb` fallback:** `size = cfg.broker_volume_size_mb if name == "broker-state" else cfg.postgres_volume_size_mb` maps `volume.control-evidence-export` to `postgres_volume_size_mb` (`10240` default) in offline `plan.desired`, whereas `railway.ts` sets `sizeMB: cfg.exportVolumeSizeMb` (`1024` default, configurable via `RenderOptions.export_volume_size_mb`). In `InMemoryRailwayBackend` both apply and later plan diffs use `plan.py` `desired_resource_config`, so offline `NO_OP` convergence and inventory tests pass (`test_lifecycle.py` green), but `plan.py` should be updated to `cfg.export_volume_size_mb if name == "control-evidence-export"` by its owner before live `LiveRailwayBackend` uses `plan.desired`.

Both `railway.ts` changes flow into `rendered.service_env` and `rendered.graph` through `render_instance` evaluating `railway.ts` via `.railway/testing/evaluate.mjs` with `QAAS_BLUEPRINT_CONFIG_JSON` — verified by tests comparing `plan.desired[f"service.{name}"]["env"] == rendered.service_env[name]` for `control-api`, `workflow-worker`, and `sandbox-broker`. `workflow-worker` still has no `RAILWAY_TOKEN` and `sandbox-broker` is the only holder of `RAILWAY_TOKEN` in both IaC `env` and `rendered.service_env`/`plan.desired`.
