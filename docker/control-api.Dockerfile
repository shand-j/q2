# syntax=docker/dockerfile:1
# Build from the repository root:
#   docker build -f docker/control-api.Dockerfile .
# Base image is pinned by verified multi-arch OCI index digest (python:3.11-slim-bookworm).
FROM python:3.11-slim-bookworm@sha256:ef56ae98435cc40d8a27020b0b32a9941515acd5840f0fba34858bb34dd362d1

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    VIRTUAL_ENV=/app/.venv \
    PYTHONPATH=/app/src \
    UV_PYTHON=python3 \
    QAAS_DOCS_ROOT=/app/docs \
    PATH="/app/.venv/bin:${PATH}"

RUN pip install --no-cache-dir --disable-pip-version-check uv==0.13.16

WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
COPY contracts ./contracts
COPY docs ./docs
RUN uv sync --frozen --no-dev \
 && mkdir -p /evidence-exports \
 && chown -R 10001:10001 /evidence-exports \
 && groupadd --gid 10001 qaas \
 && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin qaas

USER 10001
EXPOSE 8080
CMD ["uvicorn", "qaas.api.main:app", "--host", "0.0.0.0", "--port", "8080"]
