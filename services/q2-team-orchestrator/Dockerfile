# syntax=docker/dockerfile:1
# Pinned, minimal non-root image for the q2 durable team orchestrator.
# Includes Kimi 2.10.0, Node 24 (Kimi 2.10.0 requires >=24.15.0), Python/uv,
# git, GitHub CLI, and Lark CLI 1.0.101.

# ---------------------------------------------------------------------------
# Builder stage: compile TypeScript with dev dependencies.
# ---------------------------------------------------------------------------
FROM node:24-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8 AS builder

WORKDIR /build

# package-lock.json is managed at the workspace root, so npm install is used
# here because the image build context is the service directory.
COPY package.json ./
RUN npm install

COPY . .
RUN npm run build

# ---------------------------------------------------------------------------
# Runtime stage: minimal image with only production dependencies.
# ---------------------------------------------------------------------------
FROM node:24-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8

ENV DEBIAN_FRONTEND=noninteractive \
    NODE_ENV=production \
    HOME=/var/lib/q2 \
    Q2_STATE_DIR=/var/lib/q2 \
    Q2_REPOSITORY=shand-j/q2 \
    KIMI_CODE_HOME=/var/lib/q2/kimi \
    XDG_CONFIG_HOME=/var/lib/q2/config \
    KIMI_DISABLE_TELEMETRY=1 \
    KIMI_CODE_AGENT_SWARM_MAX_CONCURRENCY=12 \
    RAILWAY_RUN_UID=0

# Install system dependencies: git, Python, pip, GitHub CLI, and curl for uv.
RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    python3 \
    python3-pip \
    gh \
    gosu \
    curl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Install uv via the official pinned installer for a reproducible Python toolchain.
RUN curl -LsSf https://astral.sh/uv/0.13.16/install.sh | sh && \
    mv "$HOME/.local/bin/uv" /usr/local/bin/uv && \
    mv "$HOME/.local/bin/uvx" /usr/local/bin/uvx

# Install Kimi Code CLI 2.10.0 and Lark CLI 1.0.101 globally.
RUN npm install -g \
    @moonshot-ai/kimi-code@2.10.0 \
    @larksuite/cli@1.0.101

# Create non-root runtime user and persistent state directory.
RUN groupadd -r q2 -g 1001 && \
    useradd -r -g q2 -u 1001 -d /var/lib/q2 -s /bin/bash q2 && \
    mkdir -p /var/lib/q2 /app && \
    chown -R q2:q2 /var/lib/q2 /app

WORKDIR /app

COPY --chown=q2:q2 package.json ./
RUN npm install --omit=dev

COPY --chown=q2:q2 --from=builder /build/dist ./dist

# Portable gh wrapper backed by the renewable GitHub App token broker.
COPY --chown=q2:q2 bin ./bin
RUN chmod 0755 /app/bin/gh
ENV PATH=/app/bin:${PATH}

COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod +x /usr/local/bin/docker-entrypoint.sh

# Do not set USER here. The entrypoint starts as root so it can chown the
# Railway-supplied persistent volume, then drops to the q2 user before Node.
EXPOSE 8080 8081

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD node -e "fetch('http://localhost:8080/healthz').then(r => r.ok ? process.exit(0) : process.exit(1)).catch(() => process.exit(1))"

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
