# syntax=docker/dockerfile:1
# Pinned, minimal non-root image for the q2 durable team orchestrator.
# Includes Kimi 2.10.0, Node 22, Python/uv, git, GitHub CLI, and Lark CLI 1.0.101.
FROM node:22-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070

ENV DEBIAN_FRONTEND=noninteractive \
    NODE_ENV=production \
    Q2_STATE_DIR=/var/lib/q2 \
    Q2_REPOSITORY=shand-j/q2 \
    KIMI_CODE_HOME=/var/lib/q2/kimi \
    XDG_CONFIG_HOME=/var/lib/q2/config \
    KIMI_DISABLE_TELEMETRY=1 \
    KIMI_CODE_AGENT_SWARM_MAX_CONCURRENCY=12 \
    LARK_APP_ID=cli_abab0ccd05b8de27

# Install system dependencies: git, Python, pip, GitHub CLI, and curl for uv.
RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    python3 \
    python3-pip \
    gh \
    curl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Install uv via pip for a pinned, reproducible Python toolchain.
RUN pip3 install --no-cache-dir --break-system-packages uv==0.6.21

# Install Kimi Code CLI 2.10.0 and Lark CLI 1.0.101 globally.
RUN npm install -g \
    @moonshot-ai/kimi-code@2.10.0 \
    @larksuite/cli@1.0.101

# Create non-root runtime user and persistent state directory.
RUN groupadd -r q2 -g 1000 && \
    useradd -r -g q2 -u 1000 -d /var/lib/q2 -s /bin/bash q2 && \
    mkdir -p /var/lib/q2 /app && \
    chown -R q2:q2 /var/lib/q2 /app

WORKDIR /app

# Install service dependencies as root (image layer) then switch user.
COPY --chown=q2:q2 package.json package-lock.json* ./
RUN npm ci --omit=dev

# Copy and build application source.
COPY --chown=q2:q2 . .
RUN npm run build

USER q2:q2

# Persist orchestrator state on this volume mount.
VOLUME ["/var/lib/q2"]

EXPOSE 8080 8081

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD node -e "fetch('http://localhost:8080/healthz').then(r => r.ok ? process.exit(0) : process.exit(1)).catch(() => process.exit(1))"

ENTRYPOINT ["node", "dist/src/index.js"]
