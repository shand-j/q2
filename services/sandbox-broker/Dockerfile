# syntax=docker/dockerfile:1
# Build from the repository root:
#   docker build -f services/sandbox-broker/Dockerfile .
# Base image is pinned by multi-arch manifest digest (node:22-bookworm-slim).
FROM node:22-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070 AS build
WORKDIR /app
COPY package.json package-lock.json ./
COPY services/sandbox-broker/package.json services/sandbox-broker/package.json
RUN npm ci --workspace services/sandbox-broker --include-workspace-root --no-audit --no-fund
COPY services/sandbox-broker/tsconfig.json services/sandbox-broker/tsconfig.json
COPY services/sandbox-broker/src services/sandbox-broker/src
COPY services/sandbox-broker/test services/sandbox-broker/test
COPY services/sandbox-broker/scripts services/sandbox-broker/scripts
COPY services/sandbox-broker/Dockerfile services/sandbox-broker/.dockerignore services/sandbox-broker/
COPY contracts/v1 contracts/v1
COPY contracts/adapter-spi/v1 contracts/adapter-spi/v1
COPY scripts/contracts/verify_runspec_vector.mjs scripts/contracts/verify_runspec_vector.mjs
COPY tests/fixtures/contracts/valid/run-spec.json tests/fixtures/contracts/valid/run-spec.json
RUN npm run build --workspace services/sandbox-broker \
 && npm run test --workspace services/sandbox-broker \
 && node scripts/contracts/verify_runspec_vector.mjs

FROM node:22-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070 AS runtime
ENV NODE_ENV=production
ENV BROKER_PROFILE_DIR=/app/profiles/runners/v1
WORKDIR /app
COPY package.json package-lock.json ./
COPY services/sandbox-broker/package.json services/sandbox-broker/package.json
RUN npm ci --workspace services/sandbox-broker --include-workspace-root --omit=dev --no-audit --no-fund \
 && npm cache clean --force
COPY --from=build /app/services/sandbox-broker/dist/src services/sandbox-broker/dist/src
COPY services/sandbox-broker/profiles/runners/v1 services/sandbox-broker/profiles/runners/v1
COPY contracts/v1/*.json contracts/v1/
COPY contracts/adapter-spi/v1/*.json contracts/adapter-spi/v1/
RUN if find /app \( -iname '*synthetic*' -o -iname '*test-only*' -o -iname '*test-vectors*' -o -iname '*vector*' \) -print | grep -q .; then \
      echo "Forbidden synthetic key or profile material in runtime image (including vectors)" >&2; exit 1; \
    fi
USER node
EXPOSE 8080
CMD ["node", "services/sandbox-broker/dist/src/index.js"]
