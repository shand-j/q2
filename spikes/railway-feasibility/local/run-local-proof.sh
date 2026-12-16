#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SPIKE_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

cd "$SPIKE_ROOT"

if ! command -v docker >/dev/null 2>&1; then
  echo "docker is required for the local proof harness" >&2
  exit 69
fi
if ! docker info >/dev/null 2>&1; then
  echo "docker daemon is not reachable" >&2
  exit 69
fi

if [ ! -f dist/egress.js ]; then
  npm run build
fi

exec node local/run-local-proof.mjs
