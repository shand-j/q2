#!/bin/sh
# qaas-broker-entrypoint-v1
# Runs as root only to prepare the dedicated broker volume and self-provision runtime assets,
# then drops permanently to uid/gid 1000 (node) via setpriv before starting the broker.
set -eu
umask 077

KEYRING_PATH="${BROKER_SIGNING_KEYS_PATH:-/data/keyring.json}"
PROFILE_DIR="${BROKER_PROFILE_DIR:-/data/profiles}"
STATE_PATH="${BROKER_STATE_PATH:-/data/broker-state.json}"
export BROKER_SIGNING_KEYS_PATH="$KEYRING_PATH"
export BROKER_PROFILE_DIR="$PROFILE_DIR"

cd /app

if [ "$(id -u)" = "0" ]; then
  mkdir -p /data
  STATE_DIR="$(dirname "$STATE_PATH")"
  if [ "$STATE_DIR" = "/data" ]; then
    # The broker-state volume is dedicated exclusively to broker (/data).
    # FileStateStore writes temp snapshots and lock dirs directly in STATE_DIR.
    chown 1000:1000 /data
  else
    mkdir -p "$STATE_DIR"
    chown 1000:1000 "$STATE_DIR"
  fi

  node /app/services/sandbox-broker/scripts/ensure-runtime-assets.mjs

  # Chown only broker-owned paths, never arbitrary unrelated paths.
  chown 1000:1000 "$KEYRING_PATH"
  chown -R 1000:1000 "$PROFILE_DIR"
  if [ -e "$STATE_PATH" ] && [ ! -L "$STATE_PATH" ]; then
    chown 1000:1000 "$STATE_PATH"
  fi
  LOCK_DIR="${STATE_PATH}.lock.d"
  if [ -d "$LOCK_DIR" ] && [ ! -L "$LOCK_DIR" ]; then
    chown -R 1000:1000 "$LOCK_DIR"
  fi
  STAGED_DIR="$STATE_DIR/staged-artifacts"
  if [ -d "$STAGED_DIR" ] && [ ! -L "$STAGED_DIR" ]; then
    chown -R 1000:1000 "$STAGED_DIR"
  fi

  if ! command -v setpriv >/dev/null 2>&1; then
    echo "broker-entrypoint: setpriv is required to drop privileges" >&2
    exit 70
  fi
  exec setpriv --reuid=1000 --regid=1000 --clear-groups node services/sandbox-broker/dist/src/index.js "$@"
fi

# Already non-root (for example uid/gid 1000): no chown or privilege drop required.
node /app/services/sandbox-broker/scripts/ensure-runtime-assets.mjs
exec node services/sandbox-broker/dist/src/index.js "$@"
