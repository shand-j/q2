#!/bin/sh
# Trusted VM bootstrap: establish VM-level default-deny egress BEFORE dropping
# to an unprivileged, capability-stripped, no-new-privs runner.
# Fail closed (exit 78) if the firewall cannot be installed and verified.
set -eu

RUNNER_UID="${QAAS_RUNNER_UID:-10001}"
RUNNER_GID="${QAAS_RUNNER_GID:-10001}"
RULESET_PATH="${QAAS_EGRESS_RULESET_PATH:-/run/qaas/egress.nft}"
RUN_DIR="${QAAS_RUN_DIR:-/run/qaas}"
OUT_DIR="${QAAS_WORK_DIR:-$RUN_DIR/out}"
ARTIFACT_FS_MAX_MB="${QAAS_ARTIFACT_FS_MAX_MB:-64}"
READONLY_PATHS="${QAAS_READONLY_PATHS-/etc /usr /bin /sbin /lib /lib64}"
HOSTS_PIN_FILE="${QAAS_HOSTS_PIN_FILE:-}"

fail_closed() {
  echo "bootstrap-runner: FAIL_CLOSED: $*" >&2
  exit 78
}

[ -r "$RULESET_PATH" ] || fail_closed "missing egress ruleset at $RULESET_PATH"

CURRENT_UID=$(id -u)
if [ "$CURRENT_UID" -eq 0 ]; then
  command -v nft >/dev/null 2>&1 || fail_closed "nft binary missing in image"
  nft -f "$RULESET_PATH" || fail_closed "nft -f rejected ruleset"
else
  command -v nft >/dev/null 2>&1 || fail_closed "non-root bootstrap cannot verify nft binary"
fi

LOADED=$(nft list table inet qaas_egress 2>/dev/null) || fail_closed "qaas_egress table not active (need root + CAP_NET_ADMIN before drop)"
echo "$LOADED" | grep -q 'hook output' || fail_closed "qaas_egress output hook missing"
echo "$LOADED" | grep -q 'policy drop' || fail_closed "qaas_egress default policy is not drop"

if [ -n "$HOSTS_PIN_FILE" ] && [ -f "$HOSTS_PIN_FILE" ] && [ "$CURRENT_UID" -eq 0 ]; then
  cat "$HOSTS_PIN_FILE" >> /etc/hosts
  chown root:root /etc/hosts 2>/dev/null || true
  chmod 0644 /etc/hosts 2>/dev/null || true
fi

RO_VERIFIED=""
RO_SKIPPED=""
if [ "$CURRENT_UID" -eq 0 ] && [ -n "$READONLY_PATHS" ]; then
  for p in $READONLY_PATHS; do
    [ -d "$p" ] || continue
    if mount --bind "$p" "$p" 2>/dev/null && mount -o remount,bind,ro "$p" 2>/dev/null; then
      RO_VERIFIED="$RO_VERIFIED $p"
    else
      RO_SKIPPED="$RO_SKIPPED $p"
    fi
  done
fi

if [ "$CURRENT_UID" -eq 0 ]; then
  mkdir -p "$OUT_DIR"
  mount -t tmpfs -o "size=${ARTIFACT_FS_MAX_MB}m,uid=${RUNNER_UID},gid=${RUNNER_GID},mode=0700,nosuid,nodev" tmpfs "$OUT_DIR" 2>/dev/null || chmod 0777 "$OUT_DIR"
  if ! id "$RUNNER_UID" >/dev/null 2>&1; then
    if command -v useradd >/dev/null 2>&1; then
      groupadd -g "$RUNNER_GID" qaasrunner 2>/dev/null || true
      useradd -u "$RUNNER_UID" -g "$RUNNER_GID" -M -s /usr/sbin/nologin qaasrunner 2>/dev/null || true
    elif command -v adduser >/dev/null 2>&1; then
      addgroup -g "$RUNNER_GID" qaasrunner 2>/dev/null || true
      adduser -D -u "$RUNNER_UID" -G qaasrunner -s /sbin/nologin qaasrunner 2>/dev/null || true
    fi
  fi
  chown -R "$RUNNER_UID:$RUNNER_GID" "$OUT_DIR" 2>/dev/null || true
fi

[ "$#" -ge 1 ] || fail_closed "no runner command supplied"

cat > "$RUN_DIR/isolation.json" <<EOF
{"bootstrapUid":$CURRENT_UID,"runnerUid":$RUNNER_UID,"runnerGid":$RUNNER_GID,"readonlyVerified":"$(echo "$RO_VERIFIED" | sed 's/^ *//')","readonlySkipped":"$(echo "$RO_SKIPPED" | sed 's/^ *//')","rulesetPath":"$RULESET_PATH","networkMode":"${QAAS_NETWORK_MODE:-unknown}"}
EOF

if [ "$CURRENT_UID" -eq 0 ]; then
  exec setpriv \
    --reuid="$RUNNER_UID" \
    --regid="$RUNNER_GID" \
    --clear-groups \
    --no-new-privs \
    --inh-caps=-all \
    --amb-caps=-all \
    --bounding-set=-all \
    "$@"
fi

exec "$@"
