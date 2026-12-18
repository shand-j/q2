#!/bin/sh
# Trusted VM bootstrap: establish VM-level default-deny egress AND block unprivileged
# user/mount namespaces BEFORE dropping to an unprivileged, capability-stripped,
# no-new-privs runner. Fail closed (exit 78) if either control cannot be enforced.
set -eu

RUNNER_UID="${QAAS_RUNNER_UID:-10001}"
RUNNER_GID="${QAAS_RUNNER_GID:-10001}"
RULESET_PATH="${QAAS_EGRESS_RULESET_PATH:-/run/qaas/egress.nft}"
RUN_DIR="${QAAS_RUN_DIR:-/run/qaas}"
OUT_DIR="${QAAS_WORK_DIR:-$RUN_DIR/out}"
ARTIFACT_FS_MAX_MB="${QAAS_ARTIFACT_FS_MAX_MB:-64}"
READONLY_PATHS="${QAAS_READONLY_PATHS-/etc /usr /bin /sbin /lib /lib64}"
HOSTS_PIN_FILE="${QAAS_HOSTS_PIN_FILE:-}"
SECCOMP_EXEC="${QAAS_SECCOMP_EXEC:-}"
SECCOMP_ALLOW_USERNS="${QAAS_SECCOMP_ALLOW_USERNS:-0}"

TMP_RULESET=""
ALLOW_FILE=""
cleanup_tmp() {
  if [ -n "$TMP_RULESET" ]; then
    rm -f "$TMP_RULESET" 2>/dev/null || true
    TMP_RULESET=""
  fi
  if [ -n "$ALLOW_FILE" ]; then
    rm -f "$ALLOW_FILE" 2>/dev/null || true
    ALLOW_FILE=""
  fi
}
trap cleanup_tmp EXIT
trap 'exit 78' HUP INT TERM

fail_closed() {
  echo "bootstrap-runner: FAIL_CLOSED: $*" >&2
  exit 78
}

[ -r "$RULESET_PATH" ] || fail_closed "missing egress ruleset at $RULESET_PATH"

CURRENT_UID=$(id -u)
NFT_LOG_SUPPORTED=0
if [ "$CURRENT_UID" -eq 0 ]; then
  command -v nft >/dev/null 2>&1 || fail_closed "nft binary missing in image"

  # Resolve bootstrap-allowed private targets as trusted root BEFORE default-deny drops DNS.
  if [ -n "${QAAS_BOOTSTRAP_ALLOW_TCP:-}" ]; then
    mkdir -p "$RUN_DIR" 2>/dev/null || true
    ALLOW_FILE=$(mktemp "$RUN_DIR/.allow-tcp.XXXXXX" 2>/dev/null) || fail_closed "could not allocate allow-tcp file"
    chmod 0600 "$ALLOW_FILE" 2>/dev/null || true
    for target in ${QAAS_BOOTSTRAP_ALLOW_TCP}; do
      t_host=${target%:*}
      t_port=${target##*:}
      case "$t_port" in (*[!0-9]*|"") fail_closed "invalid QAAS_BOOTSTRAP_ALLOW_TCP port in $target";; esac
      [ "$t_port" -ge 1 ] && [ "$t_port" -le 65535 ] || fail_closed "out-of-range port in $target"
      case "$t_host" in (*[!a-zA-Z0-9._-]*|"") fail_closed "invalid QAAS_BOOTSTRAP_ALLOW_TCP host in $target";; esac
      resolved=$(getent ahostsv4 "$t_host" 2>/dev/null | awk '{print $1}' | sort -u || true)
      [ -n "$resolved" ] || fail_closed "could not resolve bootstrap-allowed host $t_host inside VM"
      for ip in $resolved; do
        case "$ip" in (*[!0-9.]*|"") fail_closed "invalid resolved IPv4 for $t_host";; esac
        printf '%s %s %s\n' "$ip" "$t_host" "$t_port" >> "$ALLOW_FILE" || fail_closed "failed to stage bootstrap-allowed target"
      done
    done
  fi

  if printf 'add table inet qaas_probe\nadd chain inet qaas_probe c { type filter hook output priority 0; }\nadd rule inet qaas_probe c log prefix "probe: " drop\ndelete table inet qaas_probe\n' | nft -f - >/dev/null 2>&1; then
    NFT_LOG_SUPPORTED=1
  else
    nft delete table inet qaas_probe >/dev/null 2>&1 || true
  fi
  if [ "$NFT_LOG_SUPPORTED" -eq 1 ]; then
    nft -f "$RULESET_PATH" || fail_closed "nft -f rejected ruleset"
  else
    mkdir -p "$RUN_DIR" 2>/dev/null || true
    TMP_RULESET=$(mktemp "$RUN_DIR/.egress.counters.XXXXXX" 2>/dev/null) || fail_closed "could not allocate temporary ruleset file"
    chmod 0600 "$TMP_RULESET" 2>/dev/null || true
    sed -E -e 's/[[:space:]]*log prefix "[^"]*"//g' -e 's/\}[[:space:]]*\}/}\n}/g' "$RULESET_PATH" > "$TMP_RULESET" 2>/dev/null || fail_closed "failed to render counters-only ruleset"
    nft -c -f "$TMP_RULESET" >/dev/null 2>&1 || fail_closed "nft -c rejected counters-only ruleset"
    nft -f "$TMP_RULESET" || fail_closed "nft -f rejected ruleset (counters-only fallback)"
    rm -f "$TMP_RULESET" 2>/dev/null || true
    TMP_RULESET=""
  fi

  if [ -n "$ALLOW_FILE" ]; then
    while read -r ip t_host t_port; do
      [ -n "$ip" ] || continue
      nft add element inet qaas_egress allowed_tcp_v4 "{ $ip . $t_port }" 2>/dev/null || nft get element inet qaas_egress allowed_tcp_v4 "{ $ip . $t_port }" >/dev/null 2>&1 || fail_closed "failed to allow $ip:$t_port"
      if [ -n "$HOSTS_PIN_FILE" ] && ! grep -q "[[:space:]]$t_host\$" /etc/hosts 2>/dev/null; then
        echo "$ip $t_host" >> /etc/hosts
      fi
    done < "$ALLOW_FILE"
    rm -f "$ALLOW_FILE" 2>/dev/null || true
    ALLOW_FILE=""
  fi
else
  command -v nft >/dev/null 2>&1 || fail_closed "non-root bootstrap cannot verify nft binary"
fi

LOADED=$(nft -n list table inet qaas_egress 2>/dev/null) || fail_closed "qaas_egress table not active (need root + CAP_NET_ADMIN before drop)"
echo "$LOADED" | grep -q 'hook output' || fail_closed "qaas_egress output hook missing"
echo "$LOADED" | grep -q 'policy drop' || fail_closed "qaas_egress default policy is not drop"

append_hosts_pins() {
  pin_file="$1"
  [ -n "$pin_file" ] && [ -f "$pin_file" ] || return 0
  was_ro=0
  if [ ! -w /etc/hosts ]; then
    was_ro=1
    mount -o remount,bind,rw /etc/hosts 2>/dev/null || true
  fi
  while IFS= read -r line || [ -n "$line" ]; do
    [ -n "$line" ] || continue
    grep -qxF "$line" /etc/hosts 2>/dev/null || echo "$line" >> /etc/hosts
  done < "$pin_file"
  chown root:root /etc/hosts 2>/dev/null || true
  chmod 0644 /etc/hosts 2>/dev/null || true
  if [ "$was_ro" -eq 1 ]; then
    mount -o remount,bind,ro /etc/hosts 2>/dev/null || true
  fi
}

if [ "$CURRENT_UID" -eq 0 ]; then
  append_hosts_pins "$HOSTS_PIN_FILE"
fi

RO_VERIFIED=""
RO_SKIPPED=""
MAX_USER_NS="-1"
USERNS_ENFORCEMENT="none"
SECCOMP_ENABLED=0
PROC_SYS_LOCKED=0

if [ -z "$SECCOMP_EXEC" ]; then
  for candidate in "$RUN_DIR/seccomp-exec" /opt/qaas/seccomp-exec; do
    if [ -x "$candidate" ]; then
      SECCOMP_EXEC="$candidate"
      break
    fi
  done
fi

if [ "$CURRENT_UID" -eq 0 ]; then
  sysctl -w kernel.unprivileged_userns_clone=0 >/dev/null 2>&1 || true
  if [ -w /proc/sys/user/max_user_namespaces ]; then
    echo 0 > /proc/sys/user/max_user_namespaces 2>/dev/null || true
  fi
  MAX_USER_NS=$(cat /proc/sys/user/max_user_namespaces 2>/dev/null || echo "-1")

  if [ "$MAX_USER_NS" = "0" ]; then
    USERNS_ENFORCEMENT="sysctl"
    if mount --rbind /proc/sys /proc/sys 2>/dev/null && mount -o remount,bind,ro /proc/sys 2>/dev/null; then
      PROC_SYS_LOCKED=1
    fi
  elif [ "${QAAS_ALLOW_UNRESTRICTED_USERNS:-0}" = "1" ]; then
    USERNS_ENFORCEMENT="unrestricted-test-override"
  elif [ -n "$SECCOMP_EXEC" ] && [ -x "$SECCOMP_EXEC" ]; then
    USERNS_ENFORCEMENT="seccomp"
    SECCOMP_ENABLED=1
  else
    fail_closed "unprivileged user namespaces are enabled (user.max_user_namespaces=$MAX_USER_NS) and /proc/sys is read-only; provide QAAS_SECCOMP_EXEC (seccomp-exec) to block CLONE_NEWUSER/mount/umount2/pivot_root"
  fi

  if [ -n "$READONLY_PATHS" ]; then
    for p in $READONLY_PATHS; do
      [ -d "$p" ] || continue
      if mount --rbind "$p" "$p" 2>/dev/null && mount -o remount,bind,ro "$p" 2>/dev/null; then
        if [ "$p" = "/etc" ]; then
          for sub in /etc/hosts /etc/resolv.conf /etc/hostname; do
            [ -e "$sub" ] && mount -o remount,bind,ro "$sub" 2>/dev/null || true
          done
        fi
        RO_VERIFIED="$RO_VERIFIED $p"
      else
        RO_SKIPPED="$RO_SKIPPED $p"
      fi
    done
  fi

  if ! id "$RUNNER_UID" >/dev/null 2>&1; then
    if command -v useradd >/dev/null 2>&1; then
      groupadd -g "$RUNNER_GID" qaasrunner 2>/dev/null || true
      useradd -u "$RUNNER_UID" -g "$RUNNER_GID" -M -s /usr/sbin/nologin qaasrunner 2>/dev/null || true
    elif command -v adduser >/dev/null 2>&1; then
      addgroup -g "$RUNNER_GID" qaasrunner 2>/dev/null || true
      adduser -D -u "$RUNNER_UID" -G qaasrunner -s /sbin/nologin qaasrunner 2>/dev/null || true
    fi
  fi

  # Keep OUT_DIR on the VM root filesystem so Railway's SFTP server (/writeable/merged)
  # can read result.json and artifacts; guest-only mounts are invisible to host-side SFTP.
  mkdir -p "$OUT_DIR"
  chown "$RUNNER_UID:$RUNNER_GID" "$OUT_DIR" 2>/dev/null || true
  chmod 0700 "$OUT_DIR" 2>/dev/null || true

  SCRATCH_DIR="${QAAS_SCRATCH_DIR:-$RUN_DIR/scratch}"
  mkdir -p "$SCRATCH_DIR"
  mount -t tmpfs -o "size=${ARTIFACT_FS_MAX_MB}m,uid=${RUNNER_UID},gid=${RUNNER_GID},mode=0700,nosuid,nodev" tmpfs "$SCRATCH_DIR" 2>/dev/null || chmod 0777 "$SCRATCH_DIR"
  QAAS_SCRATCH_DIR="$SCRATCH_DIR"
  export QAAS_SCRATCH_DIR

  if [ -z "${QAAS_MAX_ARTIFACT_BYTES:-}" ]; then
    SAFE_ARTIFACT_BYTES=$(( (ARTIFACT_FS_MAX_MB * 1048576) / 2 ))
    if [ "$SAFE_ARTIFACT_BYTES" -lt 262144 ]; then
      SAFE_ARTIFACT_BYTES=262144
    fi
    QAAS_MAX_ARTIFACT_BYTES="$SAFE_ARTIFACT_BYTES"
    export QAAS_MAX_ARTIFACT_BYTES
  fi
else
  MAX_USER_NS=$(cat /proc/sys/user/max_user_namespaces 2>/dev/null || echo "-1")
  if [ "$MAX_USER_NS" != "0" ] && [ "${QAAS_ALLOW_UNRESTRICTED_USERNS:-0}" != "1" ]; then
    grep -q '^Seccomp:[[:space:]]*[12]' /proc/self/status 2>/dev/null || fail_closed "non-root bootstrap without user.max_user_namespaces=0 or active seccomp filter"
  fi
fi

[ "$#" -ge 1 ] || fail_closed "no runner command supplied"

cat > "$RUN_DIR/isolation.json" <<EOF
{"bootstrapUid":$CURRENT_UID,"runnerUid":$RUNNER_UID,"runnerGid":$RUNNER_GID,"nftLogSupported":$NFT_LOG_SUPPORTED,"maxUserNamespaces":$MAX_USER_NS,"usernsEnforcement":"$USERNS_ENFORCEMENT","procSysLocked":$PROC_SYS_LOCKED,"seccompEnabled":$SECCOMP_ENABLED,"readonlyVerified":"$(echo "$RO_VERIFIED" | sed 's/^ *//')","readonlySkipped":"$(echo "$RO_SKIPPED" | sed 's/^ *//')","rulesetPath":"$RULESET_PATH","networkMode":"${QAAS_NETWORK_MODE:-unknown}"}
EOF

if [ "$CURRENT_UID" -eq 0 ]; then
  HOME="${QAAS_RUNNER_HOME:-/tmp}"
  USER="qaasrunner"
  LOGNAME="qaasrunner"
  QAAS_RUNNER_UID="$RUNNER_UID"
  export HOME USER LOGNAME QAAS_RUNNER_UID

  if [ "$SECCOMP_ENABLED" -eq 1 ]; then
    if [ "$SECCOMP_ALLOW_USERNS" = "1" ]; then
      exec "$SECCOMP_EXEC" --allow-userns setpriv \
        --reuid="$RUNNER_UID" --regid="$RUNNER_GID" --clear-groups --no-new-privs \
        --inh-caps=-all --ambient-caps=-all --bounding-set=-all "$@"
    fi
    exec "$SECCOMP_EXEC" setpriv \
      --reuid="$RUNNER_UID" --regid="$RUNNER_GID" --clear-groups --no-new-privs \
      --inh-caps=-all --ambient-caps=-all --bounding-set=-all "$@"
  fi

  exec setpriv \
    --reuid="$RUNNER_UID" \
    --regid="$RUNNER_GID" \
    --clear-groups \
    --no-new-privs \
    --inh-caps=-all \
    --ambient-caps=-all \
    --bounding-set=-all \
    "$@"
fi

exec "$@"
