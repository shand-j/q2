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
ETC_HOSTS="${QAAS_ETC_HOSTS_PATH:-/etc/hosts}"
ETC_DIR=$(dirname "$ETC_HOSTS")
STAGED_HOSTS="${QAAS_STAGED_HOSTS_PATH:-$RUN_DIR/hosts.staged}"
SECCOMP_EXEC="${QAAS_SECCOMP_EXEC:-}"
SECCOMP_ALLOW_USERNS="${QAAS_SECCOMP_ALLOW_USERNS:-0}"
RUNNER_MEMLOCK_BYTES="${QAAS_RUNNER_MEMLOCK_BYTES:-}"

TMP_RULESET=""
ALLOW_FILE=""
ALLOW_HOSTS_FILE=""
TMP_HOSTS=""
cleanup_tmp() {
  for tmp_f in "$TMP_RULESET" "$ALLOW_FILE" "$ALLOW_HOSTS_FILE" "$TMP_HOSTS"; do
    if [ -n "$tmp_f" ]; then
      rm -f "$tmp_f" 2>/dev/null || true
    fi
  done
  TMP_RULESET=""
  ALLOW_FILE=""
  ALLOW_HOSTS_FILE=""
  TMP_HOSTS=""
}
trap cleanup_tmp EXIT
trap 'exit 78' HUP INT TERM

fail_closed() {
  echo "bootstrap-runner: FAIL_CLOSED: $*" >&2
  exit 78
}

if [ -n "$RUNNER_MEMLOCK_BYTES" ]; then
  case "$RUNNER_MEMLOCK_BYTES" in (*[!0-9]*) fail_closed "invalid QAAS_RUNNER_MEMLOCK_BYTES: $RUNNER_MEMLOCK_BYTES";; esac
  [ "$RUNNER_MEMLOCK_BYTES" -gt 0 ] && [ "$RUNNER_MEMLOCK_BYTES" -le 1073741824 ] || fail_closed "out-of-range QAAS_RUNNER_MEMLOCK_BYTES: $RUNNER_MEMLOCK_BYTES"
  command -v prlimit >/dev/null 2>&1 || fail_closed "prlimit binary missing (required for QAAS_RUNNER_MEMLOCK_BYTES)"
fi

# stage_hosts_pins <target_hosts> <staged_hosts> <pin_file> [extra_pin_file]
# Merges missing exact pin lines (deduplicated) into a root-owned 0644 staged file
# and bind-mounts it read-only over target_hosts. Never remounts /etc or the
# underlying hosts file writable and never appends to target_hosts directly.
stage_hosts_pins() {
  target_hosts="$1"
  staged_hosts="$2"
  pin_file="$3"
  extra_pin_file="${4:-}"

  staged_dir=$(dirname "$staged_hosts")
  mkdir -p "$staged_dir" 2>/dev/null || fail_closed "cannot create staged hosts directory $staged_dir"

  TMP_HOSTS=$(mktemp "${staged_hosts}.tmp.XXXXXX" 2>/dev/null) || fail_closed "could not allocate staged hosts temp file"
  if [ -f "$staged_hosts" ]; then
    cat "$staged_hosts" > "$TMP_HOSTS" 2>/dev/null || fail_closed "could not read staged hosts $staged_hosts"
  elif [ -f "$target_hosts" ]; then
    cat "$target_hosts" > "$TMP_HOSTS" 2>/dev/null || fail_closed "could not read $target_hosts"
  fi
  if [ -s "$TMP_HOSTS" ] && [ -n "$(tail -c 1 "$TMP_HOSTS" 2>/dev/null)" ]; then
    printf '\n' >> "$TMP_HOSTS" || fail_closed "failed to terminate staged hosts line"
  fi

  for pf in "$pin_file" "$extra_pin_file"; do
    [ -n "$pf" ] && [ -f "$pf" ] || continue
    while IFS= read -r line || [ -n "$line" ]; do
      line=$(printf '%s' "$line" | tr -d '\r')
      [ -n "$line" ] || continue
      grep -qxF -e "$line" "$TMP_HOSTS" 2>/dev/null || printf '%s\n' "$line" >> "$TMP_HOSTS" || fail_closed "failed to append host pin to staged hosts"
    done < "$pf"
  done

  # Update staged file in place (same inode, no rename) so an existing bind mount
  # on target_hosts immediately reflects new pins without remounting writable.
  cat "$TMP_HOSTS" > "$staged_hosts" 2>/dev/null || fail_closed "could not write staged hosts $staged_hosts"
  rm -f "$TMP_HOSTS" 2>/dev/null || true
  TMP_HOSTS=""
  chown root:root "$staged_hosts" 2>/dev/null || true
  chmod 0644 "$staged_hosts" || fail_closed "could not set 0644 on $staged_hosts"

  if [ ! -e "$target_hosts" ]; then
    : > "$target_hosts" 2>/dev/null || fail_closed "missing hosts mountpoint $target_hosts"
  fi
  target_id=$(stat -L -c '%d:%i' "$target_hosts" 2>/dev/null || true)
  staged_id=$(stat -L -c '%d:%i' "$staged_hosts" 2>/dev/null || true)
  [ -n "$staged_id" ] || fail_closed "could not stat staged hosts $staged_hosts"
  if [ "$target_id" != "$staged_id" ]; then
    mount --bind "$staged_hosts" "$target_hosts" || fail_closed "failed to bind-mount staged hosts over $target_hosts"
  fi
  mount -o remount,bind,ro "$target_hosts" || fail_closed "failed to remount $target_hosts read-only"

  for pf in "$pin_file" "$extra_pin_file"; do
    [ -n "$pf" ] && [ -f "$pf" ] || continue
    while IFS= read -r line || [ -n "$line" ]; do
      line=$(printf '%s' "$line" | tr -d '\r')
      [ -n "$line" ] || continue
      grep -qxF -e "$line" "$target_hosts" 2>/dev/null || fail_closed "staged host pin missing from $target_hosts: $line"
    done < "$pf"
  done
}

[ -r "$RULESET_PATH" ] || fail_closed "missing egress ruleset at $RULESET_PATH"

CURRENT_UID=$(id -u)
NFT_LOG_SUPPORTED=0
if [ "$CURRENT_UID" -eq 0 ]; then
  command -v nft >/dev/null 2>&1 || fail_closed "nft binary missing in image"
  mkdir -p "$RUN_DIR" 2>/dev/null || fail_closed "could not create run dir $RUN_DIR"

  # Resolve bootstrap-allowed private targets as trusted root BEFORE applying policy drop.
  # On repeat bootstrap (policy drop already active) uid=0 eth0 exemption and/or existing
  # /etc/hosts pins allow getent resolution before nft -f reloads the base ruleset.
  if [ -n "${QAAS_BOOTSTRAP_ALLOW_TCP:-}" ]; then
    ALLOW_FILE=$(mktemp "$RUN_DIR/.allow-tcp.XXXXXX" 2>/dev/null) || fail_closed "could not allocate allow-tcp file"
    ALLOW_HOSTS_FILE=$(mktemp "$RUN_DIR/.allow-hosts.XXXXXX" 2>/dev/null) || fail_closed "could not allocate allow-hosts file"
    chmod 0600 "$ALLOW_FILE" "$ALLOW_HOSTS_FILE" 2>/dev/null || true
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
        printf '%s %s\n' "$ip" "$t_host" >> "$ALLOW_HOSTS_FILE" || fail_closed "failed to stage bootstrap-allowed host pin"
      done
    done
  fi

  # Stage pins into root-owned hosts.staged and bind-mount read-only over /etc/hosts
  # (works whether /etc/hosts is currently writable or already read-only). Stale pins
  # alone grant no egress because nft default policy drop and @private_v4 still apply.
  stage_hosts_pins "$ETC_HOSTS" "$STAGED_HOSTS" "$HOSTS_PIN_FILE" "${ALLOW_HOSTS_FILE:-}"

  # Verify getent ahostsv4 resolves every allowed target via the staged hosts pins BEFORE nft -f.
  if [ -n "$ALLOW_FILE" ]; then
    while read -r ip t_host t_port; do
      [ -n "$ip" ] || continue
      post_stage_ips=$(getent ahostsv4 "$t_host" 2>/dev/null | awk '{print $1}' || true)
      [ -n "$post_stage_ips" ] || fail_closed "getent ahostsv4 failed for $t_host after staging /etc/hosts pins"
      printf '%s\n' "$post_stage_ips" | grep -qxF "$ip" || fail_closed "staged pin $ip for $t_host not returned by getent ahostsv4 before nft -f"
    done < "$ALLOW_FILE"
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
    done < "$ALLOW_FILE"
    rm -f "$ALLOW_FILE" 2>/dev/null || true
    ALLOW_FILE=""
    rm -f "$ALLOW_HOSTS_FILE" 2>/dev/null || true
    ALLOW_HOSTS_FILE=""
  fi
else
  command -v nft >/dev/null 2>&1 || fail_closed "non-root bootstrap cannot verify nft binary"
fi

LOADED=$(nft -n list table inet qaas_egress 2>/dev/null) || fail_closed "qaas_egress table not active (need root + CAP_NET_ADMIN before drop)"
echo "$LOADED" | grep -q 'hook output' || fail_closed "qaas_egress output hook missing"
echo "$LOADED" | grep -q 'policy drop' || fail_closed "qaas_egress default policy is not drop"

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
        if [ "$p" = "/etc" ] || [ "$p" = "$ETC_DIR" ]; then
          for sub in "$ETC_HOSTS" "$ETC_DIR/resolv.conf" "$ETC_DIR/hostname"; do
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
  mkdir -p "$SCRATCH_DIR" || fail_closed "cannot create scratch dir $SCRATCH_DIR"
  if ! mountpoint -q "$SCRATCH_DIR" 2>/dev/null; then
    mount -t tmpfs -o "size=${ARTIFACT_FS_MAX_MB}m,uid=${RUNNER_UID},gid=${RUNNER_GID},mode=0700,nosuid,nodev" tmpfs "$SCRATCH_DIR" 2>/dev/null || fail_closed "failed to mount scratch tmpfs at $SCRATCH_DIR"
  fi
  chown "$RUNNER_UID:$RUNNER_GID" "$SCRATCH_DIR" 2>/dev/null || true
  chmod 0700 "$SCRATCH_DIR" 2>/dev/null || fail_closed "failed to set 0700 on scratch dir $SCRATCH_DIR"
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
{"bootstrapUid":$CURRENT_UID,"execId":"${QAAS_EXEC_ID:-}","runnerUid":$RUNNER_UID,"runnerGid":$RUNNER_GID,"runnerMemlockBytes":${RUNNER_MEMLOCK_BYTES:-0},"nftLogSupported":$NFT_LOG_SUPPORTED,"maxUserNamespaces":$MAX_USER_NS,"usernsEnforcement":"$USERNS_ENFORCEMENT","procSysLocked":$PROC_SYS_LOCKED,"seccompEnabled":$SECCOMP_ENABLED,"readonlyVerified":"$(echo "$RO_VERIFIED" | sed 's/^ *//')","readonlySkipped":"$(echo "$RO_SKIPPED" | sed 's/^ *//')","rulesetPath":"$RULESET_PATH","networkMode":"${QAAS_NETWORK_MODE:-unknown}"}
EOF

if [ "$CURRENT_UID" -eq 0 ]; then
  HOME="${QAAS_RUNNER_HOME:-/tmp}"
  USER="qaasrunner"
  LOGNAME="qaasrunner"
  QAAS_RUNNER_UID="$RUNNER_UID"
  export HOME USER LOGNAME QAAS_RUNNER_UID

  set -- setpriv \
    --reuid="$RUNNER_UID" \
    --regid="$RUNNER_GID" \
    --clear-groups \
    --no-new-privs \
    --inh-caps=-all \
    --ambient-caps=-all \
    --bounding-set=-all \
    "$@"

  if [ "$SECCOMP_ENABLED" -eq 1 ]; then
    if [ "$SECCOMP_ALLOW_USERNS" = "1" ]; then
      set -- "$SECCOMP_EXEC" --allow-userns "$@"
    else
      set -- "$SECCOMP_EXEC" "$@"
    fi
  fi

  # Opt-in RLIMIT_MEMLOCK raise (still hard-capped by cgroup memory.max) so memory-ceiling
  # probes can pin pages with mlockall() and hit deterministic OOM instead of zram reclaim stalls.
  if [ -n "$RUNNER_MEMLOCK_BYTES" ]; then
    exec prlimit --memlock="$RUNNER_MEMLOCK_BYTES" -- "$@"
  fi
  exec "$@"
fi

exec "$@"
