#!/bin/sh
# POSIX-sh bounded exec supervisor: exact exit code, process-group + runner-UID TERM->KILL deadline,
# detached (setsid/daemon) process reaping on cancel/timeout/exit, signal-forwarding/cleanup traps,
# per-stream bounded capture without SIGPIPE, disk-bounded artifact capture (ENOSPC-safe result.json),
# and actual byte counts.
set -u

TIMEOUT_SEC="${QAAS_TIMEOUT_SEC:-120}"
KILL_AFTER_SEC="${QAAS_KILL_AFTER_SEC:-5}"
MAX_OUTPUT_BYTES="${QAAS_MAX_OUTPUT_BYTES:-65536}"
MAX_ARTIFACT_BYTES="${QAAS_MAX_ARTIFACT_BYTES:-8388608}"
WORK_DIR="${QAAS_WORK_DIR:-/run/qaas/out}"
SCRATCH_DIR="${QAAS_SCRATCH_DIR:-$WORK_DIR}"
RESULT_PATH="${QAAS_RESULT_PATH:-$WORK_DIR/result.json}"

if [ "$#" -lt 1 ]; then
  echo "usage: run-bounded.sh <command> [args...]" >&2
  exit 64
fi

if [ "$MAX_ARTIFACT_BYTES" -lt 4096 ] 2>/dev/null; then
  MAX_ARTIFACT_BYTES=4096
fi

KILL_AFTER_MS=$(awk -v s="$KILL_AFTER_SEC" 'BEGIN { if (s ~ /^[0-9]+([.][0-9]+)?$/) printf "%d", s * 1000; else print 5000 }')

mkdir -p "$WORK_DIR" "$SCRATCH_DIR" || { echo "run-bounded: cannot create $WORK_DIR or $SCRATCH_DIR" >&2; exit 70; }
rm -f "$RESULT_PATH" "$WORK_DIR/result.json" "$WORK_DIR/stdout.captured" "$WORK_DIR/stderr.captured" 2>/dev/null || true
FIFO_OUT="$SCRATCH_DIR/.stdout.raw.fifo"
FIFO_ERR="$SCRATCH_DIR/.stderr.raw.fifo"
FIFO_OUT_FULL="$SCRATCH_DIR/.stdout.full.fifo"
FIFO_ERR_FULL="$SCRATCH_DIR/.stderr.full.fifo"
FIFO_OUT_BOUND="$SCRATCH_DIR/.stdout.bound.fifo"
FIFO_ERR_BOUND="$SCRATCH_DIR/.stderr.bound.fifo"
rm -f "$FIFO_OUT" "$FIFO_ERR" "$FIFO_OUT_FULL" "$FIFO_ERR_FULL" "$FIFO_OUT_BOUND" "$FIFO_ERR_BOUND"
mkfifo "$FIFO_OUT" "$FIFO_ERR" "$FIFO_OUT_FULL" "$FIFO_ERR_FULL" "$FIFO_OUT_BOUND" "$FIFO_ERR_BOUND" || exit 70

START_MS=$(date +%s%3N 2>/dev/null || echo 0)
SELF_PID=$$
SUPERVISOR_UID=$(id -u 2>/dev/null || echo 0)
REAP_UID="${QAAS_RUNNER_UID:-$SUPERVISOR_UID}"
UID_SWEEP_ENABLED=1
if [ "$REAP_UID" = "0" ] && [ "${QAAS_ALLOW_ROOT_UID_SWEEP:-0}" != "1" ]; then
  UID_SWEEP_ENABLED=0
  echo "run-bounded: WARNING running as uid=0; UID-wide detached-process reaping disabled (use bootstrap-runner.sh)" >&2
fi
BASELINE_PIDS=" $$ "
if [ "$UID_SWEEP_ENABLED" -eq 1 ]; then
  EXISTING_RUNNER_PIDS=$(awk -v uid="$REAP_UID" '/^Uid:/ { if ($2 == uid || $3 == uid || $4 == uid) { split(FILENAME, p, "/"); printf "%s ", p[3] } }' /proc/[0-9]*/status 2>/dev/null || true)
  BASELINE_PIDS="$BASELINE_PIDS $EXISTING_RUNNER_PIDS "
fi
CHILD_PID=""
READER_OUT_PID=""
READER_ERR_PID=""
ESCALATOR_PID=""
WATCHDOG_PID=""
TIMEOUT_FLAG="$SCRATCH_DIR/.deadline-expired"
rm -f "$TIMEOUT_FLAG" 2>/dev/null || true
RESULT_WRITTEN=0
CANCELLED=0
CANCEL_RC=0
CANCEL_START_MS=0

get_self_pid() {
  GOT_SELF_PID=""
  while read -r gs_key gs_val gs_rest; do
    if [ "$gs_key" = "Pid:" ]; then
      GOT_SELF_PID="$gs_val"
      break
    fi
  done < /proc/self/status 2>/dev/null || true
}

add_descendants() {
  for ad_root in "$@"; do
    [ -n "$ad_root" ] || continue
    for ad_child in $(cat "/proc/$ad_root/task/$ad_root/children" 2>/dev/null || true); do
      case "$excluded" in *" $ad_child "*) continue ;; esac
      excluded="$excluded $ad_child "
      add_descendants "$ad_child"
    done
  done
}

build_excluded_pids() {
  get_self_pid
  excluded=" 1 $GOT_SELF_PID $SELF_PID $PPID $BASELINE_PIDS $READER_OUT_PID $READER_ERR_PID $ESCALATOR_PID $WATCHDOG_PID "
  be_p="$SELF_PID"
  while [ -n "$be_p" ] && [ "$be_p" -gt 1 ] 2>/dev/null; do
    case "$excluded" in *" $be_p "*) ;; *) excluded="$excluded $be_p " ;; esac
    be_p=$(awk '/^PPid:/ {print $2}' "/proc/$be_p/status" 2>/dev/null || echo 1)
  done
  for be_c in $(cat "/proc/$SELF_PID/task/$SELF_PID/children" 2>/dev/null || true); do
    if [ "$be_c" != "$CHILD_PID" ]; then
      case "$excluded" in *" $be_c "*) ;; *) excluded="$excluded $be_c " ;; esac
    fi
  done
  add_descendants "$READER_OUT_PID" "$READER_ERR_PID" "$ESCALATOR_PID" "$WATCHDOG_PID"
}

list_runner_pids() {
  awk -v uid="$1" '
    /^State:/ { state = $2 }
    /^Uid:/ {
      if ($2 == uid || $3 == uid || $4 == uid) {
        if (state != "Z" && state != "X") {
          split(FILENAME, parts, "/")
          printf "%s ", parts[3]
        }
      }
    }
  ' /proc/[0-9]*/status 2>/dev/null || true
}

pid_is_live_runner() {
  [ -r "/proc/$1/status" ] || return 1
  pil_state=$(awk '/^State:/ {print $2}' "/proc/$1/status" 2>/dev/null || echo Z)
  case "$pil_state" in ""|Z|X) return 1 ;; esac
  return 0
}

has_runner_processes() {
  if [ "$UID_SWEEP_ENABLED" -eq 1 ]; then
    build_excluded_pids
    hrp_candidates=$(list_runner_pids "$REAP_UID")
    for hrp_pid in $hrp_candidates; do
      case "$excluded" in *" $hrp_pid "*) continue ;; esac
      pid_is_live_runner "$hrp_pid" || continue
      return 0
    done
    return 1
  fi
  for hrp_c in $(cat "/proc/$CHILD_PID/task/$CHILD_PID/children" 2>/dev/null || true); do
    pid_is_live_runner "$hrp_c" && return 0
  done
  return 1
}

signal_runner_processes() {
  srp_sig="$1"
  if [ "$UID_SWEEP_ENABLED" -eq 1 ]; then
    srp_pass=0
    while [ "$srp_pass" -lt 5 ]; do
      srp_pass=$((srp_pass + 1))
      build_excluded_pids
      srp_candidates=$(list_runner_pids "$REAP_UID")
      srp_killed=0
      for srp_pid in $srp_candidates; do
        case "$excluded" in *" $srp_pid "*) continue ;; esac
        pid_is_live_runner "$srp_pid" || continue
        kill "-$srp_sig" "$srp_pid" 2>/dev/null || true
        srp_killed=1
      done
      [ "$srp_killed" -eq 0 ] && break
      [ "$srp_sig" = "KILL" ] || break
    done
  fi
  for srp_root in "$CHILD_PID"; do
    [ -n "$srp_root" ] || continue
    for srp_child in $(cat "/proc/$srp_root/task/$srp_root/children" 2>/dev/null || true); do
      kill "-$srp_sig" -- "-$srp_child" 2>/dev/null || kill "-$srp_sig" "$srp_child" 2>/dev/null || true
    done
  done
}

kill_tree() {
  signal_runner_processes KILL
  for kt_pid in "$CHILD_PID" "$READER_OUT_PID" "$READER_ERR_PID" "$ESCALATOR_PID" "$WATCHDOG_PID"; do
    [ -n "$kt_pid" ] || continue
    for kt_child in $(cat "/proc/$kt_pid/task/$kt_pid/children" 2>/dev/null || true); do
      kill -KILL -- "-$kt_child" 2>/dev/null || kill -KILL "$kt_child" 2>/dev/null || true
    done
    kill -KILL "$kt_pid" 2>/dev/null || true
  done
}

write_result() {
  [ "$RESULT_WRITTEN" -eq 0 ] || return 0
  RESULT_WRITTEN=1

  END_MS=$(date +%s%3N 2>/dev/null || echo 0)
  DURATION_MS=$((END_MS - START_MS))
  if [ "$DURATION_MS" -lt 0 ] 2>/dev/null; then DURATION_MS=0; fi

  STDOUT_HEAD_BYTES=$(wc -c < "$SCRATCH_DIR/stdout.head" 2>/dev/null | tr -d ' ' || echo 0)
  STDERR_HEAD_BYTES=$(wc -c < "$SCRATCH_DIR/stderr.head" 2>/dev/null | tr -d ' ' || echo 0)
  STDOUT_FULL_STORED=$(wc -c < "$WORK_DIR/stdout.full" 2>/dev/null | tr -d ' ' || echo 0)
  STDERR_FULL_STORED=$(wc -c < "$WORK_DIR/stderr.full" 2>/dev/null | tr -d ' ' || echo 0)
  : "${STDOUT_HEAD_BYTES:=0}" "${STDERR_HEAD_BYTES:=0}" "${STDOUT_FULL_STORED:=0}" "${STDERR_FULL_STORED:=0}"

  TRUNCATED_OUT=0
  if [ "$STDOUT_HEAD_BYTES" -gt "$MAX_OUTPUT_BYTES" ] 2>/dev/null; then
    TRUNCATED_OUT=1
    head -c "$MAX_OUTPUT_BYTES" "$SCRATCH_DIR/stdout.head" > "$WORK_DIR/stdout.captured" 2>/dev/null || true
  else
    cp "$SCRATCH_DIR/stdout.head" "$WORK_DIR/stdout.captured" 2>/dev/null || : > "$WORK_DIR/stdout.captured" 2>/dev/null || true
  fi

  TRUNCATED_ERR=0
  if [ "$STDERR_HEAD_BYTES" -gt "$MAX_OUTPUT_BYTES" ] 2>/dev/null; then
    TRUNCATED_ERR=1
    head -c "$MAX_OUTPUT_BYTES" "$SCRATCH_DIR/stderr.head" > "$WORK_DIR/stderr.captured" 2>/dev/null || true
  else
    cp "$SCRATCH_DIR/stderr.head" "$WORK_DIR/stderr.captured" 2>/dev/null || : > "$WORK_DIR/stderr.captured" 2>/dev/null || true
  fi

  ARTIFACT_TRUNCATED_OUT=0
  if [ "$STDOUT_FULL_STORED" -gt "$MAX_ARTIFACT_BYTES" ] 2>/dev/null; then
    ARTIFACT_TRUNCATED_OUT=1
    head -c "$MAX_ARTIFACT_BYTES" "$WORK_DIR/stdout.full" > "$WORK_DIR/.stdout.full.trim" 2>/dev/null && mv "$WORK_DIR/.stdout.full.trim" "$WORK_DIR/stdout.full" 2>/dev/null || true
  fi
  ARTIFACT_TRUNCATED_ERR=0
  if [ "$STDERR_FULL_STORED" -gt "$MAX_ARTIFACT_BYTES" ] 2>/dev/null; then
    ARTIFACT_TRUNCATED_ERR=1
    head -c "$MAX_ARTIFACT_BYTES" "$WORK_DIR/stderr.full" > "$WORK_DIR/.stderr.full.trim" 2>/dev/null && mv "$WORK_DIR/.stderr.full.trim" "$WORK_DIR/stderr.full" 2>/dev/null || true
  fi

  STDOUT_CAPTURED_BYTES=$(wc -c < "$WORK_DIR/stdout.captured" 2>/dev/null | tr -d ' ' || echo 0)
  STDERR_CAPTURED_BYTES=$(wc -c < "$WORK_DIR/stderr.captured" 2>/dev/null | tr -d ' ' || echo 0)
  STDOUT_FULL_BYTES=$(wc -c < "$WORK_DIR/stdout.full" 2>/dev/null | tr -d ' ' || echo 0)
  STDERR_FULL_BYTES=$(wc -c < "$WORK_DIR/stderr.full" 2>/dev/null | tr -d ' ' || echo 0)
  : "${STDOUT_CAPTURED_BYTES:=0}" "${STDERR_CAPTURED_BYTES:=0}" "${STDOUT_FULL_BYTES:=0}" "${STDERR_FULL_BYTES:=0}"

  TIMED_OUT=0
  if [ "$CANCELLED" -eq 0 ] && [ "${TIMEOUT_SEC:-0}" -gt 0 ] 2>/dev/null; then
    if [ "$CHILD_RC" -eq 124 ] || [ -f "$TIMEOUT_FLAG" ]; then
      TIMED_OUT=1
    fi
  fi

  TRUNCATED=0
  if [ "$TRUNCATED_OUT" -eq 1 ] || [ "$TRUNCATED_ERR" -eq 1 ]; then
    TRUNCATED=1
  fi
  ARTIFACT_TRUNCATED=0
  if [ "$ARTIFACT_TRUNCATED_OUT" -eq 1 ] || [ "$ARTIFACT_TRUNCATED_ERR" -eq 1 ]; then
    ARTIFACT_TRUNCATED=1
  fi

  NO_NEW_PRIVS=$(awk '/^NoNewPrivs:/ {print $2}' /proc/self/status 2>/dev/null || echo unknown)
  CAP_EFF=$(awk '/^CapEff:/ {print $2}' /proc/self/status 2>/dev/null || echo unknown)
  CAP_BND=$(awk '/^CapBnd:/ {print $2}' /proc/self/status 2>/dev/null || echo unknown)
  UID_NOW=$(id -u)

  rm -f "$FIFO_OUT" "$FIFO_ERR" "$FIFO_OUT_FULL" "$FIFO_ERR_FULL" "$FIFO_OUT_BOUND" "$FIFO_ERR_BOUND" "$TIMEOUT_FLAG" 2>/dev/null || true

  RESULT_TMP="${RESULT_PATH}.tmp.$$"
  rm -f "$RESULT_TMP" 2>/dev/null || true
  if cat > "$RESULT_TMP" 2>/dev/null <<EOF
{"execId":"${QAAS_EXEC_ID:-}","exitCode":$CHILD_RC,"timedOut":$([ "$TIMED_OUT" -eq 1 ] && echo true || echo false),"cancelled":$([ "$CANCELLED" -eq 1 ] && echo true || echo false),"truncated":$([ "$TRUNCATED" -eq 1 ] && echo true || echo false),"stdoutTruncated":$([ "$TRUNCATED_OUT" -eq 1 ] && echo true || echo false),"stderrTruncated":$([ "$TRUNCATED_ERR" -eq 1 ] && echo true || echo false),"artifactTruncated":$([ "$ARTIFACT_TRUNCATED" -eq 1 ] && echo true || echo false),"stdoutCapturedBytes":$STDOUT_CAPTURED_BYTES,"stderrCapturedBytes":$STDERR_CAPTURED_BYTES,"stdoutHeadBytes":$STDOUT_HEAD_BYTES,"stderrHeadBytes":$STDERR_HEAD_BYTES,"stdoutFullBytes":$STDOUT_FULL_BYTES,"stderrFullBytes":$STDERR_FULL_BYTES,"durationMs":$DURATION_MS,"uid":$UID_NOW,"noNewPrivs":"$NO_NEW_PRIVS","capEff":"$CAP_EFF","capBnd":"$CAP_BND"}
EOF
  then
    mv -f "$RESULT_TMP" "$RESULT_PATH" 2>/dev/null || rm -f "$RESULT_TMP" 2>/dev/null || true
  else
    rm -f "$RESULT_TMP" 2>/dev/null || true
  fi
}

on_signal() {
  sig="$1"
  [ "$CANCELLED" -eq 0 ] || return 0
  CANCELLED=1
  CANCEL_START_MS=$(date +%s%3N 2>/dev/null || echo 0)
  if [ "$sig" = "INT" ]; then CANCEL_RC=130; else CANCEL_RC=143; fi
  if [ -n "$CHILD_PID" ]; then
    kill -TERM "$CHILD_PID" 2>/dev/null || true
    signal_runner_processes TERM
    (
      sleep "$KILL_AFTER_SEC" 2>/dev/null || sleep 5
      signal_runner_processes KILL
    ) &
    ESCALATOR_PID=$!
  fi
}

on_exit() {
  rc=$?
  trap - EXIT TERM INT HUP
  if [ "$RESULT_WRITTEN" -eq 0 ]; then
    signal_runner_processes KILL
    wait "$READER_OUT_PID" "$READER_ERR_PID" 2>/dev/null || true
    kill_tree
    CHILD_RC="${CHILD_RC:-$rc}"
    write_result || true
  fi
}

trap 'on_signal TERM' TERM
trap 'on_signal INT' INT
trap 'on_signal HUP' HUP
trap 'on_exit' EXIT

bound_reader() {
  raw_fifo="$1"
  full_fifo="$2"
  bound_fifo="$3"
  full_file="$4"
  head_file="$5"
  cap="$6"
  art_cap="$7"

  tee "$full_fifo" < "$raw_fifo" > "$bound_fifo" &
  tee_pid=$!

  # Match tee's open order: shell redirection > bound_fifo, then tee's file argument full_fifo.
  # Drain both pipes concurrently so tee never blocks on a full 64 KiB pipe buffer.
  exec 3< "$bound_fifo"
  exec 4< "$full_fifo"

  (
    head -c "$((art_cap + 1))" > "$full_file" <&4 2>/dev/null || true
    cat > /dev/null <&4
  ) &
  full_reader_pid=$!

  head -c "$((cap + 1))" > "$head_file" <&3 2>/dev/null || true
  cat > /dev/null <&3

  wait "$full_reader_pid" 2>/dev/null || true
  exec 4<&-
  exec 3<&-
  wait "$tee_pid" 2>/dev/null || true
}

bound_reader "$FIFO_OUT" "$FIFO_OUT_FULL" "$FIFO_OUT_BOUND" "$WORK_DIR/stdout.full" "$SCRATCH_DIR/stdout.head" "$MAX_OUTPUT_BYTES" "$MAX_ARTIFACT_BYTES" &
READER_OUT_PID=$!
bound_reader "$FIFO_ERR" "$FIFO_ERR_FULL" "$FIFO_ERR_BOUND" "$WORK_DIR/stderr.full" "$SCRATCH_DIR/stderr.head" "$MAX_OUTPUT_BYTES" "$MAX_ARTIFACT_BYTES" &
READER_ERR_PID=$!

if command -v prlimit >/dev/null 2>&1; then
  set -- prlimit --fsize="$MAX_ARTIFACT_BYTES" -- "$@"
else
  fsize_blocks=$(( (MAX_ARTIFACT_BYTES + 1023) / 1024 ))
  set -- sh -c 'ulimit -f "$1" 2>/dev/null || true; shift; exec "$@"' sh "$fsize_blocks" "$@"
fi

CHILD_RC=0
if [ "$TIMEOUT_SEC" -gt 0 ] 2>/dev/null; then
  (
    sleep "$TIMEOUT_SEC" 2>/dev/null || sleep 1
    : > "$TIMEOUT_FLAG" 2>/dev/null || true
  ) &
  WATCHDOG_PID=$!
  timeout --signal=TERM --kill-after="${KILL_AFTER_SEC}s" "${TIMEOUT_SEC}s" "$@" > "$FIFO_OUT" 2> "$FIFO_ERR" &
  CHILD_PID=$!
else
  "$@" > "$FIFO_OUT" 2> "$FIFO_ERR" &
  CHILD_PID=$!
fi

if [ -n "${QAAS_READY_FILE:-}" ]; then
  echo "$CHILD_PID" > "$QAAS_READY_FILE" 2>/dev/null || true
fi

wait "$CHILD_PID" 2>/dev/null || CHILD_RC=$?
if [ -n "$WATCHDOG_PID" ]; then
  kill -KILL "$WATCHDOG_PID" 2>/dev/null || true
  wait "$WATCHDOG_PID" 2>/dev/null || true
  WATCHDOG_PID=""
fi
if [ "$CANCELLED" -eq 1 ]; then
  CHILD_RC="$CANCEL_RC"
  signal_runner_processes TERM
  while has_runner_processes; do
    now_ms=$(date +%s%3N 2>/dev/null || echo 0)
    if [ "$CANCEL_START_MS" -gt 0 ] && [ "$now_ms" -ge "$((CANCEL_START_MS + KILL_AFTER_MS))" ]; then
      break
    fi
    sleep 0.05 2>/dev/null || sleep 1
  done
fi

# Reap detached (setsid/daemonized) runner-UID processes before waiting on FIFO readers so
# inherited stdio write ends are closed and readers observe EOF instead of stalling.
signal_runner_processes KILL

wait "$READER_OUT_PID" "$READER_ERR_PID" 2>/dev/null || true
if [ -n "$ESCALATOR_PID" ]; then
  for esc_child in $(cat "/proc/$ESCALATOR_PID/task/$ESCALATOR_PID/children" 2>/dev/null || true); do
    kill -KILL "$esc_child" 2>/dev/null || true
  done
  kill -KILL "$ESCALATOR_PID" 2>/dev/null || true
  wait "$ESCALATOR_PID" 2>/dev/null || true
fi
signal_runner_processes KILL

write_result
head -c "$MAX_OUTPUT_BYTES" "$WORK_DIR/stdout.captured" 2>/dev/null || true
cat "$RESULT_PATH" 2>/dev/null || true
exit "$CHILD_RC"
