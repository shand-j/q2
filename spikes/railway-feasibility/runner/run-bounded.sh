#!/bin/sh
# POSIX-sh bounded exec supervisor: exact exit code, process-group TERM->KILL deadline,
# signal-forwarding/cleanup traps, per-stream bounded capture without SIGPIPE,
# disk-bounded artifact capture (ENOSPC-safe result.json), and actual byte counts.
set -u

TIMEOUT_SEC="${QAAS_TIMEOUT_SEC:-120}"
KILL_AFTER_SEC="${QAAS_KILL_AFTER_SEC:-5}"
MAX_OUTPUT_BYTES="${QAAS_MAX_OUTPUT_BYTES:-65536}"
MAX_ARTIFACT_BYTES="${QAAS_MAX_ARTIFACT_BYTES:-8388608}"
WORK_DIR="${QAAS_WORK_DIR:-/run/qaas/out}"
RESULT_PATH="${QAAS_RESULT_PATH:-$WORK_DIR/result.json}"

if [ "$#" -lt 1 ]; then
  echo "usage: run-bounded.sh <command> [args...]" >&2
  exit 64
fi

if [ "$MAX_ARTIFACT_BYTES" -lt 4096 ] 2>/dev/null; then
  MAX_ARTIFACT_BYTES=4096
fi

mkdir -p "$WORK_DIR" || { echo "run-bounded: cannot create $WORK_DIR" >&2; exit 70; }
FIFO_OUT="$WORK_DIR/.stdout.raw.fifo"
FIFO_ERR="$WORK_DIR/.stderr.raw.fifo"
FIFO_OUT_FULL="$WORK_DIR/.stdout.full.fifo"
FIFO_ERR_FULL="$WORK_DIR/.stderr.full.fifo"
FIFO_OUT_BOUND="$WORK_DIR/.stdout.bound.fifo"
FIFO_ERR_BOUND="$WORK_DIR/.stderr.bound.fifo"
rm -f "$FIFO_OUT" "$FIFO_ERR" "$FIFO_OUT_FULL" "$FIFO_ERR_FULL" "$FIFO_OUT_BOUND" "$FIFO_ERR_BOUND"
mkfifo "$FIFO_OUT" "$FIFO_ERR" "$FIFO_OUT_FULL" "$FIFO_ERR_FULL" "$FIFO_OUT_BOUND" "$FIFO_ERR_BOUND" || exit 70

START_MS=$(date +%s%3N 2>/dev/null || echo 0)
CHILD_PID=""
READER_OUT_PID=""
READER_ERR_PID=""
ESCALATOR_PID=""
RESULT_WRITTEN=0
CANCELLED=0
CANCEL_RC=0

kill_tree() {
  for pid in "$CHILD_PID" "$READER_OUT_PID" "$READER_ERR_PID" "$ESCALATOR_PID"; do
    [ -n "$pid" ] || continue
    for child in $(cat "/proc/$pid/task/$pid/children" 2>/dev/null || true); do
      kill -KILL -- "-$child" 2>/dev/null || kill -KILL "$child" 2>/dev/null || true
    done
    kill -KILL "$pid" 2>/dev/null || true
  done
}

write_result() {
  [ "$RESULT_WRITTEN" -eq 0 ] || return 0
  RESULT_WRITTEN=1

  END_MS=$(date +%s%3N 2>/dev/null || echo 0)
  DURATION_MS=$((END_MS - START_MS))
  if [ "$DURATION_MS" -lt 0 ] 2>/dev/null; then DURATION_MS=0; fi

  STDOUT_HEAD_BYTES=$(wc -c < "$WORK_DIR/stdout.head" 2>/dev/null | tr -d ' ' || echo 0)
  STDERR_HEAD_BYTES=$(wc -c < "$WORK_DIR/stderr.head" 2>/dev/null | tr -d ' ' || echo 0)
  STDOUT_FULL_STORED=$(wc -c < "$WORK_DIR/stdout.full" 2>/dev/null | tr -d ' ' || echo 0)
  STDERR_FULL_STORED=$(wc -c < "$WORK_DIR/stderr.full" 2>/dev/null | tr -d ' ' || echo 0)
  : "${STDOUT_HEAD_BYTES:=0}" "${STDERR_HEAD_BYTES:=0}" "${STDOUT_FULL_STORED:=0}" "${STDERR_FULL_STORED:=0}"

  TRUNCATED_OUT=0
  if [ "$STDOUT_HEAD_BYTES" -gt "$MAX_OUTPUT_BYTES" ] 2>/dev/null; then
    TRUNCATED_OUT=1
    head -c "$MAX_OUTPUT_BYTES" "$WORK_DIR/stdout.head" > "$WORK_DIR/stdout.captured" 2>/dev/null || true
  else
    cp "$WORK_DIR/stdout.head" "$WORK_DIR/stdout.captured" 2>/dev/null || : > "$WORK_DIR/stdout.captured" 2>/dev/null || true
  fi

  TRUNCATED_ERR=0
  if [ "$STDERR_HEAD_BYTES" -gt "$MAX_OUTPUT_BYTES" ] 2>/dev/null; then
    TRUNCATED_ERR=1
    head -c "$MAX_OUTPUT_BYTES" "$WORK_DIR/stderr.head" > "$WORK_DIR/stderr.captured" 2>/dev/null || true
  else
    cp "$WORK_DIR/stderr.head" "$WORK_DIR/stderr.captured" 2>/dev/null || : > "$WORK_DIR/stderr.captured" 2>/dev/null || true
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
  if [ "$CANCELLED" -eq 0 ] && { [ "$CHILD_RC" -eq 124 ] || [ "$CHILD_RC" -eq 137 ]; }; then
    TIMED_OUT=1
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

  rm -f "$FIFO_OUT" "$FIFO_ERR" "$FIFO_OUT_FULL" "$FIFO_ERR_FULL" "$FIFO_OUT_BOUND" "$FIFO_ERR_BOUND" 2>/dev/null || true

  cat > "$RESULT_PATH" 2>/dev/null <<EOF
{"exitCode":$CHILD_RC,"timedOut":$([ "$TIMED_OUT" -eq 1 ] && echo true || echo false),"cancelled":$([ "$CANCELLED" -eq 1 ] && echo true || echo false),"truncated":$([ "$TRUNCATED" -eq 1 ] && echo true || echo false),"stdoutTruncated":$([ "$TRUNCATED_OUT" -eq 1 ] && echo true || echo false),"stderrTruncated":$([ "$TRUNCATED_ERR" -eq 1 ] && echo true || echo false),"artifactTruncated":$([ "$ARTIFACT_TRUNCATED" -eq 1 ] && echo true || echo false),"stdoutCapturedBytes":$STDOUT_CAPTURED_BYTES,"stderrCapturedBytes":$STDERR_CAPTURED_BYTES,"stdoutHeadBytes":$STDOUT_HEAD_BYTES,"stderrHeadBytes":$STDERR_HEAD_BYTES,"stdoutFullBytes":$STDOUT_FULL_BYTES,"stderrFullBytes":$STDERR_FULL_BYTES,"durationMs":$DURATION_MS,"uid":$UID_NOW,"noNewPrivs":"$NO_NEW_PRIVS","capEff":"$CAP_EFF","capBnd":"$CAP_BND"}
EOF
}

on_signal() {
  sig="$1"
  [ "$CANCELLED" -eq 0 ] || return 0
  CANCELLED=1
  if [ "$sig" = "INT" ]; then CANCEL_RC=130; else CANCEL_RC=143; fi
  if [ -n "$CHILD_PID" ]; then
    kill -TERM "$CHILD_PID" 2>/dev/null || true
    (
      sleep "$KILL_AFTER_SEC" 2>/dev/null || sleep 5
      for child in $(cat "/proc/$CHILD_PID/task/$CHILD_PID/children" 2>/dev/null || true); do
        kill -KILL -- "-$child" 2>/dev/null || kill -KILL "$child" 2>/dev/null || true
      done
    ) &
    ESCALATOR_PID=$!
  fi
}

on_exit() {
  rc=$?
  trap - EXIT TERM INT HUP
  if [ "$RESULT_WRITTEN" -eq 0 ]; then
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

bound_reader "$FIFO_OUT" "$FIFO_OUT_FULL" "$FIFO_OUT_BOUND" "$WORK_DIR/stdout.full" "$WORK_DIR/stdout.head" "$MAX_OUTPUT_BYTES" "$MAX_ARTIFACT_BYTES" &
READER_OUT_PID=$!
bound_reader "$FIFO_ERR" "$FIFO_ERR_FULL" "$FIFO_ERR_BOUND" "$WORK_DIR/stderr.full" "$WORK_DIR/stderr.head" "$MAX_OUTPUT_BYTES" "$MAX_ARTIFACT_BYTES" &
READER_ERR_PID=$!

CHILD_RC=0
if [ "$TIMEOUT_SEC" -gt 0 ] 2>/dev/null; then
  timeout --signal=TERM --kill-after="${KILL_AFTER_SEC}s" "${TIMEOUT_SEC}s" "$@" > "$FIFO_OUT" 2> "$FIFO_ERR" &
  CHILD_PID=$!
else
  "$@" > "$FIFO_OUT" 2> "$FIFO_ERR" &
  CHILD_PID=$!
fi

wait "$CHILD_PID" 2>/dev/null || CHILD_RC=$?
if [ "$CANCELLED" -eq 1 ]; then
  CHILD_RC="$CANCEL_RC"
fi

wait "$READER_OUT_PID" "$READER_ERR_PID" 2>/dev/null || true
if [ -n "$ESCALATOR_PID" ]; then
  kill "$ESCALATOR_PID" 2>/dev/null || true
  wait "$ESCALATOR_PID" 2>/dev/null || true
fi

write_result
head -c "$MAX_OUTPUT_BYTES" "$WORK_DIR/stdout.captured" 2>/dev/null || true
cat "$RESULT_PATH" 2>/dev/null || true
exit "$CHILD_RC"
