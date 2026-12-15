#!/bin/sh
# POSIX-sh bounded exec supervisor: exact exit code, TERM->KILL deadline,
# per-stream bounded capture without SIGPIPE, and full artifact capture.
set -u

TIMEOUT_SEC="${QAAS_TIMEOUT_SEC:-120}"
KILL_AFTER_SEC="${QAAS_KILL_AFTER_SEC:-5}"
MAX_OUTPUT_BYTES="${QAAS_MAX_OUTPUT_BYTES:-65536}"
WORK_DIR="${QAAS_WORK_DIR:-/run/qaas/out}"
RESULT_PATH="${QAAS_RESULT_PATH:-$WORK_DIR/result.json}"

if [ "$#" -lt 1 ]; then
  echo "usage: run-bounded.sh <command> [args...]" >&2
  exit 64
fi

mkdir -p "$WORK_DIR"
FIFO_OUT="$WORK_DIR/.stdout.raw.fifo"
FIFO_ERR="$WORK_DIR/.stderr.raw.fifo"
FIFO_OUT_BOUND="$WORK_DIR/.stdout.bound.fifo"
FIFO_ERR_BOUND="$WORK_DIR/.stderr.bound.fifo"
rm -f "$FIFO_OUT" "$FIFO_ERR" "$FIFO_OUT_BOUND" "$FIFO_ERR_BOUND"
mkfifo "$FIFO_OUT" "$FIFO_ERR" "$FIFO_OUT_BOUND" "$FIFO_ERR_BOUND" || exit 70

START_MS=$(date +%s%3N 2>/dev/null || echo 0)

bound_reader() {
  raw_fifo="$1"
  bound_fifo="$2"
  full_file="$3"
  head_file="$4"
  cap="$5"
  tee "$full_file" < "$raw_fifo" > "$bound_fifo" &
  tee_pid=$!
  exec 3< "$bound_fifo"
  head -c "$((cap + 1))" > "$head_file" <&3
  cat > /dev/null <&3
  exec 3<&-
  wait "$tee_pid"
}

bound_reader "$FIFO_OUT" "$FIFO_OUT_BOUND" "$WORK_DIR/stdout.full" "$WORK_DIR/stdout.head" "$MAX_OUTPUT_BYTES" &
READER_OUT_PID=$!
bound_reader "$FIFO_ERR" "$FIFO_ERR_BOUND" "$WORK_DIR/stderr.full" "$WORK_DIR/stderr.head" "$MAX_OUTPUT_BYTES" &
READER_ERR_PID=$!

set +e
if [ "$TIMEOUT_SEC" -gt 0 ] 2>/dev/null; then
  timeout --foreground --signal=TERM --kill-after="${KILL_AFTER_SEC}s" "${TIMEOUT_SEC}s" "$@" > "$FIFO_OUT" 2> "$FIFO_ERR"
else
  "$@" > "$FIFO_OUT" 2> "$FIFO_ERR"
fi
CHILD_RC=$?
set -e

wait "$READER_OUT_PID" "$READER_ERR_PID" 2>/dev/null || true
rm -f "$FIFO_OUT" "$FIFO_ERR" "$FIFO_OUT_BOUND" "$FIFO_ERR_BOUND"

END_MS=$(date +%s%3N 2>/dev/null || echo 0)
DURATION_MS=$((END_MS - START_MS))

STDOUT_HEAD_BYTES=$(wc -c < "$WORK_DIR/stdout.head" | tr -d ' ')
STDERR_HEAD_BYTES=$(wc -c < "$WORK_DIR/stderr.head" | tr -d ' ')
STDOUT_FULL_BYTES=$(wc -c < "$WORK_DIR/stdout.full" | tr -d ' ')
STDERR_FULL_BYTES=$(wc -c < "$WORK_DIR/stderr.full" | tr -d ' ')

TRUNCATED_OUT=0
if [ "$STDOUT_HEAD_BYTES" -gt "$MAX_OUTPUT_BYTES" ]; then
  TRUNCATED_OUT=1
  head -c "$MAX_OUTPUT_BYTES" "$WORK_DIR/stdout.head" > "$WORK_DIR/stdout.captured"
else
  cp "$WORK_DIR/stdout.head" "$WORK_DIR/stdout.captured"
fi

TRUNCATED_ERR=0
if [ "$STDERR_HEAD_BYTES" -gt "$MAX_OUTPUT_BYTES" ]; then
  TRUNCATED_ERR=1
  head -c "$MAX_OUTPUT_BYTES" "$WORK_DIR/stderr.head" > "$WORK_DIR/stderr.captured"
else
  cp "$WORK_DIR/stderr.head" "$WORK_DIR/stderr.captured"
fi

TIMED_OUT=0
if [ "$CHILD_RC" -eq 124 ] || [ "$CHILD_RC" -eq 137 ]; then
  TIMED_OUT=1
fi

TRUNCATED=0
if [ "$TRUNCATED_OUT" -eq 1 ] || [ "$TRUNCATED_ERR" -eq 1 ]; then
  TRUNCATED=1
fi

NO_NEW_PRIVS=$(awk '/^NoNewPrivs:/ {print $2}' /proc/self/status 2>/dev/null || echo unknown)
CAP_EFF=$(awk '/^CapEff:/ {print $2}' /proc/self/status 2>/dev/null || echo unknown)
CAP_BND=$(awk '/^CapBnd:/ {print $2}' /proc/self/status 2>/dev/null || echo unknown)
UID_NOW=$(id -u)

cat > "$RESULT_PATH" <<EOF
{"exitCode":$CHILD_RC,"timedOut":$([ "$TIMED_OUT" -eq 1 ] && echo true || echo false),"truncated":$([ "$TRUNCATED" -eq 1 ] && echo true || echo false),"stdoutTruncated":$([ "$TRUNCATED_OUT" -eq 1 ] && echo true || echo false),"stderrTruncated":$([ "$TRUNCATED_ERR" -eq 1 ] && echo true || echo false),"stdoutCapturedBytes":$MAX_OUTPUT_BYTES,"stdoutHeadBytes":$STDOUT_HEAD_BYTES,"stdoutFullBytes":$STDOUT_FULL_BYTES,"stderrHeadBytes":$STDERR_HEAD_BYTES,"stderrFullBytes":$STDERR_FULL_BYTES,"durationMs":$DURATION_MS,"uid":$UID_NOW,"noNewPrivs":"$NO_NEW_PRIVS","capEff":"$CAP_EFF","capBnd":"$CAP_BND"}
EOF

head -c "$MAX_OUTPUT_BYTES" "$WORK_DIR/stdout.captured"
cat "$RESULT_PATH"
exit "$CHILD_RC"
