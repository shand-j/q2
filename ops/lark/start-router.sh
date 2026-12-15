#!/usr/bin/env bash
# Start the Q2 Lark incoming-message router as a supervised background daemon.
# Intended for the Railway sandbox; no credentials are stored in this script.
set -euo pipefail

REPO="/root/q2"
WORKTREE="/root/worktrees/lark-event-router"
STATE_DIR="${HOME}/.local/state/qaas/lark-router"
LOG_DIR="${HOME}/.local/log/qaas"
PID_FILE="${STATE_DIR}/router.pid"

mkdir -p "${STATE_DIR}" "${LOG_DIR}"
chmod 700 "${STATE_DIR}"

if [[ -f "${PID_FILE}" ]]; then
  pid=$(cat "${PID_FILE}")
  if kill -0 "${pid}" 2>/dev/null; then
    echo "Router already running (pid=${pid})"
    exit 0
  fi
  rm -f "${PID_FILE}"
fi

cd "${WORKTREE}"

ROUTING_CONFIG="${WORKTREE}/ops/lark/q2-routing.json"
if [[ ! -f "${ROUTING_CONFIG}" ]]; then
  mkdir -p "$(dirname "${ROUTING_CONFIG}")"
  git -C "${WORKTREE}" show remotes/origin/ops/lark-collaboration:ops/lark/q2-routing.json >"${ROUTING_CONFIG}"
fi

export QAAS_LARK_ROUTER_REPO_PATH="${REPO}"
export QAAS_LARK_ROUTER_WORKTREE_PATH="${WORKTREE}"
export QAAS_LARK_ROUTER_ROUTING_CONFIG_PATH="${ROUTING_CONFIG}"
export QAAS_LARK_ROUTER_STATE_DIR="${STATE_DIR}"
export QAAS_LARK_ROUTER_KIMI_BIN="/root/.kimi-code/bin/kimi"
export QAAS_LARK_ROUTER_LARK_CLI_BIN="lark-cli"

LOG_FILE="${LOG_DIR}/lark-router.log"
PYTHONPATH="${WORKTREE}/src:${PYTHONPATH:-}"
VENV_PYTHON="${WORKTREE}/.venv/bin/python"
exec nohup "${VENV_PYTHON}" -m qaas.lark_router.cli >"${LOG_FILE}" 2>&1 &
echo $! >"${PID_FILE}"
chmod 600 "${PID_FILE}"

echo "Lark router started (pid=$(cat "${PID_FILE}"))"
echo "Logs: ${LOG_FILE}"
echo "State: ${STATE_DIR}"
