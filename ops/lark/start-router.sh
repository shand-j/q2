#!/usr/bin/env bash
# Start the Q2 Lark incoming-message router in the foreground under a supervisor
# (Railway / Docker with tini as PID 1). No credentials are stored in this script.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
SCRIPT_REPO_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd -P)"

Q2_REPO_ROOT="${Q2_REPO_ROOT:-${SCRIPT_REPO_ROOT}}"
Q2_WORKTREE_ROOT="${Q2_WORKTREE_ROOT:-${Q2_REPO_ROOT}}"

REPO="${QAAS_LARK_ROUTER_REPO_PATH:-${Q2_REPO_ROOT}}"
WORKTREE="${QAAS_LARK_ROUTER_WORKTREE_PATH:-${Q2_WORKTREE_ROOT}}"
STATE_DIR="${QAAS_LARK_ROUTER_STATE_DIR:-${HOME}/.local/state/qaas/lark-router}"
LOG_DIR="${Q2_LARK_ROUTER_LOG_DIR:-${HOME}/.local/log/qaas}"
PID_FILE="${STATE_DIR}/router.pid"
ROUTING_CONFIG="${QAAS_LARK_ROUTER_ROUTING_CONFIG_PATH:-${WORKTREE}/ops/lark/q2-routing.json}"

if [[ ! -d "${WORKTREE}" ]]; then
  echo "ERROR: worktree directory missing at ${WORKTREE}." >&2
  exit 1
fi
if [[ ! -f "${ROUTING_CONFIG}" ]]; then
  echo "ERROR: routing config missing at ${ROUTING_CONFIG}." >&2
  echo "Provide ops/lark/q2-routing.json or set QAAS_LARK_ROUTER_ROUTING_CONFIG_PATH." >&2
  exit 1
fi

mkdir -p "${STATE_DIR}" "${LOG_DIR}"
chmod 700 "${STATE_DIR}"

is_router_pid() {
  local pid="$1"
  [[ "${pid}" =~ ^[0-9]+$ ]] || return 1
  ((pid > 1)) || return 1
  kill -0 "${pid}" 2>/dev/null || return 1
  local cmdline_path="/proc/${pid}/cmdline"
  [[ -r "${cmdline_path}" ]] || return 1
  local cmdline
  cmdline="$(tr '\0' ' ' <"${cmdline_path}" 2>/dev/null || true)"
  [[ "${cmdline}" == *qaas.lark_router* || "${cmdline}" == *lark_router.daemon* || "${cmdline}" == *qaas-lark-router* ]]
}

if [[ -f "${PID_FILE}" ]]; then
  pid="$(tr -d '[:space:]' <"${PID_FILE}" 2>/dev/null || true)"
  if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
    if is_router_pid "${pid}"; then
      echo "Router already running (pid=${pid})"
      exit 0
    fi
    echo "WARNING: ignoring stale PID file ${PID_FILE} (pid=${pid} is not the Lark router)." >&2
  fi
  rm -f "${PID_FILE}"
fi

if [[ -n "${QAAS_LARK_ROUTER_PYTHON:-}" ]]; then
  VENV_PYTHON="${QAAS_LARK_ROUTER_PYTHON}"
elif [[ -n "${UV_PROJECT_ENVIRONMENT:-}" && -x "${UV_PROJECT_ENVIRONMENT}/bin/python" ]]; then
  VENV_PYTHON="${UV_PROJECT_ENVIRONMENT}/bin/python"
elif [[ -x "${WORKTREE}/.venv/bin/python" ]]; then
  VENV_PYTHON="${WORKTREE}/.venv/bin/python"
elif [[ -x "${REPO}/.venv/bin/python" ]]; then
  VENV_PYTHON="${REPO}/.venv/bin/python"
else
  VENV_PYTHON="$(command -v python3 || command -v python || true)"
fi
if [[ -z "${VENV_PYTHON}" || ! -x "${VENV_PYTHON}" ]]; then
  echo "ERROR: no executable Python found (set QAAS_LARK_ROUTER_PYTHON or UV_PROJECT_ENVIRONMENT)." >&2
  exit 1
fi

if [[ -z "${QAAS_LARK_ROUTER_KIMI_BIN:-}" ]]; then
  if [[ -x "${HOME}/.kimi-code/bin/kimi" ]]; then
    QAAS_LARK_ROUTER_KIMI_BIN="${HOME}/.kimi-code/bin/kimi"
  else
    QAAS_LARK_ROUTER_KIMI_BIN="$(command -v kimi || echo "${HOME}/.kimi-code/bin/kimi")"
  fi
fi

export QAAS_LARK_ROUTER_REPO_PATH="${REPO}"
export QAAS_LARK_ROUTER_WORKTREE_PATH="${WORKTREE}"
export QAAS_LARK_ROUTER_ROUTING_CONFIG_PATH="${ROUTING_CONFIG}"
export QAAS_LARK_ROUTER_STATE_DIR="${STATE_DIR}"
export QAAS_LARK_ROUTER_KIMI_BIN
export QAAS_LARK_ROUTER_LARK_CLI_BIN="${QAAS_LARK_ROUTER_LARK_CLI_BIN:-lark-cli}"

if [[ -d "${WORKTREE}/src/qaas" ]]; then
  PYTHONPATH="${WORKTREE}/src${PYTHONPATH:+:${PYTHONPATH}}"
  export PYTHONPATH
fi

cd "${WORKTREE}"
"${VENV_PYTHON}" -m qaas.lark_router.cli validate-config

LOG_FILE="${Q2_LARK_ROUTER_LOG_FILE:-${LOG_DIR}/lark-router.log}"
umask 077
echo "$$" >"${PID_FILE}"
chmod 600 "${PID_FILE}"

echo "Starting Lark router in foreground (pid=$$)"
echo "Logs: ${LOG_FILE}"
echo "State: ${STATE_DIR}"

if [[ "${Q2_LARK_ROUTER_LOG_TO_STDOUT:-0}" == "1" ]]; then
  exec "${VENV_PYTHON}" -m qaas.lark_router.cli run
fi
exec "${VENV_PYTHON}" -m qaas.lark_router.cli run >>"${LOG_FILE}" 2>&1
