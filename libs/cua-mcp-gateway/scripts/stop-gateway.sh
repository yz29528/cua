#!/usr/bin/env bash
# Emergency Kill Switch (macOS / Linux): revoke all OAuth tokens, run `cua-driver revoke --all`,
# and terminate both the local MCP gateway and cloudflared tunnel.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ENV_FILE="${ROOT_DIR}/.env"
RUNTIME_DIR="${ROOT_DIR}/.runtime"

PORT=8765
ADMIN_TOKEN=""
if [[ -f "${ENV_FILE}" ]]; then
  ENV_PORT="$(grep -E '^GATEWAY_PORT=' "${ENV_FILE}" | tail -n 1 | cut -d= -f2- | tr -d '\r' || true)"
  ADMIN_TOKEN="$(grep -E '^GATEWAY_ADMIN_TOKEN=' "${ENV_FILE}" | tail -n 1 | cut -d= -f2- | tr -d '\r' || true)"
  if [[ -n "${ENV_PORT}" ]]; then PORT="${ENV_PORT}"; fi
fi

echo "[KILL SWITCH] Triggering emergency shutdown..."

if [[ -n "${ADMIN_TOKEN}" ]] && command -v curl >/dev/null 2>&1; then
  if RESP="$(curl -fsS -m 3 -X POST "http://127.0.0.1:${PORT}/admin/kill" -H "X-Admin-Token: ${ADMIN_TOKEN}" 2>/dev/null)"; then
    echo "[KILL SWITCH] Gateway acknowledged kill: ${RESP}"
  else
    echo "[KILL SWITCH] Gateway HTTP endpoint not reachable (may already be stopped)."
  fi
fi

for pid_name in cloudflared.pid gateway.pid; do
  pid_path="${RUNTIME_DIR}/${pid_name}"
  if [[ -f "${pid_path}" ]]; then
    pid="$(tr -d ' \t\r\n' < "${pid_path}")"
    if [[ "${pid}" =~ ^[0-9]+$ ]] && kill -0 "${pid}" 2>/dev/null; then
      kill -TERM "${pid}" 2>/dev/null || true
      sleep 0.3
      kill -KILL "${pid}" 2>/dev/null || true
      echo "[KILL SWITCH] Terminated ${pid_name} (PID ${pid})."
    fi
    rm -f "${pid_path}"
  fi
done

if command -v cua-driver >/dev/null 2>&1; then
  cua-driver revoke --all >/dev/null 2>&1 || true
  echo "[KILL SWITCH] Executed 'cua-driver revoke --all'."
fi

echo "[KILL SWITCH] All remote gateway sessions & tunnels stopped."
