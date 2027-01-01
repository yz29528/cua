#!/usr/bin/env bash
# Quick Test Mode (macOS / Linux): Start local MCP gateway on 127.0.0.1 + Cloudflare Quick Tunnel.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ENV_FILE="${ROOT_DIR}/.env"
RUNTIME_DIR="${ROOT_DIR}/.runtime"

MODE=""
APPROVAL_MODE=""
PORT=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode) MODE="$2"; shift 2 ;;
    --approval-mode) APPROVAL_MODE="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

if [[ ! -f "${ENV_FILE}" ]]; then
  echo "[quick-tunnel] No .env found. Generating random OAuth secrets first..."
  bash "${SCRIPT_DIR}/init-secrets.sh"
fi

for bin in cloudflared uv; do
  if ! command -v "${bin}" >/dev/null 2>&1; then
    echo "ERROR: '${bin}' not found on PATH." >&2
    exit 1
  fi
done

read_env_val() {
  local key="$1"
  grep -E "^${key}=" "${ENV_FILE}" | tail -n 1 | cut -d= -f2- | tr -d '\r' || true
}

ENV_PORT="$(read_env_val GATEWAY_PORT)"
ENV_MODE="$(read_env_val GATEWAY_MODE)"
CLIENT_ID="$(read_env_val GATEWAY_OAUTH_CLIENT_ID)"
ADMIN_TOKEN="$(read_env_val GATEWAY_ADMIN_TOKEN)"

EFFECTIVE_PORT="${ENV_PORT:-8765}"
if [[ "${PORT}" -gt 0 ]]; then EFFECTIVE_PORT="${PORT}"; fi
EFFECTIVE_MODE="${MODE:-${ENV_MODE:-browser-only}}"

mkdir -p "${RUNTIME_DIR}"
CF_LOG="${RUNTIME_DIR}/cloudflared-quick.log"
CF_PID_FILE="${RUNTIME_DIR}/cloudflared.pid"
rm -f "${CF_LOG}"

GW_ARGS=(run cua-mcp-gateway --port "${EFFECTIVE_PORT}")
if [[ -n "${MODE}" ]]; then GW_ARGS+=(--mode "${MODE}"); fi
if [[ -n "${APPROVAL_MODE}" ]]; then GW_ARGS+=(--approval-mode "${APPROVAL_MODE}"); fi

GW_PID=""
CF_PID=""

cleanup() {
  echo ""
  echo "[quick-tunnel] Shutting down and revoking sessions..."
  if [[ -n "${CF_PID}" ]] && kill -0 "${CF_PID}" 2>/dev/null; then
    kill "${CF_PID}" 2>/dev/null || true
  fi
  rm -f "${CF_PID_FILE}"
  if [[ -n "${GW_PID}" ]] && kill -0 "${GW_PID}" 2>/dev/null; then
    if [[ -n "${ADMIN_TOKEN}" ]] && command -v curl >/dev/null 2>&1; then
      curl -fsS -m 3 -X POST "http://127.0.0.1:${EFFECTIVE_PORT}/admin/kill" \
        -H "X-Admin-Token: ${ADMIN_TOKEN}" >/dev/null 2>&1 || true
      sleep 0.4
    fi
    kill "${GW_PID}" 2>/dev/null || true
  fi
  if command -v cua-driver >/dev/null 2>&1; then
    cua-driver revoke --all >/dev/null 2>&1 || true
  fi
  echo "[quick-tunnel] Stopped cleanly."
}
trap cleanup EXIT INT TERM

echo "[quick-tunnel] Starting local gateway on http://127.0.0.1:${EFFECTIVE_PORT} (mode=${EFFECTIVE_MODE})..."
(cd "${ROOT_DIR}" && uv "${GW_ARGS[@]}") &
GW_PID=$!

HEALTHY=0
for _ in $(seq 1 40); do
  sleep 0.5
  if ! kill -0 "${GW_PID}" 2>/dev/null; then
    echo "ERROR: Gateway exited prematurely." >&2
    exit 1
  fi
  if curl -fsS -m 2 "http://127.0.0.1:${EFFECTIVE_PORT}/health" 2>/dev/null | grep -q '"status":"ok"'; then
    HEALTHY=1
    break
  fi
done
if [[ "${HEALTHY}" -ne 1 ]]; then
  echo "ERROR: Timed out waiting for http://127.0.0.1:${EFFECTIVE_PORT}/health" >&2
  exit 1
fi

echo "[quick-tunnel] Starting cloudflared Quick Tunnel -> http://127.0.0.1:${EFFECTIVE_PORT} ..."
cloudflared tunnel --no-autoupdate --url "http://127.0.0.1:${EFFECTIVE_PORT}" >"${CF_LOG}" 2>&1 &
CF_PID=$!
echo "${CF_PID}" > "${CF_PID_FILE}"

TUNNEL_URL=""
for _ in $(seq 1 40); do
  sleep 0.5
  if ! kill -0 "${CF_PID}" 2>/dev/null; then
    echo "ERROR: cloudflared exited prematurely:" >&2
    cat "${CF_LOG}" >&2
    exit 1
  fi
  if [[ -f "${CF_LOG}" ]]; then
    TUNNEL_URL="$(grep -Eo 'https://[a-z0-9-]+\.trycloudflare\.com' "${CF_LOG}" | head -n 1 || true)"
    if [[ -n "${TUNNEL_URL}" ]]; then
      break
    fi
  fi
done

if [[ -z "${TUNNEL_URL}" ]]; then
  echo "WARNING: Could not parse Quick Tunnel URL yet. Check ${CF_LOG}" >&2
else
  MCP_URL="${TUNNEL_URL}/mcp"
  SUBDOMAIN="$(echo "${TUNNEL_URL}" | sed -E 's|^https?://([^./]+).*|\1|')"
  CONNECTOR_NAME="$(echo "${SUBDOMAIN}" | tr '-_' ' ' | awk '{for(i=1;i<=NF;i++){$i=toupper(substr($i,1,1)) substr($i,2)}}1')"
  echo ""
  echo "========================================================================"
  echo " READY FOR GEMINI APP CUSTOM CONNECTOR (Quick Tunnel)"
  echo "========================================================================"
  echo "  MCP Server URL  : ${MCP_URL}"
  echo "  Gemini @Mention : @${CONNECTOR_NAME}"
  echo "  Client ID       : ${CLIENT_ID}"
  echo "  Client Secret   : (see ${ENV_FILE} -> GATEWAY_OAUTH_CLIENT_SECRET)"
  echo "  Active Mode     : ${EFFECTIVE_MODE}"
  echo "------------------------------------------------------------------------"
  echo "  How to invoke in Gemini App / Web chat:"
  echo "    @${CONNECTOR_NAME} list my open browser tabs and windows"
  echo "========================================================================"
  echo "Press Ctrl+C to stop & revoke all sessions (or run ./scripts/stop-gateway.sh)."
fi

wait "${GW_PID}" "${CF_PID}"
