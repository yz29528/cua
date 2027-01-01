#!/usr/bin/env bash
# Fixed Domain Mode (macOS / Linux): Start local MCP gateway on 127.0.0.1 + Cloudflare Named Tunnel.
# IMPORTANT: Do NOT enable Cloudflare Access login page on your MCP hostname!
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ENV_FILE="${ROOT_DIR}/.env"
RUNTIME_DIR="${ROOT_DIR}/.runtime"

TUNNEL_NAME=""
PUBLIC_URL=""
MODE=""
APPROVAL_MODE=""
PORT=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --tunnel) TUNNEL_NAME="$2"; shift 2 ;;
    --public-url) PUBLIC_URL="$2"; shift 2 ;;
    --mode) MODE="$2"; shift 2 ;;
    --approval-mode) APPROVAL_MODE="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "${TUNNEL_NAME}" ]]; then
  echo "Usage: $0 --tunnel <tunnel-name> [--public-url https://cua-mcp.yourdomain.com] [--mode browser-only|browser-readonly|full-desktop]" >&2
  exit 2
fi

if [[ ! -f "${ENV_FILE}" ]]; then
  echo "ERROR: No .env found at ${ENV_FILE}. Run ./scripts/init-secrets.sh first." >&2
  exit 1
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
ENV_PUBLIC="$(read_env_val GATEWAY_PUBLIC_BASE_URL)"
CLIENT_ID="$(read_env_val GATEWAY_OAUTH_CLIENT_ID)"
ADMIN_TOKEN="$(read_env_val GATEWAY_ADMIN_TOKEN)"

EFFECTIVE_PORT="${ENV_PORT:-8765}"
if [[ "${PORT}" -gt 0 ]]; then EFFECTIVE_PORT="${PORT}"; fi
EFFECTIVE_PUBLIC="${PUBLIC_URL:-${ENV_PUBLIC}}"
EFFECTIVE_PUBLIC="${EFFECTIVE_PUBLIC%/}"

if [[ -n "${PUBLIC_URL}" ]]; then
  export GATEWAY_PUBLIC_BASE_URL="${EFFECTIVE_PUBLIC}"
fi

mkdir -p "${RUNTIME_DIR}"
CF_PID_FILE="${RUNTIME_DIR}/cloudflared.pid"

GW_ARGS=(run cua-mcp-gateway --port "${EFFECTIVE_PORT}")
if [[ -n "${MODE}" ]]; then GW_ARGS+=(--mode "${MODE}"); fi
if [[ -n "${APPROVAL_MODE}" ]]; then GW_ARGS+=(--approval-mode "${APPROVAL_MODE}"); fi

GW_PID=""
CF_PID=""

cleanup() {
  echo ""
  echo "[named-tunnel] Shutting down and revoking sessions..."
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
  echo "[named-tunnel] Stopped cleanly."
}
trap cleanup EXIT INT TERM

echo "[named-tunnel] Starting local gateway on http://127.0.0.1:${EFFECTIVE_PORT} ..."
(cd "${ROOT_DIR}" && uv "${GW_ARGS[@]}") &
GW_PID=$!

for _ in $(seq 1 40); do
  sleep 0.5
  if ! kill -0 "${GW_PID}" 2>/dev/null; then
    echo "ERROR: Gateway exited prematurely." >&2
    exit 1
  fi
  if curl -fsS -m 2 "http://127.0.0.1:${EFFECTIVE_PORT}/health" 2>/dev/null | grep -q '"status":"ok"'; then
    break
  fi
done

echo "[named-tunnel] Starting cloudflared tunnel '${TUNNEL_NAME}'..."
echo "[named-tunnel] Reminder: Ensure Cloudflare Access is DISABLED on this hostname so OAuth handshake is not blocked."
cloudflared tunnel --no-autoupdate run "${TUNNEL_NAME}" &
CF_PID=$!
echo "${CF_PID}" > "${CF_PID_FILE}"

if [[ -n "${EFFECTIVE_PUBLIC}" ]]; then
  MCP_URL="${EFFECTIVE_PUBLIC}/mcp"
  SUBDOMAIN="$(echo "${EFFECTIVE_PUBLIC}" | sed -E 's|^https?://([^./]+).*|\1|')"
  CONNECTOR_NAME="$(echo "${SUBDOMAIN}" | tr '-_' ' ' | awk '{for(i=1;i<=NF;i++){$i=toupper(substr($i,1,1)) substr($i,2)}}1')"
  echo ""
  echo "========================================================================"
  echo " READY FOR GEMINI APP CUSTOM CONNECTOR (Named Tunnel)"
  echo "========================================================================"
  echo "  MCP Server URL  : ${MCP_URL}"
  echo "  Gemini @Mention : @${CONNECTOR_NAME}"
  echo "  Client ID       : ${CLIENT_ID}"
  echo "  Client Secret   : (see ${ENV_FILE} -> GATEWAY_OAUTH_CLIENT_SECRET)"
  echo "------------------------------------------------------------------------"
  echo "  How to invoke in Gemini App / Web chat:"
  echo "    @${CONNECTOR_NAME} list my open browser tabs and windows"
  echo "========================================================================"
fi

wait "${GW_PID}" "${CF_PID}"
