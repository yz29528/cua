#!/usr/bin/env bash
# Generate random OAuth 2.0 Client ID, Client Secret, and local Admin Kill-Switch Token into .env.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ENV_EXAMPLE="${ROOT_DIR}/.env.example"
ENV_FILE="${ROOT_DIR}/.env"

FORCE=0
MODE="browser-only"
PORT=8765

while [[ $# -gt 0 ]]; do
  case "$1" in
    --force|-f) FORCE=1; shift ;;
    --mode) MODE="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

case "${MODE}" in
  browser-only|browser-readonly|full-desktop) ;;
  *) echo "Invalid --mode '${MODE}'. Expected: browser-only | browser-readonly | full-desktop" >&2; exit 2 ;;
esac

if [[ -f "${ENV_FILE}" && "${FORCE}" -eq 0 ]]; then
  echo "[init-secrets] .env already exists at ${ENV_FILE}"
  echo "Pass --force to rotate secrets and overwrite .env."
  exit 0
fi

gen_secret() {
  local byte_len="$1"
  if command -v python3 >/dev/null 2>&1; then
    python3 -c "import secrets; print(secrets.token_urlsafe(${byte_len}))"
  elif command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 "${byte_len}" | tr '+/' '-_' | tr -d '=\n'
  else
    echo "Need python3 or openssl to generate cryptographically secure secrets." >&2
    exit 1
  fi
}

CLIENT_ID="cua_client_$(gen_secret 16)"
CLIENT_SECRET="cua_secret_$(gen_secret 32)"
ADMIN_TOKEN="cua_admin_$(gen_secret 24)"

python3 - "${ENV_EXAMPLE}" "${ENV_FILE}" "${PORT}" "${MODE}" "${CLIENT_ID}" "${CLIENT_SECRET}" "${ADMIN_TOKEN}" <<'PY'
import re, sys
from pathlib import Path

src, dst, port, mode, cid, csec, admin = sys.argv[1:]
text = Path(src).read_text(encoding="utf-8")
text = re.sub(r"^GATEWAY_PORT=.*$", f"GATEWAY_PORT={port}", text, flags=re.M)
text = re.sub(r"^GATEWAY_MODE=.*$", f"GATEWAY_MODE={mode}", text, flags=re.M)
text = re.sub(r"^GATEWAY_OAUTH_CLIENT_ID=.*$", f"GATEWAY_OAUTH_CLIENT_ID={cid}", text, flags=re.M)
text = re.sub(r"^GATEWAY_OAUTH_CLIENT_SECRET=.*$", f"GATEWAY_OAUTH_CLIENT_SECRET={csec}", text, flags=re.M)
text = re.sub(r"^GATEWAY_ADMIN_TOKEN=.*$", f"GATEWAY_ADMIN_TOKEN={admin}", text, flags=re.M)
Path(dst).write_text(text, encoding="utf-8")
PY

chmod 600 "${ENV_FILE}"

if command -v git >/dev/null 2>&1; then
  if ! git -C "${ROOT_DIR}" check-ignore -q .env 2>/dev/null; then
    echo "WARNING: .env is NOT ignored by git! Check .gitignore before committing." >&2
  fi
fi

echo ""
echo "========================================================================"
echo " Generated local gateway secrets in: ${ENV_FILE}"
echo "========================================================================"
echo "  Mode          : ${MODE}"
echo "  Local Bind    : http://127.0.0.1:${PORT}/mcp"
echo "  Client ID     : ${CLIENT_ID}"
echo "  Client Secret : ${CLIENT_SECRET}"
echo "  Admin Token   : (saved in .env; used by stop-gateway.sh)"
echo "========================================================================"
echo "Keep .env private. Permissions set to 600 and excluded by .gitignore."
