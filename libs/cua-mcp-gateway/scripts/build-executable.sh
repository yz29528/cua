#!/usr/bin/env bash
# Build a standalone macOS (.app + .zip) or Linux (binary + .tar.gz) executable with PyInstaller.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
SKIP_SMOKE=0

for arg in "$@"; do
  if [[ "${arg}" == "--skip-smoke" ]]; then
    SKIP_SMOKE=1
  fi
done

cd "${ROOT_DIR}"

echo "[build] Syncing desktop dependencies (pywebview + pyinstaller)..."
uv sync --extra dev --extra desktop

OS_NAME="$(uname -s)"
EXTRA_FLAGS=()
if [[ "${OS_NAME}" == "Darwin" ]]; then
  EXTRA_FLAGS+=(--windowed --osx-bundle-identifier "ai.cua.mcp-gateway")
else
  EXTRA_FLAGS+=(--onefile)
fi

echo "[build] Packaging CuaMCPGateway for ${OS_NAME}..."
uv run pyinstaller \
  --noconfirm \
  --clean \
  "${EXTRA_FLAGS[@]}" \
  --name "CuaMCPGateway" \
  --paths "src" \
  --add-data "manifests:cua_mcp_gateway_assets/manifests" \
  --add-data "src/cua_mcp_gateway/ui:cua_mcp_gateway_assets/ui" \
  --collect-submodules "uvicorn" \
  --collect-submodules "starlette" \
  --collect-submodules "mcp.server" \
  --collect-submodules "mcp.client" \
  --collect-submodules "mcp.shared" \
  --hidden-import "mcp.types" \
  --exclude-module "mcp.cli" \
  --collect-all "webview" \
  --hidden-import "cua_mcp_gateway" \
  --hidden-import "cua_mcp_gateway.desktop_app" \
  --hidden-import "cua_mcp_gateway.desktop_controller" \
  --hidden-import "cua_mcp_gateway.app" \
  --hidden-import "cua_mcp_gateway.oauth" \
  --hidden-import "cua_mcp_gateway.policy" \
  --hidden-import "cua_mcp_gateway.approval" \
  --hidden-import "cua_mcp_gateway.upstream" \
  --hidden-import "cua_mcp_gateway.images" \
  --hidden-import "cua_mcp_gateway.audit" \
  --hidden-import "cua_mcp_gateway.config" \
  "scripts/desktop_entry.py"

if [[ "${OS_NAME}" == "Darwin" ]]; then
  BIN_PATH="${ROOT_DIR}/dist/CuaMCPGateway.app/Contents/MacOS/CuaMCPGateway"
  if [[ "${SKIP_SMOKE}" -eq 0 ]]; then
    "${BIN_PATH}" --headless-smoke
  fi
  (cd "${ROOT_DIR}/dist" && ditto -c -k --sequesterRsrc --keepParent "CuaMCPGateway.app" "CuaMCPGateway-macos-$(uname -m).zip")
  echo "[build] Packaged dist/CuaMCPGateway-macos-$(uname -m).zip"
else
  BIN_PATH="${ROOT_DIR}/dist/CuaMCPGateway"
  if [[ "${SKIP_SMOKE}" -eq 0 ]]; then
    "${BIN_PATH}" --headless-smoke
  fi
  (cd "${ROOT_DIR}/dist" && tar -czf "CuaMCPGateway-linux-$(uname -m).tar.gz" "CuaMCPGateway")
  echo "[build] Packaged dist/CuaMCPGateway-linux-$(uname -m).tar.gz"
fi
