#!/usr/bin/env bash
# Run unit tests (pytest) and live E2E verification against local cua-driver (macOS / Linux).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
SKIP_LIVE=0

for arg in "$@"; do
  if [[ "${arg}" == "--skip-live" ]]; then
    SKIP_LIVE=1
  fi
done

cd "${ROOT_DIR}"
echo "=== [1/2] Running pytest unit & integration suite ==="
uv run pytest -v

if [[ "${SKIP_LIVE}" -eq 0 ]]; then
  echo ""
  echo "=== [2/2] Running live E2E verification against local cua-driver ==="
  uv run python scripts/verify_e2e.py
fi

echo ""
echo "ALL CHECKS PASSED."
