<#
.SYNOPSIS
    Run unit tests (pytest) and a live end-to-end self-check against real local cua-driver.
.DESCRIPTION
    Verifies:
      1. Full pytest security/OAuth/compression/approval suite (no desktop clicks).
      2. Live E2E check starting the gateway against real local cua-driver in browser-only mode:
         - Unauthenticated /mcp returns 401 + WWW-Authenticate
         - OAuth 2.0 Authorization Code + PKCE S256 token exchange succeeds
         - MCP initialize + tools/list returns expected browser-only tools
         - Harmless read-only call apps({}) succeeds without touching desktop
         - Blocked calls (computer, existing browser profile, sensitive password input) are denied
#>
[CmdletBinding()]
param(
    [switch]$SkipLive
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot

Push-Location $Root
try {
    Write-Host "=== [1/2] Running pytest unit & integration suite ===" -ForegroundColor Cyan
    & uv run pytest -v
    if ($LASTEXITCODE -ne 0) {
        throw "pytest failed with exit code $LASTEXITCODE"
    }

    if (-not $SkipLive) {
        Write-Host "`n=== [2/2] Running live E2E verification against local cua-driver ===" -ForegroundColor Cyan
        & uv run python scripts/verify_e2e.py
        if ($LASTEXITCODE -ne 0) {
            throw "Live E2E check failed with exit code $LASTEXITCODE"
        }
    }

    Write-Host "`nALL CHECKS PASSED." -ForegroundColor Green
} finally {
    Pop-Location
}
