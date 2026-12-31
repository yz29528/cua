<#
.SYNOPSIS
    Emergency Kill Switch: immediately revokes OAuth tokens, revokes cua-driver grants,
    and stops both the local MCP gateway and cloudflared tunnel.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Continue"
$Root = Split-Path -Parent $PSScriptRoot
$EnvFile = Join-Path $Root ".env"
$RuntimeDir = Join-Path $Root ".runtime"

$port = 8765
$adminToken = ""
if (Test-Path $EnvFile) {
    foreach ($line in Get-Content $EnvFile) {
        $trimmed = $line.Trim()
        if ($trimmed -match '^GATEWAY_PORT=(.+)$') { $port = [int]$Matches[1].Trim() }
        if ($trimmed -match '^GATEWAY_ADMIN_TOKEN=(.+)$') { $adminToken = $Matches[1].Trim() }
    }
}

Write-Host "[KILL SWITCH] Triggering emergency shutdown..." -ForegroundColor Red

# 1. Try local loopback /admin/kill endpoint first
if ($adminToken) {
    try {
        $resp = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:$port/admin/kill" `
            -Headers @{ "X-Admin-Token" = $adminToken } -TimeoutSec 3
        Write-Host "[KILL SWITCH] Gateway acknowledged kill (revoked_tokens=$($resp.revoked_tokens))." -ForegroundColor Yellow
    } catch {
        Write-Host "[KILL SWITCH] Gateway HTTP endpoint not reachable (may already be stopped)." -ForegroundColor DarkGray
    }
}

# 2. Stop recorded PIDs (gateway + cloudflared)
foreach ($pidName in @("cloudflared.pid", "gateway.pid")) {
    $pidPath = Join-Path $RuntimeDir $pidName
    if (Test-Path $pidPath) {
        $procId = (Get-Content $pidPath -Raw).Trim()
        if ($procId -match '^\d+$') {
            $p = Get-Process -Id ([int]$procId) -ErrorAction SilentlyContinue
            if ($p) {
                Stop-Process -Id ([int]$procId) -Force -ErrorAction SilentlyContinue
                Write-Host "[KILL SWITCH] Terminated $pidName (PID $procId)." -ForegroundColor Yellow
            }
        }
        Remove-Item -Force -ErrorAction SilentlyContinue $pidPath
    }
}

# 3. Run cua-driver native kill switch
if (Get-Command cua-driver -ErrorAction SilentlyContinue) {
    & cua-driver revoke --all 2>$null | Out-Null
    Write-Host "[KILL SWITCH] Executed 'cua-driver revoke --all'." -ForegroundColor Yellow
}

Write-Host "[KILL SWITCH] All remote gateway sessions & tunnels stopped." -ForegroundColor Green
