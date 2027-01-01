<#
.SYNOPSIS
    Quick Test Mode: Start local MCP gateway on 127.0.0.1 + Cloudflare Quick Tunnel (trycloudflare.com).
.DESCRIPTION
    Starts cua-mcp-gateway bound strictly to 127.0.0.1:<port> and exposes it over HTTPS via
    `cloudflared tunnel --url http://127.0.0.1:<port>`. Prints the Gemini Custom Connector
    connection checklist and cleanly revokes & terminates everything on Ctrl+C.
#>
[CmdletBinding()]
param(
    [ValidateSet("browser-only", "browser-readonly", "full-desktop")]
    [string]$Mode = "",
    [ValidateSet("gui", "console", "deny")]
    [string]$ApprovalMode = "",
    [int]$Port = 0
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$EnvFile = Join-Path $Root ".env"
$RuntimeDir = Join-Path $Root ".runtime"

if (-not (Test-Path $EnvFile)) {
    Write-Host "[QuickTunnel] No .env found. Generating random OAuth secrets first..." -ForegroundColor Yellow
    & (Join-Path $PSScriptRoot "Init-Secrets.ps1")
}

if (-not (Get-Command cloudflared -ErrorAction SilentlyContinue)) {
    throw "cloudflared not found on PATH. Install Cloudflare Tunnel (cloudflared) first."
}
if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
    throw "uv not found on PATH. Install uv first."
}

# Read port and client ID from .env for display
$envMap = @{}
foreach ($line in Get-Content $EnvFile) {
    $trimmed = $line.Trim()
    if ($trimmed -and -not $trimmed.StartsWith("#") -and $trimmed.Contains("=")) {
        $kv = $trimmed.Split("=", 2)
        $envMap[$kv[0].Trim()] = $kv[1].Trim()
    }
}

$effectivePort = if ($Port -gt 0) { $Port } elseif ($envMap["GATEWAY_PORT"]) { [int]$envMap["GATEWAY_PORT"] } else { 8765 }
$effectiveMode = if ($Mode) { $Mode } elseif ($envMap["GATEWAY_MODE"]) { $envMap["GATEWAY_MODE"] } else { "browser-only" }

New-Item -ItemType Directory -Force -Path $RuntimeDir | Out-Null
$cfLogOut = Join-Path $RuntimeDir "cloudflared-quick.out.log"
$cfLogErr = Join-Path $RuntimeDir "cloudflared-quick.err.log"
$cfPidFile = Join-Path $RuntimeDir "cloudflared.pid"
Remove-Item -Force -ErrorAction SilentlyContinue $cfLogOut, $cfLogErr

$gwArgs = @("run", "cua-mcp-gateway", "--port", "$effectivePort")
if ($Mode) { $gwArgs += @("--mode", $Mode) }
if ($ApprovalMode) { $gwArgs += @("--approval-mode", $ApprovalMode) }

Write-Host "[QuickTunnel] Starting local gateway on http://127.0.0.1:$effectivePort (mode=$effectiveMode)..." -ForegroundColor Cyan
$gwProc = Start-Process -FilePath "uv" -ArgumentList $gwArgs -WorkingDirectory $Root -NoNewWindow -PassThru

$cfProc = $null
try {
    # Wait for /health to become ready
    $healthy = $false
    for ($i = 0; $i -lt 40; $i++) {
        Start-Sleep -Milliseconds 500
        if ($gwProc.HasExited) {
            throw "Gateway exited prematurely with code $($gwProc.ExitCode)."
        }
        try {
            $resp = Invoke-RestMethod -Uri "http://127.0.0.1:$effectivePort/health" -TimeoutSec 2
            if ($resp.status -eq "ok") {
                $healthy = $true
                break
            }
        } catch {
            # still starting
        }
    }
    if (-not $healthy) {
        throw "Timed out waiting for http://127.0.0.1:$effectivePort/health"
    }

    Write-Host "[QuickTunnel] Starting cloudflared Quick Tunnel -> http://127.0.0.1:$effectivePort ..." -ForegroundColor Cyan
    $cfProc = Start-Process -FilePath "cloudflared" `
        -ArgumentList @("tunnel", "--no-autoupdate", "--url", "http://127.0.0.1:$effectivePort") `
        -RedirectStandardOutput $cfLogOut `
        -RedirectStandardError $cfLogErr `
        -NoNewWindow -PassThru
    Set-Content -Path $cfPidFile -Value $cfProc.Id -Encoding ASCII

    # Poll cloudflared stderr for trycloudflare.com URL
    $tunnelUrl = $null
    for ($i = 0; $i -lt 40; $i++) {
        Start-Sleep -Milliseconds 500
        if ($cfProc.HasExited) {
            $errText = if (Test-Path $cfLogErr) { Get-Content $cfLogErr -Raw } else { "" }
            throw "cloudflared exited with code $($cfProc.ExitCode): $errText"
        }
        if (Test-Path $cfLogErr) {
            $text = Get-Content $cfLogErr -Raw -ErrorAction SilentlyContinue
            if ($text -match '(https://[a-z0-9-]+\.trycloudflare\.com)') {
                $tunnelUrl = $Matches[1]
                break
            }
        }
    }

    if (-not $tunnelUrl) {
        Write-Warning "Could not parse Quick Tunnel URL yet. Check $cfLogErr"
    } else {
        $mcpUrl = "$tunnelUrl/mcp"
        $hostFirst = ([Uri]$tunnelUrl).Host.Split(".")[0]
        $connectorName = (($hostFirst -split '[-_]+') | Where-Object { $_ } | ForEach-Object { $_.Substring(0,1).ToUpper() + $_.Substring(1) }) -join " "
        $geminiAddUrl = "https://gemini.google.com/customize/connectors?mcp_url=" + [Uri]::EscapeDataString($mcpUrl)
        Write-Host ""
        Write-Host "========================================================================" -ForegroundColor Green
        Write-Host " READY FOR GEMINI APP CUSTOM CONNECTOR (Quick Tunnel)" -ForegroundColor Green
        Write-Host "========================================================================" -ForegroundColor Green
        Write-Host "  MCP Server URL  : $mcpUrl" -ForegroundColor Yellow
        Write-Host "  Gemini @Mention : @$connectorName" -ForegroundColor Cyan
        Write-Host "  Open in Gemini  : $geminiAddUrl"
        Write-Host "  Client ID       : $($envMap['GATEWAY_OAUTH_CLIENT_ID'])"
        Write-Host "  Client Secret   : (see $EnvFile -> GATEWAY_OAUTH_CLIENT_SECRET)"
        Write-Host "  Active Mode     : $effectiveMode"
        Write-Host "------------------------------------------------------------------------" -ForegroundColor DarkGray
        Write-Host "  How to invoke in Gemini App / Web chat:" -ForegroundColor White
        Write-Host "    @$connectorName list my open browser tabs and windows" -ForegroundColor Cyan
        Write-Host "========================================================================" -ForegroundColor Green
        Write-Host "Press Ctrl+C to stop & revoke all sessions (or run .\scripts\Stop-Gateway.ps1)." -ForegroundColor Cyan
    }

    # Block until either process exits or user presses Ctrl+C
    while (-not $gwProc.HasExited -and -not $cfProc.HasExited) {
        Start-Sleep -Seconds 1
    }
} finally {
    Write-Host "`n[QuickTunnel] Shutting down and revoking sessions..." -ForegroundColor Yellow
    if ($cfProc -and -not $cfProc.HasExited) {
        Stop-Process -Id $cfProc.Id -Force -ErrorAction SilentlyContinue
    }
    Remove-Item -Force -ErrorAction SilentlyContinue $cfPidFile
    if ($gwProc -and -not $gwProc.HasExited) {
        try {
            $adminToken = $envMap["GATEWAY_ADMIN_TOKEN"]
            if ($adminToken) {
                Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:$effectivePort/admin/kill" `
                    -Headers @{ "X-Admin-Token" = $adminToken } -TimeoutSec 3 -ErrorAction SilentlyContinue | Out-Null
                Start-Sleep -Milliseconds 500
            }
        } catch {}
        if (-not $gwProc.HasExited) {
            Stop-Process -Id $gwProc.Id -Force -ErrorAction SilentlyContinue
        }
    }
    & cua-driver revoke --all 2>$null | Out-Null
    Write-Host "[QuickTunnel] Stopped cleanly." -ForegroundColor Green
}
