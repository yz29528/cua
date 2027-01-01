<#
.SYNOPSIS
    Fixed Domain Mode: Start local MCP gateway on 127.0.0.1 + Cloudflare Named Tunnel.
.DESCRIPTION
    Starts cua-mcp-gateway bound strictly to 127.0.0.1:<port> and runs a pre-configured
    Cloudflare Named Tunnel (`cloudflared tunnel run <TunnelName>`).

    IMPORTANT: Do NOT enable a Cloudflare Access login page on your MCP hostname!
    Cloudflare Access intercepts /.well-known/* and /mcp with an interactive login redirect,
    which breaks Gemini Custom Connector OAuth discovery and token handshakes.
    Authentication is handled by the gateway's own OAuth 2.0 layer.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$TunnelName,
    [string]$PublicUrl = "",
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
    throw "No .env found at $EnvFile. Run .\scripts\Init-Secrets.ps1 first."
}
if (-not (Get-Command cloudflared -ErrorAction SilentlyContinue)) {
    throw "cloudflared not found on PATH."
}

$envMap = @{}
foreach ($line in Get-Content $EnvFile) {
    $trimmed = $line.Trim()
    if ($trimmed -and -not $trimmed.StartsWith("#") -and $trimmed.Contains("=")) {
        $kv = $trimmed.Split("=", 2)
        $envMap[$kv[0].Trim()] = $kv[1].Trim()
    }
}

$effectivePort = if ($Port -gt 0) { $Port } elseif ($envMap["GATEWAY_PORT"]) { [int]$envMap["GATEWAY_PORT"] } else { 8765 }
$effectivePublic = if ($PublicUrl) { $PublicUrl.TrimEnd("/") } elseif ($envMap["GATEWAY_PUBLIC_BASE_URL"]) { $envMap["GATEWAY_PUBLIC_BASE_URL"].TrimEnd("/") } else { "" }

if ($PublicUrl) {
    $env:GATEWAY_PUBLIC_BASE_URL = $effectivePublic
}

New-Item -ItemType Directory -Force -Path $RuntimeDir | Out-Null
$cfPidFile = Join-Path $RuntimeDir "cloudflared.pid"

$gwArgs = @("run", "cua-mcp-gateway", "--port", "$effectivePort")
if ($Mode) { $gwArgs += @("--mode", $Mode) }
if ($ApprovalMode) { $gwArgs += @("--approval-mode", $ApprovalMode) }

Write-Host "[NamedTunnel] Starting local gateway on http://127.0.0.1:$effectivePort ..." -ForegroundColor Cyan
$gwProc = Start-Process -FilePath "uv" -ArgumentList $gwArgs -WorkingDirectory $Root -NoNewWindow -PassThru
$cfProc = $null

try {
    for ($i = 0; $i -lt 40; $i++) {
        Start-Sleep -Milliseconds 500
        if ($gwProc.HasExited) { throw "Gateway exited with code $($gwProc.ExitCode)." }
        try {
            $resp = Invoke-RestMethod -Uri "http://127.0.0.1:$effectivePort/health" -TimeoutSec 2
            if ($resp.status -eq "ok") { break }
        } catch {}
    }

    Write-Host "[NamedTunnel] Starting cloudflared tunnel '$TunnelName'..." -ForegroundColor Cyan
    Write-Host "[NamedTunnel] Reminder: Ensure Cloudflare Access is DISABLED on this hostname so OAuth handshake is not blocked." -ForegroundColor Yellow

    $cfProc = Start-Process -FilePath "cloudflared" `
        -ArgumentList @("tunnel", "--no-autoupdate", "run", $TunnelName) `
        -NoNewWindow -PassThru
    Set-Content -Path $cfPidFile -Value $cfProc.Id -Encoding ASCII

    if ($effectivePublic) {
        $mcpUrl = "$effectivePublic/mcp"
        $hostFirst = ([Uri]$effectivePublic).Host.Split(".")[0]
        $connectorName = (($hostFirst -split '[-_]+') | Where-Object { $_ } | ForEach-Object { $_.Substring(0,1).ToUpper() + $_.Substring(1) }) -join " "
        $geminiAddUrl = "https://gemini.google.com/customize/connectors?mcp_url=" + [Uri]::EscapeDataString($mcpUrl)
        Write-Host ""
        Write-Host "========================================================================" -ForegroundColor Green
        Write-Host " READY FOR GEMINI APP CUSTOM CONNECTOR (Named Tunnel)" -ForegroundColor Green
        Write-Host "========================================================================" -ForegroundColor Green
        Write-Host "  MCP Server URL  : $mcpUrl" -ForegroundColor Yellow
        Write-Host "  Gemini @Mention : @$connectorName" -ForegroundColor Cyan
        Write-Host "  Open in Gemini  : $geminiAddUrl"
        Write-Host "  Client ID       : $($envMap['GATEWAY_OAUTH_CLIENT_ID'])"
        Write-Host "  Client Secret   : (see $EnvFile -> GATEWAY_OAUTH_CLIENT_SECRET)"
        Write-Host "------------------------------------------------------------------------" -ForegroundColor DarkGray
        Write-Host "  How to invoke in Gemini App / Web chat:" -ForegroundColor White
        Write-Host "    @$connectorName list my open browser tabs and windows" -ForegroundColor Cyan
        Write-Host "========================================================================" -ForegroundColor Green
    }

    while (-not $gwProc.HasExited -and -not $cfProc.HasExited) {
        Start-Sleep -Seconds 1
    }
} finally {
    Write-Host "`n[NamedTunnel] Shutting down and revoking sessions..." -ForegroundColor Yellow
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
    Write-Host "[NamedTunnel] Stopped cleanly." -ForegroundColor Green
}
