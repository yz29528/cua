<#
.SYNOPSIS
    Generate random OAuth 2.0 Client ID, Client Secret, and local Admin Kill-Switch Token into .env.
.DESCRIPTION
    Creates libs/cua-mcp-gateway/.env from .env.example with cryptographically secure random secrets.
    Refuses to overwrite an existing .env unless -Force is passed.
#>
[CmdletBinding()]
param(
    [switch]$Force,
    [ValidateSet("browser-only", "browser-readonly", "full-desktop")]
    [string]$Mode = "browser-only",
    [int]$Port = 8765
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$EnvExample = Join-Path $Root ".env.example"
$EnvFile = Join-Path $Root ".env"

if ((Test-Path $EnvFile) -and (-not $Force)) {
    Write-Host "[Init-Secrets] .env already exists at $EnvFile" -ForegroundColor Yellow
    Write-Host "Use -Force if you want to rotate secrets and overwrite .env." -ForegroundColor Yellow
    exit 0
}

function New-UrlSafeSecret([int]$ByteLength) {
    $bytes = New-Object byte[] $ByteLength
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($bytes)
    } finally {
        $rng.Dispose()
    }
    return ([Convert]::ToBase64String($bytes) -replace '\+', '-' -replace '/', '_' -replace '=', '')
}

$clientId = "cua_client_" + (New-UrlSafeSecret 16)
$clientSecret = "cua_secret_" + (New-UrlSafeSecret 32)
$adminToken = "cua_admin_" + (New-UrlSafeSecret 24)

$content = Get-Content -Path $EnvExample -Raw -Encoding UTF8
$content = $content -replace 'GATEWAY_PORT=.*', "GATEWAY_PORT=$Port"
$content = $content -replace 'GATEWAY_MODE=.*', "GATEWAY_MODE=$Mode"
$content = $content -replace 'GATEWAY_OAUTH_CLIENT_ID=.*', "GATEWAY_OAUTH_CLIENT_ID=$clientId"
$content = $content -replace 'GATEWAY_OAUTH_CLIENT_SECRET=.*', "GATEWAY_OAUTH_CLIENT_SECRET=$clientSecret"
$content = $content -replace 'GATEWAY_ADMIN_TOKEN=.*', "GATEWAY_ADMIN_TOKEN=$adminToken"

Set-Content -Path $EnvFile -Value $content -Encoding UTF8 -NoNewline

# Verify .env is ignored by git
$gitCheck = & git -C $Root check-ignore .env 2>$null
if (-not $gitCheck) {
    Write-Warning ".env is NOT ignored by git! Check .gitignore immediately before committing."
}

Write-Host ""
Write-Host "========================================================================" -ForegroundColor Green
Write-Host " Generated local gateway secrets in: $EnvFile" -ForegroundColor Green
Write-Host "========================================================================" -ForegroundColor Green
Write-Host "  Mode          : $Mode"
Write-Host "  Local Bind    : http://127.0.0.1:$Port/mcp"
Write-Host "  Client ID     : $clientId"
Write-Host "  Client Secret : $clientSecret"
Write-Host "  Admin Token   : (saved in .env; used by Stop-Gateway.ps1)"
Write-Host "========================================================================" -ForegroundColor Green
Write-Host "Keep .env private. It is excluded by .gitignore." -ForegroundColor Cyan
