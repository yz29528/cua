<#
.SYNOPSIS
    Build a standalone Windows executable (dist\CuaMCPGateway.exe) using PyInstaller.
#>
[CmdletBinding()]
param(
    [switch]$SkipSmoke
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot

Push-Location $Root
try {
    Write-Host "[Build] Syncing desktop dependencies (pywebview + pyinstaller)..." -ForegroundColor Cyan
    & uv sync --extra dev --extra desktop
    if ($LASTEXITCODE -ne 0) { throw "uv sync failed" }

    Write-Host "[Build] Packaging CuaMCPGateway.exe with PyInstaller..." -ForegroundColor Cyan
    & uv run pyinstaller `
        --noconfirm `
        --clean `
        --onefile `
        --windowed `
        --name "CuaMCPGateway" `
        --paths "src" `
        --add-data "manifests;cua_mcp_gateway_assets/manifests" `
        --add-data "src/cua_mcp_gateway/ui;cua_mcp_gateway_assets/ui" `
        --collect-submodules "uvicorn" `
        --collect-submodules "starlette" `
        --collect-submodules "mcp.server" `
        --collect-submodules "mcp.client" `
        --collect-submodules "mcp.shared" `
        --hidden-import "mcp.types" `
        --exclude-module "mcp.cli" `
        --collect-all "webview" `
        --collect-all "pythonnet" `
        --collect-all "clr_loader" `
        --hidden-import "cua_mcp_gateway" `
        --hidden-import "cua_mcp_gateway.desktop_app" `
        --hidden-import "cua_mcp_gateway.desktop_controller" `
        --hidden-import "cua_mcp_gateway.app" `
        --hidden-import "cua_mcp_gateway.oauth" `
        --hidden-import "cua_mcp_gateway.policy" `
        --hidden-import "cua_mcp_gateway.approval" `
        --hidden-import "cua_mcp_gateway.upstream" `
        --hidden-import "cua_mcp_gateway.images" `
        --hidden-import "cua_mcp_gateway.audit" `
        --hidden-import "cua_mcp_gateway.config" `
        --hidden-import "tkinter" `
        "scripts/desktop_entry.py"

    if ($LASTEXITCODE -ne 0) { throw "PyInstaller build failed" }

    $exePath = Join-Path $Root "dist\CuaMCPGateway.exe"
    if (-not (Test-Path $exePath)) {
        throw "Expected executable not found at $exePath"
    }

    $sizeMb = [Math]::Round((Get-Item $exePath).Length / 1MB, 1)
    Write-Host "[Build] Built $exePath ($sizeMb MB)" -ForegroundColor Green

    if (-not $SkipSmoke) {
        Write-Host "[Build] Running headless smoke check on CuaMCPGateway.exe..." -ForegroundColor Cyan
        $proc = Start-Process -FilePath $exePath -ArgumentList "--headless-smoke" -Wait -PassThru -NoNewWindow
        if ($proc.ExitCode -ne 0) {
            throw "Headless smoke check failed with exit code $($proc.ExitCode)"
        }
        Write-Host "[Build] Headless smoke check PASSED." -ForegroundColor Green
    }
} finally {
    Pop-Location
}
