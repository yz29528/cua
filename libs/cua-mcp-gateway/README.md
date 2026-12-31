# Cua Driver Remote MCP Gateway (`cua-mcp-gateway`)

Optional local **OAuth 2.0 + Streamable HTTP (`/mcp`)** gateway bridging standalone Windows `cua-driver` to remote cloud MCP hosts such as **Gemini App / Gemini Web Custom Connectors** via **Cloudflare Tunnel (`cloudflared`)**.

Aligned with [RFC #3197](https://github.com/trycua/cua/issues/3197), this gateway keeps OAuth, public HTTPS edge policy, approval hooks, and payload compression **outside** the `cua-driver` core binary while binding `cua-driver` to an immutable `--permission-mode bounded` capability manifest.

## Architecture

```text
Gemini App / Gemini Web (Cloud Custom Connector)
        │  HTTPS + OAuth 2.0 (Authorization Code + PKCE S256) + Streamable HTTP (/mcp)
        ▼
Cloudflare Tunnel (cloudflared)
        │  Loopback HTTP strictly to 127.0.0.1:<port> (never 0.0.0.0 / never ::1)
        ▼
cua-mcp-gateway (Uvicorn + Starlette + Official MCP Python SDK)
        │  • OAuth 2.0 discovery (RFC 9728 / RFC 8414) + token validation & header stripping
        │  • Mode allowlist: browser-only (default) | browser-readonly | full-desktop
        │  • Local Windows approval dialog for passwords, payments, shell cmds, sensitive paths
        │  • Automatic screenshot downscaling (<= 1280px, JPEG/WebP) + 55s atomic timeout
        │  • Redacted JSONL audit log + one-click kill switch
        │  Local stdio (bounded capability manifest v3 + isolated browser default)
        ▼
cua-driver (native Windows PowerShell / UIA)
```

## Quick Start (Windows 11 Native PowerShell)

> Run all commands in **native Windows PowerShell** (not WSL) so `cua-driver` has native UIA & window access.

### 1. Install dependencies & generate local OAuth secrets

```powershell
cd libs\cua-mcp-gateway
uv sync --extra dev
.\scripts\Init-Secrets.ps1
```

This creates `.env` (already in `.gitignore`) with random `GATEWAY_OAUTH_CLIENT_ID`, `GATEWAY_OAUTH_CLIENT_SECRET`, and `GATEWAY_ADMIN_TOKEN`.

### 2. Run local self-check (recommended before exposing a tunnel)

```powershell
.\scripts\Self-Test.ps1
```

### 3. Start Mode A: Quick Test Mode (Cloudflare Quick Tunnel)

```powershell
.\scripts\Start-QuickTunnel.ps1
```

To temporarily switch modes:

```powershell
# Default safe mode (isolated browser only)
.\scripts\Start-QuickTunnel.ps1 -Mode browser-only

# Read-only browser observation
.\scripts\Start-QuickTunnel.ps1 -Mode browser-readonly

# Full desktop mode (still protected by local approval dialogs & bounded manifest)
.\scripts\Start-QuickTunnel.ps1 -Mode full-desktop
```

The script prints your temporary `https://<random>.trycloudflare.com/mcp` URL and credentials for Gemini App. Press `Ctrl+C` to stop and revoke all sessions.

### 4. Start Mode B: Fixed Custom Domain (Cloudflare Named Tunnel)

1. Authenticate & create a Named Tunnel once:
   ```powershell
   cloudflared tunnel login
   cloudflared tunnel create cua-mcp
   cloudflared tunnel route dns cua-mcp cua-mcp.yourdomain.com
   ```
2. Configure `%USERPROFILE%\.cloudflared\config.yml`:
   ```yaml
   tunnel: cua-mcp
   credentials-file: C:\Users\<YOUR_USER>\.cloudflared\<TUNNEL_ID>.json

   ingress:
     - hostname: cua-mcp.yourdomain.com
       service: http://127.0.0.1:8765
     - service: http_status:404
   ```
   > **Important:** Always use `http://127.0.0.1:8765` (not `localhost`, which can resolve to `::1` and trigger HTTP 502).
   > **Important:** Do **NOT** place a **Cloudflare Access** login page in front of `cua-mcp.yourdomain.com`! Cloudflare Access intercepts `/.well-known/*` and `/mcp` with a Cloudflare login redirect, breaking Gemini's OAuth discovery and token exchange. Authentication is enforced by the gateway's OAuth 2.0 layer.
3. Set `GATEWAY_PUBLIC_BASE_URL=https://cua-mcp.yourdomain.com` in `.env` and start:
   ```powershell
   .\scripts\Start-NamedTunnel.ps1 -TunnelName cua-mcp
   ```

## Emergency Kill Switch

At any time, run:

```powershell
.\scripts\Stop-Gateway.ps1
```

This calls the local-only `/admin/kill` endpoint (refuses any Cloudflare-proxied request), revokes all OAuth tokens, executes `cua-driver revoke --all`, and terminates both the gateway and `cloudflared`.

## Gemini App Custom Connector Checklist

| Field | Value |
| --- | --- |
| **MCP Server URL** | `https://<your-tunnel-domain>/mcp` |
| **Authentication** | OAuth 2.0 |
| **Client ID** | `GATEWAY_OAUTH_CLIENT_ID` from `.env` |
| **Client Secret** | `GATEWAY_OAUTH_CLIENT_SECRET` from `.env` |
| **Authorization URL** *(if asked)* | `https://<your-tunnel-domain>/oauth/authorize` |
| **Token URL** *(if asked)* | `https://<your-tunnel-domain>/oauth/token` |
| **Scope** *(if asked)* | `mcp:tools` |
