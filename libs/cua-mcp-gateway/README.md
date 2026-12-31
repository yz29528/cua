# Cua Driver Remote MCP Gateway (`cua-mcp-gateway`)

Optional local **OAuth 2.0 + Streamable HTTP (`/mcp`)** gateway bridging standalone `cua-driver` (Windows, macOS, Linux) to remote cloud MCP hosts such as **Gemini App / Gemini Web Custom Connectors** via **Cloudflare Tunnel (`cloudflared`)**.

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
        │  • Local approval dialog for passwords, payments, shell cmds, sensitive paths
        │  • Automatic screenshot downscaling (<= 1280px, JPEG/WebP) + 55s atomic timeout
        │  • Redacted JSONL audit log + one-click kill switch
        │  Local stdio (bounded capability manifest v3 + isolated browser default)
        ▼
cua-driver (native Windows / macOS / Linux host)
```

## Desktop App & Standalone Executable (Windows / macOS / Linux)

Prefer a minimal floating card UI instead of terminal scripts? Launch the all-English desktop app (`cua-mcp-gateway-ui`) or double-click the packaged standalone executable:

- **Run from source (all OSes)**:
  ```bash
  cd libs/cua-mcp-gateway
  uv sync --extra desktop
  uv run cua-mcp-gateway-ui
  ```
- **Build standalone executable locally**:
  - **Windows** (`dist\CuaMCPGateway.exe`): `.\scripts\Build-Executable.ps1`
  - **macOS** (`dist/CuaMCPGateway.app` + `.zip`): `bash ./scripts/build-executable.sh`
  - **Linux** (`dist/CuaMCPGateway` + `.tar.gz`): `bash ./scripts/build-executable.sh`
- **Automated 3-platform CI builds**: Trigger [`.github/workflows/cua-mcp-gateway-build.yml`](../../.github/workflows/cua-mcp-gateway-build.yml) via **Actions → Run workflow** or push a `cua-mcp-gateway-v*` tag to produce Windows, macOS, and Linux binaries in parallel.

On launch, the app automatically initializes local OAuth secrets (saved under `%LOCALAPPDATA%\CuaMCPGateway\.env` on Windows, `~/Library/Application Support/CuaMCPGateway/.env` on macOS, or `~/.config/cua-mcp-gateway/.env` on Linux when frozen), starts `cua-driver` + the `127.0.0.1` OAuth MCP gateway + Cloudflare Tunnel, and shows a compact **Connected** card with **Copy MCP URL**, **Copy OAuth**, **Permissions**, and **Settings**.

---

## One-Sentence Setup via Coding Agents (Antigravity, Codex, Claude Code)

This repository includes the cross-platform skill [`skills/cua-remote-mcp-gateway/SKILL.md`](../../skills/cua-remote-mcp-gateway/SKILL.md). Once your coding agent has access to the repo (or the skill is copied/linked into your agent's skills directory), simply tell it:

> *"Start my Cua remote MCP gateway and give me the Gemini App Custom Connector config."*

The agent automatically checks prerequisites, initializes `.env` secrets, starts the `127.0.0.1` gateway + Cloudflare Tunnel, verifies `401`/OAuth discovery over the live HTTPS URL, and returns a copy-ready Gemini App configuration card. Say *"Stop / emergency-kill my Cua remote MCP gateway"* to revoke all tokens and shut down immediately.

---

## Manual Quick Start

### Windows 11 (Native PowerShell — do not use WSL)

```powershell
cd libs\cua-mcp-gateway
uv sync --extra dev
.\scripts\Init-Secrets.ps1
.\scripts\Self-Test.ps1

# Mode A: Quick Test Mode (temporary https://*.trycloudflare.com/mcp URL)
.\scripts\Start-QuickTunnel.ps1

# Optional mode overrides:
.\scripts\Start-QuickTunnel.ps1 -Mode browser-readonly
.\scripts\Start-QuickTunnel.ps1 -Mode full-desktop

# Emergency Kill Switch:
.\scripts\Stop-Gateway.ps1
```

### macOS & Linux (Bash)

> On **macOS**, run `cua-driver permissions grant` once first to grant Accessibility & Screen Recording permissions.
> On **Linux**, if `python3-tk` is not installed, pass `--approval-mode console` so sensitive actions prompt in the terminal.

```bash
cd libs/cua-mcp-gateway
uv sync --extra dev
bash ./scripts/init-secrets.sh
bash ./scripts/self-test.sh

# Mode A: Quick Test Mode (temporary https://*.trycloudflare.com/mcp URL)
bash ./scripts/start-quick-tunnel.sh

# Optional mode overrides:
bash ./scripts/start-quick-tunnel.sh --mode browser-readonly
bash ./scripts/start-quick-tunnel.sh --mode full-desktop

# Emergency Kill Switch:
bash ./scripts/stop-gateway.sh
```

---

## Mode B: Fixed Custom Domain (Cloudflare Named Tunnel)

1. Authenticate & create a Named Tunnel once:
   ```bash
   cloudflared tunnel login
   cloudflared tunnel create cua-mcp
   cloudflared tunnel route dns cua-mcp cua-mcp.yourdomain.com
   ```
2. Configure `~/.cloudflared/config.yml` (on Windows: `%USERPROFILE%\.cloudflared\config.yml`):
   ```yaml
   tunnel: cua-mcp
   credentials-file: /path/to/.cloudflared/<TUNNEL_ID>.json

   ingress:
     - hostname: cua-mcp.yourdomain.com
       service: http://127.0.0.1:8765
     - service: http_status:404
   ```
   > **Important:** Always use `http://127.0.0.1:8765` (not `localhost`, which can resolve to `::1` and trigger HTTP 502).
   > **Important:** Do **NOT** place a **Cloudflare Access** login page in front of `cua-mcp.yourdomain.com`! Cloudflare Access intercepts `/.well-known/*` and `/mcp` with a login redirect, breaking Gemini's OAuth discovery and token exchange. Authentication is enforced by the gateway's OAuth 2.0 layer.
3. Start with your fixed domain:
   - Windows: `.\scripts\Start-NamedTunnel.ps1 -TunnelName cua-mcp -PublicUrl https://cua-mcp.yourdomain.com`
   - macOS/Linux: `bash ./scripts/start-named-tunnel.sh --tunnel cua-mcp --public-url https://cua-mcp.yourdomain.com`

---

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
