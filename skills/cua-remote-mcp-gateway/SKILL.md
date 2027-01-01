---
name: cua-remote-mcp-gateway
description: >-
  Start, configure, verify, or emergency-stop the local OAuth 2.0 + Streamable HTTP
  (/mcp) remote gateway (`libs/cua-mcp-gateway`) that bridges standalone `cua-driver`
  over Cloudflare Tunnel (`cloudflared`) to Gemini App / Gemini Web Custom Connectors
  and other remote OAuth MCP clients on Windows, macOS, and Linux. Use whenever a user
  asks in one sentence to expose local `cua-driver` to Gemini App / Gemini Web, get a
  remote MCP URL + OAuth credentials, switch gateway safety modes, or kill/revoke the
  remote MCP tunnel.
metadata:
  requires:
    bins:
      - cua-driver
      - cloudflared
      - uv
---

# Cua Remote MCP Gateway Skill

Turn a user's single sentence — *"Start my Cua remote MCP gateway and give me the Gemini App setup"* or *"Stop/kill my Cua remote MCP gateway"* — into a verified, safe, OAuth-protected `https://.../mcp` endpoint ready to paste into **Gemini App / Gemini Web Custom Connectors**.

## Safety Invariants (Never Violate)

1. **Loopback IPv4 only**: The local gateway MUST bind strictly to `127.0.0.1:<port>` (never `0.0.0.0`, never `::`, and never `localhost` which may resolve to `::1` and trigger Cloudflare Tunnel HTTP 502).
2. **Native host OS only**: On Windows, run strictly in **native PowerShell** — never inside WSL (`cua-driver` requires native Windows UIA & desktop access).
3. **Default safe posture**: Start in `browser-only` mode with isolated browser profiles (`GATEWAY_ALLOW_EXISTING_BROWSER_PROFILE=false`). Only switch to `full-desktop` or allow an existing logged-in browser profile if the user explicitly asks.
4. **Never expose unauthenticated MCP**: Never disable OAuth 2.0, never commit `.env` to git, and never paste secrets into public issues, PRs, or shared logs.
5. **No Cloudflare Access login gate on Named Tunnels**: Remind users NOT to enable a Cloudflare Access login page on their Named Tunnel MCP hostname (it intercepts `/.well-known/*` and `/mcp` and breaks cloud OAuth discovery/handshake).

---

## Workflow A: One-Sentence Start & Gemini App Setup

### Step 1 — Preflight environment check

Detect OS and verify required binaries (`cua-driver`, `cloudflared`, `uv`):

- **Windows (native PowerShell)**:
  ```powershell
  foreach ($b in @('cua-driver','cloudflared','uv')) { Get-Command $b -ErrorAction SilentlyContinue | Select-Object Name, Source }
  cua-driver --version
  ```
- **macOS / Linux (Bash)**:
  ```bash
  command -v cua-driver cloudflared uv
  cua-driver --version
  ```
  - On **macOS**, also check `cua-driver permissions status --json`. If Accessibility or Screen Recording is `false`, tell the user to run `cua-driver permissions grant` first.
  - On **Linux**, check whether `python3 -c "import tkinter"` succeeds; if not, set `--approval-mode console` so local approval prompts work cleanly in the terminal.

If any binary is missing, stop and give the user the exact install command (do not install system binaries silently without confirmation):
- `cua-driver`: `curl -fsSL https://cua.ai/driver/install.sh | bash` (macOS/Linux) or the official Windows installer
- `cloudflared`: `winget install Cloudflare.cloudflared` (Windows) / `brew install cloudflared` (macOS) / distro package (Linux)
- `uv`: `winget install astral-sh.uv` (Windows) / `curl -LsSf https://astral.sh/uv/install.sh | sh` (macOS/Linux)

### Step 2 — Locate gateway directory, install venv, and initialize `.env`

Locate `libs/cua-mcp-gateway` in the current `cua` repository (if outside the repo, ask whether to clone it).

- **Windows (PowerShell)**:
  ```powershell
  cd libs\cua-mcp-gateway
  uv sync --extra dev
  if (-not (Test-Path .env)) { .\scripts\Init-Secrets.ps1 }
  ```
- **macOS / Linux (Bash)**:
  ```bash
  cd libs/cua-mcp-gateway
  uv sync --extra dev
  [ -f .env ] || bash ./scripts/init-secrets.sh
  ```

*(Optional first-time check before opening a public tunnel)*: run `.\scripts\Self-Test.ps1` (Windows) or `bash ./scripts/self-test.sh` (macOS/Linux) to verify `401` enforcement, OAuth 2.0 PKCE handshake, `tools/list` filtering, and a harmless read-only `apps({})` call.

### Step 3 — Launch Gateway + Cloudflare Tunnel

Choose **Quick Tunnel** by default (zero Cloudflare account setup), or **Named Tunnel** if the user gave a tunnel name / custom domain.

#### Option 1: Quick Tunnel (default, temporary `https://*.trycloudflare.com` URL)
Run as a background daemon so the session stays alive while you parse the public URL:
- **Windows (PowerShell)**:
  ```powershell
  .\scripts\Start-QuickTunnel.ps1            # default: browser-only
  # or: .\scripts\Start-QuickTunnel.ps1 -Mode browser-readonly
  # or: .\scripts\Start-QuickTunnel.ps1 -Mode full-desktop
  ```
- **macOS / Linux (Bash)**:
  ```bash
  bash ./scripts/start-quick-tunnel.sh       # default: browser-only
  # or: bash ./scripts/start-quick-tunnel.sh --mode full-desktop
  ```

#### Option 2: Named Tunnel (fixed custom domain)
- **Windows (PowerShell)**:
  ```powershell
  .\scripts\Start-NamedTunnel.ps1 -TunnelName <tunnel-name> -PublicUrl https://<your-domain>
  ```
- **macOS / Linux (Bash)**:
  ```bash
  bash ./scripts/start-named-tunnel.sh --tunnel <tunnel-name> --public-url https://<your-domain>
  ```

### Step 4 — Verify live public endpoint before handing it to the user

Wait until the tunnel outputs its `https://<domain>` URL (or read `.runtime/cloudflared-quick.err.log` on Windows / `.runtime/cloudflared-quick.log` on macOS/Linux), then verify two public HTTP checks:
1. `GET https://<domain>/.well-known/oauth-protected-resource` returns `200` and `"resource": "https://<domain>/mcp"`.
2. Unauthenticated `POST https://<domain>/mcp` returns `401` with a `WWW-Authenticate` header.

### Step 5 — Present the Gemini App Custom Connector Card & `@Mention` Usage

Derive the default Gemini connector display name from the first DNS label of `<live-tunnel-domain>` (split on `-`/`_`, Title-Case each word — e.g. `she-thriller-mime-before.trycloudflare.com` → **`She Thriller Mime Before`**, or `cua.yourdomain.com` → **`Cua`**) and construct the pre-filled Gemini setup link `https://gemini.google.com/customize/connectors?mcp_url=<url-encoded https://<live-tunnel-domain>/mcp>`.

Read `GATEWAY_OAUTH_CLIENT_ID` (and, if the user is in a private local chat and asks for copy-paste convenience, `GATEWAY_OAUTH_CLIENT_SECRET` — otherwise point them to `.env`) and reply with a concise, copy-ready card:

| Gemini Custom Connector Field | Value |
| --- | --- |
| **MCP Server URL** | `https://<live-tunnel-domain>/mcp` |
| **One-Click Gemini Setup Link** | `https://gemini.google.com/customize/connectors?mcp_url=<url-encoded-mcp-url>` |
| **Gemini `@` Mention Name** | **`@<Derived Connector Name>`** *(auto-generated by Gemini from the subdomain)* |
| **Authentication** | `OAuth 2.0` (expand **Other settings** in Gemini) |
| **Client ID** | `<GATEWAY_OAUTH_CLIENT_ID>` |
| **Client Secret** | `<GATEWAY_OAUTH_CLIENT_SECRET or "see libs/cua-mcp-gateway/.env">` |
| **Active Mode** | `browser-only` (isolated browser, local approval popups active) |

Always tell the user explicitly how to finish connecting and how to call it in Gemini App / Gemini Web:
1. Open the **One-Click Gemini Setup Link** (or go to **Gemini → Customize → Connected Apps → + Custom**), expand **Other settings**, paste **Client ID** and **Client Secret**, and click **Next → Connect**.
2. Approve Google Account Linking (**Agree & Continue**) and click **Approve Access** on the local gateway OAuth consent page.
3. **How to invoke in Gemini chat**: Type **`@<Derived Connector Name>`** at the start of any prompt in Gemini App or Gemini Web — for example:
   - `@<Derived Connector Name> list my open browser windows`
   - `@<Derived Connector Name> open https://example.com in an isolated browser and summarize it`
   *(Tip: Quick Tunnel subdomains change on restart; configure a Cloudflare Named Tunnel such as `cua.<yourdomain>` to get a clean permanent `@Cua` mention.)*
4. Sensitive remote actions (passwords, login pages, payments, shell commands, sensitive files) will pause and open a local confirmation dialog on this machine.
5. To stop immediately at any time, say *"stop my Cua remote MCP"* or run the emergency kill switch below.

---

## Workflow B: Emergency Kill Switch / Stop

Whenever the user asks to stop, disconnect, or revoke remote access:

- **Windows (PowerShell)**:
  ```powershell
  .\libs\cua-mcp-gateway\scripts\Stop-Gateway.ps1
  ```
- **macOS / Linux (Bash)**:
  ```bash
  bash ./libs/cua-mcp-gateway/scripts/stop-gateway.sh
  ```

This hits the local-only `/admin/kill` endpoint, revokes all OAuth tokens, executes `cua-driver revoke --all`, and terminates both the gateway and `cloudflared` tunnel. Confirm to the user that the tunnel and all remote sessions are terminated.
