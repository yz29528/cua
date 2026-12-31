"""Live end-to-end self-check against the real local cua-driver binary on Windows.

Runs the full gateway in-process over a real 127.0.0.1 ephemeral TCP port,
never clicks or modifies desktop windows, and verifies:
  1. Unauthenticated POST /mcp returns 401 + RFC 9728 WWW-Authenticate header.
  2. OAuth discovery endpoints return valid metadata.
  3. Full OAuth 2.0 Authorization Code + PKCE S256 handshake issues Bearer token.
  4. MCP Streamable HTTP initialize + tools/list returns filtered browser-only tools.
  5. Safe read-only call apps({}) succeeds through real cua-driver 0.87.0.
  6. Blocked desktop/existing-profile/sensitive calls are refused and logged cleanly.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import re
import secrets
import socket
import sys
import tempfile
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import httpx
import uvicorn

from cua_mcp_gateway.app import create_gateway_app
from cua_mcp_gateway.config import GatewayConfig


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _make_pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
    return verifier, challenge


async def run_e2e() -> None:
    port = _find_free_port()
    client_id = "e2e_client_" + secrets.token_hex(8)
    client_secret = "e2e_secret_" + secrets.token_hex(16)
    admin_token = "e2e_admin_" + secrets.token_hex(12)

    with tempfile.TemporaryDirectory(prefix="cua-gw-e2e-") as tmp:
        audit_path = Path(tmp) / "audit.jsonl"
        config = GatewayConfig(
            host="127.0.0.1",
            port=port,
            oauth_client_id=client_id,
            oauth_client_secret=client_secret,
            admin_token=admin_token,
            mode="browser-only",
            allow_existing_browser_profile=False,
            approval_mode="deny",
            audit_log_path=audit_path,
        )
        app = create_gateway_app(config)
        uv_cfg = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
        server = uvicorn.Server(uv_cfg)
        server_task = asyncio.create_task(server.serve())

        base = f"http://127.0.0.1:{port}"
        try:
            async with httpx.AsyncClient(base_url=base, timeout=30.0) as client:
                # Wait for health
                for _ in range(40):
                    try:
                        r = await client.get("/health")
                        if r.status_code == 200 and r.json().get("status") == "ok":
                            health = r.json()
                            print(f"[PASS] /health ok -> upstream={health['upstream']}")
                            break
                    except Exception:
                        pass
                    await asyncio.sleep(0.25)
                else:
                    raise RuntimeError("Gateway failed to become healthy")

                # 1. Unauthenticated /mcp -> 401
                r_unauth = await client.post(
                    "/mcp",
                    json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                    headers={"Accept": "application/json, text/event-stream"},
                )
                assert r_unauth.status_code == 401, f"Expected 401, got {r_unauth.status_code}"
                assert "resource_metadata=" in r_unauth.headers.get("www-authenticate", "")
                print("[PASS] Unauthenticated POST /mcp returned 401 + WWW-Authenticate")

                # 2. OAuth discovery metadata (simulate Cloudflare Tunnel forwarded headers)
                r_prm = await client.get(
                    "/.well-known/oauth-protected-resource",
                    headers={"X-Forwarded-Proto": "https", "Host": "demo.trycloudflare.com"},
                )
                assert r_prm.status_code == 200
                prm = r_prm.json()
                assert prm["resource"] == "https://demo.trycloudflare.com/mcp"

                r_as = await client.get(
                    "/.well-known/oauth-authorization-server",
                    headers={"X-Forwarded-Proto": "https", "Host": "demo.trycloudflare.com"},
                )
                assert r_as.status_code == 200
                as_meta = r_as.json()
                assert as_meta["authorization_endpoint"] == "https://demo.trycloudflare.com/oauth/authorize"
                assert as_meta["token_endpoint"] == "https://demo.trycloudflare.com/oauth/token"
                print("[PASS] OAuth RFC 9728 / RFC 8414 discovery metadata verified")

                # 3. OAuth 2.0 Authorization Code + PKCE S256
                verifier, challenge = _make_pkce()
                redirect_uri = f"http://127.0.0.1:{port}/callback"
                state = secrets.token_urlsafe(12)
                r_auth_get = await client.get(
                    "/oauth/authorize",
                    params={
                        "response_type": "code",
                        "client_id": client_id,
                        "redirect_uri": redirect_uri,
                        "state": state,
                        "scope": "mcp:tools",
                        "code_challenge": challenge,
                        "code_challenge_method": "S256",
                    },
                )
                assert r_auth_get.status_code == 200
                match = re.search(r'name="csrf_token"\s+value="([^"]+)"', r_auth_get.text)
                assert match, "CSRF token missing from consent page"
                csrf_token = match.group(1)

                r_auth_post = await client.post(
                    "/oauth/authorize",
                    data={"csrf_token": csrf_token, "decision": "approve"},
                    follow_redirects=False,
                )
                assert r_auth_post.status_code == 302
                loc = r_auth_post.headers["location"]
                q = parse_qs(urlparse(loc).query)
                assert q["state"][0] == state
                auth_code = q["code"][0]

                r_tok = await client.post(
                    "/oauth/token",
                    data={
                        "grant_type": "authorization_code",
                        "code": auth_code,
                        "redirect_uri": redirect_uri,
                        "client_id": client_id,
                        "client_secret": client_secret,
                        "code_verifier": verifier,
                    },
                )
                assert r_tok.status_code == 200, r_tok.text
                access_token = r_tok.json()["access_token"]
                print("[PASS] OAuth 2.0 Authorization Code + PKCE S256 token exchange succeeded")

                # 4. Streamable HTTP MCP initialize + tools/list
                mcp_headers = {
                    "Authorization": f"Bearer {access_token}",
                    "Accept": "application/json, text/event-stream",
                    "Content-Type": "application/json",
                }
                r_init = await client.post(
                    "/mcp",
                    headers=mcp_headers,
                    json={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2025-03-26",
                            "capabilities": {},
                            "clientInfo": {"name": "e2e-verifier", "version": "1.0"},
                        },
                    },
                )
                assert r_init.status_code == 200, r_init.text
                session_id = r_init.headers.get("mcp-session-id")
                assert session_id, "Missing Mcp-Session-Id header"
                mcp_headers["Mcp-Session-Id"] = session_id

                # Send notifications/initialized
                r_notif = await client.post(
                    "/mcp",
                    headers=mcp_headers,
                    json={"jsonrpc": "2.0", "method": "notifications/initialized"},
                )
                assert r_notif.status_code in {200, 202}

                r_list = await client.post(
                    "/mcp",
                    headers=mcp_headers,
                    json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                )
                assert r_list.status_code == 200, r_list.text
                tools = [t["name"] for t in r_list.json()["result"]["tools"]]
                assert "browser" in tools and "apps" in tools, f"Unexpected tools: {tools}"
                assert "computer" not in tools, f"Desktop tool 'computer' leaked in browser-only mode: {tools}"
                print(f"[PASS] tools/list returned browser-only tools: {tools}")

                # 5. Safe read-only call: apps({}) lists windows/browser status without touching desktop
                r_apps = await client.post(
                    "/mcp",
                    headers=mcp_headers,
                    json={
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "apps", "arguments": {}},
                    },
                )
                assert r_apps.status_code == 200, r_apps.text
                apps_res = r_apps.json()["result"]
                assert not apps_res.get("isError"), f"apps({{}}) returned error: {apps_res}"
                first_text = apps_res["content"][0]["text"]
                print(f"[PASS] Read-only apps({{}}) succeeded ({len(first_text)} chars returned, zero desktop clicks)")

                # 6. Security guardrail enforcement checks
                for label, call_params in [
                    ("desktop tool in browser-only", {"name": "computer", "arguments": {}}),
                    ("existing browser profile", {"name": "browser", "arguments": {"profile": "existing"}}),
                    ("sensitive password action", {"name": "browser", "arguments": {"query": "enter password"}}),
                ]:
                    r_blk = await client.post(
                        "/mcp",
                        headers=mcp_headers,
                        json={"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": call_params},
                    )
                    assert r_blk.status_code == 200
                    blk = r_blk.json()["result"]
                    assert blk.get("isError") is True, f"Expected policy block for {label}, got {blk}"
                print("[PASS] Security guardrails blocked desktop tool, existing profile, and password input")

                # 7. Verify audit log contains no raw OAuth tokens or secrets
                audit_text = audit_path.read_text(encoding="utf-8")
                assert access_token not in audit_text
                assert client_secret not in audit_text
                lines = [json.loads(ln) for ln in audit_text.strip().splitlines()]
                assert len(lines) >= 5
                print(f"[PASS] Structured redacted audit log verified ({len(lines)} events, zero secret leakage)")
        finally:
            server.should_exit = True
            await server_task


if __name__ == "__main__":
    try:
        asyncio.run(run_e2e())
    except Exception as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        sys.exit(1)
