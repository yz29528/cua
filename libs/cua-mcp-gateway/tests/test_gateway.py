"""Unit and integration tests for cua-mcp-gateway (zero OS desktop side effects)."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import re
import secrets
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest
from mcp import types
from PIL import Image
from starlette.testclient import TestClient

from cua_mcp_gateway.app import create_gateway_app
from cua_mcp_gateway.approval import ApprovalRequest, ApprovalResult, LocalApprovalGate
from cua_mcp_gateway.config import GatewayConfig, is_redirect_uri_allowed, validate_loopback_host
from cua_mcp_gateway.images import compress_base64_image
from cua_mcp_gateway.policy import PolicyEngine
from cua_mcp_gateway.upstream import MockUpstreamBridge, prepare_forwarded_arguments


class StaticApprovalGate(LocalApprovalGate):
    def __init__(self, approved: bool) -> None:
        super().__init__(mode="deny", timeout_seconds=5)
        self._approved = approved
        self.requests: list[ApprovalRequest] = []

    async def request_approval(self, req: ApprovalRequest) -> ApprovalResult:
        self.requests.append(req)
        return ApprovalResult(
            approved=self._approved,
            method="test_stub",
            note="Approved in test" if self._approved else "Denied in test",
        )


def _make_config(tmp_path: Path, **overrides) -> GatewayConfig:
    defaults = dict(
        host="127.0.0.1",
        port=8765,
        oauth_client_id="test_client_id",
        oauth_client_secret="test_client_secret_value",
        admin_token="test_admin_token_value",
        mode="browser-only",
        allow_existing_browser_profile=False,
        approval_mode="deny",
        use_mock_upstream=True,
        audit_log_path=tmp_path / "audit.jsonl",
    )
    defaults.update(overrides)
    return GatewayConfig(**defaults)


def _oauth_get_token(client: TestClient, *, client_id: str = "test_client_id", client_secret: str = "test_client_secret_value") -> dict:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
    redirect_uri = "https://gemini.google.com/oauth/callback"

    r_get = client.get(
        "/oauth/authorize",
        params={
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "state": "xyz123",
            "scope": "mcp:tools",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
    )
    assert r_get.status_code == 200
    csrf = re.search(r'name="csrf_token"\s+value="([^"]+)"', r_get.text).group(1)

    r_post = client.post(
        "/oauth/authorize",
        data={"csrf_token": csrf, "decision": "approve"},
        follow_redirects=False,
    )
    assert r_post.status_code == 302
    code = parse_qs(urlparse(r_post.headers["location"]).query)["code"][0]

    r_tok = client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "client_id": client_id,
            "client_secret": client_secret,
            "code_verifier": verifier,
        },
    )
    assert r_tok.status_code == 200, r_tok.text
    return r_tok.json()


def _mcp_init(client: TestClient, token: str) -> dict[str, str]:
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }
    r = client.post(
        "/mcp",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "pytest", "version": "1.0"},
            },
        },
    )
    assert r.status_code == 200, r.text
    headers["Mcp-Session-Id"] = r.headers["mcp-session-id"]
    client.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "method": "notifications/initialized"})
    return headers


def test_loopback_host_enforcement():
    assert validate_loopback_host("127.0.0.1") == "127.0.0.1"
    for bad in ("0.0.0.0", "::", "localhost", "192.168.1.5", "example.com", ""):
        with pytest.raises(ValueError):
            validate_loopback_host(bad)


def test_redirect_uri_allowlist():
    patterns = [
        "https://oauth-redirect.googleusercontent.com/*",
        "https://gemini.google.com/*",
        "https://*.google.com/*",
        "http://127.0.0.1:*/*",
    ]
    assert is_redirect_uri_allowed("https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-abc", patterns)
    assert is_redirect_uri_allowed("https://gemini.google.com/oauth/cb", patterns)
    assert is_redirect_uri_allowed("https://connectors.google.com/cb", patterns)
    assert is_redirect_uri_allowed("http://127.0.0.1:9999/cb", patterns)
    assert not is_redirect_uri_allowed("http://gemini.google.com/oauth/cb", patterns)
    assert not is_redirect_uri_allowed("https://evil.example.com/cb", patterns)
    assert not is_redirect_uri_allowed("https://gemini.google.com/cb#frag", patterns)


def test_unauthenticated_mcp_returns_401_and_discovery(tmp_path: Path):
    cfg = _make_config(tmp_path)
    app = create_gateway_app(cfg, upstream=MockUpstreamBridge())
    with TestClient(app) as client:
        r = client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            headers={"X-Forwarded-Proto": "https", "Host": "my-gw.trycloudflare.com"},
        )
        assert r.status_code == 401
        www = r.headers.get("www-authenticate", "")
        assert 'resource_metadata="https://my-gw.trycloudflare.com/.well-known/oauth-protected-resource"' in www

        r_dcr = client.post("/oauth/register", json={"redirect_uris": ["https://gemini.google.com/cb"]})
        assert r_dcr.status_code == 403


def test_oauth_token_flow_refresh_and_revoke(tmp_path: Path):
    cfg = _make_config(tmp_path)
    app = create_gateway_app(cfg, upstream=MockUpstreamBridge())
    with TestClient(app) as client:
        tokens = _oauth_get_token(client)
        assert tokens["token_type"] == "Bearer"
        access = tokens["access_token"]
        refresh = tokens["refresh_token"]

        # Refresh token rotation
        r_ref = client.post(
            "/oauth/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": refresh,
                "client_id": cfg.oauth_client_id,
                "client_secret": cfg.oauth_client_secret,
            },
        )
        assert r_ref.status_code == 200
        new_access = r_ref.json()["access_token"]
        assert new_access != access

        # Revoke new access token -> /mcp must return 401
        r_rev = client.post(
            "/oauth/revoke",
            data={
                "token": new_access,
                "client_id": cfg.oauth_client_id,
                "client_secret": cfg.oauth_client_secret,
            },
        )
        assert r_rev.status_code == 200
        r_after = client.post("/mcp", headers={"Authorization": f"Bearer {new_access}"}, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert r_after.status_code == 401


def test_browser_only_filtering_and_isolation(tmp_path: Path):
    cfg = _make_config(tmp_path, mode="browser-only")
    bridge = MockUpstreamBridge()
    app = create_gateway_app(cfg, upstream=bridge)
    with TestClient(app) as client:
        token = _oauth_get_token(client)["access_token"]
        headers = _mcp_init(client, token)

        r_list = client.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        names = [t["name"] for t in r_list.json()["result"]["tools"]]
        assert names == ["apps", "browser"]

        # Calling `computer` is denied
        r_comp = client.post(
            "/mcp",
            headers=headers,
            json={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "computer", "arguments": {}}},
        )
        assert r_comp.json()["result"]["isError"] is True

        # Calling `browser` with profile="existing" is denied
        r_ex = client.post(
            "/mcp",
            headers=headers,
            json={"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "browser", "arguments": {"profile": "existing"}}},
        )
        assert r_ex.json()["result"]["isError"] is True

        # prepare_forwarded_arguments enforces profile="isolated" when omitted
        fwd = prepare_forwarded_arguments("browser", {"query": "docs"}, cfg)
        assert fwd["profile"] == "isolated"
        assert fwd["max_width"] == 1280


def test_sensitive_action_triggers_local_approval_hook(tmp_path: Path):
    cfg = _make_config(tmp_path, mode="full-desktop")
    bridge = MockUpstreamBridge()

    # Case 1: Local operator DENIES
    deny_gate = StaticApprovalGate(approved=False)
    app_deny = create_gateway_app(cfg, upstream=bridge, approval_gate=deny_gate)
    with TestClient(app_deny) as client:
        token = _oauth_get_token(client)["access_token"]
        headers = _mcp_init(client, token)
        r = client.post(
            "/mcp",
            headers=headers,
            json={
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "computer", "arguments": {"actions": [{"type": "powershell -c rm -rf C:\\temp"}]}},
            },
        )
        assert r.json()["result"]["isError"] is True
        assert len(deny_gate.requests) == 1
        assert deny_gate.requests[0].category == "high_risk_command"
        assert len(bridge.received_calls) == 0

    # Case 2: Local operator APPROVES
    approve_gate = StaticApprovalGate(approved=True)
    app_allow = create_gateway_app(cfg, upstream=bridge, approval_gate=approve_gate)
    with TestClient(app_allow) as client:
        token = _oauth_get_token(client)["access_token"]
        headers = _mcp_init(client, token)
        r = client.post(
            "/mcp",
            headers=headers,
            json={
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {"name": "browser", "arguments": {"query": "checkout billing page"}},
            },
        )
        assert r.json()["result"]["isError"] is False
        assert len(approve_gate.requests) == 1
        assert approve_gate.requests[0].category == "payment_or_financial"
        assert len(bridge.received_calls) == 1


def test_screenshot_compression_downscales_and_caps_bytes():
    # Generate a 2560x1440 synthetic PNG image
    img = Image.new("RGB", (2560, 1440), color=(30, 120, 210))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    raw_b64 = base64.b64encode(buf.getvalue()).decode("ascii")

    new_b64, new_mime, stats = compress_base64_image(
        raw_b64,
        "image/png",
        max_dim=1280,
        target_format="jpeg",
        quality=75,
        max_bytes=200_000,
    )
    assert new_mime == "image/jpeg"
    assert max(stats.final_size) == 1280
    assert stats.final_size == (1280, 720)
    assert stats.compressed_bytes <= 200_000
    assert len(base64.b64decode(new_b64)) == stats.compressed_bytes


def test_policy_categories(tmp_path: Path):
    policy = PolicyEngine(_make_config(tmp_path, mode="full-desktop"))
    assert policy.evaluate_tool_call("browser", {"query": "weather"}).action == "allow"
    assert policy.evaluate_tool_call("browser", {"query": "https://example.com/login"}).category == "credential_or_login"
    assert policy.evaluate_tool_call("browser", {"query": "https://checkout.stripe.com/pay"}).category == "payment_or_financial"
    assert policy.evaluate_tool_call("computer", {"text": "C:\\Users\\me\\.ssh\\id_rsa"}).category == "sensitive_path"
    assert policy.evaluate_tool_call("apps", {"launch": "notepad"}).category == "application_launch"


def test_admin_kill_rejects_proxied_and_accepts_loopback(tmp_path: Path):
    killed_flag = []
    cfg = _make_config(tmp_path)
    app = create_gateway_app(cfg, upstream=MockUpstreamBridge(), on_kill=lambda: killed_flag.append(True))
    with TestClient(app) as client:
        # Proxied request from Cloudflare must be rejected even with valid admin token
        r_proxied = client.post(
            "/admin/kill",
            headers={"X-Admin-Token": cfg.admin_token, "X-Forwarded-For": "203.0.113.10"},
        )
        assert r_proxied.status_code == 403

        # Wrong token rejected
        r_bad = client.post("/admin/kill", headers={"X-Admin-Token": "wrong"})
        assert r_bad.status_code == 401

        # Direct loopback with valid token succeeds
        r_ok = client.post("/admin/kill", headers={"X-Admin-Token": cfg.admin_token})
        assert r_ok.status_code == 200
        assert r_ok.json()["killed"] is True
        assert killed_flag == [True]


def test_audit_log_redacts_secrets(tmp_path: Path):
    cfg = _make_config(tmp_path, mode="full-desktop")
    bridge = MockUpstreamBridge()
    app = create_gateway_app(cfg, upstream=bridge, approval_gate=StaticApprovalGate(approved=False))
    with TestClient(app) as client:
        token = _oauth_get_token(client)["access_token"]
        headers = _mcp_init(client, token)
        client.post(
            "/mcp",
            headers=headers,
            json={
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {"name": "computer", "arguments": {"password": "SuperSecretPassword123!", "token": "ghp_1234567890abcdef1234567890"}},
            },
        )
    text = cfg.audit_log_path.read_text(encoding="utf-8")
    assert "SuperSecretPassword123!" not in text
    assert "ghp_1234567890abcdef1234567890" not in text
    assert token not in text
    assert cfg.oauth_client_secret not in text
    records = [json.loads(line) for line in text.strip().splitlines()]
    assert any(r.get("event") == "mcp_call_tool" and r.get("decision") == "denied_by_user" for r in records)


def test_desktop_ui_control_server_security_and_settings(tmp_path: Path):
    from cua_mcp_gateway.desktop_app import create_ui_server_app
    from cua_mcp_gateway.desktop_controller import DesktopGatewayController

    env_path = tmp_path / ".env"
    controller = DesktopGatewayController(env_path=env_path)
    assert env_path.exists()

    ui_token = "local_ui_secret_token"
    ui_app = create_ui_server_app(controller, ui_token)

    with TestClient(ui_app) as client:
        # Missing token -> 401
        assert client.get("/api/status").status_code == 401
        # Proxied request (e.g. Cloudflare) -> rejected even with valid token
        assert client.get(
            "/api/status",
            headers={"X-UI-Token": ui_token, "X-Forwarded-For": "203.0.113.5"},
        ).status_code == 401

        # Valid loopback request returns state & serves English UI HTML
        r_html = client.get(f"/?token={ui_token}")
        assert r_html.status_code == 200
        assert "Copy MCP URL" in r_html.text

        r_state = client.get("/api/status", headers={"X-UI-Token": ui_token})
        assert r_state.status_code == 200
        st = r_state.json()
        assert st["mode"] == "browser-only"
        assert st["allow_existing_browser_profile"] is False
        old_cid = st["client_id"]

        # Update permissions
        r_perm = client.post(
            "/api/permissions",
            headers={"X-UI-Token": ui_token},
            json={"mode": "full-desktop", "allow_existing_browser_profile": False, "approval_mode": "deny"},
        )
        assert r_perm.status_code == 200
        assert r_perm.json()["mode"] == "full-desktop"

        # Rotate OAuth secrets
        r_rot = client.post("/api/rotate-secrets", headers={"X-UI-Token": ui_token})
        assert r_rot.status_code == 200
        assert r_rot.json()["client_id"] != old_cid


def test_windowed_none_stdio_does_not_crash_uvicorn_or_audit(tmp_path: Path, monkeypatch):
    import sys
    import uvicorn
    from cua_mcp_gateway.audit import AuditLogger
    from cua_mcp_gateway.desktop_app import create_ui_server_app
    from cua_mcp_gateway.desktop_controller import DesktopGatewayController

    monkeypatch.setattr(sys, "stdout", None)
    monkeypatch.setattr(sys, "stderr", None)

    audit = AuditLogger(tmp_path / "windowed-audit.jsonl")
    audit.log_event("windowed_test", decision="ok")
    assert (tmp_path / "windowed-audit.jsonl").exists()

    controller = DesktopGatewayController(env_path=tmp_path / ".env")
    ui_app = create_ui_server_app(controller, "tok")
    cfg = uvicorn.Config(ui_app, host="127.0.0.1", port=18765, log_level="error", log_config=None)
    cfg.load()


def test_derive_gemini_connector_info():
    from cua_mcp_gateway.desktop_controller import derive_gemini_connector_info

    quick = derive_gemini_connector_info("https://she-thriller-mime-before.trycloudflare.com/mcp")
    assert quick["gemini_connector_name"] == "She Thriller Mime Before"
    assert quick["gemini_mention"] == "@She Thriller Mime Before"
    assert quick["gemini_setup_url"].startswith("https://gemini.google.com/customize/connectors?mcp_url=")

    named = derive_gemini_connector_info("https://cua-mcp.example.com/mcp")
    assert named["gemini_connector_name"] == "Cua Mcp"
    assert named["gemini_mention"] == "@Cua Mcp"



