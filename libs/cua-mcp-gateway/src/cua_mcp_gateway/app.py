"""Starlette + MCP Streamable HTTP (/mcp) remote gateway application."""

from __future__ import annotations

import asyncio
import contextvars
import hmac
import os
import secrets
import signal
import time
from contextlib import asynccontextmanager
from typing import Any, Callable

from mcp import types
from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.types import Receive, Scope, Send

from .approval import ApprovalRequest, LocalApprovalGate
from .audit import AuditLogger
from .config import GatewayConfig
from .oauth import AccessTokenRecord, OAuthServer
from .policy import PolicyEngine
from .upstream import CuaDriverStdioBridge, MockUpstreamBridge, UpstreamBridge, postprocess_tool_result

_current_principal: contextvars.ContextVar[AccessTokenRecord | None] = contextvars.ContextVar(
    "current_oauth_principal", default=None
)


def _strip_auth_headers(scope: Scope) -> Scope:
    """Remove OAuth Authorization/Cookie headers before forwarding into the MCP session manager."""
    filtered_headers = [
        (k, v)
        for (k, v) in scope.get("headers", [])
        if k.lower() not in {b"authorization", b"cookie", b"x-admin-token"}
    ]
    new_scope = dict(scope)
    new_scope["headers"] = filtered_headers
    return new_scope


def create_gateway_app(
    config: GatewayConfig,
    *,
    upstream: UpstreamBridge | None = None,
    approval_gate: LocalApprovalGate | None = None,
    on_kill: Callable[[], None] | None = None,
) -> Starlette:
    """Build the complete Starlette ASGI application for cua-mcp-gateway."""
    audit = AuditLogger(config.audit_log_path)
    oauth = OAuthServer(config, audit)
    policy = PolicyEngine(config)
    approver = approval_gate or LocalApprovalGate(
        mode=config.approval_mode,
        timeout_seconds=config.approval_timeout_seconds,
    )
    bridge: UpstreamBridge = upstream or (
        MockUpstreamBridge() if config.use_mock_upstream else CuaDriverStdioBridge(config, audit)
    )
    started_at = time.time()

    # Low-level MCP server that filters tools and enforces policy + approval + compression
    mcp_server = Server("cua-mcp-gateway")

    @mcp_server.list_tools()
    async def handle_list_tools() -> list[types.Tool]:
        t0 = time.perf_counter()
        principal = _current_principal.get()
        client_id = principal.client_id if principal else "unknown"
        upstream_tools = await bridge.list_tools()
        filtered = [t for t in upstream_tools if policy.is_tool_visible(t.name)]
        audit.log_event(
            "mcp_list_tools",
            client_id=client_id,
            decision="allowed",
            duration_ms=(time.perf_counter() - t0) * 1000.0,
            extra={"upstream_count": len(upstream_tools), "exposed_tools": [t.name for t in filtered]},
        )
        return filtered

    @mcp_server.call_tool(validate_input=False)
    async def handle_call_tool(name: str, arguments: dict[str, Any] | None) -> types.CallToolResult:
        t0 = time.perf_counter()
        request_id = secrets.token_hex(6)
        args = dict(arguments or {})
        principal = _current_principal.get()
        client_id = principal.client_id if principal else "unknown"

        decision = policy.evaluate_tool_call(name, args)

        if decision.action == "deny":
            audit.log_event(
                "mcp_call_tool",
                request_id=request_id,
                client_id=client_id,
                tool=name,
                arguments=args,
                decision="denied_by_policy",
                reason=f"[{decision.category}] {decision.reason}",
                duration_ms=(time.perf_counter() - t0) * 1000.0,
            )
            return types.CallToolResult(
                content=[
                    types.TextContent(
                        type="text",
                        text=f"Blocked by gateway security policy ({decision.category}): {decision.reason}",
                    )
                ],
                isError=True,
            )

        approved_via: str | None = None
        if decision.action == "require_approval":
            approval = await approver.request_approval(
                ApprovalRequest(
                    request_id=request_id,
                    client_id=client_id,
                    tool_name=name,
                    category=decision.category,
                    reason=decision.reason,
                    arguments=args,
                )
            )
            if not approval.approved:
                audit.log_event(
                    "mcp_call_tool",
                    request_id=request_id,
                    client_id=client_id,
                    tool=name,
                    arguments=args,
                    decision="denied_by_user",
                    reason=f"[{decision.category}] {approval.note}",
                    duration_ms=(time.perf_counter() - t0) * 1000.0,
                )
                return types.CallToolResult(
                    content=[
                        types.TextContent(
                            type="text",
                            text=(
                                f"Sensitive action blocked ({decision.category}): {approval.note}. "
                                "Human approval on the local machine is required before proceeding."
                            ),
                        )
                    ],
                    isError=True,
                )
            approved_via = approval.method

        try:
            raw_result = await bridge.call_tool(name, args)
            processed_result, img_stats = postprocess_tool_result(raw_result, config)
            audit.log_event(
                "mcp_call_tool",
                request_id=request_id,
                client_id=client_id,
                tool=name,
                arguments=args,
                decision="approved_by_user" if approved_via else "allowed",
                reason=f"approved via {approved_via}" if approved_via else None,
                duration_ms=(time.perf_counter() - t0) * 1000.0,
                extra={"is_error": bool(processed_result.isError), "images": img_stats} if img_stats else {"is_error": bool(processed_result.isError)},
            )
            return processed_result
        except asyncio.TimeoutError:
            audit.log_event(
                "mcp_call_tool",
                request_id=request_id,
                client_id=client_id,
                tool=name,
                arguments=args,
                decision="timeout",
                reason=f"Exceeded {config.tool_timeout_seconds}s tool timeout",
                duration_ms=(time.perf_counter() - t0) * 1000.0,
            )
            return types.CallToolResult(
                content=[
                    types.TextContent(
                        type="text",
                        text=(
                            f"Tool '{name}' timed out after {config.tool_timeout_seconds}s "
                            "(aborted before cloud client timeout)."
                        ),
                    )
                ],
                isError=True,
            )
        except Exception as exc:
            audit.log_event(
                "mcp_call_tool",
                request_id=request_id,
                client_id=client_id,
                tool=name,
                arguments=args,
                decision="error",
                reason=str(exc),
                duration_ms=(time.perf_counter() - t0) * 1000.0,
            )
            return types.CallToolResult(
                content=[types.TextContent(type="text", text=f"Upstream driver error: {exc}")],
                isError=True,
            )

    # Streamable HTTP session manager
    # Note: json_response=True returns direct JSON over HTTP for request/response calls
    # (avoids Cloudflare Tunnel SSE buffering issues while remaining 100% Streamable HTTP compliant).
    # DNS rebinding protection is disabled here because requests legitimately arrive with
    # Cloudflare Tunnel Host headers (e.g. *.trycloudflare.com) and are gated by OAuth 2.0 Bearer tokens.
    session_manager = StreamableHTTPSessionManager(
        app=mcp_server,
        json_response=True,
        stateless=False,
        security_settings=TransportSecuritySettings(enable_dns_rebinding_protection=False),
        max_request_body_size=config.max_request_body_bytes,
        max_sessions=64,
        session_idle_timeout=900.0,
    )

    class ProtectedMcpASGIApp:
        """ASGI gate requiring valid OAuth 2.0 Bearer token and stripping credentials before MCP."""

        async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
            if scope["type"] != "http":
                await session_manager.handle_request(scope, receive, send)
                return

            request = Request(scope, receive)
            principal = oauth.verify_bearer_token(request.headers.get("authorization"))
            if principal is None:
                audit.log_event(
                    "mcp_auth_rejected",
                    decision="unauthorized",
                    extra={"method": request.method, "path": request.url.path},
                )
                resp = oauth.unauthorized_response(request)
                await resp(scope, receive, send)
                return

            token_ctx = _current_principal.set(principal)
            try:
                sanitized_scope = _strip_auth_headers(scope)
                await session_manager.handle_request(sanitized_scope, receive, send)
            finally:
                _current_principal.reset(token_ctx)

    async def health(request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "status": "ok" if bridge.is_connected else "degraded",
                "mode": config.mode,
                "existing_browser_profile_allowed": config.allow_existing_browser_profile,
                "upstream_connected": bridge.is_connected,
                "upstream": bridge.server_info,
                "uptime_seconds": round(time.time() - started_at, 1),
            },
            headers={"Cache-Control": "no-store"},
        )

    async def admin_kill(request: Request) -> JSONResponse:
        """Local-only emergency kill switch (rejects proxied/tunnel traffic)."""
        client_host = request.client.host if request.client else ""
        if client_host not in {"127.0.0.1", "testclient"}:
            return JSONResponse({"error": "forbidden"}, status_code=403)
        for proxy_hdr in ("x-forwarded-for", "cf-connecting-ip", "cf-ray", "x-forwarded-host"):
            if proxy_hdr in request.headers:
                return JSONResponse({"error": "forbidden_proxied"}, status_code=403)

        provided = request.headers.get("x-admin-token", "")
        if not provided or not hmac.compare_digest(provided, config.admin_token):
            return JSONResponse({"error": "unauthorized"}, status_code=401)

        revoked = oauth.revoke_all()
        if hasattr(bridge, "emergency_revoke"):
            await bridge.emergency_revoke()  # type: ignore[attr-defined]
        else:
            await bridge.stop()

        audit.log_event("emergency_kill_switch", decision="executed", extra={"revoked_tokens": revoked})

        if on_kill is not None:
            on_kill()
        else:
            # Schedule clean process termination right after returning the HTTP 200 response
            loop = asyncio.get_running_loop()
            loop.call_later(0.25, lambda: os.kill(os.getpid(), signal.SIGTERM))

        return JSONResponse({"killed": True, "revoked_tokens": revoked}, headers={"Cache-Control": "no-store"})

    @asynccontextmanager
    async def lifespan(_app: Starlette):
        await bridge.start()
        try:
            async with session_manager.run():
                audit.log_event(
                    "gateway_started",
                    decision="ok",
                    extra={
                        "bind": f"{config.host}:{config.port}",
                        "mode": config.mode,
                        "allow_dcr": config.allow_dcr,
                        "approval_mode": config.approval_mode,
                    },
                )
                yield
        finally:
            oauth.revoke_all()
            await bridge.stop()
            audit.log_event("gateway_stopped", decision="ok")

    mcp_asgi = ProtectedMcpASGIApp()

    routes = [
        Route("/health", health, methods=["GET"]),
        Route("/.well-known/oauth-protected-resource", oauth.protected_resource_metadata, methods=["GET"]),
        Route("/.well-known/oauth-protected-resource/mcp", oauth.protected_resource_metadata, methods=["GET"]),
        Route("/.well-known/oauth-authorization-server", oauth.authorization_server_metadata, methods=["GET"]),
        Route("/.well-known/openid-configuration", oauth.authorization_server_metadata, methods=["GET"]),
        Route("/oauth/authorize", oauth.authorize_get, methods=["GET"]),
        Route("/oauth/authorize", oauth.authorize_post, methods=["POST"]),
        Route("/oauth/token", oauth.token, methods=["POST"]),
        Route("/oauth/revoke", oauth.revoke, methods=["POST"]),
        Route("/oauth/register", oauth.register_client, methods=["POST"]),
        Route("/admin/kill", admin_kill, methods=["POST"]),
    ]

    starlette_app = Starlette(routes=routes, lifespan=lifespan)
    # Expose internals for testing/inspection without leaking over HTTP
    starlette_app.state.gateway_config = config
    starlette_app.state.oauth = oauth
    starlette_app.state.policy = policy
    starlette_app.state.bridge = bridge
    starlette_app.state.audit = audit

    class GatewayASGIApp:
        """Exact /mcp dispatcher (no 307 trailing-slash redirect) + Starlette OAuth/admin app."""

        def __init__(self, inner: Starlette, mcp_handler: ProtectedMcpASGIApp) -> None:
            self._inner = inner
            self._mcp_handler = mcp_handler
            self.state = inner.state

        async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
            if scope["type"] == "http":
                path = scope.get("path", "")
                if path in {"/mcp", "/mcp/"}:
                    await self._mcp_handler(scope, receive, send)
                    return
                if path not in {"/health"}:
                    audit.log_event(
                        "http_edge_request",
                        decision="routed",
                        extra={"method": scope.get("method", ""), "path": path},
                    )
            await self._inner(scope, receive, send)

    return GatewayASGIApp(starlette_app, mcp_asgi)  # type: ignore[return-value]
