"""OAuth 2.0 Authorization Server & RFC 9728 Protected Resource metadata for MCP.

Designed for Gemini App / Gemini Web Custom Connectors (pre-registered
client_id + client_secret, Authorization Code + PKCE S256, allowlisted
redirect URIs) with optional policy-controlled DCR (RFC 7591).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import secrets
import time
from dataclasses import dataclass
from urllib.parse import urlencode

from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from .audit import AuditLogger
from .config import GatewayConfig, is_redirect_uri_allowed

SUPPORTED_SCOPES = ("mcp:tools", "cua:browser", "cua:desktop")


@dataclass(frozen=True)
class RegisteredClient:
    client_id: str
    client_secret: str
    redirect_uris: list[str]
    client_name: str = "Pre-registered MCP Client"
    dynamic: bool = False


@dataclass(frozen=True)
class AuthorizationCodeRecord:
    code: str
    client_id: str
    redirect_uri: str
    scope: str
    code_challenge: str | None
    code_challenge_method: str | None
    expires_at: float
    resource: str | None = None


@dataclass(frozen=True)
class AccessTokenRecord:
    token_id: str
    client_id: str
    scope: str
    issued_at: float
    expires_at: float
    resource: str | None = None


@dataclass(frozen=True)
class RefreshTokenRecord:
    client_id: str
    scope: str
    expires_at: float
    resource: str | None = None


@dataclass(frozen=True)
class PendingConsent:
    client_id: str
    redirect_uri: str
    scope: str
    state: str
    code_challenge: str | None
    code_challenge_method: str | None
    resource: str | None
    expires_at: float


def compute_public_base_url(request: Request, config: GatewayConfig) -> str:
    """Derive the public origin (https://...) safely behind Cloudflare Tunnel."""
    if config.public_base_url:
        return config.public_base_url.rstrip("/")

    forwarded_proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
    forwarded_host = (request.headers.get("x-forwarded-host") or "").split(",")[0].strip()
    host = forwarded_host or (request.headers.get("host") or f"{config.host}:{config.port}").strip()
    scheme = forwarded_proto if forwarded_proto in {"https", "http"} else request.url.scheme
    return f"{scheme}://{host}".rstrip("/")


def _verify_pkce_s256(verifier: str, challenge: str) -> bool:
    if not verifier or len(verifier) < 43 or len(verifier) > 128:
        return False
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    computed = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return hmac.compare_digest(computed, challenge)


def _extract_client_credentials(request: Request, form_data: dict[str, str]) -> tuple[str, str]:
    """Support both client_secret_basic (Authorization: Basic) and client_secret_post."""
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("basic "):
        try:
            decoded = base64.b64decode(auth_header[6:].strip()).decode("utf-8")
            cid, csec = decoded.split(":", 1)
            return cid, csec
        except Exception:
            return "", ""
    return form_data.get("client_id", "").strip(), form_data.get("client_secret", "").strip()


class OAuthServer:
    """In-memory, bounded-lifetime OAuth 2.0 server with revocation."""

    MAX_CLIENTS = 32
    MAX_CODES = 128
    MAX_TOKENS = 256
    MAX_CONSENTS = 128

    def __init__(self, config: GatewayConfig, audit: AuditLogger) -> None:
        self._config = config
        self._audit = audit
        self._clients: dict[str, RegisteredClient] = {
            config.oauth_client_id: RegisteredClient(
                client_id=config.oauth_client_id,
                client_secret=config.oauth_client_secret,
                redirect_uris=list(config.allowed_redirect_uris),
                client_name="Gemini / Pre-registered MCP Connector",
                dynamic=False,
            )
        }
        self._consents: dict[str, PendingConsent] = {}
        self._auth_codes: dict[str, AuthorizationCodeRecord] = {}
        self._access_tokens: dict[str, AccessTokenRecord] = {}
        self._refresh_tokens: dict[str, RefreshTokenRecord] = {}

    def _prune(self) -> None:
        now = time.time()
        self._consents = {k: v for k, v in self._consents.items() if v.expires_at > now}
        self._auth_codes = {k: v for k, v in self._auth_codes.items() if v.expires_at > now}
        self._access_tokens = {k: v for k, v in self._access_tokens.items() if v.expires_at > now}
        self._refresh_tokens = {k: v for k, v in self._refresh_tokens.items() if v.expires_at > now}

    def revoke_all(self) -> int:
        count = len(self._access_tokens) + len(self._refresh_tokens) + len(self._auth_codes)
        self._consents.clear()
        self._auth_codes.clear()
        self._access_tokens.clear()
        self._refresh_tokens.clear()
        self._audit.log_event("oauth_revoke_all", decision="revoked", extra={"revoked_entries": count})
        return count

    def verify_bearer_token(self, authorization_header: str | None) -> AccessTokenRecord | None:
        if not authorization_header:
            return None
        parts = authorization_header.strip().split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return None
        raw_token = parts[1].strip()
        if not raw_token:
            return None
        self._prune()
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        record = self._access_tokens.get(token_hash)
        if record is None or record.expires_at <= time.time():
            return None
        return record

    def unauthorized_response(self, request: Request, *, error: str = "invalid_token", description: str = "Bearer token required") -> JSONResponse:
        base = compute_public_base_url(request, self._config)
        metadata_url = f"{base}/.well-known/oauth-protected-resource"
        www_auth = (
            f'Bearer realm="cua-mcp-gateway", '
            f'resource_metadata="{metadata_url}", '
            f'error="{error}", '
            f'error_description="{description}"'
        )
        return JSONResponse(
            {"error": error, "error_description": description},
            status_code=401,
            headers={"WWW-Authenticate": www_auth, "Cache-Control": "no-store"},
        )

    # --- Discovery endpoints ---

    async def protected_resource_metadata(self, request: Request) -> JSONResponse:
        base = compute_public_base_url(request, self._config)
        self._audit.log_event(
            "oauth_discovery_prm",
            decision="ok",
            extra={"path": request.url.path, "base": base},
        )
        return JSONResponse(
            {
                "resource": f"{base}/mcp",
                "authorization_servers": [base],
                "bearer_methods_supported": ["header"],
                "scopes_supported": list(SUPPORTED_SCOPES),
                "resource_name": f"Cua Driver Remote MCP Gateway ({self._config.mode})",
            },
            headers={"Cache-Control": "no-store"},
        )

    async def authorization_server_metadata(self, request: Request) -> JSONResponse:
        base = compute_public_base_url(request, self._config)
        self._audit.log_event(
            "oauth_discovery_as",
            decision="ok",
            extra={"path": request.url.path, "base": base},
        )
        doc: dict[str, object] = {
            "issuer": base,
            "authorization_endpoint": f"{base}/oauth/authorize",
            "token_endpoint": f"{base}/oauth/token",
            "revocation_endpoint": f"{base}/oauth/revoke",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
            "code_challenge_methods_supported": ["S256"],
            "scopes_supported": list(SUPPORTED_SCOPES),
        }
        if self._config.allow_dcr:
            doc["registration_endpoint"] = f"{base}/oauth/register"
        return JSONResponse(doc, headers={"Cache-Control": "no-store"})

    # --- Optional policy-controlled DCR (RFC 7591) ---

    async def register_client(self, request: Request) -> JSONResponse:
        if not self._config.allow_dcr:
            self._audit.log_event("oauth_dcr_rejected", decision="disabled")
            return JSONResponse(
                {"error": "access_denied", "error_description": "Dynamic client registration is disabled on this gateway."},
                status_code=403,
            )
        if len(self._clients) >= self.MAX_CLIENTS:
            return JSONResponse(
                {"error": "invalid_client_metadata", "error_description": "Maximum registered clients reached."},
                status_code=429,
            )
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "invalid_client_metadata"}, status_code=400)

        redirect_uris = body.get("redirect_uris")
        if not isinstance(redirect_uris, list) or not redirect_uris:
            return JSONResponse(
                {"error": "invalid_redirect_uri", "error_description": "redirect_uris must be a non-empty list."},
                status_code=400,
            )
        for uri in redirect_uris:
            if not isinstance(uri, str) or not is_redirect_uri_allowed(uri, self._config.allowed_redirect_uris):
                return JSONResponse(
                    {"error": "invalid_redirect_uri", "error_description": f"Redirect URI not allowlisted: {uri}"},
                    status_code=400,
                )

        client_id = "cua_dcr_" + secrets.token_urlsafe(16)
        client_secret = secrets.token_urlsafe(32)
        client_name = str(body.get("client_name") or "Dynamic MCP Client")[:120]
        self._clients[client_id] = RegisteredClient(
            client_id=client_id,
            client_secret=client_secret,
            redirect_uris=list(redirect_uris),
            client_name=client_name,
            dynamic=True,
        )
        self._audit.log_event("oauth_dcr_register", client_id=client_id, decision="allowed")
        return JSONResponse(
            {
                "client_id": client_id,
                "client_secret": client_secret,
                "client_id_issued_at": int(time.time()),
                "client_secret_expires_at": 0,
                "client_name": client_name,
                "redirect_uris": redirect_uris,
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "client_secret_post",
            },
            status_code=201,
            headers={"Cache-Control": "no-store"},
        )

    # --- Authorization Code Flow ---

    async def authorize_get(self, request: Request) -> Response:
        self._prune()
        params = request.query_params
        response_type = params.get("response_type", "")
        client_id = params.get("client_id", "")
        redirect_uri = params.get("redirect_uri", "")
        state = params.get("state", "")
        scope = params.get("scope", "mcp:tools").strip() or "mcp:tools"
        code_challenge = params.get("code_challenge")
        code_challenge_method = params.get("code_challenge_method")
        resource = params.get("resource")

        client = self._clients.get(client_id)
        if client is None:
            self._audit.log_event("oauth_authorize_rejected", client_id=client_id or "missing", decision="unknown_client")
            return JSONResponse({"error": "unauthorized_client", "error_description": "Unknown client_id"}, status_code=400)
        if not is_redirect_uri_allowed(redirect_uri, client.redirect_uris):
            self._audit.log_event(
                "oauth_authorize_rejected",
                client_id=client_id,
                decision="redirect_not_allowlisted",
                extra={"redirect_uri": redirect_uri},
            )
            return JSONResponse(
                {"error": "invalid_request", "error_description": "redirect_uri is not in the gateway allowlist"},
                status_code=400,
            )
        if response_type != "code":
            return self._redirect_error(redirect_uri, "unsupported_response_type", "Only response_type=code is supported", state)

        if self._config.require_pkce and not code_challenge:
            return self._redirect_error(redirect_uri, "invalid_request", "PKCE code_challenge (S256) is required", state)
        if code_challenge:
            method = (code_challenge_method or "S256").upper()
            if method != "S256":
                return self._redirect_error(redirect_uri, "invalid_request", "Only code_challenge_method=S256 is supported", state)
            code_challenge_method = "S256"

        if len(self._consents) >= self.MAX_CONSENTS:
            self._prune()
        csrf_token = secrets.token_urlsafe(24)
        self._consents[csrf_token] = PendingConsent(
            client_id=client_id,
            redirect_uri=redirect_uri,
            scope=scope,
            state=state,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
            resource=resource,
            expires_at=time.time() + 300,
        )

        # Render a clear, self-contained local consent page
        page = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Authorize Cua Driver MCP Gateway</title>
  <style>
    body {{ font-family: system-ui, -apple-system, Segoe UI, sans-serif; background: #0f172a; color: #e2e8f0; display: flex; justify-content: center; align-items: center; min-height: 100vh; margin: 0; padding: 16px; }}
    .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 12px; max-width: 520px; width: 100%; padding: 28px; box-shadow: 0 20px 50px rgba(0,0,0,0.4); }}
    h1 {{ margin-top: 0; font-size: 1.25rem; color: #f8fafc; }}
    .badge {{ display: inline-block; padding: 3px 10px; border-radius: 999px; font-size: 0.8rem; font-weight: 600; background: #0ea5e9; color: #082f49; }}
    .meta {{ background: #0f172a; border: 1px solid #334155; border-radius: 8px; padding: 12px 14px; margin: 16px 0; font-size: 0.9rem; word-break: break-all; }}
    .meta dt {{ color: #94a3b8; font-size: 0.78rem; margin-top: 8px; }}
    .meta dd {{ margin: 2px 0 0 0; font-family: ui-monospace, Consolas, monospace; }}
    .actions {{ display: flex; gap: 12px; margin-top: 20px; }}
    button {{ flex: 1; padding: 11px 16px; border-radius: 8px; border: none; font-weight: 600; cursor: pointer; font-size: 0.95rem; }}
    .approve {{ background: #22c55e; color: #052e16; }}
    .deny {{ background: #334155; color: #e2e8f0; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>Authorize Remote MCP Access</h1>
    <span class="badge">Mode: {html.escape(self._config.mode)}</span>
    <p>A remote MCP client is requesting OAuth access to your local <strong>cua-driver</strong> gateway.</p>
    <dl class="meta">
      <dt>Client</dt><dd>{html.escape(client.client_name)} ({html.escape(client_id)})</dd>
      <dt>Requested Scope</dt><dd>{html.escape(scope)}</dd>
      <dt>Redirect URI</dt><dd>{html.escape(redirect_uri)}</dd>
      <dt>Existing Browser Profile</dt><dd>{"ENABLED" if self._config.allow_existing_browser_profile else "ISOLATED (default)"}</dd>
    </dl>
    <form method="post" action="/oauth/authorize">
      <input type="hidden" name="csrf_token" value="{html.escape(csrf_token)}" />
      <div class="actions">
        <button type="submit" name="decision" value="deny" class="deny">Deny</button>
        <button type="submit" name="decision" value="approve" class="approve">Approve Access</button>
      </div>
    </form>
  </div>
</body>
</html>"""
        return HTMLResponse(page, headers={"Cache-Control": "no-store"})

    async def authorize_post(self, request: Request) -> Response:
        self._prune()
        form = await request.form()
        csrf_token = str(form.get("csrf_token") or "")
        decision = str(form.get("decision") or "deny")

        consent = self._consents.pop(csrf_token, None)
        if consent is None or consent.expires_at <= time.time():
            return JSONResponse(
                {"error": "invalid_request", "error_description": "Consent session expired or invalid."},
                status_code=400,
            )

        if decision != "approve":
            self._audit.log_event("oauth_authorize", client_id=consent.client_id, decision="denied_by_user")
            return self._redirect_error(consent.redirect_uri, "access_denied", "User denied authorization", consent.state)

        if len(self._auth_codes) >= self.MAX_CODES:
            self._prune()

        code = secrets.token_urlsafe(32)
        self._auth_codes[code] = AuthorizationCodeRecord(
            code=code,
            client_id=consent.client_id,
            redirect_uri=consent.redirect_uri,
            scope=consent.scope,
            code_challenge=consent.code_challenge,
            code_challenge_method=consent.code_challenge_method,
            resource=consent.resource,
            expires_at=time.time() + self._config.auth_code_ttl_seconds,
        )
        self._audit.log_event(
            "oauth_authorize",
            client_id=consent.client_id,
            decision="approved_by_user",
            extra={"scope": consent.scope},
        )
        query = {"code": code}
        if consent.state:
            query["state"] = consent.state
        sep = "&" if "?" in consent.redirect_uri else "?"
        return RedirectResponse(f"{consent.redirect_uri}{sep}{urlencode(query)}", status_code=302)

    async def token(self, request: Request) -> JSONResponse:
        self._prune()
        content_type = request.headers.get("content-type", "")
        if "application/json" in content_type:
            try:
                raw_body = await request.json()
                form_data = {str(k): str(v) for k, v in raw_body.items()}
            except Exception:
                return JSONResponse({"error": "invalid_request"}, status_code=400)
        else:
            form = await request.form()
            form_data = {str(k): str(v) for k, v in form.items()}

        grant_type = form_data.get("grant_type", "").strip()
        client_id, client_secret = _extract_client_credentials(request, form_data)

        client = self._clients.get(client_id)
        if client is None or not hmac.compare_digest(client.client_secret, client_secret):
            self._audit.log_event("oauth_token", client_id=client_id or "unknown", decision="invalid_client")
            return JSONResponse(
                {"error": "invalid_client", "error_description": "Client authentication failed"},
                status_code=401,
                headers={"Cache-Control": "no-store"},
            )

        if grant_type == "authorization_code":
            code = form_data.get("code", "").strip()
            redirect_uri = form_data.get("redirect_uri", "").strip()
            code_verifier = form_data.get("code_verifier", "").strip()

            record = self._auth_codes.pop(code, None)
            if record is None or record.expires_at <= time.time():
                self._audit.log_event("oauth_token", client_id=client_id, decision="invalid_grant", reason="code_expired_or_unknown")
                return JSONResponse({"error": "invalid_grant", "error_description": "Invalid or expired authorization code"}, status_code=400)
            if record.client_id != client_id:
                return JSONResponse({"error": "invalid_grant", "error_description": "Authorization code bound to a different client"}, status_code=400)
            if redirect_uri and redirect_uri != record.redirect_uri:
                return JSONResponse({"error": "invalid_grant", "error_description": "redirect_uri mismatch"}, status_code=400)
            if record.code_challenge:
                if not _verify_pkce_s256(code_verifier, record.code_challenge):
                    self._audit.log_event("oauth_token", client_id=client_id, decision="invalid_grant", reason="pkce_mismatch")
                    return JSONResponse({"error": "invalid_grant", "error_description": "PKCE verification failed"}, status_code=400)

            return self._issue_tokens(client_id=client_id, scope=record.scope, resource=record.resource)

        if grant_type == "refresh_token":
            refresh_raw = form_data.get("refresh_token", "").strip()
            refresh_hash = hashlib.sha256(refresh_raw.encode("utf-8")).hexdigest()
            ref_record = self._refresh_tokens.pop(refresh_hash, None)
            if ref_record is None or ref_record.expires_at <= time.time() or ref_record.client_id != client_id:
                return JSONResponse({"error": "invalid_grant", "error_description": "Invalid or expired refresh token"}, status_code=400)
            return self._issue_tokens(client_id=client_id, scope=ref_record.scope, resource=ref_record.resource)

        return JSONResponse({"error": "unsupported_grant_type"}, status_code=400)

    async def revoke(self, request: Request) -> JSONResponse:
        form = await request.form()
        form_data = {str(k): str(v) for k, v in form.items()}
        client_id, client_secret = _extract_client_credentials(request, form_data)
        client = self._clients.get(client_id)
        if client is None or not hmac.compare_digest(client.client_secret, client_secret):
            return JSONResponse({"error": "invalid_client"}, status_code=401)

        token_val = form_data.get("token", "").strip()
        if token_val:
            h = hashlib.sha256(token_val.encode("utf-8")).hexdigest()
            self._access_tokens.pop(h, None)
            self._refresh_tokens.pop(h, None)
            self._audit.log_event("oauth_revoke", client_id=client_id, decision="revoked")
        return JSONResponse({"revoked": True}, status_code=200, headers={"Cache-Control": "no-store"})

    def _issue_tokens(self, *, client_id: str, scope: str, resource: str | None) -> JSONResponse:
        if len(self._access_tokens) >= self.MAX_TOKENS:
            self._prune()

        now = time.time()
        access_token = "cua_at_" + secrets.token_urlsafe(32)
        refresh_token = "cua_rt_" + secrets.token_urlsafe(32)
        token_id = secrets.token_hex(8)

        access_hash = hashlib.sha256(access_token.encode("utf-8")).hexdigest()
        refresh_hash = hashlib.sha256(refresh_token.encode("utf-8")).hexdigest()

        self._access_tokens[access_hash] = AccessTokenRecord(
            token_id=token_id,
            client_id=client_id,
            scope=scope,
            issued_at=now,
            expires_at=now + self._config.access_token_ttl_seconds,
            resource=resource,
        )
        self._refresh_tokens[refresh_hash] = RefreshTokenRecord(
            client_id=client_id,
            scope=scope,
            expires_at=now + self._config.refresh_token_ttl_seconds,
            resource=resource,
        )
        self._audit.log_event(
            "oauth_token_issued",
            client_id=client_id,
            decision="allowed",
            extra={"token_id": token_id, "scope": scope, "ttl": self._config.access_token_ttl_seconds},
        )
        return JSONResponse(
            {
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": self._config.access_token_ttl_seconds,
                "refresh_token": refresh_token,
                "scope": scope,
            },
            headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
        )

    @staticmethod
    def _redirect_error(redirect_uri: str, error: str, description: str, state: str) -> RedirectResponse:
        query = {"error": error, "error_description": description}
        if state:
            query["state"] = state
        sep = "&" if "?" in redirect_uri else "?"
        return RedirectResponse(f"{redirect_uri}{sep}{urlencode(query)}", status_code=302)
