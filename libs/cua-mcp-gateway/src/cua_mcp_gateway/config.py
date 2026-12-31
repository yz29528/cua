"""Configuration loading and strict safety invariants for cua-mcp-gateway."""

from __future__ import annotations

import ipaddress
import os
import secrets
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal
from urllib.parse import urlparse

from dotenv import load_dotenv

GatewayMode = Literal["browser-only", "browser-readonly", "full-desktop"]
ApprovalMode = Literal["gui", "console", "deny"]
ImageFormat = Literal["jpeg", "webp"]


def is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def get_assets_root() -> Path:
    """Locate bundled read-only assets (manifests, UI HTML) in source or PyInstaller builds."""
    if is_frozen() and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS) / "cua_mcp_gateway_assets"  # type: ignore[attr-defined]
    return Path(__file__).resolve().parents[2]


def get_data_root() -> Path:
    """Locate writable user config/logs directory (persistent user app dir when frozen)."""
    if not is_frozen():
        return Path(__file__).resolve().parents[2]
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
        return base / "CuaMCPGateway"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "CuaMCPGateway"
    xdg = os.environ.get("XDG_CONFIG_HOME")
    return (Path(xdg) if xdg else Path.home() / ".config") / "cua-mcp-gateway"


PACKAGE_ROOT = get_data_root()
MANIFESTS_DIR = get_assets_root() / "manifests"


def generate_env_content(
    *,
    port: int = 8765,
    mode: GatewayMode = "browser-only",
    approval_mode: ApprovalMode = "gui",
    allow_existing_browser_profile: bool = False,
    tunnel_mode: str = "quick",
    tunnel_name: str = "",
    public_base_url: str = "",
    client_id: str | None = None,
    client_secret: str | None = None,
    admin_token: str | None = None,
) -> str:
    cid = client_id or ("cua_client_" + secrets.token_urlsafe(16))
    csec = client_secret or ("cua_secret_" + secrets.token_urlsafe(32))
    adm = admin_token or ("cua_admin_" + secrets.token_urlsafe(24))
    return (
        "# Cua Driver Remote MCP Gateway Configuration (local only — never share)\n"
        "GATEWAY_HOST=127.0.0.1\n"
        f"GATEWAY_PORT={port}\n"
        f"GATEWAY_PUBLIC_BASE_URL={public_base_url}\n"
        f"GATEWAY_TUNNEL_MODE={tunnel_mode}\n"
        f"GATEWAY_TUNNEL_NAME={tunnel_name}\n"
        f"GATEWAY_OAUTH_CLIENT_ID={cid}\n"
        f"GATEWAY_OAUTH_CLIENT_SECRET={csec}\n"
        "GATEWAY_ALLOWED_REDIRECT_URIS=https://oauth-redirect.googleusercontent.com/*,https://gemini.google.com/*,https://*.google.com/*,https://claude.ai/*,http://127.0.0.1:*/*\n"
        "GATEWAY_REQUIRE_PKCE=false\n"
        "GATEWAY_ALLOW_DCR=false\n"
        "GATEWAY_ACCESS_TOKEN_TTL_SECONDS=3600\n"
        "GATEWAY_REFRESH_TOKEN_TTL_SECONDS=604800\n"
        "GATEWAY_AUTH_CODE_TTL_SECONDS=120\n"
        f"GATEWAY_ADMIN_TOKEN={adm}\n"
        f"GATEWAY_MODE={mode}\n"
        f"GATEWAY_ALLOW_EXISTING_BROWSER_PROFILE={'true' if allow_existing_browser_profile else 'false'}\n"
        "CUA_DRIVER_BIN=cua-driver\n"
        "CUA_DRIVER_LEGACY_MCP=false\n"
        "CUA_DRIVER_CAPABILITY_MANIFEST=\n"
        f"GATEWAY_APPROVAL_MODE={approval_mode}\n"
        "GATEWAY_APPROVAL_TIMEOUT_SECONDS=45\n"
        "GATEWAY_TOOL_TIMEOUT_SECONDS=55\n"
        "GATEWAY_IMAGE_MAX_DIM=1280\n"
        "GATEWAY_IMAGE_FORMAT=jpeg\n"
        "GATEWAY_IMAGE_QUALITY=75\n"
        "GATEWAY_IMAGE_MAX_BYTES=350000\n"
        "GATEWAY_AUDIT_LOG_PATH=logs/gateway-audit.jsonl\n"
    )


def ensure_env_file(env_path: Path | None = None) -> Path:
    """Create a secure local .env with random OAuth secrets if missing."""
    target = env_path or (get_data_root() / ".env")
    target.parent.mkdir(parents=True, exist_ok=True)
    if not target.exists():
        target.write_text(generate_env_content(), encoding="utf-8")
        if sys.platform != "win32":
            try:
                os.chmod(target, 0o600)
            except OSError:
                pass
    return target

VALID_MODES: frozenset[str] = frozenset({"browser-only", "browser-readonly", "full-desktop"})
VALID_APPROVAL_MODES: frozenset[str] = frozenset({"gui", "console", "deny"})
VALID_IMAGE_FORMATS: frozenset[str] = frozenset({"jpeg", "webp"})


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None or value.strip() == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_int(value: str | None, default: int, *, min_value: int = 1, max_value: int = 10_000_000) -> int:
    if value is None or value.strip() == "":
        return default
    parsed = int(value.strip())
    if parsed < min_value or parsed > max_value:
        raise ValueError(f"Integer config out of range [{min_value}, {max_value}]: {parsed}")
    return parsed


def _parse_csv(value: str | None, default: list[str]) -> list[str]:
    if value is None or value.strip() == "":
        return list(default)
    return [item.strip() for item in value.split(",") if item.strip()]


def validate_loopback_host(host: str) -> str:
    """Enforce strict IPv4 loopback binding (127.0.0.1) to prevent public exposure or ::1 502s."""
    cleaned = host.strip()
    if cleaned in {"0.0.0.0", "::", "[::]", "*", ""}:
        raise ValueError(
            f"Refusing insecure bind host {host!r}. Gateway must bind strictly to 127.0.0.1."
        )
    if cleaned.lower() == "localhost":
        raise ValueError(
            "Refusing bind host 'localhost' (may resolve to ::1 and cause Cloudflare Tunnel 502). "
            "Use '127.0.0.1' explicitly."
        )
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise ValueError(f"Bind host must be a loopback IPv4 address (127.0.0.1), got {host!r}") from exc
    if not (addr.version == 4 and addr.is_loopback):
        raise ValueError(f"Refusing non-loopback IPv4 bind host {host!r}. Use 127.0.0.1.")
    return cleaned


def is_redirect_uri_allowed(redirect_uri: str, patterns: list[str]) -> bool:
    """Validate an OAuth redirect URI against configured allowlist patterns.

    Rules:
    - Non-loopback redirect URIs MUST use https://.
    - Loopback redirect URIs (127.0.0.1) may use http:// for local testing.
    - Supports exact match, trailing '*' prefix match, or wildcard subdomain (https://*.google.com/*).
    """
    if not redirect_uri or len(redirect_uri) > 2048:
        return False
    parsed = urlparse(redirect_uri)
    if not parsed.scheme or not parsed.netloc or parsed.fragment:
        return False
    hostname = (parsed.hostname or "").lower()
    is_loopback = hostname == "127.0.0.1"
    if parsed.scheme == "http" and not is_loopback:
        return False
    if parsed.scheme not in {"https", "http"}:
        return False

    for raw_pattern in patterns:
        pattern = raw_pattern.strip()
        if not pattern:
            continue
        if pattern == redirect_uri:
            return True
        if "*" not in pattern:
            continue

        # Parse scheme + host wildcard + path prefix
        p_parsed = urlparse(pattern.replace(":*", ":0"))
        if p_parsed.scheme != parsed.scheme:
            continue
        pat_host = (p_parsed.hostname or "").lower()
        host_ok = False
        if pat_host == hostname:
            host_ok = True
        elif pat_host.startswith("*."):
            suffix = pat_host[1:]  # ".google.com"
            if hostname.endswith(suffix) and len(hostname) > len(suffix):
                host_ok = True
        if not host_ok:
            continue

        # Port matching (allow :* for loopback testing)
        raw_authority = pattern.split("://", 1)[1].split("/", 1)[0]
        if ":*" not in raw_authority:
            if p_parsed.port != parsed.port:
                continue

        # Path matching
        pat_path = p_parsed.path or "/"
        req_path = parsed.path or "/"
        if pat_path.endswith("*"):
            prefix = pat_path[:-1]
            if req_path.startswith(prefix):
                return True
        elif req_path == pat_path:
            return True

    return False


@dataclass(frozen=True)
class GatewayConfig:
    host: str = "127.0.0.1"
    port: int = 8765
    public_base_url: str | None = None

    # OAuth 2.0
    oauth_client_id: str = ""
    oauth_client_secret: str = ""
    allowed_redirect_uris: list[str] = field(
        default_factory=lambda: [
            "https://oauth-redirect.googleusercontent.com/*",
            "https://gemini.google.com/*",
            "https://*.google.com/*",
            "https://claude.ai/*",
            "http://127.0.0.1:*/*",
        ]
    )
    require_pkce: bool = False
    allow_dcr: bool = False
    access_token_ttl_seconds: int = 3600
    refresh_token_ttl_seconds: int = 604800
    auth_code_ttl_seconds: int = 120
    admin_token: str = ""

    # Security & Driver
    mode: GatewayMode = "browser-only"
    allow_existing_browser_profile: bool = False
    cua_driver_bin: str = "cua-driver"
    cua_driver_legacy_mcp: bool = False
    capability_manifest_path: Path | None = None
    use_mock_upstream: bool = False

    # Approval Hook
    approval_mode: ApprovalMode = "gui"
    approval_timeout_seconds: int = 45

    # Performance & Image Compression
    tool_timeout_seconds: int = 55
    image_max_dim: int = 1280
    image_format: ImageFormat = "jpeg"
    image_quality: int = 75
    image_max_bytes: int = 350_000
    max_request_body_bytes: int = 2 * 1024 * 1024

    # Audit logging
    audit_log_path: Path = field(default_factory=lambda: PACKAGE_ROOT / "logs" / "gateway-audit.jsonl")

    def resolve_manifest_path(self) -> Path:
        if self.capability_manifest_path is not None:
            return self.capability_manifest_path.resolve()
        if self.mode == "browser-only" and self.allow_existing_browser_profile:
            return (MANIFESTS_DIR / "browser-existing-profile.yaml").resolve()
        return (MANIFESTS_DIR / f"{self.mode}.yaml").resolve()

    @classmethod
    def from_env(cls, env_file: Path | str | None = None, *, override: bool = False) -> GatewayConfig:
        if env_file is not None:
            load_dotenv(env_file, override=override)
        else:
            default_env = get_data_root() / ".env"
            if default_env.exists():
                load_dotenv(default_env, override=override)

        host = validate_loopback_host(os.environ.get("GATEWAY_HOST", "127.0.0.1"))
        port = _parse_int(os.environ.get("GATEWAY_PORT"), 8765, min_value=1024, max_value=65535)

        public_raw = os.environ.get("GATEWAY_PUBLIC_BASE_URL", "").strip().rstrip("/")
        public_base_url = public_raw or None
        if public_base_url:
            parsed_pub = urlparse(public_base_url)
            if parsed_pub.scheme not in {"https", "http"} or not parsed_pub.netloc:
                raise ValueError(f"Invalid GATEWAY_PUBLIC_BASE_URL: {public_base_url!r}")
            if parsed_pub.scheme == "http" and (parsed_pub.hostname or "") != "127.0.0.1":
                raise ValueError("GATEWAY_PUBLIC_BASE_URL must use https:// for non-loopback hosts.")

        mode = os.environ.get("GATEWAY_MODE", "browser-only").strip().lower()
        if mode not in VALID_MODES:
            raise ValueError(f"Invalid GATEWAY_MODE {mode!r}; expected one of {sorted(VALID_MODES)}")

        approval_mode = os.environ.get("GATEWAY_APPROVAL_MODE", "gui").strip().lower()
        if approval_mode not in VALID_APPROVAL_MODES:
            raise ValueError(
                f"Invalid GATEWAY_APPROVAL_MODE {approval_mode!r}; expected one of {sorted(VALID_APPROVAL_MODES)}"
            )

        image_format = os.environ.get("GATEWAY_IMAGE_FORMAT", "jpeg").strip().lower()
        if image_format not in VALID_IMAGE_FORMATS:
            raise ValueError(
                f"Invalid GATEWAY_IMAGE_FORMAT {image_format!r}; expected one of {sorted(VALID_IMAGE_FORMATS)}"
            )

        client_id = os.environ.get("GATEWAY_OAUTH_CLIENT_ID", "").strip()
        client_secret = os.environ.get("GATEWAY_OAUTH_CLIENT_SECRET", "").strip()
        if not client_id or not client_secret or client_id.startswith("replace-with-") or client_secret.startswith("replace-with-"):
            raise ValueError(
                "GATEWAY_OAUTH_CLIENT_ID and GATEWAY_OAUTH_CLIENT_SECRET must be set to generated random secrets. "
                "Run .\\scripts\\Init-Secrets.ps1 first."
            )

        admin_token = os.environ.get("GATEWAY_ADMIN_TOKEN", "").strip()
        if not admin_token or admin_token.startswith("replace-with-"):
            raise ValueError(
                "GATEWAY_ADMIN_TOKEN must be set to a generated random secret. "
                "Run .\\scripts\\Init-Secrets.ps1 first."
            )

        manifest_raw = os.environ.get("CUA_DRIVER_CAPABILITY_MANIFEST", "").strip()
        manifest_path = Path(manifest_raw).expanduser() if manifest_raw else None

        audit_raw = os.environ.get("GATEWAY_AUDIT_LOG_PATH", "logs/gateway-audit.jsonl").strip()
        audit_path = Path(audit_raw)
        if not audit_path.is_absolute():
            audit_path = PACKAGE_ROOT / audit_path

        return cls(
            host=host,
            port=port,
            public_base_url=public_base_url,
            oauth_client_id=client_id,
            oauth_client_secret=client_secret,
            allowed_redirect_uris=_parse_csv(
                os.environ.get("GATEWAY_ALLOWED_REDIRECT_URIS"),
                [
                    "https://oauth-redirect.googleusercontent.com/*",
                    "https://gemini.google.com/*",
                    "https://*.google.com/*",
                    "https://claude.ai/*",
                    "http://127.0.0.1:*/*",
                ],
            ),
            require_pkce=_parse_bool(os.environ.get("GATEWAY_REQUIRE_PKCE"), False),
            allow_dcr=_parse_bool(os.environ.get("GATEWAY_ALLOW_DCR"), False),
            access_token_ttl_seconds=_parse_int(
                os.environ.get("GATEWAY_ACCESS_TOKEN_TTL_SECONDS"), 3600, min_value=60, max_value=86400
            ),
            refresh_token_ttl_seconds=_parse_int(
                os.environ.get("GATEWAY_REFRESH_TOKEN_TTL_SECONDS"), 604800, min_value=300, max_value=2592000
            ),
            auth_code_ttl_seconds=_parse_int(
                os.environ.get("GATEWAY_AUTH_CODE_TTL_SECONDS"), 120, min_value=15, max_value=600
            ),
            admin_token=admin_token,
            mode=mode,  # type: ignore[arg-type]
            allow_existing_browser_profile=_parse_bool(
                os.environ.get("GATEWAY_ALLOW_EXISTING_BROWSER_PROFILE"), False
            ),
            cua_driver_bin=os.environ.get("CUA_DRIVER_BIN", "cua-driver").strip() or "cua-driver",
            cua_driver_legacy_mcp=_parse_bool(os.environ.get("CUA_DRIVER_LEGACY_MCP"), False),
            capability_manifest_path=manifest_path,
            use_mock_upstream=_parse_bool(os.environ.get("GATEWAY_USE_MOCK_UPSTREAM"), False),
            approval_mode=approval_mode,  # type: ignore[arg-type]
            approval_timeout_seconds=_parse_int(
                os.environ.get("GATEWAY_APPROVAL_TIMEOUT_SECONDS"), 45, min_value=5, max_value=300
            ),
            tool_timeout_seconds=_parse_int(
                os.environ.get("GATEWAY_TOOL_TIMEOUT_SECONDS"), 55, min_value=5, max_value=85
            ),
            image_max_dim=_parse_int(
                os.environ.get("GATEWAY_IMAGE_MAX_DIM"), 1280, min_value=256, max_value=4096
            ),
            image_format=image_format,  # type: ignore[arg-type]
            image_quality=_parse_int(
                os.environ.get("GATEWAY_IMAGE_QUALITY"), 75, min_value=20, max_value=95
            ),
            image_max_bytes=_parse_int(
                os.environ.get("GATEWAY_IMAGE_MAX_BYTES"), 350_000, min_value=20_000, max_value=5_000_000
            ),
            audit_log_path=audit_path,
        )
