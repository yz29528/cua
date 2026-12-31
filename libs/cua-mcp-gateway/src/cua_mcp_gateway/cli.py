"""CLI entry point for cua-mcp-gateway."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

import uvicorn

from .app import create_gateway_app
from .config import PACKAGE_ROOT, GatewayConfig


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cua-mcp-gateway",
        description="Local OAuth 2.0 + Streamable HTTP (/mcp) remote gateway for standalone cua-driver.",
    )
    parser.add_argument(
        "--env-file",
        type=Path,
        default=None,
        help="Path to .env configuration file (default: libs/cua-mcp-gateway/.env).",
    )
    parser.add_argument(
        "--mode",
        choices=["browser-only", "browser-readonly", "full-desktop"],
        default=None,
        help="Override GATEWAY_MODE for this run.",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="Override GATEWAY_PORT for this run.",
    )
    parser.add_argument(
        "--approval-mode",
        choices=["gui", "console", "deny"],
        default=None,
        help="Override GATEWAY_APPROVAL_MODE for this run.",
    )
    args = parser.parse_args(argv)

    if args.mode:
        os.environ["GATEWAY_MODE"] = args.mode
    if args.port:
        os.environ["GATEWAY_PORT"] = str(args.port)
    if args.approval_mode:
        os.environ["GATEWAY_APPROVAL_MODE"] = args.approval_mode

    try:
        config = GatewayConfig.from_env(args.env_file)
    except Exception as exc:
        print(f"[cua-mcp-gateway] Configuration error: {exc}", file=sys.stderr)
        return 2

    runtime_dir = PACKAGE_ROOT / ".runtime"
    runtime_dir.mkdir(parents=True, exist_ok=True)
    pid_file = runtime_dir / "gateway.pid"
    pid_file.write_text(str(os.getpid()), encoding="utf-8")

    print("=" * 72, file=sys.stderr)
    print("Cua Driver Remote MCP Gateway (Streamable HTTP + OAuth 2.0)", file=sys.stderr)
    print(f"  Local Bind : http://{config.host}:{config.port}/mcp (loopback IPv4 only)", file=sys.stderr)
    print(f"  Mode       : {config.mode}", file=sys.stderr)
    print(f"  Manifest   : {config.resolve_manifest_path()}", file=sys.stderr)
    print(
        f"  Browser    : {'EXISTING PROFILE ALLOWED' if config.allow_existing_browser_profile else 'ISOLATED (default)'}",
        file=sys.stderr,
    )
    print(f"  Approval   : {config.approval_mode} (timeout {config.approval_timeout_seconds}s)", file=sys.stderr)
    print(
        f"  Images     : max {config.image_max_dim}px, {config.image_format} q={config.image_quality}, cap {config.image_max_bytes}B",
        file=sys.stderr,
    )
    print(f"  Audit Log  : {config.audit_log_path}", file=sys.stderr)
    print("  Kill Switch: Ctrl+C or .\\scripts\\Stop-Gateway.ps1", file=sys.stderr)
    print("=" * 72, file=sys.stderr, flush=True)

    app = create_gateway_app(config)
    try:
        uvicorn.run(
            app,
            host=config.host,
            port=config.port,
            log_level="warning",
            proxy_headers=True,
            forwarded_allow_ips="127.0.0.1",
        )
    finally:
        try:
            pid_file.unlink(missing_ok=True)
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
