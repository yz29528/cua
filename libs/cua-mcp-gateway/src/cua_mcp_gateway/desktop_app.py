"""Cross-platform desktop GUI launcher for Cua MCP Gateway (Windows / macOS / Linux).

Uses an air-gapped ephemeral loopback control server (never exposed via Cloudflare
Tunnel) rendered inside a native OS WebView (`pywebview`), with automatic fallback to
the default system browser when WebView is unavailable (e.g. minimal Linux).
"""

from __future__ import annotations

import argparse
import asyncio
import hmac
import secrets
import signal
import socket
import sys
import threading
import time
import webbrowser
from pathlib import Path

import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse
from starlette.routing import Route

from .config import get_assets_root
from .desktop_controller import DesktopGatewayController


def _find_free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _load_ui_html() -> str:
    # Check both package source layout and PyInstaller frozen asset layout
    candidates = [
        Path(__file__).resolve().parent / "ui" / "index.html",
        get_assets_root() / "ui" / "index.html",
    ]
    for path in candidates:
        if path.exists():
            return path.read_text(encoding="utf-8")
    raise FileNotFoundError(f"Desktop UI HTML not found in {candidates}")


def create_ui_server_app(controller: DesktopGatewayController, ui_token: str) -> Starlette:
    html_body = _load_ui_html()

    def _authorized(request: Request) -> bool:
        # Strictly reject any non-loopback or proxy-forwarded traffic
        host = request.client.host if request.client else ""
        if host not in {"127.0.0.1", "testclient"}:
            return False
        for hdr in ("x-forwarded-for", "cf-connecting-ip", "cf-ray"):
            if hdr in request.headers:
                return False
        token = request.headers.get("x-ui-token") or request.query_params.get("token") or ""
        return bool(token) and hmac.compare_digest(token, ui_token)

    async def index(request: Request):
        if not _authorized(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        return HTMLResponse(html_body, headers={"Cache-Control": "no-store"})

    async def api_status(request: Request):
        if not _authorized(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        return JSONResponse(controller.get_state(), headers={"Cache-Control": "no-store"})

    async def api_start(request: Request):
        if not _authorized(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        controller.start()
        return JSONResponse(controller.get_state(), headers={"Cache-Control": "no-store"})

    async def api_stop(request: Request):
        if not _authorized(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        controller.stop(revoke=True)
        return JSONResponse(controller.get_state(), headers={"Cache-Control": "no-store"})

    async def api_kill(request: Request):
        if not _authorized(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        return JSONResponse(controller.emergency_kill(), headers={"Cache-Control": "no-store"})

    async def api_permissions(request: Request):
        if not _authorized(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        try:
            body = await request.json()
            state = controller.update_permissions(
                mode=str(body.get("mode", "browser-only")),
                allow_existing_browser_profile=bool(body.get("allow_existing_browser_profile", False)),
                approval_mode=str(body.get("approval_mode", "gui")),
            )
            return JSONResponse(state, headers={"Cache-Control": "no-store"})
        except Exception as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    async def api_settings(request: Request):
        if not _authorized(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        try:
            body = await request.json()
            state = controller.update_settings(
                tunnel_mode=str(body.get("tunnel_mode", "quick")),
                tunnel_name=str(body.get("tunnel_name", "")),
                public_base_url=str(body.get("public_base_url", "")),
                port=int(body.get("port", 8765)),
            )
            return JSONResponse(state, headers={"Cache-Control": "no-store"})
        except Exception as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    async def api_rotate_secrets(request: Request):
        if not _authorized(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        return JSONResponse(controller.rotate_secrets(), headers={"Cache-Control": "no-store"})

    async def api_open_gemini(request: Request):
        if not _authorized(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        url = controller.get_state().get("gemini_setup_url") or ""
        if not url.startswith("https://gemini.google.com/"):
            return JSONResponse({"error": "MCP URL is not ready yet"}, status_code=400)
        webbrowser.open(url)
        return JSONResponse({"opened": True, "url": url}, headers={"Cache-Control": "no-store"})

    return Starlette(
        routes=[
            Route("/", index, methods=["GET"]),
            Route("/api/status", api_status, methods=["GET"]),
            Route("/api/start", api_start, methods=["POST"]),
            Route("/api/stop", api_stop, methods=["POST"]),
            Route("/api/kill", api_kill, methods=["POST"]),
            Route("/api/permissions", api_permissions, methods=["POST"]),
            Route("/api/settings", api_settings, methods=["POST"]),
            Route("/api/rotate-secrets", api_rotate_secrets, methods=["POST"]),
            Route("/api/open-gemini", api_open_gemini, methods=["POST"]),
        ]
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cua-mcp-gateway-ui",
        description="Cross-platform desktop card UI for Cua MCP Remote Gateway.",
    )
    parser.add_argument("--env-file", type=Path, default=None, help="Optional .env file override.")
    parser.add_argument("--no-autostart", action="store_true", help="Open UI without immediately starting tunnel.")
    parser.add_argument("--browser-fallback", action="store_true", help="Open UI in system browser instead of native WebView.")
    parser.add_argument(
        "--headless-smoke",
        action="store_true",
        help="Start the local UI control API, verify health, and exit immediately (for build smoke tests).",
    )
    args = parser.parse_args(argv)

    controller = DesktopGatewayController(env_path=args.env_file)
    ui_token = secrets.token_urlsafe(24)
    ui_port = _find_free_loopback_port()
    ui_app = create_ui_server_app(controller, ui_token)

    uv_cfg = uvicorn.Config(ui_app, host="127.0.0.1", port=ui_port, log_level="error", log_config=None)
    ui_server = uvicorn.Server(uv_cfg)

    ui_thread = threading.Thread(target=lambda: asyncio.run(ui_server.serve()), name="ui-server", daemon=True)
    ui_thread.start()

    # Wait briefly for UI server to bind
    ui_url = f"http://127.0.0.1:{ui_port}/?token={ui_token}"
    time.sleep(0.35)

    if args.headless_smoke:
        import httpx

        try:
            r = httpx.get(f"http://127.0.0.1:{ui_port}/api/status", headers={"X-UI-Token": ui_token}, timeout=3.0)
            r.raise_for_status()
            payload = r.json()
            print(f"[smoke-ok] mode={payload['mode']} port={payload['port']} status={payload['status']}")
            return 0
        finally:
            ui_server.should_exit = True
            controller.stop(revoke=False)

    if not args.no_autostart:
        controller.start()

    def _shutdown(*_a) -> None:
        controller.stop(revoke=True)
        ui_server.should_exit = True

    try:
        signal.signal(signal.SIGINT, _shutdown)
        signal.signal(signal.SIGTERM, _shutdown)
    except Exception:
        pass

    opened_webview = False
    if not args.browser_fallback:
        try:
            import webview

            class _BridgeApi:
                def __init__(self) -> None:
                    self._window = None

                def resize_window(self, width: int, height: int) -> None:
                    if self._window is not None:
                        try:
                            self._window.resize(int(width), int(height))
                        except Exception:
                            pass

            js_api = _BridgeApi()
            win = webview.create_window(
                "Cua MCP Gateway",
                ui_url,
                width=540,
                height=265,
                min_size=(480, 240),
                resizable=True,
                js_api=js_api,
            )
            js_api._window = win
            opened_webview = True
            webview.start()
        except Exception as exc:
            if sys.stderr is not None:
                print(f"[cua-mcp-gateway-ui] Native WebView unavailable ({exc}); falling back to browser.", file=sys.stderr)

    if not opened_webview:
        if sys.stderr is not None:
            print(f"[cua-mcp-gateway-ui] Opening local dashboard: {ui_url}", file=sys.stderr)
            print("Press Ctrl+C to stop gateway & tunnel.", file=sys.stderr, flush=True)
        webbrowser.open(ui_url)
        try:
            while ui_thread.is_alive():
                time.sleep(0.5)
        except KeyboardInterrupt:
            pass

    _shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
