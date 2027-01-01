"""In-process lifecycle controller for the desktop Cua MCP Gateway app."""

from __future__ import annotations

import asyncio
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlparse

import httpx
import uvicorn

from .app import create_gateway_app
from .config import (
    GatewayConfig,
    VALID_APPROVAL_MODES,
    VALID_MODES,
    ensure_env_file,
    get_data_root,
)

_TRYCLOUDFLARE_RE = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com")


def derive_gemini_connector_info(mcp_url: str) -> dict[str, str]:
    """Derive Gemini's auto-generated connector display name, @mention, and pre-filled setup link.

    Gemini Custom Connectors derive the default app name from the first DNS label of the
    MCP server URL (e.g. `she-thriller-mime-before.trycloudflare.com` -> `She Thriller Mime Before`).
    """
    if not mcp_url:
        return {
            "gemini_connector_name": "",
            "gemini_mention": "",
            "gemini_setup_url": "",
        }
    host = (urlparse(mcp_url).hostname or "").strip()
    first_label = host.split(".", 1)[0] if host else ""
    words = [w for w in re.split(r"[-_]+", first_label) if w]
    display_name = " ".join(w.capitalize() for w in words) if words else host
    return {
        "gemini_connector_name": display_name,
        "gemini_mention": f"@{display_name}" if display_name else "",
        "gemini_setup_url": f"https://gemini.google.com/customize/connectors?mcp_url={quote(mcp_url, safe='')}",
    }


def _read_env_map(env_path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not env_path.exists():
        return values
    for raw in env_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        values[k.strip()] = v.strip()
    return values


def _write_env_updates(env_path: Path, updates: dict[str, str]) -> None:
    lines = env_path.read_text(encoding="utf-8").splitlines() if env_path.exists() else []
    seen: set[str] = set()
    new_lines: list[str] = []
    for line in lines:
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            key = stripped.split("=", 1)[0].strip()
            if key in updates:
                new_lines.append(f"{key}={updates[key]}")
                seen.add(key)
                continue
        new_lines.append(line)
    for k, v in updates.items():
        if k not in seen:
            new_lines.append(f"{k}={v}")
    env_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
    if sys.platform != "win32":
        try:
            os.chmod(env_path, 0o600)
        except OSError:
            pass


def _subprocess_creationflags() -> int:
    if sys.platform == "win32":
        return getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return 0


class DesktopGatewayController:
    """Runs uvicorn MCP gateway + cloudflared tunnel cleanly for the desktop UI."""

    def __init__(self, env_path: Path | None = None) -> None:
        self._env_path = ensure_env_file(env_path)
        self._lock = threading.RLock()
        self._status: str = "disconnected"  # disconnected | starting | connected | error
        self._error: str = ""
        self._public_origin: str = ""
        self._driver_version: str = ""
        self._started_at: float | None = None

        self._gw_thread: threading.Thread | None = None
        self._uv_server: uvicorn.Server | None = None
        self._cf_proc: subprocess.Popen[str] | None = None
        self._cf_reader_thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._config: GatewayConfig | None = None
        self._tunnel_mode: str = "quick"
        self._tunnel_name: str = ""

        self._reload_config_snapshot()

    @property
    def env_path(self) -> Path:
        return self._env_path

    def _reload_config_snapshot(self) -> GatewayConfig:
        env_map = _read_env_map(self._env_path)
        self._tunnel_mode = env_map.get("GATEWAY_TUNNEL_MODE", "quick").strip().lower() or "quick"
        if self._tunnel_mode not in {"quick", "named"}:
            self._tunnel_mode = "quick"
        self._tunnel_name = env_map.get("GATEWAY_TUNNEL_NAME", "").strip()
        cfg = GatewayConfig.from_env(self._env_path, override=True)
        self._config = cfg
        return cfg

    def get_state(self) -> dict[str, Any]:
        with self._lock:
            cfg = self._config or self._reload_config_snapshot()
            public_origin = self._public_origin.rstrip("/")
            if not public_origin and self._tunnel_mode == "named" and cfg.public_base_url:
                public_origin = cfg.public_base_url.rstrip("/")

            mcp_url = f"{public_origin}/mcp" if public_origin else ""
            display_host = public_origin.replace("https://", "").replace("http://", "") if public_origin else ""
            local_url = f"http://{cfg.host}:{cfg.port}/mcp"
            gemini_info = derive_gemini_connector_info(mcp_url)

            return {
                "status": self._status,
                "error": self._error,
                "mcp_url": mcp_url,
                "public_origin": public_origin,
                "display_host": display_host,
                "gemini_connector_name": gemini_info["gemini_connector_name"],
                "gemini_mention": gemini_info["gemini_mention"],
                "gemini_setup_url": gemini_info["gemini_setup_url"],
                "local_url": local_url,
                "port": cfg.port,
                "mode": cfg.mode,
                "allow_existing_browser_profile": cfg.allow_existing_browser_profile,
                "approval_mode": cfg.approval_mode,
                "tunnel_mode": self._tunnel_mode,
                "tunnel_name": self._tunnel_name,
                "public_base_url": cfg.public_base_url or "",
                "client_id": cfg.oauth_client_id,
                "client_secret": cfg.oauth_client_secret,
                "driver_version": self._driver_version,
                "audit_log_path": str(cfg.audit_log_path),
                "env_path": str(self._env_path),
                "uptime_seconds": round(time.time() - self._started_at, 1) if self._started_at else 0.0,
            }

    def start(self) -> None:
        with self._lock:
            if self._status in {"starting", "connected"}:
                return
            self._stop_event.clear()
            self._status = "starting"
            self._error = ""
            self._public_origin = ""
            self._started_at = None

        threading.Thread(target=self._start_worker, name="gateway-starter", daemon=True).start()

    def _start_worker(self) -> None:
        try:
            cfg = self._reload_config_snapshot()
        except Exception as exc:
            self._set_error(f"Configuration error: {exc}")
            return

        if not shutil.which(cfg.cua_driver_bin):
            self._set_error(
                f"'{cfg.cua_driver_bin}' was not found on PATH. Install cua-driver first, then click Reconnect."
            )
            return

        if not shutil.which("cloudflared"):
            self._set_error(
                "'cloudflared' was not found on PATH. Install Cloudflare Tunnel (cloudflared), then click Reconnect."
            )
            return

        if self._tunnel_mode == "named" and not self._tunnel_name:
            self._set_error("Named Tunnel mode requires a Tunnel Name in Settings.")
            return

        # 1. Start local Starlette/Uvicorn MCP gateway on 127.0.0.1:<port>
        app = create_gateway_app(cfg, on_kill=lambda: self.stop(revoke=False))
        uv_cfg = uvicorn.Config(
            app,
            host=cfg.host,
            port=cfg.port,
            log_level="warning",
            log_config=None,
            proxy_headers=True,
            forwarded_allow_ips="127.0.0.1",
        )
        server = uvicorn.Server(uv_cfg)

        def _run_uvicorn() -> None:
            try:
                asyncio.run(server.serve())
            except Exception as exc:
                if not self._stop_event.is_set():
                    self._set_error(f"Local gateway stopped unexpectedly: {exc}")

        gw_thread = threading.Thread(target=_run_uvicorn, name="uvicorn-gateway", daemon=True)
        with self._lock:
            self._uv_server = server
            self._gw_thread = gw_thread
        gw_thread.start()

        # 2. Poll local /health until cua-driver connects
        health_url = f"http://{cfg.host}:{cfg.port}/health"
        healthy = False
        for _ in range(45):
            if self._stop_event.is_set():
                return
            try:
                r = httpx.get(health_url, timeout=1.5)
                if r.status_code == 200:
                    data = r.json()
                    if data.get("status") == "ok":
                        self._driver_version = str((data.get("upstream") or {}).get("version") or "")
                        healthy = True
                        break
            except Exception:
                pass
            time.sleep(0.4)

        if not healthy:
            self.stop(revoke=False)
            self._set_error(
                f"Local gateway did not become healthy on http://{cfg.host}:{cfg.port}. Check port availability or cua-driver."
            )
            return

        # 3. Launch cloudflared tunnel
        if self._tunnel_mode == "named":
            cf_cmd = ["cloudflared", "tunnel", "--no-autoupdate", "run", self._tunnel_name]
        else:
            cf_cmd = ["cloudflared", "tunnel", "--no-autoupdate", "--url", f"http://{cfg.host}:{cfg.port}"]

        try:
            proc = subprocess.Popen(
                cf_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                creationflags=_subprocess_creationflags(),
            )
        except Exception as exc:
            self.stop(revoke=False)
            self._set_error(f"Failed to launch cloudflared: {exc}")
            return

        with self._lock:
            self._cf_proc = proc

        if self._tunnel_mode == "named":
            with self._lock:
                self._public_origin = (cfg.public_base_url or "").rstrip("/")
                self._status = "connected"
                self._started_at = time.time()

        # Read cloudflared output in background to capture trycloudflare.com URL and exit errors
        reader = threading.Thread(
            target=self._watch_cloudflared,
            args=(proc,),
            name="cloudflared-watcher",
            daemon=True,
        )
        with self._lock:
            self._cf_reader_thread = reader
        reader.start()

        if self._tunnel_mode == "quick":
            # Wait up to 25s for trycloudflare URL
            for _ in range(50):
                if self._stop_event.is_set():
                    return
                with self._lock:
                    if self._public_origin:
                        return
                    if self._status == "error":
                        return
                time.sleep(0.5)
            if not self._stop_event.is_set():
                self.stop(revoke=False)
                self._set_error("Timed out waiting for Cloudflare Quick Tunnel URL. Check internet access.")

    def _watch_cloudflared(self, proc: subprocess.Popen[str]) -> None:
        last_lines: list[str] = []
        assert proc.stdout is not None
        for line in proc.stdout:
            text = line.strip()
            if text:
                last_lines.append(text)
                if len(last_lines) > 12:
                    last_lines.pop(0)
            if self._tunnel_mode == "quick":
                m = _TRYCLOUDFLARE_RE.search(text)
                if m:
                    with self._lock:
                        self._public_origin = m.group(0)
                        if not self._stop_event.is_set():
                            self._status = "connected"
                            self._started_at = time.time()
        code = proc.wait()
        if not self._stop_event.is_set():
            tail = " | ".join(last_lines[-2:]) if last_lines else f"exit code {code}"
            self.stop(revoke=False)
            self._set_error(f"Cloudflare Tunnel exited unexpectedly ({tail}).")

    def _set_error(self, message: str) -> None:
        with self._lock:
            self._status = "error"
            self._error = message
            self._public_origin = ""
            self._started_at = None

    def stop(self, *, revoke: bool = True) -> None:
        self._stop_event.set()
        with self._lock:
            cf_proc = self._cf_proc
            self._cf_proc = None
            uv_server = self._uv_server
            self._uv_server = None
            gw_thread = self._gw_thread
            self._gw_thread = None
            cfg = self._config
            self._public_origin = ""
            self._started_at = None
            if self._status != "error":
                self._status = "disconnected"

        if cf_proc is not None and cf_proc.poll() is None:
            try:
                cf_proc.terminate()
                cf_proc.wait(timeout=3)
            except Exception:
                try:
                    cf_proc.kill()
                except Exception:
                    pass

        if uv_server is not None:
            uv_server.should_exit = True
        if gw_thread is not None and gw_thread.is_alive() and gw_thread is not threading.current_thread():
            gw_thread.join(timeout=5.0)

        if revoke and cfg is not None and shutil.which(cfg.cua_driver_bin):
            try:
                subprocess.run(
                    [cfg.cua_driver_bin, "revoke", "--all"],
                    capture_output=True,
                    timeout=5,
                    check=False,
                    creationflags=_subprocess_creationflags(),
                )
            except Exception:
                pass

    def emergency_kill(self) -> dict[str, Any]:
        self.stop(revoke=True)
        with self._lock:
            self._status = "disconnected"
            self._error = ""
        return self.get_state()

    def restart(self) -> dict[str, Any]:
        self.stop(revoke=True)
        time.sleep(0.25)
        self.start()
        return self.get_state()

    def update_permissions(
        self,
        *,
        mode: str,
        allow_existing_browser_profile: bool,
        approval_mode: str,
    ) -> dict[str, Any]:
        if mode not in VALID_MODES:
            raise ValueError(f"Unsupported mode: {mode}")
        if approval_mode not in VALID_APPROVAL_MODES:
            raise ValueError(f"Unsupported approval_mode: {approval_mode}")

        _write_env_updates(
            self._env_path,
            {
                "GATEWAY_MODE": mode,
                "GATEWAY_ALLOW_EXISTING_BROWSER_PROFILE": "true" if allow_existing_browser_profile else "false",
                "GATEWAY_APPROVAL_MODE": approval_mode,
            },
        )
        was_active = self._status in {"starting", "connected"}
        self._reload_config_snapshot()
        if was_active:
            return self.restart()
        return self.get_state()

    def update_settings(
        self,
        *,
        tunnel_mode: str,
        tunnel_name: str,
        public_base_url: str,
        port: int,
    ) -> dict[str, Any]:
        tmode = tunnel_mode.strip().lower()
        if tmode not in {"quick", "named"}:
            raise ValueError("tunnel_mode must be 'quick' or 'named'")
        if not (1024 <= int(port) <= 65535):
            raise ValueError("port must be between 1024 and 65535")

        pub = public_base_url.strip().rstrip("/")
        if tmode == "named" and pub and not pub.startswith("https://"):
            raise ValueError("Named Tunnel Public URL must start with https://")

        _write_env_updates(
            self._env_path,
            {
                "GATEWAY_TUNNEL_MODE": tmode,
                "GATEWAY_TUNNEL_NAME": tunnel_name.strip(),
                "GATEWAY_PUBLIC_BASE_URL": pub if tmode == "named" else "",
                "GATEWAY_PORT": str(int(port)),
            },
        )
        was_active = self._status in {"starting", "connected"}
        self._reload_config_snapshot()
        if was_active:
            return self.restart()
        return self.get_state()

    def rotate_secrets(self) -> dict[str, Any]:
        new_cid = "cua_client_" + secrets.token_urlsafe(16)
        new_csec = "cua_secret_" + secrets.token_urlsafe(32)
        new_admin = "cua_admin_" + secrets.token_urlsafe(24)
        _write_env_updates(
            self._env_path,
            {
                "GATEWAY_OAUTH_CLIENT_ID": new_cid,
                "GATEWAY_OAUTH_CLIENT_SECRET": new_csec,
                "GATEWAY_ADMIN_TOKEN": new_admin,
            },
        )
        was_active = self._status in {"starting", "connected"}
        self._reload_config_snapshot()
        if was_active:
            return self.restart()
        return self.get_state()
