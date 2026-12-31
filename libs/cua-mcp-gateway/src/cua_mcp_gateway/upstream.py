"""Upstream bridge from the gateway to local native cua-driver over stdio MCP."""

from __future__ import annotations

import asyncio
import os
import subprocess
from contextlib import AsyncExitStack
from typing import Any, Protocol

from mcp import ClientSession, StdioServerParameters, types
from mcp.client.stdio import stdio_client

from .audit import AuditLogger
from .config import GatewayConfig
from .images import compress_base64_image


class UpstreamBridge(Protocol):
    async def start(self) -> None: ...
    async def stop(self) -> None: ...
    async def list_tools(self) -> list[types.Tool]: ...
    async def call_tool(self, name: str, arguments: dict[str, Any]) -> types.CallToolResult: ...
    @property
    def is_connected(self) -> bool: ...
    @property
    def server_info(self) -> dict[str, Any]: ...


def prepare_forwarded_arguments(
    name: str,
    arguments: dict[str, Any],
    config: GatewayConfig,
) -> dict[str, Any]:
    """Apply safe remote defaults before forwarding to cua-driver.

    - Enforces isolated browser profile by default when `browser` omits `profile`.
    - Caps `max_width`, `format`, and `quality` for screenshot-producing tools.
    """
    args = dict(arguments or {})

    if name == "browser":
        if not config.allow_existing_browser_profile:
            profile = str(args.get("profile") or "").strip()
            if not profile:
                args["profile"] = "isolated"
        req_width = args.get("max_width")
        if not isinstance(req_width, int) or req_width <= 0 or req_width > config.image_max_dim:
            args["max_width"] = config.image_max_dim
        if "format" not in args:
            args["format"] = "jpeg"
        if "quality" not in args:
            args["quality"] = config.image_quality

    elif name == "computer":
        req_width = args.get("max_width")
        if not isinstance(req_width, int) or req_width <= 0 or req_width > config.image_max_dim:
            args["max_width"] = config.image_max_dim
        if "format" not in args:
            args["format"] = "jpeg"
        if "quality" not in args:
            args["quality"] = config.image_quality

    return args


def postprocess_tool_result(
    result: types.CallToolResult,
    config: GatewayConfig,
) -> tuple[types.CallToolResult, list[dict[str, Any]]]:
    """Downscale and cap any ImageContent blocks returned by cua-driver."""
    compression_notes: list[dict[str, Any]] = []
    new_content: list[Any] = []

    for item in result.content:
        if isinstance(item, types.ImageContent):
            try:
                new_b64, new_mime, stats = compress_base64_image(
                    item.data,
                    item.mimeType,
                    max_dim=config.image_max_dim,
                    target_format=config.image_format,
                    quality=config.image_quality,
                    max_bytes=config.image_max_bytes,
                )
                new_content.append(
                    types.ImageContent(
                        type="image",
                        data=new_b64,
                        mimeType=new_mime,
                    )
                )
                compression_notes.append(
                    {
                        "orig_bytes": stats.original_bytes,
                        "final_bytes": stats.compressed_bytes,
                        "orig_size": list(stats.original_size),
                        "final_size": list(stats.final_size),
                        "mime": stats.mime_type,
                        "reencoded": stats.reencoded,
                    }
                )
            except Exception as exc:
                # Never drop image silently on corrupt/unknown format; keep original and record warning
                new_content.append(item)
                compression_notes.append({"error": str(exc)})
        else:
            new_content.append(item)

    updated = types.CallToolResult(
        content=new_content,
        isError=result.isError,
        structuredContent=getattr(result, "structuredContent", None),
    )
    return updated, compression_notes


class CuaDriverStdioBridge:
    """Manages an isolated bounded `cua-driver mcp` child process over stdio."""

    def __init__(self, config: GatewayConfig, audit: AuditLogger) -> None:
        self._config = config
        self._audit = audit
        self._stack: AsyncExitStack | None = None
        self._session: ClientSession | None = None
        self._call_lock = asyncio.Lock()
        self._server_info: dict[str, Any] = {}

    @property
    def is_connected(self) -> bool:
        return self._session is not None

    @property
    def server_info(self) -> dict[str, Any]:
        return dict(self._server_info)

    async def start(self) -> None:
        manifest_path = self._config.resolve_manifest_path()
        if not manifest_path.exists():
            raise FileNotFoundError(f"Capability manifest not found: {manifest_path}")

        # Build a clean environment for cua-driver — NEVER pass gateway OAuth secrets!
        child_env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith("GATEWAY_")
        }
        child_env["CUA_DRIVER_PERMISSION_MODE"] = "bounded"
        child_env["CUA_DRIVER_CAPABILITY_MANIFEST_FILE"] = str(manifest_path)
        child_env["CUA_DRIVER_CAPABILITY_MANIFEST_APPROVED"] = "1"

        args = [
            "mcp",
            "--image-format",
            "jpeg",
            "--image-quality",
            str(self._config.image_quality),
        ]
        if self._config.allow_existing_browser_profile:
            args.extend(["--grant", "existing-profile"])

        params = StdioServerParameters(
            command=self._config.cua_driver_bin,
            args=args,
            env=child_env,
        )

        stack = AsyncExitStack()
        try:
            errlog_path = self._config.audit_log_path.parent / "cua-driver-stderr.log"
            errlog_path.parent.mkdir(parents=True, exist_ok=True)
            errlog_fh = stack.enter_context(errlog_path.open("a", encoding="utf-8"))
            read_stream, write_stream = await stack.enter_async_context(
                stdio_client(params, errlog=errlog_fh)
            )
            session = await stack.enter_async_context(ClientSession(read_stream, write_stream))
            init_res = await asyncio.wait_for(session.initialize(), timeout=20.0)
            self._stack = stack
            self._session = session
            self._server_info = {
                "name": init_res.serverInfo.name,
                "version": init_res.serverInfo.version,
                "manifest": str(manifest_path),
                "mode": self._config.mode,
            }
            self._audit.log_event(
                "upstream_connected",
                decision="ok",
                extra=self._server_info,
            )
        except Exception:
            await stack.aclose()
            raise

    async def stop(self) -> None:
        self._session = None
        if self._stack is not None:
            try:
                await self._stack.aclose()
            finally:
                self._stack = None
        self._audit.log_event("upstream_disconnected", decision="ok")

    async def emergency_revoke(self) -> None:
        """Best-effort invocation of `cua-driver revoke --all` plus closing the child MCP process."""
        try:
            subprocess.run(
                [self._config.cua_driver_bin, "revoke", "--all"],
                capture_output=True,
                timeout=5,
                check=False,
            )
        except Exception:
            pass
        await self.stop()

    async def list_tools(self) -> list[types.Tool]:
        if self._session is None:
            raise RuntimeError("Upstream cua-driver session is not connected.")
        async with self._call_lock:
            result = await asyncio.wait_for(self._session.list_tools(), timeout=15.0)
            return list(result.tools)

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> types.CallToolResult:
        if self._session is None:
            raise RuntimeError("Upstream cua-driver session is not connected.")
        forwarded = prepare_forwarded_arguments(name, arguments, self._config)
        async with self._call_lock:
            result = await asyncio.wait_for(
                self._session.call_tool(name, arguments=forwarded),
                timeout=float(self._config.tool_timeout_seconds),
            )
        return result


class MockUpstreamBridge:
    """In-memory fake cua-driver upstream for deterministic unit tests (no desktop side effects)."""

    def __init__(self, tools: list[types.Tool] | None = None, handler: Any = None) -> None:
        self._connected = False
        self._tools = tools or [
            types.Tool(
                name="apps",
                description="{} lists apps, windows and browser.cdp status.",
                inputSchema={"type": "object", "properties": {"launch": {"type": "string"}, "select": {"type": "integer"}, "focus": {"type": "boolean"}}},
            ),
            types.Tool(
                name="browser",
                description="Isolated browser automation tool.",
                inputSchema={"type": "object", "properties": {"profile": {"type": "string"}, "query": {"type": "string"}, "steps": {"type": "array"}, "image": {"type": "boolean"}}},
            ),
            types.Tool(
                name="computer",
                description="Desktop computer-use tool.",
                inputSchema={"type": "object", "properties": {"actions": {"type": "array"}}},
            ),
        ]
        self._handler = handler
        self.received_calls: list[tuple[str, dict[str, Any]]] = []

    @property
    def is_connected(self) -> bool:
        return self._connected

    @property
    def server_info(self) -> dict[str, Any]:
        return {"name": "mock-cua-driver", "version": "0.87.0-mock"}

    async def start(self) -> None:
        self._connected = True

    async def stop(self) -> None:
        self._connected = False

    async def emergency_revoke(self) -> None:
        self._connected = False

    async def list_tools(self) -> list[types.Tool]:
        return list(self._tools)

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> types.CallToolResult:
        self.received_calls.append((name, dict(arguments)))
        if self._handler is not None:
            return await self._handler(name, arguments)
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=f"mock ok: {name}")],
            isError=False,
        )
