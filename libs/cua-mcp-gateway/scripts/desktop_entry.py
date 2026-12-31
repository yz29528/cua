"""PyInstaller entry point for CuaMCPGateway standalone desktop executable."""

from __future__ import annotations

import multiprocessing
import os
import sys
from pathlib import Path


def _ensure_stdio_streams() -> None:
    """In PyInstaller --windowed builds on Windows, sys.stdout/sys.stderr are None.

    Redirect them to a persistent log file BEFORE importing uvicorn/mcp/starlette so
    libraries calling sys.stdout.isatty() or capturing errlog=sys.stderr never crash.
    """
    if sys.stdout is not None and sys.stderr is not None:
        return
    try:
        if sys.platform == "win32":
            base = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local")) / "CuaMCPGateway"
        elif sys.platform == "darwin":
            base = Path.home() / "Library" / "Application Support" / "CuaMCPGateway"
        else:
            base = Path(os.environ.get("XDG_CONFIG_HOME") or (Path.home() / ".config")) / "cua-mcp-gateway"
        log_dir = base / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        log_file = (log_dir / "desktop-app.log").open("a", encoding="utf-8", buffering=1)
    except Exception:
        log_file = open(os.devnull, "w", encoding="utf-8")

    if sys.stdout is None:
        sys.stdout = log_file
    if sys.stderr is None:
        sys.stderr = log_file


if __name__ == "__main__":
    multiprocessing.freeze_support()
    _ensure_stdio_streams()
    from cua_mcp_gateway.desktop_app import main

    raise SystemExit(main(sys.argv[1:]))
