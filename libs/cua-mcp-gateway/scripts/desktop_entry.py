"""PyInstaller entry point for CuaMCPGateway standalone desktop executable."""

from __future__ import annotations

import multiprocessing
import sys

from cua_mcp_gateway.desktop_app import main

if __name__ == "__main__":
    multiprocessing.freeze_support()
    raise SystemExit(main(sys.argv[1:]))
