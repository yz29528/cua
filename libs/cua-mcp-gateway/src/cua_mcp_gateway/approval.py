"""Local interactive human approval hooks for sensitive remote tool calls."""

from __future__ import annotations

import asyncio
import json
import sys
import threading
from dataclasses import dataclass
from typing import Any

from .audit import redact_value
from .config import ApprovalMode


@dataclass(frozen=True)
class ApprovalRequest:
    request_id: str
    client_id: str
    tool_name: str
    category: str
    reason: str
    arguments: dict[str, Any]


@dataclass(frozen=True)
class ApprovalResult:
    approved: bool
    method: str
    note: str


class LocalApprovalGate:
    """Blocks sensitive remote calls until the local operator explicitly approves them."""

    def __init__(self, mode: ApprovalMode = "gui", timeout_seconds: int = 45) -> None:
        self._mode = mode
        self._timeout = timeout_seconds

    async def request_approval(self, req: ApprovalRequest) -> ApprovalResult:
        if self._mode == "deny":
            return ApprovalResult(
                approved=False,
                method="auto_deny",
                note="Gateway configured with GATEWAY_APPROVAL_MODE=deny; sensitive call blocked.",
            )

        if self._mode == "console":
            return await asyncio.to_thread(self._prompt_console, req)

        # Default: native Windows Tk dialog (with fail-closed fallback if headless)
        return await asyncio.to_thread(self._prompt_gui, req)

    def _prompt_gui(self, req: ApprovalRequest) -> ApprovalResult:
        try:
            import tkinter as tk
        except Exception as exc:
            return ApprovalResult(
                approved=False,
                method="gui_unavailable",
                note=f"Tkinter unavailable ({exc}); failing closed (denied).",
            )

        decision: dict[str, Any] = {"approved": False, "note": "Timed out (auto-denied)"}
        redacted_args = json.dumps(redact_value(req.arguments), indent=2, ensure_ascii=False)
        if len(redacted_args) > 900:
            redacted_args = redacted_args[:897] + "..."

        try:
            root = tk.Tk()
            root.title("Cua Driver Remote Gateway — Approval Required")
            root.attributes("-topmost", True)
            root.resizable(False, False)
            root.configure(bg="#0f172a")

            remaining = [self._timeout]

            header = tk.Label(
                root,
                text=f"SENSITIVE REMOTE ACTION BLOCKED ({req.category})",
                fg="#f87171",
                bg="#0f172a",
                font=("Segoe UI", 11, "bold"),
                padx=16,
                pady=10,
            )
            header.pack(fill="x")

            summary = (
                f"Client: {req.client_id}\n"
                f"Tool:   {req.tool_name}\n"
                f"Reason: {req.reason}\n"
                f"Request ID: {req.request_id}"
            )
            info_lbl = tk.Label(
                root,
                text=summary,
                fg="#e2e8f0",
                bg="#1e293b",
                justify="left",
                anchor="w",
                font=("Consolas", 9),
                padx=12,
                pady=10,
            )
            info_lbl.pack(fill="x", padx=16, pady=(0, 8))

            args_box = tk.Text(
                root,
                height=10,
                width=64,
                bg="#020617",
                fg="#cbd5e1",
                font=("Consolas", 9),
                relief="flat",
                padx=8,
                pady=8,
            )
            args_box.insert("1.0", redacted_args)
            args_box.configure(state="disabled")
            args_box.pack(padx=16, pady=(0, 8))

            timer_lbl = tk.Label(
                root,
                text=f"Auto-deny in {remaining[0]}s",
                fg="#fbbf24",
                bg="#0f172a",
                font=("Segoe UI", 9),
            )
            timer_lbl.pack(pady=(0, 10))

            def on_approve() -> None:
                decision["approved"] = True
                decision["note"] = "Approved by local operator via GUI"
                root.destroy()

            def on_deny() -> None:
                decision["approved"] = False
                decision["note"] = "Denied by local operator via GUI"
                root.destroy()

            btn_frame = tk.Frame(root, bg="#0f172a")
            btn_frame.pack(pady=(0, 14))

            deny_btn = tk.Button(
                btn_frame,
                text="Deny (Safe Default)",
                command=on_deny,
                bg="#334155",
                fg="#f8fafc",
                font=("Segoe UI", 10, "bold"),
                width=20,
                pady=6,
            )
            deny_btn.pack(side="left", padx=8)

            approve_btn = tk.Button(
                btn_frame,
                text="Approve Once",
                command=on_approve,
                bg="#dc2626",
                fg="#ffffff",
                font=("Segoe UI", 10, "bold"),
                width=20,
                pady=6,
            )
            approve_btn.pack(side="left", padx=8)

            root.protocol("WM_DELETE_WINDOW", on_deny)

            def tick() -> None:
                remaining[0] -= 1
                if remaining[0] <= 0:
                    root.destroy()
                    return
                timer_lbl.configure(text=f"Auto-deny in {remaining[0]}s")
                root.after(1000, tick)

            root.after(1000, tick)
            root.mainloop()
            return ApprovalResult(
                approved=bool(decision["approved"]),
                method="gui",
                note=str(decision["note"]),
            )
        except Exception as exc:
            return ApprovalResult(
                approved=False,
                method="gui_error",
                note=f"GUI approval dialog failed ({exc}); failing closed (denied).",
            )

    def _prompt_console(self, req: ApprovalRequest) -> ApprovalResult:
        redacted_args = json.dumps(redact_value(req.arguments), ensure_ascii=False)
        print("\n" + "=" * 72, file=sys.stderr, flush=True)
        print(f"[APPROVAL REQUIRED] category={req.category} tool={req.tool_name}", file=sys.stderr, flush=True)
        print(f"Reason: {req.reason}", file=sys.stderr, flush=True)
        print(f"Args (redacted): {redacted_args[:400]}", file=sys.stderr, flush=True)
        print(f"Approve this remote call? [y/N] (auto-deny in {self._timeout}s): ", end="", file=sys.stderr, flush=True)

        result_holder: list[str] = []

        def _read() -> None:
            try:
                line = sys.stdin.readline()
                result_holder.append(line.strip().lower())
            except Exception:
                result_holder.append("")

        thread = threading.Thread(target=_read, daemon=True)
        thread.start()
        thread.join(timeout=self._timeout)

        if not result_holder:
            print("\n[APPROVAL] Timed out -> DENIED.", file=sys.stderr, flush=True)
            return ApprovalResult(approved=False, method="console", note="Timed out (auto-denied)")

        if result_holder[0] in {"y", "yes"}:
            return ApprovalResult(approved=True, method="console", note="Approved by local operator via console")
        return ApprovalResult(approved=False, method="console", note="Denied by local operator via console")
