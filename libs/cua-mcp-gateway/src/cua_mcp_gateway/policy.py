"""Gateway security policy: mode allowlists, browser isolation, and sensitive-action detection."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Literal

from .config import GatewayConfig

DecisionAction = Literal["allow", "deny", "require_approval"]

# Tool allowlists by gateway mode (covers both modern packed tools and --legacy-mcp tools)
BROWSER_ONLY_TOOLS: frozenset[str] = frozenset(
    {
        "apps",  # Read-only listing only ({}) — select/focus/launch are blocked below
        "browser",
        "browser_prepare",
        "get_browser_state",
        "browser_cdp",
        "list_apps",
        "list_windows",
        "start_session",
        "end_session",
        "get_session",
        "list_sessions",
        "check_permissions",
        "health_report",
        "get_config",
    }
)

BROWSER_READONLY_TOOLS: frozenset[str] = frozenset(
    {
        "apps",  # Read-only listing only ({})
        "browser",
        "get_browser_state",
        "list_apps",
        "list_windows",
        "start_session",
        "end_session",
        "get_session",
        "list_sessions",
        "check_permissions",
        "health_report",
        "get_config",
    }
)

# Tools that are always high-risk and require explicit local human approval when called remotely
APPROVAL_REQUIRED_TOOLS: dict[str, str] = {
    "kill_app": "process_termination",
    "launch_app": "application_launch",
    "clipboard_write": "clipboard_modification",
    "set_config": "driver_config_change",
}

# Patterns that trigger mandatory local human approval before execution
_CREDENTIAL_RE = re.compile(
    r"(?i)(password|passwd|pwd|passphrase|secret[_-]?key|api[_-]?key|access[_-]?token|"
    r"otp|2fa|mfa|totp|verification[\s_-]?code|cvv|card[\s_-]?number|"
    r"type=['\"]?password|input\[name=['\"]?pass|/login\b|/signin\b|sign[\s_-]?in|log[\s_-]?in|accounts\.google\.com|auth0|okta)"
)

_PAYMENT_RE = re.compile(
    r"(?i)(checkout|payment|billing|pay[\s_-]?now|buy[\s_-]?now|place[\s_-]?order|purchase|"
    r"stripe\.com|paypal\.com|alipay|wechatpay|wxpay|bank|wire[\s_-]?transfer|wallet|crypto)"
)

_DANGEROUS_CMD_RE = re.compile(
    r"(?i)(\bpowershell(\.exe)?\b|\bpwsh(\.exe)?\b|\bcmd(\.exe)?\b|\bbash\b|\bwsl(\.exe)?\b|"
    r"\brm\s+-rf\b|\bremove-item\b|\bdel\s+/[fqsa]|\bformat\s+[a-z]:|\bshutdown\b|"
    r"\bregedit\b|\breg\s+(add|delete|import)\b|\bschtasks\b|\bnet\s+(user|localgroup)\b|"
    r"\binvoke-expression\b|\biex\s*\(|\bcurl\b.*\|\s*(sh|bash|iex)|\bcertutil\b|\bbitsadmin\b|"
    r"\btaskkill\b|\bstop-process\b|\bmkfs\b|\bdd\s+if=)"
)

_SENSITIVE_PATH_RE = re.compile(
    r"(?i)(\.ssh[\\/]|id_rsa|id_ed25519|\.aws[\\/]credentials|\.gnupg[\\/]|"
    r"(?:^|[\\/\s\"'])\.env(?:\.|$|[\s\"'])|"
    r"chrome[\\/]user data|edge[\\/]user data|login data|local state|cookies\.sqlite|"
    r"windows[\\/]system32[\\/]config|appdata[\\/]roaming[\\/]microsoft[\\/]credentials|"
    r"appdata[\\/]local[\\/]microsoft[\\/]vault|keychain|wallet\.dat)"
)

_EXISTING_PROFILE_RE = re.compile(r"(?i)(existing[_-]?profile|attach[_-]?existing|user[_-]?data[_-]?dir)")

# Mutating CDP / packed browser actions blocked in browser-readonly mode
_READONLY_BLOCKED_BROWSER_KEYS = frozenset({"steps", "navigate", "url", "click", "type", "eval", "js", "cdp", "close_tab", "new_tab"})


@dataclass(frozen=True)
class PolicyDecision:
    action: DecisionAction
    category: str
    reason: str


class PolicyEngine:
    """Evaluates tools/list filtering and per-call authorization before forwarding to cua-driver."""

    def __init__(self, config: GatewayConfig) -> None:
        self._config = config

    def is_tool_visible(self, tool_name: str) -> bool:
        if self._config.mode == "browser-only":
            return tool_name in BROWSER_ONLY_TOOLS
        if self._config.mode == "browser-readonly":
            return tool_name in BROWSER_READONLY_TOOLS
        # full-desktop exposes all tools permitted by the bounded capability manifest
        return True

    def evaluate_tool_call(self, tool_name: str, arguments: dict[str, Any] | None) -> PolicyDecision:
        args = arguments or {}

        # 1. Mode allowlist check (fail-closed)
        if not self.is_tool_visible(tool_name):
            return PolicyDecision(
                action="deny",
                category="mode_restriction",
                reason=f"Tool '{tool_name}' is not permitted in gateway mode '{self._config.mode}'.",
            )

        serialized = json.dumps(args, ensure_ascii=False, default=str)

        # 1b. In browser-only / browser-readonly modes, `apps` is strictly read-only listing ({})
        if self._config.mode in {"browser-only", "browser-readonly"} and tool_name == "apps":
            disallowed = [k for k in ("launch", "select", "focus") if args.get(k) not in (None, False, "")]
            if disallowed:
                return PolicyDecision(
                    action="deny",
                    category="mode_restriction",
                    reason=f"Desktop app control parameters {disallowed} on 'apps' are blocked in '{self._config.mode}' mode.",
                )

        # 2. Default browser isolation guard
        if not self._config.allow_existing_browser_profile:
            if tool_name == "browser" and str(args.get("profile", "")).strip().lower() == "existing":
                return PolicyDecision(
                    action="deny",
                    category="browser_isolation",
                    reason=(
                        "profile='existing' is disabled by default to isolate your logged-in browser. "
                        "Use profile='isolated' or set GATEWAY_ALLOW_EXISTING_BROWSER_PROFILE=true explicitly."
                    ),
                )
            if _EXISTING_PROFILE_RE.search(serialized):
                return PolicyDecision(
                    action="deny",
                    category="browser_isolation",
                    reason=(
                        "Attaching to an existing logged-in browser profile is disabled by default. "
                        "Set GATEWAY_ALLOW_EXISTING_BROWSER_PROFILE=true explicitly to opt in."
                    ),
                )

        # 3. Read-only mode mutation block
        if self._config.mode == "browser-readonly":
            if tool_name == "browser":
                mutating_keys = sorted(k for k in args.keys() if k in _READONLY_BLOCKED_BROWSER_KEYS and args[k])
                if mutating_keys:
                    return PolicyDecision(
                        action="deny",
                        category="readonly_restriction",
                        reason=f"Mutating browser parameters {mutating_keys} are blocked in 'browser-readonly' mode.",
                    )
            elif tool_name == "browser_cdp":
                return PolicyDecision(
                    action="deny",
                    category="readonly_restriction",
                    reason="Direct CDP commands are blocked in 'browser-readonly' mode.",
                )

        # 4. High-risk tool check -> require local human approval
        if tool_name == "apps" and args.get("launch"):
            return PolicyDecision(
                action="require_approval",
                category="application_launch",
                reason=f"Launching application '{args.get('launch')}' requires local human confirmation.",
            )

        if tool_name in APPROVAL_REQUIRED_TOOLS:
            cat = APPROVAL_REQUIRED_TOOLS[tool_name]
            return PolicyDecision(
                action="require_approval",
                category=cat,
                reason=f"Tool '{tool_name}' ({cat}) requires local human confirmation.",
            )

        # clipboard_read with plain text returns privacy-sensitive clipboard data
        if tool_name == "clipboard_read" and args.get("include_text"):
            return PolicyDecision(
                action="require_approval",
                category="clipboard_read_text",
                reason="Reading plain text from the system clipboard requires local human confirmation.",
            )

        # 5. Sensitive argument / payload inspection -> require local human approval
        if _SENSITIVE_PATH_RE.search(serialized):
            return PolicyDecision(
                action="require_approval",
                category="sensitive_path",
                reason="Arguments reference a sensitive local path (.ssh, .env, browser profile, or system credentials).",
            )

        if _DANGEROUS_CMD_RE.search(serialized):
            return PolicyDecision(
                action="require_approval",
                category="high_risk_command",
                reason="Arguments contain a high-risk shell, terminal, or system administration command.",
            )

        if _PAYMENT_RE.search(serialized):
            return PolicyDecision(
                action="require_approval",
                category="payment_or_financial",
                reason="Arguments reference a payment, checkout, banking, or financial action.",
            )

        if _CREDENTIAL_RE.search(serialized):
            return PolicyDecision(
                action="require_approval",
                category="credential_or_login",
                reason="Arguments reference passwords, login/auth flows, OTP/2FA, or credentials.",
            )

        # 6. Packed `apps` / `computer` mutating actions involving destructive hotkeys (Alt+F4, Win+R, Ctrl+Alt+Del)
        if tool_name in {"computer", "press_key", "run_steps"}:
            if re.search(r"(?i)(win\+r|super\+r|meta\+r|alt\+f4|ctrl\+alt\+del)", serialized):
                return PolicyDecision(
                    action="require_approval",
                    category="sensitive_hotkey",
                    reason="Action includes a system/launcher/close hotkey requiring local human confirmation.",
                )

        return PolicyDecision(action="allow", category="ok", reason="Within policy ceiling")
