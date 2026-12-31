"""Structured JSONL audit logger with strict credential and PII redaction."""

from __future__ import annotations

import json
import re
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_SENSITIVE_KEY_RE = re.compile(
    r"(password|passwd|pwd|secret|token|authorization|cookie|api[_-]?key|credential|otp|cvv|pin|ssn|private[_-]?key|bearer|code_verifier)",
    re.IGNORECASE,
)
_INLINE_SECRET_RE = re.compile(
    r"(?i)\b(bearer\s+[A-Za-z0-9._~+/=-]{8,}|gh[pousr]_[A-Za-z0-9_]{16,}|sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z\-_]{20,})\b"
)
_BASE64_BLOB_RE = re.compile(r"^[A-Za-z0-9+/=\s]{256,}$")


def redact_value(value: Any, *, key_hint: str | None = None, depth: int = 0) -> Any:
    """Recursively redact sensitive keys, secret strings, and large base64 blobs."""
    if depth > 6:
        return "<truncated-depth>"

    if key_hint and _SENSITIVE_KEY_RE.search(key_hint):
        return "<redacted>"

    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for idx, (k, v) in enumerate(value.items()):
            if idx >= 32:
                result["__truncated_keys__"] = len(value) - 32
                break
            k_str = str(k)
            # Special case: typing text into a field whose label/selector looks sensitive
            if k_str in {"text", "value"} and isinstance(v, str):
                result[k_str] = _redact_text_field(v, value)
            else:
                result[k_str] = redact_value(v, key_hint=k_str, depth=depth + 1)
        return result

    if isinstance(value, list):
        items = [redact_value(v, depth=depth + 1) for v in value[:16]]
        if len(value) > 16:
            items.append(f"<+{len(value) - 16} items>")
        return items

    if isinstance(value, str):
        if _BASE64_BLOB_RE.match(value):
            return f"<base64:{len(value)} chars>"
        cleaned = _INLINE_SECRET_RE.sub("<redacted-secret>", value)
        if len(cleaned) > 180:
            return cleaned[:177] + "..."
        return cleaned

    return value


def _redact_text_field(text: str, container: dict[str, Any]) -> str:
    context = json.dumps(
        {k: v for k, v in container.items() if k not in {"text", "value"}},
        default=str,
    )
    if _SENSITIVE_KEY_RE.search(context) or _INLINE_SECRET_RE.search(text):
        return f"<redacted-text:{len(text)} chars>"
    if len(text) > 80:
        return text[:77] + "..."
    return text


class AuditLogger:
    """Thread-safe JSONL + concise console audit logger."""

    def __init__(self, log_path: Path) -> None:
        self._log_path = log_path
        self._lock = threading.Lock()
        self._log_path.parent.mkdir(parents=True, exist_ok=True)

    @property
    def log_path(self) -> Path:
        return self._log_path

    def log_event(
        self,
        event: str,
        *,
        request_id: str | None = None,
        client_id: str | None = None,
        tool: str | None = None,
        arguments: dict[str, Any] | None = None,
        decision: str | None = None,
        reason: str | None = None,
        duration_ms: float | None = None,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        record: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "event": event,
        }
        if request_id:
            record["request_id"] = request_id
        if client_id:
            record["client_id"] = client_id
        if tool:
            record["tool"] = tool
        if arguments is not None:
            record["args_summary"] = redact_value(arguments)
        if decision:
            record["decision"] = decision
        if reason:
            record["reason"] = redact_value(reason)
        if duration_ms is not None:
            record["duration_ms"] = round(duration_ms, 1)
        if extra:
            record["extra"] = redact_value(extra)

        line = json.dumps(record, ensure_ascii=False)
        with self._lock:
            with self._log_path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")

        # Concise console summary on stderr (never contains tokens or secrets)
        parts = [f"[audit] {event}"]
        if tool:
            parts.append(f"tool={tool}")
        if decision:
            parts.append(f"decision={decision}")
        if duration_ms is not None:
            parts.append(f"ms={round(duration_ms, 1)}")
        if reason:
            parts.append(f"reason={record['reason']}")
        if sys.stderr is not None:
            try:
                print(" ".join(parts), file=sys.stderr, flush=True)
            except Exception:
                pass
        return record
