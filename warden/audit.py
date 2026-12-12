"""Append-only JSONL audit log of every decision."""

from __future__ import annotations

import json
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path

COLORS = {"tool_poisoned": "\033[31m", "tool_changed": "\033[31m", "injection_detected": "\033[31m",
          "tool_call": "\033[90m", "blocked": "\033[33m"}


class AuditLog:
    def __init__(self, path: str | Path | None, echo: bool = False):
        self.path = Path(path) if path else None
        self.echo = echo
        self.events: list[dict] = []
        self._lock = threading.Lock()
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)

    def event(self, kind: str, **fields) -> dict:
        rec = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"), "event": kind, **fields}
        with self._lock:
            self.events.append(rec)
            if self.path:
                with self.path.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        if self.echo:
            show = kind != "tool_call" or not fields.get("allowed", True)
            if show:
                color = COLORS.get("blocked" if kind == "tool_call" else kind, "")
                detail = fields.get("reason") or fields.get("explain") or fields.get("reasons") or ""
                print(f"{color}[warden] {kind} {fields.get('tool', '')}: {detail}\033[0m", file=sys.stderr)
        return rec
