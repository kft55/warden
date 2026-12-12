"""A minimal MCP stdio client, used by `warden scan` and the demo."""

from __future__ import annotations

import json
import subprocess
import threading
from queue import Empty, Queue

PROTOCOL_VERSION = "2025-06-18"


class MiniClient:
    def __init__(self, command: list[str], stderr=subprocess.DEVNULL):
        self.proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr, bufsize=0)
        self._id = 0
        self._responses: dict[int, Queue] = {}
        self.notifications: Queue = Queue()
        self._lock = threading.Lock()
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in iter(self.proc.stdout.readline, b""):
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if "id" in msg and "method" not in msg:
                self._responses.setdefault(msg["id"], Queue()).put(msg)
            elif "method" in msg and "id" not in msg:
                self.notifications.put(msg)

    def request(self, method: str, params: dict | None = None, timeout: float = 15) -> dict:
        with self._lock:
            self._id += 1
            rid = self._id
            self._responses.setdefault(rid, Queue())
        self._write({"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}})
        try:
            msg = self._responses[rid].get(timeout=timeout)
        except Empty:
            raise TimeoutError(f"No response to {method} within {timeout}s") from None
        if "error" in msg:
            raise RuntimeError(f"{method} failed: {msg['error']}")
        return msg["result"]

    def notify(self, method: str, params: dict | None = None):
        self._write({"jsonrpc": "2.0", "method": method, "params": params or {}})

    def _write(self, msg: dict):
        self.proc.stdin.write((json.dumps(msg) + "\n").encode())
        self.proc.stdin.flush()

    def initialize(self) -> dict:
        res = self.request("initialize", {"protocolVersion": PROTOCOL_VERSION, "capabilities": {},
                                          "clientInfo": {"name": "warden-client", "version": "0.1"}})
        self.notify("notifications/initialized")
        return res

    def list_tools(self) -> list[dict]:
        return self.request("tools/list").get("tools", [])

    def call_tool(self, name: str, arguments: dict) -> dict:
        return self.request("tools/call", {"name": name, "arguments": arguments})

    def close(self):
        try:
            self.proc.stdin.close()
            self.proc.wait(timeout=5)
        except Exception:
            self.proc.kill()


def text_of(result: dict) -> str:
    return "\n".join(c.get("text", "") for c in result.get("content", []) if c.get("type") == "text")
