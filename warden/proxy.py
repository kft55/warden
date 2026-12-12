"""Stdio MCP proxy.

    AI app (MCP client)  <--stdio-->  warden  <--stdio-->  real MCP server

Warden starts the real server as a child process and relays newline-delimited
JSON-RPC both ways, passing tools/list, tools/call and their results through
the Firewall. Everything else (initialize, resources, prompts, notifications,
server-to-client requests) is relayed untouched. Thread-based so it behaves the
same on Windows, macOS and Linux.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from typing import IO

from .firewall import Firewall


class StdioProxy:
    def __init__(self, command: list[str], firewall: Firewall,
                 client_in: IO[bytes] | None = None, client_out: IO[bytes] | None = None):
        self.command = command
        self.fw = firewall
        self.client_in = client_in or sys.stdin.buffer
        self.client_out = client_out or sys.stdout.buffer
        self.pending: dict[str | int, tuple[str, str]] = {}   # request id -> (method, tool name)
        self._out_lock = threading.Lock()
        self._pending_lock = threading.Lock()
        self.proc: subprocess.Popen | None = None

    # -- plumbing ---------------------------------------------------------------
    def _send_client(self, msg: dict | list | bytes) -> None:
        data = msg if isinstance(msg, bytes) else (json.dumps(msg, ensure_ascii=False) + "\n").encode()
        with self._out_lock:
            self.client_out.write(data)
            self.client_out.flush()

    def _send_server(self, data: bytes) -> None:
        assert self.proc and self.proc.stdin
        try:
            self.proc.stdin.write(data)
            self.proc.stdin.flush()
        except (BrokenPipeError, OSError):
            pass

    def run(self) -> int:
        self.proc = subprocess.Popen(self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=None, bufsize=0)
        reader = threading.Thread(target=self._server_to_client, daemon=True)
        reader.start()
        try:
            self._client_to_server()
        finally:
            if self.proc.stdin:
                try:
                    self.proc.stdin.close()
                except OSError:
                    pass
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
            reader.join(timeout=2)
        return self.proc.returncode or 0

    # -- client -> server ----------------------------------------------------------
    def _client_to_server(self) -> None:
        for line in iter(self.client_in.readline, b""):
            if not line.strip():
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                self._send_server(line)
                continue
            out = self.handle_client_message(msg)
            if out is not None:
                self._send_server((json.dumps(out, ensure_ascii=False) + "\n").encode())

    def handle_client_message(self, msg):
        """Returns the message to forward to the server, or None if Warden answered it."""
        if not isinstance(msg, dict) or "method" not in msg or "id" not in msg:
            return msg                                   # notifications, responses, batches
        method = msg["method"]
        if method == "tools/call":
            params = msg.get("params") or {}
            decision = self.fw.inspect_call(params)
            if not decision.allowed:
                self._send_client({"jsonrpc": "2.0", "id": msg["id"], "result": {
                    "content": [{"type": "text", "text": f"[WARDEN] Blocked call to '{params.get('name')}': {decision.reason}"}],
                    "isError": True}})
                return None
            with self._pending_lock:
                self.pending[msg["id"]] = (method, params.get("name", ""))
        elif method == "tools/list":
            with self._pending_lock:
                self.pending[msg["id"]] = (method, "")
        return msg

    # -- server -> client ----------------------------------------------------------
    def _server_to_client(self) -> None:
        assert self.proc and self.proc.stdout
        for line in iter(self.proc.stdout.readline, b""):
            if not line.strip():
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                self._send_client(line)
                continue
            self._send_client(self.handle_server_message(msg))

    def handle_server_message(self, msg):
        if not isinstance(msg, dict) or "method" in msg or "id" not in msg:
            return msg
        with self._pending_lock:
            entry = self.pending.pop(msg["id"], None)
        if not entry or "result" not in msg:
            return msg
        method, tool = entry
        if method == "tools/list":
            msg["result"], _ = self.fw.inspect_tools_list(msg["result"])
        elif method == "tools/call":
            msg["result"], _ = self.fw.inspect_result(tool, msg["result"])
        return msg
