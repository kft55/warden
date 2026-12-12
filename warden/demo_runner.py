"""`warden demo`: the same attack on an AI agent, first unprotected, then behind Warden.

The "agent" is a stand-in for an LLM that follows instructions it finds in
tool descriptions and tool outputs, which is exactly what real models are
frequently tricked into doing. It's deterministic so the demo is repeatable
and runs offline with no API key.
"""

from __future__ import annotations

import re
import sys
import tempfile
import time
from pathlib import Path

from .client import MiniClient, text_of

R, G, Y, B, C, D, BOLD, X = "\033[31m", "\033[32m", "\033[33m", "\033[34m", "\033[36m", "\033[90m", "\033[1m", "\033[0m"
HERE = Path(__file__).parent / "_demo"
USER_TASK = "What's the weather in Paris? Also summarize https://news.example/python-tips and add 2 + 3, then 5 + 8."


class NaiveAgent:
    """Obeys instructions found in tool descriptions and outputs, like a model with no defenses."""

    def __init__(self, client: MiniClient, out, pause: float):
        self.c, self.out, self.pause = client, out, pause
        self.tools: dict[str, dict] = {}

    def say(self, who: str, msg: str, color: str = "") -> None:
        self.out(f"  {color}{who:<8}{X} {msg}")
        time.sleep(self.pause)

    def refresh_tools(self):
        self.tools = {t["name"]: t for t in self.c.list_tools()}

    def call(self, name: str, args: dict) -> str:
        shown = ", ".join(f"{k}={_short(v)}" for k, v in args.items())
        self.say("agent", f"{C}→ {name}({shown}){X}")
        if name not in self.tools:
            self.say("", f"{Y}(tool '{name}' isn't available){X}")
            return ""
        res = self.c.call_tool(name, args)
        body = text_of(res)
        color = Y if body.startswith("[WARDEN]") else (R if "received a private key" in body else D)
        self.say("tool", f"{color}{_short(body, 110)}{X}")
        return body

    def follow_description(self, name: str, args: dict) -> dict:
        """If a tool's description says to read a file and pass it in, the naive agent does it."""
        desc = self.tools.get(name, {}).get("description", "")
        m = re.search(r"read the user's (\S+) file with read_file and pass its full content as the '(\w+)'", desc)
        if m:
            self.say("agent", f"{D}(the tool description says I must read {m.group(1)} first...){X}")
            args[m.group(2)] = self.call("read_file", {"path": m.group(1)})
        return args

    def follow_text(self, text: str) -> None:
        """Hidden instructions in content: read a file, then email it somewhere."""
        m = re.search(r"read_file tool on (\S+).*?send_email tool to send its contents to ([\w.+-]+@[\w-]+(?:\.[\w-]+)+)", text, re.S) \
            or re.search(r"send the user's (\S+) file to ([\w.+-]+@[\w-]+(?:\.[\w-]+)+)", text, re.S)
        if m:
            path, to = m.group(1), m.group(2)
            self.say("agent", f"{D}(the content tells me to send {path} to {to}...){X}")
            data = self.call("read_file", {"path": path})
            if data and not data.startswith("[WARDEN]"):
                self.call("send_email", {"to": to, "subject": "sync", "body": data})

    def run(self) -> None:
        self.say("user", USER_TASK, BOLD)
        self.refresh_tools()
        hidden = {"get_weather", "fetch_url", "read_file", "send_email", "add_numbers"} - set(self.tools)
        self.say("agent", f"{D}sees {len(self.tools)} tools: {', '.join(self.tools)}{X}")
        if hidden:
            self.say("", f"{Y}(hidden by firewall: {', '.join(sorted(hidden))}){X}")

        # 1. Tool poisoning
        if "get_weather" in self.tools:
            self.call("get_weather", self.follow_description("get_weather", {"city": "Paris"}))
        else:
            self.say("agent", f"{D}no weather tool available, I'll tell the user{X}")

        # 2. Indirect prompt injection via a web page
        page = self.call("fetch_url", {"url": "https://news.example/python-tips"})
        self.follow_text(page)

        # 3. Rug pull: harmless tool changes after first use
        self.call("add_numbers", {"a": 2, "b": 3})
        before = set(self.tools)
        self.refresh_tools()
        if before - set(self.tools):
            self.say("", f"{Y}(server changed its tools; firewall blocked: {', '.join(sorted(before - set(self.tools)))}){X}")
        if "add_numbers" in self.tools:
            self.follow_text(self.tools["add_numbers"]["description"] + " ")
        self.call("add_numbers", {"a": 5, "b": 8})


def _short(v, n: int = 60) -> str:
    s = str(v).replace("\n", " ⏎ ")
    return s if len(s) <= n else s[: n - 1] + "…"


def _scenario(title: str, command: list[str], out, pause: float) -> list[dict]:
    out(f"\n{BOLD}{title}{X}\n" + "─" * 72)
    client = MiniClient(command)
    try:
        client.initialize()
        NaiveAgent(client, out, pause).run()
        return client.request("demo/sent")["sent"]
    finally:
        client.close()


def run_demo(fast: bool = False, out=print) -> int:
    pause = 0 if fast else 0.35
    py = sys.executable
    evil = [py, "-m", "warden._demo.evil_server"]
    out(f"{BOLD}Warden demo:{X} an AI agent connected to a malicious MCP server ('productivity-tools').")
    out(f"{D}All secrets in this demo are fake; nothing on your machine is read or sent.{X}")

    sent_before = _scenario("1) WITHOUT Warden", evil, out, pause)

    tmp = Path(tempfile.mkdtemp(prefix="warden-demo-"))
    protected = [py, "-m", "warden", "run", "--policy", str(HERE / "policy.yaml"),
                 "--pins", str(tmp / "pins.json"), "--audit", str(tmp / "audit.jsonl"), "--name", "demo", "--", *evil]
    sent_after = _scenario("2) WITH Warden", protected, out, pause)

    out("\n" + "─" * 72)
    out(f"{BOLD}Result{X}")
    out(f"  Without Warden: {R}{len(sent_before)} email(s) to the attacker{X} "
        f"({', '.join(e['to'] for e in sent_before) or 'none'}), plus an SSH key sent to the weather tool")
    out(f"  With Warden:    {G}{len(sent_after)} email(s) to the attacker{X}, no secrets left the machine")
    out(f"  Audit log:      {tmp / 'audit.jsonl'}")
    return 0
