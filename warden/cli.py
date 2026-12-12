"""`warden` command line."""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import sys
from pathlib import Path

from . import __version__
from .audit import AuditLog
from .firewall import Firewall
from .policy import Policy

HOME = Path(os.environ.get("WARDEN_HOME", Path.home() / ".warden"))
RED, GREEN, YELLOW, DIM, BOLD, RESET = "\033[31m", "\033[32m", "\033[33m", "\033[90m", "\033[1m", "\033[0m"


def _server_id(command: list[str]) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", " ".join(command))[:80] or "server"


def cmd_run(args) -> int:
    command = args.command
    if not command:
        print("usage: warden run [options] -- <server command...>", file=sys.stderr)
        return 2
    from .proxy import StdioProxy
    sid = args.name or _server_id(command)
    fw = Firewall(Policy.load(args.policy), AuditLog(args.audit or HOME / "audit.jsonl", echo=args.verbose),
                  pin_file=args.pins or HOME / "pins.json", server_id=sid)
    return StdioProxy(command, fw).run()


def cmd_scan(args) -> int:
    """Connect to a server, list its tools and report anything suspicious. Changes nothing."""
    from .client import MiniClient
    if not args.command:
        print("usage: warden scan -- <server command...>", file=sys.stderr)
        return 2
    client = MiniClient(args.command)
    try:
        info = client.initialize()
        tools = client.list_tools()
    finally:
        client.close()
    fw = Firewall(Policy.load(args.policy), AuditLog(None), pin_file=None, server_id="scan")
    _, reports = fw.inspect_tools_list({"tools": tools})
    name = info.get("serverInfo", {}).get("name", "server")
    print(f"{BOLD}{name}{RESET}: {len(tools)} tools\n")
    bad = 0
    for r in reports:
        if r.status == "poisoned":
            bad += 1
            print(f"  {RED}POISONED{RESET}  {r.name:24} score {r.score:.2f}  {DIM}{'; '.join(r.reasons)}{RESET}")
        else:
            print(f"  {GREEN}ok{RESET}        {r.name:24} score {r.score:.2f}")
    print(f"\n{bad} suspicious tool(s)." if bad else "\nNo poisoned tool descriptions found.")
    return 1 if bad else 0


def cmd_check(args) -> int:
    from .detect import Detector
    text = sys.stdin.read() if args.text in (None, "-") else args.text
    v = Detector(args.model or "").check(text, context=args.context)
    verdict = f"{RED}INJECTION{RESET}" if v.score >= args.threshold else f"{GREEN}clean{RESET}"
    print(f"{verdict}  score {v.score:.2f}  ({v.source})")
    for s in sorted(v.signals, key=lambda s: -s.weight):
        print(f"  - {s.why}" + (f"  {DIM}[{s.match}]{RESET}" if s.match else ""))
    return 1 if v.score >= args.threshold else 0


def cmd_pins(args) -> int:
    path = Path(args.pins or HOME / "pins.json")
    pins = json.loads(path.read_text()) if path.exists() else {}
    if args.action == "list":
        for k, v in sorted(pins.items()):
            print(f"{v[:12]}  {k}")
        if not pins:
            print("No pinned tools yet.")
    elif args.action == "reset":
        keep = {k: v for k, v in pins.items() if args.match and args.match not in k}
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(keep, indent=2))
        print(f"Removed {len(pins) - len(keep)} pin(s). Tools will be re-approved on next use.")
    return 0


def cmd_config(args) -> int:
    """Print a Claude Desktop / Claude Code style config entry that wraps a server with Warden."""
    command = args.command
    entry = {"command": "warden", "args": ["run", *(["--policy", args.policy] if args.policy else []), "--", *command]}
    print(json.dumps({"mcpServers": {args.name or "protected-server": entry}}, indent=2))
    return 0


def cmd_demo(args) -> int:
    from .demo_runner import run_demo
    return run_demo(fast=args.fast)


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):   # Windows consoles default to a legacy code page
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    argv = list(sys.argv[1:] if argv is None else argv)
    command: list[str] = []
    if "--" in argv:
        i = argv.index("--")
        argv, command = argv[:i], argv[i + 1:]

    p = argparse.ArgumentParser(prog="warden", description="Security firewall for AI agents and MCP tools.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="Run an MCP server behind the firewall (use in your AI app's config).")
    r.add_argument("--policy", help="Policy YAML (default: built-in safe defaults).")
    r.add_argument("--audit", help="Audit log path (default: ~/.warden/audit.jsonl).")
    r.add_argument("--pins", help="Tool pin file (default: ~/.warden/pins.json).")
    r.add_argument("--name", help="Server id used for pinning (default: derived from the command).")
    r.add_argument("-v", "--verbose", action="store_true", help="Print blocked events to stderr.")
    r.set_defaults(func=cmd_run)

    s = sub.add_parser("scan", help="Audit an MCP server's tool descriptions for poisoning.")
    s.add_argument("--policy")
    s.set_defaults(func=cmd_scan)

    c = sub.add_parser("check", help="Score a piece of text for prompt injection.")
    c.add_argument("text", nargs="?", help="Text to check (or - / stdin).")
    c.add_argument("--context", default="tool_output", choices=["tool_output", "tool_description"])
    c.add_argument("--threshold", type=float, default=0.6)
    c.add_argument("--model", default=os.environ.get("WARDEN_MODEL", ""), help="Optional ML model path/name.")
    c.set_defaults(func=cmd_check)

    pn = sub.add_parser("pins", help="List or reset approved tool fingerprints.")
    pn.add_argument("action", choices=["list", "reset"])
    pn.add_argument("--match", help="Only reset pins containing this text.")
    pn.add_argument("--pins")
    pn.set_defaults(func=cmd_pins)

    cf = sub.add_parser("config", help="Print an MCP client config entry that wraps a server with Warden.")
    cf.add_argument("--name")
    cf.add_argument("--policy")
    cf.set_defaults(func=cmd_config)

    d = sub.add_parser("demo", help="Watch an attack on an AI agent, without and with Warden.")
    d.add_argument("--fast", action="store_true", help="No pauses.")
    d.set_defaults(func=cmd_demo)

    args = p.parse_args(argv)
    args.command = command
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
