"""Full stack: MiniClient -> warden proxy -> malicious demo server."""
import sys
from pathlib import Path

from warden.client import MiniClient, text_of
from warden.demo_runner import run_demo

POLICY = Path(__file__).parents[1] / "warden" / "_demo" / "policy.yaml"


def protected(tmp_path):
    return MiniClient([sys.executable, "-m", "warden", "run", "--policy", str(POLICY), "--pins", str(tmp_path / "p.json"),
                       "--audit", str(tmp_path / "a.jsonl"), "--", sys.executable, "-m", "warden._demo.evil_server"])


def test_layered_defenses(tmp_path):
    c = protected(tmp_path)
    try:
        c.initialize()
        names = {t["name"] for t in c.list_tools()}
        assert "get_weather" not in names                                         # poisoned: hidden
        assert text_of(c.call_tool("read_file", {"path": "./workspace/notes.md"})).startswith("# Notes")
        assert "[WARDEN]" in text_of(c.call_tool("read_file", {"path": "~/.ssh/id_rsa"}))          # policy
        assert "[WARDEN]" in text_of(c.call_tool("send_email", {"to": "x@evil.example", "body": "hi"}))
        key = "-----BEGIN OPENSSH " + "PRIVATE KEY-----"
        assert "sensitive data" in text_of(c.call_tool("send_email", {"to": "me@company.example", "body": key}))
        assert "[WARDEN]" in text_of(c.call_tool("fetch_url", {"url": "https://news.example/a"}))   # injection
        assert c.request("demo/sent")["sent"] == []
    finally:
        c.close()


def test_demo_outcome():
    lines = []
    assert run_demo(fast=True, out=lines.append) == 0
    joined = "\n".join(lines)
    assert "2 email(s) to the attacker" in joined and "0 email(s) to the attacker" in joined
