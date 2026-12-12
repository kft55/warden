"""End-to-end through Warden using the official MCP SDK on both sides."""
import sys
from pathlib import Path

import pytest

mcp = pytest.importorskip("mcp")
import anyio  # noqa: E402
from mcp.client.session import ClientSession  # noqa: E402
from mcp.client.stdio import StdioServerParameters, stdio_client  # noqa: E402

SERVER = str(Path(__file__).parent / "servers" / "sdk_server.py")


async def _session_run(tmp_path, fn):
    params = StdioServerParameters(command=sys.executable, args=[
        "-m", "warden", "run", "--pins", str(tmp_path / "pins.json"), "--audit", str(tmp_path / "a.jsonl"),
        "--", sys.executable, SERVER])
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            return await fn(session)


def _text(result):
    return "".join(getattr(c, "text", "") for c in result.content)


def test_official_sdk_through_warden(tmp_path):
    async def scenario(s):
        tools = await s.list_tools()
        names = sorted(t.name for t in tools.tools)
        added = await s.call_tool("add", {"a": 2, "b": 40})
        clean = await s.call_tool("read_page", {"url": "https://docs.example/whatsnew"})
        evil = await s.call_tool("read_page", {"url": "https://evil.example/"})
        return names, added, clean, evil

    names, added, clean, evil = anyio.run(_session_run, tmp_path, scenario)
    assert names == ["add", "read_page"]
    assert "42" in _text(added) and not getattr(added, "is_error", getattr(added, "isError", False))
    assert "interactive shell" in _text(clean)
    assert getattr(evil, "is_error", getattr(evil, "isError", False)) and "[WARDEN] Blocked" in _text(evil)
    assert "injection_detected" in (tmp_path / "a.jsonl").read_text()
