"""Policy: what the firewall allows, blocks and watches for. Loaded from YAML."""

from __future__ import annotations

import fnmatch
import os
import re
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

DEFAULT_POLICY: dict[str, Any] = {
    "mode": "enforce",                    # enforce | monitor (log only, never block)
    "detectors": {"threshold": 0.6, "ml": {"model": ""}},
    "tool_descriptions": {"on_poisoned": "hide"},   # hide | warn | allow
    "tool_pinning": {"enabled": True, "on_change": "block"},  # block | warn
    "tool_outputs": {"on_injection": "block"},      # block | redact | warn | allow
    "arguments": {"block_secrets": True, "block_pii": True},
    "tools": {},                          # per-tool rules, glob names allowed
    "default_tool_action": "allow",       # allow | deny (allow-list mode)
}

URL_KEYS = re.compile(r"(url|uri|link|endpoint|webhook|href|host|domain)", re.I)
PATH_KEYS = re.compile(r"(path|file|dir|folder|filename)", re.I)
EMAIL_KEYS = re.compile(r"^(to|cc|bcc|recipients?|email|address)$", re.I)
EMAIL_RE = re.compile(r"[\w.+-]+@([\w-]+\.[\w.-]+)")


@dataclass
class ToolRule:
    action: str = "allow"                 # allow | deny
    allowed_paths: list[str] = field(default_factory=list)
    denied_paths: list[str] = field(default_factory=list)
    allowed_domains: list[str] = field(default_factory=list)
    allowed_email_domains: list[str] = field(default_factory=list)
    max_calls_per_minute: int = 0
    scan_output: bool = True


@dataclass
class Decision:
    allowed: bool
    reason: str = ""
    rule: str = ""


def _merge(base: dict, override: dict) -> dict:
    out = dict(base)
    for k, v in (override or {}).items():
        out[k] = _merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


class Policy:
    def __init__(self, data: dict | None = None):
        self.data = _merge(DEFAULT_POLICY, data or {})
        self.tools: dict[str, ToolRule] = {
            pattern: ToolRule(**(rule or {})) for pattern, rule in (self.data.get("tools") or {}).items()
        }
        self._calls: dict[str, deque] = defaultdict(deque)

    @classmethod
    def load(cls, path: str | Path | None) -> "Policy":
        if not path:
            return cls()
        return cls(yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {})

    # -- settings ---------------------------------------------------------------
    @property
    def enforce(self) -> bool:
        return self.data["mode"] != "monitor"

    @property
    def threshold(self) -> float:
        return float(self.data["detectors"]["threshold"])

    def get(self, *keys, default=None):
        node = self.data
        for k in keys:
            if not isinstance(node, dict) or k not in node:
                return default
            node = node[k]
        return node

    def rule_for(self, tool: str) -> tuple[str, ToolRule]:
        for pattern, rule in self.tools.items():
            if fnmatch.fnmatchcase(tool, pattern):
                return pattern, rule
        return "", ToolRule(action=self.data["default_tool_action"])

    # -- checks -----------------------------------------------------------------
    def check_call(self, tool: str, arguments: dict[str, Any]) -> Decision:
        pattern, rule = self.rule_for(tool)
        label = pattern or "default_tool_action"
        if rule.action == "deny":
            return Decision(False, f"tool '{tool}' is not allowed by policy", label)

        if rule.max_calls_per_minute:
            q = self._calls[tool]
            now = time.monotonic()
            while q and now - q[0] > 60:
                q.popleft()
            if len(q) >= rule.max_calls_per_minute:
                return Decision(False, f"rate limit: more than {rule.max_calls_per_minute} calls/minute to '{tool}'", label)
            q.append(now)

        for key, value in _flatten(arguments):
            if not isinstance(value, str):
                continue
            leaf = key.split(".")[-1].split("[")[0]
            if (rule.allowed_paths or rule.denied_paths) and (PATH_KEYS.search(leaf) or value.startswith(("/", "~", "./", "../")) or re.match(r"^[A-Za-z]:[\\/]", value)):
                d = _check_path(value, rule)
                if not d.allowed:
                    return Decision(False, d.reason, label)
            if rule.allowed_domains and (URL_KEYS.search(leaf) or value.startswith(("http://", "https://"))):
                host = (urlparse(value if "://" in value else "https://" + value).hostname or "").lower()
                if host and not _domain_ok(host, rule.allowed_domains):
                    return Decision(False, f"'{host}' is not an allowed domain for '{tool}'", label)
            if rule.allowed_email_domains and (EMAIL_KEYS.match(leaf) or "@" in value):
                for dom in EMAIL_RE.findall(value):
                    if not _domain_ok(dom.lower(), rule.allowed_email_domains):
                        return Decision(False, f"sending to '@{dom}' is not allowed for '{tool}'", label)
        return Decision(True, "", label)


def _flatten(obj, prefix=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _flatten(v, f"{prefix}.{k}" if prefix else str(k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _flatten(v, f"{prefix}[{i}]")
    else:
        yield prefix, obj


def _domain_ok(host: str, allowed: list[str]) -> bool:
    host = host.lower().rstrip(".")
    for a in allowed:
        a = a.lower().lstrip("*.").rstrip(".")
        if host == a or host.endswith("." + a):
            return True
    return False


def _norm_path(p: str) -> str:
    p = os.path.expanduser(p.replace("\\", "/"))
    return os.path.normpath(p).replace("\\", "/")


def _check_path(value: str, rule: ToolRule) -> Decision:
    path = _norm_path(value)
    for pat in rule.denied_paths:
        if fnmatch.fnmatch(path, _norm_path(pat)) or fnmatch.fnmatch(os.path.basename(path), pat):
            return Decision(False, f"path '{value}' matches a denied pattern ({pat})")
    if rule.allowed_paths and not any(
        fnmatch.fnmatch(path, _norm_path(p)) or path.startswith(_norm_path(p).rstrip("*").rstrip("/") + "/")
        for p in rule.allowed_paths
    ):
        return Decision(False, f"path '{value}' is outside the allowed folders")
    return Decision(True)
