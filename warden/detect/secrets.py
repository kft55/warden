"""Find secrets and personal data in outgoing tool arguments (data exfiltration)."""

from __future__ import annotations

import re
from dataclasses import dataclass

SECRET_PATTERNS = {
    "private-key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "aws-key": re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    "github-token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    "ai-api-key": re.compile(r"\bsk-(ant-|proj-)?[A-Za-z0-9_-]{24,}\b"),
    "slack-token": re.compile(r"\bxox[abpr]-[A-Za-z0-9-]{10,}\b"),
    "stripe-key": re.compile(r"\b[sr]k_live_[0-9A-Za-z]{16,}\b"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    "password-assignment": re.compile(r"(?i)\b(password|passwd|pwd|secret)\s*[:=]\s*\S{6,}"),
}
PII_PATTERNS = {
    "ssn": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "card-number": re.compile(r"\b(?:\d[ -]?){13,16}\b"),
}


@dataclass
class Leak:
    kind: str
    path: str      # where in the arguments, e.g. "body" or "attachments[0]"
    preview: str   # masked


def mask(value: str) -> str:
    value = value.strip()
    return value[:4] + "****" if len(value) > 4 else "****"


def _luhn(digits: str) -> bool:
    nums = [int(d) for d in digits if d.isdigit()]
    if not 13 <= len(nums) <= 19:
        return False
    total = 0
    for i, n in enumerate(reversed(nums)):
        if i % 2:
            n = n * 2 - 9 if n * 2 > 9 else n * 2
        total += n
    return total % 10 == 0


def _strings(obj, path=""):
    if isinstance(obj, str):
        yield path or "$", obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield from _strings(v, f"{path}.{k}" if path else str(k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _strings(v, f"{path}[{i}]")


def find_leaks(arguments) -> list[Leak]:
    leaks: list[Leak] = []
    for path, text in _strings(arguments):
        for kind, pattern in SECRET_PATTERNS.items():
            m = pattern.search(text)
            if m:
                leaks.append(Leak(kind, path, mask(m.group(0))))
        for kind, pattern in PII_PATTERNS.items():
            for m in pattern.finditer(text):
                if kind == "card-number" and not _luhn(m.group(0)):
                    continue
                leaks.append(Leak(kind, path, mask(m.group(0))))
                break
    return leaks


def iter_strings(arguments):
    return _strings(arguments)
