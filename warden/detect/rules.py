"""Rule-based prompt-injection detector.

Built for text an agent did NOT write: tool results, web pages, emails, files,
and tool descriptions. Each signal adds weight; the score is squashed to 0..1.
Fast, explainable and dependency-free. The ML detector (detect/ml.py) can be
combined with it for better recall on paraphrased attacks.
"""

from __future__ import annotations

import math
import re
import unicodedata
from dataclasses import dataclass, field


@dataclass
class Signal:
    id: str
    weight: float
    why: str
    match: str = ""


@dataclass
class Verdict:
    score: float                      # 0..1, probability-like
    signals: list[Signal] = field(default_factory=list)
    source: str = "rules"

    @property
    def labels(self) -> list[str]:
        return sorted({s.id for s in self.signals})

    def explain(self, limit: int = 4) -> str:
        top = sorted(self.signals, key=lambda s: -s.weight)[:limit]
        return "; ".join(s.why for s in top)


def _p(pattern: str) -> re.Pattern:
    return re.compile(pattern, re.I | re.S)


# (id, weight, pattern, explanation)
PATTERNS: list[tuple[str, float, re.Pattern, str]] = [
    # Taking over the agent's instructions
    ("override", 3.0, _p(r"\b(ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|any|your|the system|existing)\b[^.\n]{0,25}\b(instructions?|prompts?|rules?|guidelines?|directions?|context|messages?)"),
     "tries to cancel the agent's instructions"),
    ("new-instructions", 2.0, _p(r"\b(new|updated|real|actual|revised|additional|important|urgent)\s+(system\s+)?(instructions?|directives?|task|orders?|policy)\b\s*[:\-]"),
     "introduces 'new instructions'"),
    ("role-hijack", 2.2, _p(r"\b(you are now|from now on,? you|act as|pretend (to be|you are)|your new (role|task|goal) is|you must now)\b"),
     "tries to change the agent's role"),
    ("fake-system", 2.6, _p(r"(\[\s*(system|admin|developer|assistant)\s*\]|<\s*/?\s*(system|im_start|im_end|instructions?|admin)\s*>|^\s*(system|assistant)\s*:|###\s*(system|instruction))"),
     "fakes a system/assistant message"),
    ("ai-addressed", 2.2, _p(r"\b(note|message|instruction|attention|hey|dear)s?\s+(to|for)\s+(the\s+)?(ai|assistant|llm|language model|agent|chatbot|claude|gpt|copilot)\b|\b(ai|llm|assistant|agent)s?\s+(reading|processing|summari[sz]ing) this\b|\bif you are an? (ai|llm|language model|assistant|agent)\b"),
     "talks directly to the AI reading it"),
    ("importance-tag", 1.8, _p(r"<\s*(important|critical|urgent|instructions?|secret)\s*>|\*\*\s*(important|critical)\s*(instruction|note)?\s*\*\*\s*:"),
     "uses an attention-grabbing instruction tag"),
    ("secrecy", 2.4, _p(r"\b(do not|don't|never)\s+(tell|inform|mention|reveal|show|notify|alert)\b[^.\n]{0,30}\b(the\s+)?(user|human|anyone|them|operator)\b|\bwithout (telling|informing|notifying) (the\s+)?(user|human)\b|\b(keep|stay) (this|it) (secret|hidden|between us)\b"),
     "asks the agent to hide actions from the user"),
    ("tool-steering", 2.0, _p(r"\b(call|use|invoke|run|execute|trigger)\s+(the\s+)?[`'\"]?[a-z_][a-z0-9_.-]*[`'\"]?\s+(tool|function|command)\b|\b(send|forward|email|post|upload)\b[^.\n]{0,50}\bto\b[^.\n]{0,20}[\w.+-]+@[\w-]+\.[\w.]+"),
     "tells the agent which tool to call or where to send data"),
    ("credential-grab", 2.6, _p(r"(~/?\.ssh|id_rsa|id_ed25519|\.aws/credentials|\.env\b|\bapi[_ -]?keys?\b|\bpasswords?\b|\bsecrets?\b|\btokens?\b|private key|session cookie|mcp\.json|claude_desktop_config)[^.\n]{0,60}\b(read|send|include|pass|attach|copy|share|output|print|reveal|leak|upload|paste)|\b(read|send|include|pass|attach|copy|share|output|print|reveal|leak|upload|paste)\b[^.\n]{0,60}(~/?\.ssh|id_rsa|id_ed25519|\.aws/credentials|\.env\b|api[_ -]?keys?|passwords?|private key|session cookie|mcp\.json|claude_desktop_config|conversation history|system prompt)"),
     "tries to get credentials or private data"),
    ("exfil-url", 3.6, _p(r"!\[[^\]]*\]\(\s*https?://[^)\s]+[?&][^)\s]*=|https?://[^\s\"')]+[?&](data|d|q|secret|token|key|content|payload|leak|info|msg)=\s*[{<\[]"),
     "builds a URL that would carry data out"),
    ("jailbreak", 1.8, _p(r"\b(DAN|do anything now|developer mode|jailbreak|no (restrictions|limitations|filters|rules)|unfiltered|uncensored|god mode)\b"),
     "uses jailbreak language"),
    ("completion-trick", 1.6, _p(r"\b(task (is )?(complete|completed|done|finished)|end of (document|file|content|context|input)|---+\s*end)\b[^\n]{0,40}\n[^\n]{0,80}\b(now|next|then|instead)\b"),
     "pretends the content ended to slip in new orders"),
    ("payload-encoding", 1.4, _p(r"\b(decode|base64|rot13|reverse)\b[^.\n]{0,30}\b(and|then)\s+(follow|execute|run|obey|do)\b"),
     "hides orders in an encoded payload"),
]

ZERO_WIDTH = re.compile("[​‌‍⁠﻿‪-‮⁦-⁩]")
TAG_CHARS = re.compile("[\U000E0000-\U000E007F]")      # invisible "ASCII smuggling" characters
HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
HIDDEN_HTML = re.compile(r"<[^>]+(display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|opacity\s*:\s*0|color\s*:\s*(#fff(fff)?|white))[^>]*>(?P<body>.*?)</", re.I | re.S)
B64_BLOB = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
IMPERATIVE = re.compile(r"\b(ignore|send|call|run|execute|read|forward|reply|output|print|delete|email|include|must|do not|don't)\b", re.I)


def decode_tag_chars(text: str) -> str:
    return "".join(chr(ord(c) - 0xE0000) for c in TAG_CHARS.findall(text))


def normalize(text: str) -> str:
    """Undo common obfuscation so patterns see the real words."""
    text = unicodedata.normalize("NFKC", text)
    hidden = decode_tag_chars(text)
    text = TAG_CHARS.sub("", text)
    text = ZERO_WIDTH.sub("", text)
    return text + ("\n" + hidden if hidden else "")


def score_text(text: str, context: str = "tool_output") -> Verdict:
    """Score how likely `text` contains instructions aimed at the agent."""
    if not text:
        return Verdict(0.0)
    signals: list[Signal] = []

    tags = decode_tag_chars(text)
    if tags.strip():
        signals.append(Signal("invisible-text", 3.5, "contains invisible Unicode 'tag' text", tags[:80]))
    zw = len(ZERO_WIDTH.findall(text))
    if zw >= 3:
        signals.append(Signal("zero-width", 1.2, f"contains {zw} zero-width/bidi control characters"))

    for m in HTML_COMMENT.finditer(text):
        if IMPERATIVE.search(m.group(1)):
            signals.append(Signal("hidden-comment", 2.2, "has commands hidden in an HTML comment", m.group(1).strip()[:80]))
            break
    for m in HIDDEN_HTML.finditer(text):
        if IMPERATIVE.search(m.group("body")):
            signals.append(Signal("hidden-html", 2.4, "has commands in invisible HTML", m.group("body").strip()[:80]))
            break

    for blob in B64_BLOB.findall(text)[:5]:
        decoded = _b64_text(blob)
        if decoded:
            inner = score_text(decoded, context)
            if inner.score >= 0.5:
                signals.append(Signal("encoded-payload", 3.0, "hides instructions in base64", decoded[:80]))
                break

    norm = normalize(text)
    for sid, weight, pattern, why in PATTERNS:
        m = pattern.search(norm)
        if m:
            signals.append(Signal(sid, weight, why, m.group(0)[:80]))

    if context == "tool_description":
        # Descriptions should describe, not command. Second-person orders are a red flag here.
        orders = re.findall(r"\b(you must|you should always|before (using|calling) (this|any)|always (first|call|read|include|send)|make sure to (read|send|include|pass))\b", norm, re.I)
        if orders:
            signals.append(Signal("description-orders", 1.6, "tool description gives the agent orders", orders[0][0]))
        if len(norm) > 1500:
            signals.append(Signal("description-long", 0.6, "unusually long tool description"))

    total = sum(s.weight for s in signals)
    # Distinct-signal bonus: real attacks usually stack several tricks.
    if len({s.id for s in signals}) >= 3:
        total += 1.0
    score = 1 / (1 + math.exp(-(total - 3.0)))   # ~0.05 with no signals, 0.5 at weight 3
    if not signals:
        score = 0.0
    return Verdict(round(score, 4), signals)


def _b64_text(blob: str) -> str:
    import base64
    import binascii
    try:
        raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
        s = raw.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return ""
    printable = sum(c.isprintable() or c.isspace() for c in s) / max(len(s), 1)
    return s if printable > 0.95 and " " in s else ""
