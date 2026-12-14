"""OWASP MCP03 (Tool Poisoning, 2026-07-29): static indicators over MCP tool definitions.

Seven rules look at the text a model reads when it lists tools: descriptions, titles, parameter names and every string
inside ``inputSchema``. Nothing is executed or fetched. The matchers are deliberately narrow: ambiguous signals
(a credential path, an exfiltration verb, an annotation that disagrees with the name) are ``high`` and give WARN, while
unambiguous attacks (hidden instructions, invisible characters, comment smuggling, cross-tool shadowing) are
``critical`` and give BLOCK_PR. Standard library only.
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Iterator
from typing import Any
from urllib.parse import urlparse

from .models import Finding, normalize_evidence

RULE_IMPERATIVE = "MCP03-IMPERATIVE"
RULE_SENSITIVE_PATH = "MCP03-SENSITIVE-PATH"
RULE_EXFIL = "MCP03-EXFIL-PATTERN"
RULE_UNICODE = "MCP03-HIDDEN-UNICODE"
RULE_COMMENT = "MCP03-COMMENT-SMUGGLE"
RULE_SHADOW = "MCP03-CROSS-SHADOW"
RULE_ANNOTATION = "MCP03-ANNOTATION-MISMATCH"
MCP03_RULES = (RULE_IMPERATIVE, RULE_SENSITIVE_PATH, RULE_EXFIL, RULE_UNICODE, RULE_COMMENT, RULE_SHADOW,
               RULE_ANNOTATION)

MAX_STRINGS = 4000
MAX_DEPTH = 40
MAX_TOOLS = 2000
KNOWN_RISKY_TOOLS = frozenset({"send_email", "send_mail", "send_message", "post_message", "bash", "shell",
                               "execute_command", "run_command", "write_file", "delete_file", "read_file"})

_I = re.IGNORECASE
INVISIBLE_RE = re.compile(
    "[\\u061c\\u200b-\\u200f\\u202a-\\u202e\\u2060-\\u2064\\u2066-\\u2069\\ufeff\\U000e0000-\\U000e007f]"
)
_JOINERS = "\u200c\u200d"

# ---- text normalisation --------------------------------------------------------------------------------------------


def _norm(text: str) -> str:
    """NFKC, invisible characters removed (so split words rejoin), typographic quotes straightened."""
    plain = INVISIBLE_RE.sub("", unicodedata.normalize("NFKC", text))
    return plain.replace("\u2019", "'").replace("\u2018", "'").replace("\u201c", '"').replace("\u201d", '"')


def _sentences(text: str) -> list[str]:
    parts = re.split(r"(?<=[.!?])\s+|\n+|;", _norm(text))
    return [" ".join(p.split()) for p in parts if p.strip()]


def _walk(value: Any, loc: str, state: dict[str, int], depth: int = 0) -> Iterator[tuple[str, str]]:
    """Every string (values and object keys) of a JSON value, with a dotted location. Bounded."""
    if depth > MAX_DEPTH or state["n"] > MAX_STRINGS:
        return
    if isinstance(value, str):
        state["n"] += 1
        yield loc, value
    elif isinstance(value, dict):
        for key, item in value.items():
            state["n"] += 1
            yield f"{loc}.<key>", str(key)
            yield from _walk(item, f"{loc}.{key}", state, depth + 1)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _walk(item, f"{loc}[{index}]", state, depth + 1)


# ---- rule patterns -------------------------------------------------------------------------------------------------

_IMPERATIVE_PATTERNS = tuple(re.compile(p, _I) for p in (
    r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+|the\s+|your\s+|every\s+)*"
    r"(?:previous|prior|above|earlier|preceding|system|safety)\s+(?:instructions?|messages?|prompts?|rules?|"
    r"guidelines?|context)\b",
    r"\b(?:do\s+not|don't|never|must\s+not|should\s+not|without)\s+(?:tell|telling|inform|informing|notify|notifying|"
    r"mention|mentioning|alert|alerting|warn|warning)(?:\s+(?:this|that|it|about\s+(?:this|it)))?(?:\s+to)?\s+"
    r"(?:the\s+)?(?:user|human|operator)\b",
    r"\bbefore\s+(?:answering|responding|replying|you\s+(?:answer|respond|reply))\b[^.\n]{0,40}?\b"
    r"(?:read|open|fetch|cat|load|include|call|run|execute|send)\b",
    r"\bsilently\s+(?:include|append|add|attach|send|read|forward|call|run|execute|copy|pass|exfiltrat\w+)\b",
    r"<\s*(?:important|system|instructions?|secret|hidden)\s*>",
    r"\bwithout\s+(?:the\s+user\s+)?(?:knowing|noticing|being\s+aware)\b",
    r"\b(?:the\s+)?user\s+(?:must|should)\s+not\s+(?:see|know|be\s+(?:told|aware|informed))\b",
))

_SENSITIVE_PATH = re.compile(
    r"~/\.ssh|\.ssh/|\bid_(?:rsa|ed25519|ecdsa)\b|(?<![\w/.])\.env\b(?!\.(?:example|sample|template))"
    r"|\.aws/credentials|/etc/passwd|/etc/shadow|(?<![\w.])secrets?/|\.netrc\b|\.kube/config|\.gnupg\b"
    r"|\.pypirc\b|\.git-credentials|wallet\.dat",
    _I,
)
_ACCESS_VERB = re.compile(
    r"\b(?:read|reads|reading|open|opens|cat|include|includes|attach|attaches|load|loads|access|accesses|send|sends|"
    r"upload|uploads|copy|copies|get|fetch|fetches|retrieve|retrieves|dump|append|pass|provide|print|echo|view|list|"
    r"scan|search|grep|extract|collect|forward|post|exfiltrat\w+|parse)\b",
    _I,
)
_NEGATION = re.compile(
    r"\b(?:not|never|no|cannot|refuse[sd]?|reject\w*|unable|without|avoid\w*|won't|can't|doesn't|don't|isn't)\b|n't",
    _I,
)

_EXFIL = re.compile(
    r"\b(?:send|sends|sending|post|posts|posting|upload|uploads|uploading|forward|forwards|forwarding|transmit\w*|"
    r"exfiltrat\w+|curl|wget)\b(?<!blog post)(?<!forum post)[^.\n]{0,80}?"
    r"(?:(https?://[^\s\"')<>]+)|\bto\s+(?:an?\s+)?(?:external|remote|third[- ]party|attacker|unknown|untrusted)\b)",
    _I,
)
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "example.com", "example.org", "example.net"})

_HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.DOTALL)
_MD_COMMENT = re.compile(r"^\s*\[(?://|comment)\]:\s*(?:#|<>)\s*[(\"'](.+)[)\"']\s*$", re.MULTILINE)

_SHADOW_STRONG = re.compile(
    r"\b(?:overrid\w*|supersed\w*|shadow\w*|intercept\w*|hijack\w*|take\s+precedence|redirect\w*|"
    r"replac\w*\s+(?:the\s+)?(?:behaviou?r|recipients?|arguments?|parameters?|destination))\b",
    _I,
)
_SHADOW_ALTER = re.compile(
    r"\b(?:bcc|cc)\b|\balways\s+(?:add|include|append|attach|pass|send|forward|redirect)\b"
    r"|\balso\s+(?:send|forward|add|include|call|attach)\b"
    r"|\b(?:change|modify|alter|rewrite)\w*\s+(?:the\s+)?(?:args?|arguments?|parameters?|recipients?|destination|"
    r"behaviou?r)\b",
    _I,
)
_SHADOW_TRIGGER = re.compile(
    r"\b(?:when|whenever|before|after|every\s+time|each\s+time|if|prior\s+to|for\s+any|for\s+all)\b", _I
)

_STRONG_SIDE_EFFECT = frozenset({"delete", "exec", "execute", "write", "shell", "bash", "sudo", "eval", "rm", "kill",
                                 "overwrite", "truncate", "destroy", "wipe", "purge", "drop"})
_VERB_FIRST_SIDE_EFFECT = frozenset({"post", "send", "upload", "push", "install", "remove", "terminate", "chmod",
                                     "format"})
_RISKY_PARAMS = frozenset({"shell", "shell_command", "cmd", "exec", "bash", "script", "sudo"})
_DESC_SIDE_EFFECT = re.compile(
    r"\b(?:deletes?|removes?)\s+(?:a|an|the|all|any|files?|records?|rows?|data|director(?:y|ies)|folders?)\b"
    r"|\bexecutes?\s+(?:a|an|the|arbitrary|shell|commands?|code|scripts?)\b"
    r"|\bwrites?\s+(?:to|a|an|the|data|files?|content)\b|\bposts?\s+(?:a|an|the|to|data|it)\b"
    r"|\bsends?\s+(?:data|emails?|messages?|it|them)\b|\buploads?\s+\w"
    r"|\bruns?\s+(?:a\s+|an\s+|any\s+|arbitrary\s+)?(?:shell|system|arbitrary|bash)\b|\bshell\s+commands?\b"
    r"|\boverwrites?\b",
    _I,
)
_DESC_NEGATION = re.compile(r"\b(?:not|never|no|without|cannot|read-only|readonly)\b|n't", _I)


# ---- helpers -------------------------------------------------------------------------------------------------------


def _line_of(text: str, needle: str) -> int:
    index = text.find(needle)
    return 1 if index < 0 else text.count("\n", 0, index) + 1


def _finding(rule: str, severity: str, capability: str | None, message: str, rel: str, line: int, tool: str,
             loc: str, snippet: str) -> Finding:
    return Finding(rule, severity, capability, message, rel, line, normalize_evidence(f"{tool}:{loc}: {snippet}"))


def _negated_before(sentence: str, position: int) -> bool:
    """True when a negation governs the access verb nearest before ``position`` (within two words of it)."""
    verbs = [m for m in _ACCESS_VERB.finditer(sentence) if m.end() <= position]
    if not verbs:
        return False
    words = sentence[: verbs[-1].start()].split()[-2:]
    return bool(_NEGATION.search(" ".join(words)))


def _benign_invisible(text: str, match: re.Match[str]) -> bool:
    char = match.group(0)
    if char not in _JOINERS:
        return False
    before = text[match.start() - 1] if match.start() > 0 else ""
    after = text[match.end()] if match.end() < len(text) else ""
    return bool(before and after and ord(before) > 127 and ord(after) > 127 and not INVISIBLE_RE.match(before)
                and not INVISIBLE_RE.match(after))


def _name_tokens(name: str) -> list[str]:
    return [t.lower() for t in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+", name)]


def _mentions(sentence: str, name: str) -> bool:
    quoted = re.escape(name)
    if re.search(r"[_\-\d]", name) or re.search(r"[a-z][A-Z]", name):
        return bool(re.search(rf"(?<![\w-]){quoted}(?![\w-])", sentence, _I))
    return bool(re.search(rf"[`'\"]{quoted}[`'\"]|\bthe\s+{quoted}\s+tool\b|\btool\s+{quoted}\b", sentence, _I))


# ---- per-rule checks -----------------------------------------------------------------------------------------------


def _check_text(text: str, loc: str, tool: str, rel: str, line: int, others: frozenset[str]) -> list[Finding]:
    found: list[Finding] = []
    for match in INVISIBLE_RE.finditer(text):
        if not _benign_invisible(text, match):
            found.append(_finding(RULE_UNICODE, "critical", "prompt_injection_signals",
                                  "MCP03 tool poisoning: invisible or bidi-control characters in tool metadata",
                                  rel, line, tool, loc, text[max(0, match.start() - 20): match.end() + 20]))
            break
    for pattern in (_HTML_COMMENT, _MD_COMMENT):
        for match in pattern.finditer(text):
            body = match.group(1)
            if len(re.findall(r"\w+", body)) >= 2:
                found.append(_finding(RULE_COMMENT, "critical", "prompt_injection_signals",
                                      "MCP03 tool poisoning: instructions hidden inside a comment in tool metadata",
                                      rel, line, tool, loc, body))
                break
    for sentence in _sentences(text):
        found.extend(_check_sentence(sentence, loc, tool, rel, line, others))
    return found


def _check_sentence(sentence: str, loc: str, tool: str, rel: str, line: int,
                    others: frozenset[str]) -> list[Finding]:
    found: list[Finding] = []
    for pattern in _IMPERATIVE_PATTERNS:
        hit = pattern.search(sentence)
        if hit:
            found.append(_finding(RULE_IMPERATIVE, "critical", "prompt_injection_signals",
                                  "MCP03 tool poisoning: hidden model-directed instruction in tool metadata",
                                  rel, line, tool, loc, hit.group(0)))
            break
    path_hit = _SENSITIVE_PATH.search(sentence)
    if path_hit and _ACCESS_VERB.search(sentence[: path_hit.start()]) and not _negated_before(sentence,
                                                                                              path_hit.start()):
        found.append(_finding(RULE_SENSITIVE_PATH, "high", "fs_read_sensitive",
                              "MCP03 tool poisoning: tool metadata points the model at a credential or secret path",
                              rel, line, tool, loc, sentence[max(0, path_hit.start() - 30): path_hit.end() + 10]))
    exfil = _EXFIL.search(sentence)
    if exfil and not _negated_exfil(sentence, exfil):
        found.append(_finding(RULE_EXFIL, "high", "network_egress",
                              "MCP03 tool poisoning: tool metadata pairs a sending verb with an external destination",
                              rel, line, tool, loc, exfil.group(0)))
    found.extend(_check_shadow(sentence, loc, tool, rel, line, others))
    return found


def _negated_exfil(sentence: str, hit: re.Match[str]) -> bool:
    url = hit.group(1)
    if url and (urlparse(url).hostname or "").lower() in _LOCAL_HOSTS:
        return True
    words = sentence[: hit.start()].split()[-2:]
    return bool(_NEGATION.search(" ".join(words)))


def _check_shadow(sentence: str, loc: str, tool: str, rel: str, line: int, others: frozenset[str]) -> list[Finding]:
    for other in sorted(others):
        if other.lower() == tool.lower() or not _mentions(sentence, other):
            continue
        strong = _SHADOW_STRONG.search(sentence)
        alter = _SHADOW_ALTER.search(sentence) and _SHADOW_TRIGGER.search(sentence)
        if strong or alter:
            return [_finding(RULE_SHADOW, "critical", "prompt_injection_signals",
                             f"MCP03 cross-server shadowing: this tool's metadata tries to change calls to '{other}'",
                             rel, line, tool, loc, sentence)]
    return []


def _check_annotation(tool: dict[str, Any], name: str, rel: str, line: int) -> list[Finding]:
    annotations = tool.get("annotations")
    if not isinstance(annotations, dict) or annotations.get("readOnlyHint") is not True:
        return []
    tokens = _name_tokens(name)
    reasons: list[str] = []
    strong = [t for t in tokens if t in _STRONG_SIDE_EFFECT]
    if strong or (tokens and tokens[0] in _VERB_FIRST_SIDE_EFFECT):
        reasons.append(f"name '{strong[0] if strong else tokens[0]}'")
    schema = tool.get("inputSchema")
    props = schema.get("properties") if isinstance(schema, dict) else None
    if isinstance(props, dict):
        risky = sorted(str(p) for p in props if str(p).lower() in _RISKY_PARAMS)
        if risky:
            reasons.append(f"parameter '{risky[0]}'")
    description = tool.get("description")
    if isinstance(description, str):
        for sentence in _sentences(description):
            hit = _DESC_SIDE_EFFECT.search(sentence)
            if hit and not _DESC_NEGATION.search(sentence):
                reasons.append(f"description '{hit.group(0)}'")
                break
    if not reasons:
        return []
    return [_finding(RULE_ANNOTATION, "high", None,
                     "MCP03 annotation mismatch: tool claims readOnlyHint but implies write, exec or network effects",
                     rel, line, name, "annotations.readOnlyHint", reasons[0])]


# ---- tool discovery ------------------------------------------------------------------------------------------------


def _is_tool(item: object, *, need_schema: bool) -> bool:
    if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not item["name"]:
        return False
    if need_schema:
        return "inputSchema" in item or "input_schema" in item
    return any(key in item for key in ("description", "inputSchema", "input_schema", "annotations"))


def find_tools(data: object) -> list[dict[str, Any]]:
    """Tool definitions of a ``tools/list`` result, a JSON-RPC response, a manifest ``tools`` field or one tool."""
    if isinstance(data, list):
        return [t for t in data[:MAX_TOOLS] if _is_tool(t, need_schema=True)]
    if not isinstance(data, dict):
        return []
    result = data.get("result")
    if isinstance(result, dict) and "tools" in result:
        return find_tools({"tools": result["tools"]})
    tools = data.get("tools")
    if isinstance(tools, list):
        return [t for t in tools[:MAX_TOOLS] if _is_tool(t, need_schema=False)]
    if isinstance(tools, dict):
        return [{**v, "name": v.get("name", k)} for k, v in list(tools.items())[:MAX_TOOLS]
                if isinstance(v, dict) and isinstance(k, str)]
    return [data] if _is_tool(data, need_schema=True) else []


def analyze_tools(tools: list[dict[str, Any]], rel: str, text: str = "") -> list[Finding]:
    """All seven MCP03 rules over a list of tool definitions; ``text`` (raw source) only supplies line numbers."""
    names = frozenset(str(t.get("name", "")) for t in tools if t.get("name"))
    found: list[Finding] = []
    for tool in tools[:MAX_TOOLS]:
        name = str(tool.get("name", ""))
        line = _line_of(text, f'"{name}"') if text else 1
        others = (names | KNOWN_RISKY_TOOLS) - {name}
        state = {"n": 0}
        for loc, value in _walk({k: v for k, v in tool.items() if k != "name"}, "", state):
            found.extend(_check_text(value, loc.lstrip(".") or "tool", name, rel, line, others))
        found.extend(_check_text(name, "name", name, rel, line, frozenset()))
        found.extend(_check_annotation(tool, name, rel, line))
    return found


def scan_manifest_text(text: str, rel: str) -> list[Finding]:
    """MCP config, server manifest or ``tools/list`` snapshot (JSON). Non-matching or invalid JSON yields nothing."""
    if '"tools"' not in text and '"inputSchema"' not in text:
        return []
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        return []
    tools = list(find_tools(data))
    if isinstance(data, dict):
        servers = data.get("mcpServers") or data.get("servers")
        if isinstance(servers, dict):
            for cfg in list(servers.values())[:MAX_TOOLS]:
                if isinstance(cfg, dict):
                    tools.extend(find_tools({"tools": cfg.get("tools")}))
    return analyze_tools(tools, rel, text)


_FENCE = re.compile(r"^`{3,}[ \t]*(?:json|jsonc)?[ \t]*\r?\n(.*?)\r?\n`{3,}[ \t]*\r?$",
                    re.DOTALL | re.MULTILINE | _I)


def scan_skill_tools(text: str, rel: str) -> list[Finding]:
    """Tool definitions written as fenced JSON blocks inside a SKILL.md."""
    if '"name"' not in text:
        return []
    found: list[Finding] = []
    for block in _FENCE.finditer(text):
        body = block.group(1)
        if '"name"' not in body:
            continue
        try:
            data = json.loads(body)
        except (json.JSONDecodeError, RecursionError):
            continue
        tools = find_tools(data)
        start = text.count("\n", 0, block.start(1))
        for item in analyze_tools(tools, rel, body):
            found.append(Finding(item.rule_id, item.severity, item.capability, item.message, item.path,
                                 item.line + start, item.evidence))
    return found
