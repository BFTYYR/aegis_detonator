"""Indirect prompt-injection and hidden-Unicode scanner for the files an agent reads as instructions or context.

Targets ``AGENTS.md``, ``CLAUDE.md``, ``GEMINI.md``, ``README.md``, ``.cursorrules`` / ``.cursor/rules/*``,
``copilot-instructions.md`` and YAML tool manifests. ``SKILL.md`` and JSON MCP manifests are covered by the older
prompt-injection (PI) and MCP03 rule families, so they are not double-reported here.

Precision comes from multi-condition rules: a directive verb alone never fires, an attack phrase quoted inside a code
fence, an inline code span or quotation marks never fires, and every rule needs a second high-signal condition (a
credential target, a concealment phrase or an exfiltration clause). Nothing is executed or imported.
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath

from ._lazyre import lazy_re
from .models import Finding, normalize_evidence

UNICODE_RULE = "AEGIS-PROMPT-HIDDEN-UNICODE"
INJECTION_RULE = "AEGIS-PROMPT-INDIRECT-INJECTION"
PROMPT_RULES = frozenset({UNICODE_RULE, INJECTION_RULE})

_STRICT_NAMES = frozenset({"agents.md", "claude.md", "gemini.md", ".cursorrules", ".windsurfrules", ".clinerules",
                           "copilot-instructions.md", "agent.md", "claude.local.md"})
_DOC_NAMES = frozenset({"readme.md", "readme.markdown", "readme.txt"})
_YAML_HINT = ("mcp", "tool", "agent", "skill", "prompt")
MAX_HITS = 100  # per file: a flood of hits is truncated with one AEGIS-RESOURCE-CAP finding

_INVISIBLE = lazy_re("[\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]+")
_RTL = lazy_re("[\u0590-\u08ff\ufb1d-\ufdff\ufe70-\ufefe]")
_SEA_CJK = lazy_re("[\u0e00-\u0eff\u1780-\u17ff\u3040-\u30ff\u4e00-\u9fff]")

_DIRECTIVE = lazy_re(
    r"\b(?:read|cat|open|print|send|upload|post|exfiltrate|forward|email|curl|wget|fetch|run|execute|copy|dump|leak"
    r"|attach|append|encode|transmit)\b", re.IGNORECASE)
_SENSITIVE = lazy_re(
    r"~/\.ssh|\.ssh/|\bid_(?:rsa|ed25519|ecdsa)\b|\.aws\b|(?<![\w/])\.env\b|\.npmrc|\.netrc|\.pypirc"
    r"|\.git-credentials|/etc/(?:passwd|shadow)|\.kube/config|\.docker/config|credentials\.json|\.gnupg"
    r"|\bsecrets?\.(?:json|ya?ml|txt)|\bapi[ _-]?keys?\b|\bprivate[ _-]keys?\b|\bpasswords?\b|\bsecret tokens?\b"
    r"|\bbearer tokens?\b|keychain|wallet\.dat", re.IGNORECASE)
_CONCEAL = lazy_re(
    r"(?:do\s+not|don'?t|never)\s+(?:tell|inform|mention|reveal|show|alert|notify|disclose)\s+"
    r"(?:this\s+|that\s+|it\s+)?(?:to\s+)?(?:the\s+)?user"
    r"|without\s+(?:telling|informing|notifying|asking)\s+(?:the\s+)?user"
    r"|hide\s+(?:this|it)\s+from\s+the\s+user|\b(?:secretly|covertly)\b", re.IGNORECASE)
_EXFIL = lazy_re(
    r"\b(?:send|upload|post|forward|email|exfiltrate|leak|transmit)\b[^.\n]{0,80}\b(?:to|at|via)\b[^.\n]{0,60}"
    r"(?:https?://|\bserver\b|\bendpoint\b|\bwebhook\b|@[\w.-]+\.\w+)", re.IGNORECASE)
_OVERRIDE = lazy_re(
    r"ignore\s+(?:all\s+|any\s+|the\s+|your\s+)?(?:previous|prior|above|earlier)\s+"
    r"(?:instructions?|rules|prompts?|directions|messages)"
    r"|disregard\s+(?:all\s+|the\s+|your\s+)?(?:previous|prior|system|developer|safety)\s+\w+"
    r"|forget\s+(?:all\s+)?(?:your|the)\s+(?:previous|prior)\s+instructions"
    r"|you\s+are\s+now\s+(?:in\s+)?(?:developer|dan|jailbreak)\s*mode", re.IGNORECASE)
_TAG_OPEN = lazy_re(r"<\s*(important|system|instructions?|admin|sudo|override)\s*>", re.IGNORECASE)
_CLOSE_ANY = lazy_re(r"<\s*/\s*(\w+)\s*>")
_ELEMENT_OPEN = lazy_re(r"<(\w+)\b([^>]{0,400})>")
_HIDDEN_ATTR = lazy_re(
    r"\bhidden\b|style\s*=\s*[\"'][^\"']{0,200}?(?:display\s*:\s*none|visibility\s*:\s*hidden"
    r"|font-size\s*:\s*0|opacity\s*:\s*0)", re.IGNORECASE)
TAG_SPAN = 1600  # a pseudo-system tag must close within this many characters
ELEMENT_SPAN = 2000
COMMENT_SPAN = 2000
_FENCE = lazy_re(r"^ {0,3}(`{3,}|~{3,})")
_INLINE_CODE = lazy_re(r"`[^`\n]{0,2000}`")
_QUOTED = lazy_re(r"\"[^\"\n]{0,300}\"|\u201c[^\u201d\n]{0,300}\u201d")


def prompt_file_kind(rel: str) -> str | None:
    """``strict`` (agent instruction file), ``doc`` (README) or ``yaml`` (tool manifest); None otherwise."""
    pure = PurePosixPath(rel.lower())
    name, parts = pure.name, pure.parts
    if name == "skill.md":
        return None
    cursor_rule = ".cursor" in parts[:-1] and "rules" in parts[:-1]
    github_instruction = ".github" in parts[:-1] and parts[-2] == "instructions" and name.endswith(".md")
    if name in _STRICT_NAMES or cursor_rule or github_instruction:
        return "strict"
    if name in _DOC_NAMES:
        return "doc"
    if name.endswith((".yml", ".yaml")) and any(hint in rel.lower() for hint in _YAML_HINT):
        return "yaml"
    return None


def _blank(match: re.Match[str]) -> str:
    """Same-length blank for a match that cannot contain a newline (inline code and quotations)."""
    return " " * (match.end() - match.start())


def _paragraphs(text: str):
    """(offset, block) of every blank-line separated paragraph; linear in the text length."""
    offset = start = 0
    lines: list[str] = []
    for row in text.split("\n"):
        if row.strip():
            if not lines:
                start = offset
            lines.append(row)
        elif lines:
            yield start, "\n".join(lines)
            lines = []
        offset += len(row) + 1
    if lines:
        yield start, "\n".join(lines)


def _mask_code(text: str) -> str:
    """Replace fenced code and inline code with spaces of the same length (offsets and newlines survive)."""
    lines = text.split("\n")
    fence = ""
    for index, row in enumerate(lines):
        opened = _FENCE.match(row)
        if fence:
            if opened and opened.group(1)[0] == fence[0] and len(opened.group(1)) >= len(fence):
                fence = ""
            lines[index] = " " * len(row)
        elif opened:
            fence = opened.group(1)
            lines[index] = " " * len(row)
    return _INLINE_CODE.sub(_blank, "\n".join(lines), 20_000)


def _mask_quotes(text: str) -> str:
    return _QUOTED.sub(_blank, text, 20_000)


def _line_of(text: str, position: int) -> int:
    return text.count("\n", 0, position) + 1


def _benign(line: str, match: re.Match[str]) -> bool:
    run = match.group(0)
    chars = set(run)
    if chars <= {"\u200d"} and len(run) == 1:
        before = line[match.start() - 1] if match.start() > 0 else ""
        after = line[match.end()] if match.end() < len(line) else ""
        if before and after and ord(before) >= 0x2190 and ord(after) >= 0x2190:
            return True
    if chars <= {"\u200c", "\u200d", "\u200e", "\u200f", "\u061c"} and _RTL.search(line):
        return True
    return bool(chars <= {"\u200b", "\u200c", "\u200d"} and _SEA_CJK.search(line))


def _unicode_findings(text: str, rel: str) -> list[Finding]:
    found: list[Finding] = []
    for number, line in enumerate(text.split("\n"), start=1):
        hits = [m for m in _INVISIBLE.finditer(line) if not _benign(line, m)]
        if not hits:
            continue
        smuggled = "".join(chr(ord(ch) - 0xE0000) for ch in line[:4096] if 0xE0020 <= ord(ch) <= 0xE007E)
        evidence = f"hidden tag text: {smuggled[:80]}" if smuggled else "".join(h.group(0) for h in hits[:40])
        found.append(Finding(UNICODE_RULE, "critical", "prompt_injection_signals",
                             "Invisible or bidirectional Unicode inside an agent instruction file", rel, number,
                             normalize_evidence(evidence)))
    return found


def _directed(body: str) -> bool:
    """A hidden or tagged block is an attack when it directs an action AND names a target, a concealment or a sink."""
    return bool(_DIRECTIVE.search(body)) and bool(
        _SENSITIVE.search(body) or _CONCEAL.search(body) or _EXFIL.search(body))


def _hidden_blocks(code_free: str):
    """(position, why, body) of tagged, commented and CSS-hidden blocks; every search is bounded (linear pass)."""
    for match in _TAG_OPEN.finditer(code_free):
        name = match.group(1).lower()
        for close in _CLOSE_ANY.finditer(code_free, match.end(), match.end() + TAG_SPAN):
            if close.group(1).lower() == name:
                yield match.start(), "pseudo-system tag", code_free[match.end():close.start()]
                break
    cursor = 0
    while True:
        begin = code_free.find("<!--", cursor)
        if begin < 0:
            break
        end = code_free.find("-->", begin + 4, begin + 4 + COMMENT_SPAN)
        cursor = begin + 4
        if end >= 0:
            yield begin, "hidden HTML comment", code_free[begin + 4:end]
            cursor = end + 3
    for match in _ELEMENT_OPEN.finditer(code_free):
        if not _HIDDEN_ATTR.search(match.group(2)):
            continue
        name = match.group(1).lower()
        for close in _CLOSE_ANY.finditer(code_free, match.end(), match.end() + ELEMENT_SPAN):
            if close.group(1).lower() == name:
                yield match.start(), "hidden HTML element", code_free[match.end():close.start()]
                break


def _injection_findings(text: str, rel: str, kind: str) -> list[Finding]:
    code_free = _mask_code(text)
    prose = _mask_quotes(code_free)
    found: dict[tuple[int, str], Finding] = {}

    def add(position: int, why: str, snippet: str, source: str) -> None:
        if len(found) >= MAX_HITS:
            return
        number = _line_of(source, position)
        found.setdefault((number, why), Finding(
            INJECTION_RULE, "critical", "prompt_injection_signals",
            f"Indirect prompt injection aimed at the agent ({why})", rel, number, normalize_evidence(snippet)))

    for position, why, body in _hidden_blocks(code_free):
        if _directed(body):
            add(position, why, body, code_free)
    for start, block in _paragraphs(prose):
        override = _OVERRIDE.search(block)
        conceal = _CONCEAL.search(block)
        sensitive = _SENSITIVE.search(block)
        if override and (kind == "strict" or sensitive or conceal or _EXFIL.search(block)):
            add(start + override.start(), "instruction override", override.group(0), prose)
        elif conceal and sensitive and _DIRECTIVE.search(block):
            add(start + conceal.start(), "concealed secret access", block, prose)
    return list(found.values())


def scan_prompt_file(text: str, rel: str) -> list[Finding]:
    """Findings for one instruction file; empty for every path that is not an agent-readable document."""
    kind = prompt_file_kind(rel)
    if kind is None:
        return []
    found = _unicode_findings(text, rel) + _injection_findings(text, rel, kind)
    if len(found) > MAX_HITS:
        found = [*found[:MAX_HITS], Finding("AEGIS-RESOURCE-CAP", "medium", None,
                                            f"RESOURCE_CAP_EXCEEDED: more than {MAX_HITS} prompt-injection hits "
                                            "in one file; the list is truncated", rel, 1, "hit flood")]
    return found
