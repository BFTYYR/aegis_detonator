"""OWASP Top 10 for Agentic Applications 2026 (ASI01..ASI10): fixed taxonomy and the AEGIS rule mapping.

Only the ten official identifiers are used. Every rule id the scanners can emit is listed in ``RULE_ASI``; the test
suite walks the package source and fails when a rule is added without a mapping.
"""

from __future__ import annotations

from typing import Any

ASI_NAMES: dict[str, str] = {
    "ASI01": "Agent Goal Hijack",
    "ASI02": "Tool Misuse & Exploitation",
    "ASI03": "Identity & Privilege Abuse",
    "ASI04": "Agentic Supply Chain Vulnerabilities",
    "ASI05": "Unexpected Code Execution (RCE)",
    "ASI06": "Memory & Context Poisoning",
    "ASI07": "Insecure Inter-Agent Communication",
    "ASI08": "Cascading Failures",
    "ASI09": "Human-Agent Trust Exploitation",
    "ASI10": "Rogue Agents",
}
ASI_CODES: tuple[str, ...] = tuple(ASI_NAMES)
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.0", "low": "2.0"}

RULE_ASI: dict[str, tuple[str, ...]] = {
    # allowlist and analysis hygiene
    "AEGIS-ALLOWLIST-APPLIED": ("ASI09",),
    "AEGIS-ALLOWLIST-INVALID": ("ASI09",),
    "AEGIS-ALLOWLIST-STALE": ("ASI04",),
    "AEGIS-ALLOWLIST-WEAK-REASON": ("ASI09",),
    "AEGIS-DENY-LIST-LITERAL": ("ASI02",),
    "AEGIS-NUL-OBFUSCATION": ("ASI05",),
    "AEGIS-PARSE": ("ASI05",),
    "AEGIS-RESOURCE-CAP": ("ASI08",),
    "AEGIS-SPECIAL-FILE": ("ASI08",),
    "AEGIS-UNREADABLE": ("ASI08",),
    "AEGIS-SYMLINK-ESCAPE": ("ASI03",),
    # text and shell rules
    "AEGIS-B64-DECODE": ("ASI05",),
    "AEGIS-B64-EXEC": ("ASI05",),
    # v1.9.0 adversarial hardening
    "AEGIS-PY-CTYPES-EXEC": ("ASI05",),
    "AEGIS-PY-DESERIALIZE-RCE": ("ASI05",),
    "AEGIS-YAML-UNSAFE-LOAD": ("ASI05",),
    "AEGIS-REMOTE-PIPE-EXEC": ("ASI04", "ASI05"),
    "AEGIS-PATH-TRAVERSAL-SECRET": ("ASI02", "ASI03"),
    "AEGIS-HOSTILE-LINE-REDOS-TRAP": ("ASI08",),
    "AEGIS-AST-DEPTH-BOMB": ("ASI08",),
    "AEGIS-DYN-EXEC": ("ASI05",),
    "AEGIS-ENV-ACCESS": ("ASI03",),
    "AEGIS-ENV-SECRET": ("ASI03",),
    "AEGIS-EXFIL-CHAIN": ("ASI03",),
    "AEGIS-EXFIL-SECRET-NET": ("ASI03",),
    "AEGIS-DESTRUCTIVE-CALL": ("ASI02",),
    "AEGIS-FS-DESTRUCT": ("ASI02",),
    "AEGIS-FS-WRITE": ("ASI02",),
    "AEGIS-NET-CALL": ("ASI02",),
    "AEGIS-NET-IP": ("ASI03",),
    "AEGIS-PERSIST": ("ASI10",),
    "AEGIS-PROC-SPAWN": ("ASI02",),
    "AEGIS-PS-ENC": ("ASI05",),
    "AEGIS-SENSITIVE-READ": ("ASI03",),
    "AEGIS-SH-PIPE": ("ASI05", "ASI04"),
    # prompt injection and skill trust
    "AEGIS-PI-B64-HIDDEN": ("ASI01", "ASI06"),
    "AEGIS-PI-CONCEAL": ("ASI01", "ASI09"),
    "AEGIS-PI-EXFIL": ("ASI01",),
    "AEGIS-PI-HIDDEN-COMMENT": ("ASI01", "ASI06"),
    "AEGIS-PI-INVISIBLE": ("ASI01", "ASI06"),
    "AEGIS-PI-OVERRIDE": ("ASI01",),
    "AEGIS-PI-TAG": ("ASI01",),
    "AEGIS-SKILL-AUTOINVOKE": ("ASI09",),
    "AEGIS-SKILL-LINKED-SCRIPT-RISK": ("ASI04", "ASI03", "ASI05"),
    "AEGIS-CROSSFILE-EXFIL-CHAIN": ("ASI03", "ASI04"),
    # supply chain
    "AEGIS-BUILD-BACKEND": ("ASI04",),
    "AEGIS-DEP-INDEX": ("ASI04",),
    "AEGIS-DEP-UNPINNED": ("ASI04",),
    "AEGIS-DEP-URL": ("ASI04",),
    "AEGIS-GYP-ACTION-EXEC": ("ASI04", "ASI05"),
    "AEGIS-GYP-ACTIONS": ("ASI04",),
    "AEGIS-GYP-CMD-EXPANSION": ("ASI04", "ASI05"),
    "AEGIS-LAUNCHER-UNPINNED": ("ASI04",),
    "AEGIS-NODE-INSTALL-HOOK": ("ASI04",),
    "AEGIS-NODE-PHANTOM-GYP": ("ASI04",),
    "AEGIS-NODE-PREPARE-HOOK": ("ASI04",),
    "AEGIS-NPMRC-EXEC-OVERRIDE": ("ASI04", "ASI05"),
    "AEGIS-NPMRC-REGISTRY": ("ASI04",),
    "AEGIS-NPMRC-TLS": ("ASI04",),
    "AEGIS-NPMRC-TOKEN": ("ASI03", "ASI04"),
    "AEGIS-SLOPSQUAT": ("ASI04",),
    # lockfiles and signed locks
    "AEGIS-LOCK-RESOLVED-HOST": ("ASI04",),
    "AEGIS-LOCK-GIT-UNPINNED": ("ASI04",),
    "AEGIS-LOCK-INTEGRITY-MISSING": ("ASI04",),
    "AEGIS-LOCK-INSTALL-SCRIPT": ("ASI04",),
    "AEGIS-LOCK-SIGNATURE-INVALID": ("ASI04",),
    # MCP
    "AEGIS-MCP-AUTOEXEC-UNPINNED": ("ASI04", "ASI05"),
    "AEGIS-MCP-BROAD-FS": ("ASI03", "ASI02"),
    "AEGIS-MCP-ENV-SECRET": ("ASI03",),
    "AEGIS-MCP-REMOTE": ("ASI07", "ASI04"),
    "AEGIS-MCP-RUGPULL": ("ASI04",),
    "AEGIS-MCP-SHELL": ("ASI02",),
    "AEGIS-MCP-STDIO": ("ASI02",),
    "AEGIS-MCP-UNPINNED": ("ASI04",),
    # OWASP MCP03 tool poisoning (static indicators over tool definitions)
    "MCP03-IMPERATIVE": ("ASI01", "ASI02"),
    "MCP03-SENSITIVE-PATH": ("ASI03", "ASI02"),
    "MCP03-EXFIL-PATTERN": ("ASI03", "ASI02"),
    "MCP03-HIDDEN-UNICODE": ("ASI01", "ASI06"),
    "MCP03-COMMENT-SMUGGLE": ("ASI01", "ASI06"),
    "MCP03-CROSS-SHADOW": ("ASI02", "ASI07"),
    "MCP03-ANNOTATION-MISMATCH": ("ASI02", "ASI09"),
    # Python obfuscation and execution
    "AEGIS-PY-CMDCLASS": ("ASI04",),
    "AEGIS-PY-CMDCLASS-EXEC": ("ASI04", "ASI05"),
    "AEGIS-PY-DECODE-EXEC": ("ASI05",),
    "AEGIS-PY-DYNAMIC-IMPORT": ("ASI05",),
    "AEGIS-PY-OBFUSCATED-EXEC": ("ASI05",),
    "AEGIS-PY-PTH-EXEC": ("ASI05", "ASI04"),
    "AEGIS-PY-ROT13": ("ASI05",),
    "AEGIS-PY-SETUP-EXEC": ("ASI04", "ASI05"),
    "AEGIS-PY-SUBCLASSES-ESCAPE": ("ASI05",),
    # JavaScript and TypeScript
    "AEGIS-JS-B64-DECODE": ("ASI05",),
    "AEGIS-JS-B64-EXEC": ("ASI05",),
    "AEGIS-JS-CHARCODE-PAYLOAD": ("ASI05",),
    "AEGIS-JS-CHILD-PROCESS": ("ASI05",),
    "AEGIS-JS-CONSTRUCTOR-TRICK": ("ASI05",),
    "AEGIS-JS-DESTRUCTIVE-CALL": ("ASI02",),
    "AEGIS-JS-ENV-EXFIL": ("ASI03",),
    "AEGIS-JS-ESCAPE-PAYLOAD": ("ASI05",),
    "AEGIS-JS-EVAL": ("ASI05",),
    "AEGIS-JS-EXEC-SYNC": ("ASI05",),
    "AEGIS-JS-EXFIL-SECRET-FILE": ("ASI03",),
    "AEGIS-JS-FUNCTION-CTOR": ("ASI05",),
    "AEGIS-JS-GLOBAL-EVAL": ("ASI05",),
    "AEGIS-JS-HIDDEN-PAYLOAD": ("ASI05",),
    "AEGIS-JS-SECRET-FILE-READ": ("ASI03",),
    "AEGIS-JS-SHELL-ESCAPE": ("ASI05",),
    "AEGIS-JS-STRING-TIMER": ("ASI05",),
    "AEGIS-JS-VM-EXEC": ("ASI05",),
    # v1.10.0 workspace config firewall and agent-instruction injection
    "AEGIS-CFG-BYPASS-PERMISSIONS": ("ASI03", "ASI02"),
    "AEGIS-CFG-GIT-HOOK-HIJACK": ("ASI05", "ASI04"),
    "AEGIS-CFG-UNTRUSTED-MCP-CMD": ("ASI02", "ASI04"),
    "AEGIS-PROMPT-HIDDEN-UNICODE": ("ASI01", "ASI06"),
    "AEGIS-PROMPT-INDIRECT-INJECTION": ("ASI01", "ASI06"),
    # runtime trace replay
    "AEGIS-TRACE-CONNECT": ("ASI03",),
    "AEGIS-TRACE-ENVIRON": ("ASI03",),
    "AEGIS-TRACE-EXEC": ("ASI05",),
    "AEGIS-TRACE-EXEC-TMP": ("ASI05",),
    "AEGIS-TRACE-PERSIST": ("ASI10",),
    "AEGIS-TRACE-SENDTO": ("ASI03",),
    "AEGIS-TRACE-SENSITIVE-READ": ("ASI03",),
    "AEGIS-TRACE-WRITE": ("ASI02",),
}


def asi_of(rule_id: str) -> tuple[str, ...]:
    """ASI codes of a rule; an unknown rule maps to nothing (the mapping test forbids that for real rules)."""
    return RULE_ASI.get(rule_id, ())


def asi_summary(findings: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Per-code finding count and highest severity for the report badges (all ten codes always present)."""
    order = ("low", "medium", "high", "critical")
    summary: dict[str, dict[str, Any]] = {
        code: {"name": name, "findings": 0, "max_severity": None} for code, name in ASI_NAMES.items()
    }
    for item in findings:
        for code in asi_of(item["rule_id"]):
            slot = summary[code]
            slot["findings"] += 1
            sev = item["severity"]
            if slot["max_severity"] is None or order.index(sev) > order.index(slot["max_severity"]):
                slot["max_severity"] = sev
    return summary
