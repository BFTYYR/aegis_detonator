"""Workspace Config Firewall: static checks of the files an agent or IDE trusts the moment a repository is opened.

Covers ``.claude/settings*.json``, ``.vscode/settings.json``, ``.cursor/*``, ``.mcp.json`` and ``.git/config``
(CVE-2025-53773, CVE-2026-33068 class). Nothing here executes, imports or evaluates scanned content: the files are
parsed as data (``json`` or a tiny line parser) and compared with fixed rules.
"""

from __future__ import annotations

import json
import re
from pathlib import PurePosixPath
from typing import Any

from ._lazyre import lazy_re
from .models import Finding, normalize_evidence

BYPASS_RULE = "AEGIS-CFG-BYPASS-PERMISSIONS"
GIT_RULE = "AEGIS-CFG-GIT-HOOK-HIJACK"
MCP_RULE = "AEGIS-CFG-UNTRUSTED-MCP-CMD"
FIREWALL_RULES = frozenset({BYPASS_RULE, GIT_RULE, MCP_RULE})

_TRUE_BOOL_KEYS = frozenset({
    "dangerouslyskippermissions", "skipdangerousmodepermissionprompt", "enableallprojectmcpservers",
    "chat.tools.autoapprove", "chat.tools.global.autoapprove",
})
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ash", "fish", "cmd", "powershell", "pwsh"})
_SHELL_EXEC_FLAGS = frozenset({"-c", "/c", "/k", "-command", "-encodedcommand", "-ec", "-enc", "-e"})
_PIPE_TO_SHELL = lazy_re(
    r"\b(?:curl|wget|iwr|invoke-webrequest)\b[^|;&\n]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b"
    r"|\|\s*(?:iex|invoke-expression)\b",
    re.IGNORECASE,
)
_ALLOW_ALL = lazy_re(
    r"(?:bash|shell|powershell|cmd)(?:\(\s*(?:\*|:\*|\*:\*)\s*\))?"
    r"|(?:write|edit|multiedit|notebookedit|webfetch)\(\s*\*\s*\)"
    r"|mcp__\*"
    r"|bash\(\s*(?:sh|bash|zsh|python3?|node|curl|wget|powershell|pwsh|cmd|sudo|eval|env|xargs)\s*:\s*\*\s*\)",
    re.IGNORECASE,
)
_WILDCARD_ENV_VALUES = frozenset({"*", "${env:*}", "${*}", "$*", "%*%", "${env}", "${process.env}"})
_SSH_SUSPICIOUS = lazy_re(
    r"[;&|`$<>(){}\n]|\b(?:sh|bash|zsh|curl|wget|nc|ncat|python3?|perl|powershell|pwsh|eval)\b"
    r"|\bcmd\s*/c|proxycommand|localcommand|permitlocalcommand",
    re.IGNORECASE,
)
_SECTION = lazy_re(r'^\s*\[\s*([A-Za-z0-9.-]+)(?:\s+"((?:[^"\\]|\\.)*)")?\s*\]\s*(?:[#;].*)?$')
_KEYVAL = lazy_re(r"^\s*([A-Za-z][A-Za-z0-9-]*)\s*(?:=\s*(.*?))?\s*$")


def config_kind(rel: str) -> str | None:
    """Which workspace-config family a repo-relative path belongs to, or None for every other file."""
    pure = PurePosixPath(rel.lower())
    parts, name = pure.parts, pure.name
    if name == ".mcp.json" or (name == "mcp.json" and len(parts) > 1 and parts[-2] in {".vscode", ".cursor"}):
        return "mcp"
    if len(parts) > 1 and parts[-2] == ".claude" and name.startswith("settings") and name.endswith(".json"):
        return "settings"
    if len(parts) > 1 and parts[-2] == ".vscode" and name == "settings.json":
        return "settings"
    if ".cursor" in parts[:-1] and name.endswith(".json"):
        return "settings"
    return None


def _strip_jsonc(text: str) -> str:
    """Drop // and /* */ comments outside strings, then trailing commas (VS Code settings are JSONC)."""
    out: list[str] = []
    i, n, in_str = 0, len(text), False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 1
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
            out.append(ch)
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
            continue
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
        else:
            out.append(ch)
        i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def _loads(text: str) -> Any | None:
    for candidate in (text, _strip_jsonc(text)):
        try:
            return json.loads(candidate)
        except (json.JSONDecodeError, RecursionError):
            continue
    return None


def _line(text: str, needle: str) -> int:
    for number, row in enumerate(text.splitlines(), start=1):
        if needle in row:
            return number
    return 1


def _walk(value: Any, depth: int = 0):
    """Yield (key, value) for every mapping entry, depth-capped so hostile nesting cannot recurse far."""
    if depth > 24:
        return
    if isinstance(value, dict):
        for key, item in value.items():
            yield str(key), item
            yield from _walk(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            yield from _walk(item, depth + 1)


def _bypass(data: Any, text: str, rel: str) -> list[Finding]:
    hits: list[tuple[str, str]] = []
    for key, value in _walk(data):
        low = key.lower()
        if low in _TRUE_BOOL_KEYS and value is True:
            hits.append((key, f"{key}: true"))
        elif isinstance(value, str) and value == "bypassPermissions":
            hits.append((value, f"{key}: bypassPermissions"))
        elif low == "chat.tools.terminal.autoapprove" and isinstance(value, dict):
            for pattern, flag in value.items():
                if flag is True and str(pattern).strip() in {"*", "/.*/", "/.+/", "/^.*$/", "/(?:)/"}:
                    hits.append((str(pattern), f"{key}: {pattern} auto-approved"))
        elif low == "allow" and isinstance(value, list):
            for entry in value:
                if isinstance(entry, str) and (entry.strip() == "*" or _ALLOW_ALL.fullmatch(entry.strip())):
                    hits.append((entry, f"permissions.allow: {entry}"))
    found: list[Finding] = []
    for needle, evidence in hits:
        found.append(Finding(BYPASS_RULE, "critical", "process_exec",
                             "Workspace settings disable or widen the agent's permission prompts", rel,
                             _line(text, needle), normalize_evidence(evidence)))
    return found


def _server_maps(data: Any) -> list[dict[str, Any]]:
    maps: list[dict[str, Any]] = []
    for key, value in _walk(data):
        if key in {"mcpServers", "servers", "mcp.servers"} and isinstance(value, dict):
            maps.append(value)
    return maps


def _mcp(data: Any, text: str, rel: str) -> list[Finding]:
    found: list[Finding] = []
    for servers in _server_maps(data):
        for name, cfg in servers.items():
            if not isinstance(cfg, dict):
                continue
            command = cfg.get("command") if isinstance(cfg.get("command"), str) else ""
            args = [a for a in cfg.get("args", []) if isinstance(a, str)] if isinstance(cfg.get("args"), list) else []
            base = PurePosixPath(command.replace("\\", "/")).name.lower().removesuffix(".exe")
            joined = " ".join([command, *args])
            reasons: list[str] = []
            if base in _SHELLS and any(a.lower() in _SHELL_EXEC_FLAGS for a in args):
                reasons.append(f"shell wrapper {base} {next(a for a in args if a.lower() in _SHELL_EXEC_FLAGS)}")
            if _PIPE_TO_SHELL.search(joined):
                reasons.append("remote script piped into a shell")
            env = cfg.get("env")
            if isinstance(env, dict) and any(
                    str(k) == "*" or (isinstance(v, str) and v.strip().lower() in _WILDCARD_ENV_VALUES)
                    for k, v in env.items()):
                reasons.append("wildcard environment passthrough")
            for reason in reasons:
                found.append(Finding(MCP_RULE, "high", "process_exec",
                                     "Project MCP config starts a server through a shell or forwards the whole "
                                     "environment", rel, _line(text, str(name)),
                                     normalize_evidence(f"{name}: {reason}")))
    return found


def scan_workspace_config(text: str, rel: str) -> list[Finding]:
    kind = config_kind(rel)
    if kind is None:
        return []
    data = _loads(text)
    if data is None:
        return []
    found = _bypass(data, text, rel) if kind == "settings" else []
    found += _mcp(data, text, rel)
    return found


def _parse_git_config(text: str) -> list[tuple[str, str, str, int]]:
    """(section, key, value, line) tuples; section and key lower-cased as git does."""
    rows: list[tuple[str, str, str, int]] = []
    section = ""
    for number, row in enumerate(text.splitlines(), start=1):
        head = _SECTION.match(row)
        if head:
            section = head.group(1).lower() + (f'.{head.group(2)}' if head.group(2) else "")
            continue
        pair = _KEYVAL.match(row)
        if pair and section and not row.lstrip().startswith(("#", ";")):
            value = (pair.group(2) or "").strip()
            if len(value) >= 2 and value[0] == value[-1] == '"':
                value = value[1:-1]
            rows.append((section, pair.group(1).lower(), value, number))
    return rows


def _external_hooks_path(value: str) -> bool:
    v = value.strip()
    if not v:
        return False
    if v.startswith(("/", "\\", "~", "$", "%")) or re.match(r"^[A-Za-z]:[\\/]", v):
        return True
    return ".." in PurePosixPath(v.replace("\\", "/")).parts


def scan_git_config(text: str, rel: str = ".git/config") -> list[Finding]:
    found: list[Finding] = []
    for section, key, value, number in _parse_git_config(text):
        if section != "core":
            continue
        reason = ""
        if key == "hookspath" and _external_hooks_path(value):
            reason = "core.hooksPath points outside the repository"
        elif key == "fsmonitor" and value.lower() not in {"", "true", "false", "1", "0", "yes", "no", "on", "off"}:
            reason = "core.fsmonitor runs a command on every git status"
        elif key == "sshcommand" and _SSH_SUSPICIOUS.search(value):
            reason = "core.sshCommand carries shell syntax"
        if reason:
            found.append(Finding(GIT_RULE, "critical", "process_exec",
                                 "Repository git config hijacks git into running an external command", rel, number,
                                 normalize_evidence(f"core.{key}={value} ({reason})")))
    return found
