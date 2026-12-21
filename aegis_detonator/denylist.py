"""Deny-list context for Python files: a pattern inside a constant table is data, a live call is behaviour.

Security tools legitimately keep ``lazy_re(r"\\.env")`` or ``DESTRUCTIVE = (("rm -rf", ...),)`` tables. The text
rules would flag those as secret reads or destructive commands. ``downgrade_deny_list`` re-labels such a finding as
``AEGIS-DENY-LIST-LITERAL`` (low, no capability) only when the line sits inside a pure constant table or compiled
regex AND the same file has no live use (``open('.env')``, ``os.system('rm -rf ...')``, a non-constant process
argument, or a dangerous call that reads the table's own names). Everything else keeps its original severity.
"""

from __future__ import annotations

import ast
import re

from ._lazyre import lazy_re
from .models import Finding, normalize_evidence

AST_NODE_CAP = 10_000
DOWNGRADABLE = frozenset({
    "AEGIS-SENSITIVE-READ", "AEGIS-FS-DESTRUCT", "AEGIS-PERSIST", "AEGIS-DYN-EXEC", "AEGIS-PROC-SPAWN",
    "AEGIS-SH-PIPE", "AEGIS-PS-ENC", "AEGIS-B64-EXEC",
})
_UPPER_NAME = lazy_re(r"^_?[A-Z][A-Z0-9_]*$")
_LIVE_STRING = lazy_re(
    r"(?<![\w.-])\.env\b(?!\.(?:example|sample|template))|\.ssh\b|\bid_(?:rsa|ed25519|ecdsa)\b|\.aws/credentials"
    r"|\.netrc|/etc/shadow|\.git-credentials|\brm\s+-[a-z]*(?:rf|fr)[a-z]*\b|Remove-Item[^\n]*-Recurse",
    re.IGNORECASE,
)
_FILE_CALLS = frozenset({"open", "Path", "read_text", "read_bytes", "remove", "unlink", "copy", "copyfile"})
_PROCESS_CALLS = frozenset({
    "system", "popen", "run", "call", "Popen", "check_call", "check_output", "rmtree", "eval", "exec",
    "execv", "execl", "startfile",
})
_PURE_NODES = (ast.Constant, ast.Tuple, ast.List, ast.Set, ast.Dict, ast.Load, ast.Name, ast.Attribute,
               ast.keyword, ast.BinOp, ast.BitOr, ast.Add)
_TABLE_BUILDERS = frozenset({"frozenset", "tuple", "set", "list", "dict", "compile"})


def _callee(node: ast.Call) -> str:
    func = node.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return ""


def _walk(tree: ast.AST) -> list[ast.AST]:
    nodes: list[ast.AST] = []
    for node in ast.walk(tree):
        nodes.append(node)
        if len(nodes) > AST_NODE_CAP:
            break
    return nodes


def _pure_table(node: ast.AST) -> bool:
    """True when the subtree is only constants, containers and ``re.compile``/``frozenset``-style builders."""
    for child in ast.walk(node):
        if isinstance(child, ast.Call):
            if _callee(child) not in _TABLE_BUILDERS:
                return False
        elif not isinstance(child, _PURE_NODES):
            return False
    return True


def _literal_scopes(nodes: list[ast.AST]) -> tuple[set[int], set[str], set[int]]:
    """Lines covered by constant tables, the names they define, and ids of the table root nodes."""
    lines: set[int] = set()
    names: set[str] = set()
    roots: set[int] = set()
    for node in nodes:
        value: ast.AST | None = None
        if isinstance(node, ast.Call) and _callee(node) == "compile" and _pure_table(node):
            value = node
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            upper = [t.id for t in targets if isinstance(t, ast.Name) and _UPPER_NAME.match(t.id)]
            if upper and _pure_table(node.value):
                names.update(upper)
                value = node
        if value is not None:
            roots.add(id(value))
            end = getattr(value, "end_lineno", None) or value.lineno
            lines.update(range(value.lineno, end + 1))
    return lines, names, roots


def _strings(node: ast.AST) -> list[str]:
    return [c.value for c in ast.walk(node) if isinstance(c, ast.Constant) and isinstance(c.value, str)]


def _has_live_use(nodes: list[ast.AST], table_lines: set[int], table_names: set[str]) -> bool:
    for node in nodes:
        if not isinstance(node, ast.Call) or getattr(node, "lineno", 0) in table_lines:
            continue
        name = _callee(node)
        if name not in _FILE_CALLS and name not in _PROCESS_CALLS:
            continue
        args = [*node.args, *(k.value for k in node.keywords)]
        if any(_LIVE_STRING.search(text) for arg in args for text in _strings(arg)):
            return True
        if any(isinstance(n, ast.Name) and n.id in table_names for arg in args for n in ast.walk(arg)):
            return True
        if name in _PROCESS_CALLS and any(not isinstance(arg, (ast.Constant, ast.List, ast.Tuple)) or
                                          not _pure_table(arg) for arg in args):
            return True
    return False


def downgrade_deny_list(text: str, rel: str, findings: list[Finding]) -> list[Finding]:
    """Findings with deny-list literals re-labelled low; unchanged when the file is not provably pure data."""
    if not any(f.rule_id in DOWNGRADABLE for f in findings):
        return findings
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return findings
    nodes = _walk(tree)
    table_lines, table_names, _ = _literal_scopes(nodes)
    if not table_lines or _has_live_use(nodes, table_lines, table_names):
        return findings
    out: list[Finding] = []
    for item in findings:
        if item.rule_id in DOWNGRADABLE and item.path == rel and item.line in table_lines:
            out.append(Finding("AEGIS-DENY-LIST-LITERAL", "low", None,
                               "deny_list_literal: pattern appears only inside a constant deny-list or compiled "
                               "regex and this file has no live use of it", rel, item.line,
                               normalize_evidence(f"{item.rule_id} {item.evidence}")))
        else:
            out.append(item)
    return out
