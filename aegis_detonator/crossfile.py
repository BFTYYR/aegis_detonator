"""Cross-file risk chains that single-file scanning misses (parse only, nothing is imported or run).

1. ``AEGIS-SKILL-LINKED-SCRIPT-RISK``: a ``SKILL.md`` that references a script in the tree inherits that script's
   serious findings, so a skill that looks clean on its own is blocked when the script it points at is not.
2. ``AEGIS-CROSSFILE-EXFIL-CHAIN``: secret reading in one Python module and an outbound network call in another,
   connected through the local import graph (direct or transitive, either direction).
"""

from __future__ import annotations

import ast
import posixpath
from collections import deque
from pathlib import PurePosixPath

from ._lazyre import lazy_re
from .jsguard import JS_SUFFIXES, analyze_js
from .models import HIGH, Finding, normalize_evidence
from .threats import python_scan

SCRIPT_REF = lazy_re(r"(?<![\w./-])((?:\./)?(?:[\w.-]+/)*[\w.-]+\.(?:py|js|mjs|cjs|ts|sh|bash|ps1))\b")
MAX_PY_FILES = 2000
MAX_IMPORT_DEPTH = 12
_CAP_ORDER = ("network_egress", "fs_read_sensitive", "env_secret_access", "process_exec")


def _serious(item: Finding) -> bool:
    return item.rank >= HIGH and item.capability not in (None, "fs_write")


def skill_linked_findings(texts: dict[str, str], findings: list[Finding]) -> list[Finding]:
    by_path: dict[str, list[Finding]] = {}
    for item in findings:
        by_path.setdefault(item.path, []).append(item)
    out: list[Finding] = []
    for rel, text in sorted(texts.items()):
        if PurePosixPath(rel).name.lower() != "skill.md":
            continue
        base = posixpath.dirname(rel)
        seen: set[str] = set()
        for number, line in enumerate(text.splitlines(), start=1):
            for ref in SCRIPT_REF.findall(line):
                for candidate in (posixpath.normpath(posixpath.join(base, ref)), posixpath.normpath(ref)):
                    if candidate in seen or candidate.startswith("..") or candidate not in texts:
                        continue
                    seen.add(candidate)
                    risky = [f for f in by_path.get(candidate, []) if _serious(f) or f.severity == "critical"]
                    if not risky:
                        continue
                    caps = {f.capability for f in risky}
                    cap = next((c for c in _CAP_ORDER if c in caps), "process_exec")
                    rules = ",".join(sorted({f.rule_id.removeprefix("AEGIS-") for f in risky}))
                    out.append(Finding("AEGIS-SKILL-LINKED-SCRIPT-RISK", "critical", cap,
                                       "SKILL.md references a script that reads secrets, reaches the network or "
                                       "runs obfuscated code", rel, number,
                                       normalize_evidence(f"{candidate} -> {rules}")))
                    break
    return out


def _dotted(rel: str) -> str:
    parts = list(PurePosixPath(rel).with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def _resolve(name: str, modules: dict[str, str]) -> set[str]:
    if name in modules:
        return {modules[name]}
    return {rel for dotted, rel in modules.items() if dotted.endswith("." + name)}


def _imports(tree: ast.AST, rel: str, modules: dict[str, str]) -> set[str]:
    package = list(PurePosixPath(rel).parent.parts)
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found |= _resolve(alias.name, modules)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                keep = package[: max(0, len(package) - (node.level - 1))]
                prefix = ".".join([*keep, *(node.module.split(".") if node.module else [])])
            else:
                prefix = node.module or ""
            if prefix:
                found |= _resolve(prefix, modules)
            for alias in node.names:
                found |= _resolve(f"{prefix}.{alias.name}" if prefix else alias.name, modules)
    found.discard(rel)
    return found


def _reaches(start: str, goal: str, graph: dict[str, set[str]]) -> bool:
    queue = deque([(start, 0)])
    seen = {start}
    while queue:
        node, depth = queue.popleft()
        if node == goal:
            return True
        if depth >= MAX_IMPORT_DEPTH:
            continue
        for nxt in graph.get(node, ()):
            if nxt not in seen:
                seen.add(nxt)
                queue.append((nxt, depth + 1))
    return False


def split_exfil_findings(texts: dict[str, str]) -> list[Finding]:
    py = sorted(rel for rel in texts if rel.lower().endswith(".py"))[:MAX_PY_FILES]
    modules = {_dotted(rel): rel for rel in py}
    graph: dict[str, set[str]] = {}
    secrets: dict[str, tuple[int, str]] = {}
    nets: dict[str, tuple[int, str]] = {}
    for rel in py:
        try:
            tree = ast.parse(texts[rel])
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            continue
        graph[rel] = _imports(tree, rel, modules)
        secret, net, _ = python_scan(texts[rel], rel)
        if secret:
            secrets[rel] = secret
        if net:
            nets[rel] = net
    out: list[Finding] = []
    for sender, net in sorted(nets.items()):
        for reader, secret in sorted(secrets.items()):
            if reader == sender or (reader in nets and sender in secrets):
                continue
            if _reaches(sender, reader, graph) or _reaches(reader, sender, graph):
                out.append(Finding("AEGIS-CROSSFILE-EXFIL-CHAIN", "critical", "network_egress",
                                   "Secret read in one module and network egress in a module linked by imports "
                                   "(split exfiltration)", sender, net[0],
                                   normalize_evidence(f"{reader}:{secret[1]} -> {sender}:{net[1]}")))
    return out


_JS_IMPORT = lazy_re(
    r"""(?:\brequire\s*\(|\bimport\s*\(|\bfrom\s+|\bimport\s+)['"`](\.{1,2}/[^'"`\n]{0,200})['"`]"""
)
_JS_EXT = ("", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx")
_JS_SECRET_TAGS = ("secretfile", "env_secret", "env_bulk")


def _js_target(spec: str, rel: str, known: set[str]) -> str | None:
    base = posixpath.normpath(posixpath.join(posixpath.dirname(rel), spec))
    stem = posixpath.splitext(base)[0] if base.endswith((".js", ".mjs", ".cjs")) else base
    for root in dict.fromkeys((base, stem)):
        for ext in _JS_EXT:
            for candidate in (root + ext, posixpath.join(root, "index" + ext) if ext else ""):
                if candidate and candidate in known and candidate != rel:
                    return candidate
    return None


def js_split_exfil_findings(texts: dict[str, str]) -> list[Finding]:
    files = sorted(rel for rel in texts if PurePosixPath(rel).suffix.lower() in JS_SUFFIXES)[:MAX_PY_FILES]
    known = set(files)
    graph: dict[str, set[str]] = {}
    secrets: dict[str, tuple[int, str]] = {}
    nets: dict[str, tuple[int, str]] = {}
    for rel in files:
        tags: dict[str, tuple[int, str]] = {}
        analyze_js(texts[rel], rel, tags)
        targets = {_js_target(spec, rel, known) for spec in _JS_IMPORT.findall(texts[rel])}
        graph[rel] = {t for t in targets if t}
        secret = next((tags[t] for t in _JS_SECRET_TAGS if t in tags), None)
        if secret:
            secrets[rel] = secret
        if "net" in tags:
            nets[rel] = tags["net"]
    out: list[Finding] = []
    for sender, net in sorted(nets.items()):
        for reader, secret in sorted(secrets.items()):
            if reader == sender or (reader in nets and sender in secrets):
                continue
            if _reaches(sender, reader, graph) or _reaches(reader, sender, graph):
                out.append(Finding("AEGIS-CROSSFILE-EXFIL-CHAIN", "critical", "network_egress",
                                   "Secret read in one module and network egress in a module linked by imports "
                                   "(split exfiltration)", sender, net[0],
                                   normalize_evidence(f"{reader}:{secret[1]} -> {sender}:{net[1]}")))
    return out


def analyze_crossfile(texts: dict[str, str], findings: list[Finding]) -> list[Finding]:
    return [*skill_linked_findings(texts, findings), *split_exfil_findings(texts), *js_split_exfil_findings(texts)]
