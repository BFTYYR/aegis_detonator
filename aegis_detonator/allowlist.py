"""SHA-256 bound suppressions (``.aegis-allow.json``): a finding is hidden only for the exact bytes that were reviewed.

A blind path ignore would let a security tool (a hook with a deliberate deny-list) become a hiding place. Every
entry therefore carries four mandatory fields: ``path``, ``rule_id``, ``file_sha256`` (64 hex) and ``reason``.
If the real SHA-256 of the file differs by even one byte, the suppression is refused and ``AEGIS-ALLOWLIST-STALE``
(high) is raised instead. Suppressing a critical finding needs a reason of at least ``MIN_CRITICAL_REASON`` characters.
Every applied suppression stays visible as a low ``AEGIS-ALLOWLIST-APPLIED`` finding (audit trail).
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path, PurePosixPath
from typing import Any

from .models import CapabilityGraph, Finding, normalize_evidence

ALLOW_SCHEMA = "aegis.allow/1"
ALLOW_NAME = ".aegis-allow.json"
MAX_ALLOW_BYTES = 256 * 1024
MAX_ENTRIES = 1000
MIN_CRITICAL_REASON = 20
REQUIRED_FIELDS = ("path", "rule_id", "file_sha256", "reason")
_SHA_RE = re.compile(r"^[0-9a-f]{64}$")
_CHUNK = 64 * 1024


def _sha256_file(path: Path) -> str | None:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            while chunk := handle.read(_CHUNK):
                digest.update(chunk)
    except OSError:
        return None
    return digest.hexdigest()


def load_allowlist(path: str | Path) -> list[dict[str, Any]]:
    source = Path(path)
    if source.stat().st_size > MAX_ALLOW_BYTES:
        raise ValueError(f"allowlist larger than {MAX_ALLOW_BYTES // 1024} KB")
    data = json.loads(source.read_text(encoding="utf-8"))
    if isinstance(data, dict):
        entries = data["suppressions"] if "suppressions" in data else data.get("entries")
    else:
        entries = data
    if not isinstance(entries, list):
        raise ValueError("allowlist must be a list or an object with a 'suppressions' list")
    if len(entries) > MAX_ENTRIES:
        raise ValueError(f"allowlist has more than {MAX_ENTRIES} entries")
    return [entry if isinstance(entry, dict) else {} for entry in entries]


def _bad(rule: str, message: str, where: str, evidence: str) -> Finding:
    return Finding(rule, "high", None, message, where, 1, normalize_evidence(evidence))


def _resolve(root: Path, rel: str) -> Path | None:
    pure = PurePosixPath(rel.replace("\\", "/"))
    if pure.is_absolute() or ".." in pure.parts or not pure.parts or any(":" in part for part in pure.parts):
        return None
    if root.is_file():
        return root if pure.as_posix() == root.name else None
    return root.joinpath(*pure.parts)


def apply_allowlist(graph: CapabilityGraph, root: str | Path, entries: list[dict[str, Any]]) -> CapabilityGraph:
    """Return a graph with verified suppressions applied and every refused one reported."""
    base = Path(root)
    findings = list(graph.findings)
    extra: list[Finding] = []
    suppressed: set[str] = set()
    for index, entry in enumerate(entries, start=1):
        where = str(entry.get("path", f"allowlist[{index}]"))
        missing = [k for k in REQUIRED_FIELDS if not isinstance(entry.get(k), str) or not entry[k].strip()]
        if missing:
            extra.append(_bad("AEGIS-ALLOWLIST-INVALID", "Allowlist entry lacks mandatory fields", where,
                              f"entry {index} missing {','.join(missing)}"))
            continue
        rel = entry["path"].replace("\\", "/")
        rule, claimed, reason = entry["rule_id"], str(entry["file_sha256"]).lower(), entry["reason"].strip()
        target = _resolve(base, rel)
        if target is None or not _SHA_RE.match(claimed):
            extra.append(_bad("AEGIS-ALLOWLIST-INVALID", "Allowlist entry has a bad path or SHA-256", rel,
                              f"entry {index} bad path or digest"))
            continue
        actual = _sha256_file(target)
        if actual != claimed:
            extra.append(_bad("AEGIS-ALLOWLIST-STALE", "Suppressed file changed since it was reviewed; "
                              "suppression refused", rel, f"{rule} {claimed[:12]} != {(actual or 'missing')[:12]}"))
            continue
        hits = [f for f in findings if f.path == rel and f.rule_id == rule]
        if any(f.severity == "critical" for f in hits) and len(reason) < MIN_CRITICAL_REASON:
            extra.append(_bad("AEGIS-ALLOWLIST-WEAK-REASON", "Critical findings need a written justification of at "
                              f"least {MIN_CRITICAL_REASON} characters", rel, f"{rule} reason too short"))
            continue
        for item in hits:
            suppressed.add(item.key)
            extra.append(Finding("AEGIS-ALLOWLIST-APPLIED", "low", None,
                                 f"Suppressed by .aegis-allow.json (file SHA-256 verified): {reason}", rel,
                                 item.line, normalize_evidence(f"{rule} {item.evidence}")))
    kept = [f for f in findings if f.key not in suppressed]
    return CapabilityGraph.build(graph.label, kept + extra, dict(graph.mcp_tools))
