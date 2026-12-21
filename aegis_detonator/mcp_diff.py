"""``aegis mcp-diff OLD NEW``: silent rug-pull detection between two MCP ``tools/list`` snapshots.

A tool that keeps its name but changes its description, inputSchema or annotations is the classic rug pull. Each tool
is hashed (canonical JSON, SHA-256) in both snapshots; a differing hash is reported with the changed fields and the
OWASP MCP03 poisoning indicators that exist in the new definition but not in the old one. Static only: the snapshots
are data and nothing is executed.
"""

from __future__ import annotations

from typing import Any

from .mcp_pin import extract_tools, load_tools
from .mcp_poison import analyze_tools
from .models import canonical_json, normalize_evidence, sha256_hex

SCHEMA = "aegis.mcp-diff/1"
RUG_PULL = "RUG_PULL_DETECTED"
CHANGED_BENIGN = "TOOLS_ADDED_OR_REMOVED"
IDENTICAL = "IDENTICAL"
EXIT_FOR = {IDENTICAL: 0, CHANGED_BENIGN: 1, RUG_PULL: 2}
RULE_ID = "AEGIS-MCP-RUGPULL"


def _tool_sha(tool: dict[str, Any]) -> str:
    return sha256_hex(canonical_json(tool))


def _risks(tool: dict[str, Any], label: str) -> dict[str, dict[str, str]]:
    """Poisoning indicators of one tool definition keyed line-independently."""
    out: dict[str, dict[str, str]] = {}
    for item in analyze_tools([tool], label):
        out.setdefault(item.key, {"rule_id": item.rule_id, "severity": item.severity,
                                  "evidence": item.evidence})
    return out


def _fields(old: dict[str, Any], new: dict[str, Any]) -> list[str]:
    return sorted(key for key in set(old) | set(new)
                  if key != "name" and canonical_json(old.get(key)) != canonical_json(new.get(key)))


def diff_tools(old_tools: list[dict[str, Any]], new_tools: list[dict[str, Any]]) -> dict[str, Any]:
    old = {t["name"]: t for t in old_tools}
    new = {t["name"]: t for t in new_tools}
    added = sorted(set(new) - set(old))
    removed = sorted(set(old) - set(new))
    changed: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    unchanged = 0
    for name in sorted(set(old) & set(new)):
        if _tool_sha(old[name]) == _tool_sha(new[name]):
            unchanged += 1
            continue
        before = _risks(old[name], "old")
        fresh = [value for key, value in _risks(new[name], "new").items() if key not in before]
        severity = "critical" if fresh else "high"
        entry = {"name": name, "old_sha256": _tool_sha(old[name]), "new_sha256": _tool_sha(new[name]),
                 "fields": _fields(old[name], new[name]), "new_risk": fresh, "severity": severity}
        changed.append(entry)
        detail = ", ".join(f"{r['rule_id']}" for r in fresh) or "definition changed after pinning"
        findings.append({"rule_id": RULE_ID, "severity": severity, "capability": "prompt_injection_signals",
                         "message": "MCP tool changed silently between snapshots (rug pull)",
                         "path": f"tools/{name}", "line": 1,
                         "evidence": normalize_evidence(f"{name}: {','.join(entry['fields'])} {detail}")})
    added_risky = []
    for name in added:
        fresh = list(_risks(new[name], "new").values())
        if fresh:
            added_risky.append(name)
            findings.append({"rule_id": RULE_ID, "severity": "critical", "capability": "prompt_injection_signals",
                             "message": "New MCP tool carries poisoning indicators",
                             "path": f"tools/{name}", "line": 1,
                             "evidence": normalize_evidence(f"{name}: " + ",".join(r["rule_id"] for r in fresh))})
    verdict = RUG_PULL if changed or added_risky else CHANGED_BENIGN if added or removed else IDENTICAL
    return {
        "schema": SCHEMA,
        "verdict": verdict,
        "exit_code": EXIT_FOR[verdict],
        "old_tool_count": len(old),
        "new_tool_count": len(new),
        "unchanged": unchanged,
        "added": added,
        "removed": removed,
        "changed": changed,
        "findings": findings,
    }


def diff_files(old_path: str, new_path: str) -> dict[str, Any]:
    return diff_tools(load_tools(old_path), load_tools(new_path))


def diff_documents(old_data: object, new_data: object) -> dict[str, Any]:
    return diff_tools(extract_tools(old_data), extract_tools(new_data))


def render_text(report: dict[str, Any]) -> str:
    lines = [f"aegis mcp-diff: {report['verdict']} (old={report['old_tool_count']} new={report['new_tool_count']} "
             f"unchanged={report['unchanged']})"]
    for name in report["added"]:
        lines.append(f"  added    {name}")
    for name in report["removed"]:
        lines.append(f"  removed  {name}")
    for item in report["changed"]:
        lines.append(f"  changed  {item['name']} [{item['severity']}] fields={','.join(item['fields'])}")
        lines.append(f"           sha256 {item['old_sha256'][:16]}.. -> {item['new_sha256'][:16]}..")
        for risk in item["new_risk"]:
            lines.append(f"           new risk: {risk['rule_id']} {risk['evidence']}")
    return "\n".join(lines) + "\n"
