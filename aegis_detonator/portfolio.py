"""Portfolio audit: scan several repositories and fold them into one sealed, A4 executive payload."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Any

from .models import ALLOW, BLOCK_PR, CAPABILITIES, SEVERITIES, TOOL_NAME, TOOL_VERSION, WARN
from .owasp_asi import asi_summary
from .scanners import scan_path

_VERDICT_ORDER = (ALLOW, WARN, BLOCK_PR)


def _repo_names(paths: Sequence[Path]) -> list[str]:
    names: list[str] = []
    for path in paths:
        base = path.resolve().name or "root"
        name, n = base, 2
        while name in names:
            name, n = f"{base}-{n}", n + 1
        names.append(name)
    return names


def audit_portfolio(paths: Sequence[str | Path], *, strict_launchers: bool = False,
                    allowed_hosts: frozenset[str] = frozenset()) -> dict[str, Any]:
    """Scan every directory (read-only) and return one scan-shaped payload with kind ``portfolio``."""
    roots = [Path(p) for p in paths]
    if not roots:
        raise ValueError("audit-portfolio needs at least one directory")
    for root in roots:
        if not root.is_dir():
            raise ValueError(f"not a directory: {root}")
    names = _repo_names(roots)
    findings: list[dict[str, Any]] = []
    repos: list[dict[str, Any]] = []
    levels: dict[str, int] = {cap: -1 for cap in CAPABILITIES}
    counts: dict[str, int] = dict.fromkeys(CAPABILITIES, 0)
    verdict = ALLOW
    for root, name in zip(roots, names, strict=True):
        graph = scan_path(root, label=name, allowed_hosts=allowed_hosts, strict_launchers=strict_launchers)
        verdict = max(verdict, graph.verdict, key=_VERDICT_ORDER.index)
        for cap in CAPABILITIES:
            counts[cap] += sum(1 for f in graph.findings if f.capability == cap)
            sev = graph.max_severity(cap)
            if sev is not None:
                levels[cap] = max(levels[cap], SEVERITIES.index(sev))
        for item in graph.findings:
            row = item.to_dict()
            row["path"] = f"{name}/{row['path']}"
            findings.append(row)
        repos.append({"name": name, "verdict": graph.verdict, "findings": len(graph.findings),
                      "critical": sum(1 for f in graph.findings if f.severity == "critical")})
    findings.sort(key=lambda r: (-SEVERITIES.index(r["severity"]), r["path"], r["line"], r["rule_id"]))
    return {
        "tool": TOOL_NAME,
        "tool_version": TOOL_VERSION,
        "kind": "portfolio",
        "subject": f"portfolio of {len(repos)} repositories",
        "verdict": verdict,
        "capabilities": {cap: {"findings": counts[cap],
                               "max_severity": None if levels[cap] < 0 else SEVERITIES[levels[cap]]}
                         for cap in CAPABILITIES},
        "findings": findings,
        "owasp_asi": asi_summary(findings),
        "reasons": [f"{r['severity']} {r['rule_id']}: {r['path']}" for r in findings if r["severity"] == "critical"],
        "delta": [],
        "repos": repos,
    }
