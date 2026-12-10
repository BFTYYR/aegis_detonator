"""Capability Diff engine and the ALLOW / WARN / BLOCK_PR policy."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .models import (
    ALLOW,
    BLOCK_PR,
    BLOCKING_CAPABILITIES,
    CAPABILITIES,
    MEDIUM,
    WARN,
    CapabilityGraph,
    Finding,
)
from .scanners import UNPINNED_RULES, scan_path


@dataclass(frozen=True)
class DiffResult:
    old_label: str
    new_label: str
    verdict: str
    creeps: tuple[str, ...]
    new_findings: tuple[Finding, ...]
    resolved: int
    reasons: tuple[str, ...]
    delta: tuple[tuple[str, str, str], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "old": self.old_label,
            "new": self.new_label,
            "verdict": self.verdict,
            "capability_creep": list(self.creeps),
            "new_findings": [f.to_dict() for f in self.new_findings],
            "resolved_findings": self.resolved,
            "reasons": list(self.reasons),
            "delta": [{"capability": c, "old": o, "new": n} for c, o, n in self.delta],
        }


def _label(graph: CapabilityGraph, capability: str) -> str:
    return graph.max_severity(capability) or "none"


def diff_graphs(old: CapabilityGraph, new: CapabilityGraph, *, strict_launchers: bool = False) -> DiffResult:
    """Compare two graphs; a capability that newly reaches medium severity blocks the PR."""
    old_keys = {f.key for f in old.findings}
    new_keys = {f.key for f in new.findings}
    added = [f for f in new.findings if f.key not in old_keys]
    if strict_launchers:
        added.extend(f for f in new.findings if f.rule_id in UNPINNED_RULES and f.key in old_keys)
    resolved = sum(1 for f in old.findings if f.key not in new_keys)

    for tool, digest in new.mcp_tools.items():
        if tool in old.mcp_tools and old.mcp_tools[tool] != digest:
            added.append(
                Finding("AEGIS-MCP-RUGPULL", "high", None,
                        "MCP tool definition changed since the approved version", "mcp.json", 1,
                        f"{tool} definition changed")
            )

    creeps = tuple(
        cap for cap in CAPABILITIES
        if cap in BLOCKING_CAPABILITIES and old.level(cap) < MEDIUM <= new.level(cap)
    )
    reasons: list[str] = [
        f"Capability creep: {cap} {_label(old, cap)} -> {_label(new, cap)}" for cap in creeps
    ]
    reasons.extend(
        f"New critical finding {f.rule_id}: {f.evidence}"
        for f in added if f.severity == "critical"
    )
    if creeps or any(f.severity == "critical" for f in added):
        verdict = BLOCK_PR
    elif any(f.rank >= MEDIUM for f in added):
        verdict = WARN
        reasons.extend(f"New {f.severity} finding {f.rule_id}: {f.evidence}" for f in added
                       if f.rank >= MEDIUM)
    else:
        verdict = ALLOW
    delta = tuple((cap, _label(old, cap), _label(new, cap)) for cap in CAPABILITIES)
    ordered = tuple(sorted(added, key=lambda f: (-f.rank, f.path, f.line, f.rule_id, f.evidence)))
    return DiffResult(old.label, new.label, verdict, creeps, ordered, resolved, tuple(reasons), delta)


def load_graph(
    path: str | Path, *, allowed_hosts: frozenset[str] = frozenset(), strict_launchers: bool = False
) -> CapabilityGraph:
    """Load a ``capabilities.json`` file or scan a directory."""
    source = Path(path)
    if source.is_file() and source.suffix.lower() == ".json" and source.name.lower().startswith(
        "capabilities"
    ):
        return CapabilityGraph.from_dict(json.loads(source.read_text(encoding="utf-8")))
    return scan_path(source, allowed_hosts=allowed_hosts, strict_launchers=strict_launchers)
