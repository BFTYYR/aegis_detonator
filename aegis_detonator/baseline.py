"""Enterprise adoption: ``--write-baseline FILE`` records today's findings, ``--baseline FILE`` fails only on new.

A finding's fingerprint is ``sha256(rule_id | relative path | content fingerprint)`` where the content fingerprint is
the normalized evidence, so moving a line never makes old debt look new while any change of the offending text does.
Old debt is never hidden: the report carries ``suppressed_baseline_count`` and the baseline file lists every entry.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ._consts import TOOL_VERSION
from .models import CapabilityGraph, Finding, canonical_json, sha256_hex

SCHEMA = "aegis.baseline/1"
MAX_BYTES = 8 * 1024 * 1024


def fingerprint(item: Finding) -> str:
    return sha256_hex(f"{item.rule_id}\x00{item.path}\x00{item.evidence}")


def build_baseline(graph: CapabilityGraph) -> dict[str, Any]:
    entries = sorted(({"fingerprint": fingerprint(f), "rule_id": f.rule_id, "path": f.path} for f in graph.findings),
                     key=lambda e: (e["fingerprint"], e["rule_id"], e["path"]))
    unique = list({e["fingerprint"]: e for e in entries}.values())
    body = {"schema": SCHEMA, "tool_version": TOOL_VERSION, "subject": graph.label, "count": len(unique),
            "entries": unique}
    return {**body, "seal": sha256_hex(canonical_json(body))}


def baseline_to_json(document: dict[str, Any]) -> str:
    return json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def load_baseline(path: str | Path) -> frozenset[str]:
    target = Path(path)
    if target.stat().st_size > MAX_BYTES:
        raise ValueError("baseline file is larger than 8 MiB")
    try:
        data = json.loads(target.read_bytes().decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"baseline is not valid UTF-8 JSON: {exc.__class__.__name__}") from exc
    if not isinstance(data, dict) or data.get("schema") != SCHEMA or not isinstance(data.get("entries"), list):
        raise ValueError(f"not an {SCHEMA} baseline file")
    body = {k: v for k, v in data.items() if k != "seal"}
    if data.get("seal") != sha256_hex(canonical_json(body)):
        raise ValueError("baseline seal mismatch (edited by hand?)")
    prints = [e.get("fingerprint") for e in data["entries"] if isinstance(e, dict)]
    if len(prints) != len(data["entries"]) or not all(isinstance(p, str) and len(p) == 64 for p in prints):
        raise ValueError("baseline has a malformed entry")
    return frozenset(prints)


def apply_baseline(graph: CapabilityGraph, known: frozenset[str]) -> tuple[CapabilityGraph, int]:
    """Graph without the findings already in the baseline, plus how many were suppressed (never silent)."""
    fresh = [f for f in graph.findings if fingerprint(f) not in known]
    return CapabilityGraph(label=graph.label, findings=fresh, mcp_tools=dict(graph.mcp_tools)), \
        len(graph.findings) - len(fresh)

