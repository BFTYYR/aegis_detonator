"""Canonical tool-schema pinning for MCP ``tools/list`` (rug-pull detection).

MCP 2026-07-28 makes the order of ``tools/list`` a SHOULD, not a MUST, so a pin must not depend on it. Every tool is
canonicalised (object keys sorted recursively; array order is kept because it can carry meaning) and hashed with
SHA-256. Tools are keyed by name, so shuffling tools or keys never changes a digest, while one changed character in a
description, parameter schema or annotation, or an added or removed tool, does. Standard library only.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .models import canonical_json, sha256_hex

PIN_SCHEMA = "aegis.mcp-pin/1"
PIN_NAME = "mcp.pin.json"
PROTOCOL = "2026-07-28"
PIN_VALID = "PIN_VALID"
RUG_PULL_DETECTED = "RUG_PULL_DETECTED"
EXIT_FOR = {PIN_VALID: 0, RUG_PULL_DETECTED: 2}
MAX_BYTES = 2 * 1024 * 1024


def _read_json(path: str | Path, what: str) -> Any:
    target = Path(path)
    if target.stat().st_size > MAX_BYTES:
        raise ValueError(f"{what} is larger than 2 MiB")
    try:
        return json.loads(target.read_bytes().decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"{what} is not valid UTF-8 JSON: {exc.__class__.__name__}") from exc


def extract_tools(data: object) -> list[dict[str, Any]]:
    """The tool objects of a ``tools/list`` result, a JSON-RPC response or a bare array. Strict: no silent skips."""
    if isinstance(data, dict) and isinstance(data.get("result"), dict):
        data = data["result"]
    if isinstance(data, dict) and isinstance(data.get("tools"), list):
        items = data["tools"]
    elif isinstance(data, list):
        items = data
    else:
        raise ValueError('expected a tools/list result: {"tools": [...]}')
    tools: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in items:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not item["name"]:
            raise ValueError("every tool needs a non-empty string name")
        if item["name"] in seen:
            raise ValueError(f"duplicate tool name: {item['name'][:64]}")
        seen.add(item["name"])
        tools.append(item)
    return tools


def load_tools(path: str | Path) -> list[dict[str, Any]]:
    return extract_tools(_read_json(path, "tools/list file"))


def _entry(tool: dict[str, Any]) -> dict[str, Any]:
    return {"sha256": sha256_hex(canonical_json(tool)),
            "parts": {key: sha256_hex(canonical_json(value)) for key, value in sorted(tool.items()) if key != "name"}}


def _aggregate(entries: dict[str, dict[str, Any]]) -> str:
    return sha256_hex(canonical_json([[name, entries[name]["sha256"]] for name in sorted(entries)]))


def build_pin(tools: list[dict[str, Any]]) -> dict[str, Any]:
    entries = {tool["name"]: _entry(tool) for tool in tools}
    return {"schema": PIN_SCHEMA, "protocol": PROTOCOL, "tool_count": len(entries),
            "aggregate": _aggregate(entries), "tools": {name: entries[name] for name in sorted(entries)}}


def pin_to_json(pin: dict[str, Any]) -> str:
    return json.dumps(pin, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def load_pin(path: str | Path) -> dict[str, Any]:
    pin = _read_json(path, "pin file")
    if not isinstance(pin, dict) or pin.get("schema") != PIN_SCHEMA:
        raise ValueError(f"not an {PIN_SCHEMA} file")
    entries = pin.get("tools")
    if not isinstance(entries, dict) or not all(
            isinstance(e, dict) and isinstance(e.get("sha256"), str) and isinstance(e.get("parts"), dict)
            for e in entries.values()):
        raise ValueError("pin file has a malformed tools table")
    if pin.get("aggregate") != _aggregate(entries) or pin.get("tool_count") != len(entries):
        raise ValueError("pin file is internally inconsistent (edited by hand?)")
    return pin


def verify_pin(tools: list[dict[str, Any]], pin: dict[str, Any]) -> dict[str, Any]:
    """Compare a ``tools/list`` snapshot with a pin. Names are exact; order never matters."""
    current = build_pin(tools)
    pinned, now = pin["tools"], current["tools"]
    added = sorted(set(now) - set(pinned))
    removed = sorted(set(pinned) - set(now))
    changed = []
    for name in sorted(set(now) & set(pinned)):
        if now[name]["sha256"] != pinned[name]["sha256"]:
            old, new = pinned[name]["parts"], now[name]["parts"]
            fields = sorted(key for key in set(old) | set(new) if old.get(key) != new.get(key))
            changed.append({"name": name, "fields": fields})
    verdict = RUG_PULL_DETECTED if added or removed or changed else PIN_VALID
    return {"verdict": verdict, "tool_count": len(now), "pinned_tool_count": len(pinned), "added": added,
            "removed": removed, "changed": changed, "aggregate": current["aggregate"],
            "pinned_aggregate": pin["aggregate"]}


def render_text(result: dict[str, Any]) -> str:
    lines = [f"mcp-verify: {result['verdict']} tools={result['tool_count']} pinned={result['pinned_tool_count']}"]
    lines += [f"  added    {name}" for name in result["added"]]
    lines += [f"  removed  {name}" for name in result["removed"]]
    lines += [f"  changed  {item['name']} ({', '.join(item['fields']) or 'content'})" for item in result["changed"]]
    lines.append(f"  aggregate {result['aggregate']} (pinned {result['pinned_aggregate']})")
    return "\n".join(lines) + "\n"
