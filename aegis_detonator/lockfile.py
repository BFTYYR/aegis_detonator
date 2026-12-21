"""aegis.lock.json: SHA-256 pins plus a deterministic Capability Graph, and the rug-pull gate.

``lock`` records the approved state of a directory. ``verify-lock`` re-scans it and blocks the pull
request when a changed file gained a capability (rug-pull) or the tree as a whole gained one (creep).
Nothing is executed: files are hashed as bytes and analysed by the static scanners.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from . import _consts
from .diff_engine import DiffResult
from .models import (
    ALLOW,
    BLOCK_PR,
    BLOCKING_CAPABILITIES,
    CAPABILITIES,
    MEDIUM,
    SEVERITIES,
    TOOL_VERSION,
    WARN,
    CapabilityGraph,
    Finding,
    canonical_json,
    sha256_hex,
)
from .scanners import (
    MCP_FILENAMES,
    UNPINNED_RULES,
    _collect_files,
    _is_script,
    scan_path,
)

LOCK_SCHEMA = "aegis.lock/1"
LOCK_NAME = _consts.LOCK_NAME
_CHUNK = 64 * 1024
_MANIFEST_NAMES = frozenset({"skill.md", "package.json", "pyproject.toml", "setup.py", "binding.gyp", ".npmrc"})
_LIFECYCLE = ("preinstall", "install", "postinstall", "prepare", "prepack", "prepublish", "prepublishOnly")


def _is_manifest(rel: str) -> bool:
    name = PurePosixPath(rel).name.lower()
    return (
        name in _MANIFEST_NAMES
        or name in MCP_FILENAMES
        or name.endswith(".mcp.json")
        or (name.startswith("requirements") and name.endswith(".txt"))
        or name.endswith(".pth")
    )


def _sha256_file(path: Path) -> str:
    """Stream-hash raw bytes; an unreadable file is recorded as such, never skipped."""
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            while chunk := handle.read(_CHUNK):
                digest.update(chunk)
    except OSError:
        return "unreadable"
    return digest.hexdigest()


def _hook_targets(path: Path, known: set[str], rel: str) -> set[str]:
    """Files that a package.json lifecycle script mentions and that exist in the tree."""
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError, RecursionError):
        return set()
    scripts = data.get("scripts") if isinstance(data, dict) else None
    if not isinstance(scripts, dict):
        return set()
    base = PurePosixPath(rel).parent
    found: set[str] = set()
    for hook in _LIFECYCLE:
        command = scripts.get(hook)
        if not isinstance(command, str):
            continue
        for token in command.split():
            candidate = (base / token.strip("\"'")).as_posix()
            candidate = os.path.normpath(candidate).replace("\\", "/")
            if candidate in known:
                found.add(candidate)
    return found


@dataclass(frozen=True)
class Snapshot:
    graph: CapabilityGraph
    files: dict[str, dict[str, Any]]


def _file_levels(graph: CapabilityGraph) -> dict[str, dict[str, str]]:
    levels: dict[str, dict[str, str]] = {}
    for item in graph.findings:
        if item.capability is None:
            continue
        slot = levels.setdefault(item.path, {})
        if item.capability not in slot or item.rank > SEVERITIES.index(slot[item.capability]):
            slot[item.capability] = item.severity
    return levels


def take_snapshot(
    root: str | Path, allowed_hosts: frozenset[str] = frozenset(), strict_launchers: bool = False
) -> Snapshot:
    target = Path(root)
    graph = scan_path(target, allowed_hosts=allowed_hosts, strict_launchers=strict_launchers)
    scratch: list[Finding] = []
    collected = dict(_collect_files(target, scratch))
    levels = _file_levels(graph)
    hooks: set[str] = set()
    for rel, path in collected.items():
        if PurePosixPath(rel).name.lower() == "package.json":
            hooks |= _hook_targets(path, set(collected), rel)
    files: dict[str, dict[str, Any]] = {}
    for rel in sorted(collected):
        if rel == LOCK_NAME:
            continue
        if _is_manifest(rel) or _is_script(rel, hooks) or rel in hooks or rel in levels:
            path = collected[rel]
            files[rel] = {
                "sha256": _sha256_file(path),
                "size": path.stat().st_size if path.exists() else 0,
                "capabilities": dict(sorted(levels.get(rel, {}).items())),
            }
    return Snapshot(graph, files)


def _graph_section(graph: CapabilityGraph) -> dict[str, Any]:
    return {
        "capability_levels": {cap: graph.max_severity(cap) for cap in CAPABILITIES},
        "finding_keys": sorted(f.key for f in graph.findings),
        "mcp_tools": dict(sorted(graph.mcp_tools.items())),
        "verdict": graph.verdict,
    }


def build_lock(
    root: str | Path, allowed_hosts: frozenset[str] = frozenset(), strict_launchers: bool = False
) -> dict[str, Any]:
    snap = take_snapshot(root, allowed_hosts, strict_launchers)
    body: dict[str, Any] = {
        "schema": LOCK_SCHEMA,
        "tool_version": TOOL_VERSION,
        "subject": Path(root).name,
        "files": snap.files,
        "graph": _graph_section(snap.graph),
    }
    body["seal"] = sha256_hex(canonical_json(body))
    return body


def lock_to_json(lock: dict[str, Any]) -> str:
    return json.dumps(lock, sort_keys=True, ensure_ascii=False, indent=2) + "\n"


def write_atomic(path: str | Path, text: str) -> None:
    """Write next to the target, fsync, then os.replace so a reader never sees a half file."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    temp = target.with_name(f"{target.name}.{os.getpid()}.tmp")
    try:
        with temp.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, target)
    except OSError:
        temp.unlink(missing_ok=True)
        raise


def load_lock(path: str | Path) -> dict[str, Any]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schema") != LOCK_SCHEMA:
        raise ValueError(f"not an {LOCK_SCHEMA} lock file")
    for key in ("files", "graph", "seal"):
        if key not in data:
            raise ValueError(f"malformed lock file: missing {key}")
    body = {k: v for k, v in data.items() if k != "seal"}
    if sha256_hex(canonical_json(body)) != data["seal"]:
        raise ValueError("lock file seal mismatch: the file was edited after it was written")
    if not isinstance(data["files"], dict) or not isinstance(data["graph"], dict):
        raise ValueError("malformed lock file")
    return data


def _level_rank(name: str | None) -> int:
    return -1 if name is None else SEVERITIES.index(name)


def verify_lock(
    root: str | Path, lock: dict[str, Any], allowed_hosts: frozenset[str] = frozenset(),
    strict_launchers: bool = False,
) -> tuple[DiffResult, dict[str, Any], CapabilityGraph]:
    """Compare the tree with the lock: policy result, file-drift table and the fresh graph."""
    snap = take_snapshot(root, allowed_hosts, strict_launchers)
    old_files: dict[str, dict[str, Any]] = lock["files"]
    old_graph: dict[str, Any] = lock["graph"]
    old_levels: dict[str, str | None] = old_graph.get("capability_levels", {})
    old_keys = set(old_graph.get("finding_keys", []))

    added = sorted(set(snap.files) - set(old_files))
    removed = sorted(set(old_files) - set(snap.files))
    changed: list[dict[str, Any]] = []
    rugpulls: list[tuple[str, str]] = []
    for rel in sorted(set(snap.files) & set(old_files)):
        before, after = old_files[rel], snap.files[rel]
        if before.get("sha256") == after["sha256"]:
            continue
        gained = [
            cap for cap in CAPABILITIES
            if cap in BLOCKING_CAPABILITIES
            and _level_rank(before.get("capabilities", {}).get(cap)) < MEDIUM
            <= _level_rank(after["capabilities"].get(cap))
        ]
        changed.append({"path": rel, "old_sha256": before.get("sha256"), "new_sha256": after["sha256"],
                        "new_capabilities": gained})
        rugpulls.extend((rel, cap) for cap in gained)

    new_findings = [f for f in snap.graph.findings if f.key not in old_keys]
    if strict_launchers:
        # An unpinned launcher blocks under the strict policy even when it was already present at lock time.
        new_findings.extend(f for f in snap.graph.findings
                            if f.rule_id in UNPINNED_RULES and f.key in old_keys)
    old_tools = old_graph.get("mcp_tools", {})
    for tool, digest in snap.graph.mcp_tools.items():
        if tool in old_tools and old_tools[tool] != digest:
            new_findings.append(Finding("AEGIS-MCP-RUGPULL", "high", None,
                                        "MCP tool definition changed since the locked version", "mcp.json", 1,
                                        f"{tool} definition changed"))
    creeps = tuple(
        cap for cap in CAPABILITIES
        if cap in BLOCKING_CAPABILITIES and _level_rank(old_levels.get(cap)) < MEDIUM <= snap.graph.level(cap)
    )

    reasons = [f"Capability creep: {cap} {old_levels.get(cap) or 'none'} -> "
               f"{snap.graph.max_severity(cap) or 'none'}" for cap in creeps]
    reasons.extend(f"Rug-pull: {rel} changed and gained {cap}" for rel, cap in rugpulls)
    reasons.extend(f"New critical finding {f.rule_id}: {f.evidence}"
                   for f in new_findings if f.severity == "critical")
    drift = bool(added or removed or changed)
    if creeps or rugpulls or any(f.severity == "critical" for f in new_findings):
        verdict = BLOCK_PR
    elif drift or any(f.rank >= MEDIUM for f in new_findings):
        verdict = WARN
        reasons.extend(f"New {f.severity} finding {f.rule_id}: {f.evidence}"
                       for f in new_findings if f.rank >= MEDIUM)
        if drift and not reasons:
            reasons.append("Files drifted from the lock without gaining a capability")
    else:
        verdict = ALLOW
    delta = tuple((cap, old_levels.get(cap) or "none", snap.graph.max_severity(cap) or "none")
                  for cap in CAPABILITIES)
    ordered = tuple(sorted(new_findings, key=lambda f: (-f.rank, f.path, f.line, f.rule_id, f.evidence)))
    result = DiffResult(str(lock.get("subject", "lock")), snap.graph.label, verdict, creeps, ordered,
                        len(old_keys - {f.key for f in snap.graph.findings}), tuple(reasons), delta)
    table = {"added": added, "removed": removed, "changed": changed,
             "unchanged": len(set(snap.files) & set(old_files)) - len(changed)}
    return result, table, snap.graph
