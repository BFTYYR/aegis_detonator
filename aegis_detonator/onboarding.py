"""``aegis init`` (30-second repository setup) and ``aegis doctor`` (deterministic self-check).

``init`` is a dry run unless ``--apply`` is given. It never overwrites an existing file unless
``--force-overwrite`` is given, and it refuses to write anything when the target tree is ``BLOCK_PR``.
Nothing here executes scanned content.
"""

from __future__ import annotations

import ast
import json
import sys
from pathlib import Path
from typing import Any

from .allowlist import ALLOW_NAME, ALLOW_SCHEMA
from .demo import run_self_demo
from .lockfile import LOCK_NAME, build_lock, lock_to_json, write_atomic
from .models import BLOCK_PR, TOOL_NAME, TOOL_VERSION, canonical_json, sha256_hex
from .scanners import scan_path

WORKFLOW_PATH = ".github/workflows/aegis-gate.yml"
GOLDEN_SEAL = "216991f8f6a062bded37048b7099b05f05482d4364e83cf04dc764f2ef30224c"
_CAPS = ("fs_read_sensitive", "fs_write", "process_exec", "network_egress", "env_secret_access", "install_hooks",
         "prompt_injection_signals")
GOLDEN_BODY: dict[str, Any] = {
    "schema": "aegis.lock/1",
    "tool_version": "1.2.0",
    "subject": "demo",
    "files": {"SKILL.md": {"sha256": "a" * 64, "size": 3, "capabilities": {}}},
    "graph": {"capability_levels": dict.fromkeys(_CAPS), "finding_keys": [], "mcp_tools": {}, "verdict": "ALLOW"},
}

WORKFLOW = """# Aegis gate: blocks a pull request whose files gained a capability since aegis.lock.json was approved.
# Vendor the aegis_detonator/ folder (standard library only) next to this repository root.
name: aegis-gate

on:
  pull_request:

permissions:
  contents: read

jobs:
  verify-lock:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: '3.12'
      - name: Verify the lock and write the pull-request summary
        run: |
          python -B -m aegis_detonator verify-lock . --lock aegis.lock.json \\
            --format pr-markdown >> "$GITHUB_STEP_SUMMARY"
"""


def allow_template() -> str:
    return json.dumps({"schema": ALLOW_SCHEMA, "entries": []}, indent=2) + "\n"


def _plan(target: Path, force: bool) -> list[dict[str, str]]:
    plan = []
    for rel in (LOCK_NAME, WORKFLOW_PATH, ALLOW_NAME):
        exists = (target / rel).exists()
        action = "overwrite" if exists and force else "skip-exists" if exists else "create"
        plan.append({"path": rel, "action": action})
    return plan


def run_init(target: str | Path, *, apply: bool = False, force: bool = False) -> dict[str, Any]:
    """Scan the target and (only with ``apply``) write the three standard files. Returns the report."""
    root = Path(target)
    if not root.is_dir():
        raise ValueError(f"init target is not a directory: {root}")
    graph = scan_path(root)
    verdict = graph.verdict
    plan = _plan(root, force)
    report: dict[str, Any] = {
        "target": str(root), "mode": "apply" if apply else "dry-run", "verdict": verdict,
        "findings": len(graph.findings), "plan": plan, "written": [], "refused": False,
    }
    if verdict == BLOCK_PR:
        report["refused"] = True
        report["reason"] = "target verdict is BLOCK_PR: no lock is written and nothing is created"
        return report
    if not apply:
        return report
    contents = {WORKFLOW_PATH: WORKFLOW, ALLOW_NAME: allow_template()}
    for item in plan:
        if item["action"] == "skip-exists":
            continue
        rel = item["path"]
        text = lock_to_json(build_lock(root)) if rel == LOCK_NAME else contents[rel]
        write_atomic(root / rel, text)
        report["written"].append(rel)
    return report


def _external_imports() -> list[str]:
    """Top-level imports of the package that are neither standard library nor the package itself."""
    stdlib = set(sys.stdlib_module_names)
    outside: set[str] = set()
    for path in sorted(Path(__file__).parent.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [alias.name.split(".")[0] for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module.split(".")[0]]
            outside.update(n for n in names if n not in stdlib and n != "aegis_detonator")
    return sorted(outside)


def run_doctor() -> dict[str, Any]:
    """Deterministic self-check: interpreter, zero dependencies, lock schema golden vector, built-in demo."""
    python_ok = sys.version_info >= (3, 12)
    external = _external_imports()
    seal = sha256_hex(canonical_json(GOLDEN_BODY))
    demo = run_self_demo()
    checks = {
        "python": {"version": ".".join(str(p) for p in sys.version_info[:3]), "ok": python_ok},
        "dependencies": {"external": external, "ok": not external},
        "lock_schema_v1": {"golden_seal": GOLDEN_SEAL, "computed_seal": seal, "ok": seal == GOLDEN_SEAL},
        "self_demo": {"cases": len(demo["cases"]), "passed": sum(1 for c in demo["cases"] if c["ok"]),
                      "ok": bool(demo["all_ok"])},
    }
    return {"tool": TOOL_NAME, "tool_version": TOOL_VERSION, "ok": all(c["ok"] for c in checks.values()),
            "checks": checks}
