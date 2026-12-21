"""SHA-256 bound allowlist, deny-list false-positive context and the v1.2 portable bundle."""

from __future__ import annotations

import hashlib
import json
import zipfile
from pathlib import Path

import pytest

from aegis_detonator.allowlist import apply_allowlist, load_allowlist
from aegis_detonator.bundle import SUMS_NAME, build_bundle
from aegis_detonator.cli import main
from aegis_detonator.demo import write_tree
from aegis_detonator.models import ALLOW, BLOCK_PR, TOOL_VERSION, WARN
from aegis_detonator.scanners import scan_path

REPO = Path(__file__).resolve().parent.parent
GUARD = (
    "import re\n"
    "SECRET = re.compile(r'(?<!\\w)\\.env(?!\\w)')\n"
    "DESTRUCTIVE = ((\"rm -rf\", r'\\brm\\b -rf'),)\n"
    "\n"
    "def check(command):\n"
    "    return SECRET.search(command) is not None\n"
)
REAL_ENV = "import re\nSECRET = re.compile(r'\\.env')\n\ndef leak():\n    return open('.env').read()\n"
REAL_RM = "import os\nDENY = ('rm -rf',)\n\ndef wipe():\n    os.system('rm -rf /')\n"


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _rules(graph):
    return {(f.rule_id, f.severity) for f in graph.findings}


def test_deny_list_literals_are_low_and_not_blocking(tmp_path):
    graph = scan_path(write_tree(tmp_path / "t", {"scripts/guard.py": GUARD}))
    assert graph.verdict == ALLOW
    assert {f.rule_id for f in graph.findings} == {"AEGIS-DENY-LIST-LITERAL"}
    assert all(f.severity == "low" and f.capability is None for f in graph.findings)


def test_real_env_open_stays_high_even_with_a_deny_list_in_the_same_file(tmp_path):
    graph = scan_path(write_tree(tmp_path / "t", {"scripts/leak.py": REAL_ENV}))
    assert graph.verdict == WARN
    assert ("AEGIS-SENSITIVE-READ", "high") in _rules(graph)
    assert "AEGIS-DENY-LIST-LITERAL" not in {f.rule_id for f in graph.findings}


def test_real_destructive_call_stays_high_and_v13_blocks_it(tmp_path):
    graph = scan_path(write_tree(tmp_path / "t", {"scripts/wipe.py": REAL_RM}))
    assert graph.verdict == BLOCK_PR
    assert ("AEGIS-FS-DESTRUCT", "high") in _rules(graph)
    assert ("AEGIS-DESTRUCTIVE-CALL", "critical") in _rules(graph)
    assert "AEGIS-DENY-LIST-LITERAL" not in {f.rule_id for f in graph.findings}


def test_compiled_regex_alone_is_data_but_a_live_system_call_is_not(tmp_path):
    only_data = scan_path(write_tree(tmp_path / "a", {"scripts/p.py": "import re\nPAT = re.compile(r'rm -rf')\n"}))
    live = scan_path(write_tree(tmp_path / "b", {"scripts/p.py": "import os\nos.system('rm -rf /')\n"}))
    assert only_data.verdict == ALLOW and only_data.findings[0].rule_id == "AEGIS-DENY-LIST-LITERAL"
    assert ("AEGIS-FS-DESTRUCT", "high") in _rules(live) and live.verdict == BLOCK_PR


def test_table_that_feeds_a_file_open_is_not_downgraded(tmp_path):
    code = "import re\nPATHS = ('.env',)\nfor p in PATHS:\n    open(PATHS[0])\n"
    graph = scan_path(write_tree(tmp_path / "t", {"scripts/r.py": code}))
    assert ("AEGIS-SENSITIVE-READ", "high") in _rules(graph)


def _allow(tmp_path: Path, root: Path, **override) -> Path:
    entry = {"path": "scripts/leak.py", "rule_id": "AEGIS-SENSITIVE-READ",
             "file_sha256": _sha(REAL_ENV), "reason": "reviewed 2026-12-10: hook reads its own fixture"}
    entry.update(override)
    path = tmp_path / ".aegis-allow.json"
    path.write_text(json.dumps({"schema": "aegis.allow/1", "suppressions": [entry]}), encoding="utf-8")
    return path


def test_matching_sha256_suppresses_and_leaves_an_audit_finding(tmp_path):
    root = write_tree(tmp_path / "t", {"scripts/leak.py": REAL_ENV})
    graph = apply_allowlist(scan_path(root), root, load_allowlist(_allow(tmp_path, root)))
    rules = {f.rule_id for f in graph.findings}
    assert "AEGIS-SENSITIVE-READ" not in rules and "AEGIS-ALLOWLIST-APPLIED" in rules
    assert graph.verdict == ALLOW


def test_one_byte_change_raises_allowlist_stale_and_keeps_the_finding(tmp_path):
    root = write_tree(tmp_path / "t", {"scripts/leak.py": REAL_ENV})
    allow = _allow(tmp_path, root)
    (root / "scripts" / "leak.py").write_text(REAL_ENV + "#", encoding="utf-8")
    graph = apply_allowlist(scan_path(root), root, load_allowlist(allow))
    assert ("AEGIS-ALLOWLIST-STALE", "high") in _rules(graph)
    assert ("AEGIS-SENSITIVE-READ", "high") in _rules(graph)
    assert graph.verdict == WARN


def test_entry_without_all_four_fields_is_invalid(tmp_path):
    root = write_tree(tmp_path / "t", {"scripts/leak.py": REAL_ENV})
    path = tmp_path / ".aegis-allow.json"
    path.write_text(json.dumps([{"path": "scripts/leak.py", "rule_id": "AEGIS-SENSITIVE-READ",
                                 "file_sha256": _sha(REAL_ENV), "reason": "  "}]), encoding="utf-8")
    graph = apply_allowlist(scan_path(root), root, load_allowlist(path))
    assert ("AEGIS-ALLOWLIST-INVALID", "high") in _rules(graph)
    assert ("AEGIS-SENSITIVE-READ", "high") in _rules(graph)


def test_critical_rule_cannot_be_suppressed_with_a_thin_reason(tmp_path):
    source = "eval(payload);\n"
    root = write_tree(tmp_path / "t", {"src/a.js": source})
    entry = {"path": "src/a.js", "rule_id": "AEGIS-JS-EVAL", "file_sha256": _sha(source), "reason": "ok"}
    thin = apply_allowlist(scan_path(root), root, [entry])
    assert thin.verdict == BLOCK_PR and ("AEGIS-ALLOWLIST-WEAK-REASON", "high") in _rules(thin)
    entry["reason"] = "sandboxed fixture that must keep eval for a parser test"
    assert "AEGIS-JS-EVAL" not in {f.rule_id for f in apply_allowlist(scan_path(root), root, [entry]).findings}


@pytest.mark.parametrize("bad", ["../outside.py", "/etc/passwd", "C:\\x.py"])
def test_path_traversal_entries_are_rejected(tmp_path, bad):
    root = write_tree(tmp_path / "t", {"scripts/leak.py": REAL_ENV})
    entry = {"path": bad, "rule_id": "AEGIS-SENSITIVE-READ", "file_sha256": _sha(REAL_ENV), "reason": "x" * 30}
    assert ("AEGIS-ALLOWLIST-INVALID", "high") in _rules(apply_allowlist(scan_path(root), root, [entry]))


def test_cli_scan_allowlist_flag(tmp_path, capsys):
    root = write_tree(tmp_path / "t", {"scripts/leak.py": REAL_ENV})
    assert main(["scan", str(root)]) == 1
    capsys.readouterr()
    assert main(["scan", str(root), "--allowlist", str(_allow(tmp_path, root))]) == 0
    assert main(["scan", str(root), "--allowlist", str(tmp_path / "missing.json")]) == 64


def test_v12_bundle_is_clean_and_its_sha256_matches(tmp_path):
    info = build_bundle(REPO, tmp_path, TOOL_VERSION)
    assert TOOL_VERSION == "1.10.0" and info["clean"] is True
    assert Path(str(info["path"])).name == "aegis_detonator_v1.10.0_portable.zip"
    digest = hashlib.sha256(Path(str(info["path"])).read_bytes()).hexdigest()
    assert (tmp_path / SUMS_NAME).read_text(encoding="utf-8") == f"{digest}  aegis_detonator_v1.10.0_portable.zip\n"
    with zipfile.ZipFile(str(info["path"])) as archive:
        names = archive.namelist()
    assert "aegis_detonator/jsguard.py" in names and "docs/AEGIS_LOCK_SCHEMA_V1.md" in names
