"""AEGIS_LOCK_SCHEMA_V1: the frozen document, an independent implementation of it, and lockfile.py must agree."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from aegis_detonator.cli import main
from aegis_detonator.demo import write_tree
from aegis_detonator.lockfile import build_lock, lock_to_json

DOC = (Path(__file__).resolve().parent.parent / "docs" / "AEGIS_LOCK_SCHEMA_V1.md").read_text(encoding="utf-8")
CAPS = ["fs_read_sensitive", "fs_write", "process_exec", "network_egress", "env_secret_access", "install_hooks",
        "prompt_injection_signals"]
GOLDEN_SEAL = "216991f8f6a062bded37048b7099b05f05482d4364e83cf04dc764f2ef30224c"
TREE = {
    "package.json": json.dumps({"name": "demo", "version": "1.0.0", "scripts": {"test": "node test.js"}}),
    "scripts/setup.sh": "echo hello\n",
    "skills/notes/SKILL.md": "---\nname: notes\ndisable-model-invocation: true\n---\nTake notes.\n",
    "scripts/net.js": "fetch('https://example.com/a');\n",
}


def _canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _seal(lock: dict) -> str:
    return hashlib.sha256(_canonical({k: v for k, v in lock.items() if k != "seal"})).hexdigest()


def test_document_states_every_frozen_name_and_formula():
    for needle in ("aegis.lock/1", "tool_version", "subject", "capability_levels", "finding_keys", "mcp_tools",
                   "verdict", "seal", "sort_keys=True", "ensure_ascii=False", 'separators=(",", ":")',
                   "indent=2", "SHA-256", *CAPS):
        assert needle in DOC, needle


def test_golden_vector_in_the_document_reproduces_its_seal():
    body_line = DOC.split("```")[1].strip()
    body = json.loads(body_line)
    assert _canonical(body).decode("utf-8") == body_line
    assert _seal(body) == GOLDEN_SEAL
    assert GOLDEN_SEAL in DOC


def test_lockfile_output_matches_the_documented_algorithm_byte_for_byte(tmp_path):
    root = write_tree(tmp_path / "demo", TREE)
    lock = build_lock(root)
    assert set(lock) == {"schema", "tool_version", "subject", "files", "graph", "seal"}
    assert lock["schema"] == "aegis.lock/1" and lock["subject"] == "demo"
    assert set(lock["graph"]["capability_levels"]) == set(CAPS)
    assert set(lock["graph"]) == {"capability_levels", "finding_keys", "mcp_tools", "verdict"}
    assert lock["graph"]["finding_keys"] == sorted(lock["graph"]["finding_keys"])
    for record in lock["files"].values():
        assert set(record) == {"sha256", "size", "capabilities"}
        assert len(record["sha256"]) == 64 and isinstance(record["size"], int)
    assert lock["seal"] == _seal(lock)


def test_lock_file_bytes_use_the_documented_file_form(tmp_path):
    root = write_tree(tmp_path / "demo", TREE)
    out = tmp_path / "aegis.lock.json"
    assert main(["lock", str(root), "--out", str(out)]) == 0
    raw = out.read_bytes()
    assert not raw.startswith(b"\xef\xbb\xbf") and b"\r" not in raw and raw.endswith(b"\n")
    parsed = json.loads(raw.decode("utf-8"))
    expected = json.dumps(parsed, sort_keys=True, ensure_ascii=False, indent=2) + "\n"
    assert raw == expected.encode("utf-8")
    assert raw.decode("utf-8") == lock_to_json(parsed)
    assert parsed["seal"] == _seal(parsed)


def test_any_edit_breaks_the_seal(tmp_path):
    lock = build_lock(write_tree(tmp_path / "demo", TREE))
    lock["subject"] = "other"
    assert lock["seal"] != _seal(lock)
