"""v1.6.1: one-line (minified) package-lock.json above 64 KB is parsed, not reported as a resource cap."""

from __future__ import annotations

import json

import pytest

from aegis_detonator import lock_scanners
from aegis_detonator.demo import write_tree
from aegis_detonator.models import ALLOW, BLOCK_PR
from aegis_detonator.scanners import scan_path

SHA512 = "sha512-" + "B" * 86 + "=="


def _package(name: str, **over) -> dict:
    entry = {"version": "1.0.0", "resolved": f"https://registry.npmjs.org/{name}/-/{name}-1.0.0.tgz",
             "integrity": SHA512, "license": "MIT"}
    entry.update(over)
    return entry


def _minified(extra: dict[str, dict] | None = None, count: int = 700) -> str:
    packages = {"": {"name": "demo", "version": "1.0.0"}}
    for i in range(count):
        packages[f"node_modules/library-number-{i}"] = _package(f"library-number-{i}")
    packages.update(extra or {})
    text = json.dumps({"name": "demo", "lockfileVersion": 3, "packages": packages}, separators=(",", ":"))
    assert "\n" not in text
    return text


def _rules(graph):
    return {f.rule_id for f in graph.findings}


def test_clean_single_line_lockfile_over_100kb_is_allowed(tmp_path):
    text = _minified()
    assert len(text.encode()) > 100 * 1024 > lock_scanners.MAX_LINE_BYTES
    graph = scan_path(write_tree(tmp_path / "t", {"package-lock.json": text}))
    assert graph.verdict == ALLOW and graph.findings == []
    with_newline = scan_path(write_tree(tmp_path / "n", {"package-lock.json": text + "\n"}))
    assert with_newline.verdict == ALLOW and with_newline.findings == []


@pytest.mark.parametrize(("extra", "rule"), [
    ({"node_modules/evil": _package("evil", resolved="http://registry.npmjs.org/evil/-/evil-1.0.0.tgz")},
     "AEGIS-LOCK-RESOLVED-HOST"),
    ({"node_modules/evil": _package("evil", resolved="https://evil.example/evil.tgz")}, "AEGIS-LOCK-RESOLVED-HOST"),
    ({"node_modules/lodahs": _package("lodahs")}, "AEGIS-SLOPSQUAT"),
    ({"node_modules/tool": _package("tool", resolved="git+https://github.com/o/tool.git#main")},
     "AEGIS-LOCK-GIT-UNPINNED"),
    ({"node_modules/tool": {k: v for k, v in _package("tool").items() if k != "integrity"}},
     "AEGIS-LOCK-INTEGRITY-MISSING"),
])
def test_malicious_single_line_lockfile_blocks(tmp_path, extra, rule):
    graph = scan_path(write_tree(tmp_path / "t", {"package-lock.json": _minified(extra)}))
    assert graph.verdict == BLOCK_PR and rule in _rules(graph) and "AEGIS-RESOURCE-CAP" not in _rules(graph)


def test_minified_v1_nested_dependencies_are_walked(tmp_path):
    nested = {"lockfileVersion": 1, "dependencies": {"ok": {**_package("ok"), "dependencies": {
        "expres": _package("expres", resolved="https://evil.example/e.tgz")}}}}
    pad = {f"pad-{i}": _package(f"pad-{i}") for i in range(900)}
    nested["dependencies"].update(pad)
    text = json.dumps(nested, separators=(",", ":"))
    assert len(text) > lock_scanners.MAX_LINE_BYTES
    graph = scan_path(write_tree(tmp_path / "t", {"package-lock.json": text}))
    assert {"AEGIS-SLOPSQUAT", "AEGIS-LOCK-RESOLVED-HOST"} <= _rules(graph)


def test_oversized_lockfile_still_hits_the_resource_cap(tmp_path):
    big = "x" * (lock_scanners.MAX_LOCK_BYTES + 1)
    graph = scan_path(write_tree(tmp_path / "t", {"package-lock.json": big}))
    assert _rules(graph) == {"AEGIS-RESOURCE-CAP"} and len(graph.findings) == 1
    assert "4 MB" in graph.findings[0].evidence
    mini = _minified(count=900).replace('"license":"MIT"', '"license":"' + "M" * 5000 + '"', 1)
    padded = mini + " " * (lock_scanners.MAX_LOCK_BYTES + 1 - len(mini.encode()))
    assert _rules(scan_path(write_tree(tmp_path / "u", {"package-lock.json": padded}))) == {"AEGIS-RESOURCE-CAP"}


def test_minified_package_count_and_garbage_are_capped_not_crashed(tmp_path):
    many = {f"node_modules/p{i}": {"version": "1.0.0"} for i in range(lock_scanners.MAX_MINIFIED_PACKAGES + 1)}
    text = json.dumps({"lockfileVersion": 3, "packages": many}, separators=(",", ":"))
    text += " " * max(0, lock_scanners.MAX_LINE_BYTES + 1 - len(text))
    graph = scan_path(write_tree(tmp_path / "many", {"package-lock.json": text}))
    assert _rules(graph) == {"AEGIS-RESOURCE-CAP"} and "10000 packages" in graph.findings[0].evidence
    for name, junk in (("garbage", "{" + "a" * (lock_scanners.MAX_LINE_BYTES + 5)),
                       ("deep", "[" * 100_000 + "]" * 100_000), ("scalar", "1" + " " * lock_scanners.MAX_LINE_BYTES)):
        graph = scan_path(write_tree(tmp_path / name, {"package-lock.json": junk}))
        assert _rules(graph) == {"AEGIS-RESOURCE-CAP"}
