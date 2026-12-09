import html
import json
import re

from aegis_detonator.demo import MCP_V1, MCP_V2, POISONED_SKILL, write_tree
from aegis_detonator.diff_engine import diff_graphs
from aegis_detonator.reporters import (
    diff_payload,
    html_violations,
    scan_payload,
    seal_of,
    to_html,
    to_sarif,
    to_text,
    validate_sarif,
)
from aegis_detonator.scanners import scan_path


def poisoned_payload(tmp_path):
    return scan_payload(scan_path(write_tree(tmp_path, POISONED_SKILL)))


def test_sarif_is_valid_and_maps_every_finding(tmp_path):
    payload = poisoned_payload(tmp_path)
    sarif = to_sarif(payload)
    assert validate_sarif(sarif) == []
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert len(run["results"]) == len(payload["findings"]) > 0
    assert {r["level"] for r in run["results"]} <= {"error", "warning", "note"}
    assert any(r["level"] == "error" for r in run["results"])
    assert run["properties"]["verdict"] == "BLOCK_PR"
    assert json.loads(json.dumps(sarif)) == sarif


def test_sarif_validator_rejects_broken_documents(tmp_path):
    good = to_sarif(poisoned_payload(tmp_path))
    broken_version = {**good, "version": "2.0.0"}
    assert any("version" in p for p in validate_sarif(broken_version))
    no_line = json.loads(json.dumps(good))
    del no_line["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]
    assert any("startLine" in p for p in validate_sarif(no_line))
    bad_index = json.loads(json.dumps(good))
    bad_index["runs"][0]["results"][0]["ruleIndex"] = 999
    assert any("ruleIndex" in p for p in validate_sarif(bad_index))
    assert validate_sarif([]) == ["document must be an object"]
    assert validate_sarif({"version": "2.1.0", "runs": []})


def test_html_report_has_no_cdn_script_inline_style_or_handlers(tmp_path):
    document = to_html(poisoned_payload(tmp_path))
    assert html_violations(document) == []
    lowered = document.lower()
    for forbidden in ("<script", "<link", "innerhtml", "@import", "url(", "cdn."):
        assert forbidden not in lowered, forbidden
    assert not re.search(r"<[^>]+\sstyle\s*=", document)
    assert "@page{size:A4" in document and "font-variant-numeric:tabular-nums" in document
    assert 'href="#aegis-payload"' in document and 'id="aegis-payload"' in document


def test_html_seal_matches_the_embedded_payload(tmp_path):
    payload = poisoned_payload(tmp_path)
    document = to_html(payload)
    meta = re.search(r'name="aegis-seal-sha256" content="([0-9a-f]{64})"', document)
    embedded = re.search(r'<pre class="payload" id="aegis-payload">(.*?)</pre>', document, re.DOTALL)
    assert meta and embedded
    import hashlib

    recomputed = hashlib.sha256(html.unescape(embedded.group(1)).encode("utf-8")).hexdigest()
    assert recomputed == meta.group(1) == seal_of(payload)
    assert json.loads(html.unescape(embedded.group(1))) == payload


def test_tampering_changes_the_seal(tmp_path):
    payload = poisoned_payload(tmp_path)
    tampered = json.loads(json.dumps(payload))
    tampered["verdict"] = "ALLOW"
    assert seal_of(tampered) != seal_of(payload)


def test_hostile_evidence_is_escaped(tmp_path):
    payload = poisoned_payload(tmp_path)
    payload["findings"][0]["evidence"] = '<script>alert(1)</script><img src=x onerror="1">'
    document = to_html(payload)
    assert html_violations(document) == []
    assert "<script>alert" not in document and "&lt;script&gt;" in document


def test_html_violations_detects_each_class_of_problem():
    cases = {
        "<script>1</script>": "forbidden tag",
        '<div style="color:red">x</div>': "inline style",
        '<link rel="stylesheet" href="https://cdn.example/a.css">': "forbidden tag",
        "<style>@import url(x.css);</style>": "external",
        '<a href="https://example.com">x</a>': "external resource",
        '<p onclick="x()">x</p>': "event handler",
    }
    for markup, label in cases.items():
        assert any(label in p for p in html_violations(markup)), markup


def test_empty_report_renders_and_is_deterministic(tmp_path):
    payload = scan_payload(scan_path(write_tree(tmp_path, {"note.txt": "hello"})))
    document = to_html(payload)
    assert "No findings." in document and "VERDICT: ALLOW" in document
    assert document == to_html(payload)
    assert html_violations(document) == []


def test_diff_payload_carries_delta_and_reasons(tmp_path):
    old = scan_path(write_tree(tmp_path / "a", {"mcp.json": MCP_V1}), label="v1")
    new = scan_path(write_tree(tmp_path / "b", {"mcp.json": MCP_V2}), label="v2")
    payload = diff_payload(old, new, diff_graphs(old, new))
    assert payload["kind"] == "diff" and payload["subject"] == "v1 -> v2"
    assert payload["verdict"] == "BLOCK_PR" and payload["reasons"]
    assert {row["capability"] for row in payload["delta"]} >= {"network_egress", "install_hooks"}
    document = to_html(payload)
    assert "Capability delta" in document and html_violations(document) == []
    assert "seal-sha256" in to_text(payload)
