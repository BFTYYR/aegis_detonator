"""SARIF 2.1.0, JSON payload, text and sealed A4 HTML report writers."""

from __future__ import annotations

import html
import re
from html.parser import HTMLParser
from typing import Any

from .diff_engine import DiffResult
from .models import (
    CAPABILITIES,
    SEVERITIES,
    TOOL_NAME,
    TOOL_VERSION,
    CapabilityGraph,
    canonical_json,
    sha256_hex,
)
from .owasp_asi import SECURITY_SEVERITY, asi_of, asi_summary

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def scan_payload(graph: CapabilityGraph, kind: str = "scan") -> dict[str, Any]:
    return {
        "tool": TOOL_NAME,
        "tool_version": TOOL_VERSION,
        "kind": kind,
        "subject": graph.label,
        "verdict": graph.verdict,
        "capabilities": {
            cap: {
                "findings": sum(1 for f in graph.findings if f.capability == cap),
                "max_severity": graph.max_severity(cap),
            }
            for cap in CAPABILITIES
        },
        "findings": [f.to_dict() for f in graph.findings],
        "owasp_asi": asi_summary([f.to_dict() for f in graph.findings]),
        "reasons": [f"{f.severity} {f.rule_id}: {f.evidence}" for f in graph.findings
                    if f.severity == "critical"],
        "delta": [],
    }


def diff_payload(old: CapabilityGraph, new: CapabilityGraph, result: DiffResult) -> dict[str, Any]:
    payload = scan_payload(new, kind="diff")
    payload.update(
        subject=f"{result.old_label} -> {result.new_label}",
        verdict=result.verdict,
        findings=[f.to_dict() for f in result.new_findings],
        owasp_asi=asi_summary([f.to_dict() for f in result.new_findings]),
        reasons=list(result.reasons),
        delta=[{"capability": c, "old": o, "new": n} for c, o, n in result.delta],
    )
    return payload


def lock_payload(graph: CapabilityGraph, result: DiffResult, table: dict[str, Any]) -> dict[str, Any]:
    payload = scan_payload(graph, kind="verify-lock")
    payload.update(
        subject=f"{result.old_label} -> {result.new_label}",
        verdict=result.verdict,
        findings=[f.to_dict() for f in result.new_findings],
        owasp_asi=asi_summary([f.to_dict() for f in result.new_findings]),
        reasons=list(result.reasons),
        delta=[{"capability": c, "old": o, "new": n} for c, o, n in result.delta],
        lock=table,
    )
    return payload


def seal_of(payload: dict[str, Any]) -> str:
    return sha256_hex(canonical_json(payload))


def _drift_rows(table: dict[str, Any]) -> list[tuple[str, str, str]]:
    rows = [("added", path, "-") for path in table["added"]]
    rows.extend(("removed", path, "-") for path in table["removed"])
    for item in table["changed"]:
        gained = ", ".join(item["new_capabilities"]) or "same capabilities"
        rows.append(("changed", item["path"], gained))
    return rows


def _cell(value: object) -> str:
    """Attacker-controlled text goes in a code span with no pipes, backticks or line breaks."""
    text = " ".join(str(value).split()).replace("`", "'").replace("|", "\\|")
    return f"`{text}`" if text else "-"


_BADGE = {"ALLOW": "\U0001f7e2 **ALLOW**", "WARN": "\U0001f7e1 **WARN**", "BLOCK_PR": "\U0001f534 **BLOCK_PR**"}


def to_pr_markdown(payload: dict[str, Any], top: int = 5) -> str:
    """GitHub pull-request comment: verdict badge, capability diff, top findings, seal."""
    seal = seal_of(payload)
    lines = [f"## {_BADGE[payload['verdict']]} {TOOL_NAME} {payload['kind']}", "",
             f"Subject: {_cell(payload['subject'])}", "", "### Capability Diff", "",
             "| Capability | Before | After | Findings |", "| --- | --- | --- | --- |"]
    delta = {row["capability"]: row for row in payload["delta"]}
    for cap in CAPABILITIES:
        info = payload["capabilities"][cap]
        after = str(info["max_severity"] or "none")
        before = delta[cap]["old"] if cap in delta else "-"
        lines.append(f"| `{cap}` | {before} | {after} | {int(info['findings'])} |")
    if payload.get("owasp_asi"):
        lines += ["", "### OWASP Agentic 2026 (ASI01-ASI10)", "", "| Code | Category | Findings | Max severity |",
                  "| --- | --- | --- | --- |"]
        for code, row in payload["owasp_asi"].items():
            worst = row["max_severity"] or "none"
            lines.append(f"| **OWASP-{code}** | {row['name']} | {int(row['findings'])} | {worst} |")
    if payload.get("lock"):
        rows = _drift_rows(payload["lock"])
        if rows:
            lines += ["", "### File drift vs lock", "", "| Change | File | Gained |", "| --- | --- | --- |"]
            lines.extend(f"| {kind} | {_cell(path)} | {gained} |" for kind, path, gained in rows)
    if payload["reasons"]:
        lines += ["", "### Reasons", ""]
        lines.extend(f"- {_cell(reason)}" for reason in payload["reasons"][:top])
    lines += ["", f"### Top {top} findings", ""]
    ranked = sorted(payload["findings"], key=lambda f: (-SEVERITIES.index(f["severity"]), f["path"], f["line"]))
    if not ranked:
        lines.append("No findings.")
    for item in ranked[:top]:
        lines.append(f"- **{item['severity']}** `{item['rule_id']}` {_cell(item['path'] + ':' + str(item['line']))}"
                     f" {_cell(item['evidence'])}")
    lines += ["", f"SHA-256 seal: `{seal}`",
              f"Findings: {len(payload['findings'])} - scanner executed 0 processes.", ""]
    return "\n".join(lines)


def to_text(payload: dict[str, Any]) -> str:
    lines = [f"{TOOL_NAME} {payload['kind']}: {payload['subject']}", f"VERDICT: {payload['verdict']}"]
    lines.extend(f"  reason: {reason}" for reason in payload["reasons"])
    if payload.get("lock"):
        lines.extend(f"  drift {kind:<8} {path}  [{gained}]" for kind, path, gained in _drift_rows(payload["lock"]))
    for item in payload["findings"]:
        lines.append(
            f"  [{item['severity']}] {item['rule_id']} {item['path']}:{item['line']} {item['evidence']}"
        )
    lines.append(f"seal-sha256: {seal_of(payload)}")
    return "\n".join(lines) + "\n"


def to_sarif(payload: dict[str, Any]) -> dict[str, Any]:
    rules: list[dict[str, Any]] = []
    index: dict[str, int] = {}
    results: list[dict[str, Any]] = []
    for item in payload["findings"]:
        rule_id = item["rule_id"]
        level = _SARIF_LEVEL[item["severity"]]
        if rule_id not in index:
            index[rule_id] = len(rules)
            rules.append({
                "id": rule_id,
                "shortDescription": {"text": item["message"]},
                "defaultConfiguration": {"level": level},
                "properties": {
                    "capability": item["capability"] or "none",
                    "tags": [f"OWASP-{code}" for code in asi_of(rule_id)],
                    "security-severity": SECURITY_SEVERITY[item["severity"]],
                },
            })
        results.append({
            "ruleId": rule_id,
            "ruleIndex": index[rule_id],
            "level": level,
            "message": {"text": f"{item['message']}: {item['evidence']}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": item["path"], "uriBaseId": "%SRCROOT%"},
                    "region": {"startLine": max(1, int(item["line"]))},
                }
            }],
            "partialFingerprints": {
                "aegisKey/v1": sha256_hex(f"{rule_id}|{item['path']}|{item['evidence']}")[:32]
            },
        })
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": TOOL_NAME, "version": TOOL_VERSION, "rules": rules}},
            "results": results,
            "invocations": [{"executionSuccessful": True}],
            "properties": {"verdict": payload["verdict"], "payloadSha256": seal_of(payload)},
        }],
    }


def validate_sarif(doc: Any) -> list[str]:
    """Structural check against the required properties of the SARIF 2.1.0 schema subset we emit."""
    problems: list[str] = []
    if not isinstance(doc, dict):
        return ["document must be an object"]
    if doc.get("version") != "2.1.0":
        problems.append("version must be 2.1.0")
    if not str(doc.get("$schema", "")).endswith("sarif-2.1.0.json"):
        problems.append("$schema must reference sarif-2.1.0.json")
    runs = doc.get("runs")
    if not isinstance(runs, list) or not runs:
        return [*problems, "runs must be a non-empty array"]
    for r_idx, run in enumerate(runs):
        driver = run.get("tool", {}).get("driver", {}) if isinstance(run, dict) else {}
        if not isinstance(driver.get("name"), str) or not driver.get("name"):
            problems.append(f"runs[{r_idx}].tool.driver.name missing")
        rules = driver.get("rules", [])
        for rule in rules:
            if not isinstance(rule.get("id"), str):
                problems.append(f"runs[{r_idx}] rule without id")
        for res_idx, res in enumerate(run.get("results", [])):
            where = f"runs[{r_idx}].results[{res_idx}]"
            if not isinstance(res.get("ruleId"), str):
                problems.append(f"{where}.ruleId missing")
            if res.get("level") not in {"none", "note", "warning", "error"}:
                problems.append(f"{where}.level invalid")
            if not isinstance(res.get("message", {}).get("text"), str):
                problems.append(f"{where}.message.text missing")
            idx = res.get("ruleIndex")
            if idx is not None and (not isinstance(idx, int) or idx >= len(rules)
                                    or rules[idx].get("id") != res.get("ruleId")):
                problems.append(f"{where}.ruleIndex does not match ruleId")
            locations = res.get("locations")
            if not isinstance(locations, list) or not locations:
                problems.append(f"{where}.locations missing")
                continue
            phys = locations[0].get("physicalLocation", {})
            if not isinstance(phys.get("artifactLocation", {}).get("uri"), str):
                problems.append(f"{where} artifactLocation.uri missing")
            start = phys.get("region", {}).get("startLine")
            if not isinstance(start, int) or start < 1:
                problems.append(f"{where} region.startLine must be >= 1")
    return problems


_CSS = """@page{size:A4;margin:14mm}
*{box-sizing:border-box}
body{margin:0;padding:24px;font:10pt/1.45 "Segoe UI",Arial,sans-serif;color:#111;background:#fff;
-webkit-print-color-adjust:exact;print-color-adjust:exact}
main{max-width:182mm;margin:0 auto}
h1{font-size:18pt;margin:0 0 4px}
h2{font-size:10.5pt;margin:20px 0 6px;border-bottom:1px solid #111;padding-bottom:3px;
text-transform:uppercase;letter-spacing:.06em}
p{margin:4px 0}
.wrap{overflow-x:auto}
table{width:100%;border-collapse:collapse;table-layout:fixed;font-variant-numeric:tabular-nums}
th,td{border-bottom:1px solid #bbb;padding:4px 6px;text-align:left;vertical-align:top;overflow-wrap:anywhere}
th{font-size:8.5pt;text-transform:uppercase;letter-spacing:.05em;color:#444}
tr{break-inside:avoid}
code,pre{font-family:Consolas,"Courier New",monospace;font-size:8.5pt}
.verdict{display:inline-block;padding:3px 10px;border:2px solid;font-weight:700;letter-spacing:.04em}
.v-allow{color:#14532d;border-color:#14532d}
.v-warn{color:#7a4a00;border-color:#7a4a00}
.v-block_pr{color:#8a1111;border-color:#8a1111}
.sev-critical{color:#8a1111;font-weight:700}
.sev-high{color:#a13a00;font-weight:700}
.sev-medium{color:#7a4a00}
.sev-low{color:#444}
.num{text-align:right}
.cta{display:inline-block;min-height:44px;line-height:44px;padding:0 18px;border:2px solid #111;
color:#111;font-weight:700;text-decoration:none}
.seal{font-family:Consolas,"Courier New",monospace;font-size:8.5pt;overflow-wrap:anywhere}
pre.payload{white-space:pre-wrap;overflow-wrap:anywhere;font-size:6.5pt;color:#333;
border:1px solid #bbb;padding:6px}
@media (max-width:600px){body{padding:12px}}
"""


_TITLES = {"diff": "Security diff report", "portfolio": "Portfolio security audit"}


def to_html(payload: dict[str, Any]) -> str:
    esc = html.escape
    seal = seal_of(payload)
    verdict = str(payload["verdict"])
    parts: list[str] = [
        "<!DOCTYPE html>",
        '<html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>{esc(TOOL_NAME)} security diff report</title>",
        f'<meta name="aegis-seal-sha256" content="{seal}">',
        f"<style>{_CSS}</style></head><body><main>",
        f"<h1>{_TITLES.get(payload['kind'], 'Security capability report')}</h1>",
        f"<p>Subject: <code>{esc(str(payload['subject']))}</code></p>",
        f'<p><span class="verdict v-{esc(verdict.lower())}">VERDICT: {esc(verdict)}</span></p>',
        f"<p>Tool {esc(TOOL_NAME)} {esc(TOOL_VERSION)} &middot; kind {esc(str(payload['kind']))}</p>",
        "<h2>Capabilities</h2>",
        '<div class="wrap"><table><thead><tr><th>Capability</th><th class="num">Findings</th>'
        "<th>Max severity</th></tr></thead><tbody>",
    ]
    for cap in CAPABILITIES:
        info = payload["capabilities"][cap]
        parts.append(
            f"<tr><td><code>{esc(cap)}</code></td><td class=\"num\">{int(info['findings'])}</td>"
            f"<td>{esc(str(info['max_severity'] or 'none'))}</td></tr>"
        )
    parts.append("</tbody></table></div>")
    if payload.get("repos"):
        parts.append('<h2>Repositories</h2><div class="wrap"><table><thead><tr><th>Repository</th><th>Verdict</th>'
                     '<th class="num">Findings</th><th class="num">Critical</th></tr></thead><tbody>')
        for repo in payload["repos"]:
            parts.append(f"<tr><td><code>{esc(str(repo['name']))}</code></td><td>{esc(str(repo['verdict']))}</td>"
                         f'<td class="num">{int(repo["findings"])}</td>'
                         f'<td class="num">{int(repo["critical"])}</td></tr>')
        parts.append("</tbody></table></div>")
    if payload["delta"]:
        parts.append('<h2>Capability delta</h2><div class="wrap"><table><thead><tr><th>Capability</th>'
                     "<th>Old</th><th>New</th></tr></thead><tbody>")
        for row in payload["delta"]:
            parts.append(f"<tr><td><code>{esc(row['capability'])}</code></td><td>{esc(row['old'])}</td>"
                         f"<td>{esc(row['new'])}</td></tr>")
        parts.append("</tbody></table></div>")
    if payload["reasons"]:
        parts.append("<h2>Reasons</h2><ul>")
        parts.extend(f"<li>{esc(str(reason))}</li>" for reason in payload["reasons"])
        parts.append("</ul>")
    if payload.get("owasp_asi"):
        parts.append('<h2>OWASP Agentic 2026 (ASI01-ASI10)</h2><div class="wrap"><table><thead><tr><th>Code</th>'
                     '<th>Category</th><th class="num">Findings</th><th>Max severity</th></tr></thead><tbody>')
        for code, row in payload["owasp_asi"].items():
            sev = row["max_severity"] if row["max_severity"] in SEVERITIES else "none"
            parts.append(f'<tr><td><code>OWASP-{esc(code)}</code></td><td>{esc(str(row["name"]))}</td>'
                         f'<td class="num">{int(row["findings"])}</td><td class="sev-{sev}">{esc(sev)}</td></tr>')
        parts.append("</tbody></table></div>")
    parts.append('<h2>Findings</h2><div class="wrap"><table><thead><tr><th>Severity</th><th>Rule</th>'
                 "<th>Location</th><th>Evidence</th></tr></thead><tbody>")
    for item in payload["findings"]:
        sev = item["severity"] if item["severity"] in SEVERITIES else "low"
        parts.append(
            f'<tr><td class="sev-{sev}">{esc(sev)}</td><td><code>{esc(item["rule_id"])}</code></td>'
            f"<td><code>{esc(item['path'])}:{int(item['line'])}</code></td>"
            f"<td><code>{esc(item['evidence'])}</code></td></tr>"
        )
    if not payload["findings"]:
        parts.append('<tr><td colspan="4">No findings.</td></tr>')
    parts.append("</tbody></table></div>")
    active = sum(1 for cap in CAPABILITIES if payload["capabilities"][cap]["findings"])
    parts.append("<h2>Verify</h2>")
    parts.append(f"<p>{active}/{len(CAPABILITIES)} capability categories carry findings; "
                 "the scanner executed 0 processes.</p>")
    parts.append('<p><a class="cta" href="#aegis-payload">Verify the seal payload</a></p>')
    parts.append("<h2>SHA-256 seal</h2>")
    parts.append(f'<p class="seal">{seal}</p>')
    parts.append("<p>The seal is the SHA-256 of the canonical JSON payload printed below.</p>")
    parts.append(f'<pre class="payload" id="aegis-payload">{esc(canonical_json(payload))}</pre>')
    parts.append("</main></body></html>")
    return "\n".join(parts) + "\n"


_FORBIDDEN_TAGS = frozenset({"script", "link", "img", "iframe", "object", "embed", "base", "form"})
_EXTERNAL_RE = re.compile(r"^\s*(?:https?:)?//", re.IGNORECASE)


class _Audit(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.problems: list[str] = []
        self._in_style = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in _FORBIDDEN_TAGS:
            self.problems.append(f"forbidden tag <{tag}>")
        self._in_style = tag == "style"
        for key, value in attrs:
            if key == "style":
                self.problems.append("inline style attribute")
            if key.startswith("on"):
                self.problems.append(f"event handler {key}")
            if key in {"src", "href", "action", "data"} and value and _EXTERNAL_RE.match(value):
                self.problems.append(f"external resource via {key}")

    def handle_endtag(self, tag: str) -> None:
        if tag == "style":
            self._in_style = False

    def handle_data(self, data: str) -> None:
        if self._in_style and re.search(r"@import|url\(", data):
            self.problems.append("stylesheet fetches an external resource")


def html_violations(document: str) -> list[str]:
    """Parser-based audit: no script, no CDN/external resource, no inline style, no handlers."""
    audit = _Audit()
    audit.feed(document)
    audit.close()
    return audit.problems
