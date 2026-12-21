"""Sealed single-page A4 HTML report and its offline-purity audit (split from ``reporters`` for lazy loading)."""

from __future__ import annotations

import html
import re
from html.parser import HTMLParser
from typing import Any

from .models import CAPABILITIES, SEVERITIES, TOOL_NAME, TOOL_VERSION, canonical_json
from .reporters import seal_of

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
