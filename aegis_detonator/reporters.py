"""SARIF 2.1.0, JSON payload, text, PR markdown and GitHub annotation writers.

The sealed A4 HTML report lives in ``report_html`` and is loaded on first use (lazy import keeps the
CLI cold start small); ``reporters.to_html`` and ``reporters.html_violations`` still resolve.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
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
    if payload.get("suppressed_baseline_count"):
        lines.append(f"baseline: {payload['suppressed_baseline_count']} known finding(s) suppressed "
                     "(suppressed_baseline_count; old debt is reported, not hidden)")
    lines.append(f"seal-sha256: {seal_of(payload)}")
    return "\n".join(lines) + "\n"


def with_remediation(payload: dict[str, Any], target: str = ".") -> dict[str, Any]:
    """Copy of the payload whose findings carry the machine-readable ``remediation`` object (GuidedErrorResponse)."""
    from .rule_catalog import known, remediation_for

    findings = []
    for item in payload["findings"]:
        guide = remediation_for(item["rule_id"], target) if known(item["rule_id"]) else None
        findings.append({**item, "remediation": guide} if guide else dict(item))
    return {**payload, "findings": findings}


_ANNOTATION_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "notice"}


def _escape_data(value: object) -> str:
    return str(value).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _escape_property(value: object) -> str:
    return _escape_data(value).replace(":", "%3A").replace(",", "%2C")


def to_github_annotations(payload: dict[str, Any]) -> str:
    """GitHub Actions workflow commands: each finding lands on its line of the pull-request Files tab."""
    lines = []
    for item in payload["findings"]:
        level = _ANNOTATION_LEVEL[item["severity"]]
        message = f"{item['message']}: {item['evidence']}"
        fix = item.get("remediation")
        if fix:
            message += f" | fix: {fix['action']}"
        lines.append(f"::{level} file={_escape_property(item['path'])},line={max(1, int(item['line']))},"
                     f"title={_escape_property(item['rule_id'])}::{_escape_data(message)}")
    summary = f"{payload['verdict']} findings={len(payload['findings'])}"
    suppressed = payload.get("suppressed_baseline_count")
    if suppressed:
        summary += f" suppressed_baseline_count={suppressed}"
    lines.append(f"::notice title={TOOL_NAME}::{_escape_data(summary)}")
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
            **({"properties": {"remediation": item["remediation"]}} if item.get("remediation") else {}),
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


_LAZY_HTML = frozenset({"to_html", "html_violations", "_Audit"})


def __getattr__(name: str) -> Any:
    if name in _LAZY_HTML:
        from . import report_html

        return getattr(report_html, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
