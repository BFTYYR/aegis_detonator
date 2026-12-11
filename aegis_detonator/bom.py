"""CycloneDX 1.6 (ECMA-424) AI-BOM generator and verifier. Deterministic, standard library only, nothing executed.

Components: every ``SKILL.md`` (kind ``skill``), every MCP server definition (``mcp-server``), every Python
dependency of ``requirements*.txt`` / ``pyproject.toml`` (``python-dependency``) and every ``package.json`` dependency
(``node-dependency``). File-backed components hash the file bytes (``aegis:hash-scope`` = ``file``); dependency
entries have no file, so they hash their declaration line (``declaration``). MCP ``env`` values are never read into
the BOM: only the sanitized server definition is hashed.
"""

from __future__ import annotations

import json
import re
import tomllib
import uuid
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import quote

from .lockfile import _sha256_file, write_atomic
from .models import (
    ALLOW,
    BLOCK_PR,
    MEDIUM,
    SEVERITY_RANK,
    TOOL_NAME,
    TOOL_VERSION,
    WARN,
    Finding,
    canonical_json,
    sha256_hex,
)
from .owasp_asi import asi_of
from .scanners import (
    FRONTMATTER_RE,
    MCP_FILENAMES,
    _collect_files,
    _read_text,
    _runner_name,
    _split_requirement,
    _toml_dependency_strings,
    scan_path,
)

SPEC_VERSION = "1.6"
SCHEMA_URL = "http://cyclonedx.org/schema/bom-1.6.schema.json"
_EXACT_NODE = re.compile(r"v?\d+\.\d+\.\d+(?:[-+][\w.]+)?")
_PINNED_ARG = re.compile(r"^(?P<name>.+?)(?:@|==)v?(?P<version>\d+\.\d+\.\d+(?:[-+][\w.]+)?)$")
_NODE_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")


def _verdict(findings: list[Finding]) -> str:
    top = max((f.rank for f in findings), default=-1)
    return BLOCK_PR if top >= SEVERITY_RANK["critical"] else WARN if top >= MEDIUM else ALLOW


def _props(kind: str, source: str, scope: str, findings: list[Finding]) -> list[dict[str, str]]:
    codes = sorted({code for f in findings for code in asi_of(f.rule_id)})
    return [
        {"name": "aegis:kind", "value": kind},
        {"name": "aegis:verdict", "value": _verdict(findings)},
        {"name": "aegis:owasp_asi", "value": ",".join(codes) or "none"},
        {"name": "aegis:source", "value": source},
        {"name": "aegis:hash-scope", "value": scope},
    ]


def _purl(ecosystem: str, name: str, version: str | None) -> str:
    clean = name.lower().replace("_", "-") if ecosystem == "pypi" else name
    encoded = quote(clean, safe="/").replace("@", "%40") if ecosystem == "npm" else quote(clean, safe="")
    return f"pkg:{ecosystem}/{encoded}" + (f"@{quote(version, safe='')}" if version else "")


def _component(ref: str, name: str, version: str | None, digest: str, purl: str | None, kind: str, source: str,
               scope: str, findings: list[Finding]) -> dict[str, Any]:
    item: dict[str, Any] = {
        "type": "application" if kind in {"skill", "mcp-server"} else "library",
        "bom-ref": ref,
        "name": name,
        "hashes": [{"alg": "SHA-256", "content": digest}],
        "properties": _props(kind, source, scope, findings),
    }
    if version:
        item["version"] = version
    if purl:
        item["purl"] = purl
    return item


def _skill(rel: str, path: Path, text: str, all_findings: list[Finding]) -> dict[str, Any]:
    folder = PurePosixPath(rel).parent
    prefix = "" if str(folder) == "." else f"{folder.as_posix()}/"
    front = FRONTMATTER_RE.match(text)
    meta = front.group(1) if front else ""
    name_m = re.search(r"^name:\s*(.+?)\s*$", meta, re.MULTILINE)
    ver_m = re.search(r"^version:\s*(.+?)\s*$", meta, re.MULTILINE)
    name = (name_m.group(1).strip("'\"") if name_m else folder.name) or "skill"
    version = ver_m.group(1).strip("'\"") if ver_m else None
    related = [f for f in all_findings if f.path.startswith(prefix)]
    return _component(f"skill:{rel}", name, version, _sha256_file(path), None, "skill", rel, "file", related)


def _mcp_components(rel: str, path: Path, text: str, all_findings: list[Finding]) -> list[dict[str, Any]]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    servers = data.get("mcpServers") or data.get("servers") if isinstance(data, dict) else None
    if not isinstance(servers, dict):
        return []
    related = [f for f in all_findings if f.path == rel]
    out: list[dict[str, Any]] = []
    for name in sorted(servers):
        cfg = servers[name]
        if not isinstance(cfg, dict):
            continue
        clean = {k: v for k, v in cfg.items() if k != "env"}
        if isinstance(cfg.get("env"), dict):
            clean["env_keys"] = sorted(str(k) for k in cfg["env"])
        runner = _runner_name(str(cfg.get("command", ""))) if cfg.get("command") else ""
        args = [str(a) for a in cfg.get("args", [])] if isinstance(cfg.get("args"), list) else []
        package = next((a for a in args if not a.startswith("-") and a not in {"run", "exec", "dlx", "x"}), None)
        version = purl = None
        if package and runner in {"npx", "bunx", "pnpx", "uvx", "pipx"}:
            match = _PINNED_ARG.match(package)
            pkg_name, version = (match.group("name"), match.group("version")) if match else (package, None)
            purl = _purl("npm" if runner in {"npx", "bunx", "pnpx"} else "pypi", pkg_name, version)
        comp = _component(f"mcp:{rel}#{name}", str(name), version, sha256_hex(canonical_json(clean)), purl,
                          "mcp-server", rel, "declaration", related)
        if runner:
            comp["properties"].append({"name": "aegis:command", "value": runner})
        out.append(comp)
    return out


def _dependency(rel: str, ecosystem: str, name: str, spec: str, version: str | None,
                all_findings: list[Finding]) -> dict[str, Any]:
    related = [f for f in all_findings if f.path == rel and name.lower() in f"{f.evidence} {f.message}".lower()]
    digest = sha256_hex(f"{ecosystem}:{name}{spec}")
    kind = "python-dependency" if ecosystem == "pypi" else "node-dependency"
    comp = _component(f"dep:{rel}:{name}", name, version, digest, _purl(ecosystem, name, version), kind, rel,
                      "declaration", related)
    comp["properties"].append({"name": "aegis:spec", "value": spec or "*"})
    return comp


def _python_deps(rel: str, raws: list[str], all_findings: list[Finding]) -> list[dict[str, Any]]:
    out = []
    for raw in raws:
        parsed = _split_requirement(raw.strip())
        if not parsed or raw.strip().startswith(("#", "-")):
            continue
        name, spec = parsed
        version = spec[2:].strip() if spec.startswith("==") and not spec.startswith("===") else None
        out.append(_dependency(rel, "pypi", name, spec, version, all_findings))
    return out


def _node_deps(rel: str, text: str, all_findings: list[Finding]) -> list[dict[str, Any]]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    out = []
    for section in _NODE_SECTIONS:
        deps = data.get(section) if isinstance(data, dict) else None
        if isinstance(deps, dict):
            for name in sorted(deps):
                spec = str(deps[name])
                out.append(_dependency(rel, "npm", str(name), spec, spec if _EXACT_NODE.fullmatch(spec) else None,
                                       all_findings))
    return out


def build_bom(root: str | Path) -> dict[str, Any]:
    base = Path(root)
    graph = scan_path(base)
    scratch: list[Finding] = []
    components: list[dict[str, Any]] = []
    for rel, path in _collect_files(base, scratch):
        name = PurePosixPath(rel).name.lower()
        is_mcp = name in MCP_FILENAMES or name.endswith(".mcp.json")
        is_req = name.startswith("requirements") and name.endswith(".txt")
        if not (name == "skill.md" or is_mcp or is_req or name in {"pyproject.toml", "package.json"}):
            continue
        text = _read_text(rel, path, scratch)
        if text is None:
            continue
        if name == "skill.md":
            components.append(_skill(rel, path, text, graph.findings))
        elif is_mcp:
            components.extend(_mcp_components(rel, path, text, graph.findings))
        elif is_req:
            components.extend(_python_deps(rel, text.splitlines(), graph.findings))
        elif name == "pyproject.toml":
            try:
                deps = _toml_dependency_strings(tomllib.loads(text))
            except tomllib.TOMLDecodeError:
                deps = []
            components.extend(_python_deps(rel, deps, graph.findings))
        else:
            components.extend(_node_deps(rel, text, graph.findings))
    components.sort(key=lambda c: (c["properties"][0]["value"], c["name"], c["bom-ref"]))
    serial = uuid.uuid5(uuid.NAMESPACE_URL, "urn:aegis:bom:" + sha256_hex(
        canonical_json({"subject": base.name, "components": components})))
    return {
        "$schema": SCHEMA_URL,
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "tools": {"components": [{"type": "application", "name": TOOL_NAME, "version": TOOL_VERSION}]},
            "component": {"type": "application", "bom-ref": "root", "name": base.name or "target"},
            "properties": [{"name": "aegis:verdict", "value": graph.verdict},
                           {"name": "aegis:findings", "value": str(len(graph.findings))}],
        },
        "components": components,
    }


def bom_to_json(bom: dict[str, Any]) -> str:
    return json.dumps(bom, sort_keys=True, ensure_ascii=False, indent=2) + "\n"


def write_bom(bom: dict[str, Any], out: str | Path) -> None:
    write_atomic(out, bom_to_json(bom))


def _inventory(bom: dict[str, Any]) -> dict[str, str]:
    items: dict[str, str] = {}
    for comp in bom.get("components", []):
        hashes = comp.get("hashes") or [{}]
        items[str(comp.get("bom-ref"))] = str(hashes[0].get("content"))
    return items


def verify_bom(bom_path: str | Path, root: str | Path) -> dict[str, Any]:
    """Compare a stored BOM with the live directory: inventory and SHA-256 drift."""
    stored = json.loads(Path(bom_path).read_text(encoding="utf-8"))
    if (not isinstance(stored, dict) or stored.get("bomFormat") != "CycloneDX"
            or stored.get("specVersion") != SPEC_VERSION or not isinstance(stored.get("components"), list)):
        raise ValueError("not a CycloneDX 1.6 BOM")
    old, new = _inventory(stored), _inventory(build_bom(root))
    added = sorted(set(new) - set(old))
    removed = sorted(set(old) - set(new))
    changed = sorted(ref for ref in set(old) & set(new) if old[ref] != new[ref])
    return {"ok": not (added or removed or changed), "components": len(new), "added": added,
            "removed": removed, "changed": changed}
