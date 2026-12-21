"""Read-only release preflight checker for AEGIS-DETONATOR (pure Python 3.12 stdlib).

Checks LICENSE, zero runtime dependencies, version parity, absence of personal PII /
secrets / launch placeholders / hardcoded user paths, and whether VENDOR_PUBLIC_KEY_HEX
has been populated before tagging/publishing.
"""
from __future__ import annotations

import argparse
import ast
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]

_TEXT_EXTS = {".py", ".md", ".toml", ".txt", ".html", ".css", ".js", ".yml", ".yaml", ".json", ".bat", ".ps1"}
_SCAN_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("personal_email", re.compile("behlul" + "faruktayyar", re.IGNORECASE)),
    ("private_key_block", re.compile("-----" + "BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("api_token_sk", re.compile(r"\bsk-" + r"[A-Za-z0-9_-]{24,}")),
    ("api_token_aws", re.compile(r"\bAKIA" + r"[0-9A-Z]{16}\b")),
    ("api_token_gh", re.compile(r"\bghp_" + r"[A-Za-z0-9]{20,}\b")),
    ("placeholder_config", re.compile("being " + "configured", re.IGNORECASE)),
    ("placeholder_soon", re.compile("coming " + "soon", re.IGNORECASE)),
    ("placeholder_todo", re.compile(r"\bTO" + r"DO\s*:", re.IGNORECASE)),
    ("hardcoded_user_path", re.compile(r"C:[\\/]+Users[\\/]+" + "behlu", re.IGNORECASE)),
)


def _git(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    """Run git with a hard timeout; a hung or missing git degrades to a non-zero result."""
    command = ["git", *args]
    try:
        return subprocess.run(
            command,
            cwd=root,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=60,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError):
        return subprocess.CompletedProcess(command, 124, "", "git unavailable or timed out")


def _list_files(root: Path) -> list[Path]:
    result = _git(root, "ls-files")
    paths: list[Path] = []
    if result.returncode == 0 and result.stdout.strip():
        for line in result.stdout.splitlines():
            p = root / line
            if p.is_file():
                paths.append(p)
    else:
        for p in root.rglob("*"):
            if p.is_file() and ".git" not in p.parts and "__pycache__" not in p.parts:
                paths.append(p)
    return sorted(paths)


def _read_vendor_pubkey(license_file: Path) -> str | None:
    if not license_file.is_file():
        return None
    tree = ast.parse(license_file.read_text(encoding="utf-8"), filename=str(license_file))
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if getattr(target, "id", "") == "VENDOR_PUBLIC_KEY_HEX":
                    value = ast.literal_eval(node.value)
                    return value if isinstance(value, str) else None
    return None


def _latest_git_tag(root: Path) -> str | None:
    result = _git(root, "describe", "--tags", "--abbrev=0")
    if result.returncode != 0:
        return None
    tag = result.stdout.strip()
    return tag.lstrip("v") if tag else None


def run_preflight(root: Path = ROOT, *, strict_keys: bool = False) -> dict[str, Any]:
    errors: list[str] = []
    warnings: list[str] = []
    checks: dict[str, Any] = {}

    license_path = root / "LICENSE"
    if not license_path.is_file():
        errors.append("LICENSE file is missing")
        checks["license"] = "FAIL"
    else:
        lic_text = license_path.read_text(encoding="utf-8")
        if "Copyright (c) 2026 BFTYYR" not in lic_text:
            errors.append("LICENSE is missing 'Copyright (c) 2026 BFTYYR'")
            checks["license"] = "FAIL"
        else:
            checks["license"] = "PASS"

    pyproject_path = root / "pyproject.toml"
    pyproject_version = ""
    if not pyproject_path.is_file():
        errors.append("pyproject.toml is missing")
        checks["dependencies"] = "FAIL"
    else:
        data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
        project = data.get("project", {})
        pyproject_version = str(project.get("version", ""))
        deps = project.get("dependencies", None)
        if deps == []:
            checks["dependencies"] = "PASS"
        else:
            errors.append(f"project.dependencies must be empty, found: {deps!r}")
            checks["dependencies"] = "FAIL"

    models_path = root / "aegis_detonator" / "models.py"
    pkg_version = ""
    if models_path.is_file():
        match = re.search(r'TOOL_VERSION\s*=\s*"([^"]+)"', models_path.read_text(encoding="utf-8"))
        pkg_version = match.group(1) if match else ""

    tag_version = _latest_git_tag(root)
    version_sources = {"pyproject": pyproject_version, "package": pkg_version}
    if tag_version:
        version_sources["git_tag"] = tag_version
    distinct_versions = {v for v in version_sources.values() if v}
    if not pyproject_version or len(distinct_versions) > 1:
        errors.append(f"version mismatch: {version_sources}")
        checks["version_parity"] = "FAIL"
    else:
        site_index = root / "site" / "index.html"
        if site_index.is_file() and pyproject_version not in site_index.read_text(encoding="utf-8"):
            errors.append(f"site/index.html does not contain version {pyproject_version}")
            checks["version_parity"] = "FAIL"
        else:
            checks["version_parity"] = "PASS"

    scan_hits: list[str] = []
    for path in _list_files(root):
        rel = path.relative_to(root).as_posix()
        if path.suffix.lower() not in _TEXT_EXTS and path.name != "LICENSE":
            continue
        if rel.startswith("tests/"):
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for label, pattern in _SCAN_RULES:
            if pattern.search(text):
                scan_hits.append(f"{label}: {rel}")
    if scan_hits:
        errors.extend(scan_hits)
        checks["hygiene_scan"] = "FAIL"
    else:
        checks["hygiene_scan"] = "PASS"

    key_file = root / "aegis_detonator" / "licensing.py"
    vendor_key = _read_vendor_pubkey(key_file)
    if vendor_key is None:
        errors.append("VENDOR_PUBLIC_KEY_HEX could not be parsed from aegis_detonator/licensing.py")
        checks["vendor_public_key"] = "FAIL"
    elif not vendor_key:
        msg = (
            "[HUMAN_STEP_REQUIRED] VENDOR_PUBLIC_KEY_HEX is empty in "
            "aegis_detonator/licensing.py; embed offline P-256 public key before tagging/publishing"
        )
        warnings.append(msg)
        if strict_keys:
            errors.append(msg)
            checks["vendor_public_key"] = "FAIL"
        else:
            checks["vendor_public_key"] = "HUMAN_STEP_REQUIRED"
    else:
        checks["vendor_public_key"] = "PASS"

    site_dir = root / "site"
    legal_pages = ("privacy.html", "terms.html", "refund.html")
    site_index = site_dir / "index.html"
    missing_legal: list[str] = []
    if not site_index.is_file():
        missing_legal.append("site/index.html")
    else:
        index_html = site_index.read_text(encoding="utf-8")
        for page_name in legal_pages:
            if not (site_dir / page_name).is_file():
                missing_legal.append(f"site/{page_name}")
            if not re.search(rf'href="(?:\./)?{re.escape(page_name)}"', index_html):
                missing_legal.append(f"missing footer/page link to {page_name} in site/index.html")
    if missing_legal:
        errors.extend(missing_legal)
        checks["legal_pages"] = "FAIL"
    else:
        checks["legal_pages"] = "PASS"

    ok = not errors
    return {
        "repo": root.name,
        "version": pyproject_version,
        "ok": ok,
        "checks": checks,
        "warnings": warnings,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only AEGIS-DETONATOR release preflight checker.")
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--json", action="store_true", dest="as_json")
    parser.add_argument("--strict-keys", action="store_true")
    args = parser.parse_args(argv)

    report = run_preflight(args.root.resolve(), strict_keys=args.strict_keys)
    if args.as_json:
        sys.stdout.write(json.dumps(report, indent=2) + "\n")
    else:
        state = "PASS" if report["ok"] else "FAIL"
        sys.stdout.write(f"release_preflight {report['repo']} v{report['version']}: {state}\n")
        for key, value in report["checks"].items():
            sys.stdout.write(f"  - {key}: {value}\n")
        for warn in report["warnings"]:
            sys.stdout.write(f"  WARN: {warn}\n")
        for err in report["errors"]:
            sys.stdout.write(f"  FAIL: {err}\n")
    return 0 if report["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
