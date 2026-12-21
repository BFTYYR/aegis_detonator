"""Streaming lockfile audit for package-lock.json, pnpm-lock.yaml, yarn.lock, poetry.lock and uv.lock.

Parse only: files are read line by line with hard ceilings (4 MB, 50 000 lines, 64 KB per line, 500 findings), so a
huge or hostile lockfile ends in a deterministic ``AEGIS-RESOURCE-CAP`` instead of memory growth. Caught here:
foreign or plaintext ``resolved`` hosts, git dependencies without a 40-hex commit, tarballs without a sha256/sha512
integrity value, install-script packages (warning) and names one edit away from a popular package. All findings map
to OWASP ASI04 (``owasp_asi.RULE_ASI``).
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterator
from pathlib import Path
from urllib.parse import urlsplit

from ._lazyre import lazy_re
from .models import Finding, normalize_evidence

LOCKFILE_NAMES = frozenset({"package-lock.json", "pnpm-lock.yaml", "yarn.lock", "poetry.lock", "uv.lock"})
OFFICIAL_HOSTS = frozenset({"registry.npmjs.org", "registry.yarnpkg.com", "pypi.org", "files.pythonhosted.org"})
MAX_LOCK_BYTES = 4 * 1024 * 1024
MAX_LOCK_LINES = 50_000
MAX_LINE_BYTES = 64 * 1024
MAX_LOCK_FINDINGS = 500
GIT_PREFIXES = ("git+", "git://", "github:", "gitlab:", "bitbucket:", "git@")
SHA40 = lazy_re(r"[0-9a-f]{40}")
GOOD_INTEGRITY = ("sha512-", "sha256-")
Squat = Callable[[str, str], "str | None"]


class _Capped(Exception):
    """Internal: stop reading, a ceiling was reached."""


class Entry:
    __slots__ = ("name", "line", "eco", "urls", "needs_integrity", "integrity", "install_script")

    def __init__(self, name: str, line: int, eco: str, urls: list[str] | None = None,
                 needs_integrity: bool = False, integrity: str = "", install_script: bool = False) -> None:
        self.name = name
        self.line = line
        self.eco = eco
        self.urls: list[str] = [] if urls is None else urls
        self.needs_integrity = needs_integrity
        self.integrity = integrity
        self.install_script = install_script


def _cap(rel: str, why: str) -> Finding:
    return Finding("AEGIS-RESOURCE-CAP", "medium", None, f"RESOURCE_CAP_EXCEEDED: {why}", rel, 1,
                   normalize_evidence(why))


def url_findings(name: str, url: str, rel: str, line: int, allowed: frozenset[str]) -> list[Finding]:
    text = url.strip()
    out: list[Finding] = []
    if text.startswith(GIT_PREFIXES) or (text.startswith("http") and text.partition("#")[0].endswith(".git")):
        ref = text.partition("#")[2].split("&")[0].lower()
        if not SHA40.fullmatch(ref):
            out.append(Finding("AEGIS-LOCK-GIT-UNPINNED", "critical", None,
                               "Git dependency is not pinned to a 40-hex commit SHA", rel, line,
                               normalize_evidence(f"{name}: {text}")))
        if text.startswith(("git+http://", "git://")):
            out.append(Finding("AEGIS-LOCK-RESOLVED-HOST", "critical", None,
                               "Lockfile fetches a git dependency over an unencrypted protocol", rel, line,
                               normalize_evidence(f"{name}: {text}")))
        return out
    if text.startswith(("http://", "https://")):
        parts = urlsplit(text)
        host = (parts.hostname or "").lower()
        if parts.scheme == "http":
            out.append(Finding("AEGIS-LOCK-RESOLVED-HOST", "critical", None,
                               "Lockfile resolves a package over plaintext http", rel, line,
                               normalize_evidence(f"{name}: {host or text}")))
        elif host not in OFFICIAL_HOSTS and host not in allowed:
            out.append(Finding("AEGIS-LOCK-RESOLVED-HOST", "critical", None,
                               "Lockfile resolves a package from a host that is not an approved registry", rel,
                               line, normalize_evidence(f"{name}: {host}")))
    return out


def entry_findings(entry: Entry, rel: str, allowed: frozenset[str], squat: Squat) -> list[Finding]:
    out: list[Finding] = []
    for url in dict.fromkeys(entry.urls):
        out.extend(url_findings(entry.name, url, rel, entry.line, allowed))
    if entry.needs_integrity and not entry.integrity.startswith(GOOD_INTEGRITY):
        out.append(Finding("AEGIS-LOCK-INTEGRITY-MISSING", "critical", None,
                           "Locked package has no sha256/sha512 integrity hash", rel, entry.line,
                           normalize_evidence(entry.name)))
    if entry.install_script:
        out.append(Finding("AEGIS-LOCK-INSTALL-SCRIPT", "medium", None,
                           "Locked package runs an install script", rel, entry.line, normalize_evidence(entry.name)))
    if entry.name and "/" not in entry.name:
        target = squat(entry.name, entry.eco)
        if target:
            out.append(Finding("AEGIS-SLOPSQUAT", "critical", None,
                               f"Package name is one edit away from popular package '{target}'", rel, entry.line,
                               normalize_evidence(entry.name)))
    return out


def _lines(path: Path) -> Iterator[tuple[int, str]]:
    with path.open("rb") as handle:
        number = 0
        while True:
            raw = handle.readline(MAX_LINE_BYTES + 1)
            if not raw:
                return
            if len(raw) > MAX_LINE_BYTES and not raw.endswith(b"\n"):
                raise _Capped(f"line longer than {MAX_LINE_BYTES // 1024} KB")
            number += 1
            if number > MAX_LOCK_LINES:
                raise _Capped(f"more than {MAX_LOCK_LINES} lines")
            yield number, raw.decode("utf-8", errors="replace").rstrip("\r\n")


# --- package-lock.json -------------------------------------------------------------------------------------------
_KEY_OPEN = lazy_re(r'^"((?:[^"\\]|\\.)*)":\s*\{$')
_KEY_STR = lazy_re(r'^"((?:[^"\\]|\\.)*)":\s*"((?:[^"\\]|\\.)*)",?$')
_KEY_TRUE = lazy_re(r'^"hasInstallScript":\s*true,?$')


def _expanded(lines: Iterator[tuple[int, str]]) -> Iterator[tuple[int, str]]:
    for number, line in lines:
        if len(line) > 200 and line.lstrip().startswith("{"):
            try:
                data = json.loads(line)
            except (ValueError, RecursionError):
                yield number, line
                continue
            for text in json.dumps(data, indent=2).splitlines():
                yield number, text
        else:
            yield number, line


def _npm_name(key: str) -> str:
    return key.rpartition("node_modules/")[2] if "node_modules/" in key else key


MAX_MINIFIED_PACKAGES = 10_000
MAX_MINIFIED_DEPTH = 64


def _scan_minified_lock(path: Path, rel: str, allowed: frozenset[str], squat: Squat,
                        out: list[Finding]) -> list[Finding]:
    """One-line package-lock.json (<= 4 MB, checked by the caller): bounded json.loads, <= 10 000 packages."""
    try:
        data = json.loads(path.read_bytes().decode("utf-8", errors="replace"))
    except (ValueError, RecursionError) as exc:
        raise _Capped(f"minified lockfile is not parseable JSON ({exc.__class__.__name__})") from exc
    if not isinstance(data, dict):
        raise _Capped("minified lockfile is not a JSON object")
    work: list[tuple[dict, int]] = []
    for key in ("packages", "dependencies"):
        block = data.get(key)
        if isinstance(block, dict):
            work.append((block, 0))
    count = 0
    while work:
        block, depth = work.pop()
        for key, value in block.items():
            if not isinstance(value, dict) or (key == "" and depth == 0):
                continue
            count += 1
            if count > MAX_MINIFIED_PACKAGES:
                raise _Capped(f"more than {MAX_MINIFIED_PACKAGES} packages in a minified lockfile")
            entry = Entry(_npm_name(key), 1, "npm")
            resolved, integrity, version = value.get("resolved"), value.get("integrity"), value.get("version")
            if isinstance(resolved, str):
                entry.urls.append(resolved)
                entry.needs_integrity = resolved.startswith(("http://", "https://"))
            if isinstance(version, str) and version.startswith(GIT_PREFIXES):
                entry.urls.append(version)
            if isinstance(integrity, str):
                entry.integrity = integrity
            entry.install_script = value.get("hasInstallScript") is True
            out.extend(entry_findings(entry, rel, allowed, squat))
            if len(out) > MAX_LOCK_FINDINGS:
                raise _Capped(f"more than {MAX_LOCK_FINDINGS} findings")
            nested = value.get("dependencies")
            if isinstance(nested, dict) and depth < MAX_MINIFIED_DEPTH:
                work.append((nested, depth + 1))
    return out


def scan_package_lock(path: Path, rel: str, allowed: frozenset[str], squat: Squat,
                      out: list[Finding]) -> list[Finding]:
    with path.open("rb") as handle:
        head = handle.readline(MAX_LINE_BYTES + 1)
    if len(head) > MAX_LINE_BYTES and not head.endswith(b"\n"):
        return _scan_minified_lock(path, rel, allowed, squat, out)
    stack: list[tuple[int, str, Entry | None]] = []  # (indent, kind, entry)

    def flush(item: tuple[int, str, Entry | None]) -> None:
        if item[2] is not None:
            out.extend(entry_findings(item[2], rel, allowed, squat))
            if len(out) > MAX_LOCK_FINDINGS:
                raise _Capped(f"more than {MAX_LOCK_FINDINGS} findings")

    for number, line in _expanded(_lines(path)):
        text = line.strip()
        if not text:
            continue
        indent = len(line) - len(line.lstrip(" "))
        if text[0] in "}]":
            while stack and stack[-1][0] >= indent:
                flush(stack.pop())
            continue
        opened = _KEY_OPEN.match(text)
        if opened:
            key, parent = opened.group(1), (stack[-1][1] if stack else "root")
            if parent == "root":
                kind = "block" if key in ("packages", "dependencies") else "other"
            elif parent == "block":
                kind = "entry"
            elif parent == "entry":
                kind = "block" if key == "dependencies" else "other"
            else:
                kind = "other"
            entry = None
            if kind == "entry" and key:
                entry = Entry(_npm_name(key), number, "npm")
            stack.append((indent, kind, entry))
            continue
        current = next((s[2] for s in reversed(stack) if s[1] == "entry" and s[2] is not None), None)
        string = _KEY_STR.match(text)
        if string:
            key, value = string.group(1), string.group(2)
            if value.startswith(GIT_PREFIXES) and key != "resolved":
                out.extend(url_findings(current.name if current else key, value, rel, number, allowed))
            if current is not None and key == "resolved":
                current.urls.append(value)
                current.needs_integrity = current.needs_integrity or value.startswith(("http://", "https://"))
            elif current is not None and key == "integrity":
                current.integrity = value
            continue
        if current is not None and _KEY_TRUE.match(text):
            current.install_script = True
    while stack:
        flush(stack.pop())
    return out


# --- pnpm-lock.yaml ----------------------------------------------------------------------------------------------
def _pnpm_name(key: str) -> str:
    text = key.strip().rstrip(":").strip("'\"").lstrip("/").split("(")[0]
    head, _, _ = text.rpartition("@")
    return head if head else text


def scan_pnpm_lock(path: Path, rel: str, allowed: frozenset[str], squat: Squat,
                   out: list[Finding]) -> list[Finding]:
    section = ""
    entry: Entry | None = None

    def flush() -> None:
        nonlocal entry
        if entry is not None:
            out.extend(entry_findings(entry, rel, allowed, squat))
            if len(out) > MAX_LOCK_FINDINGS:
                raise _Capped(f"more than {MAX_LOCK_FINDINGS} findings")
        entry = None

    for number, line in _lines(path):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        text = line.strip()
        if indent == 0:
            flush()
            section = text.rstrip(":") if text.endswith(":") else ""
            continue
        if section != "packages":
            continue
        if indent == 2 and text.endswith(":"):
            flush()
            entry = Entry(_pnpm_name(text), number, "npm")
        elif entry is not None and text.startswith("resolution:"):
            integrity = re.search(r"integrity:\s*([^,}\s]+)", text)
            tarball = re.search(r"tarball:\s*([^,}\s]+)", text)
            repo = re.search(r"repo:\s*([^,}\s]+)", text)
            commit = re.search(r"commit:\s*([0-9a-fA-F]+)", text)
            if repo:
                entry.urls.append(f"git+{repo.group(1).strip(chr(39) + chr(34))}#{commit.group(1) if commit else ''}")
            elif tarball:
                entry.urls.append(tarball.group(1).strip("'\""))
            if not repo:
                entry.needs_integrity = True
                entry.integrity = integrity.group(1).strip("'\"") if integrity else ""
        elif entry is not None and re.match(r"requiresBuild:\s*true", text):
            entry.install_script = True
    flush()
    return out


# --- yarn.lock ---------------------------------------------------------------------------------------------------
def scan_yarn_lock(path: Path, rel: str, allowed: frozenset[str], squat: Squat,
                   out: list[Finding]) -> list[Finding]:
    entry: Entry | None = None
    berry = False

    def flush() -> None:
        nonlocal entry
        if entry is not None:
            out.extend(entry_findings(entry, rel, allowed, squat))
            if len(out) > MAX_LOCK_FINDINGS:
                raise _Capped(f"more than {MAX_LOCK_FINDINGS} findings")
        entry = None

    for number, line in _lines(path):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            flush()
            if line.startswith("__metadata:"):
                berry = True
                continue
            if line.rstrip().endswith(":"):
                specs = [p.strip().strip('"') for p in line.rstrip().rstrip(":").split(",")]
                first = specs[0]
                cut = first.find("@", 1)
                entry = Entry(first[:cut] if cut > 0 else first, number, "npm")
                for spec in specs:
                    at = spec.find("@", 1)
                    if at > 0 and spec[at + 1:].startswith(GIT_PREFIXES):
                        entry.urls.append(spec[at + 1:])
            continue
        if entry is None:
            continue
        text = line.strip()
        if text.startswith("resolved "):
            value = text[len("resolved "):].strip().strip('"')
            entry.urls.append(value)
            entry.needs_integrity = not berry
        elif text.startswith("integrity "):
            entry.integrity = text[len("integrity "):].strip()
        elif berry and text.startswith("resolution:"):
            found = re.search(r"@((?:https?://|git\+|github:)[^\"\s]+)", text)
            if found:
                entry.urls.append(found.group(1))
    flush()
    return out


# --- poetry.lock and uv.lock (TOML, line based) -------------------------------------------------------------------
_HASH = lazy_re(r'hash\s*=\s*"sha(?:256|512):[0-9a-fA-F]+"')
_TOML_STR = lazy_re(r'^(\w[\w-]*)\s*=\s*"([^"]*)"')


def scan_poetry_lock(path: Path, rel: str, allowed: frozenset[str], squat: Squat,
                   out: list[Finding]) -> list[Finding]:
    pending: list[Finding] = []
    legacy = False
    entry: Entry | None = None
    src: dict[str, str] = {}
    hashes = 0
    in_source = False

    def flush() -> None:
        nonlocal entry, src, hashes, in_source
        if entry is not None:
            kind = src.get("type", "")
            if kind == "git":
                entry.urls.append(f"git+{src.get('url', '')}#{src.get('resolved_reference', '')}")
            elif kind in ("url", "legacy") and src.get("url"):
                entry.urls.append(src["url"])
            elif not kind and src.get("url"):
                entry.urls.append(src["url"])
            registry = kind in ("", "url", "legacy")
            entry.needs_integrity = registry
            entry.integrity = "sha256-" if hashes > 0 else ""
            found = entry_findings(entry, rel, allowed, squat)
            pending.extend(f for f in found if f.rule_id == "AEGIS-LOCK-INTEGRITY-MISSING")
            out.extend(f for f in found if f.rule_id != "AEGIS-LOCK-INTEGRITY-MISSING")
            if len(out) > MAX_LOCK_FINDINGS:
                raise _Capped(f"more than {MAX_LOCK_FINDINGS} findings")
        entry, src, hashes, in_source = None, {}, 0, False

    for number, line in _lines(path):
        text = line.strip()
        if text == "[[package]]":
            flush()
            entry = Entry("", number, "pypi")
            continue
        if text.startswith("["):
            in_source = text == "[package.source]"
            if text.startswith("[metadata.files"):
                legacy = True
            if text == "[metadata]" or text.startswith("[metadata."):
                flush()
            continue
        if entry is None:
            continue
        hashes += len(_HASH.findall(text))
        found = _TOML_STR.match(text)
        if not found:
            continue
        if in_source:
            src[found.group(1)] = found.group(2)
        elif found.group(1) == "name" and not entry.name:
            entry.name = found.group(2)
    flush()
    return out if legacy else out + pending


def scan_uv_lock(path: Path, rel: str, allowed: frozenset[str], squat: Squat,
                   out: list[Finding]) -> list[Finding]:
    entry: Entry | None = None
    hashes = 0
    kind = ""

    def flush() -> None:
        nonlocal entry, hashes, kind
        if entry is not None:
            entry.needs_integrity = kind in ("registry", "url")
            entry.integrity = "sha256-" if hashes > 0 else ""
            out.extend(entry_findings(entry, rel, allowed, squat))
            if len(out) > MAX_LOCK_FINDINGS:
                raise _Capped(f"more than {MAX_LOCK_FINDINGS} findings")
        entry, hashes, kind = None, 0, ""

    for number, line in _lines(path):
        text = line.strip()
        if text == "[[package]]":
            flush()
            entry = Entry("", number, "pypi")
            continue
        if entry is None:
            continue
        hashes += len(_HASH.findall(text))
        found = _TOML_STR.match(text)
        if found and found.group(1) == "name" and not entry.name:
            entry.name = found.group(2)
        if text.startswith("source = {"):
            for key in ("registry", "git", "url"):
                value = re.search(rf'\b{key}\s*=\s*"([^"]+)"', text)
                if value:
                    kind = key
                    entry.urls.append(f"git+{value.group(1)}" if key == "git" else value.group(1))
                    break
            else:
                kind = "local"
        elif kind != "local":
            for value in re.findall(r'\burl\s*=\s*"([^"]+)"', text):
                entry.urls.append(value)
    flush()
    return out


_SCANNERS: dict[str, Callable[[Path, str, frozenset[str], Squat, list[Finding]], list[Finding]]] = {
    "package-lock.json": scan_package_lock,
    "pnpm-lock.yaml": scan_pnpm_lock,
    "yarn.lock": scan_yarn_lock,
    "poetry.lock": scan_poetry_lock,
    "uv.lock": scan_uv_lock,
}


def scan_lockfile(path: Path, rel: str, name: str, allowed: frozenset[str], squat: Squat) -> list[Finding]:
    """Findings of one lockfile; ceilings produce a deterministic RESOURCE-CAP finding and never raise."""
    partial: list[Finding] = []
    try:
        size = path.lstat().st_size
        if size > MAX_LOCK_BYTES:
            return [_cap(rel, f"lockfile larger than {MAX_LOCK_BYTES // (1024 * 1024)} MB")]
        return _SCANNERS[name](path, rel, allowed, squat, partial)
    except _Capped as exc:
        return [*partial, _cap(rel, str(exc))]
    except OSError as exc:
        return [Finding("AEGIS-UNREADABLE", "medium", None, "File could not be read and was not analysed", rel, 1,
                        normalize_evidence(exc.__class__.__name__))]
