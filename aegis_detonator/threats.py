"""Live-threat rules: real exfiltration chains, real destructive calls, and unpinned launchers in scripts/SKILL.md.

Python is analysed through ``ast`` (parse only): only genuine ``Call`` nodes count, so a regex or deny-list constant
such as ``lazy_re(r"rm -rf")`` never matches. Shell text is judged line by line with simple token checks (no
nested quantifiers). Nothing is executed or imported.
"""

from __future__ import annotations

import ast
import re

from ._lazyre import lazy_re
from .models import Finding, normalize_evidence

AST_NODE_CAP = 10_000
_SECRET_PATH = lazy_re(
    r"(?<![\w.-])\.env\b(?!\.(?:example|sample|template))|\.ssh\b|\bid_(?:rsa|ed25519|ecdsa)\b|\.aws/credentials"
    r"|\.netrc|\.git-credentials|/etc/shadow",
    re.IGNORECASE,
)
_SECRET_NAME = lazy_re(r"TOKEN|SECRET|PASSWORD|API_?KEY|PRIVATE_?KEY|CREDENTIAL", re.IGNORECASE)
_READ_CALLS = frozenset({"open", "Path", "read_text", "read_bytes", "copy", "copyfile"})
_NET_NAMES = frozenset({"urlopen", "urlretrieve", "create_connection", "HTTPConnection", "HTTPSConnection",
                        "SMTP", "SMTP_SSL"})
_NET_ROOTS = frozenset({"requests", "httpx", "aiohttp", "urllib3"})
_PROCESS_CALLS = frozenset({"system", "popen", "run", "call", "Popen", "check_call", "check_output"})
_ROOT_TARGETS = frozenset({"/", "/*", "~", "~/", "~/*", "$HOME", "${HOME}", "$HOME/", "$HOME/*", "C:\\", "C:/"})
_SEGMENT_SPLIT = lazy_re(r"[;&|]+")
_LAUNCHER_LINE = lazy_re(r"(?<![\w./@-])(npx|bunx|pnpx|uvx|pipx)\s+([^;&|\n]*)")
_EXACT_VERSION = lazy_re(r"(?:@|==)v?\d+\.\d+\.\d+(?:[-+][\w.]+)?$")
_SHA_PIN = lazy_re(r"@[0-9a-f]{40}$")
_FENCE = lazy_re(r"^\s*(?:```|~~~)")
LAUNCHER_RULE = "AEGIS-LAUNCHER-UNPINNED"


def _dotted(node: ast.AST) -> str:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _consts(node: ast.AST) -> list[str]:
    return [c.value for c in ast.walk(node) if isinstance(c, ast.Constant) and isinstance(c.value, str)]


def _is_environ(node: ast.AST) -> bool:
    return _dotted(node) == "os.environ"


def destructive_text(command: str) -> str | None:
    """Label when a command string deletes a root/home target or runs a recursive forced Remove-Item."""
    for segment in _SEGMENT_SPLIT.split(command):
        tokens = segment.replace('"', " ").replace("'", " ").split()
        lowered = [t.lower() for t in tokens]
        if "remove-item" in lowered and "-recurse" in lowered and "-force" in lowered:
            return "Remove-Item -Recurse -Force"
        if "rm" in tokens:
            flags = "".join(t.lstrip("-") for t in tokens if t.startswith("-") and not t.startswith("--"))
            long_flags = " ".join(t for t in tokens if t.startswith("--"))
            recursive = "r" in flags.lower() or "--recursive" in long_flags
            if recursive and any(t in _ROOT_TARGETS for t in tokens):
                return "rm -rf on a root or home target"
    return None


Signal = tuple[int, str]


def python_scan(text: str, rel: str) -> tuple[Signal | None, Signal | None, list[Finding]]:
    """(secret read, network call, destructive findings) of one Python file; all empty when it does not parse."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None, None, []
    secret: tuple[int, str] | None = None
    net: tuple[int, str] | None = None
    found: list[Finding] = []
    for count, node in enumerate(ast.walk(tree)):
        if count > AST_NODE_CAP:
            break
        line = getattr(node, "lineno", 1)
        if isinstance(node, ast.Subscript) and _is_environ(node.value):
            key = _consts(node.slice)
            if any(_SECRET_NAME.search(k) for k in key) and secret is None:
                secret = (line, f"os.environ[{key[0]}]")
        if not isinstance(node, ast.Call):
            continue
        dotted = _dotted(node.func)
        name = dotted.rsplit(".", 1)[-1]
        args = [*node.args, *(k.value for k in node.keywords)]
        if secret is None:
            if name in _READ_CALLS and any(_SECRET_PATH.search(s) for a in args for s in _consts(a)):
                secret = (line, f"{name}(secret path)")
            elif dotted in ("os.environ.get", "os.getenv") and any(
                    _SECRET_NAME.search(s) for a in args for s in _consts(a)):
                secret = (line, dotted)
            elif any(_is_environ(a) for a in args) or (
                    isinstance(node.func, ast.Attribute) and _is_environ(node.func.value)
                    and node.func.attr in {"items", "copy", "values", "keys"}):
                secret = (line, "os.environ (bulk)")
        if net is None and (name in _NET_NAMES or dotted.split(".", 1)[0] in _NET_ROOTS and "." in dotted
                            or dotted.startswith(("urllib.request.", "http.client."))):
            net = (line, dotted or name)
        if name in _PROCESS_CALLS:
            for arg in args:
                strings = _consts(arg)
                label = destructive_text(" ".join(strings)) if strings else None
                if label:
                    found.append(Finding("AEGIS-DESTRUCTIVE-CALL", "critical", "fs_write",
                                         f"Live process call runs a destructive command ({label})", rel, line,
                                         normalize_evidence(" ".join(strings))))
                    break
        elif name == "rmtree" and any(s in _ROOT_TARGETS for a in args for s in _consts(a)):
            found.append(Finding("AEGIS-DESTRUCTIVE-CALL", "critical", "fs_write",
                                 "shutil.rmtree on a root or home target", rel, line,
                                 normalize_evidence(f"rmtree({_consts(node)[0]})")))
    return secret, net, found


def analyze_python_threats(text: str, rel: str) -> list[Finding]:
    secret, net, found = python_scan(text, rel)
    if secret and net:
        found.append(Finding("AEGIS-EXFIL-SECRET-NET", "critical", "network_egress",
                             "Secret read and outbound network call in the same script (exfiltration)", rel,
                             secret[0], normalize_evidence(f"{secret[1]} + {net[1]}")))
    return found


def analyze_shell_threats(text: str, rel: str) -> list[Finding]:
    found: list[Finding] = []
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "::", "REM ")):
            continue
        label = destructive_text(stripped)
        if label:
            found.append(Finding("AEGIS-DESTRUCTIVE-CALL", "critical", "fs_write",
                                 f"Script runs a destructive command ({label})", rel, number,
                                 normalize_evidence(stripped)))
    return found


def _pinned(package: str) -> bool:
    return bool(_EXACT_VERSION.search(package) or _SHA_PIN.search(package))


def _launcher_findings(line: str, rel: str, number: int) -> list[Finding]:
    found: list[Finding] = []
    for match in _LAUNCHER_LINE.finditer(line):
        runner, rest = match.group(1), match.group(2).replace('"', " ").replace("'", " ").split()
        if runner == "pipx":
            if rest[:1] != ["run"]:
                continue
            rest = rest[1:]
        package = None
        if "--from" in rest and rest.index("--from") + 1 < len(rest):
            package = rest[rest.index("--from") + 1]
        else:
            package = next((t for t in rest if not t.startswith("-")), None)
        if package and not _pinned(package):
            found.append(Finding(LAUNCHER_RULE, "critical", "process_exec",
                                 "Unpinned package launcher (no @version or ==version) [strict-launchers]", rel,
                                 number, normalize_evidence(f"{runner} {package}")))
    return found


def scan_launchers(text: str, rel: str, *, markdown: bool) -> list[Finding]:
    """Unpinned npx/bunx/pnpx/uvx/pipx runs in SKILL.md code blocks or shell scripts (strict mode only)."""
    found: list[Finding] = []
    in_block = False
    for number, line in enumerate(text.splitlines(), start=1):
        if markdown:
            if _FENCE.match(line):
                in_block = not in_block
                continue
            if not in_block:
                continue
        elif line.lstrip().startswith(("#", "::", "REM ")):
            continue
        found.extend(_launcher_findings(line, rel, number))
    return found
