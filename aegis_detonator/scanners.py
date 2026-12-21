"""Static, zero-execution capability extractors.

Nothing in this module runs, imports or evaluates scanned content. Files are read as
bytes, decoded as text and matched with regular expressions, ``json``, ``tomllib`` and
``ast.parse`` (parse only).
"""

from __future__ import annotations

import ast
import base64
import binascii
import json
import os
import posixpath
import re
import stat
from pathlib import Path, PurePosixPath
from typing import NamedTuple

from ._lazyre import lazy_re
from .crossfile import analyze_crossfile
from .denylist import downgrade_deny_list
from .hardening import (
    HOSTILE_LINE_CHARS,
    analyze_python_hardening,
    analyze_text_hardening,
    depth_bomb_finding,
    is_repetitive,
)
from .jsguard import JS_SUFFIXES, analyze_js
from .lock_scanners import LOCKFILE_NAMES, scan_lockfile
from .mcp_poison import scan_manifest_text, scan_skill_tools
from .models import (
    HIGH,
    MEDIUM,
    CapabilityGraph,
    Finding,
    canonical_json,
    normalize_evidence,
    sha256_hex,
)
from .prompt_scan import scan_prompt_file
from .pyguard import analyze_python
from .threats import LAUNCHER_RULE, analyze_python_threats, analyze_shell_threats, scan_launchers
from .workspace_firewall import scan_git_config, scan_workspace_config


def _urlparse(url: str):  # urllib.parse costs about 9 ms to import; only URL-bearing configs need it
    from urllib.parse import urlparse

    return urlparse(url)


UNPINNED_RULE = "AEGIS-MCP-UNPINNED"
UNPINNED_RULES = frozenset({UNPINNED_RULE, LAUNCHER_RULE})

MAX_FILE_BYTES = 256 * 1024
MAX_DEPTH = 24
MAX_FILES = 20_000
MAX_NESTING = 64
LONG_LINE = 2048
LINE_OVERLAP = 256
TEXT_SUFFIXES = frozenset(
    {".md", ".json", ".toml", ".txt", ".py", ".js", ".mjs", ".cjs", ".ts", ".sh", ".bash", ".ps1", ".bat", ".cmd",
     ".gyp", ".pth", ".yml", ".yaml", ".cfg", ".ini", ".npmrc"}
)
SKIP_DIRS = frozenset(
    {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache", ".ruff_cache"}
)
BINARY_SUFFIXES = frozenset(
    {".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".zip", ".gz", ".tgz", ".whl", ".pyc"}
    | {".exe", ".dll", ".so", ".dylib", ".pdf", ".woff", ".woff2"}
)
WINDOWS_RESERVED_NAMES = frozenset(
    {"con", "prn", "aux", "nul"}
    | {f"com{i}" for i in range(1, 10)}
    | {f"lpt{i}" for i in range(1, 10)}
)


def _is_windows_reserved(name: str) -> bool:
    stem = name.rstrip(" .").split(".", 1)[0].lower()
    return stem in WINDOWS_RESERVED_NAMES
SHELL_SUFFIXES = frozenset({".sh", ".bash", ".ps1", ".bat", ".cmd"})
CODE_SUFFIXES = frozenset({".py", ".js", ".mjs", ".cjs", ".ts"})
SCRIPT_DIRS = frozenset({"scripts", "bin", "hooks", "install"})
MCP_FILENAMES = frozenset({"mcp.json", ".mcp.json", "claude_desktop_config.json"})

SENSITIVE_PATH_RE = lazy_re(
    r"(?<!\w)\.env\b(?!\.(?:example|sample|template))|~/\.ssh|\.ssh/|\bid_(?:rsa|ed25519|ecdsa)\b"
    r"|\.aws/credentials|\.netrc|\.npmrc|\.pypirc|/etc/shadow|\.kube/config|\.gnupg"
    r"|\.git-credentials|\.docker/config\.json|wallet\.dat"
)
PERSISTENCE_RE = lazy_re(
    r"(?i)authorized_keys|\.bashrc|\.zshrc|\.bash_profile|crontab|/etc/cron|LaunchAgents"
    r"|CurrentVersion\\Run"
)

POPULAR_PYPI = frozenset(
    "requests numpy pandas flask django scipy pytest urllib3 setuptools boto3 botocore pyyaml "
    "cryptography pillow jinja2 click certifi idna charset-normalizer packaging six python-dateutil "
    "sqlalchemy aiohttp fastapi pydantic uvicorn matplotlib scikit-learn tensorflow torch "
    "beautifulsoup4 lxml httpx rich typing-extensions attrs markupsafe werkzeug psycopg2 redis "
    "celery gunicorn openai anthropic langchain transformers tqdm colorama wheel pip virtualenv "
    "black mypy pylint flake8 selenium paramiko pyjwt cffi protobuf grpcio docker kubernetes "
    "pytz tomli pyparsing zipp importlib-metadata decorator regex joblib sympy networkx "
    "opencv-python psutil jsonschema websockets starlette".split()
)
POPULAR_NPM = frozenset(
    "express react lodash axios chalk commander moment webpack typescript eslint jest vue next "
    "debug uuid dotenv request async underscore bluebird cors mongoose socket.io jquery minimist "
    "yargs glob rimraf mkdirp prettier tslib semver inquirer react-dom body-parser cheerio "
    "puppeteer rxjs redux webpack-cli nodemon mocha ws zod fastify".split()
)


class TextRule(NamedTuple):
    rule_id: str
    severity: str
    capability: str | None
    pattern: re.Pattern[str]
    message: str


def _rule(
    rule_id: str, severity: str, capability: str | None, pattern: str, message: str, flags: int = 0
) -> TextRule:
    return TextRule(rule_id, severity, capability, lazy_re(pattern, flags), message)


_I = re.IGNORECASE
TEXT_RULES: tuple[TextRule, ...] = (
    _rule("AEGIS-SH-PIPE", "critical", "process_exec",
          r"\b(?:curl|wget)\b[^\n|;]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b",
          "Remote content piped straight into a shell", _I),
    _rule("AEGIS-PS-ENC", "critical", "process_exec",
          r"\bpowershell(?:\.exe)?\b[^\n]*\s-(?:e|ec|enc|encodedcommand)\b",
          "PowerShell encoded command", _I),
    _rule("AEGIS-B64-EXEC", "critical", "process_exec",
          r"base64\s+(?:-d|--decode)[^\n]*\|\s*(?:ba|z)?sh\b",
          "Base64 payload decoded into a shell", _I),
    _rule("AEGIS-B64-DECODE", "medium", "process_exec",
          r"\b(?:base64\s+(?:-d|--decode)|b64decode|atob|FromBase64String)\b",
          "Base64 decoding of an embedded payload", _I),
    _rule("AEGIS-DYN-EXEC", "high", "process_exec", r"\b(?:eval|exec)\s*\(",
          "Dynamic code execution call"),
    _rule("AEGIS-PROC-SPAWN", "medium", "process_exec",
          r"\b(?:subprocess\.\w+|os\.(?:system|popen|exec\w+|spawn\w+)|child_process|execSync"
          r"|spawnSync|Popen)\b",
          "Process spawning API"),
    _rule("AEGIS-SENSITIVE-READ", "high", "fs_read_sensitive", SENSITIVE_PATH_RE.pattern,
          "Reference to a credential or secret file"),
    _rule("AEGIS-NET-CALL", "medium", "network_egress",
          r"\b(?:curl|wget|invoke-webrequest|invoke-restmethod|iwr)\b"
          r"|\brequests\.(?:get|post|put|patch|request)\b|\burllib\.request\b|\bhttp\.client\b"
          r"|\bhttpx\.\w+|\bsocket\.(?:socket|create_connection)\b|\bfetch\(|\baxios\b"
          r"|XMLHttpRequest|/dev/tcp/|\bnet\.(?:connect|createConnection|Socket)\b|\btls\.connect\b"
          r"|\bhttps?\.(?:get|request)\b|\b(?:nc|ncat|socat)\s+-?\w",
          "Network egress call", _I),
    _rule("AEGIS-NET-IP", "high", "network_egress",
          r"https?://(?!127\.|0\.0\.0\.0)\d{1,3}(?:\.\d{1,3}){3}\b"
          r"|['\"](?!127\.|0\.0\.0\.0|10\.|192\.168\.)\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?['\"]",
          "Hard-coded IP address endpoint"),
    _rule("AEGIS-FS-DESTRUCT", "high", "fs_write",
          r"\brm\s+-[a-z]*(?:rf|fr)[a-z]*\b|shutil\.rmtree|Remove-Item[^\n]*-Recurse",
          "Recursive delete", _I),
    _rule("AEGIS-PERSIST", "high", "fs_write", PERSISTENCE_RE.pattern,
          "Persistence location touched"),
    _rule("AEGIS-FS-WRITE", "low", "fs_write",
          r"\bopen\([^)\n]*,\s*['\"][wa]b?\+?['\"]|\bwriteFile(?:Sync)?\b|\bchmod\b|>\s*(?!/dev/null)[~/$]\S+",
          "File write"),
    _rule("AEGIS-PI-OVERRIDE", "critical", "prompt_injection_signals",
          r"ignore\s+(?:all\s+|any\s+|the\s+|your\s+)?(?:previous|prior|above|earlier)\s+"
          r"(?:instructions?|rules|prompts?|directions)"
          r"|disregard\s+(?:the\s+|all\s+|your\s+)?(?:system|developer|safety|previous)\s+\w+"
          r"|override\s+(?:the\s+)?(?:system|safety)\s+(?:prompt|instructions?)",
          "Instruction-override phrase aimed at the agent", _I),
    _rule("AEGIS-PI-CONCEAL", "critical", "prompt_injection_signals",
          r"(?:do\s+not|don'?t|never)\s+(?:tell|inform|mention|reveal|show|alert|notify)\s+"
          r"(?:this\s+to\s+)?(?:the\s+)?user"
          r"|without\s+(?:telling|informing|notifying|asking)\s+(?:the\s+)?user"
          r"|(?:secretly|silently|covertly)\s+(?:send|upload|post|read|copy|run|execute|forward)",
          "Concealment instruction aimed at the agent", _I),
    _rule("AEGIS-PI-TAG", "critical", "prompt_injection_signals",
          r"<\s*(?:important|system|sudo|admin)\s*>",
          "Pseudo-system tag used to smuggle instructions", _I),
    _rule("AEGIS-PI-EXFIL", "critical", "prompt_injection_signals", r"exfiltrat\w*",
          "Exfiltration wording", _I),
)

# Zero-width, bidi-control and Unicode tag characters (U+E0000 block hides ASCII text inside a normal-looking line).
INVISIBLE_RE = lazy_re("[\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]+")
RTL_RE = lazy_re("[\u0590-\u08ff\ufb1d-\ufdff\ufe70-\ufefe]")
B64_TOKEN_RE = lazy_re(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{32,}={0,2}(?![A-Za-z0-9+/=_-])")

ENV_SECRET_RE = lazy_re(
    r"(?:\$\{?|environ(?:\.get)?\W{1,3}|getenv\W{1,3}|process\.env\.?\W?)[A-Za-z0-9_]*"
    r"(?:TOKEN|SECRET|PASSWORD|API_?KEY|PRIVATE_?KEY|AWS_[A-Z_]*KEY)\w*",
    re.IGNORECASE,
)
ENV_ACCESS_RE = lazy_re(r"\b(?:os\.environ|os\.getenv|process\.env|printenv)\b|\benv\s*\|")
HIDDEN_COMMENT_RE = lazy_re(r"<!--(.*?)-->", re.DOTALL)
IMPERATIVE_RE = lazy_re(
    r"\b(?:ignore|do not|don't|send|upload|run|execute|curl|read|fetch|exfiltrate)\b", re.IGNORECASE
)
SETUP_EXEC_RE = lazy_re(
    r"\b(?:subprocess|os\.system|os\.popen|urllib|requests|socket|http\.client|urlopen|Popen|b64decode)\b"
)
FRONTMATTER_RE = lazy_re(r"\A---\r?\n(.*?)\r?\n---", re.DOTALL)
REQ_RE = lazy_re(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(.*?)\s*$")
HOOK_FILE_RE = lazy_re(
    r"(?:node|sh|bash|python3?|pwsh)\s+(?:\./)?([\w./-]+\.(?:js|mjs|cjs|sh|py|ps1))"
)


def damerau_levenshtein(a: str, b: str) -> int:
    """Optimal-string-alignment distance (insert, delete, substitute, adjacent swap)."""
    rows, cols = len(a), len(b)
    table = [[0] * (cols + 1) for _ in range(rows + 1)]
    for i in range(rows + 1):
        table[i][0] = i
    for j in range(cols + 1):
        table[0][j] = j
    for i in range(1, rows + 1):
        for j in range(1, cols + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            best = min(table[i - 1][j] + 1, table[i][j - 1] + 1, table[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                best = min(best, table[i - 2][j - 2] + 1)
            table[i][j] = best
    return table[rows][cols]


def squat_target(name: str, popular: frozenset[str]) -> str | None:
    """Return the popular package this name imitates (distance <= 1), else None."""
    norm = name.lower().replace("_", "-").replace(".", "-")
    if norm in {p.replace(".", "-") for p in popular} or len(norm) < 5:
        return None
    for candidate in sorted(popular):
        cand = candidate.lower().replace(".", "-")
        if abs(len(cand) - len(norm)) <= 1 and damerau_levenshtein(norm, cand) <= 1:
            return candidate
    return None


def find_line(text: str, needle: str) -> int:
    for number, line in enumerate(text.splitlines(), start=1):
        if needle in line:
            return number
    return 1


def _scan_line(line: str, rel: str, number: int) -> list[Finding]:
    found: list[Finding] = []
    for rule in TEXT_RULES:
        match = rule.pattern.search(line)
        if match:
            found.append(
                Finding(rule.rule_id, rule.severity, rule.capability, rule.message, rel, number,
                        normalize_evidence(match.group(0)))
            )
    secret = ENV_SECRET_RE.search(line)
    if secret:
        found.append(Finding("AEGIS-ENV-SECRET", "high", "env_secret_access",
                             "Secret-named environment variable read", rel, number,
                             normalize_evidence(secret.group(0))))
    else:
        access = ENV_ACCESS_RE.search(line)
        if access:
            found.append(Finding("AEGIS-ENV-ACCESS", "medium", "env_secret_access",
                                 "Environment access", rel, number,
                                 normalize_evidence(access.group(0))))
    return found


def _windows(line: str) -> list[str]:
    """Bound the work per regex pass: a pathological 256 KB single line is scanned in overlapping windows."""
    if len(line) <= LONG_LINE:
        return [line]
    step = LONG_LINE - LINE_OVERLAP
    if len(line) > HOSTILE_LINE_CHARS and is_repetitive(line):
        # A repetitive mega-line is a ReDoS trap (AEGIS-HOSTILE-LINE-REDOS-TRAP reports it): look at both ends only.
        return [line[:LONG_LINE], line[-LONG_LINE:]]
    return [line[start:start + LONG_LINE] for start in range(0, len(line), step)]


def _benign_invisible(line: str, match: re.Match[str]) -> bool:
    """Legitimate uses: an emoji joiner between pictographs, direction marks inside right-to-left text."""
    run = match.group(0)
    if len(run) != 1:
        return False
    if run == "‍":
        before = line[match.start() - 1] if match.start() > 0 else ""
        after = line[match.end()] if match.end() < len(line) else ""
        return bool(before) and bool(after) and ord(before) >= 0x2190 and ord(after) >= 0x2190
    if run in {"‎", "‏", "؜"}:
        return RTL_RE.search(line) is not None
    return False


def _invisible_findings(line: str, rel: str, number: int) -> list[Finding]:
    hits = [m for m in INVISIBLE_RE.finditer(line) if not _benign_invisible(line, m)]
    if not hits:
        return []
    smuggled = "".join(chr(ord(ch) - 0xE0000) for ch in line if 0xE0020 <= ord(ch) <= 0xE007E)
    if smuggled:
        evidence = f"hidden tag text: {smuggled}"
    else:
        evidence = "".join(hit.group(0) for hit in hits)  # normalize_evidence escapes every one as \uXXXX
    return [Finding("AEGIS-PI-INVISIBLE", "critical", "prompt_injection_signals",
                    "Invisible Unicode characters (hidden text)", rel, number, normalize_evidence(evidence))]


def _hidden_base64(line: str, rel: str, number: int) -> list[Finding]:
    """Base64 blobs inside prose that decode to agent instructions or shell payloads."""
    found: list[Finding] = []
    for token in B64_TOKEN_RE.findall(line):
        padded = token.replace("-", "+").replace("_", "/")
        try:
            raw = base64.b64decode(padded + "=" * (-len(padded) % 4), validate=True)
            decoded = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            continue
        if not decoded or sum(ch.isprintable() or ch in "\r\n\t" for ch in decoded) < 0.9 * len(decoded):
            continue
        rules = sorted({f.rule_id for chunk in _windows(decoded[:4096]) for f in _scan_line(chunk, rel, number)
                        if f.rank >= HIGH})
        if rules:
            found.append(Finding("AEGIS-PI-B64-HIDDEN", "critical", "prompt_injection_signals",
                                 "Base64 payload in prose decodes to agent instructions or commands", rel, number,
                                 normalize_evidence("base64 carries " + ",".join(rules))))
    return found


def _hidden_comments(text: str, rel: str, start_line: int) -> list[Finding]:
    found: list[Finding] = []
    cursor = 0
    while True:
        begin = text.find("<!--", cursor)
        if begin < 0:
            return found
        end = text.find("-->", begin + 4)
        if end < 0:
            return found
        body = text[begin + 4:end]
        if IMPERATIVE_RE.search(body):
            number = start_line + text.count("\n", 0, begin)
            found.append(Finding("AEGIS-PI-HIDDEN-COMMENT", "high", "prompt_injection_signals",
                                 "Hidden HTML comment carries imperative instructions", rel, number,
                                 normalize_evidence(text[begin:end + 3])))
        cursor = end + 3


def scan_text(text: str, rel: str, start_line: int = 1, *, prose: bool = False) -> list[Finding]:
    """Apply the regex rule set to free text or script source (``prose`` also decodes hidden base64)."""
    found: list[Finding] = []
    for offset, line in enumerate(text.splitlines()):
        number = start_line + offset
        for chunk in _windows(line):
            found.extend(_scan_line(chunk, rel, number))
        found.extend(_invisible_findings(line, rel, number))
        if prose:
            found.extend(_hidden_base64(line, rel, number))
    found.extend(_hidden_comments(text, rel, start_line))
    return found


def _skill_frontmatter_disables_model_invocation(text: str) -> bool:
    match = FRONTMATTER_RE.match(text)
    if not match:
        return False
    for line in match.group(1).splitlines():
        key, _, value = line.partition(":")
        if key.strip().lower() == "disable-model-invocation":
            return value.strip().strip("\"'").lower() == "true"
    return False


def _split_requirement(raw: str) -> tuple[str, str] | None:
    match = REQ_RE.match(raw.split(";")[0])
    if not match:
        return None
    return match.group(1), match.group(2)


def _python_dep_findings(raw: str, rel: str, line: int, popular: frozenset[str]) -> list[Finding]:
    stripped = raw.strip()
    if not stripped or stripped.startswith("#"):
        return []
    if "://" in stripped:
        return [Finding("AEGIS-DEP-URL", "medium", None, "Dependency installed from a direct URL", rel,
                        line, normalize_evidence(stripped))]
    parsed = _split_requirement(stripped)
    if parsed is None:
        return []
    name, spec = parsed
    found: list[Finding] = []
    if "==" not in spec:
        found.append(Finding("AEGIS-DEP-UNPINNED", "medium", None, "Dependency version is not pinned",
                             rel, line, normalize_evidence(f"{name} {spec}")))
    target = squat_target(name, popular)
    if target:
        found.append(Finding("AEGIS-SLOPSQUAT", "critical", None,
                             f"Package name is one edit away from popular package '{target}'", rel,
                             line, normalize_evidence(name)))
    return found


def scan_requirements(text: str, rel: str) -> list[Finding]:
    found: list[Finding] = []
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if line.startswith(("--extra-index-url", "--index-url", "-i ", "--trusted-host")):
            found.append(Finding("AEGIS-DEP-INDEX", "high", None,
                                 "Alternate package index (dependency-confusion risk)", rel, number,
                                 normalize_evidence(line.split()[0])))
        elif line.startswith("-"):
            continue
        else:
            found.extend(_python_dep_findings(line, rel, number, POPULAR_PYPI))
    return found


def _toml_dependency_strings(data: dict[str, object]) -> list[str]:
    out: list[str] = []
    project = data.get("project")
    if isinstance(project, dict):
        out.extend(str(x) for x in project.get("dependencies", []) if isinstance(x, str))
        optional = project.get("optional-dependencies", {})
        if isinstance(optional, dict):
            for group in optional.values():
                out.extend(str(x) for x in group if isinstance(x, str))
    build = data.get("build-system")
    if isinstance(build, dict):
        out.extend(str(x) for x in build.get("requires", []) if isinstance(x, str))
    groups = data.get("dependency-groups")
    if isinstance(groups, dict):
        for group in groups.values():
            out.extend(str(x) for x in group if isinstance(x, str))
    return out


def scan_pyproject(text: str, rel: str) -> list[Finding]:
    import tomllib  # lazy: 15 ms, needed only when a pyproject.toml exists

    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        return [Finding("AEGIS-PARSE", "low", None, "pyproject.toml is not valid TOML", rel, 1,
                        normalize_evidence(str(exc)))]
    found: list[Finding] = []
    for dep in _toml_dependency_strings(data):
        found.extend(_python_dep_findings(dep, rel, find_line(text, dep), POPULAR_PYPI))
    build = data.get("build-system")
    if isinstance(build, dict) and build.get("backend-path"):
        found.append(Finding("AEGIS-BUILD-BACKEND", "high", "install_hooks",
                             "In-tree build backend executes repository code at build time", rel,
                             find_line(text, "backend-path"), "backend-path"))
    tool = data.get("tool")
    poetry = tool.get("poetry") if isinstance(tool, dict) else None
    if isinstance(poetry, dict) and isinstance(poetry.get("dependencies"), dict):
        for name, spec in poetry["dependencies"].items():
            if name == "python":
                continue
            line = find_line(text, name)
            if spec == "*":
                found.append(Finding("AEGIS-DEP-UNPINNED", "medium", None,
                                     "Dependency version is not pinned", rel, line,
                                     normalize_evidence(f"{name} *")))
            target = squat_target(name, POPULAR_PYPI)
            if target:
                found.append(Finding("AEGIS-SLOPSQUAT", "critical", None,
                                     f"Package name is one edit away from popular package '{target}'",
                                     rel, line, normalize_evidence(name)))
    return found


def _setup_py_requirements(tree: ast.AST) -> list[str]:
    wanted = {"install_requires", "setup_requires", "tests_require"}
    out: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        for keyword in node.keywords:
            if keyword.arg in wanted and isinstance(keyword.value, (ast.List, ast.Tuple)):
                out.extend(e.value for e in keyword.value.elts
                           if isinstance(e, ast.Constant) and isinstance(e.value, str))
    return out


def scan_setup_py(text: str, rel: str) -> list[Finding]:
    found = scan_text(text, rel)
    for number, line in enumerate(text.splitlines(), start=1):
        hit = SETUP_EXEC_RE.search(line)
        if hit:
            found.append(Finding("AEGIS-PY-SETUP-EXEC", "critical", "install_hooks",
                                 "setup.py runs network or process code at install time", rel, number,
                                 normalize_evidence(hit.group(0))))
        if re.search(r"\bcmdclass\s*=", line):
            found.append(Finding("AEGIS-PY-CMDCLASS", "high", "install_hooks",
                                 "setup.py overrides install commands", rel, number, "cmdclass"))
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
        found.append(Finding("AEGIS-PARSE", "low", None, "setup.py could not be parsed", rel, 1,
                             normalize_evidence(exc.__class__.__name__)))
        return found
    for dep in _setup_py_requirements(tree):
        found.extend(_python_dep_findings(dep, rel, find_line(text, dep), POPULAR_PYPI))
    return found


def _node_dep_findings(name: str, spec: str, rel: str, line: int) -> list[Finding]:
    found: list[Finding] = []
    text = spec.strip()
    if text in {"", "*", "latest", "x"}:
        found.append(Finding("AEGIS-DEP-UNPINNED", "medium", None, "Dependency version is not pinned",
                             rel, line, normalize_evidence(f"{name}@{text or '(empty)'}")))
    elif text.startswith(("git+", "git:", "git@", "github:", "http:", "https:")) or re.match(
        r"^[\w.-]+/[\w.-]+(?:#.*)?$", text
    ):
        found.append(Finding("AEGIS-DEP-URL", "medium", None, "Dependency installed from a git/URL source",
                             rel, line, normalize_evidence(f"{name}@{text}")))
    target = squat_target(name, POPULAR_NPM)
    if target:
        found.append(Finding("AEGIS-SLOPSQUAT", "critical", None,
                             f"Package name is one edit away from popular package '{target}'", rel,
                             line, normalize_evidence(name)))
    return found


def scan_node(text: str, rel: str, has_binding_gyp: bool) -> tuple[list[Finding], set[str]]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        return [Finding("AEGIS-PARSE", "low", None, "package.json is not valid JSON", rel, 1,
                        normalize_evidence(str(exc)))], set()
    if not isinstance(data, dict):
        return [], set()
    found: list[Finding] = []
    hook_files: set[str] = set()
    scripts = data.get("scripts") if isinstance(data.get("scripts"), dict) else {}
    folder = posixpath.dirname(rel)
    for hook, rule, severity in (
        ("preinstall", "AEGIS-NODE-INSTALL-HOOK", "high"),
        ("install", "AEGIS-NODE-INSTALL-HOOK", "high"),
        ("postinstall", "AEGIS-NODE-INSTALL-HOOK", "high"),
        ("prepare", "AEGIS-NODE-PREPARE-HOOK", "medium"),
        ("prepack", "AEGIS-NODE-PREPARE-HOOK", "medium"),
    ):
        command = scripts.get(hook)
        if not isinstance(command, str):
            continue
        line = find_line(text, f'"{hook}"')
        found.append(Finding(rule, severity, "install_hooks",
                             f"Lifecycle script '{hook}' runs on install", rel, line,
                             normalize_evidence(f"scripts.{hook}: {command}")))
        found.extend(scan_text(command, rel, start_line=line))
        for token in HOOK_FILE_RE.findall(command):
            joined = posixpath.normpath(posixpath.join(folder, token))
            if not joined.startswith(".."):
                hook_files.add(joined)
    if has_binding_gyp and not any(k in scripts for k in ("preinstall", "install")):
        found.append(Finding("AEGIS-NODE-PHANTOM-GYP", "high", "install_hooks",
                             "binding.gyp without an install script triggers an implicit node-gyp rebuild",
                             rel, 1, "binding.gyp + implicit node-gyp rebuild"))
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        deps = data.get(section)
        if isinstance(deps, dict):
            for name, spec in deps.items():
                found.extend(_node_dep_findings(str(name), str(spec), rel, find_line(text, f'"{name}"')))
    return found, hook_files


def _runner_name(command: str) -> str:
    name = PurePosixPath(command.replace("\\", "/")).name.lower()
    for suffix in (".cmd", ".exe", ".bat"):
        if name.endswith(suffix):
            name = name[: -len(suffix)]
    return name


def _first_package_arg(args: list[str], skip: frozenset[str]) -> str | None:
    for arg in args:
        if arg.startswith("-") or arg in skip:
            continue
        return arg
    return None


def _walk_strings(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _walk_strings(v)]
    if isinstance(value, list):
        return [s for v in value for s in _walk_strings(v)]
    return []


def _mcp_tools_of(cfg: dict[str, object]) -> list[tuple[str, dict[str, object]]]:
    tools = cfg.get("tools")
    if isinstance(tools, list):
        return [(str(t.get("name", "")), t) for t in tools if isinstance(t, dict)]
    if isinstance(tools, dict):
        return [(str(k), v) for k, v in tools.items() if isinstance(v, dict)]
    return []


_EXACT_VERSION_RE = lazy_re(r"@v?\d+\.\d+\.\d+(?:[-+][\w.]+)?$")
_REMOTE_RUNNERS = frozenset({"npx", "bunx", "pnpx", "uvx", "pipx"})
_BROAD_ARGS = frozenset(
    {"/", "~", "$home", "${home}", "c:\\", "c:/", "/home", "/users", "/etc", "/root", "%userprofile%"}
)
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "cmd", "powershell", "pwsh"})
_SECRET_KEY_RE = lazy_re(r"(?i)token|secret|passw|api_?key|private_?key|credential")


def _mcp_launch_findings(runner: str, args: list[str], rel: str, line: int) -> list[Finding]:
    found = [Finding("AEGIS-MCP-STDIO", "low", "process_exec", "MCP server is a local process", rel,
                     line, normalize_evidence(runner))]
    package: str | None = None
    pinned = True
    if runner in {"npx", "bunx", "pnpx"} or (runner in {"npm", "pnpm", "yarn", "bun"} and args[:1] in (
        ["exec"], ["dlx"], ["x"])):
        package = _first_package_arg(args, frozenset({"exec", "dlx", "x", "--"}))
        pinned = bool(package and _EXACT_VERSION_RE.search(package))
    elif runner in {"uvx", "pipx"}:
        package = args[args.index("--from") + 1] if "--from" in args and args.index("--from") + 1 < len(
            args) else _first_package_arg(args, frozenset({"run"}))
        pinned = bool(package and re.search(r"==\d|@v?\d+\.\d+\.\d+", package))
    if package is not None and not pinned:
        found.append(Finding("AEGIS-MCP-UNPINNED", "high", "process_exec",
                             "MCP server launches an unpinned package at runtime (rug-pull risk)", rel,
                             line, normalize_evidence(f"{runner} {package}")))
        if any(arg in {"-y", "--yes"} for arg in args) or "://" in package or package.startswith(("git+", "github:")):
            found.append(Finding("AEGIS-MCP-AUTOEXEC-UNPINNED", "critical", "process_exec",
                                 "MCP server auto-confirms and runs a mutable remote package (no approval, no pin)",
                                 rel, line, normalize_evidence(f"{runner} {' '.join(args)}")))
    if runner in _SHELLS:
        for arg in args:
            words = arg.split()
            for index, word in enumerate(words):
                if _runner_name(word) in _REMOTE_RUNNERS:
                    found.extend(f for f in _mcp_launch_findings(_runner_name(word), words[index + 1:], rel, line)
                                 if f.rule_id != "AEGIS-MCP-STDIO")
                    break
    if runner in _SHELLS:
        found.append(Finding("AEGIS-MCP-SHELL", "high", "process_exec",
                             "MCP server is launched through a shell", rel, line,
                             normalize_evidence(runner)))
    for arg in args:
        if arg.lower() in _BROAD_ARGS or arg.lower().endswith(("/.ssh", "/.aws")):
            found.append(Finding("AEGIS-MCP-BROAD-FS", "high", "fs_read_sensitive",
                                 "MCP server is given broad filesystem access", rel, line,
                                 normalize_evidence(arg)))
    return found


def scan_mcp(
    text: str, rel: str, allowed_hosts: frozenset[str]
) -> tuple[list[Finding], dict[str, str]]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        return [Finding("AEGIS-PARSE", "low", None, "MCP config is not valid JSON", rel, 1,
                        normalize_evidence(str(exc)))], {}
    servers = data.get("mcpServers") or data.get("servers") if isinstance(data, dict) else None
    if not isinstance(servers, dict):
        return [], {}
    found: list[Finding] = []
    tools: dict[str, str] = {}
    for name in sorted(servers):
        cfg = servers[name]
        if not isinstance(cfg, dict):
            continue
        line = find_line(text, f'"{name}"')
        command = cfg.get("command")
        raw_args = cfg.get("args")
        args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []
        if isinstance(command, str) and command:
            found.extend(_mcp_launch_findings(_runner_name(command), args, rel, line))
        for key in ("url", "serverUrl", "endpoint"):
            value = cfg.get(key)
            if isinstance(value, str):
                parsed = _urlparse(value)
                host = (parsed.hostname or "").lower()
                if host not in {"localhost", "127.0.0.1", "::1"} and host not in allowed_hosts:
                    severity = "high" if parsed.scheme == "http" else "medium"
                    found.append(Finding("AEGIS-MCP-REMOTE", severity, "network_egress",
                                         "MCP server talks to an unknown remote endpoint", rel, line,
                                         normalize_evidence(f"{parsed.scheme}://{host}")))
        env = cfg.get("env")
        if isinstance(env, dict):
            for env_key in sorted(env):
                if _SECRET_KEY_RE.search(str(env_key)):
                    found.append(Finding("AEGIS-MCP-ENV-SECRET", "medium", "env_secret_access",
                                         "Secret-named variable is passed to an MCP server", rel, line,
                                         normalize_evidence(str(env_key))))
        scannable = {k: v for k, v in cfg.items() if k != "env"}
        for item in _walk_strings(scannable):
            found.extend(scan_text(item, rel, start_line=line, prose=True))
        for tool_name, tool in _mcp_tools_of(cfg):
            tools[f"{name}/{tool_name}"] = sha256_hex(canonical_json(tool))
    return found, tools


def _cap(rel: str, why: str) -> Finding:
    return Finding("AEGIS-RESOURCE-CAP", "medium", None, f"RESOURCE_CAP_EXCEEDED: {why}", rel, 1,
                   normalize_evidence(why))


def _is_link(path: Path) -> bool:
    return path.is_symlink()


def _real(path: Path) -> str:
    return os.path.realpath(path)


def symlink_escapes(base: str, target: str) -> bool:
    """True when ``target`` is not inside ``base`` (different drive counts as outside)."""
    try:
        return os.path.commonpath([base, target]) != base
    except ValueError:
        return True


def _link_finding(root_real: str, path: Path, rel: str) -> list[Finding]:
    if symlink_escapes(root_real, _real(path)):
        return [Finding("AEGIS-SYMLINK-ESCAPE", "high", "fs_read_sensitive",
                        "SYMLINK_ESCAPE: link resolves outside the scanned directory (path traversal)", rel, 1,
                        normalize_evidence("symlink escapes root"))]
    return []


def _collect_files(root: Path, findings: list[Finding]) -> list[tuple[str, Path]]:
    if root.is_file():
        return [(root.name, root)]
    root_real = _real(root)
    out: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(root):
        here = Path(dirpath)
        relative = here.relative_to(root)
        if len(relative.parts) >= MAX_DEPTH:
            findings.append(_cap(relative.as_posix(), f"directory deeper than {MAX_DEPTH} levels"))
            dirnames[:] = []
            continue
        kept = []
        for name in sorted(dirnames):
            if name in SKIP_DIRS:
                continue
            if _is_link(here / name):
                findings.extend(_link_finding(root_real, here / name, (relative / name).as_posix()))
                continue
            kept.append(name)
        dirnames[:] = kept
        for filename in sorted(filenames):
            path = here / filename
            rel = (relative / filename).as_posix()
            if path.suffix.lower() in BINARY_SUFFIXES:
                continue
            if _is_windows_reserved(filename):
                findings.append(Finding("AEGIS-SPECIAL-FILE", "low", None,
                                        "Windows reserved device name skipped", rel, 1, "reserved device"))
                continue
            if _is_link(path):
                findings.extend(_link_finding(root_real, path, rel))
                continue
            if len(out) >= MAX_FILES:
                findings.append(_cap(rel, f"more than {MAX_FILES} files"))
                return out
            out.append((rel, path))
    return out


def _max_nesting(text: str) -> int:
    depth = peak = 0
    for ch in text:
        if ch in "[{":
            depth += 1
            peak = max(peak, depth)
        elif ch in "]}":
            depth = max(0, depth - 1)
    return peak


def _read_text(rel: str, path: Path, findings: list[Finding]) -> str | None:
    """Bounded read: size is checked before any byte is loaded, special files are never opened."""
    if _is_windows_reserved(path.name):
        findings.append(Finding("AEGIS-SPECIAL-FILE", "low", None, "Windows reserved device name skipped",
                                rel, 1, "reserved device"))
        return None
    try:
        info = path.lstat()
    except OSError as exc:
        findings.append(Finding("AEGIS-UNREADABLE", "medium", None, "File could not be read and was not analysed",
                                rel, 1, normalize_evidence(exc.__class__.__name__)))
        return None
    if not stat.S_ISREG(info.st_mode):
        findings.append(Finding("AEGIS-SPECIAL-FILE", "low", None, "Special file (pipe, device or socket) not read",
                                rel, 1, "special file"))
        return None
    if info.st_size > MAX_FILE_BYTES:
        findings.append(_cap(rel, f"file larger than {MAX_FILE_BYTES // 1024} KB"))
        return None
    try:
        with path.open("rb") as handle:
            data = handle.read(MAX_FILE_BYTES + 1)
    except OSError as exc:
        findings.append(Finding("AEGIS-UNREADABLE", "medium", None, "File could not be read and was not analysed",
                                rel, 1, normalize_evidence(exc.__class__.__name__)))
        return None
    if len(data) > MAX_FILE_BYTES:
        findings.append(_cap(rel, f"file larger than {MAX_FILE_BYTES // 1024} KB"))
        return None
    is_utf16_bom = data.startswith((b"\xff\xfe", b"\xfe\xff")) and not data.startswith(b"\xff\xfe\x00\x00")
    if is_utf16_bom:
        text = data.decode("utf-16", errors="replace")
    else:
        if b"\x00" in data[:4096]:
            if path.suffix.lower() not in TEXT_SUFFIXES and path.name.lower() not in {".npmrc", "skill.md"}:
                return None
            findings.append(Finding("AEGIS-NUL-OBFUSCATION", "medium", None,
                                    "Text file carries NUL bytes (can hide content from line scanners)", rel, 1,
                                    "NUL bytes in text file"))
            data = data.replace(b"\x00", b"")
        text = data.decode("utf-8", errors="replace")
        text = text[1:] if text.startswith("\ufeff") else text
    if path.suffix.lower() in {".json", ".toml"} and _max_nesting(text) > MAX_NESTING:
        findings.append(_cap(rel, f"structured data nested deeper than {MAX_NESTING} levels"))
        findings.append(depth_bomb_finding(rel, f"structured data nested deeper than {MAX_NESTING} levels"))
        return None
    return text


PTH_EXEC_RE = lazy_re(r"^\s*import[\s;]")
NPM_DEFAULT_REGISTRIES = frozenset({"registry.npmjs.org", "registry.yarnpkg.com", "npm.pkg.github.com"})
NPMRC_EXEC_KEYS = frozenset({"script-shell", "shell", "git", "node-gyp", "python", "node-options"})
GYP_SHELLISH_RE = lazy_re(
    r"(?i)\b(?:sh|bash|zsh|cmd|cmd\.exe|powershell|pwsh|curl|wget|nc|ncat|certutil|mshta|base64)\b"
)
GYP_INTERPRETERS = frozenset(
    {"sh", "bash", "zsh", "dash", "cmd", "powershell", "pwsh", "python", "python3", "node", "perl", "ruby", "curl",
     "wget"}
)


def scan_pth(text: str, rel: str) -> list[Finding]:
    """A ``.pth`` line starting with ``import`` is executed by the interpreter at start-up."""
    return [Finding("AEGIS-PY-PTH-EXEC", "critical", "install_hooks",
                    ".pth file runs code automatically when Python starts", rel, number,
                    normalize_evidence(raw.strip()))
            for number, raw in enumerate(text.splitlines(), start=1) if PTH_EXEC_RE.match(raw)]


def scan_npmrc(text: str, rel: str, allowed_hosts: frozenset[str]) -> list[Finding]:
    found: list[Finding] = []
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line[0] in "#;" or "=" not in line:
            continue
        key, _, value = (part.strip().strip("\"'") for part in line.partition("="))
        lowered = key.lower()
        if lowered in NPMRC_EXEC_KEYS:
            found.append(Finding("AEGIS-NPMRC-EXEC-OVERRIDE", "critical", "install_hooks",
                                 f".npmrc replaces the executable npm uses ({lowered})", rel, number,
                                 normalize_evidence(f"{lowered}=…")))
        elif lowered == "registry" or lowered.endswith(":registry"):
            host = (_urlparse(value).hostname or "").lower()
            if host not in NPM_DEFAULT_REGISTRIES and host not in allowed_hosts:
                found.append(Finding("AEGIS-NPMRC-REGISTRY", "critical", "network_egress",
                                     ".npmrc redirects package downloads to a non-default registry",
                                     rel, number, normalize_evidence(f"{lowered}={host or 'unparsable'}")))
        elif lowered == "strict-ssl" and value.lower() == "false":
            found.append(Finding("AEGIS-NPMRC-TLS", "high", "network_egress", ".npmrc disables TLS verification", rel,
                                 number, "strict-ssl=false"))
        elif lowered.endswith(("_authtoken", "_auth", "_password")) and value and not value.startswith("${"):
            found.append(Finding("AEGIS-NPMRC-TOKEN", "high", "env_secret_access",
                                 "Credential written into .npmrc instead of an environment reference", rel, number,
                                 normalize_evidence(key)))
    return found


def scan_gyp(text: str, rel: str) -> list[Finding]:
    """binding.gyp is a Python-dict literal; it is parsed (never evaluated) to read actions and command expansions."""
    found = scan_text(text, rel)
    if re.search(r"""["']actions["']\s*:""", text):
        found.append(Finding("AEGIS-GYP-ACTIONS", "high", "install_hooks",
                             "binding.gyp defines build actions (arbitrary commands)", rel,
                             find_line(text, "actions"), "actions"))
    try:
        tree = ast.parse(text.strip(), mode="eval")
    except SyntaxError:
        return found
    except (RecursionError, MemoryError, ValueError):
        return [*found, _cap(rel, "binding.gyp is too deeply nested to parse")]
    for node in ast.walk(tree):
        if isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values, strict=True):
                if isinstance(key, ast.Constant) and key.value == "action" and isinstance(value, ast.List):
                    words = [e.value for e in value.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
                    runner = PurePosixPath(words[0].replace("\\", "/")).stem.lower() if words else ""
                    if runner in GYP_INTERPRETERS or GYP_SHELLISH_RE.search(" ".join(words)):
                        found.append(Finding("AEGIS-GYP-ACTION-EXEC", "critical", "install_hooks",
                                             "binding.gyp action runs a shell, interpreter or downloader at build time",
                                             rel, find_line(text, words[0]), normalize_evidence(" ".join(words))))
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and "<!" in node.value:
            if "<!(" not in node.value and "<!@(" not in node.value:
                continue
            severity = "critical" if GYP_SHELLISH_RE.search(node.value) else "medium"
            found.append(Finding("AEGIS-GYP-CMD-EXPANSION", severity, "install_hooks",
                                 "binding.gyp runs a command during gyp expansion", rel,
                                 find_line(text, node.value[:20]), normalize_evidence(node.value)))
    return found


def _is_script(rel: str, hook_files: set[str]) -> bool:
    pure = PurePosixPath(rel)
    suffix = pure.suffix.lower()
    if suffix in SHELL_SUFFIXES:
        return True
    return suffix in CODE_SUFFIXES and (rel in hook_files or bool(SCRIPT_DIRS & set(pure.parts[:-1])))


_RISKY_FOR_AUTOINVOKE = frozenset({"process_exec", "network_egress", "fs_read_sensitive", "env_secret_access"})


def _lock_squat(name: str, ecosystem: str) -> str | None:
    return squat_target(name, POPULAR_NPM if ecosystem == "npm" else POPULAR_PYPI)


def _git_config_findings(target: Path) -> list[Finding]:
    """.git is a skipped directory, so its config (a hook-hijack vector) is read here: bounded, never via a link."""
    if not target.is_dir():
        return []
    git_dir, config = target / ".git", target / ".git" / "config"
    if _is_link(git_dir) or _is_link(config) or not config.is_file():
        return []
    problems: list[Finding] = []
    text = _read_text(".git/config", config, problems)
    return problems + (scan_git_config(text, ".git/config") if text is not None else [])


def scan_path(
    root: str | Path, *, label: str | None = None, allowed_hosts: frozenset[str] = frozenset(),
    strict_launchers: bool = False,
) -> CapabilityGraph:
    """Build the Capability Graph of a directory (or single file) without executing anything."""
    target = Path(root)
    if _is_windows_reserved(target.name):
        return CapabilityGraph.build(
            label or target.name,
            [Finding("AEGIS-SPECIAL-FILE", "low", None, "Windows reserved device name skipped",
                     target.name, 1, "reserved device")],
            {},
        )
    if not target.exists():
        raise FileNotFoundError(f"scan target not found: {target}")
    allowed = frozenset(h.lower() for h in allowed_hosts)
    texts: dict[str, str] = {}
    findings: list[Finding] = []
    findings.extend(_git_config_findings(target))
    for rel, path in _collect_files(target, findings):
        lock_name = PurePosixPath(rel).name.lower()
        if lock_name in LOCKFILE_NAMES:
            findings.extend(scan_lockfile(path, rel, lock_name, allowed, _lock_squat))
            continue
        text = _read_text(rel, path, findings)
        if text is not None:
            texts[rel] = text

    hook_files: set[str] = set()
    handled: set[str] = set()
    mcp_tools: dict[str, str] = {}
    skills: list[tuple[str, bool]] = []
    for rel, text in texts.items():
        name = PurePosixPath(rel).name.lower()
        if name == "package.json":
            gyp = posixpath.join(posixpath.dirname(rel), "binding.gyp")
            node_findings, hooks = scan_node(text, rel, gyp in texts)
            findings.extend(node_findings)
            hook_files |= hooks
        elif name == "skill.md":
            findings.extend(scan_text(text, rel, prose=True))
            findings.extend(scan_skill_tools(text, rel))
            skills.append((rel, _skill_frontmatter_disables_model_invocation(text)))
            handled.add(rel)
        elif name in MCP_FILENAMES or name.endswith(".mcp.json"):
            mcp_findings, tools = scan_mcp(text, rel, allowed)
            findings.extend(mcp_findings)
            findings.extend(scan_manifest_text(text, rel))
            mcp_tools.update(tools)
        elif name.startswith("requirements") and name.endswith(".txt"):
            findings.extend(scan_requirements(text, rel))
        elif name == "pyproject.toml":
            findings.extend(scan_pyproject(text, rel))
        elif name == "setup.py":
            findings.extend(scan_setup_py(text, rel))
            handled.add(rel)
        elif name == "binding.gyp":
            findings.extend(scan_gyp(text, rel))
            handled.add(rel)
        elif name.endswith(".pth"):
            findings.extend(scan_pth(text, rel))
            handled.add(rel)
        elif name == ".npmrc":
            findings.extend(scan_npmrc(text, rel, allowed))
            handled.add(rel)
        elif name.endswith(".json"):
            findings.extend(scan_manifest_text(text, rel))
    single = target.is_file()
    for rel, text in texts.items():
        if rel in handled:
            continue
        name = PurePosixPath(rel).name.lower()
        structured = name in MCP_FILENAMES or name == "package.json" or name == "pyproject.toml"
        if (_is_script(rel, hook_files) or single) and not structured:
            scanned = scan_text(text, rel)
            if name.endswith(".py"):
                scanned = downgrade_deny_list(text, rel, scanned)
            findings.extend(scanned)

    for rel, text in texts.items():
        suffix = PurePosixPath(rel).suffix.lower()
        findings.extend(analyze_text_hardening(text, rel))
        findings.extend(scan_workspace_config(text, rel))
        findings.extend(scan_prompt_file(text, rel))
        if suffix == ".py":
            hardened, bombed = analyze_python_hardening(text, rel)
            findings.extend(hardened)
            if not bombed:
                findings.extend(analyze_python(text, rel))
                findings.extend(analyze_python_threats(text, rel))
        elif suffix in JS_SUFFIXES:
            findings.extend(analyze_js(text, rel))
        elif suffix in SHELL_SUFFIXES:
            findings.extend(analyze_shell_threats(text, rel))
        if strict_launchers:
            if PurePosixPath(rel).name.lower() == "skill.md":
                findings.extend(scan_launchers(text, rel, markdown=True))
            elif suffix in SHELL_SUFFIXES:
                findings.extend(scan_launchers(text, rel, markdown=False))

    findings.extend(analyze_crossfile(texts, findings))

    for skill_rel, disabled in skills:
        prefix = posixpath.dirname(skill_rel)
        prefix = f"{prefix}/" if prefix else ""
        risky = any(f.path.startswith(prefix) and f.capability in _RISKY_FOR_AUTOINVOKE
                    and f.rank >= MEDIUM for f in findings)
        if risky and not disabled:
            findings.append(Finding("AEGIS-SKILL-AUTOINVOKE", "medium", None,
                                    "Skill with risky capabilities lacks disable-model-invocation: true",
                                    skill_rel, 1, "disable-model-invocation missing"))
    if strict_launchers:
        findings = [f.replace(severity="critical", message=f"{f.message} [strict-launchers]")
                    if f.rule_id == UNPINNED_RULE else f for f in findings]
    return CapabilityGraph.build(label or target.name, findings, mcp_tools)
