"""Static, zero-execution capability extractors.

Nothing in this module runs, imports or evaluates scanned content. Files are read as
bytes, decoded as text and matched with regular expressions, ``json``, ``tomllib`` and
``ast.parse`` (parse only).
"""

from __future__ import annotations

import ast
import json
import os
import posixpath
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from urllib.parse import urlparse

from .models import (
    MEDIUM,
    CapabilityGraph,
    Finding,
    canonical_json,
    normalize_evidence,
    sha256_hex,
)

MAX_FILE_BYTES = 2_000_000
SKIP_DIRS = frozenset(
    {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache", ".ruff_cache"}
)
BINARY_SUFFIXES = frozenset(
    {".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".zip", ".gz", ".tgz", ".whl", ".pyc"}
    | {".exe", ".dll", ".so", ".dylib", ".pdf", ".woff", ".woff2"}
)
SHELL_SUFFIXES = frozenset({".sh", ".bash", ".ps1", ".bat", ".cmd"})
CODE_SUFFIXES = frozenset({".py", ".js", ".mjs", ".cjs", ".ts"})
SCRIPT_DIRS = frozenset({"scripts", "bin", "hooks", "install"})
MCP_FILENAMES = frozenset({"mcp.json", ".mcp.json", "claude_desktop_config.json"})

SENSITIVE_PATH_RE = re.compile(
    r"(?<!\w)\.env\b(?!\.(?:example|sample|template))|~/\.ssh|\.ssh/|\bid_(?:rsa|ed25519|ecdsa)\b"
    r"|\.aws/credentials|\.netrc|\.npmrc|\.pypirc|/etc/shadow|\.kube/config|\.gnupg"
    r"|\.git-credentials|\.docker/config\.json|wallet\.dat"
)
PERSISTENCE_RE = re.compile(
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


@dataclass(frozen=True)
class TextRule:
    rule_id: str
    severity: str
    capability: str | None
    pattern: re.Pattern[str]
    message: str


def _rule(
    rule_id: str, severity: str, capability: str | None, pattern: str, message: str, flags: int = 0
) -> TextRule:
    return TextRule(rule_id, severity, capability, re.compile(pattern, flags), message)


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
    _rule("AEGIS-PI-INVISIBLE", "critical", "prompt_injection_signals",
          "[\u200b-\u200f\u2060-\u2064\ufeff\u202a-\u202e]+",
          "Invisible Unicode characters (hidden text)"),
)

ENV_SECRET_RE = re.compile(
    r"(?:\$\{?|environ(?:\.get)?\W{1,3}|getenv\W{1,3}|process\.env\.?\W?)[A-Za-z0-9_]*"
    r"(?:TOKEN|SECRET|PASSWORD|API_?KEY|PRIVATE_?KEY|AWS_[A-Z_]*KEY)\w*",
    re.IGNORECASE,
)
ENV_ACCESS_RE = re.compile(r"\b(?:os\.environ|os\.getenv|process\.env|printenv)\b|\benv\s*\|")
HIDDEN_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
IMPERATIVE_RE = re.compile(
    r"\b(?:ignore|do not|don't|send|upload|run|execute|curl|read|fetch|exfiltrate)\b", re.IGNORECASE
)
SETUP_EXEC_RE = re.compile(
    r"\b(?:subprocess|os\.system|os\.popen|urllib|requests|socket|http\.client|urlopen|Popen|b64decode)\b"
)
FRONTMATTER_RE = re.compile(r"\A---\r?\n(.*?)\r?\n---", re.DOTALL)
REQ_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(.*?)\s*$")
HOOK_FILE_RE = re.compile(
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


def scan_text(text: str, rel: str, start_line: int = 1) -> list[Finding]:
    """Apply the regex rule set to free text or script source."""
    found: list[Finding] = []
    for offset, line in enumerate(text.splitlines()):
        number = start_line + offset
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
    for comment in HIDDEN_COMMENT_RE.finditer(text):
        if IMPERATIVE_RE.search(comment.group(1)):
            number = start_line + text.count("\n", 0, comment.start())
            found.append(Finding("AEGIS-PI-HIDDEN-COMMENT", "high", "prompt_injection_signals",
                                 "Hidden HTML comment carries imperative instructions", rel, number,
                                 normalize_evidence(comment.group(0))))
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
    except (SyntaxError, ValueError) as exc:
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


_BROAD_ARGS = frozenset(
    {"/", "~", "$home", "${home}", "c:\\", "c:/", "/home", "/users", "/etc", "/root", "%userprofile%"}
)
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "cmd", "powershell", "pwsh"})
_SECRET_KEY_RE = re.compile(r"(?i)token|secret|passw|api_?key|private_?key|credential")


def _mcp_launch_findings(runner: str, args: list[str], rel: str, line: int) -> list[Finding]:
    found = [Finding("AEGIS-MCP-STDIO", "low", "process_exec", "MCP server is a local process", rel,
                     line, normalize_evidence(runner))]
    package: str | None = None
    pinned = True
    if runner in {"npx", "bunx", "pnpx"} or (runner in {"npm", "pnpm", "yarn", "bun"} and args[:1] in (
        ["exec"], ["dlx"], ["x"])):
        package = _first_package_arg(args, frozenset({"exec", "dlx", "x", "--"}))
        pinned = bool(package and re.search(r"@v?\d[^@/]*$", package))
    elif runner in {"uvx", "pipx"}:
        package = args[args.index("--from") + 1] if "--from" in args and args.index("--from") + 1 < len(
            args) else _first_package_arg(args, frozenset({"run"}))
        pinned = bool(package and re.search(r"==|@v?\d", package))
    if package is not None and not pinned:
        found.append(Finding("AEGIS-MCP-UNPINNED", "high", "process_exec",
                             "MCP server launches an unpinned package at runtime (rug-pull risk)", rel,
                             line, normalize_evidence(f"{runner} {package}")))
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
                parsed = urlparse(value)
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
            found.extend(scan_text(item, rel, start_line=line))
        for tool_name, tool in _mcp_tools_of(cfg):
            tools[f"{name}/{tool_name}"] = sha256_hex(canonical_json(tool))
    return found, tools


def _collect_files(root: Path) -> list[tuple[str, Path]]:
    if root.is_file():
        return [(root.name, root)]
    out: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for filename in sorted(filenames):
            path = Path(dirpath) / filename
            if path.suffix.lower() in BINARY_SUFFIXES or path.is_symlink():
                continue
            out.append((path.relative_to(root).as_posix(), path))
    return out


def _is_script(rel: str, hook_files: set[str]) -> bool:
    pure = PurePosixPath(rel)
    suffix = pure.suffix.lower()
    if suffix in SHELL_SUFFIXES:
        return True
    return suffix in CODE_SUFFIXES and (rel in hook_files or bool(SCRIPT_DIRS & set(pure.parts[:-1])))


_RISKY_FOR_AUTOINVOKE = frozenset({"process_exec", "network_egress", "fs_read_sensitive", "env_secret_access"})


def scan_path(
    root: str | Path, *, label: str | None = None, allowed_hosts: frozenset[str] = frozenset()
) -> CapabilityGraph:
    """Build the Capability Graph of a directory (or single file) without executing anything."""
    target = Path(root)
    if not target.exists():
        raise FileNotFoundError(f"scan target not found: {target}")
    allowed = frozenset(h.lower() for h in allowed_hosts)
    texts: dict[str, str] = {}
    findings: list[Finding] = []
    for rel, path in _collect_files(target):
        try:
            data = path.read_bytes()
        except OSError as exc:
            findings.append(Finding("AEGIS-UNREADABLE", "low", None, "File could not be read", rel, 1,
                                    normalize_evidence(exc.__class__.__name__)))
            continue
        if len(data) > MAX_FILE_BYTES or b"\x00" in data[:4096]:
            continue
        texts[rel] = data.decode("utf-8", errors="replace")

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
            findings.extend(scan_text(text, rel))
            skills.append((rel, _skill_frontmatter_disables_model_invocation(text)))
            handled.add(rel)
        elif name in MCP_FILENAMES or name.endswith(".mcp.json"):
            mcp_findings, tools = scan_mcp(text, rel, allowed)
            findings.extend(mcp_findings)
            mcp_tools.update(tools)
        elif name.startswith("requirements") and name.endswith(".txt"):
            findings.extend(scan_requirements(text, rel))
        elif name == "pyproject.toml":
            findings.extend(scan_pyproject(text, rel))
        elif name == "setup.py":
            findings.extend(scan_setup_py(text, rel))
            handled.add(rel)
        elif name == "binding.gyp":
            findings.extend(scan_text(text, rel))
            if re.search(r"""["']actions["']\s*:""", text):
                findings.append(Finding("AEGIS-GYP-ACTIONS", "high", "install_hooks",
                                        "binding.gyp defines build actions (arbitrary commands)", rel,
                                        find_line(text, "actions"), "actions"))
            handled.add(rel)
    single = target.is_file()
    for rel, text in texts.items():
        if rel in handled:
            continue
        name = PurePosixPath(rel).name.lower()
        structured = name in MCP_FILENAMES or name == "package.json" or name == "pyproject.toml"
        if (_is_script(rel, hook_files) or single) and not structured:
            findings.extend(scan_text(text, rel))

    for skill_rel, disabled in skills:
        prefix = posixpath.dirname(skill_rel)
        prefix = f"{prefix}/" if prefix else ""
        risky = any(f.path.startswith(prefix) and f.capability in _RISKY_FOR_AUTOINVOKE
                    and f.rank >= MEDIUM for f in findings)
        if risky and not disabled:
            findings.append(Finding("AEGIS-SKILL-AUTOINVOKE", "medium", None,
                                    "Skill with risky capabilities lacks disable-model-invocation: true",
                                    skill_rel, 1, "disable-model-invocation missing"))
    return CapabilityGraph.build(label or target.name, findings, mcp_tools)
