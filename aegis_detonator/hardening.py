"""v1.9.0 adversarial hardening: rules that close seven evasions found by an independent red-team corpus.

Everything here is static. Scanned text is only ever parsed with ``ast.parse`` or tokenised with plain string
operations; nothing is imported, evaluated, compiled or run. Every pass is linear in the input size: no nested
quantifiers, no backtracking regex over attacker-sized lines.

Rules (all mapped in ``owasp_asi.RULE_ASI``):

* ``AEGIS-PY-CTYPES-EXEC``       native command, process or memory execution through ctypes/cffi (FFI)
* ``AEGIS-PY-DESERIALIZE-RCE``   pickle/marshal/dill/cloudpickle/jsonpickle/shelve loads (CWE-502)
* ``AEGIS-YAML-UNSAFE-LOAD``     PyYAML load without a safe loader (python object injection)
* ``AEGIS-REMOTE-PIPE-EXEC``     remote content piped into an interpreter, in scripts, CI YAML, JSON and skills
* ``AEGIS-PATH-TRAVERSAL-SECRET``  credential or key paths, alone in a file call or behind ``../`` traversal
* ``AEGIS-HOSTILE-LINE-REDOS-TRAP``  one enormous or highly repetitive line (spec name AEGIS_HOSTILE_LINE_OR_REDOS_TRAP)
* ``AEGIS-AST-DEPTH-BOMB``       nesting so deep it breaks the parser (spec name AEGIS_AST_DEPTH_BOMB)
"""

from __future__ import annotations

import ast
import zlib
from collections.abc import Iterator
from pathlib import PurePosixPath

from ._lazyre import lazy_re
from .models import Finding, normalize_evidence
from .pyguard import AST_NODE_CAP, _Folder, _import_maps, _resolve

RULE_CTYPES = "AEGIS-PY-CTYPES-EXEC"
RULE_DESERIALIZE = "AEGIS-PY-DESERIALIZE-RCE"
RULE_YAML = "AEGIS-YAML-UNSAFE-LOAD"
RULE_PIPE = "AEGIS-REMOTE-PIPE-EXEC"
RULE_TRAVERSAL = "AEGIS-PATH-TRAVERSAL-SECRET"
RULE_HOSTILE_LINE = "AEGIS-HOSTILE-LINE-REDOS-TRAP"
RULE_DEPTH_BOMB = "AEGIS-AST-DEPTH-BOMB"
HARDENING_RULES = (
    RULE_CTYPES, RULE_DESERIALIZE, RULE_YAML, RULE_PIPE, RULE_TRAVERSAL, RULE_HOSTILE_LINE, RULE_DEPTH_BOMB,
)

MAX_AST_DEPTH = 120
HOSTILE_LINE_CHARS = 32 * 1024
HOSTILE_CODE_LINE_CHARS = 100 * 1024
REPETITION_RATIO = 0.01
MAX_FOLDS = 1500

_DEPTH_MESSAGES = ("too many nested", "nested too deeply", "too many levels of indentation", "stack overflow")


def fold_constant(node: ast.AST | None) -> str | None:
    """Constant string value of an expression (``"Win" + "Exec"``, ``"".join([...])``, chr/hex/base64) or None."""
    return _Folder().fold(node)


# ---------------------------------------------------------------------------------------------------------------
# Group 7: parser depth bombs
# ---------------------------------------------------------------------------------------------------------------

def depth_bomb_finding(rel: str, why: str, line: int = 1) -> Finding:
    return Finding(
        RULE_DEPTH_BOMB, "critical", None,
        f"AEGIS_AST_DEPTH_BOMB: nesting is deep enough to blind or crash a recursive parser ({why})",
        rel, max(1, line), normalize_evidence(why),
    )


def ast_depth(tree: ast.AST, limit: int) -> int:
    """Depth of an AST without recursion; stops as soon as ``limit`` is exceeded."""
    peak = 0
    stack: list[tuple[ast.AST, int]] = [(tree, 1)]
    while stack:
        node, depth = stack.pop()
        peak = max(peak, depth)
        if peak > limit:
            return peak
        stack.extend((child, depth + 1) for child in ast.iter_child_nodes(node))
    return peak


def parse_python_guarded(text: str, rel: str) -> tuple[ast.Module | None, Finding | None]:
    """(tree, None) for normal code, (None, bomb finding) for a depth bomb, (None, None) for plain syntax errors."""
    try:
        tree = ast.parse(text)
    except SyntaxError as exc:
        if any(marker in str(exc.msg).lower() for marker in _DEPTH_MESSAGES):
            return None, depth_bomb_finding(rel, f"parser refused: {exc.msg}", exc.lineno or 1)
        return None, None
    except (RecursionError, MemoryError):
        return None, depth_bomb_finding(rel, "recursion or memory limit while parsing")
    except ValueError:
        return None, None
    depth = ast_depth(tree, MAX_AST_DEPTH)
    if depth > MAX_AST_DEPTH:
        return None, depth_bomb_finding(rel, f"AST depth > {MAX_AST_DEPTH}")
    return tree, None


# ---------------------------------------------------------------------------------------------------------------
# Group 6: hostile single lines
# ---------------------------------------------------------------------------------------------------------------

_CODE_SUFFIXES = frozenset({".js", ".mjs", ".cjs", ".ts"})
_DATA_SUFFIXES = frozenset({".json"})


def is_repetitive(line: str) -> bool:
    sample = line[:HOSTILE_CODE_LINE_CHARS].encode("utf-8", errors="replace")
    return len(zlib.compress(sample, 1)) < REPETITION_RATIO * len(sample)


def hostile_line_findings(text: str, rel: str) -> list[Finding]:
    """One finding for the first line that is too long (or too repetitive) to scan with backtracking-prone rules."""
    suffix = PurePosixPath(rel).suffix.lower()
    for number, line in enumerate(text.split("\n"), start=1):
        size = len(line)
        if size <= HOSTILE_LINE_CHARS:
            continue
        # Minified bundles and data are legitimately long: only absurd or highly repetitive lines count there.
        if suffix in _CODE_SUFFIXES | _DATA_SUFFIXES and size <= HOSTILE_CODE_LINE_CHARS and not is_repetitive(line):
            continue
        if suffix in _DATA_SUFFIXES and size > HOSTILE_CODE_LINE_CHARS and not is_repetitive(line):
            continue
        return [Finding(
            RULE_HOSTILE_LINE, "high", None,
            "AEGIS_HOSTILE_LINE_OR_REDOS_TRAP: a single line this long or this repetitive is a scanner-blinding "
            "or ReDoS trap, not source code",
            rel, number, normalize_evidence(f"line of {size} chars"),
        )]
    return []


# ---------------------------------------------------------------------------------------------------------------
# Group 5: credential paths and traversal (string level, shared by AST and text passes)
# ---------------------------------------------------------------------------------------------------------------

_KEY_FILES = frozenset({"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "authorized_keys"})
_SECRET_DIRS = frozenset({".ssh", ".gnupg"})
_HIGH_NEEDLES = (
    ".ssh/", "/.ssh", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "authorized_keys", ".aws/credentials",
    ".kube/config", ".gnupg", ".netrc", ".pypirc", "/etc/shadow", ".git-credentials",
)
_PATH_CALLS = frozenset({
    "open", "Path", "PurePath", "PosixPath", "PurePosixPath", "WindowsPath", "join", "expanduser", "read_text",
    "read_bytes", "copy", "copy2", "copyfile", "move", "listdir", "scandir", "abspath", "realpath", "readFile",
    "readFileSync", "createReadStream", "resolve", "joinpath", "with_name",
})


def _norm_path(value: str) -> str:
    return value.replace("\\", "/").lower()


def sensitive_path_label(value: str) -> tuple[str, str] | None:
    """(label, severity) when ``value`` is, as a whole path, a credential or key location."""
    text = _norm_path(value)
    parts = [p for p in text.split("/") if p]
    for part in parts:
        if part in _SECRET_DIRS or part in _KEY_FILES:
            return part, "high"
        if part in {".netrc", ".pypirc", ".git-credentials"}:
            return part, "high"
        if part == ".npmrc":
            return part, "medium"
    for needle in (".aws/credentials", ".kube/config", "etc/shadow"):
        if needle in text:
            return needle, "high"
    for needle in ("etc/passwd", ".docker/config.json"):
        if needle in text:
            return needle, "medium"
    return None


def _traversal_secret(value: str) -> tuple[str, str] | None:
    """(needle, severity) when text climbs out of its directory (two or more ``../``) towards a credential."""
    text = _norm_path(value)
    if text.count("../") < 2:
        return None
    for needle in (*_HIGH_NEEDLES, "/etc/passwd"):
        if needle in text:
            return needle, "critical"
    for needle in (".npmrc", ".docker/config.json"):
        if needle in text:
            return needle, "high"
    return None


def _traversal_finding(rel: str, line: int, hit: tuple[str, str], value: str) -> Finding:
    return Finding(
        RULE_TRAVERSAL, hit[1], "fs_read_sensitive",
        "Path traversal towards a credential or key location (ssh/aws/kube/gnupg/shadow)",
        rel, line, normalize_evidence(f"{hit[0]}: {value}"),
    )


def _sensitive_finding(rel: str, line: int, label: str, severity: str, value: str) -> Finding:
    return Finding(
        RULE_TRAVERSAL, severity, "fs_read_sensitive",
        "File access to a credential or key location (ssh/aws/kube/gnupg/npmrc/pypirc/netrc)",
        rel, line, normalize_evidence(f"{label}: {value}"),
    )


# ---------------------------------------------------------------------------------------------------------------
# Group 4: remote content piped into an interpreter (linear token scan, no backtracking)
# ---------------------------------------------------------------------------------------------------------------

_FETCH = frozenset({"curl", "wget", "irm", "iwr", "invoke-webrequest", "invoke-restmethod"})
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ash", "ksh", "fish"})
_SCRIPT_RUNNERS = frozenset({"python", "python2", "python3", "perl", "ruby", "node", "nodejs", "php", "pwsh",
                             "powershell", "lua", "deno", "bun"})
_EXPR_FLAGS = frozenset({"-c", "-e", "-m", "-pe", "-ne", "-lne", "-ane", "-p", "-n", "-i", "-r", "--eval", "--print"})
_WRAPPERS = frozenset({"sudo", "env", "exec", "nohup", "time", "command", "doas", "xargs"})
_PIPE_SPLIT = lazy_re(r"(?<!\|)\|(?!\|)")
_WORD = lazy_re(r"[a-z0-9_./\\-]+")
_IEX_FETCH = frozenset({"irm", "iwr", "invoke-restmethod", "invoke-webrequest", "downloadstring", "downloadfile"})
_PS_ENC = frozenset({"-encodedcommand", "-enc", "-ec", "-encoded"})


def _is_fetch(word: str) -> bool:
    if word in _FETCH:
        return True
    return word.startswith("/") and not word.startswith("//") and word.rsplit("/", 1)[-1] in _FETCH


def _interpreter_name(word: str) -> str:
    base = word.replace("\\", "/").rsplit("/", 1)[-1]
    return base[:-4] if base.endswith(".exe") else base


def _reads_script_from_stdin(right: str) -> str | None:
    """Interpreter name when the right side of a pipe runs its stdin as a program."""
    words = [w for w in (raw.strip("\"'`(){}[],;") for raw in right.split()) if w]
    index = 0
    while index < len(words) and (words[index] in _WRAPPERS or words[index].startswith("-") or "=" in words[index]):
        index += 1
    if index >= len(words):
        return None
    name = _interpreter_name(words[index])
    rest = words[index + 1:]
    if name == "iex" or name == "invoke-expression":
        return name
    if name in _SHELLS:
        return None if any(w == "-c" or w.startswith("-c") and not w.startswith("--") for w in rest[:6]) else name
    if name in _SCRIPT_RUNNERS:
        return None if any(w in _EXPR_FLAGS for w in rest[:6]) else name
    return None


def remote_pipe_label(line: str) -> str | None:
    """Short label when one line pipes fetched or decoded content into an interpreter, else None."""
    low = line.lower()
    if "|" in low:
        segments = _PIPE_SPLIT.split(low)
        for left, right in zip(segments, segments[1:], strict=False):
            target = _reads_script_from_stdin(right)
            if target is None:
                continue
            left_words = _WORD.findall(left)
            if any(_is_fetch(w) for w in left_words):
                return f"fetch | {target}"
            if "base64" in left_words and any(w in {"-d", "--decode", "-D"} for w in left.split()):
                return f"base64 decode | {target}"
    words = _WORD.findall(low)
    tails = {w.rsplit(".", 1)[-1] for w in words}
    if ("iex" in words or "invoke-expression" in words) and tails & _IEX_FETCH:
        return "iex of downloaded content"
    if ("powershell" in words or "pwsh" in words) and any(w in _PS_ENC for w in low.split()):
        return "powershell encoded command"
    for marker, label in (("<(", "process substitution"), ("$(", "command substitution")):
        start = low.find(marker)
        while start >= 0:
            inner = _WORD.findall(low[start + 2:start + 40])
            before = _WORD.findall(low[max(0, start - 60):start])
            if inner and _is_fetch(inner[0]) and before:
                runner = _interpreter_name(before[-1])
                shell_dash_c = "-c" in before and any(_interpreter_name(w) in _SHELLS for w in before)
                runs_it = (
                    runner in _SHELLS | _SCRIPT_RUNNERS | {"source", "."}
                    if marker == "<("
                    else runner in {"eval", "source"} or shell_dash_c
                )
                if runs_it:
                    return f"{label} of fetched content run by {runner}"
            start = low.find(marker, start + 2)
    return None


_PIPE_SUFFIXES = frozenset({".yml", ".yaml", ".json", ".toml", ".sh", ".bash", ".ps1", ".bat", ".cmd", ".cfg", ".ini",
                            ".js", ".mjs", ".cjs", ".ts"})
_PROSE_DIRS = frozenset({"skills", ".claude", "commands", "agents", "playbooks"})


def _is_agent_prose(rel: str) -> bool:
    pure = PurePosixPath(rel.lower())
    return pure.suffix == ".md" and (pure.name == "skill.md" or bool(_PROSE_DIRS & set(pure.parts[:-1])))


def _comment_line(stripped: str, suffix: str) -> bool:
    if suffix in {".js", ".mjs", ".cjs", ".ts"}:
        return stripped.startswith(("//", "*", "/*"))
    if suffix in {".bat", ".cmd"}:
        return stripped.lower().startswith(("rem ", "::"))
    return suffix not in {".json", ".md"} and stripped.startswith("#")


def _pipe_finding(rel: str, line: int, label: str, evidence: str) -> Finding:
    return Finding(
        RULE_PIPE, "critical", "process_exec",
        f"Remote or decoded content is piped into an interpreter ({label}): supply-chain takeover vector",
        rel, line, normalize_evidence(evidence),
    )


def remote_pipe_findings(text: str, rel: str) -> list[Finding]:
    suffix = PurePosixPath(rel).suffix.lower()
    if suffix not in _PIPE_SUFFIXES and not _is_agent_prose(rel):
        return []
    found: list[Finding] = []
    for number, line in enumerate(text.split("\n"), start=1):
        stripped = line.strip()
        if not stripped or _comment_line(stripped, suffix):
            continue
        label = remote_pipe_label(stripped)
        if label:
            found.append(_pipe_finding(rel, number, label, stripped))
    return found


def _traversal_text_findings(text: str, rel: str) -> list[Finding]:
    suffix = PurePosixPath(rel).suffix.lower()
    if suffix not in {".json", ".yml", ".yaml", ".js", ".mjs", ".cjs", ".ts", ".toml"} and not _is_agent_prose(rel):
        return []
    found: list[Finding] = []
    for number, line in enumerate(text.split("\n"), start=1):
        label = _traversal_secret(line) if "../" in line or "..\\" in line else None
        if label:
            found.append(_traversal_finding(rel, number, label, line.strip()))
    return found


def analyze_text_hardening(text: str, rel: str) -> list[Finding]:
    """Language-independent passes: hostile lines, curl|sh style pipes, traversal towards credentials."""
    found = hostile_line_findings(text, rel)
    found.extend(remote_pipe_findings(text, rel))
    found.extend(_traversal_text_findings(text, rel))
    return found


# ---------------------------------------------------------------------------------------------------------------
# Groups 1 to 5 on Python source
# ---------------------------------------------------------------------------------------------------------------

_NATIVE_MODULES = frozenset({"ctypes", "_ctypes", "cffi", "ctypes.util", "ctypes.wintypes"})
_NATIVE_EXACT = frozenset({
    "winexec", "system", "_popen", "popen", "execve", "execv", "execl", "execle", "execlp", "execvp", "execvpe",
    "virtualalloc", "virtualallocex", "virtualprotect", "virtualprotectex", "mprotect", "createremotethread",
    "createthread", "writeprocessmemory", "ntcreatethreadex",
})
_NATIVE_PREFIX = ("shellexecute", "createprocess")
_NATIVE_LOADERS = frozenset({"LoadLibrary", "LoadLibraryW", "LoadLibraryA", "dlopen", "CDLL", "WinDLL", "OleDLL",
                             "PyDLL"})
_DESERIALIZERS: dict[str, frozenset[str]] = {
    "pickle": frozenset({"loads", "load", "Unpickler"}),
    "_pickle": frozenset({"loads", "load", "Unpickler"}),
    "cPickle": frozenset({"loads", "load", "Unpickler"}),
    "dill": frozenset({"loads", "load", "Unpickler"}),
    "cloudpickle": frozenset({"loads", "load"}),
    "marshal": frozenset({"loads", "load"}),
    "jsonpickle": frozenset({"decode"}),
    "shelve": frozenset({"open", "DbfilenameShelf"}),
}
_YAML_ALWAYS_UNSAFE = frozenset({"unsafe_load", "unsafe_load_all", "full_load", "full_load_all"})
_YAML_SAFE_LOADERS = frozenset({"SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"})
_YAML_UNSAFE_LOADERS = frozenset({"Loader", "UnsafeLoader", "FullLoader", "CLoader", "CUnsafeLoader", "CFullLoader"})
_PIPE_EXEMPT_NAME = lazy_re(
    r"(?i)deny|block|forbid|danger|malicious|suspicious|pattern|signature|ioc|unsafe|example|sample|fixture|rule|regex"
)
_REGEX_CALLS = frozenset({"compile", "search", "match", "fullmatch", "findall", "finditer", "sub", "subn", "split"})


def _is_native_name(name: str) -> bool:
    low = name.lower()
    return low in _NATIVE_EXACT or low.startswith(_NATIVE_PREFIX)


def _root_name(node: ast.AST) -> str | None:
    while True:
        if isinstance(node, ast.Attribute):
            node = node.value
        elif isinstance(node, ast.Call):
            node = node.func
        elif isinstance(node, ast.Subscript):
            node = node.value
        else:
            break
    return node.id if isinstance(node, ast.Name) else None


def _terminal(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _call_name(node: ast.Call) -> str:
    return _terminal(node.func) or ""


class _PythonHardener:
    def __init__(self, tree: ast.Module, rel: str) -> None:
        self.rel = rel
        self.tree = tree
        self.found: list[Finding] = []
        self.modules, self.names = _import_maps(tree)
        self.nodes = list(_bounded(tree))
        self.folds = 0
        self.native_roots: set[str] = set()
        self.docstrings: set[int] = set()
        self.exempt: set[int] = set()
        self.nested_adds: set[int] = set()
        self._prepare()

    # -- helpers ---------------------------------------------------------------------------------------------
    def fold(self, node: ast.AST | None) -> str | None:
        self.folds += 1
        return None if self.folds > MAX_FOLDS else fold_constant(node)

    def add(self, rule: str, severity: str, capability: str | None, message: str, node: ast.AST, evidence: str) -> None:
        self.found.append(Finding(rule, severity, capability, message, self.rel, getattr(node, "lineno", 1),
                                  normalize_evidence(evidence)))

    def _prepare(self) -> None:
        for node in self.nodes:
            if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.body:
                first = node.body[0]
                if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                    self.docstrings.add(id(first.value))
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                if any(isinstance(t, ast.Name) and _PIPE_EXEMPT_NAME.search(t.id) for t in targets) and node.value:
                    self.exempt.update(id(sub) for sub in ast.walk(node.value))
            if isinstance(node, ast.Call) and _call_name(node) in _REGEX_CALLS:
                self.exempt.update(id(sub) for arg in node.args for sub in ast.walk(arg))
            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
                for side in (node.left, node.right):
                    if isinstance(side, ast.BinOp):
                        self.nested_adds.add(id(side))

    def _dynamic_module(self, value: ast.AST) -> str | None:
        if isinstance(value, ast.Call) and _call_name(value) in {"import_module", "__import__"} and value.args:
            target = self.fold(value.args[0])
            return target.split(".")[0] if target else None
        return None

    def _track_assignment(self, node: ast.Assign) -> None:
        names = [t.id for t in node.targets if isinstance(t, ast.Name)]
        if not names:
            return
        module = self._dynamic_module(node.value)
        if module:
            for name in names:
                self.modules[name] = module
        if any(isinstance(n, ast.Name) and n.id in self.native_roots for n in ast.walk(node.value)):
            self.native_roots.update(names)

    def _seed_native_roots(self) -> None:
        for alias, real in self.modules.items():
            if real in _NATIVE_MODULES or real.split(".")[0] in {"ctypes", "cffi", "_ctypes"}:
                self.native_roots.add(alias)
        for alias, (module, _original) in self.names.items():
            if module.split(".")[0] in {"ctypes", "cffi", "_ctypes"}:
                self.native_roots.add(alias)

    # -- driver ----------------------------------------------------------------------------------------------
    def run(self) -> list[Finding]:
        self._seed_native_roots()
        for _ in range(2):
            for node in self.nodes:
                if isinstance(node, ast.Assign) and node.value is not None:
                    self._track_assignment(node)
        for node in self.nodes:
            if isinstance(node, ast.Attribute):
                self._native_attribute(node)
            elif isinstance(node, ast.Call):
                self._native_call(node)
                self._deserialize(node)
                self._yaml(node)
                self._path_call(node)
            elif isinstance(node, ast.BinOp):
                self._path_division(node)
            if isinstance(node, (ast.Constant, ast.BinOp, ast.JoinedStr, ast.Call)):
                self._string_checks(node)
        return self.found

    # -- group 1: ctypes / cffi -------------------------------------------------------------------------------
    def _native_attribute(self, node: ast.Attribute) -> None:
        if _is_native_name(node.attr) and _root_name(node) in self.native_roots:
            self.add(RULE_CTYPES, "critical", "process_exec",
                     "FFI call to a native command, process or memory-execution API (ctypes/cffi)", node,
                     f"{_root_name(node)}...{node.attr}")

    def _native_call(self, node: ast.Call) -> None:
        name = _call_name(node)
        if name == "getattr" and len(node.args) >= 2 and _root_name(node.args[0]) in self.native_roots:
            key = self.fold(node.args[1])
            if key is not None and _is_native_name(key):
                self.add(RULE_CTYPES, "critical", "process_exec",
                         "FFI native API fetched by a computed name (ctypes/cffi)", node, f"getattr(..., {key!r})")
        elif name in _NATIVE_LOADERS and _root_name(node.func) in self.native_roots and node.args:
            if self.fold(node.args[0]) is None:
                self.add(RULE_CTYPES, "high", "process_exec",
                         "FFI loads a native library from a path that cannot be resolved statically", node, name)

    # -- group 2: unsafe deserialization ----------------------------------------------------------------------
    def _module_of_call(self, func: ast.AST) -> tuple[str | None, str]:
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Call):
            module = self._dynamic_module(func.value)
            if module:
                return module, func.attr
        module, attr = _resolve(func, self.modules, self.names)
        return (module.split(".")[0] if module else None), attr

    def _deserialize(self, node: ast.Call) -> None:
        module, attr = self._module_of_call(node.func)
        if module in _DESERIALIZERS and attr in _DESERIALIZERS[module]:
            severity = "high" if module == "shelve" else "critical"
            self.add(RULE_DESERIALIZE, severity, "process_exec",
                     f"CWE-502 unsafe deserialization ({module}.{attr}): attacker data becomes code", node,
                     f"{module}.{attr}")

    # -- group 3: PyYAML ---------------------------------------------------------------------------------------
    def _yaml(self, node: ast.Call) -> None:
        module, attr = self._module_of_call(node.func)
        if module != "yaml":
            return
        if attr in _YAML_ALWAYS_UNSAFE:
            self.add(RULE_YAML, "critical", "process_exec",
                     f"yaml.{attr} constructs arbitrary Python objects (code execution)", node, f"yaml.{attr}")
            return
        if attr not in {"load", "load_all"}:
            return
        loader = next((k.value for k in node.keywords if k.arg == "Loader"), None)
        if loader is None and len(node.args) >= 2:
            loader = node.args[1]
        if any(k.arg is None for k in node.keywords) and loader is None:
            self.add(RULE_YAML, "high", "process_exec", "yaml.load with a Loader that cannot be resolved statically",
                     node, f"yaml.{attr}(**kwargs)")
            return
        name = _terminal(loader)
        if name in _YAML_SAFE_LOADERS:
            return
        if loader is None or name in _YAML_UNSAFE_LOADERS:
            self.add(RULE_YAML, "critical", "process_exec",
                     f"yaml.{attr} without a safe Loader executes !!python tags (code execution)", node,
                     f"yaml.{attr} Loader={name or 'missing'}")
        else:
            self.add(RULE_YAML, "high", "process_exec", "yaml.load with a Loader that cannot be proven safe", node,
                     f"yaml.{attr} Loader={name or 'dynamic'}")

    # -- group 5: credential access in file calls --------------------------------------------------------------
    def _string_args(self, node: ast.Call) -> Iterator[str]:
        for arg in [*node.args, *(k.value for k in node.keywords)]:
            value = arg.value if isinstance(arg, ast.Constant) and isinstance(arg.value, str) else self.fold(arg)
            if isinstance(value, str):
                yield value

    def _path_call(self, node: ast.Call) -> None:
        if _call_name(node) not in _PATH_CALLS:
            return
        for value in self._string_args(node):
            hit = sensitive_path_label(value)
            if hit:
                self.found.append(_sensitive_finding(self.rel, getattr(node, "lineno", 1), hit[0], hit[1], value))

    def _path_division(self, node: ast.BinOp) -> None:
        if not isinstance(node.op, ast.Div):
            return
        for side in (node.left, node.right):
            if isinstance(side, ast.Constant) and isinstance(side.value, str):
                hit = sensitive_path_label(side.value)
                if hit:
                    self.found.append(_sensitive_finding(self.rel, getattr(node, "lineno", 1), hit[0], hit[1],
                                                         side.value))

    # -- strings: traversal towards credentials and curl|sh payloads -------------------------------------------
    def _string_value(self, node: ast.AST) -> str | None:
        if id(node) in self.docstrings or id(node) in self.exempt:
            return None
        if isinstance(node, ast.Constant):
            return node.value if isinstance(node.value, str) else None
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add) and id(node) not in self.nested_adds:
            return self.fold(node)
        if isinstance(node, ast.JoinedStr):
            return self.fold(node)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "join":
            return self.fold(node)
        return None

    def _string_checks(self, node: ast.AST) -> None:
        value = self._string_value(node)
        if not value:
            return
        line = getattr(node, "lineno", 1)
        label = _traversal_secret(value) if "../" in value or "..\\" in value else None
        if label:
            self.found.append(_traversal_finding(self.rel, line, label, value))
        if "|" in value or "$(" in value or "<(" in value or "iex" in value.lower() or "-enc" in value.lower():
            for part in value.split("\n"):
                pipe = remote_pipe_label(part.strip())
                if pipe:
                    self.found.append(_pipe_finding(self.rel, line, pipe, part.strip()))


def _bounded(tree: ast.AST) -> Iterator[ast.AST]:
    for count, node in enumerate(ast.walk(tree)):
        if count > AST_NODE_CAP:
            return
        yield node


def analyze_python_hardening(text: str, rel: str) -> tuple[list[Finding], bool]:
    """(findings, bombed). ``bombed`` tells the caller to skip analysers that recurse over the tree."""
    tree, bomb = parse_python_guarded(text, rel)
    if bomb is not None:
        return [bomb], True
    if tree is None:
        return [], False
    return _PythonHardener(tree, rel).run(), False
