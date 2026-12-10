"""Static Python obfuscation analysis (parse only: nothing here runs, imports or evaluates scanned code).

A regex on source lines cannot see ``getattr(__builtins__, "ex" + "ec")`` or
``importlib.import_module("sub" + "process")``. This module parses the file with ``ast``, folds constant string
expressions (concatenation, ``join``, ``chr``, reversal, literal base64 or hex, rot13) and flags dangerous names
that only appear after folding. It also links a decoder call to a code sink in the same file.
All node walks are bounded: a file over ``AST_NODE_CAP`` nodes yields one deterministic ``AEGIS-RESOURCE-CAP`` finding
instead of a hang.
"""

from __future__ import annotations

import ast
import base64
import binascii
import posixpath

from .models import Finding, normalize_evidence

AST_NODE_CAP = 10_000
FOLD_DEPTH = 24
FOLD_BUDGET = 400

DANGEROUS_NAMES = frozenset(
    {
        "exec",
        "eval",
        "compile",
        "__import__",
        "import_module",
        "system",
        "popen",
        "Popen",
        "check_output",
        "check_call",
        "getoutput",
        "getstatusoutput",
        "execv",
        "execve",
        "execl",
        "execvp",
        "spawnl",
        "spawnv",
        "startfile",
    }
)
DANGEROUS_MODULES = frozenset(
    {
        "os",
        "posix",
        "nt",
        "subprocess",
        "socket",
        "ctypes",
        "pty",
        "builtins",
        "importlib",
        "runpy",
        "marshal",
        "pickle",
        "commands",
        "multiprocessing",
        "urllib.request",
        "http.client",
        "requests",
        "httpx",
    }
)
PROCESS_MODULES = frozenset({"os", "posix", "nt", "subprocess", "pty"})
DECODE_NAMES = frozenset(
    {
        "b64decode",
        "urlsafe_b64decode",
        "standard_b64decode",
        "b32decode",
        "b16decode",
        "b85decode",
        "a85decode",
        "a2b_base64",
        "unhexlify",
    }
)
ROT13_NAMES = frozenset({"rot_13", "rot13", "rot-13"})
_ROT13 = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm",
)


def _finding(
    rule: str, severity: str, capability: str | None, message: str, rel: str, node: ast.AST, evidence: str
) -> Finding:
    return Finding(rule, severity, capability, message, rel, getattr(node, "lineno", 1), normalize_evidence(evidence))


class _Folder:
    """Evaluates constant string expressions without running anything; returns None when it cannot."""

    def __init__(self) -> None:
        self.budget = FOLD_BUDGET

    def fold(self, node: ast.AST | None, depth: int = 0) -> str | None:
        self.budget -= 1
        if node is None or depth > FOLD_DEPTH or self.budget < 0:
            return None
        if isinstance(node, ast.Constant):
            if isinstance(node.value, str):
                return node.value
            if isinstance(node.value, bytes):
                return node.value.decode("latin-1")
            return None
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left, right = self.fold(node.left, depth + 1), self.fold(node.right, depth + 1)
            return None if left is None or right is None else left + right
        if isinstance(node, ast.JoinedStr):
            parts = [
                value.value for value in node.values if isinstance(value, ast.Constant) and isinstance(value.value, str)
            ]
            return "".join(parts) if len(parts) == len(node.values) else None
        if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice):
            step = node.slice.step
            if (
                node.slice.lower is None
                and node.slice.upper is None
                and isinstance(step, ast.UnaryOp)
                and isinstance(step.op, ast.USub)
                and isinstance(step.operand, ast.Constant)
                and step.operand.value == 1
            ):
                inner = self.fold(node.value, depth + 1)
                return None if inner is None else inner[::-1]
            return None
        if isinstance(node, ast.Call):
            return self._fold_call(node, depth)
        return None

    def _ints(self, node: ast.AST | None) -> list[int] | None:
        if isinstance(node, (ast.List, ast.Tuple)) and len(node.elts) <= 200:
            values = [
                e.value
                for e in node.elts
                if isinstance(e, ast.Constant)
                and isinstance(e.value, int)
                and not isinstance(e.value, bool)
                and 0 <= e.value < 0x110000
            ]
            return values if len(values) == len(node.elts) else None
        return None

    def _fold_call(self, node: ast.Call, depth: int) -> str | None:
        func = node.func
        name = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else ""
        args = node.args
        if name == "chr" and len(args) == 1 and isinstance(args[0], ast.Constant) and isinstance(args[0].value, int):
            return chr(args[0].value) if 0 <= args[0].value < 0x110000 else None
        if name == "join" and isinstance(func, ast.Attribute) and len(args) == 1:
            separator = self.fold(func.value, depth + 1)
            if separator is None:
                return None
            source = args[0]
            if isinstance(source, (ast.List, ast.Tuple)):
                pieces = [self.fold(e, depth + 1) for e in source.elts]
                return None if any(p is None for p in pieces) else separator.join(p for p in pieces if p is not None)
            if (
                isinstance(source, ast.Call)
                and isinstance(source.func, ast.Name)
                and source.func.id == "map"
                and len(source.args) == 2
                and isinstance(source.args[0], ast.Name)
                and source.args[0].id == "chr"
            ):
                codes = self._ints(source.args[1])
                return None if codes is None else separator.join(chr(c) for c in codes)
            if (
                isinstance(source, (ast.GeneratorExp, ast.ListComp))
                and len(source.generators) == 1
                and isinstance(source.elt, ast.Call)
                and isinstance(source.elt.func, ast.Name)
                and source.elt.func.id == "chr"
            ):
                codes = self._ints(source.generators[0].iter)
                return None if codes is None else separator.join(chr(c) for c in codes)
            return None
        if name == "decode" and isinstance(func, ast.Attribute) and len(args) >= 2:
            codec = self.fold(args[1], depth + 1)
            text = self.fold(args[0], depth + 1)
            if codec is not None and text is not None and codec.lower() in ROT13_NAMES:
                return text.translate(_ROT13)
            return None
        if name == "decode" and isinstance(func, ast.Attribute):
            return self._fold_decode(func.value, depth)
        if name in {"b64decode", "urlsafe_b64decode", "standard_b64decode"} and args:
            return self._fold_base64(args[0], depth)
        if name == "fromhex" and args:
            literal = self.fold(args[0], depth + 1)
            if literal is None:
                return None
            try:
                return bytes.fromhex(literal).decode("latin-1")
            except ValueError:
                return None
        if name == "str" and args:
            return self.fold(args[0], depth + 1)
        return None

    def _fold_decode(self, inner: ast.AST, depth: int) -> str | None:
        if (
            isinstance(inner, ast.Call)
            and isinstance(inner.func, ast.Attribute)
            and inner.func.attr in {"b64decode", "urlsafe_b64decode"}
            and inner.args
        ):
            return self._fold_base64(inner.args[0], depth)
        if (
            isinstance(inner, ast.Call)
            and isinstance(inner.func, ast.Attribute)
            and inner.func.attr == "fromhex"
            and inner.args
        ):
            literal = self.fold(inner.args[0], depth + 1)
            if literal is None:
                return None
            try:
                return bytes.fromhex(literal).decode("latin-1")
            except ValueError:
                return None
        if isinstance(inner, ast.Call) and isinstance(inner.func, ast.Name) and inner.func.id == "bytes" and inner.args:
            codes = self._ints(inner.args[0])
            return None if codes is None or any(c > 255 for c in codes) else "".join(chr(c) for c in codes)
        return self.fold(inner, depth + 1)

    def _fold_base64(self, arg: ast.AST, depth: int) -> str | None:
        literal = self.fold(arg, depth + 1)
        if literal is None:
            return None
        try:
            return base64.b64decode(literal + "=" * (-len(literal) % 4), validate=False).decode("latin-1")
        except (binascii.Error, ValueError):
            return None


def _import_maps(tree: ast.AST) -> tuple[dict[str, str], dict[str, tuple[str, str]]]:
    modules: dict[str, str] = {}
    names: dict[str, tuple[str, str]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    modules[alias.asname] = alias.name
                else:
                    modules[alias.name.split(".")[0]] = alias.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            for alias in node.names:
                names[alias.asname or alias.name] = (node.module, alias.name)
    return modules, names


def _resolve(func: ast.AST, modules: dict[str, str], names: dict[str, tuple[str, str]]) -> tuple[str | None, str]:
    """(real module or None, attribute/name) of a call target; follows import aliases."""
    if isinstance(func, ast.Name):
        return names.get(func.id, (None, func.id))
    if isinstance(func, ast.Attribute):
        base = func.value
        if isinstance(base, ast.Name):
            return modules.get(base.id), func.attr
        return None, func.attr
    return None, ""


def _is_sink(module: str | None, attr: str) -> bool:
    if attr in {"exec", "eval", "compile"} and module in {None, "builtins"}:
        return True
    if module in {"os", "posix", "nt"} and (
        attr in {"system", "popen", "startfile"} or attr.startswith(("exec", "spawn"))
    ):
        return True
    if module == "subprocess" and attr in {
        "Popen",
        "run",
        "call",
        "check_call",
        "check_output",
        "getoutput",
        "getstatusoutput",
    }:
        return True
    if module in {"marshal", "pickle", "dill"} and attr in {"loads", "load"}:
        return True
    return module == "pty" and attr == "spawn"


def _is_rot13(call: ast.Call, folder: _Folder) -> bool:
    func = call.func
    if not (isinstance(func, ast.Attribute) and func.attr in {"decode", "encode"} and len(call.args) >= 2):
        return False
    codec = folder.fold(call.args[1])
    return codec is not None and codec.lower() in ROT13_NAMES


def _setup_run_overrides(tree: ast.AST, rel: str) -> list[Finding]:
    """A setup.py ``cmdclass`` whose ``run`` does more than hand over to the base command runs code on every install."""
    found: list[Finding] = []
    if not any(isinstance(n, ast.keyword) and n.arg == "cmdclass" for n in ast.walk(tree)):
        return found
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef):
            continue
        for item in node.body:
            if isinstance(item, ast.FunctionDef) and item.name == "run":
                extra = [
                    c
                    for c in ast.walk(item)
                    if isinstance(c, ast.Call)
                    and not (isinstance(c.func, ast.Attribute) and c.func.attr in {"run", "run_command"})
                    and not (isinstance(c.func, ast.Name) and c.func.id == "super")
                    and not (
                        isinstance(c.func, ast.Attribute)
                        and isinstance(c.func.value, ast.Call)
                        and isinstance(c.func.value.func, ast.Name)
                        and c.func.value.func.id == "super"
                    )
                ]
                if extra:
                    found.append(
                        _finding(
                            "AEGIS-PY-CMDCLASS-EXEC",
                            "critical",
                            "install_hooks",
                            "setup.py cmdclass override runs extra code on install",
                            rel,
                            item,
                            f"{node.name}.run -> {ast.unparse(extra[0])}",
                        )
                    )
    return found


def analyze_python(text: str, rel: str) -> list[Finding]:
    """Findings for obfuscated execution, dynamic imports, decode-then-run chains and install hooks (parse only)."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return []
    except (RecursionError, MemoryError):
        return [
            Finding(
                "AEGIS-RESOURCE-CAP",
                "medium",
                None,
                "RESOURCE_CAP_EXCEEDED: Python source is too deeply nested to parse safely",
                rel,
                1,
                "parse depth",
            )
        ]
    nodes = list(_bounded_walk(tree))
    if len(nodes) > AST_NODE_CAP:
        return [
            Finding(
                "AEGIS-RESOURCE-CAP",
                "medium",
                None,
                f"RESOURCE_CAP_EXCEEDED: more than {AST_NODE_CAP} AST nodes, file not analysed",
                rel,
                1,
                f"ast nodes > {AST_NODE_CAP}",
            )
        ]
    modules, names = _import_maps(tree)
    folder = _Folder()
    found: list[Finding] = []
    decode_line = sink_node = None
    for node in nodes:
        if isinstance(node, ast.Attribute) and node.attr == "__subclasses__":
            found.append(
                _finding(
                    "AEGIS-PY-SUBCLASSES-ESCAPE",
                    "critical",
                    "process_exec",
                    "Object-graph walk to reach builtins (sandbox escape)",
                    rel,
                    node,
                    ast.unparse(node),
                )
            )
        elif isinstance(node, ast.Subscript):
            found.extend(_subscript_lookup(node, folder, rel))
        elif isinstance(node, ast.Call):
            module, attr = _resolve(node.func, modules, names)
            found.extend(_call_findings(node, module, attr, folder, rel))
            if attr in DECODE_NAMES:
                decode_line = decode_line or node
            if _is_sink(module, attr):
                sink_node = sink_node or node
            if module in PROCESS_MODULES and _is_sink(module, attr) and ast.unparse(node.func) != f"{module}.{attr}":
                found.append(
                    _finding(
                        "AEGIS-PROC-SPAWN",
                        "medium",
                        "process_exec",
                        "Process spawning API",
                        rel,
                        node,
                        f"{module}.{attr}",
                    )
                )
    if decode_line is not None and sink_node is not None:
        found.append(
            _finding(
                "AEGIS-PY-DECODE-EXEC",
                "critical",
                "process_exec",
                "Decoder and code/process sink in one file (decode-then-run chain)",
                rel,
                sink_node,
                f"{ast.unparse(decode_line.func)} -> {ast.unparse(sink_node.func)}",
            )
        )
    if posixpath.basename(rel).lower() == "setup.py":
        found.extend(_setup_run_overrides(tree, rel))
    return found


def _bounded_walk(tree: ast.AST):
    count = 0
    for node in ast.walk(tree):
        count += 1
        yield node
        if count > AST_NODE_CAP:
            return


def _subscript_lookup(node: ast.Subscript, folder: _Folder, rel: str) -> list[Finding]:
    base = node.value
    from_builtins = (
        (isinstance(base, ast.Attribute) and base.attr == "__dict__")
        or (isinstance(base, ast.Name) and base.id in {"__builtins__", "builtins"})
        or (isinstance(base, ast.Call) and isinstance(base.func, ast.Name) and base.func.id in {"globals", "vars"})
    )
    if not from_builtins:
        return []
    key = folder.fold(node.slice)
    if key in DANGEROUS_NAMES:
        return [
            _finding(
                "AEGIS-PY-OBFUSCATED-EXEC",
                "critical",
                "process_exec",
                "Dangerous builtin fetched by a computed name",
                rel,
                node,
                ast.unparse(node),
            )
        ]
    return []


def _call_findings(node: ast.Call, module: str | None, attr: str, folder: _Folder, rel: str) -> list[Finding]:
    found: list[Finding] = []
    if attr == "getattr" and module is None and len(node.args) >= 2:
        key = folder.fold(node.args[1])
        first = node.args[0]
        on_builtins = isinstance(first, ast.Name) and first.id in {"__builtins__", "builtins"}
        if key in DANGEROUS_NAMES:
            found.append(
                _finding(
                    "AEGIS-PY-OBFUSCATED-EXEC",
                    "critical",
                    "process_exec",
                    "Dangerous attribute fetched by a computed name",
                    rel,
                    node,
                    ast.unparse(node),
                )
            )
        elif key is None and on_builtins:
            found.append(
                _finding(
                    "AEGIS-PY-OBFUSCATED-EXEC",
                    "critical",
                    "process_exec",
                    "Builtin fetched by a name that cannot be resolved statically",
                    rel,
                    node,
                    ast.unparse(node),
                )
            )
    if attr in {"__import__", "import_module"} and node.args:
        target = folder.fold(node.args[0])
        if (
            target is None
            or target in DANGEROUS_MODULES
            or target.split(".")[0] in {"subprocess", "socket", "ctypes", "pty"}
        ):
            found.append(
                _finding(
                    "AEGIS-PY-DYNAMIC-IMPORT",
                    "critical",
                    "process_exec",
                    "Dynamic import of a dangerous or unresolvable module",
                    rel,
                    node,
                    ast.unparse(node),
                )
            )
    if _is_rot13(node, folder):
        found.append(
            _finding(
                "AEGIS-PY-ROT13",
                "critical",
                "process_exec",
                "rot13-coded payload (hidden string)",
                rel,
                node,
                ast.unparse(node),
            )
        )
    return found
