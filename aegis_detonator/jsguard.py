"""Static JavaScript / TypeScript guard (standard library only, nothing is ever executed or imported).

``analyze_js`` normalises the usual string-hiding tricks (``\\x65val``, ``'ev' + 'al'``) and then looks for dynamic
code execution, process escape, hidden payloads and secret exfiltration. Every pattern is bounded (no nested
quantifiers, bounded repeats) and long lines are scanned in overlapping windows, so a hostile 256 KB file cannot
stall the scanner. Clean DOM, date, JSON and Math/Array code yields no findings.
"""

from __future__ import annotations

import re

from .models import Finding, normalize_evidence

JS_SUFFIXES = frozenset({".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx"})
MAX_JS_BYTES = 256 * 1024
_WINDOW = 4096
_OVERLAP = 512
_FOLD_PASSES = 8
_ESCAPE_THRESHOLD = 8

_ESCAPE_RE = re.compile(r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|u\{([0-9a-fA-F]{1,6})\})")
_CONCAT_RE = re.compile(r"""(['"`])([^'"`\\\n]{0,64})\1\s*\+\s*(['"`])([^'"`\\\n]{0,64})\3""")

_EVAL_RE = re.compile(r"(?<![\w$])eval\s*\(")
_FUNC_RE = re.compile(r"(?<![\w$])Function\s*\(")
_GLOBAL_RE = re.compile(r"""(?:globalThis|window|global|self|this)\s*\[\s*['"`](?:eval|Function)['"`]\s*\]""")
_CTOR_RE = re.compile(r"""\[\s*['"`]constructor['"`]\s*\]\s*\(|\.constructor\s*\(\s*['"`]return\b""")
_TIMER_RE = re.compile(r"""\bset(?:Timeout|Interval|Immediate)\s*\(\s*['"`]""")
_VM_RE = re.compile(r"\bvm\s*\.\s*(?:runIn\w*|compileFunction|Script)\b|\bnew\s+vm\s*\.\s*Script\b")
_CP_RE = re.compile(
    r"""(?:require|import)\s*\(\s*['"`](?:node:)?child_process['"`]\s*\)"""
    r"""|\bfrom\s+['"`](?:node:)?child_process['"`]|\bimport\s+['"`](?:node:)?child_process['"`]"""
    r"""|process\s*\.\s*binding\s*\(\s*['"`]spawn_sync['"`]"""
)
_SYNC_RE = re.compile(r"(?<![\w$])(?:execSync|spawnSync|execFileSync)\s*\(")
_EXEC_RE = re.compile(
    r"(?<![\w$.])(?:execFile|exec|spawn|fork)\s*\("
    r"|\b(?:child_process|childProcess|cp|proc)\s*\.\s*(?:execFile|exec|spawn|fork)\s*\("
)
_B64_RE = re.compile(r"""(?<![\w$.])atob\s*\(|\bBuffer\s*\.\s*from\s*\([^)\n]{0,200}['"`]base64['"`]""")
_CHARCODE_RE = re.compile(
    r"String\s*\.\s*fromCharCode\s*\(\s*(?:\d+\s*,\s*){5,}\d+"
    r"|fromCharCode\s*\.\s*apply\s*\(|fromCharCode\s*\(\s*\.\.\."
)
_ENV_RE = re.compile(r"""\bprocess\s*\.\s*env\b|\bprocess\s*\[\s*['"`]env['"`]\s*\]""")
_ENV_BULK_RE = re.compile(
    r"(?:JSON\s*\.\s*stringify|Object\s*\.\s*(?:keys|entries|values|assign))\s*\(\s*process\s*\.\s*env\s*[,)]"
    r"|\.\.\.\s*process\s*\.\s*env\b"
)
_ENV_SECRET_RE = re.compile(
    r"process\s*\.\s*env\s*(?:\.|\[\s*['\"`])\s*\w*(?:TOKEN|SECRET|PASSWORD|API_?KEY|PRIVATE_?KEY|CREDENTIAL)",
    re.IGNORECASE,
)
_NET_RE = re.compile(
    r"(?<![\w$.])fetch\s*\(|\b(?:https?|axios|got)\s*\.\s*(?:request|get|post|put)\s*\("
    r"|\bnet\s*\.\s*(?:connect|createConnection|Socket)\b|\bnew\s+(?:WebSocket|XMLHttpRequest)\b"
    r"|\bsendBeacon\s*\("
)


_SECRETFILE_RE = re.compile(
    r"(?:readFile|readFileSync|createReadStream|copyFile|copyFileSync)\s*\(\s*[^)\n]{0,120}?"
    r"(?:\.env\b|\.ssh|id_rsa|id_ed25519|\.aws/credentials|\.npmrc)"
)
_RM_CMD_RE = re.compile(r"""\brm\s+-[A-Za-z]*[rR][A-Za-z]*\s+(?:/\*?|~/?|\$HOME)(?=['"`\s)]|$)""")
_RM_FS_RE = re.compile(r"""\b(?:rmSync|rmdirSync|rm)\s*\(\s*['"`](?:/|~|~/)['"`]""")
_EXEC_CALL_RE = re.compile(r"\b(?:exec|execSync|spawn|spawnSync|execFile|system)\s*\(")


def _unescape(match: re.Match[str]) -> str:
    code = int(match.group(1) or match.group(2) or match.group(3), 16)
    return chr(code) if 32 <= code < 127 else match.group(0)


def _fold(line: str) -> str:
    """Decode printable escapes and join adjacent string literals so split tokens become visible."""
    text = _ESCAPE_RE.sub(_unescape, line)
    for _ in range(_FOLD_PASSES):
        joined = _CONCAT_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{m.group(4)}{m.group(1)}", text)
        if joined == text:
            break
        text = joined
    return text


def _windows(line: str) -> list[str]:
    if len(line) <= _WINDOW:
        return [line]
    step = _WINDOW - _OVERLAP
    return [line[start:start + _WINDOW] for start in range(0, len(line), step)]


def analyze_js(text: str, rel: str, tags_out: dict[str, tuple[int, str]] | None = None) -> list[Finding]:
    """Findings for one JavaScript or TypeScript source file; ``tags_out`` receives the raw signals (cross-file use)."""
    if len(text) > MAX_JS_BYTES:
        return [Finding("AEGIS-RESOURCE-CAP", "medium", None,
                        f"RESOURCE_CAP_EXCEEDED: JS file larger than {MAX_JS_BYTES // 1024} KB", rel, 1,
                        f"file larger than {MAX_JS_BYTES // 1024} KB")]
    found: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    tags: dict[str, tuple[int, str]] = {}

    def note(tag: str, number: int, evidence: str) -> None:
        tags.setdefault(tag, (number, normalize_evidence(evidence)))

    def add(rule: str, severity: str, capability: str | None, message: str, number: int, evidence: str) -> None:
        ev = normalize_evidence(evidence)
        if (rule, ev) not in seen:
            seen.add((rule, ev))
            found.append(Finding(rule, severity, capability, message, rel, number, ev))

    for number, line in enumerate(text.splitlines(), start=1):
        if line.lstrip().startswith("//"):
            continue
        for raw in _windows(line):
            escapes = len(_ESCAPE_RE.findall(raw))
            if escapes >= _ESCAPE_THRESHOLD:
                add("AEGIS-JS-ESCAPE-PAYLOAD", "high", "process_exec",
                    "Dense \\x/\\u escape sequences hide a string payload", number, f"{escapes} escape sequences")
                note("escape", number, f"{escapes} escape sequences")
            code = _fold(raw)
            hidden = code != raw

            def hit(pattern: re.Pattern[str], rule: str, severity: str, capability: str | None, message: str,
                    tag: str, *, obf: bool = True, _n: int = number, _c: str = code, _h: bool = hidden) -> None:
                match = pattern.search(_c)
                if match is None:
                    return
                level = "critical" if (_h and obf and severity == "high") else severity
                add(rule, level, capability, message + (" (obfuscated)" if level != severity else ""),
                    _n, match.group(0))
                note(tag, _n, match.group(0))

            hit(_EVAL_RE, "AEGIS-JS-EVAL", "critical", "process_exec", "eval() executes a string as code", "eval")
            hit(_FUNC_RE, "AEGIS-JS-FUNCTION-CTOR", "critical", "process_exec",
                "Function constructor compiles a string into code", "func")
            hit(_GLOBAL_RE, "AEGIS-JS-GLOBAL-EVAL", "critical", "process_exec",
                "eval/Function reached through a computed global property", "global")
            hit(_CTOR_RE, "AEGIS-JS-CONSTRUCTOR-TRICK", "critical", "process_exec",
                "Function constructor reached through .constructor", "ctor")
            hit(_TIMER_RE, "AEGIS-JS-STRING-TIMER", "high", "process_exec",
                "Timer given a string, which is evaluated as code", "timer")
            hit(_VM_RE, "AEGIS-JS-VM-EXEC", "high", "process_exec", "vm module compiles and runs code", "vm")
            hit(_CP_RE, "AEGIS-JS-CHILD-PROCESS", "high", "process_exec", "child_process module loaded", "cp")
            hit(_SYNC_RE, "AEGIS-JS-EXEC-SYNC", "high", "process_exec", "Synchronous process execution", "sync")
            hit(_CHARCODE_RE, "AEGIS-JS-CHARCODE-PAYLOAD", "high", "process_exec",
                "String.fromCharCode builds a hidden payload", "charcode", obf=False)
            hit(_SECRETFILE_RE, "AEGIS-JS-SECRET-FILE-READ", "high", "fs_read_sensitive",
                "Credential or secret file is read", "secretfile", obf=False)
            hit(_RM_FS_RE, "AEGIS-JS-DESTRUCTIVE-CALL", "critical", "fs_write",
                "Recursive delete of a root or home directory", "rmfs")
            if _RM_CMD_RE.search(code) and _EXEC_CALL_RE.search(code):
                hit(_RM_CMD_RE, "AEGIS-JS-DESTRUCTIVE-CALL", "critical", "fs_write",
                    "Process call runs rm -rf on a root or home target", "rmcmd")
            if _EXEC_RE.search(code):
                note("exec", number, _EXEC_RE.search(code).group(0))
            match = _B64_RE.search(code)
            if match:
                add("AEGIS-JS-B64-DECODE", "low", None, "Base64 decoding of an embedded value", number, match.group(0))
                note("b64", number, match.group(0))
            env = _ENV_RE.search(code)
            if env:
                note("env", number, env.group(0))
                if _ENV_BULK_RE.search(code):
                    note("env_bulk", number, _ENV_BULK_RE.search(code).group(0))
                if _ENV_SECRET_RE.search(code):
                    note("env_secret", number, _ENV_SECRET_RE.search(code).group(0))
            net = _NET_RE.search(code)
            if net:
                note("net", number, net.group(0))

    sinks = [tags[t] for t in ("eval", "func", "global", "ctor", "vm", "timer") if t in tags]
    shell = "cp" in tags and ("exec" in tags or "sync" in tags)
    if shell:
        number, evidence = tags["cp"]
        add("AEGIS-JS-SHELL-ESCAPE", "critical", "process_exec",
            "child_process is loaded and used to run commands", number, evidence)
    if "b64" in tags and (sinks or shell):
        number, evidence = tags["b64"]
        add("AEGIS-JS-B64-EXEC", "critical", "process_exec",
            "Base64-decoded data reaches dynamic code execution", number, evidence)
    if ("charcode" in tags or "escape" in tags) and (sinks or shell):
        number, evidence = tags["charcode" if "charcode" in tags else "escape"]
        add("AEGIS-JS-HIDDEN-PAYLOAD", "critical", "process_exec",
            "Character-code or escape-encoded payload reaches code execution", number, evidence)
    if "secretfile" in tags and "net" in tags:
        number, evidence = tags["secretfile"]
        add("AEGIS-JS-EXFIL-SECRET-FILE", "critical", "network_egress",
            "Secret file is read in a file that also reaches the network (exfiltration)", number, evidence)
    if "env" in tags and "net" in tags:
        number, evidence = tags["env"]
        loud = "env_bulk" in tags or "env_secret" in tags
        add("AEGIS-JS-ENV-EXFIL", "critical" if loud else "medium", "network_egress",
            "Environment variables are read in a file that also reaches the network"
            + (" (secret or bulk environment)" if loud else ""), number,
            tags["env_bulk" if "env_bulk" in tags else "env_secret"][1] if loud else evidence)
    if tags_out is not None:
        tags_out.update(tags)
    return found
