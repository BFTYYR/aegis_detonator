"""Read-only MCP stdio server: ``aegis mcp-serve --root DIR``.

Newline-delimited JSON-RPC 2.0 on stdin/stdout. No port is opened, nothing leaves the machine, and stdout carries
JSON-RPC messages only (logs go to stderr). Four tools, all jailed inside ``--root`` and all read-only:
``aegis_scan``, ``aegis_verify_lock``, ``aegis_policy_check`` and ``aegis_verify_mcp_pin``.

Two protocol generations are served by the same loop. MCP ``2026-07-28`` is stateless: ``server/discover``,
``tools/list`` and ``tools/call`` work with no prior ``initialize``. MCP ``2025-11-25`` clients use ``initialize``
followed by ``notifications/initialized``; notifications never get a reply. Standard library only.
"""

from __future__ import annotations

import contextlib
import json
import sys
import traceback
from pathlib import Path, PurePosixPath
from typing import Any, BinaryIO, TextIO

from .allowlist import apply_allowlist, load_allowlist
from .lock_signing import verify_signature
from .lockfile import load_lock, verify_lock
from .mcp_pin import evaluate, load_tools
from .mcp_poison import read_output_file, scan_output_graph
from .models import BLOCK_PR, SEVERITY_RANK, TOOL_NAME, TOOL_VERSION
from .policy_engine import apply_policy, load_policy
from .reporters import lock_payload, scan_payload
from .scanners import scan_path

STATELESS_VERSION = "2026-07-28"
LEGACY_VERSION = "2025-11-25"
SUPPORTED_VERSIONS = [STATELESS_VERSION, LEGACY_VERSION]
SERVER_META_KEY = "io.modelcontextprotocol/serverInfo"
SERVER_INFO = {"name": "aegis-detonator", "title": "Aegis Detonator", "version": TOOL_VERSION}
JSON_SCHEMA_2020_12 = "https://json-schema.org/draft/2020-12/schema"

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603

MAX_LINE_BYTES = 1024 * 1024
MAX_PATH_CHARS = 512
MAX_KEY_BYTES = 4096
MAX_FINDINGS = 25
MAX_LISTED_PATHS = 20
MAX_TEXT = 300
SENSITIVE_SUFFIXES = (".pem", ".key")
SENSITIVE_NAMES = ("secrets",)
SENSITIVE_PREFIXES = (".env",)


class Refused(ValueError):
    """A request the jail or the secret guard turned down. Reported as a tool error, never as a crash."""


# ---- path jail -----------------------------------------------------------------------------------------------------


def _sensitive(part: str) -> bool:
    low = part.lower()
    return low.startswith(SENSITIVE_PREFIXES) or low in SENSITIVE_NAMES or low.endswith(SENSITIVE_SUFFIXES)


def jail(root: Path, raw: object, *, want: str) -> Path:
    """Resolve ``raw`` inside ``root`` (``want`` is ``dir``, ``file`` or ``any``) or raise ``Refused``."""
    if not isinstance(raw, str) or not raw.strip() or len(raw) > MAX_PATH_CHARS or "\x00" in raw:
        raise Refused("path must be a non-empty string of at most 512 characters")
    pieces = [p for p in raw.replace("\\", "/").split("/") if p]
    if ".." in pieces:
        raise Refused("path escapes --root: '..' is not allowed")
    if any(_sensitive(p) for p in pieces):
        raise Refused("refused: secret-bearing paths (.env*, secrets/, *.pem, *.key) are never read")
    try:
        resolved = (root / raw).resolve()
    except (OSError, RuntimeError) as exc:
        raise Refused(f"path cannot be resolved ({exc.__class__.__name__})") from exc
    if resolved != root and root not in resolved.parents:
        raise Refused("path escapes --root (absolute path or symlink leaving the root)")
    if any(_sensitive(p) for p in resolved.relative_to(root).parts):
        raise Refused("refused: the path resolves to a secret-bearing file or folder")
    if not resolved.exists():
        raise Refused("path does not exist inside --root")
    if want == "dir" and not resolved.is_dir():
        raise Refused("path must be a directory")
    if want == "file" and not resolved.is_file():
        raise Refused("path must be a file")
    return resolved


def _rel(root: Path, path: Path) -> str:
    return "." if path == root else PurePosixPath(path.relative_to(root)).as_posix()


# ---- tool results --------------------------------------------------------------------------------------------------


def _clip(text: object) -> str:
    return " ".join(str(text).split())[:MAX_TEXT]


def _summary(payload: dict[str, Any]) -> dict[str, Any]:
    """Verdict plus a bounded findings digest. Evidence snippets are left out on purpose: they may echo secrets."""
    findings = sorted(payload["findings"], key=lambda f: (-SEVERITY_RANK[f["severity"]], f["rule_id"], f["path"]))
    counts: dict[str, int] = {}
    for item in findings:
        counts[item["severity"]] = counts.get(item["severity"], 0) + 1
    return {
        "verdict": payload["verdict"],
        "subject": _clip(payload["subject"]),
        "finding_count": len(findings),
        "severity_counts": counts,
        "capabilities": {k: v for k, v in payload["capabilities"].items() if v["findings"]},
        "findings": [{"rule_id": f["rule_id"], "severity": f["severity"], "capability": f["capability"],
                      "path": _clip(f["path"]), "line": f["line"], "message": _clip(f["message"])}
                     for f in findings[:MAX_FINDINGS]],
        "findings_truncated": max(0, len(findings) - MAX_FINDINGS),
        "owasp_asi": payload["owasp_asi"],
        "reasons": [_clip(r) for r in payload["reasons"][:10]],
    }


def _tool_scan(root: Path, args: dict[str, Any]) -> dict[str, Any]:
    target = jail(root, args.get("path", "."), want="any")
    graph = scan_path(target, label=_rel(root, target))
    if "allowlist" in args:
        graph = apply_allowlist(graph, target, load_allowlist(jail(root, args["allowlist"], want="file")))
    return _summary(scan_payload(graph))


def _read_key(path: Path) -> str:
    if path.stat().st_size > MAX_KEY_BYTES:
        raise Refused("public key file is larger than 4 KB")
    return path.read_text(encoding="utf-8")


def _tool_verify_lock(root: Path, args: dict[str, Any]) -> dict[str, Any]:
    target = jail(root, args.get("path", "."), want="dir")
    lock = load_lock(jail(root, args.get("lock", "aegis.lock.json"), want="file"))
    result, table, graph = verify_lock(target, lock)
    payload = lock_payload(graph, result, table)
    signature: dict[str, Any] = {"checked": False}
    if "sig" in args:
        if "pub_key" not in args:
            raise Refused("sig needs pub_key: a public key file inside --root")
        valid, detail = verify_signature(lock, jail(root, args["sig"], want="file"),
                                         _read_key(jail(root, args["pub_key"], want="file")))
        signature = {"checked": True, "valid": valid, "detail": _clip(detail)}
        if not valid:
            reasons = [*payload["reasons"], f"LOCK_SIGNATURE_INVALID: {detail}"]
            payload = {**payload, "verdict": BLOCK_PR, "reasons": reasons}
    elif "pub_key" in args:
        raise Refused("pub_key needs sig: a detached aegis.lock.sig inside --root")
    summary = _summary(payload)
    summary["drift"] = {"added": table["added"][:MAX_LISTED_PATHS], "removed": table["removed"][:MAX_LISTED_PATHS],
                        "changed": [c["path"] for c in table["changed"][:MAX_LISTED_PATHS]],
                        "counts": {"added": len(table["added"]), "removed": len(table["removed"]),
                                   "changed": len(table["changed"])}}
    summary["signature"] = signature
    return summary


def _tool_policy_check(root: Path, args: dict[str, Any]) -> dict[str, Any]:
    target = jail(root, args.get("path", "."), want="any")
    policy = load_policy(jail(root, args["policy"], want="file"))
    graph = scan_path(target, label=_rel(root, target), allowed_hosts=policy.allowed_registries)
    payload = apply_policy(scan_payload(graph), policy)
    summary = _summary(payload)
    found = payload["policy"]["violations"]
    summary["policy"] = {"schema": payload["policy"]["schema"], "violations": [_clip(v) for v in found]}
    return summary


def _tool_scan_output(root: Path, args: dict[str, Any]) -> dict[str, Any]:
    if ("text" in args) == ("path" in args):
        raise Refused("give exactly one of text (inline tool output) or path (a file inside --root)")
    if "text" in args:
        text, label = args["text"], "inline-output"
    else:
        target = jail(root, args["path"], want="file")
        text, label = read_output_file(target), _rel(root, target)
    return _summary(scan_payload(scan_output_graph(text, label), kind="tool-output"))


def _tool_verify_mcp_pin(root: Path, args: dict[str, Any]) -> dict[str, Any]:
    tools = load_tools(jail(root, args["tools"], want="file"))
    pin_path = jail(root, args["pin"], want="file")
    if "sig_path" in args and "pubkey_path" not in args:
        raise Refused("sig_path needs pubkey_path: a public key file inside --root")
    sig_path = jail(root, args["sig_path"], want="file") if "sig_path" in args else None
    key = _read_key(jail(root, args["pubkey_path"], want="file")) if "pubkey_path" in args else None
    result = evaluate(tools, pin_path, sig_path, key)
    return {"verdict": result["verdict"], "tool_count": result["tool_count"],
            "signature": {**result["signature"], "detail": _clip(result["signature"]["detail"])}
            if "signature" in result else {"checked": False},
            "pinned_tool_count": result["pinned_tool_count"],
            "added": [_clip(n) for n in result["added"][:MAX_LISTED_PATHS]],
            "removed": [_clip(n) for n in result["removed"][:MAX_LISTED_PATHS]],
            "changed": [{"name": _clip(c["name"]), "fields": [_clip(f) for f in c["fields"]]}
                        for c in result["changed"][:MAX_LISTED_PATHS]],
            "counts": {"added": len(result["added"]), "removed": len(result["removed"]),
                       "changed": len(result["changed"])},
            "aggregate": result["aggregate"], "pinned_aggregate": result["pinned_aggregate"]}


def _schema(properties: dict[str, str], required: list[str], limits: dict[str, int] | None = None) -> dict[str, Any]:
    limits = limits or {}
    return {"$schema": JSON_SCHEMA_2020_12, "type": "object", "additionalProperties": False, "required": required,
            "properties": {name: {"type": "string", "minLength": 1, "maxLength": limits.get(name, MAX_PATH_CHARS),
                                  "description": text} for name, text in properties.items()}}


_ANNOTATIONS = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}
TOOLS: dict[str, dict[str, Any]] = {
    "aegis_scan": {
        "title": "Scan a path for dangerous capabilities",
        "description": ("Statically scans a file or folder inside --root (AI skills, MCP configs and tools/list "
                        "snapshots, npm/PyPI trees, including the OWASP MCP03 tool-poisoning rules) and returns "
                        "ALLOW, WARN or BLOCK_PR with a findings summary. Nothing is executed and nothing leaves "
                        "the machine."),
        "inputSchema": _schema({"path": "Relative path inside --root (default '.')",
                                "allowlist": "Optional .aegis-allow.json inside --root"}, []),
        "annotations": {"title": "Scan a path", **_ANNOTATIONS},
        "handler": _tool_scan,
    },
    "aegis_verify_lock": {
        "title": "Verify aegis.lock.json and its optional signature",
        "description": ("Compares a tree with aegis.lock.json and reports changed files that gained a capability. "
                        "With sig and pub_key it also checks the detached ECDSA P-256 aegis.lock.sig; "
                        "a bad signature is BLOCK_PR."),
        "inputSchema": _schema({"path": "Tree to verify, relative to --root (default '.')",
                                "lock": "Lock file inside --root (default 'aegis.lock.json')",
                                "sig": "Detached aegis.lock.sig inside --root",
                                "pub_key": "Public key PEM or hex file inside --root"}, []),
        "annotations": {"title": "Verify a lock", **_ANNOTATIONS},
        "handler": _tool_verify_lock,
    },
    "aegis_policy_check": {
        "title": "Evaluate an aegis.policy/1 file against a path",
        "description": ("Scans a path inside --root and applies a policy-as-code file (fail_on, blocked_capabilities, "
                        "require_owasp_zero, max_warn_count). Any violation makes the verdict BLOCK_PR."),
        "inputSchema": _schema({"policy": "aegis.policy.json inside --root",
                                "path": "Target relative to --root (default '.')"}, ["policy"]),
        "annotations": {"title": "Check a policy", **_ANNOTATIONS},
        "handler": _tool_policy_check,
    },
    "aegis_verify_mcp_pin": {
        "title": "Verify a tools/list snapshot against an MCP pin",
        "description": ("Compares a tools/list JSON snapshot inside --root with an aegis.mcp-pin/1 file and returns "
                        "PIN_VALID or RUG_PULL_DETECTED, naming every added, removed or changed tool. Tool order "
                        "and JSON key order do not matter. With sig_path and pubkey_path it also checks the detached "
                        "ECDSA P-256 mcp.pin.sig and returns PIN_VERIFIED_SIGNED or PIN_SIGNATURE_INVALID; a public "
                        "key without a valid signature is never downgraded to an unsigned pass. Nothing is executed "
                        "and nothing leaves the machine."),
        "inputSchema": _schema({"tools": "tools/list JSON snapshot inside --root",
                                "pin": "aegis.mcp-pin/1 file inside --root (from aegis mcp-pin)",
                                "sig_path": "Detached mcp.pin.sig inside --root",
                                "pubkey_path": "Public key (hex or PEM) file inside --root, not named .pem or .key"},
                               ["tools", "pin"]),
        "annotations": {"title": "Verify an MCP pin", **_ANNOTATIONS},
        "handler": _tool_verify_mcp_pin,
    },
    "aegis_scan_output": {
        "title": "Scan an MCP tool response for indirect prompt injection",
        "description": ("Statically checks the text a tool returned, given inline or as a file inside --root, for "
                        "hidden zero-width or bidi characters, instructions smuggled in comments, directives aimed at "
                        "the model and attempts to make it call another tool. Returns ALLOW or BLOCK_PR. Nothing is "
                        "executed and nothing leaves the machine."),
        "inputSchema": _schema({"text": "Tool output to check, inline (up to 64 KB)",
                                "path": "Output file inside --root (up to 1 MiB)"}, [], {"text": 65536}),
        "annotations": {"title": "Scan a tool output", **_ANNOTATIONS},
        "handler": _tool_scan_output,
    },
}


def _tool_listing() -> list[dict[str, Any]]:
    return [{k: v for k, v in tool.items() if k != "handler"} | {"name": name} for name, tool in TOOLS.items()]


def _outcome(structured: dict[str, Any], *, is_error: bool = False) -> dict[str, Any]:
    return {"resultType": "complete", "content": [{"type": "text", "text": json.dumps(structured, sort_keys=True)}],
            "structuredContent": structured, "isError": is_error, "_meta": {SERVER_META_KEY: SERVER_INFO}}


class _RpcError(Exception):
    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code, self.message = code, message


def _check_arguments(schema: dict[str, Any], args: object) -> dict[str, Any]:
    if args is None:
        args = {}
    if not isinstance(args, dict):
        raise _RpcError(INVALID_PARAMS, "arguments must be an object")
    props = schema["properties"]
    unknown = sorted(set(args) - set(props))
    if unknown:
        raise _RpcError(INVALID_PARAMS, f"unknown argument(s): {', '.join(unknown)}")
    missing = [name for name in schema["required"] if name not in args]
    if missing:
        raise _RpcError(INVALID_PARAMS, f"missing required argument(s): {', '.join(missing)}")
    for name, value in args.items():
        if not isinstance(value, str):
            raise _RpcError(INVALID_PARAMS, f"argument {name} must be a string")
        if len(value) > props[name]["maxLength"]:
            raise _RpcError(INVALID_PARAMS, f"argument {name} is longer than {props[name]['maxLength']} characters")
    return args


def _call_tool(root: Path, params: object) -> dict[str, Any]:
    if not isinstance(params, dict) or not isinstance(params.get("name"), str):
        raise _RpcError(INVALID_PARAMS, "tools/call needs params.name")
    tool = TOOLS.get(params["name"])
    if tool is None:
        raise _RpcError(INVALID_PARAMS, f"unknown tool: {params['name'][:64]}")
    args = _check_arguments(tool["inputSchema"], params.get("arguments"))
    try:
        return _outcome(tool["handler"](root, args))
    except Refused as exc:
        return _outcome({"error": "REFUSED", "message": str(exc)}, is_error=True)
    except (OSError, ValueError, RecursionError) as exc:
        return _outcome({"error": "FAILED", "message": _clip(f"{exc.__class__.__name__}: {exc}")}, is_error=True)


def _initialize(params: object) -> dict[str, Any]:
    asked = params.get("protocolVersion") if isinstance(params, dict) else None
    version = asked if asked in SUPPORTED_VERSIONS else LEGACY_VERSION
    return {"protocolVersion": version, "capabilities": {"tools": {"listChanged": False}}, "serverInfo": SERVER_INFO,
            "instructions": "Read-only capability scanner. Every path is relative to the server's --root."}


def dispatch(root: Path, method: str, params: object) -> dict[str, Any]:
    if method == "server/discover":
        return {"supportedVersions": SUPPORTED_VERSIONS, "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": SERVER_INFO}
    if method == "initialize":
        return _initialize(params)
    if method == "ping":
        return {}
    if method == "tools/list":
        return {"tools": _tool_listing()}
    if method == "tools/call":
        return _call_tool(root, params)
    raise _RpcError(METHOD_NOT_FOUND, f"method not found: {method[:64]}")


def _error(request_id: object, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def handle_message(root: Path, message: object) -> dict[str, Any] | None:
    """One decoded JSON value in, one response out; ``None`` for notifications and stray responses."""
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        return _error(None, INVALID_REQUEST, "expected a JSON-RPC 2.0 request object")
    method = message.get("method")
    if method is None and ("result" in message or "error" in message):
        return None
    if not isinstance(method, str):
        return _error(message.get("id"), INVALID_REQUEST, "method must be a string")
    if "id" not in message:
        return None  # notification (notifications/initialized, notifications/cancelled, ...): never answered
    request_id = message["id"]
    if isinstance(request_id, bool) or not isinstance(request_id, (str, int)):
        return _error(None, INVALID_REQUEST, "id must be a string or an integer")
    try:
        return {"jsonrpc": "2.0", "id": request_id, "result": dispatch(root, method, message.get("params"))}
    except _RpcError as exc:
        return _error(request_id, exc.code, exc.message)
    except (KeyError, TypeError, IndexError, AttributeError):
        sys.stderr.write(f"aegis-mcp: internal error in {method}\n{traceback.format_exc()}")
        return _error(request_id, INTERNAL_ERROR, "internal error")


def _read_line(stream: BinaryIO) -> tuple[bytes | None, bool]:
    """(line, too_long). ``None`` at end of input. An oversized line is drained and reported, never buffered whole."""
    chunk = stream.readline(MAX_LINE_BYTES + 1)
    if not chunk:
        return None, False
    if len(chunk) > MAX_LINE_BYTES and not chunk.endswith(b"\n"):
        while True:
            rest = stream.readline(MAX_LINE_BYTES)
            if not rest or rest.endswith(b"\n"):
                break
        return b"", True
    return chunk, False


def resolve_root(root: str) -> Path:
    path = Path(root).resolve()
    if not path.is_dir():
        raise ValueError(f"--root is not a directory: {root}")
    return path


def serve(root: str, stdin: BinaryIO | None = None, stdout: BinaryIO | None = None, log: TextIO | None = None) -> int:
    base = resolve_root(root)
    source = stdin or sys.stdin.buffer
    sink = stdout or sys.stdout.buffer
    notes = log or sys.stderr
    versions = ",".join(SUPPORTED_VERSIONS)
    notes.write(f"aegis-mcp: {TOOL_NAME} {TOOL_VERSION} ready, root={base.name}, protocols={versions}\n")
    notes.flush()
    while True:
        line, too_long = _read_line(source)
        if line is None:
            return 0
        if too_long:
            reply: dict[str, Any] | None = _error(None, INVALID_REQUEST, "message is larger than 1 MiB")
        elif not line.strip():
            continue
        else:
            try:
                message = json.loads(line.decode("utf-8"))
            except (ValueError, RecursionError):
                reply = _error(None, PARSE_ERROR, "parse error: not valid UTF-8 JSON")
            else:
                with contextlib.redirect_stdout(notes):  # a stray print can never corrupt the protocol stream
                    reply = handle_message(base, message)
        if reply is not None:
            sink.write(json.dumps(reply, sort_keys=True).encode("ascii") + b"\n")
            sink.flush()
