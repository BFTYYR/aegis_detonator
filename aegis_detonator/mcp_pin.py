"""Canonical tool-schema pinning for MCP ``tools/list`` (rug-pull detection).

MCP 2026-07-28 makes the order of ``tools/list`` a SHOULD, not a MUST, so a pin must not depend on it. Every tool is
canonicalised (object keys sorted recursively; array order is kept because it can carry meaning) and hashed with
SHA-256. Tools are keyed by name, so shuffling tools or keys never changes a digest, while one changed character in a
description, parameter schema or annotation, or an added or removed tool, does. Standard library only.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from . import _consts
from . import licensing as lic
from .lock_signing import (
    KID_RE,
    MAX_SIG_BYTES,
    SigningError,
    load_signing_key,
    public_from_text,
    sign_digest,
    verify_digest,
)
from .lockfile import write_atomic
from .models import canonical_json, sha256_hex

PIN_SCHEMA = "aegis.mcp-pin/1"
PIN_NAME = _consts.PIN_NAME
SIG_SCHEMA = "aegis.mcp-pin.sig/1"
SIG_NAME = _consts.PIN_SIG_NAME
DEFAULT_KID = _consts.PIN_DEFAULT_KID
PROTOCOL = "2026-07-28"
PIN_VALID = "PIN_VALID"
PIN_VERIFIED_SIGNED = "PIN_VERIFIED_SIGNED"
PIN_SIGNATURE_INVALID = "PIN_SIGNATURE_INVALID"
RUG_PULL_DETECTED = "RUG_PULL_DETECTED"
EXIT_FOR = {PIN_VALID: 0, PIN_VERIFIED_SIGNED: 0, RUG_PULL_DETECTED: 2, PIN_SIGNATURE_INVALID: 2}
MAX_BYTES = 2 * 1024 * 1024
_DOMAIN = b"aegis.mcp-pin.sig/1\n"


def _read_json(path: str | Path, what: str) -> Any:
    target = Path(path)
    if target.stat().st_size > MAX_BYTES:
        raise ValueError(f"{what} is larger than 2 MiB")
    try:
        return json.loads(target.read_bytes().decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"{what} is not valid UTF-8 JSON: {exc.__class__.__name__}") from exc


def extract_tools(data: object) -> list[dict[str, Any]]:
    """The tool objects of a ``tools/list`` result, a JSON-RPC response or a bare array. Strict: no silent skips."""
    if isinstance(data, dict) and isinstance(data.get("result"), dict):
        data = data["result"]
    if isinstance(data, dict) and isinstance(data.get("tools"), list):
        items = data["tools"]
    elif isinstance(data, list):
        items = data
    else:
        raise ValueError('expected a tools/list result: {"tools": [...]}')
    tools: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in items:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not item["name"]:
            raise ValueError("every tool needs a non-empty string name")
        if item["name"] in seen:
            raise ValueError(f"duplicate tool name: {item['name'][:64]}")
        seen.add(item["name"])
        tools.append(item)
    return tools


def load_tools(path: str | Path) -> list[dict[str, Any]]:
    return extract_tools(_read_json(path, "tools/list file"))


def _entry(tool: dict[str, Any]) -> dict[str, Any]:
    return {"sha256": sha256_hex(canonical_json(tool)),
            "parts": {key: sha256_hex(canonical_json(value)) for key, value in sorted(tool.items()) if key != "name"}}


def _aggregate(entries: dict[str, dict[str, Any]]) -> str:
    return sha256_hex(canonical_json([[name, entries[name]["sha256"]] for name in sorted(entries)]))


def build_pin(tools: list[dict[str, Any]]) -> dict[str, Any]:
    entries = {tool["name"]: _entry(tool) for tool in tools}
    return {"schema": PIN_SCHEMA, "protocol": PROTOCOL, "tool_count": len(entries),
            "aggregate": _aggregate(entries), "tools": {name: entries[name] for name in sorted(entries)}}


def pin_to_json(pin: dict[str, Any]) -> str:
    return json.dumps(pin, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def load_pin(path: str | Path) -> dict[str, Any]:
    pin = _read_json(path, "pin file")
    if not isinstance(pin, dict) or pin.get("schema") != PIN_SCHEMA:
        raise ValueError(f"not an {PIN_SCHEMA} file")
    entries = pin.get("tools")
    if not isinstance(entries, dict) or not all(
            isinstance(e, dict) and isinstance(e.get("sha256"), str) and isinstance(e.get("parts"), dict)
            for e in entries.values()):
        raise ValueError("pin file has a malformed tools table")
    if pin.get("aggregate") != _aggregate(entries) or pin.get("tool_count") != len(entries):
        raise ValueError("pin file is internally inconsistent (edited by hand?)")
    return pin


def verify_pin(tools: list[dict[str, Any]], pin: dict[str, Any]) -> dict[str, Any]:
    """Compare a ``tools/list`` snapshot with a pin. Names are exact; order never matters."""
    current = build_pin(tools)
    pinned, now = pin["tools"], current["tools"]
    added = sorted(set(now) - set(pinned))
    removed = sorted(set(pinned) - set(now))
    changed = []
    for name in sorted(set(now) & set(pinned)):
        if now[name]["sha256"] != pinned[name]["sha256"]:
            old, new = pinned[name]["parts"], now[name]["parts"]
            fields = sorted(key for key in set(old) | set(new) if old.get(key) != new.get(key))
            changed.append({"name": name, "fields": fields})
    verdict = RUG_PULL_DETECTED if added or removed or changed else PIN_VALID
    return {"verdict": verdict, "tool_count": len(now), "pinned_tool_count": len(pinned), "added": added,
            "removed": removed, "changed": changed, "aggregate": current["aggregate"],
            "pinned_aggregate": pin["aggregate"]}


def _pin_sha256(pin_path: str | Path) -> str:
    """SHA-256 of the canonical JSON of the pin file (key order and whitespace never matter, any value does)."""
    return sha256_hex(canonical_json(_read_json(pin_path, "pin file")))


def _signature_message(kid: str, pin_sha256: str) -> bytes:
    body = canonical_json({"kid": kid, "pin_sha256": pin_sha256, "schema": SIG_SCHEMA})
    return hashlib.sha256(_DOMAIN + body.encode("utf-8")).digest()


def sign_pin(pin_path: str | Path, key_path: str | Path, kid: str, out_path: str | Path) -> dict[str, Any]:
    """Write the detached ES256 signature ``mcp.pin.sig`` for a pin file. The pin is only read."""
    if not KID_RE.fullmatch(kid):
        raise SigningError("kid must match [A-Za-z0-9._-]{1,64}")
    if Path(out_path).resolve() == Path(pin_path).resolve():
        raise SigningError("refused: the signature must be a different file than the pin")
    load_pin(pin_path)  # refuse to sign a pin that is not internally consistent
    priv = load_signing_key(key_path)
    digest = _pin_sha256(pin_path)
    document = {"alg": "ES256", "kid": kid, "pin_sha256": digest, "schema": SIG_SCHEMA,
                "signature": lic.b64u_encode(sign_digest(priv, _signature_message(kid, digest)))}
    write_atomic(out_path, json.dumps(document, sort_keys=True, indent=2) + "\n")
    return document


def verify_pin_signature(pin_path: str | Path, sig_path: str | Path | None,
                         pub_key_text: str | None) -> tuple[bool, str]:
    """(ok, detail). A missing, malformed or forged signature is (False, ...); an unusable public key raises."""
    public = public_from_text(pub_key_text)
    if sig_path is None:
        return False, "no signature given (a public key was supplied, so an unsigned pin is refused)"
    try:
        target = Path(sig_path)
        if target.stat().st_size > MAX_SIG_BYTES:
            return False, "signature file is too large"
        doc = json.loads(target.read_text(encoding="utf-8"))
        digest = _pin_sha256(pin_path)
    except (OSError, ValueError, RecursionError):
        return False, "signature or pin file is missing or not valid JSON"
    if not isinstance(doc, dict) or doc.get("schema") != SIG_SCHEMA or doc.get("alg") != "ES256":
        return False, f"not an {SIG_SCHEMA} ES256 signature"
    kid, claimed, raw = doc.get("kid"), doc.get("pin_sha256"), doc.get("signature")
    if not (isinstance(kid, str) and KID_RE.fullmatch(kid) and isinstance(claimed, str) and isinstance(raw, str)):
        return False, "signature fields are malformed"
    if claimed != digest:
        return False, "pin file was changed after it was signed (digest mismatch)"
    try:
        signature = lic.b64u_decode(raw)
    except ValueError:
        return False, "signature is not base64url"
    if not verify_digest(public, _signature_message(kid, digest), signature):
        return False, "ECDSA signature does not verify"
    return True, f"valid signature, kid={kid}"


def evaluate(tools: list[dict[str, Any]], pin_path: str | Path, sig_path: str | Path | None = None,
             pub_key_text: str | None = None) -> dict[str, Any]:
    """Unsigned check (PIN_VALID / RUG_PULL_DETECTED) or, with a public key, the strict signed check.

    With a public key there is no downgrade: a missing, tampered or forged signature, or a tampered pin, is
    PIN_SIGNATURE_INVALID and the tools are not even compared. Without one, ``sig_path`` is a usage error.
    """
    if pub_key_text is None:
        if sig_path is not None:
            raise ValueError("a signature needs a public key (--pubkey) to be checked")
        return verify_pin(tools, load_pin(pin_path))
    valid, detail = verify_pin_signature(pin_path, sig_path, pub_key_text)
    signature = {"checked": True, "valid": valid, "detail": detail}
    if not valid:
        now = build_pin(tools)
        return {"verdict": PIN_SIGNATURE_INVALID, "tool_count": now["tool_count"], "pinned_tool_count": None,
                "added": [], "removed": [], "changed": [], "aggregate": now["aggregate"], "pinned_aggregate": None,
                "signature": signature}
    result = verify_pin(tools, load_pin(pin_path))
    if result["verdict"] == PIN_VALID:
        result["verdict"] = PIN_VERIFIED_SIGNED
    return {**result, "signature": signature}


def render_text(result: dict[str, Any]) -> str:
    pinned = "?" if result["pinned_tool_count"] is None else result["pinned_tool_count"]
    lines = [f"mcp-verify: {result['verdict']} tools={result['tool_count']} pinned={pinned}"]
    lines += [f"  added    {name}" for name in result["added"]]
    lines += [f"  removed  {name}" for name in result["removed"]]
    lines += [f"  changed  {item['name']} ({', '.join(item['fields']) or 'content'})" for item in result["changed"]]
    if "signature" in result:
        lines.append(f"  signature {'valid' if result['signature']['valid'] else 'INVALID'}: "
                     f"{result['signature']['detail']}")
    lines.append(f"  aggregate {result['aggregate']} (pinned {result['pinned_aggregate'] or 'unknown'})")
    return "\n".join(lines) + "\n"
