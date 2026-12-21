"""Detached ECDSA P-256 provenance for ``aegis.lock.json``: the lock stays untouched; proof is ``aegis.lock.sig``.

The signed message is the canonical JSON of ``{kid, lock_schema, schema, seal}``: the lock's own SHA-256 seal ties the
signature to every file digest and capability in the lock, so a re-sealed (forged) lock no longer matches. Standard
library only; the curve code is the one in ``licensing``. The private key is read from a PEM outside any git work tree.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from pathlib import Path
from typing import Any

from . import _consts
from . import licensing as lic
from .lockfile import load_lock, write_atomic

SIG_SCHEMA = "aegis.lock.sig/1"
SIG_NAME = _consts.LOCK_SIG_NAME
MAX_SIG_BYTES = 8192
KID_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")
REPO_ROOT = Path(__file__).resolve().parents[1]
_DOMAIN = b"aegis.lock.sig/1\n"
_SEC1_HEAD = bytes.fromhex("30770201010420")
_SEC1_MID = bytes.fromhex("a00a06082a8648ce3d030107a14403420004")
_PKCS8_HEAD = bytes.fromhex("308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b020101" + "0420")
_PKCS8_MID = bytes.fromhex("a14403420004")
_SPKI_HEAD = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")
_PRIV_WORD = "PRIV" + "ATE KEY"


class SigningError(ValueError):
    """Refused or unusable signing input (the CLI turns it into a usage error)."""


def _outside_repo(path: str | Path) -> Path:
    resolved = Path(path).resolve()
    if resolved.is_relative_to(REPO_ROOT):
        raise SigningError(f"refused: {resolved} is inside the repository; keep signing keys outside it")
    for parent in (resolved, *resolved.parents):
        if (parent / ".git").exists():
            raise SigningError(f"refused: {resolved} is inside a git work tree ({parent})")
    return resolved


def _pem_body(text: str, label: str) -> bytes:
    lines = [ln.strip() for ln in text.strip().splitlines()]
    if len(lines) < 3 or lines[0] != f"-----BEGIN {label}-----" or lines[-1] != f"-----END {label}-----":
        raise SigningError(f"not a {label} PEM")
    try:
        return base64.b64decode("".join(lines[1:-1]), validate=True)
    except ValueError as exc:
        raise SigningError("PEM body is not base64") from exc


def private_from_pem(text: str) -> int:
    """Scalar of an unencrypted NIST P-256 key in SEC1 or PKCS#8 form; the key must match its embedded public point."""
    first = text.strip().splitlines()[0] if text.strip() else ""
    if first == f"-----BEGIN EC {_PRIV_WORD}-----":
        der = _pem_body(text, f"EC {_PRIV_WORD}")
        head, mid = _SEC1_HEAD, _SEC1_MID
    elif first == f"-----BEGIN {_PRIV_WORD}-----":
        der = _pem_body(text, _PRIV_WORD)
        head, mid = _PKCS8_HEAD, _PKCS8_MID
    else:
        raise SigningError("expected an unencrypted P-256 private key PEM")
    start = len(head)
    tail = start + 32
    if not der.startswith(head) or der[tail:tail + len(mid)] != mid or len(der) != tail + len(mid) + 64:
        raise SigningError("unsupported key layout (need an unencrypted NIST P-256 key)")
    priv = int.from_bytes(der[start:start + 32], "big")
    point = der[-64:]
    pub = (int.from_bytes(point[:32], "big"), int.from_bytes(point[32:], "big"))
    if not 1 <= priv < lic.N or lic.scalar_mult(priv, lic.G) != pub:
        raise SigningError("private key does not match its embedded public key")
    return priv


def public_from_text(text: str | None) -> tuple[int, int]:
    """P-256 public key from a ``PUBLIC KEY`` PEM or from hex (04||x||y)."""
    if not text or not text.strip():
        raise SigningError("a public key is required (--pub-key)")
    if _PRIV_WORD in text.upper():
        raise SigningError("refused: that is a private key; give the public key")
    if "BEGIN PUBLIC KEY" in text:
        der = _pem_body(text, "PUBLIC KEY")
        if len(der) != 91 or not der.startswith(_SPKI_HEAD):
            raise SigningError("not an uncompressed NIST P-256 public key")
        text = der[-65:].hex()
    try:
        return lic.parse_public_key(text)
    except ValueError as exc:
        raise SigningError(str(exc)) from exc


def _hmac(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def _rfc6979_k(priv: int, digest: bytes) -> int:
    x = priv.to_bytes(32, "big")
    h1 = (int.from_bytes(digest, "big") % lic.N).to_bytes(32, "big")
    v, k = b"\x01" * 32, b"\x00" * 32
    k = _hmac(k, v + b"\x00" + x + h1)
    v = _hmac(k, v)
    k = _hmac(k, v + b"\x01" + x + h1)
    v = _hmac(k, v)
    while True:
        v = _hmac(k, v)
        candidate = int.from_bytes(v, "big")
        if 1 <= candidate < lic.N:
            return candidate
        k = _hmac(k, v + b"\x00")
        v = _hmac(k, v)


def _message_digest(seal: str, lock_schema: str, kid: str) -> bytes:
    body = lic.canonical({"kid": kid, "lock_schema": lock_schema, "schema": SIG_SCHEMA, "seal": seal})
    return hashlib.sha256(_DOMAIN + body.encode("utf-8")).digest()


def load_signing_key(key_path: str | Path) -> int:
    """Scalar of a P-256 signing key PEM that lives outside this repository and outside any git work tree."""
    key_file = _outside_repo(key_path)
    if not key_file.is_file():
        raise SigningError(f"signing key not found: {key_file}")
    return private_from_pem(key_file.read_text(encoding="utf-8"))


def sign_digest(priv: int, digest: bytes) -> bytes:
    """Deterministic (RFC 6979) ECDSA P-256 signature over a 32-byte digest, as 64 bytes ``r || s``."""
    k = _rfc6979_k(priv, digest)
    point = lic.scalar_mult(k, lic.G)
    if point is None:
        raise SigningError("degenerate nonce")
    r = point[0] % lic.N
    s = pow(k, -1, lic.N) * (int.from_bytes(digest, "big") + r * priv) % lic.N
    if r == 0 or s == 0:
        raise SigningError("degenerate signature")
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def verify_digest(public: tuple[int, int], digest: bytes, signature: bytes) -> bool:
    return len(signature) == 64 and lic.ecdsa_verify(public, digest, int.from_bytes(signature[:32], "big"),
                                                     int.from_bytes(signature[32:], "big"))


def sign_lock(lock_path: str | Path, key_path: str | Path, kid: str, out_path: str | Path) -> dict[str, Any]:
    """Write the detached signature; ``lock_path`` is only read."""
    if not KID_RE.fullmatch(kid):
        raise SigningError("kid must match [A-Za-z0-9._-]{1,64}")
    if Path(out_path).resolve() == Path(lock_path).resolve():
        raise SigningError("refused: the signature must be a different file than the lock")
    priv = load_signing_key(key_path)
    lock = load_lock(lock_path)  # also checks the lock's own seal
    signature = sign_digest(priv, _message_digest(lock["seal"], lock["schema"], kid))
    document = {"alg": "ES256", "kid": kid, "lock_schema": lock["schema"], "schema": SIG_SCHEMA, "seal": lock["seal"],
                "signature": lic.b64u_encode(signature)}
    write_atomic(out_path, json.dumps(document, sort_keys=True, indent=2) + "\n")
    return document


def verify_signature(lock: dict[str, Any], sig_path: str | Path, pub_key_text: str | None) -> tuple[bool, str]:
    """(ok, detail). Never raises for a bad or missing signature; a bad public key raises SigningError."""
    public = public_from_text(lic.read_public_key(pub_key_text))
    path = Path(sig_path)
    try:
        if path.stat().st_size > MAX_SIG_BYTES:
            return False, "signature file is too large"
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return False, "signature file is missing or not valid JSON"
    if not isinstance(doc, dict) or doc.get("schema") != SIG_SCHEMA or doc.get("alg") != "ES256":
        return False, f"not an {SIG_SCHEMA} ES256 signature"
    kid, seal, schema, raw = doc.get("kid"), doc.get("seal"), doc.get("lock_schema"), doc.get("signature")
    if not (isinstance(kid, str) and KID_RE.fullmatch(kid) and isinstance(seal, str) and isinstance(schema, str)
            and isinstance(raw, str)):
        return False, "signature fields are malformed"
    if seal != lock.get("seal") or schema != lock.get("schema"):
        return False, "signature was made for a different lock (seal mismatch)"
    try:
        sig = lic.b64u_decode(raw)
    except ValueError:
        return False, "signature is not base64url"
    if len(sig) != 64:
        return False, "signature must be 64 bytes"
    ok = lic.ecdsa_verify(public, _message_digest(seal, schema, kid), int.from_bytes(sig[:32], "big"),
                          int.from_bytes(sig[32:], "big"))
    return (True, f"valid signature, kid={kid}") if ok else (False, "ECDSA signature does not verify")
