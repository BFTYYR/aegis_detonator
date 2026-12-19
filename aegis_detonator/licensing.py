"""Offline open-core licence tokens: ``AG1.<b64url(canonical json)>.<b64url(r||s)>`` signed with ECDSA P-256.

Verification is pure standard library (big-integer arithmetic): no network, no third-party package. The scanner is
free and fully functional without a licence (``community``); a token only unlocks team and enterprise features when a
caller asks for the gate with ``--require-license``. No private key lives in this package; the vendor public key is
supplied with ``--pub-key``, the ``AEGIS_LICENSE_PUB_KEY`` variable or ``VENDOR_PUBLIC_KEY_HEX`` once published.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

PRODUCT = "aegis-detonator"
PREFIX = "AG1"
TIERS = ("community", "team", "enterprise")
# Vendor's 04||x||y public key (hex) embedded in a release commit; never a private key.
VENDOR_PUBLIC_KEY_HEX = "0462bebb84392390db4b869f73228275bdfa95a53110bcbacb113b1f62243b265c8af9801589ef330ee6ded272c8441b89f9f83cc0e82b2167c64422a8dfafed1c"  # noqa: E501
ENV_PUB_KEY = "AEGIS_LICENSE_PUB_KEY"
ENV_LICENSE = "AEGIS_LICENSE"
ENV_LICENSE_FILE = "AEGIS_LICENSE_FILE"
MAX_TOKEN_BYTES = 8192

FEATURES_BY_TIER: dict[str, frozenset[str]] = {
    "community": frozenset({"scan", "diff", "self-demo", "doctor"}),
    "team": frozenset({"scan", "diff", "self-demo", "doctor", "lock", "verify-lock", "init", "allowlist",
                       "pr-markdown"}),
    "enterprise": frozenset({"scan", "diff", "self-demo", "doctor", "lock", "verify-lock", "init", "allowlist",
                             "pr-markdown", "bom", "audit-portfolio", "strict-launchers"}),
}

# NIST P-256 (secp256r1) domain parameters, FIPS 186-4 / SEC 2.
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5

Point = tuple[int, int] | None
G: Point = (GX, GY)


def on_curve(point: Point) -> bool:
    """True for a finite point (0 <= x, y < p) that satisfies y^2 = x^3 - 3x + b (mod p)."""
    if point is None:
        return False
    x, y = point
    if not (0 <= x < P and 0 <= y < P):
        return False
    return (y * y - (x * x * x + A * x + B)) % P == 0


def point_add(p1: Point, p2: Point) -> Point:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    (x1, y1), (x2, y2) = p1, p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p1 == p2:
        slope = (3 * x1 * x1 + A) * pow(2 * y1, -1, P) % P
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (slope * slope - x1 - x2) % P
    return x3, (slope * (x1 - x3) - y1) % P


def scalar_mult(k: int, point: Point) -> Point:
    result: Point = None
    addend = point
    while k > 0:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


def ecdsa_verify(public: tuple[int, int], digest: bytes, r: int, s: int) -> bool:
    """Verify an ECDSA P-256 signature over an already hashed message. Never raises on bad input."""
    if not (1 <= r < N and 1 <= s < N) or not on_curve(public):
        return False
    e = int.from_bytes(digest, "big")
    if len(digest) * 8 > N.bit_length():
        e >>= len(digest) * 8 - N.bit_length()
    w = pow(s, -1, N)
    point = point_add(scalar_mult(e * w % N, G), scalar_mult(r * w % N, public))
    return point is not None and point[0] % N == r


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    if not text or any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for c in text):
        raise ValueError("not base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def signing_input(payload_b64: str) -> bytes:
    return f"{PREFIX}.{payload_b64}".encode("ascii")


def parse_public_key(text: str) -> tuple[int, int]:
    """Accept hex of 04||x||y (65 bytes) or x||y (64 bytes); raises ValueError when invalid."""
    cleaned = "".join(text.split())
    try:
        raw = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError("public key is not hex") from exc
    if len(raw) == 65 and raw[0] == 4:
        raw = raw[1:]
    if len(raw) != 64:
        raise ValueError("public key must be 64 or 65 bytes")
    point = (int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
    if not on_curve(point):
        raise ValueError("public key is not a point on P-256")
    return point


def public_key_hex(point: tuple[int, int]) -> str:
    return "04" + point[0].to_bytes(32, "big").hex() + point[1].to_bytes(32, "big").hex()


def key_id(point: tuple[int, int]) -> str:
    return hashlib.sha256(bytes.fromhex(public_key_hex(point))).hexdigest()[:16]


@dataclass(frozen=True)
class LicenseResult:
    ok: bool
    code: str
    tier: str = "community"
    org: str = ""
    seats: int = 0
    exp: int | None = None
    kid: str = ""
    detail: str = ""
    payload: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "code": self.code, "tier": self.tier, "org": self.org, "seats": self.seats,
                "exp": self.exp, "kid": self.kid, "detail": self.detail}


def _fail(code: str, detail: str = "") -> LicenseResult:
    return LicenseResult(False, code, detail=detail)


def _valid_payload(data: Any) -> bool:
    return (isinstance(data, dict) and data.get("v") == 1 and data.get("tier") in TIERS
            and isinstance(data.get("kid"), str) and isinstance(data.get("org"), str) and data["org"]
            and isinstance(data.get("seats"), int) and not isinstance(data["seats"], bool) and data["seats"] >= 1
            and isinstance(data.get("iat"), int) and not isinstance(data["iat"], bool)
            and (data.get("exp") is None or (isinstance(data["exp"], int) and not isinstance(data["exp"], bool))))


def verify_token(token: str, pub_key: str | None = None, *, now: int | None = None,
                 required_tier: str | None = None) -> LicenseResult:
    """Check structure, signature, product, key id, expiry and (optionally) tier. Returns a result, never raises."""
    key_text = pub_key or os.environ.get(ENV_PUB_KEY) or VENDOR_PUBLIC_KEY_HEX
    if not key_text:
        return _fail("NO_PUBLIC_KEY", "pass --pub-key or set AEGIS_LICENSE_PUB_KEY")
    try:
        public = parse_public_key(key_text)
    except ValueError as exc:
        return _fail("BAD_PUBLIC_KEY", str(exc))
    text = token.strip()
    parts = text.split(".")
    if len(text.encode("utf-8", "replace")) > MAX_TOKEN_BYTES or len(parts) != 3 or parts[0] != PREFIX:
        return _fail("MALFORMED", "expected AG1.<payload>.<signature>")
    try:
        sig = b64u_decode(parts[2])
        data = json.loads(b64u_decode(parts[1]).decode("utf-8"))
    except (ValueError, UnicodeDecodeError, binascii.Error, RecursionError):
        return _fail("MALFORMED", "payload or signature is not valid base64url JSON")
    if len(sig) != 64:
        return _fail("MALFORMED", "signature must be 64 bytes (r||s)")
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    if not ecdsa_verify(public, hashlib.sha256(signing_input(parts[1])).digest(), r, s):
        return _fail("BAD_SIGNATURE")
    if not _valid_payload(data):
        return _fail("MALFORMED", "payload fields are invalid")
    if data.get("product") != PRODUCT:
        return _fail("WRONG_PRODUCT", str(data.get("product")))
    if data["kid"] != key_id(public):
        return _fail("WRONG_KID", data["kid"])
    moment = int(time.time()) if now is None else now
    if data["exp"] is not None and moment >= data["exp"]:
        return LicenseResult(False, "EXPIRED", data["tier"], data["org"], data["seats"], data["exp"], data["kid"])
    result = LicenseResult(True, "OK", data["tier"], data["org"], data["seats"], data["exp"], data["kid"],
                           payload=data)
    if required_tier is not None and TIERS.index(data["tier"]) < TIERS.index(required_tier):
        return LicenseResult(False, "TIER_INSUFFICIENT", data["tier"], data["org"], data["seats"], data["exp"],
                             data["kid"], f"needs {required_tier}")
    return result


def read_token(source: str | Path) -> str:
    """A token, or the path of a file that holds one (first line)."""
    text = str(source)
    path = Path(text)
    if not text.startswith(PREFIX + ".") and path.is_file():
        if path.stat().st_size > MAX_TOKEN_BYTES:
            raise ValueError("licence file is too large")
        lines = path.read_text(encoding="utf-8").strip().splitlines()
        return lines[0].strip() if lines else ""
    return text


def read_public_key(value: str | None) -> str | None:
    """A hex key or the path of a file that holds one."""
    if value and Path(value).is_file():
        return Path(value).read_text(encoding="utf-8").strip()
    return value


def feature_tier(feature: str) -> str:
    for tier in TIERS:
        if feature in FEATURES_BY_TIER[tier]:
            return tier
    raise ValueError(f"unknown feature: {feature}")


def check_license(source: str | Path, pub_key: str | None, features: list[str], *,
                  now: int | None = None) -> LicenseResult:
    """Gate used by ``--require-license``: the token must be valid and cover every requested feature."""
    result = verify_token(read_token(source), read_public_key(pub_key), now=now)
    if not result.ok:
        return result
    missing = [f for f in features if f not in FEATURES_BY_TIER[result.tier]]
    if missing:
        needed = max((feature_tier(f) for f in missing), key=TIERS.index)
        return LicenseResult(False, "TIER_INSUFFICIENT", result.tier, result.org, result.seats, result.exp,
                             result.kid, f"needs {needed} for {', '.join(missing)}")
    return result


def current_status(pub_key: str | None = None, *, now: int | None = None) -> dict[str, Any]:
    """``aegis license status``: what the environment provides and what it grants (community is always free)."""
    source = os.environ.get(ENV_LICENSE) or os.environ.get(ENV_LICENSE_FILE)
    status: dict[str, Any] = {"tier": "community", "licensed": False, "source": None,
                              "features": sorted(FEATURES_BY_TIER["community"])}
    if not source:
        return status
    status["source"] = ENV_LICENSE if os.environ.get(ENV_LICENSE) else ENV_LICENSE_FILE
    try:
        result = verify_token(read_token(source), read_public_key(pub_key), now=now)
    except (OSError, ValueError) as exc:
        status["detail"] = f"unreadable: {exc}"
        return status
    status.update(result.to_dict())
    if result.ok:
        status.update(licensed=True, features=sorted(FEATURES_BY_TIER[result.tier]))
    return status
