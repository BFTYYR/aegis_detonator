"""Vendor tool: create a P-256 signing key pair and issue ``AG1.`` licence tokens (offline, standard library only).

The private key must live OUTSIDE this repository. ``keygen`` and ``issue`` refuse any path that is inside a git
work tree (this repo included) and never read a private key from there.

    python -m tools.fulfill_order keygen --out-dir D:/vendor-keys
    python -m tools.fulfill_order issue --key-path D:/vendor-keys/aegis_vendor_private.pem --org "Acme" \
        --tier team --seats 10 --days 365 --order-id ORD-1001 --out-dir D:/orders
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import time
from pathlib import Path

from aegis_detonator import licensing as lic

REPO_ROOT = Path(__file__).resolve().parents[1]
ORDER_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
_DER_HEAD = bytes.fromhex("30770201010420")
_DER_MID = bytes.fromhex("a00a06082a8648ce3d030107a14403420004")
_PEM_KIND = "EC PRIV" + "ATE KEY"
PEM_BEGIN = f"-----BEGIN {_PEM_KIND}-----"
PEM_END = f"-----END {_PEM_KIND}-----"


class VendorError(ValueError):
    """Refusal or bad input; the CLI prints it without a traceback."""


def ensure_outside_repo(path: str | Path) -> Path:
    """Resolve ``path`` and refuse it when it is inside this repo or any git work tree."""
    resolved = Path(path).resolve()
    try:
        resolved.relative_to(REPO_ROOT)
    except ValueError:
        pass
    else:
        raise VendorError(f"refused: {resolved} is inside the repository; keep private keys outside it")
    for parent in (resolved, *resolved.parents):
        if (parent / ".git").exists():
            raise VendorError(f"refused: {resolved} is inside a git work tree ({parent})")
    return resolved


def _hmac(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def rfc6979_k(priv: int, digest: bytes) -> int:
    """Deterministic nonce for P-256 with SHA-256 (RFC 6979 section 3.2)."""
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


def sign_digest(priv: int, digest: bytes) -> tuple[int, int]:
    e = int.from_bytes(digest, "big")
    k = rfc6979_k(priv, digest)
    point = lic.scalar_mult(k, lic.G)
    assert point is not None
    r = point[0] % lic.N
    s = pow(k, -1, lic.N) * (e + r * priv) % lic.N
    if r == 0 or s == 0:
        raise VendorError("degenerate signature")
    return r, s


def public_of(priv: int) -> tuple[int, int]:
    point = lic.scalar_mult(priv, lic.G)
    assert point is not None
    return point


def encode_pem(priv: int) -> str:
    x, y = public_of(priv)
    der = _DER_HEAD + priv.to_bytes(32, "big") + _DER_MID + x.to_bytes(32, "big") + y.to_bytes(32, "big")
    body = base64.b64encode(der).decode("ascii")
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    return "\n".join([PEM_BEGIN, *lines, PEM_END]) + "\n"


def decode_pem(text: str) -> int:
    lines = [ln.strip() for ln in text.strip().splitlines()]
    if len(lines) < 3 or lines[0] != PEM_BEGIN or lines[-1] != PEM_END:
        raise VendorError("not a SEC1 EC private key PEM")
    try:
        der = base64.b64decode("".join(lines[1:-1]), validate=True)
    except ValueError as exc:
        raise VendorError("PEM body is not base64") from exc
    if len(der) != 121 or not der.startswith(_DER_HEAD) or der[39:39 + len(_DER_MID)] != _DER_MID:
        raise VendorError("unsupported key layout (expected an unencrypted NIST P-256 SEC1 key)")
    priv = int.from_bytes(der[7:39], "big")
    pub = (int.from_bytes(der[-64:-32], "big"), int.from_bytes(der[-32:], "big"))
    if not 1 <= priv < lic.N or public_of(priv) != pub:
        raise VendorError("private key does not match its embedded public key")
    return priv


def make_token(priv: int, *, org: str, tier: str, seats: int, days: int | None, now: int | None = None) -> str:
    if tier not in lic.TIERS:
        raise VendorError(f"tier must be one of {', '.join(lic.TIERS)}")
    if not org.strip() or seats < 1 or (days is not None and days < 1):
        raise VendorError("org, seats (>=1) and days (>=1) are required")
    iat = int(time.time()) if now is None else now
    payload = {"v": 1, "product": lic.PRODUCT, "tier": tier, "kid": lic.key_id(public_of(priv)), "org": org.strip(),
               "seats": seats, "iat": iat, "exp": None if days is None else iat + days * 86400}
    payload_b64 = lic.b64u_encode(lic.canonical(payload).encode("utf-8"))
    r, s = sign_digest(priv, hashlib.sha256(lic.signing_input(payload_b64)).digest())
    return f"{lic.PREFIX}.{payload_b64}.{lic.b64u_encode(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


def _write_new(path: Path, text: str, mode: int) -> None:
    if path.exists():
        raise VendorError(f"refused: {path} already exists (never overwritten)")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def keygen(out_dir: str | Path) -> dict[str, str]:
    target = ensure_outside_repo(out_dir)
    priv = secrets.randbelow(lic.N - 1) + 1
    pem, pub_hex = target / "aegis_vendor_private.pem", target / "aegis_vendor_public.hex"
    _write_new(pem, encode_pem(priv), 0o600)
    _write_new(pub_hex, lic.public_key_hex(public_of(priv)) + "\n", 0o644)
    return {"private_key": str(pem), "public_key_file": str(pub_hex), "public_key": lic.public_key_hex(public_of(priv)),
            "kid": lic.key_id(public_of(priv))}


def delivery_text(token: str, org: str, tier: str, seats: int, expires: str, pub_hex: str) -> str:
    return (
        f"AEGIS-DETONATOR licence / Lisans\n\nOrganisation / Kurum: {org}\nTier / Paket: {tier}\n"
        f"Seats / Koltuk: {seats}\nValid until / Geçerlilik: {expires}\n\n"
        "EN: Save the token below to a file (for example aegis.license) and run\n"
        "    aegis license verify aegis.license --pub-key <vendor public key>\n"
        "    aegis bom . --require-license aegis.license --pub-key <vendor public key>\n"
        "Verification is fully offline; nothing is sent anywhere.\n\n"
        "TR: Aşağıdaki anahtarı bir dosyaya kaydedin (ör. aegis.license) ve şunu çalıştırın:\n"
        "    aegis license verify aegis.license --pub-key <satıcı açık anahtarı>\n"
        "Doğrulama tamamen çevrimdışıdır; hiçbir veri gönderilmez.\n\n"
        f"Vendor public key / Satıcı açık anahtarı:\n{pub_hex}\n\nToken:\n{token}\n"
    )


def issue(key_path: str | Path, *, org: str, tier: str, seats: int, days: int, order_id: str,
          out_dir: str | Path) -> dict[str, str]:
    if not ORDER_ID.fullmatch(order_id):
        raise VendorError("order-id must match [A-Za-z0-9_-]{1,64}")
    key_file = ensure_outside_repo(key_path)
    out = ensure_outside_repo(out_dir)
    if not key_file.is_file():
        raise VendorError(f"private key not found: {key_file}")
    priv = decode_pem(key_file.read_text(encoding="utf-8"))
    token = make_token(priv, org=org, tier=tier, seats=seats, days=days)
    pub_hex = lic.public_key_hex(public_of(priv))
    check = lic.verify_token(token, pub_hex, required_tier=tier)
    if not check.ok:
        raise VendorError(f"self verification failed: {check.code}")
    expires = time.strftime("%Y-%m-%d", time.gmtime(check.exp or 0))
    token_file, text_file = out / f"{order_id}.aegis-license", out / f"{order_id}.delivery.txt"
    _write_new(token_file, token + "\n", 0o644)
    _write_new(text_file, delivery_text(token, org.strip(), tier, seats, expires, pub_hex), 0o644)
    return {"license_file": str(token_file), "delivery_file": str(text_file), "tier": check.tier,
            "expires": expires, "self_verified": "OK"}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="fulfill_order", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    kg = sub.add_parser("keygen", help="create a vendor key pair outside the repository")
    kg.add_argument("--out-dir", required=True)
    iss = sub.add_parser("issue", help="sign a licence token for one order")
    iss.add_argument("--key-path", required=True)
    iss.add_argument("--org", required=True)
    iss.add_argument("--tier", required=True, choices=("team", "enterprise"))
    iss.add_argument("--seats", type=int, default=10)
    iss.add_argument("--days", type=int, default=365)
    iss.add_argument("--order-id", required=True)
    iss.add_argument("--out-dir", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "keygen":
            result = keygen(args.out_dir)
        else:
            result = issue(args.key_path, org=args.org, tier=args.tier, seats=args.seats, days=args.days,
                           order_id=args.order_id, out_dir=args.out_dir)
    except (VendorError, OSError) as exc:
        sys.stderr.write(f"fulfill_order: {exc}\n")
        return 64
    sys.stdout.write(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
