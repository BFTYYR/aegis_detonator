"""Vendor tool: check a P-256 PUBLIC key PEM that lives outside the repo and embed it as ``VENDOR_PUBLIC_KEY_HEX``.

    python -B -m tools.embed_pubkey --pub-pem D:/vendor-keys/license_pub.pem            (dry run, default)
    python -B -m tools.embed_pubkey --pub-pem D:/vendor-keys/license_pub.pem --apply

Exit codes: 0 ok, 2 refused (private key, repo path, wrong curve, key already set), 64 usage or read error.
The private key is never needed here; a private-key PEM is rejected before anything else is looked at.
"""

from __future__ import annotations

import argparse
import base64
import os
import re
import sys
from pathlib import Path

from aegis_detonator import licensing as lic
from tools.fulfill_order import VendorError, ensure_outside_repo

TARGET = Path(lic.__file__).resolve()
_SPKI_HEAD = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")
_BEGIN = "-----BEGIN PUBLIC KEY-----"
_END = "-----END PUBLIC KEY-----"
_LINE = re.compile(r'^VENDOR_PUBLIC_KEY_HEX = "([0-9a-f]*)"', re.M)


def parse_public_pem(text: str) -> str:
    """65-byte ``04||x||y`` hex of a NIST P-256 SubjectPublicKeyInfo PEM; raises VendorError otherwise."""
    if "PRIV" + "ATE" in text.upper():
        raise VendorError("refused: this looks like a private key; give the PUBLIC key PEM")
    lines = [ln.strip() for ln in text.strip().splitlines()]
    if len(lines) < 3 or lines[0] != _BEGIN or lines[-1] != _END:
        raise VendorError("refused: not a PUBLIC KEY PEM")
    try:
        der = base64.b64decode("".join(lines[1:-1]), validate=True)
    except ValueError as exc:
        raise VendorError("refused: PEM body is not base64") from exc
    if len(der) != 91 or not der.startswith(_SPKI_HEAD):
        raise VendorError("refused: not an uncompressed NIST P-256 public key")
    point = der[-64:]
    pub = (int.from_bytes(point[:32], "big"), int.from_bytes(point[32:], "big"))
    if not lic.on_curve(pub):
        raise VendorError("refused: point is not on the P-256 curve")
    return lic.public_key_hex(pub)


def embed(pub_pem: str | Path, *, apply: bool = False, target: Path = TARGET, replace: bool = False) -> dict[str, str]:
    path = ensure_outside_repo(pub_pem)
    if not path.is_file():
        raise VendorError(f"public key file not found: {path}")
    pub_hex = parse_public_pem(path.read_text(encoding="utf-8"))
    kid = lic.key_id(lic.parse_public_key(pub_hex))
    source = target.read_text(encoding="utf-8")
    match = _LINE.search(source)
    if not match:
        raise VendorError("refused: VENDOR_PUBLIC_KEY_HEX constant not found")
    current = match.group(1)
    if current and current != pub_hex and not replace:
        raise VendorError("refused: a different vendor key is already embedded (use --replace to change it)")
    report = {"mode": "apply" if apply else "dry-run", "kid": kid, "public_key": pub_hex,
              "previous": current or "(empty)", "target": str(target)}
    if apply and current != pub_hex:
        updated = source[:match.start(1)] + pub_hex + source[match.end(1):]
        temp = target.with_name(target.name + ".tmp")
        temp.write_text(updated, encoding="utf-8", newline="\n")
        os.replace(temp, target)
    report["written"] = "yes" if apply and current != pub_hex else "no"
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="embed_pubkey", description=__doc__.splitlines()[0])
    parser.add_argument("--pub-pem", required=True, metavar="PUBLIC_KEY_PEM_OUTSIDE_REPO")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="show what would change (default)")
    mode.add_argument("--apply", action="store_true", help="write the constant atomically")
    parser.add_argument("--replace", action="store_true", help="allow replacing a different embedded key")
    args = parser.parse_args(argv)
    try:
        report = embed(args.pub_pem, apply=args.apply, replace=args.replace)
    except VendorError as exc:
        sys.stderr.write(f"embed_pubkey: {exc}\n")
        return 2
    except OSError as exc:
        sys.stderr.write(f"embed_pubkey: {exc}\n")
        return 64
    for key in ("mode", "kid", "public_key", "previous", "written"):
        sys.stdout.write(f"{key}: {report[key]}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
