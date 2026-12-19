"""Phase 2: multi-kid key rotation, clock-skew, and cryptographic edge-case hardening for AG1. licenses."""
from __future__ import annotations

import hashlib
import json
import secrets
import time

from aegis_detonator import licensing as lic

NOW = 1_800_000_000


def _make_key() -> tuple[int, tuple[int, int], str, str]:
    d = secrets.randbelow(lic.N - 1) + 1
    pub = lic.scalar_mult(d, lic.G)
    assert pub is not None
    return d, pub, lic.key_id(pub), lic.public_key_hex(pub)


def _sign(d: int, payload: dict) -> str:
    body = f"{lic.PREFIX}.{lic.b64u_encode(lic.canonical(payload).encode('utf-8'))}"
    e = int.from_bytes(hashlib.sha256(body.encode("ascii")).digest(), "big") % lic.N
    while True:
        k = secrets.randbelow(lic.N - 1) + 1
        pt = lic.scalar_mult(k, lic.G)
        assert pt is not None
        r = pt[0] % lic.N
        s = pow(k, -1, lic.N) * (e + r * d) % lic.N
        if r and s:
            return f"{body}.{lic.b64u_encode(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


def _payload(kid: str, **over) -> dict:
    data = {
        "v": 1,
        "product": lic.PRODUCT,
        "tier": "team",
        "kid": kid,
        "org": "Acme",
        "seats": 10,
        "iat": NOW - 10,
        "exp": NOW + 3600,
    }
    data.update(over)
    return data


def _der_sig(r: int, s: int) -> bytes:
    def _enc(val: int) -> bytes:
        raw = val.to_bytes((val.bit_length() + 8) // 8, "big")
        return bytes([0x02, len(raw)]) + raw

    body = _enc(r) + _enc(s)
    return bytes([0x30, len(body)]) + body


def test_multi_kid_rotation_all_formats_and_embedded_tuple(monkeypatch) -> None:
    d_old, _p1, kid_old, hex_old = _make_key()
    d_new, _p2, kid_new, hex_new = _make_key()
    d_rogue, _p3, kid_rogue, _hex_rogue = _make_key()

    tok_old = _sign(d_old, _payload(kid_old))
    tok_new = _sign(d_new, _payload(kid_new))
    tok_rogue = _sign(d_rogue, _payload(kid_rogue))

    # Simultaneous multi-kid via list, comma-separated string, and kid->hex mapping.
    key_forms = (
        [hex_old, hex_new],
        f"{hex_old},{hex_new}",
        f"{hex_old}\n{hex_new}",
        {kid_old: hex_old, kid_new: hex_new},
    )
    for active in key_forms:
        assert lic.verify_token(tok_old, active, now=NOW).ok
        assert lic.verify_token(tok_new, active, now=NOW).ok
        assert lic.verify_token(tok_rogue, active, now=NOW).code == "BAD_SIGNATURE"

    # Mismatched declared kid in mapping rejected loudly.
    assert lic.verify_token(tok_old, {kid_new: hex_old}, now=NOW).code == "BAD_PUBLIC_KEY"

    # Embedded module rotation via VENDOR_PUBLIC_KEYS alongside VENDOR_PUBLIC_KEY_HEX.
    monkeypatch.setattr(lic, "VENDOR_PUBLIC_KEY_HEX", hex_old)
    monkeypatch.setattr(lic, "VENDOR_PUBLIC_KEYS", (hex_new,))
    monkeypatch.delenv(lic.ENV_PUB_KEY, raising=False)
    assert lic.verify_token(tok_old, None, now=NOW).ok
    assert lic.verify_token(tok_new, None, now=NOW).ok

    # Drop old key: old token fails, new token continues passing.
    monkeypatch.setattr(lic, "VENDOR_PUBLIC_KEY_HEX", hex_new)
    monkeypatch.setattr(lic, "VENDOR_PUBLIC_KEYS", ())
    assert lic.verify_token(tok_old, None, now=NOW).code == "BAD_SIGNATURE"
    assert lic.verify_token(tok_new, None, now=NOW).ok


def test_clock_skew_expiry_and_payload_type_matrix() -> None:
    d, _pub, kid, hex_key = _make_key()

    # Exact 1-second expiry boundary (exp is exclusive: moment >= exp -> EXPIRED).
    tok_exp = _sign(d, _payload(kid, iat=NOW - 10, exp=NOW + 5))
    assert lic.verify_token(tok_exp, hex_key, now=NOW + 4).ok
    assert lic.verify_token(tok_exp, hex_key, now=NOW + 5).code == "EXPIRED"
    assert lic.verify_token(tok_exp, hex_key, now=NOW + 6).code == "EXPIRED"

    # Clock skew: +60s accepted, +3600s rejected as FUTURE_IAT.
    within = _sign(d, _payload(kid, iat=NOW + 60, exp=NOW + 3600))
    assert lic.verify_token(within, hex_key, now=NOW).ok
    future = _sign(d, _payload(kid, iat=NOW + 3600, exp=NOW + 7200))
    assert lic.verify_token(future, hex_key, now=NOW).code == "FUTURE_IAT"

    # Unexpected JSON types, null bytes, and invalid bounds.
    bad_payloads = [
        _payload(kid, exp=NOW - 10),
        _payload(kid, exp=NOW - 11),
        _payload(kid, tier=["enterprise"]),
        _payload(kid, exp="never"),
        _payload(kid, seats=-1),
        _payload(kid, seats=10**9),
        _payload(kid, iat=True),
        _payload(kid, org="Acme\x00Evil"),
        _payload(kid, org="A" * 200),
    ]
    for bad in bad_payloads:
        res = lic.verify_token(_sign(d, bad), hex_key, now=NOW)
        assert not res.ok and res.code == "MALFORMED", bad


def test_encoding_der_sig_offcurve_nullbyte_and_dos() -> None:
    d, pub, kid, hex_key = _make_key()

    # Invalid base64url (len % 4 == 1) and invalid UTF-8 payload.
    assert lic.verify_token("AG1.a.b", hex_key, now=NOW).code == "MALFORMED"
    bad_utf8 = f"{lic.PREFIX}.{lic.b64u_encode(b'\xff\xfe\x80')}.{lic.b64u_encode(b'\x01' * 64)}"
    assert lic.verify_token(bad_utf8, hex_key, now=NOW).code == "MALFORMED"

    # Truncated, oversized, and DER-encoded signatures rejected cleanly.
    tok = _sign(d, _payload(kid))
    head, _dot, sig_b64 = tok.rpartition(".")
    raw = lic.b64u_decode(sig_b64)
    r, s = int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")
    for bad_sig in (b"", raw[:32], raw[:63], raw + b"\x00", _der_sig(r, s)):
        assert lic.verify_token(f"{head}.{lic.b64u_encode(bad_sig)}", hex_key, now=NOW).code == "MALFORMED"

    # Bit-flipped signature.
    flipped = bytearray(raw)
    flipped[-1] ^= 0x01
    assert lic.verify_token(f"{head}.{lic.b64u_encode(bytes(flipped))}", hex_key, now=NOW).code == "BAD_SIGNATURE"

    # Off-curve key.
    off_curve = lic.public_key_hex((pub[0], (pub[1] + 1) % lic.P))
    assert lic.verify_token(tok, off_curve, now=NOW).code == "BAD_PUBLIC_KEY"

    # 256 KB oversized token DoS handled quickly; non-str and null bytes never raise.
    huge = "AG1." + ("A" * 262_144) + "." + ("B" * 86)
    t0 = time.perf_counter()
    res = lic.verify_token(huge, hex_key, now=NOW)
    assert res.code == "MALFORMED" and (time.perf_counter() - t0) < 0.05
    assert lic.verify_token(None, hex_key, now=NOW).code == "MALFORMED"  # type: ignore[arg-type]
    assert lic.read_token("AG1.a\x00b.c") == "AG1.a\x00b.c"
    assert lic.read_token("bad\x00path") == "bad\x00path"
    assert lic.read_public_key("bad\x00key") == "bad\x00key"
    assert json.dumps(res.to_dict())
