"""v1.5: offline P-256 AG1 licence: standard vectors, cross-verification, attacks, tier gates, key-path hygiene."""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

import pytest

from aegis_detonator import licensing as lic
from aegis_detonator.cli import main
from tools import fulfill_order as fo

NOW = 1_800_000_000
# RFC 6979 appendix A.2.5 (P-256, SHA-256).
RFC_PRIV = int("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721", 16)
RFC_PUB = (int("60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6", 16),
           int("7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299", 16))
RFC_SIGS = {
    b"sample": (int("EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716", 16),
                int("F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8", 16)),
    b"test": (int("F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367", 16),
              int("019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083", 16)),
}


def _mint(priv: int, **over) -> str:
    """Sign an arbitrary payload (including invalid ones) the way the vendor tool does."""
    payload = {"v": 1, "product": lic.PRODUCT, "tier": "team", "kid": lic.key_id(fo.public_of(priv)), "org": "Acme",
               "seats": 5, "iat": NOW - 10, "exp": NOW + 1000}
    payload.update(over)
    payload_b64 = lic.b64u_encode(lic.canonical(payload).encode("utf-8"))
    r, s = fo.sign_digest(priv, hashlib.sha256(lic.signing_input(payload_b64)).digest())
    return f"AG1.{payload_b64}.{lic.b64u_encode(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


@pytest.fixture()
def vendor():
    priv = int.from_bytes(hashlib.sha256(b"aegis-test-vendor").digest(), "big") % (lic.N - 1) + 1
    return priv, lic.public_key_hex(fo.public_of(priv))


def test_curve_constants_are_self_consistent():
    assert lic.on_curve(lic.G) and lic.scalar_mult(lic.N, lic.G) is None
    assert lic.scalar_mult(lic.N - 1, lic.G) == (lic.GX, lic.P - lic.GY)
    assert fo.public_of(RFC_PRIV) == RFC_PUB


@pytest.mark.parametrize("message", sorted(RFC_SIGS))
def test_rfc6979_vectors_sign_and_verify(message):
    digest = hashlib.sha256(message).digest()
    assert fo.sign_digest(RFC_PRIV, digest) == RFC_SIGS[message]
    r, s = RFC_SIGS[message]
    assert lic.ecdsa_verify(RFC_PUB, digest, r, s)
    assert not lic.ecdsa_verify(RFC_PUB, hashlib.sha256(message + b"!").digest(), r, s)


def test_cross_verification_with_the_cryptography_library():
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec as cec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

    theirs = cec.generate_private_key(cec.SECP256R1())
    nums = theirs.public_key().public_numbers()
    data = b"AG1.cross-check"
    r, s = decode_dss_signature(theirs.sign(data, cec.ECDSA(hashes.SHA256())))
    assert lic.ecdsa_verify((nums.x, nums.y), hashlib.sha256(data).digest(), r, s)
    priv = theirs.private_numbers().private_value
    r2, s2 = fo.sign_digest(priv, hashlib.sha256(data).digest())
    theirs.public_key().verify(encode_dss_signature(r2, s2), data, cec.ECDSA(hashes.SHA256()))
    pem = fo.encode_pem(priv).encode("ascii")
    loaded = serialization.load_pem_private_key(pem, password=None)
    assert loaded.private_numbers().private_value == priv and fo.decode_pem(pem.decode("ascii")) == priv


def test_valid_token_and_every_failure_code(vendor):
    priv, pub = vendor
    ok = lic.verify_token(_mint(priv), pub, now=NOW)
    assert ok.ok and ok.code == "OK" and ok.tier == "team" and ok.org == "Acme" and ok.seats == 5
    assert lic.verify_token(_mint(priv), pub, now=NOW + 5000).code == "EXPIRED"
    assert lic.verify_token(_mint(priv, exp=None), pub, now=NOW + 10**9).ok
    assert lic.verify_token(_mint(priv, product="other"), pub, now=NOW).code == "WRONG_PRODUCT"
    assert lic.verify_token(_mint(priv, kid="0" * 16), pub, now=NOW).code == "WRONG_KID"
    assert lic.verify_token(_mint(priv, tier="platinum"), pub, now=NOW).code == "MALFORMED"
    assert lic.verify_token(_mint(priv, seats=0), pub, now=NOW).code == "MALFORMED"
    other = lic.public_key_hex(fo.public_of(RFC_PRIV))
    assert lic.verify_token(_mint(priv), other, now=NOW).code == "BAD_SIGNATURE"
    expected_no_arg = "BAD_SIGNATURE" if lic.VENDOR_PUBLIC_KEY_HEX else "NO_PUBLIC_KEY"
    assert lic.verify_token(_mint(priv), None, now=NOW).code == expected_no_arg
    assert lic.verify_token(_mint(priv), "zz", now=NOW).code == "BAD_PUBLIC_KEY"
    assert lic.verify_token(_mint(priv), "04" + "11" * 64, now=NOW).code == "BAD_PUBLIC_KEY"


def test_one_bit_flip_and_malformed_inputs_never_traceback(vendor):
    priv, pub = vendor
    prefix, payload, sig = _mint(priv).split(".")
    raw = bytearray(lic.b64u_decode(sig))
    raw[10] ^= 0x01
    assert lic.verify_token(f"{prefix}.{payload}.{lic.b64u_encode(bytes(raw))}", pub, now=NOW).code == "BAD_SIGNATURE"
    body = bytearray(lic.b64u_decode(payload))
    body[5] ^= 0x01
    forged = f"{prefix}.{lic.b64u_encode(bytes(body))}.{sig}"
    assert lic.verify_token(forged, pub, now=NOW).code in {"BAD_SIGNATURE", "MALFORMED"}
    for junk in ("", "AG1", "AG1..", "AG1.a.b", "XX1.a.b", "AG1.!!!.???", "A" * 20000, "AG1.e30.AAAA", "\x00\x01"):
        assert not lic.verify_token(junk, pub, now=NOW).ok


def test_signature_range_and_off_curve_attacks(vendor):
    priv, pub = vendor
    prefix, payload, _ = _mint(priv).split(".")
    zero_r = lic.b64u_encode(bytes(32) + (1).to_bytes(32, "big"))
    big_s = lic.b64u_encode((1).to_bytes(32, "big") + lic.N.to_bytes(32, "big"))
    assert lic.verify_token(f"{prefix}.{payload}.{zero_r}", pub, now=NOW).code == "BAD_SIGNATURE"
    assert lic.verify_token(f"{prefix}.{payload}.{big_s}", pub, now=NOW).code == "BAD_SIGNATURE"
    digest = hashlib.sha256(b"x").digest()
    assert not lic.ecdsa_verify(RFC_PUB, digest, 0, 1) and not lic.ecdsa_verify(RFC_PUB, digest, 1, lic.N)
    off_curve = (RFC_PUB[0], (RFC_PUB[1] + 1) % lic.P)
    r, s = RFC_SIGS[b"sample"]
    assert not lic.on_curve(off_curve) and not lic.ecdsa_verify(off_curve, hashlib.sha256(b"sample").digest(), r, s)
    assert not lic.on_curve(None)


def test_tier_gates_and_feature_matrix(vendor):
    priv, pub = vendor
    team = _mint(priv, tier="team")
    assert lic.check_license(team, pub, ["verify-lock"], now=NOW).ok
    blocked = lic.check_license(team, pub, ["bom", "verify-lock"], now=NOW)
    assert blocked.code == "TIER_INSUFFICIENT" and "enterprise" in blocked.detail
    assert lic.check_license(_mint(priv, tier="enterprise"), pub, ["audit-portfolio", "strict-launchers"], now=NOW).ok
    assert lic.check_license(_mint(priv, tier="community"), pub, ["verify-lock"], now=NOW).code == "TIER_INSUFFICIENT"
    assert lic.verify_token(team, pub, now=NOW, required_tier="enterprise").code == "TIER_INSUFFICIENT"
    assert lic.FEATURES_BY_TIER["community"] < lic.FEATURES_BY_TIER["team"] < lic.FEATURES_BY_TIER["enterprise"]


def test_cli_license_verify_status_and_gate(tmp_path, vendor, monkeypatch, capsys):
    priv, pub = vendor
    token_file = tmp_path / "t.license"
    token_file.write_text(_mint(priv, tier="team", iat=int(time.time()) - 10, exp=None) + "\n", encoding="utf-8")
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "SKILL.md").write_text("# demo\n", encoding="utf-8")
    assert main(["license", "verify", str(token_file), "--pub-key", pub, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["tier"] == "team"
    assert main(["license", "verify", "AG1.bad.bad", "--pub-key", pub]) == 2
    assert main(["bom", str(tree)]) == 0
    capsys.readouterr()
    assert main(["bom", str(tree), "--require-license", str(token_file), "--pub-key", pub]) == 2
    assert "TIER_INSUFFICIENT" in capsys.readouterr().err
    monkeypatch.delenv(lic.ENV_LICENSE, raising=False)
    monkeypatch.delenv(lic.ENV_LICENSE_FILE, raising=False)
    assert main(["license", "status", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["tier"] == "community"
    monkeypatch.setenv(lic.ENV_LICENSE_FILE, str(token_file))
    assert main(["license", "status", "--pub-key", pub, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["tier"] == "team"


def test_fulfill_order_roundtrip_outside_the_repo_and_refusals(tmp_path, capsys):
    keys, orders = tmp_path / "keys", tmp_path / "orders"
    made = fo.keygen(keys)
    pem = Path(made["private_key"])
    assert pem.is_file() and made["public_key"].startswith("04") and len(made["kid"]) == 16
    with pytest.raises(fo.VendorError):
        fo.keygen(keys)  # never overwrites
    done = fo.issue(pem, org="Acme GmbH", tier="enterprise", seats=10, days=365, order_id="ORD-1001", out_dir=orders)
    assert done["self_verified"] == "OK" and done["tier"] == "enterprise"
    text = Path(done["delivery_file"]).read_text(encoding="utf-8")
    assert "EN:" in text and "TR:" in text and "Acme GmbH" in text
    token = Path(done["license_file"]).read_text(encoding="utf-8").strip()
    assert lic.verify_token(token, made["public_key"]).tier == "enterprise"
    assert main(["license", "verify", done["license_file"], "--pub-key", made["public_key_file"]]) == 0
    repo = fo.REPO_ROOT
    with pytest.raises(fo.VendorError, match="inside the repository"):
        fo.keygen(repo / "keys_inside")
    with pytest.raises(fo.VendorError):
        fo.issue(repo / "pretend.pem", org="X", tier="team", seats=1, days=1, order_id="A", out_dir=orders)
    with pytest.raises(fo.VendorError):
        fo.issue(pem, org="X", tier="team", seats=1, days=1, order_id="../evil", out_dir=orders)
    with pytest.raises(fo.VendorError, match="git work tree|repository"):
        fo.issue(pem, org="X", tier="team", seats=1, days=1, order_id="B", out_dir=repo / "orders")
    assert fo.main(["keygen", "--out-dir", str(repo / "k")]) == 64
    assert "refused" in capsys.readouterr().err
    assert not (repo / "keys_inside").exists() and not (repo / "k").exists()


def test_package_has_no_private_key_and_no_third_party_import():
    import ast
    import sys

    package = Path(lic.__file__).resolve().parent
    for path in package.glob("*.py"):
        text = path.read_text(encoding="utf-8")
        assert "MHcCAQEEI" not in text and fo.PEM_BEGIN not in text
        for node in ast.walk(ast.parse(text)):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else (
                [node.module or ""] if isinstance(node, ast.ImportFrom) and not node.level else [])
            for name in names:
                assert name.split(".")[0] in sys.stdlib_module_names or name == "", (path.name, name)
    assert lic.VENDOR_PUBLIC_KEY_HEX == "" or lic.parse_public_key(lic.VENDOR_PUBLIC_KEY_HEX)
