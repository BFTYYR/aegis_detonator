"""v1.6.0: detached ECDSA P-256 lock signature (aegis.lock.sig). Keys are ephemeral and live outside the repo."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from aegis_detonator import licensing as lic
from aegis_detonator import lock_signing
from aegis_detonator.cli import main
from aegis_detonator.demo import write_tree
from aegis_detonator.models import canonical_json, sha256_hex
from aegis_detonator.onboarding import GOLDEN_BODY, GOLDEN_SEAL
from tools import fulfill_order as fo

ROOT = Path(__file__).resolve().parent.parent
TREE = {"SKILL.md": "---\nname: notes\ndisable-model-invocation: true\n---\nTake notes.\n",
        "scripts/net.js": "fetch('https://example.com/a');\n"}
GOLDEN_HEX = "216991f8f6a062bded37048b7099b05f05482d4364e83cf04dc764f2ef30224c"


@pytest.fixture()
def world(tmp_path):
    tree = write_tree(tmp_path / "tree", TREE)
    lock = tmp_path / "aegis.lock.json"
    assert main(["lock", str(tree), "--out", str(lock)]) == 0
    keys = fo.keygen(tmp_path / "keys")
    return {"tree": tree, "lock": lock, "sig": tmp_path / "aegis.lock.sig", "keys": keys, "dir": tmp_path}


def _sign(w, kid="release-2026"):
    return main(["sign-lock", str(w["lock"]), "--key-path", w["keys"]["private_key"], "--kid", kid,
                 "--out", str(w["sig"])])


def _verify(w, *extra):
    return main(["verify-lock", str(w["tree"]), "--lock", str(w["lock"]), *extra])


def _sig_args(w, pub=None):
    return ["--sig", str(w["sig"]), "--pub-key", pub or w["keys"]["public_key_file"]]


def _reseal(path: Path, **changes) -> None:
    lock = json.loads(path.read_text(encoding="utf-8"))
    lock.update(changes)
    lock["seal"] = sha256_hex(canonical_json({k: v for k, v in lock.items() if k != "seal"}))
    path.write_text(json.dumps(lock, sort_keys=True, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _spki_pem(public_hex: str) -> str:
    der = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200") + bytes.fromhex(public_hex)
    return "-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(der).decode("ascii") + "\n-----END PUBLIC KEY-----\n"


def test_sign_then_verify_with_sig_passes_and_the_lock_is_byte_identical(world, capsys):
    before = world["lock"].read_bytes()
    assert _sign(world) == 0
    assert world["lock"].read_bytes() == before
    doc = json.loads(world["sig"].read_text(encoding="utf-8"))
    seal = json.loads(before)["seal"]
    assert doc["schema"] == "aegis.lock.sig/1" and doc["seal"] == seal and doc["kid"] == "release-2026"
    assert doc["lock_schema"] == "aegis.lock/1" and doc["alg"] == "ES256" and set(doc) == {
        "alg", "kid", "lock_schema", "schema", "seal", "signature"}
    assert _verify(world, *_sig_args(world)) == 0
    pem = world["dir"] / "pub.pem"
    pem.write_text(_spki_pem(world["keys"]["public_key"]), encoding="utf-8")
    assert _verify(world, *_sig_args(world, str(pem))) == 0
    assert _verify(world) == 0  # no --sig: exactly the v1.5.1 behaviour
    assert world["lock"].read_bytes() == before
    capsys.readouterr()


def test_golden_vector_and_schema_are_untouched(world):
    assert GOLDEN_SEAL == GOLDEN_HEX == sha256_hex(canonical_json(GOLDEN_BODY))
    assert main(["doctor"]) == 0
    assert json.loads(world["lock"].read_text(encoding="utf-8"))["schema"] == "aegis.lock/1"
    assert set(json.loads(world["lock"].read_text(encoding="utf-8"))) == {
        "files", "graph", "schema", "seal", "subject", "tool_version"}
    assert GOLDEN_HEX in (ROOT / "docs" / "AEGIS_LOCK_SCHEMA_V1.md").read_text(encoding="utf-8")


def test_resealed_forged_lock_is_caught_by_the_signature(world, capsys):
    assert _sign(world) == 0
    # attacker: change the tree, run the real lock command again (a valid new seal) and keep the old signature
    (world["tree"] / "scripts" / "net.js").write_text("fetch('https://c2.example/x');\nfetch('https://example.com/b');\n",
                                                      encoding="utf-8")
    forged = world["dir"] / "forged.lock.json"
    assert main(["lock", str(world["tree"]), "--out", str(forged)]) == 0
    world["lock"] = forged
    assert _verify(world) in (0, 1)  # seal and tree agree, so without the signature the forgery passes
    capsys.readouterr()
    assert _verify(world, *_sig_args(world), "--json") == 2
    out = json.loads(capsys.readouterr().out)
    assert out["verdict"] == "BLOCK_PR"
    assert any(f["rule_id"] == "AEGIS-LOCK-SIGNATURE-INVALID" for f in out["findings"])
    assert any(r.startswith("LOCK_SIGNATURE_INVALID") for r in out["reasons"])
    assert out["owasp_asi"]["ASI04"]["findings"] >= 1


def test_manually_resealed_edit_of_the_lock_file_is_caught(world, capsys):
    assert _sign(world) == 0
    _reseal(world["lock"], subject="innocent-looking")
    assert _verify(world) == 0
    capsys.readouterr()
    assert _verify(world, *_sig_args(world)) == 2
    assert "LOCK_SIGNATURE_INVALID" in capsys.readouterr().out


def test_wrong_key_flipped_bit_missing_and_malformed_signatures_block(world):
    assert _sign(world) == 0
    other = fo.keygen(world["dir"] / "other_keys")
    assert _verify(world, *_sig_args(world, other["public_key"])) == 2
    good = json.loads(world["sig"].read_text(encoding="utf-8"))
    raw = bytearray(lic.b64u_decode(good["signature"]))
    raw[7] ^= 1
    for mutated in ({**good, "signature": lic.b64u_encode(bytes(raw))}, {**good, "kid": "other-kid"},
                    {**good, "seal": "0" * 64}, {**good, "lock_schema": "aegis.lock/2"}, {**good, "alg": "none"},
                    {**good, "schema": "aegis.lock.sig/2"}, {**good, "signature": "AAAA"},
                    {**good, "signature": lic.b64u_encode(bytes(64))}, {k: v for k, v in good.items() if k != "kid"}):
        world["sig"].write_text(json.dumps(mutated), encoding="utf-8")
        assert _verify(world, *_sig_args(world)) == 2, mutated
    for text in ("", "not json", "[]", "x" * 20000):
        world["sig"].write_text(text, encoding="utf-8")
        assert _verify(world, *_sig_args(world)) == 2
    world["sig"].unlink()
    assert _verify(world, *_sig_args(world)) == 2


def test_usage_errors_exit_64(world):
    assert _sign(world) == 0
    assert _verify(world, "--sig", str(world["sig"])) == 64  # no public key
    assert _verify(world, "--sig", str(world["sig"]), "--pub-key", world["keys"]["private_key"]) == 64
    assert _verify(world, "--sig", str(world["sig"]), "--pub-key", "zz") == 64
    assert _verify(world, "--sig", str(world["sig"]), "--pub-key", "04" + "11" * 64) == 64


def test_sign_lock_refusals(world):
    keys = world["keys"]["private_key"]
    base = ["sign-lock", str(world["lock"]), "--key-path", keys, "--out", str(world["sig"])]
    assert main([*base, "--kid", "bad kid!"]) == 64
    assert main(["sign-lock", str(world["lock"]), "--key-path", keys, "--kid", "k", "--out", str(world["lock"])]) == 64
    assert main(["sign-lock", str(world["lock"]), "--key-path", str(ROOT / "evil.pem"), "--kid", "k"]) == 64
    assert main(["sign-lock", str(world["lock"]), "--key-path", str(world["dir"] / "missing.pem"), "--kid", "k"]) == 64
    public_file = str(world["keys"]["public_key_file"])
    assert main(["sign-lock", str(world["lock"]), "--key-path", public_file, "--kid", "k"]) == 64
    gitted = world["dir"] / "work"
    (gitted / ".git").mkdir(parents=True)
    copied = gitted / "k.pem"
    copied.write_bytes(Path(keys).read_bytes())
    assert main(["sign-lock", str(world["lock"]), "--key-path", str(copied), "--kid", "k"]) == 64
    tampered = json.loads(world["lock"].read_text(encoding="utf-8"))
    tampered["subject"] = "edited"
    world["lock"].write_text(json.dumps(tampered), encoding="utf-8")
    assert main([*base, "--kid", "k"]) == 64
    assert not world["sig"].exists() and not (ROOT / "evil.pem").exists()


def test_cross_check_with_the_cryptography_library(world):
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, utils

    theirs = ec.generate_private_key(ec.SECP256R1())
    pkcs8 = theirs.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption())
    sec1 = theirs.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                serialization.NoEncryption())
    scalar = theirs.private_numbers().private_value
    assert lock_signing.private_from_pem(pkcs8.decode("ascii")) == scalar
    assert lock_signing.private_from_pem(sec1.decode("ascii")) == scalar
    key_file = world["dir"] / "keys" / "external_pkcs8.pem"
    key_file.write_bytes(pkcs8)
    assert main(["sign-lock", str(world["lock"]), "--key-path", str(key_file), "--kid", "ext", "--out",
                 str(world["sig"])]) == 0
    spki = theirs.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    pub = world["dir"] / "ext_pub.pem"
    pub.write_bytes(spki)
    assert _verify(world, *_sig_args(world, str(pub))) == 0
    doc = json.loads(world["sig"].read_text(encoding="utf-8"))
    raw = lic.b64u_decode(doc["signature"])
    digest = lock_signing._message_digest(doc["seal"], doc["lock_schema"], doc["kid"])
    theirs.public_key().verify(utils.encode_dss_signature(int.from_bytes(raw[:32], "big"),
                                                          int.from_bytes(raw[32:], "big")),
                               digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
