"""v1.5.1: rootless detonation container spec, public-key embedder and the static site."""

from __future__ import annotations

import base64
import json
import re
import shlex
from html.parser import HTMLParser
from pathlib import Path

import pytest

from aegis_detonator import licensing as lic
from aegis_detonator.cli import main
from aegis_detonator.container_spec import REQUIRED_FLAGS, SpecError, build_run_args, validate_args
from aegis_detonator.owasp_asi import ASI_NAMES
from tools import embed_pubkey as ep
from tools import fulfill_order as fo

ROOT = Path(__file__).resolve().parent.parent
SPKI_HEAD = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")


def _pub_pem(priv: int) -> str:
    body = base64.b64encode(SPKI_HEAD + bytes.fromhex(lic.public_key_hex(fo.public_of(priv)))).decode("ascii")
    return "\n".join(["-----BEGIN PUBLIC KEY-----", body, "-----END PUBLIC KEY-----"]) + "\n"


def test_dockerfile_is_rootless_pinned_and_free_of_pipe_installers():
    text = (ROOT / "sandbox" / "Dockerfile.detonator").read_text(encoding="utf-8")
    code = [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    assert re.search(r"^FROM python:3\.12\.\d+-slim", code[0])
    assert "USER 65532:65532" in code and "strace" in text
    assert code.index("USER 65532:65532") > max(i for i, ln in enumerate(code) if ln.startswith("RUN"))
    assert not re.search(r"\bsudo\b|curl|wget|\|\s*(?:ba)?sh\b|USER\s+(?:root|0)\b|--privileged|ADD\s+http", text)
    assert code[-1].startswith("ENTRYPOINT [")


def test_entrypoint_is_lf_and_shell_safe():
    raw = (ROOT / "sandbox" / "detonate_entrypoint.sh").read_bytes()
    assert b"\r" not in raw and raw.endswith(b"\n") and raw.startswith(b"#!/bin/sh\n")
    text = raw.decode("utf-8")
    assert "strace -f -qq -ttt -e trace=execve,openat,connect,sendto -o /out/trace.log" in text
    assert '"$@"' in text and "set -u" in text and "umask 077" in text
    assert not re.search(r"\beval\b|\bsudo\b|curl|wget|\|\s*sh\b|\bsh -c\b", text)
    assert len(shlex.split(text, comments=True)) > 15
    for flag in ("--network=none", "--cap-drop=ALL", "--read-only", "--pids-limit=64", "--memory=128m",
                 "--security-opt=no-new-privileges:true"):
        assert flag in text


def test_run_args_contain_every_isolation_flag(tmp_path):
    out = tmp_path / "out"
    args = build_run_args(tmp_path, out, ["npm", "install", "--ignore-scripts"], runtime="podman")
    assert args[:3] == ["podman", "run", "--rm"] and validate_args(args) == []
    for flag in REQUIRED_FLAGS:
        assert flag in args
    assert f"type=bind,src={tmp_path.resolve()},dst=/work,readonly" in args
    assert args[-3:] == ["npm", "install", "--ignore-scripts"]
    assert args.index("aegis-detonator:1.5.1") < args.index("npm")
    assert "--privileged" not in args and "--network=host" not in args and not any(a.startswith("-v") for a in args)


@pytest.mark.parametrize("bad", ["a,dst=/etc", "-v/:/host", 'x"y', "x\ny", ""])
def test_host_argument_injection_is_rejected(tmp_path, bad):
    with pytest.raises(SpecError):
        build_run_args(bad, tmp_path / "o", ["true"])
    with pytest.raises(SpecError):
        build_run_args(tmp_path, bad, ["true"])
    assert not (tmp_path / "o").exists()


def test_runtime_image_and_command_validation(tmp_path):
    for kwargs in ({"runtime": "sh"}, {"runtime": "docker --privileged"}, {"image": "--privileged"},
                   {"image": "evil image"}, {"image": "UPPER/case"}):
        with pytest.raises(SpecError):
            build_run_args(tmp_path, tmp_path / "o", ["true"], **kwargs)
    for command in ([], ["a\nb"], ["a\x00b"]):
        with pytest.raises(SpecError):
            build_run_args(tmp_path, tmp_path / "o", command)
    with pytest.raises(SpecError):
        build_run_args(tmp_path / "missing", tmp_path / "o", ["true"])
    good = build_run_args(tmp_path, tmp_path / "o", ["--privileged", "--network=host"])
    assert validate_args(good) == []  # words after the image are the command, not docker options
    weak = [a for a in good if a != "--read-only"]
    assert validate_args(weak) == ["missing --read-only"]
    assert "forbidden --privileged" in validate_args([*good[:2], "--privileged", *good[2:]])
    assert validate_args(["sh", "-c", "x"]) == ["not a docker/podman run vector"]


def test_detonation_cmd_cli(tmp_path, capsys):
    assert main(["detonation-cmd", str(tmp_path), "--out-dir", str(tmp_path / "o"), "--json", "--",
                 "python", "-c", "print(1)"]) == 0
    args = json.loads(capsys.readouterr().out)
    assert args[0] == "docker" and args[-3:] == ["python", "-c", "print(1)"] and validate_args(args) == []
    assert main(["detonation-cmd", str(tmp_path)]) == 64
    assert main(["detonation-cmd", str(tmp_path / "nope"), "--", "true"]) == 64
    assert main(["detonation-cmd", str(tmp_path), "--runtime", "docker", "--image=-x", "--", "true"]) == 64
    assert "refused" in capsys.readouterr().err


def test_embed_pubkey_dry_run_apply_and_refusals(tmp_path, capsys):
    real_before = (ROOT / "aegis_detonator" / "licensing.py").read_bytes()
    priv = 0x1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF
    pem = tmp_path / "license_pub.pem"
    pem.write_text(_pub_pem(priv), encoding="utf-8")
    target = tmp_path / "licensing_copy.py"
    target.write_text('X = 1\nVENDOR_PUBLIC_KEY_HEX = ""  # comment\n', encoding="utf-8")
    pub_hex = lic.public_key_hex(fo.public_of(priv))
    dry = ep.embed(pem, target=target)
    assert dry["written"] == "no" and dry["public_key"] == pub_hex and 'HEX = ""' in target.read_text(encoding="utf-8")
    done = ep.embed(pem, apply=True, target=target)
    assert done["written"] == "yes" and f'VENDOR_PUBLIC_KEY_HEX = "{pub_hex}"  # comment' in target.read_text("utf-8")
    assert not target.with_name(target.name + ".tmp").exists()
    assert ep.embed(pem, apply=True, target=target)["written"] == "no"
    other = tmp_path / "other_pub.pem"
    other.write_text(_pub_pem(priv + 1), encoding="utf-8")
    with pytest.raises(fo.VendorError, match="already embedded"):
        ep.embed(other, apply=True, target=target)
    assert ep.embed(other, apply=True, target=target, replace=True)["written"] == "yes"
    assert lic.parse_public_key(ep.parse_public_pem(pem.read_text(encoding="utf-8"))) == fo.public_of(priv)
    assert ep.main(["--pub-pem", str(pem), "--replace"]) == 0
    assert "written: no" in capsys.readouterr().out
    assert (ROOT / "aegis_detonator" / "licensing.py").read_bytes() == real_before


def test_embed_pubkey_rejects_private_key_wrong_curve_and_repo_paths(tmp_path, capsys):
    real_before = (ROOT / "aegis_detonator" / "licensing.py").read_bytes()
    priv = 0xABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890
    private_pem = tmp_path / "private.pem"
    private_pem.write_text(fo.encode_pem(priv), encoding="utf-8")
    assert ep.main(["--pub-pem", str(private_pem), "--apply"]) == 2
    assert "private key" in capsys.readouterr().err
    good = _pub_pem(priv).splitlines()
    der = bytearray(base64.b64decode(good[1]))
    der[-1] ^= 1  # off the curve
    off = tmp_path / "off.pem"
    off.write_text("\n".join([good[0], base64.b64encode(bytes(der)).decode("ascii"), good[2]]) + "\n", encoding="utf-8")
    assert ep.main(["--pub-pem", str(off), "--apply"]) == 2
    rsa_like = tmp_path / "rsa.pem"
    rsa_like.write_text("\n".join([good[0], base64.b64encode(b"x" * 91).decode("ascii"), good[2]]) + "\n",
                        encoding="utf-8")
    assert ep.main(["--pub-pem", str(rsa_like)]) == 2
    assert ep.main(["--pub-pem", str(ROOT / "README.md")]) == 2
    assert ep.main(["--pub-pem", str(tmp_path / "missing.pem")]) == 2
    assert (ROOT / "aegis_detonator" / "licensing.py").read_bytes() == real_before


def test_embedded_key_cross_checks_with_cryptography(tmp_path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    theirs = ec.generate_private_key(ec.SECP256R1())
    pem = theirs.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    nums = theirs.public_key().public_numbers()
    assert ep.parse_public_pem(pem.decode("ascii")) == lic.public_key_hex((nums.x, nums.y))


class _Site(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[str] = []
        self.attrs: list[tuple[str, str, str]] = []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        self.attrs.extend((tag, k, v or "") for k, v in attrs)


def test_site_is_self_contained_and_covers_the_asi_matrix_and_pricing():
    raw = (ROOT / "site" / "index.html").read_text(encoding="utf-8")
    parsed = _Site()
    parsed.feed(raw)
    assert "script" not in parsed.tags and not any(k == "style" or k.startswith("on") for _, k, _ in parsed.attrs)
    assert parsed.tags.count("h1") == 1 and "<script" not in raw
    for tag, key, value in parsed.attrs:
        if key in ("src", "href", "action") and re.match(r"(?:https?:)?//", value):
            assert tag == "a" and key == "href" and value == "https://github.com/BFTYYR/aegis_detonator", (tag, value)
    assert [v for t, k, v in parsed.attrs if t == "link" and k == "href"] == ["styles.css"]
    css = (ROOT / "site" / "styles.css").read_text(encoding="utf-8")
    assert "@import" not in css and "url(" not in css and "http" not in css
    for code, name in ASI_NAMES.items():
        assert f"<code>{code}</code>" in raw and name.replace("&", "&amp;") in raw
    for needle in ("$0", "$99", "$499", "CycloneDX 1.6", "aegis.lock/1", "BFTYYR/aegis_detonator@v1.10.0",
                   "aegis detonation-cmd"):
        assert needle in raw
