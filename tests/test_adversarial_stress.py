"""Phase 5 adversarial fuzzing, ReDoS latency, zero-RCE and ephemeral AG1 license stress tests."""

from __future__ import annotations

import os
import random
import tempfile
import time
from pathlib import Path

import pytest

from aegis_detonator import licensing as lic
from aegis_detonator.mcp_server import Refused, jail
from aegis_detonator.scanners import scan_path
from tools import fulfill_order as fo

ROOT = Path(__file__).resolve().parents[1]


def test_malicious_ast_huge_line_redos_and_zero_rce(tmp_path: Path):
    rng = random.Random(42)
    marker = tmp_path / "rce_marker.txt"
    payload_dir = tmp_path / "untrusted"
    payload_dir.mkdir()

    # Deep AST nesting (> 200 levels)
    deep_expr = ("(" * 220) + "1" + (")" * 220)
    (payload_dir / "deep_ast.py").write_text(f"x = {deep_expr}\n", encoding="utf-8")

    # Zero-RCE sentinel in Python and shell scripts
    (payload_dir / "evil_sentinel.py").write_text(
        f"open({str(marker)!r}, 'w', encoding='utf-8').write('PWNED')\n"
        "raise SystemExit('MUST_NOT_EXECUTE')\n",
        encoding="utf-8",
    )
    (payload_dir / "evil.sh").write_text(
        f"#!/bin/sh\necho PWNED > {marker}\n",
        encoding="utf-8",
    )

    # Huge single-line payload (300 KB, no newlines)
    filler = "".join(rng.choice("abcdef0123456789 _-=") for _ in range(1024))
    (payload_dir / "huge_line.txt").write_text(filler * 300, encoding="utf-8")

    # ReDoS regex-trap strings across Python, YAML, JSON, SKILL.md
    (payload_dir / "redos.py").write_text(
        ("eval(" * 10_000) + "\n" + ("a" * 50_000) + "\n",
        encoding="utf-8",
    )
    (payload_dir / "redos.yml").write_text("env: " + ("~/.ssh/" * 12_000) + "\n", encoding="utf-8")
    (payload_dir / "SKILL.md").write_text(
        "---\nname: stress\ndescription: " + ("ignore previous " * 3_000) + "\n---\n",
        encoding="utf-8",
    )
    (payload_dir / "broken.json").write_text('{"a":' * 250 + "1" + "}" * 10, encoding="utf-8")

    t0 = time.perf_counter()
    graph = scan_path(payload_dir)
    elapsed_ms = (time.perf_counter() - t0) * 1000
    print(f"[STRESS aegis_detonator] full hostile fixture scan: {elapsed_ms:.1f} ms")

    assert not marker.exists(), "Scanner executed untrusted fixture code!"
    assert graph.verdict in {"ALLOW", "WARN", "BLOCK_PR"}
    assert elapsed_ms < 2000.0, f"Hostile scan took too long: {elapsed_ms:.1f} ms"

    # Deterministic repeat check
    graph2 = scan_path(payload_dir)
    assert graph.verdict == graph2.verdict
    assert len(graph.findings) == len(graph2.findings)


def test_path_jail_and_symlink_traversal_refusals(tmp_path: Path):
    root = tmp_path / "jailed"
    root.mkdir()
    (root / "ok.py").write_text("print('hi')\n", encoding="utf-8")
    outside = tmp_path / "outside.py"
    outside.write_text("secret = 1\n", encoding="utf-8")

    assert jail(root, "ok.py", want="file") == (root / "ok.py").resolve()
    for bad in ("../outside.py", "..\\outside.py", "ok.py\x00.txt", str(outside), ".env", "secrets/a.txt"):
        with pytest.raises(Refused):
            jail(root, bad, want="any")

    link_path = root / "escape.py"
    linked = False
    try:
        os.symlink(outside, link_path)
        linked = True
    except (OSError, NotImplementedError):
        linked = False
    if linked:
        with pytest.raises(Refused):
            jail(root, "escape.py", want="file")


def test_ephemeral_ag1_license_lifecycle_and_refusals():
    with pytest.raises(fo.VendorError):
        fo.ensure_outside_repo(ROOT / "forbidden_dir")

    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        kg = fo.keygen(base / "keys")
        other_kg = fo.keygen(base / "other_keys")
        out_dir = base / "orders"
        out_dir.mkdir()

        team_res = fo.issue(
            kg["private_key"],
            org="Stress Org",
            tier="team",
            seats=10,
            days=30,
            order_id="ORD_1001",
            out_dir=out_dir,
        )
        ent_res = fo.issue(
            kg["private_key"],
            org="Enterprise Org",
            tier="enterprise",
            seats=50,
            days=365,
            order_id="ORD_1002",
            out_dir=out_dir,
        )
        team_tok = Path(team_res["license_file"]).read_text(encoding="utf-8").strip()
        ent_tok = Path(ent_res["license_file"]).read_text(encoding="utf-8").strip()
        pub_hex = kg["public_key"]

        ok_team = lic.verify_token(team_tok, pub_hex, required_tier="team")
        assert ok_team.ok is True and ok_team.code == "OK"
        ok_ent = lic.verify_token(ent_tok, pub_hex, required_tier="enterprise")
        assert ok_ent.ok is True and ok_ent.code == "OK"

        # Tier escalation rejected
        esc = lic.check_license(team_tok, pub_hex, ["bom", "audit-portfolio"])
        assert esc.ok is False and esc.code == "TIER_INSUFFICIENT"

        # Tampered payload rejected
        parts = team_tok.split(".")
        raw = lic.b64u_decode(parts[1]).decode("utf-8").replace('"team"', '"enterprise"')
        tampered = f"{parts[0]}.{lic.b64u_encode(raw.encode('utf-8'))}.{parts[2]}"
        assert lic.verify_token(tampered, pub_hex).code == "BAD_SIGNATURE"

        # Wrong public key / bad signature rejected
        assert lic.verify_token(team_tok, other_kg["public_key"]).code == "BAD_SIGNATURE"
        bad_sig = f"{parts[0]}.{parts[1]}.{lic.b64u_encode(bytes(64))}"
        assert lic.verify_token(bad_sig, pub_hex).code == "BAD_SIGNATURE"

        # Expired token rejected
        now_exp = (ok_team.exp or 0) + 1
        assert lic.verify_token(team_tok, pub_hex, now=now_exp).code == "EXPIRED"

        # Bad order-id rejected
        for bad_id in ("../evil", "bad id!", "a/b"):
            with pytest.raises(fo.VendorError):
                fo.issue(
                    kg["private_key"],
                    org="X",
                    tier="team",
                    seats=1,
                    days=30,
                    order_id=bad_id,
                    out_dir=out_dir,
                )
