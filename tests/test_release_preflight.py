"""Hermetic tests for tools/release_preflight.py."""
from __future__ import annotations

from pathlib import Path

from tools import release_preflight

ROOT = Path(__file__).resolve().parents[1]


def test_repo_preflight_passes_with_embedded_key():
    report = release_preflight.run_preflight(ROOT)
    assert report["ok"] is True, report
    assert report["checks"]["license"] == "PASS"
    assert report["checks"]["dependencies"] == "PASS"
    assert report["checks"]["version_parity"] == "PASS"
    assert report["checks"]["hygiene_scan"] == "PASS"
    assert report["checks"]["vendor_public_key"] == "PASS"
    assert report["checks"]["legal_pages"] == "PASS"
    assert report["warnings"] == []
    assert release_preflight.main(["--root", str(ROOT), "--strict-keys"]) == 0


def test_preflight_strict_keys_fails_when_empty(tmp_path: Path):
    repo = _make_minimal_repo(tmp_path)
    report = release_preflight.run_preflight(repo)
    assert report["ok"] is True
    assert any("[HUMAN_STEP_REQUIRED]" in w for w in report["warnings"])
    assert release_preflight.main(["--root", str(repo), "--strict-keys"]) == 2


def _make_minimal_repo(
    tmp_path: Path,
    *,
    license_text: str | None = "Copyright (c) 2026 BFTYYR\n",
    extra: str = "",
    include_legal: bool = True,
) -> Path:
    if license_text is not None:
        (tmp_path / "LICENSE").write_text(license_text, encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "x"\nversion = "1.8.4"\ndependencies = []\n',
        encoding="utf-8",
    )
    (tmp_path / "aegis_detonator").mkdir(parents=True)
    (tmp_path / "aegis_detonator" / "models.py").write_text('TOOL_VERSION = "1.8.4"\n', encoding="utf-8")
    (tmp_path / "aegis_detonator" / "licensing.py").write_text('VENDOR_PUBLIC_KEY_HEX = ""\n', encoding="utf-8")
    if include_legal:
        site_dir = tmp_path / "site"
        site_dir.mkdir(parents=True)
        (site_dir / "index.html").write_text(
            '1.8.4 <a href="privacy.html">Privacy</a><a href="terms.html">Terms</a><a href="refund.html">Refund</a>',
            encoding="utf-8",
        )
        for name in ("privacy.html", "terms.html", "refund.html"):
            (site_dir / name).write_text(f"<h1>{name}</h1>", encoding="utf-8")
    if extra:
        (tmp_path / "README.md").write_text(extra, encoding="utf-8")
    return tmp_path


def test_preflight_rejects_missing_legal_pages(tmp_path: Path):
    repo = _make_minimal_repo(tmp_path, include_legal=False)
    report = release_preflight.run_preflight(repo)
    assert report["ok"] is False
    assert report["checks"]["legal_pages"] == "FAIL"


def test_build_site_default_relative_and_base_url(tmp_path: Path, monkeypatch):
    from tools import build_site

    monkeypatch.delenv("SITE_BASE_URL", raising=False)
    off = build_site.build_site(tmp_path / "off")
    assert 'rel="canonical"' not in (off / "index.html").read_text(encoding="utf-8")
    for name in ("privacy.html", "terms.html", "refund.html"):
        assert (off / name).is_file()
    on = build_site.build_site(tmp_path / "on", base_url="https://aegis.bftyyr.com/")
    assert 'href="https://aegis.bftyyr.com/index.html"' in (on / "index.html").read_text(encoding="utf-8")
    assert 'href="https://aegis.bftyyr.com/refund.html"' in (on / "refund.html").read_text(encoding="utf-8")
    monkeypatch.setenv("SITE_BASE_URL", "https://env.bftyyr.com")
    env_out = build_site.build_site(tmp_path / "env")
    assert 'href="https://env.bftyyr.com/terms.html"' in (env_out / "terms.html").read_text(encoding="utf-8")


def test_preflight_rejects_missing_license(tmp_path: Path):
    repo = _make_minimal_repo(tmp_path, license_text=None)
    report = release_preflight.run_preflight(repo)
    assert report["ok"] is False
    assert report["checks"]["license"] == "FAIL"


def test_preflight_rejects_personal_email_and_placeholder(tmp_path: Path):
    bad_email = "behlul" + "faruktayyar@gmail.com"
    bad_phrase = "being " + "configured"
    repo = _make_minimal_repo(tmp_path, extra=f"Contact {bad_email}, link is {bad_phrase}.\n")
    report = release_preflight.run_preflight(repo)
    assert report["ok"] is False
    assert report["checks"]["hygiene_scan"] == "FAIL"
    assert any("personal_email" in e for e in report["errors"])
    assert any("placeholder_config" in e for e in report["errors"])
