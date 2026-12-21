"""v1.10.0: product page covers MCP server, signed lock, and legal pages (static, offline, accessible)."""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
HTML = (REPO / "site" / "index.html").read_text(encoding="utf-8")
CSS = (REPO / "site" / "styles.css").read_text(encoding="utf-8")


def test_page_showcases_the_mcp_server_and_the_signed_lock():
    for needle in ('id="mcp"', "aegis mcp-serve --root .", "2026-07-28", "2025-11-25", "aegis_scan",
                   "aegis_verify_lock", "aegis_policy_check", "ECDSA P-256", "AEGIS-DETONATOR 1.10.0",
                   "aegis_detonator@v1.10.0", 'href="#mcp"',
                   'href="privacy.html"', 'href="terms.html"', 'href="refund.html"'):
        assert needle in HTML, needle
    assert "1.6.1" not in HTML


def test_page_stays_static_offline_and_accessible():
    for banned in ("<script", "style=", "innerHTML", "http://", "@import", "url("):
        assert banned not in HTML and banned not in CSS, banned
    assert "https://" not in CSS
    urls = re.findall(r"https?://[^\s\"'<>]+", HTML)
    assert urls and set(urls) == {"https://github.com/BFTYYR/aegis_detonator"}, urls
    assert "Source-Available v1.0" in HTML
    assert "open source" not in HTML.lower()
    assert "once the repository is public" not in HTML.lower()
    assert ">Request Team / Enterprise Key</a>" in HTML
    assert len(re.findall(r"<h1[ >]", HTML)) == 1
    assert 'lang="en"' in HTML and 'name="viewport"' in HTML
    for block in re.findall(r"<pre class=\"code\"([^>]*)>", HTML):
        assert 'tabindex="0"' in block and "aria-label=" in block  # a scrollable region must be keyboard reachable
    assert ".code:focus-visible" in CSS and "min-height: 44px" in CSS
    ids = set(re.findall(r'id="([^"]+)"', HTML))
    assert all(target in ids for target in re.findall(r'href="#([^"]+)"', HTML))
