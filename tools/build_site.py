"""Copy static site assets to dist/site/ with optional canonical/OG metadata.

Usage:
    python -B -m tools.build_site [--out-dir dist/site] [--base-url https://aegis.example.com]

When neither --base-url nor SITE_BASE_URL is set, files are copied with relative links only
and zero external https:// URLs so offline verification remains 100% self-contained.
"""
from __future__ import annotations

import argparse
import html
import os
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SITE_SRC = ROOT / "site"
DEFAULT_OUT_DIR = ROOT / "dist" / "site"
SITE_BASE_URL_ENV = "SITE_BASE_URL"
STATIC_FILES = ("index.html", "privacy.html", "terms.html", "refund.html", "styles.css")


def _validate_base_url(raw: str) -> str:
    url = raw.strip().rstrip("/")
    if not url:
        return ""
    if not url.startswith("https://"):
        raise SystemExit("base url must start with https://")
    if any(ch in url for ch in " \"'<>\n\r"):
        raise SystemExit("base url contains forbidden characters")
    return url


def _extract_tag(doc: str, pattern: str, fallback: str) -> str:
    match = re.search(pattern, doc, flags=re.IGNORECASE | re.DOTALL)
    return html.unescape(match.group(1).strip()) if match else fallback


def _inject_meta(doc: str, base_url: str, filename: str) -> str:
    if not base_url:
        return doc
    title = _extract_tag(doc, r"<title>(.*?)</title>", "AEGIS-DETONATOR")
    desc = _extract_tag(doc, r'<meta\s+name="description"\s+content="([^"]*)"', title)
    canonical = html.escape(f"{base_url}/{filename}", quote=True)
    meta = (
        f'<link rel="canonical" href="{canonical}">\n'
        f'<meta property="og:type" content="website">\n'
        f'<meta property="og:url" content="{canonical}">\n'
        f'<meta property="og:title" content="{html.escape(title, quote=True)}">\n'
        f'<meta property="og:description" content="{html.escape(desc, quote=True)}">\n'
        "</head>"
    )
    return doc.replace("</head>", meta, 1)


def build_site(out_dir: Path = DEFAULT_OUT_DIR, *, base_url: str = "") -> Path:
    resolved_base = _validate_base_url(base_url or os.environ.get(SITE_BASE_URL_ENV, ""))
    out_dir.mkdir(parents=True, exist_ok=True)
    for name in STATIC_FILES:
        src = SITE_SRC / name
        if not src.is_file():
            raise SystemExit(f"missing site source file: {src}")
        dst = out_dir / name
        if name.endswith(".html"):
            content = src.read_text(encoding="utf-8")
            dst.write_text(_inject_meta(content, resolved_base, name), encoding="utf-8")
        else:
            shutil.copy2(src, dst)
    return out_dir


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build AEGIS-DETONATOR static site into dist/site/.")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--base-url", default="", help="Optional https:// custom domain for canonical/OG metadata")
    args = parser.parse_args(argv)
    out = build_site(args.out_dir, base_url=args.base_url)
    sys.stdout.write(f"OK site={out} files={len(STATIC_FILES)}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
