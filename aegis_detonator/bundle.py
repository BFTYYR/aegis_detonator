"""Portable release zip plus SHA256SUMS.txt (deterministic, no VCS or cache folders)."""

from __future__ import annotations

import hashlib
import zipfile
from pathlib import Path, PurePosixPath

from .lockfile import write_atomic

BUNDLE_NAME = "aegis_detonator_v{version}_portable.zip"
SUMS_NAME = "SHA256SUMS.txt"
_INCLUDE_TOP = ("aegis_detonator", "tests", "docs", ".github")
_INCLUDE_FILES = ("pyproject.toml", "README.md", "AGENTS.md", ".ai_company_cartridge.json")
_FORBIDDEN_PARTS = frozenset({".git", "__pycache__", ".pytest_cache", ".ruff_cache", ".mypy_cache", "dist", "build"})
_FORBIDDEN_SUFFIXES = (".pyc", ".pyo", ".tmp")
_FIXED_TIME = (1980, 1, 1, 0, 0, 0)


def is_clean(names: list[str]) -> bool:
    """True when no archive member sits in a VCS/cache folder or is compiled/temporary."""
    for name in names:
        pure = PurePosixPath(name)
        if _FORBIDDEN_PARTS & set(pure.parts) or pure.suffix in _FORBIDDEN_SUFFIXES:
            return False
    return True


def _members(root: Path) -> list[Path]:
    found: list[Path] = []
    for top in _INCLUDE_TOP:
        base = root / top
        if base.is_dir():
            found.extend(p for p in base.rglob("*") if p.is_file() and not p.is_symlink())
    found.extend(root / name for name in _INCLUDE_FILES if (root / name).is_file())
    keep = [p for p in found if not _FORBIDDEN_PARTS & set(p.relative_to(root).parts)
            and p.suffix not in _FORBIDDEN_SUFFIXES]
    return sorted(set(keep), key=lambda p: p.relative_to(root).as_posix())


def build_bundle(root: str | Path, out_dir: str | Path, version: str) -> dict[str, object]:
    base = Path(root)
    target_dir = Path(out_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    parts = version.split(".")
    short = ".".join(parts[:2] if parts[2:] in ([], ["0"]) else parts)
    archive = target_dir / BUNDLE_NAME.format(version=short)
    temp = archive.with_name(archive.name + ".tmp")
    names: list[str] = []
    try:
        with zipfile.ZipFile(temp, "w", zipfile.ZIP_DEFLATED) as bundle:
            for path in _members(base):
                name = path.relative_to(base).as_posix()
                info = zipfile.ZipInfo(name, _FIXED_TIME)
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o644 << 16
                bundle.writestr(info, path.read_bytes())
                names.append(name)
        temp.replace(archive)
    except OSError:
        temp.unlink(missing_ok=True)
        raise
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    lines = [f"{hashlib.sha256(z.read_bytes()).hexdigest()}  {z.name}\n"
             for z in sorted(target_dir.glob(BUNDLE_NAME.format(version="*")))]
    write_atomic(target_dir / SUMS_NAME, "".join(lines))
    return {"path": str(archive), "bytes": archive.stat().st_size, "sha256": digest,
            "files": len(names), "clean": is_clean(names)}
