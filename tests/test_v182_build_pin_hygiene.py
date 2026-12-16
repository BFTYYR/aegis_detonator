"""v1.8.2: the build requirement stays an exact, patched setuptools pin and the runtime stays dependency-free."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def test_setuptools_is_exactly_pinned_at_a_patched_release():
    data = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))
    requires = data["build-system"]["requires"]
    assert len(requires) == 1, requires
    pin = re.fullmatch(r"setuptools==(\d+)\.(\d+)\.(\d+)", requires[0])
    assert pin, requires[0]
    assert tuple(int(part) for part in pin.groups()) >= (84, 1, 0), requires[0]
    assert data["project"]["dependencies"] == []
