"""Helper for ``action.yml``: turn a scan/bom result into GitHub step outputs (verdict, critical-count, sarif-path)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .models import EXIT_CODES


def read_result(path: str | Path) -> tuple[str, int]:
    """(verdict, number of critical findings) from an ``aegis ... --json`` file; unreadable input fails closed."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        verdict = str(data["verdict"])
        critical = sum(1 for f in data.get("findings", []) if f.get("severity") == "critical")
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return "BLOCK_PR", 0
    return (verdict if verdict in EXIT_CODES else "BLOCK_PR"), critical


def outputs_text(verdict: str, critical: int, sarif_path: str) -> str:
    for value in (verdict, sarif_path):
        if "\n" in value or "\r" in value:
            raise ValueError("output values must be single line")
    return f"verdict={verdict}\ncritical-count={critical}\nsarif-path={sarif_path}\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="aegis_detonator.actionio")
    parser.add_argument("--result", required=True)
    parser.add_argument("--sarif-path", default="")
    parser.add_argument("--github-output", default="")
    args = parser.parse_args(argv)
    verdict, critical = read_result(args.result)
    text = outputs_text(verdict, critical, args.sarif_path)
    if args.github_output:
        with open(args.github_output, "a", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
