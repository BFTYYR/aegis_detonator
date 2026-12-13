"""v1.7.0: the drop-in CI and IDE templates in examples/ parse cleanly and only use flags the real CLI accepts."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

from aegis_detonator.cli import build_parser

REPO = Path(__file__).resolve().parents[1]
EXAMPLES = REPO / "examples"
WORKFLOW = EXAMPLES / "github-action-aegis.yml"
MCP_CONFIG = EXAMPLES / "mcp-client-config.json"


def _subcommands() -> dict:
    parser = build_parser()
    group = next(a for a in parser._actions if a.dest == "command")
    return group.choices


def _check_invocation(tokens: list[str]) -> None:
    """tokens start right after ``-m aegis_detonator``: the subcommand, then its arguments."""
    commands = _subcommands()
    assert tokens[0] in commands, f"unknown aegis command: {tokens[0]}"
    known = set(commands[tokens[0]]._option_string_actions)
    for token in tokens[1:]:
        if token.startswith("--"):
            assert token in known, f"{tokens[0]} has no flag {token}"
    commands[tokens[0]].parse_args(tokens[1:])  # the real parser must accept the whole line


def test_workflow_is_clean_yaml_and_only_uses_real_cli_flags():
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "\t" not in text and "\r" not in text and text.endswith("\n")
    for key in ("name:", "on:", "permissions:", "jobs:", "runs-on: ubuntu-24.04", "steps:"):
        assert re.search(rf"^\s*{re.escape(key)}", text, re.MULTILINE), key
    assert text.count("${{") == text.count("}}")
    for line in text.splitlines():
        if line.strip() and not line.lstrip().startswith("#"):
            assert (len(line) - len(line.lstrip(" "))) % 2 == 0, f"odd indentation: {line!r}"
            assert re.fullmatch(r"\s*(-\s+)?[A-Za-z0-9_.@/${}\[\]'\"-][^\n]*", line), line
    code = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
    for forbidden in ("http://", "curl ", "wget ", "pip install", "npm install"):
        assert forbidden not in code, forbidden
    seen = set()
    for match in re.finditer(r"python -B -m aegis_detonator ([a-z-]+)([^\n]*)", text):
        tokens = [match.group(1), *match.group(2).replace("> aegis.json", "").split()]
        _check_invocation(tokens)
        seen.add(match.group(1))
    assert {"scan", "verify-lock"} <= seen


def test_mcp_client_config_is_valid_and_really_starts_the_server():
    config = json.loads(MCP_CONFIG.read_text(encoding="utf-8"))
    server = config["mcpServers"]["aegis"]
    assert server["type"] == "stdio" and server["command"] == "python"
    args = server["args"]
    assert args[args.index("-m") + 1] == "aegis_detonator"
    _check_invocation(args[args.index("-m") + 2:])
    # run exactly that command line (python swapped for this interpreter) and talk to it
    request = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "server/discover"}) + "\n"
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    done = subprocess.run([sys.executable, *args], input=request.encode("utf-8"), capture_output=True, cwd=REPO,
                          env=env, timeout=60, check=False)
    assert done.returncode == 0
    reply = json.loads(done.stdout.decode("utf-8"))
    assert reply["result"]["supportedVersions"] == ["2026-07-28", "2025-11-25"]


def test_templates_are_listed_in_the_release_bundle_and_readme():
    from aegis_detonator.bundle import _INCLUDE_TOP

    assert "examples" in _INCLUDE_TOP
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    for needle in ("mcp-serve", "examples/mcp-client-config.json", "examples/github-action-aegis.yml"):
        assert needle in readme, needle
