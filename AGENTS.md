# Aegis Detonator: engineering contract

## Hard rules
- Python 3.12 standard library only. No pip dependencies; `dependencies = []` stays empty.
- Zero-RCE: scanner code never executes, imports or evaluates scanned content. No `shell=True`,
  no `eval`/`exec`, no `subprocess`, no sockets in the package (`tests/test_cli_and_hygiene.py` enforces it).
- No silent `except` blocks; catch the specific exception and report it.
- Never store secret values. MCP `env` entries are reported by key name only.
- Do not analyse image files (`*.png` and friends are skipped by the scanner).
- Generated reports must stay free of CDN links, `<script>`, inline `style=` and `innerHTML`.

## Workflow
- Change the smallest thing that fixes the problem and add a test that fails without it.
- Gate before delivery: `python -m pytest` and `python -m ruff check .` must both pass.
- Tests must assert behaviour; never weaken an assertion or skip a test to get green.
- Text files are UTF-8 with LF line endings.

## Layout
- `aegis_detonator/models.py` schemas and Capability Graph
- `aegis_detonator/scanners.py` static extractors
- `aegis_detonator/diff_engine.py` Capability Diff and policy
- `aegis_detonator/trace_replay.py` strace replay and runner generator
- `aegis_detonator/reporters.py` SARIF, HTML, text
- `aegis_detonator/cli.py` and `demo.py` command line and self-demo
