# Aegis Detonator

Deterministic, zero-LLM, zero-RCE **Capability Graph and Diff gate** for the supply chain that AI
agents and developers actually install: agent `SKILL.md` bundles, `mcp.json` server definitions,
PyPI and npm packages.

It answers one question on every pull request: *did this new version gain a capability the old
version never had?* A package that suddenly opens a network connection, reads `~/.ssh`, or adds a
`postinstall` hook is `BLOCK_PR` (exit code 2), before anything runs.

* Python 3.12 standard library only. No pip packages, no network, no model calls.
* The scanner never executes, imports or evaluates scanned content. It reads bytes and applies
  regular expressions, `json`, `tomllib` and `ast.parse` (parse only).
* Runtime behaviour is observed on a Linux sandbox only (see `docs/LINUX_EBPF_SANDBOX.md`); the
  Windows or macOS host never runs the sample.

## Capability Graph

Every scan yields a `capabilities.json` with seven capabilities, each backed by line-independent
evidence keys: `fs_read_sensitive`, `fs_write`, `process_exec`, `network_egress`,
`env_secret_access`, `install_hooks`, `prompt_injection_signals`.

| Source | What is extracted |
| --- | --- |
| `SKILL.md` and linked `scripts/` | `curl \| sh`, `powershell -enc`, base64 payloads, `.env` / `~/.ssh` reads, instruction-override and concealment phrases, hidden comments, invisible Unicode, missing `disable-model-invocation: true` |
| `mcp.json`, `claude_desktop_config.json` | unpinned `npx -y` / `uvx`, shell launchers, broad filesystem roots, unknown remote endpoints, secret-named env keys (names only, never values), tool-poisoning text, per-tool SHA-256 fingerprints for rug-pull detection |
| `requirements*.txt`, `pyproject.toml`, `setup.py` | unpinned or URL dependencies, alternate indexes, install-time network or process code, in-tree build backends, slopsquatting (Damerau-Levenshtein distance 1 to a popular name) |
| `package.json`, `binding.gyp` | `preinstall` / `install` / `postinstall` / `prepare`, Phantom Gyp (a `binding.gyp` with no install script triggers an implicit `node-gyp rebuild`), gyp actions, unpinned or git dependencies, slopsquatting |

| `.js` `.mjs` `.cjs` `.ts` (packages and `scripts/`) | v1.2 `jsguard`: `eval(`, `new Function(`, `globalThis['ev'+'al']`, base64 or `String.fromCharCode` / `\x..` payloads that reach code execution, `child_process` loaded through split or dynamic names, `process.env` read next to `fetch` / `http.request` / `net.connect` / `WebSocket`. Clean DOM, date, JSON and Math code yields zero findings |

Severity maps to the verdict: any `critical` finding is `BLOCK_PR`, `high` or `medium` is `WARN`,
otherwise `ALLOW`. A secret read and a network call in the same artifact raise a synthetic
critical `AEGIS-EXFIL-CHAIN`.

## Commands

```text
python -m aegis_detonator scan PATH [--out-graph capabilities.json] [--sarif F] [--html F] [--json]
python -m aegis_detonator diff OLD NEW [--sarif F] [--html F] [--json]
python -m aegis_detonator replay-trace TRACE.log [--baseline PATH] [--sarif F] [--html F]
python -m aegis_detonator gen-runner --out detonate.sh -- npm install
python -m aegis_detonator self-demo [--json]
```

`OLD` and `NEW` are directories or saved `capabilities.json` files. Exit codes: `0` ALLOW,
`1` WARN, `2` BLOCK_PR, `64` usage or I/O error.

`diff` blocks when a capability (other than plain `fs_write`) goes from absent or low to medium or
above, or when a new critical finding appears. Added medium or high findings warn. Removing
capabilities and low-severity growth are allowed.

### v1.2 policy flags

* `--strict-launchers` (`scan`, `diff`, `lock`, `verify-lock`): an unpinned `npx` / `bunx` / `pnpx` /
  `uvx` / `pipx` launcher in an MCP config is `BLOCK_PR` instead of `WARN`. Default behaviour is unchanged.
* `scan PATH --allowlist .aegis-allow.json`: suppressions bound to a file's SHA-256. Each entry needs
  `path`, `rule_id`, `file_sha256` (64 hex) and `reason`. If the file differs by one byte the suppression is
  refused and `AEGIS-ALLOWLIST-STALE` (high) is raised; critical findings need a reason of at least 20
  characters. Applied suppressions stay visible as `AEGIS-ALLOWLIST-APPLIED` (low).
* Python files that mention `.env` or `rm -rf` only inside a constant deny-list or `re.compile(...)` and have no
  live use of it report `AEGIS-DENY-LIST-LITERAL` (low) instead of a high finding.
* The `aegis.lock.json` contract is frozen in `docs/AEGIS_LOCK_SCHEMA_V1.md`.

### v1.3 additions

* **Live threats block the PR.** A real secret read (`open('.env')`, `~/.ssh`, `id_rsa`, a secret-named or bulk
  `os.environ`) plus an outbound call (`urllib.request`, `requests`, `http.client`, `fetch`, `curl`) in one script
  is critical (`AEGIS-EXFIL-SECRET-NET`), as is a real `os.system` / `subprocess` / `shutil.rmtree` call that deletes
  `/` or `~` or runs `Remove-Item -Recurse -Force`. Regexes and deny-list constants stay `ALLOW`.
* **`--strict-launchers`** now also covers fenced code blocks in `SKILL.md` and shell scripts:
  `uvx foo-mcp` is `BLOCK_PR`, `uvx foo-mcp==1.2.3` or `npx prettier@3.3.3` stay `ALLOW`.
* **`aegis init DIR`** shows what it would create (dry run). `--apply` writes `aegis.lock.json`,
  `.github/workflows/aegis-gate.yml` and `.aegis-allow.json`, skips existing files (override with
  `--force-overwrite`) and refuses with exit 2 when the tree is `BLOCK_PR`.
* **`aegis doctor --json`**: Python version, zero external imports, the `AEGIS_LOCK_SCHEMA_V1` golden vector and the
  built-in demo, as deterministic JSON.

### v1.4 additions

* **OWASP Top 10 for Agentic Applications 2026.** Every rule maps to `ASI01`-`ASI10` (`aegis_detonator/owasp_asi.py`).
  SARIF rules carry `OWASP-ASI0x` tags and `security-severity`; the PR markdown and the A4 HTML report show a
  ten-row breakdown; the JSON payload has an `owasp_asi` object.
* **`aegis bom DIR --out app.cdx.json`**: deterministic CycloneDX 1.6 AI-BOM (skills, MCP servers, Python and Node
  dependencies, SHA-256, purl, `aegis:*` properties). `aegis bom --verify app.cdx.json DIR` exits 2 on any added,
  removed or changed component. MCP `env` values never enter the BOM.
* **Cross-file chains.** `AEGIS-SKILL-LINKED-SCRIPT-RISK`: a `SKILL.md` that references a script with serious
  findings is `BLOCK_PR` even when the skill text is clean. `AEGIS-CROSSFILE-EXFIL-CHAIN`: a secret read in one Python
  module and a network call in another, connected through the local import graph, is `BLOCK_PR`.

### v1.4.1

* JS/TS/MJS split exfiltration: a secret read (`readFileSync('.env')`, secret-named or bulk `process.env`) in one
  module and `fetch` / `http(s).request` / `net.connect` in a module linked by `require` / `import` is
  `AEGIS-CROSSFILE-EXFIL-CHAIN` (`BLOCK_PR`). Plain config reads and unlinked files are not a chain.
* The ten OWASP Agentic 2026 category names now match the published list verbatim.
* `docs/AEGIS_LOCK_SCHEMA_V1.md` states the exact value domains (format and seal unchanged).

## Outputs

* **SARIF 2.1.0** for GitHub Code Scanning (`validate_sarif` checks the emitted subset).
* **JSON** payload with the same fields.
* **A4 HTML report**: no CDN, no script, no inline `style=`, no `innerHTML`, `tabular-nums`, and a
  SHA-256 seal over the canonical JSON payload embedded in the page.

## CI

`.github/workflows/aegis-gate.yml` is a template: capability diff between base and head with SARIF
upload, plus an optional detonation job on an Ubuntu runner.

## Development

```text
python -m pytest
python -m ruff check .
python -B -m aegis_detonator self-demo --json
```

### v1.5

- Open core: the scanner stays free. `aegis license verify|status` check an offline `AG1.` token (ECDSA P-256, pure
  standard library, no network). `--require-license` on `bom`, `verify-lock` and `audit-portfolio` gates
  team/enterprise features; without it nothing changes. No private key is in this repository
  (`python -m tools.fulfill_order keygen|issue` refuse paths inside a git work tree).
- `action.yml` (GitHub Marketplace composite action) and `.pre-commit-hooks.yaml`; see
  `docs/DEPLOYMENT_AND_PRICING.md`.
- `aegis audit-portfolio DIR... [--html-out FILE] [--json]`: one verdict, one OWASP Agentic matrix, one A4 page.
- `aegis.lock/1` is unchanged (golden vector still `216991f8...224c`).

### v1.5.1

- `aegis detonation-cmd <dir> [--out-dir D] [--runtime docker|podman] -- <command>` prints the rootless container
  command (`sandbox/Dockerfile.detonator`, `sandbox/detonate_entrypoint.sh`): no network, no capabilities, read-only
  root, 64 pids, 128 MB, no-new-privileges, user 65532. The trace lands in `/out/trace.log`; feed it to
  `aegis replay-trace`. The module only builds the argument list; it starts nothing.
- `python -B -m tools.embed_pubkey --pub-pem <public key PEM outside the repo> [--apply]` checks a NIST P-256 public
  key and embeds it as `VENDOR_PUBLIC_KEY_HEX` (dry run by default; private keys and repo paths are refused).
- `site/index.html` + `site/styles.css`: static product page (no script, no external request).

### v1.6.0

- Lockfile audit (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `poetry.lock`, `uv.lock`), streamed with ceilings
  (4 MB, 50 000 lines): `AEGIS-LOCK-RESOLVED-HOST`, `-GIT-UNPINNED`, `-INTEGRITY-MISSING`, `-INSTALL-SCRIPT`, plus slopsquatting
  of transitive names. All map to OWASP ASI04.
- `--policy aegis.policy.json` (`aegis.policy/1`: `fail_on`, `allowed_registries`, `blocked_capabilities`,
  `require_owasp_zero`, `max_warn_count`) on `scan`, `diff`, `verify-lock`, `audit-portfolio`; an invalid policy exits 64.
- `aegis sign-lock aegis.lock.json --key-path <pem outside repo> --kid <id> --out aegis.lock.sig` and
  `aegis verify-lock DIR --lock aegis.lock.json --sig aegis.lock.sig --pub-key <public key>`: detached ECDSA P-256;
  a re-sealed forged lock exits 2 (`LOCK_SIGNATURE_INVALID`). The lock file and `aegis.lock/1` are unchanged.

### v1.6.1

- A minified one-line `package-lock.json` above 64 KB (and up to 4 MB) is parsed with a bounded `json.loads`
  (at most 10 000 packages) instead of ending in a false `AEGIS-RESOURCE-CAP`. Larger files and non-JSON lockfiles keep
  the 4 MB / 50 000-line ceilings.

### v1.7.0

- `aegis mcp-serve --root DIR`: a read-only MCP stdio server (newline-delimited JSON-RPC 2.0, no port, logs on stderr).
  It speaks the stateless MCP `2026-07-28` flow (`server/discover`, `tools/list`, `tools/call` with no `initialize`) and the
  legacy `2025-11-25` flow (`initialize` + `notifications/initialized`). Tools: `aegis_scan`, `aegis_verify_lock`,
  `aegis_policy_check`. Every path is jailed inside `--root`; `..`, absolute paths outside the root, symlinks leaving it and
  `.env*`, `secrets/`, `*.pem`, `*.key` are refused. Evidence snippets are never returned.
- `examples/mcp-client-config.json` (Claude Code / Cursor stdio entry) and `examples/github-action-aegis.yml` (offline pull
  request gate with `scan` and `verify-lock`), both checked by tests against the real CLI flags.

### v1.8.0

- OWASP MCP03 Tool Poisoning (`aegis_detonator/mcp_poison.py`): seven static rules over tool definitions found in MCP
  configs, `tools/list` snapshots, server manifests and fenced JSON in `SKILL.md`, wired into `aegis scan` and the
  `aegis_scan` MCP tool. `MCP03-IMPERATIVE`, `MCP03-HIDDEN-UNICODE`, `MCP03-COMMENT-SMUGGLE` and `MCP03-CROSS-SHADOW` are
  critical (BLOCK_PR); `MCP03-SENSITIVE-PATH`, `MCP03-EXFIL-PATTERN` and `MCP03-ANNOTATION-MISMATCH` are high (WARN).
  AEGIS's own `tools/list` raises none of them.
- `aegis mcp-pin TOOLS_LIST_JSON --out mcp.pin.json` and `aegis mcp-verify TOOLS_LIST_JSON --pin mcp.pin.json [--json]`:
  per-tool and aggregate SHA-256 over a canonical form (tools sorted by name, JSON keys sorted recursively, array order
  kept). Reordering tools or keys is `PIN_VALID` (exit 0); a one-character change, an added or a removed tool is
  `RUG_PULL_DETECTED` (exit 2) and names the tool. A hand-edited pin or a malformed input exits 64. The same check is the
  read-only MCP tool `aegis_verify_mcp_pin`, jailed inside `--root`.

### v1.8.1

- `MCP03-ANNOTATION-MISMATCH` no longer fires on read-only analytics names (`execute_query`, `run_query`,
  `execute_read`, `execute_select`, `search_records`): `exec`/`execute`/`run` only count with a process object
  (`command`, `shell`, `script`, `code`, ...). `exec_shell`, `execute_command`, `run_bash`, `delete_user`, `write_file`
  and `http_post` claiming `readOnlyHint: true` still fire.
- `aegis scan-output FILE [--json]` and the read-only MCP tool `aegis_scan_output` (inline `text` or a file inside
  `--root`): indirect prompt injection in a tool response (hidden zero-width/bidi characters, instructions smuggled in
  comments, directives aimed at the model, tool-call hijacking). Clean JSON, logs, SQL and markdown score ALLOW.
- Signed pins: `aegis mcp-pin TOOLS --out mcp.pin.json --sign-key KEY.pem [--sig-out mcp.pin.sig] [--kid LABEL]` writes
  a detached ES256 signature (domain `aegis.mcp-pin.sig/1`) over the canonical pin. `aegis mcp-verify TOOLS --pin PIN
  --sig SIG --pubkey KEY` returns `PIN_VERIFIED_SIGNED` (also for reordered tools or keys); with `--pubkey`, a missing,
  forged or tampered signature or pin is `PIN_SIGNATURE_INVALID` (exit 2), never a downgrade to an unsigned pass.
  Without `--pubkey` the 1.8.0 behaviour is unchanged. `aegis_verify_mcp_pin` accepts `sig_path` and `pubkey_path`.

### v1.8.2

- Build requirement moved from `setuptools==75.8.0` to the exact pin `setuptools==84.2.1` (CVE-2025-47273,
  CVE-2026-59890, GHSA-xmj3-9gf7-h52w). Runtime `dependencies` stay empty.

### v1.8.3

- Release packaging alignment (`v1.8.3`), embedded offline P-256 vendor public key verified via `release_preflight --strict-keys`, adversarial stress tests, and CI/launch kit.

### v1.8.4

- Deep hardening seal (`multi-kid` rotation, `iat` clock-skew, UTF-16 BOM and Windows reserved device-name guards), Creem.io/CWS-compliant `site/privacy.html`, `site/terms.html`, and `site/refund.html` pages, optional `--base-url` / `SITE_BASE_URL` `tools/build_site.py`, and `release_preflight` legal-page verification.

### v1.9.0

- Adversarial hardening: seven evasions found by an independent 25-case red-team corpus are closed (red-team recall
  `0.65` to `1.00`, precision stays `1.00`, zero-RCE canary intact). New rules, all mapped to OWASP ASI:
  `AEGIS-PY-CTYPES-EXEC` (ctypes/cffi native exec, incl. folded `getattr` names), `AEGIS-PY-DESERIALIZE-RCE`
  (pickle/marshal/dill/cloudpickle/jsonpickle/shelve, CWE-502), `AEGIS-YAML-UNSAFE-LOAD` (PyYAML without a safe
  loader), `AEGIS-REMOTE-PIPE-EXEC` (`curl|sh` style pipes in YAML, JSON, shell, PowerShell, skills and Python strings),
  `AEGIS-PATH-TRAVERSAL-SECRET` (credential paths and `../` traversal towards them).
- Fail-loud instead of silently clean: `AEGIS-HOSTILE-LINE-REDOS-TRAP` (a single line over 32 KB, or highly repetitive)
  and `AEGIS-AST-DEPTH-BOMB` (nesting past 120 AST levels, parser refusal, or deeply nested JSON/TOML) are reported
  as findings, so a padded or over-nested file can no longer return `ALLOW`.
- Rule IDs use the repository's hyphen form; the spec names `AEGIS_HOSTILE_LINE_OR_REDOS_TRAP` and
  `AEGIS_AST_DEPTH_BOMB` appear in each finding's message.

### v1.10.0 - Frontier Engine

- Lazy CLI: heavy modules (argparse parsers, HTML report, regexes, tomllib, urllib) load only when a command needs
  them; --version is answered before argparse. Cold start 468 ms to about 130 ms (warm bytecode).
- Workspace Config Firewall: AEGIS-CFG-BYPASS-PERMISSIONS (critical), AEGIS-CFG-GIT-HOOK-HIJACK (critical),
  AEGIS-CFG-UNTRUSTED-MCP-CMD (high) for agent settings, .mcp.json and .git/config.
- Prompt-injection scanner: AEGIS-PROMPT-HIDDEN-UNICODE and AEGIS-PROMPT-INDIRECT-INJECTION for agent
  instruction files, with a false-positive shield (code fences, quotes, emoji ZWJ, RTL text).
- aegis mcp-diff old.json new.json: SHA-256 rug-pull diff of MCP tool definitions (exit 2 on a changed tool).
- aegis scan --write-baseline FILE / --baseline FILE: sealed baseline; suppressed findings are counted in
  suppressed_baseline_count.
- aegis explain RULE_ID / --list, a machine-readable remediation {action, safe_replacement, verify_cmd} in
  JSON and SARIF, --format github-annotations, and aegis init-hook --target pre-commit|github-actions [--dry-run].

## Limits

Static analysis is regex and structure based: it finds what is written in clear text. Obfuscation
beyond the listed patterns is covered by the Linux replay path, not by the scanner. Slopsquat
detection uses a bundled list of popular package names, so it will not flag a near-miss of a
package that is not on that list.

## License & Commercial Inquiries

Released under the [BFTYYR Source-Available License v1.0](LICENSE) (`Copyright (c) 2026 BFTYYR`). Viewing, cloning, auditing, and using the free **Community** tier (`$0`) for personal or non-commercial evaluation are permitted. Commercial, team, or production CI/enterprise workflows require a valid offline commercial license key (`AG1.`, ECDSA P-256):

- **Community:** `$0` (`scan`, `diff`, `self-demo`, `doctor`, SARIF and A4 HTML reports)
- **Team:** `$99 / month` (adds `lock`, `verify-lock`, `init`, allowlist, PR markdown comment)
- **Enterprise:** `$499 / month` (adds CycloneDX AI-BOM `bom`, `audit-portfolio`, `--strict-launchers`)

To request a commercial offline license key, write to `behlulfaruk0@gmail.com`. Note: the GitHub Action `BFTYYR/aegis_detonator@v1.10.0` activates once this repository is set to public. See `docs/DEPLOYMENT_AND_PRICING.md` for details.
