# AEGIS-DETONATOR v1.10.0 — Launch Kit

Copyright (c) 2026 BFTYYR · License: [BFTYYR Source-Available License v1.0](../LICENSE) · Contact: `behlulfaruk0@gmail.com`

All metrics below are directly measured from this repository on Windows 10 / Python 3.12 (no invented benchmarks).

## 1. Verified Facts & Measurements

- **Runtime dependencies:** `dependencies = []` (pure Python 3.12 standard library; build pin `setuptools==84.2.1`)
- **Detection coverage:** `121` static rules mapped to OWASP Agentic 2026 (`ASI01`–`ASI10`) plus `7` OWASP `MCP03` tool-poisoning rules and `5` jailed read-only MCP stdio tools
- **Automated tests:** `698` passed (`0` failed, `0` skipped), including `tests/test_adversarial_stress.py`
- **Adversarial stress latency (Phase 5):** hostile fixture scan (220-level deep AST, 300 KB single line, 100 KB ReDoS traps, zero-RCE sentinel, broken JSON) = **`122.5 ms`**
- **Security audit:** `appsec_redteam scan-frontend-f12` `100/100 PASS` (`0` CRITICAL, `0` HIGH) on `site/`; `site/index.html` contains zero scripts, inline styles, or `http://`/`https://` URLs

## 2. GitHub Release Notes Draft (`v1.10.0`)

### English
AEGIS-DETONATOR v1.10.0 is a deterministic, zero-RCE capability graph and diff gate for AI-agent skills, MCP configs, lockfiles, and npm/PyPI dependency trees. Nothing is imported, installed, or executed during analysis.

- Maps `121` rules across OWASP Agentic `ASI01`–`ASI10` and `7` `MCP03` tool-poisoning indicators, with canonical `tools/list` SHA-256 pinning and detached ES256 signatures (`aegis.lock/1` + `aegis.lock.sig`).
- Ships a jailed read-only MCP stdio server (`2026-07-28` stateless and `2025-11-25` legacy flows), CycloneDX 1.6 AI-BOM generation/verification, and `setuptools==84.2.1` build pin.
- Adds `tools/release_preflight.py`, runnable `examples/demo_detonate.py`, GitHub Actions + GitLab CI templates, and adversarial stress tests (`698` passed, hostile fixture scan `122.5 ms`).
- License: BFTYYR Source-Available License v1.0 (`Community` `$0` / `Team` `$99/mo` / `Enterprise` `$499/mo`). Note: `BFTYYR/aegis_detonator@v1.10.0` activates once the repository is public. Contact: `behlulfaruk0@gmail.com`.

### Türkçe
AEGIS-DETONATOR v1.10.0; yapay zekâ ajan becerileri (`SKILL.md`), MCP yapılandırmaları, kilit dosyaları ve npm/PyPI ağaçları için sıfır-RCE, deterministik yetenek grafiği ve PR kapısıdır. Taranan hiçbir kod çalıştırılmaz veya içe aktarılmaz.

- OWASP Agentic `ASI01`–`ASI10` için `121` kural, `7` `MCP03` tool-poisoning kuralı, kanonik `tools/list` SHA-256 sabitleme ve ayrık ES256 imza doğrulaması (`aegis.lock/1` + `aegis.lock.sig`).
- `--root` kafesli salt-okunur MCP stdio sunucusu, CycloneDX 1.6 AI-BOM üretimi/doğrulaması ve sabit `setuptools==84.2.1` derleme gereksinimi.
- `tools/release_preflight.py`, çalıştırılabilir `examples/demo_detonate.py`, GitHub Actions + GitLab CI şablonları ve stres testleri eklendi (`698` geçti, düşmanca paket taraması `122.5 ms`).
- Lisans: BFTYYR Source-Available License v1.0 (`Community` `$0` / `Team` `$99/ay` / `Enterprise` `$499/ay`). `BFTYYR/aegis_detonator@v1.10.0` depo public olunca aktifleşir. İletişim: `behlulfaruk0@gmail.com`.

## 3. Technical Launch Post Drafts

### Show HN
**Title:** Show HN: AEGIS-DETONATOR – Zero-RCE static capability gate for AI skills & MCP configs

When an AI skill, MCP config, or npm/PyPI package updates in a PR, I want one deterministic answer: *did it gain the ability to read secrets, execute code, or reach the network?* AEGIS-DETONATOR reads everything as text (`ast.parse` only, never executing or importing scanned files), uses zero runtime dependencies (`dependencies = []`), and emits `ALLOW`, `WARN`, or `BLOCK_PR`.

Facts from this build:
- `121` rules mapped to OWASP Agentic 2026 (`ASI01`–`ASI10`), plus `7` `MCP03` tool-poisoning checks and canonical `tools/list` SHA-256 rug-pull pinning.
- `698` passing tests (`0` fail, `0` skip); hostile fixture stress scan (220-level AST nesting, 300 KB single line, 100 KB ReDoS traps, zero-RCE sentinel) completes in `122.5 ms`.
- Run the 60-second offline proof: `python -B examples/demo_detonate.py`.

Source-available (`Community` `$0` free forever; commercial `Team` `$99/mo` / `Enterprise` `$499/mo` offline `AG1.` keys via `behlulfaruk0@gmail.com`).

### Reddit (`r/netsec` / `r/Python`)
**Title:** AEGIS-DETONATOR v1.10.0: stdlib-only Python 3.12 capability gate for MCP configs, skills, and lockfiles

Pure Python 3.12 static analyzer (`dependencies = []`, `setuptools==84.2.1`) that builds a capability graph without ever running target code.

- Handles `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `poetry.lock`, `uv.lock`, `SKILL.md`, and MCP JSON configs.
- Exposes 5 jailed read-only MCP stdio tools (`2026-07-28` and `2025-11-25`) refusing `..`, symlinks leaving `--root`, `.env*`, `secrets/`, `*.pem`, and `*.key`.
- `698` tests passing (`0` fail, `0` skip); hostile fixture stress test runs in `122.5 ms` with verified zero execution. Demo: `python -B examples/demo_detonate.py`.

## 4. Direct License Inquiry Workflow

1. Buyer sends tier (`Team` `$99/mo` or `Enterprise` `$499/mo`), seat count, and organization name to `behlulfaruk0@gmail.com`.
2. Vendor signs an offline `AG1.` token outside any git repo via `python -m tools.fulfill_order issue`.
3. Buyer verifies offline (`aegis license verify <file> --pub-key <key>`); zero network calls.
