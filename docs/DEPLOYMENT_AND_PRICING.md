# Deployment and pricing

AEGIS-DETONATOR is open core. The scanner is free and unrestricted; paid tiers unlock team and enterprise
workflows with an offline licence token (`AG1.`, P-256). Nothing phones home: verification is local arithmetic.

| Tier | Price | Includes |
| --- | --- | --- |
| Community | free, open source | `scan`, `diff`, `self-demo`, `doctor`, SARIF and A4 HTML reports |
| Team | `$99/ay` | Community + `lock`, `verify-lock`, `init`, allowlist, PR markdown comment |
| Enterprise | `$499/ay` | Team + CycloneDX AI-BOM (`bom`), `audit-portfolio`, `--strict-launchers` |

Without `--require-license` every command behaves exactly like the free edition. With it, a token that does not
cover the command exits `2` (`TIER_INSUFFICIENT`, `EXPIRED`, `BAD_SIGNATURE` and so on). To request a commercial
offline license key (`AG1.`), write to `behlulfaruk0@gmail.com` — no hosted checkout, no telemetry, no phone-home.

## GitHub Action (three lines)

Note: `BFTYYR/aegis_detonator@v1.10.0` activates once this repository is set to public.

```yaml
- uses: actions/checkout@v4
- uses: BFTYYR/aegis_detonator@v1.10.0
  with: { mode: scan, path: . }
```

Inputs: `mode` (`scan`, `verify-lock`, `bom`), `path`, `lock-file`, `strict-launchers`, `sarif-out`,
`pr-markdown-out`, `bom-out`. Outputs: `verdict`, `critical-count`, `sarif-path`. The step fails on `BLOCK_PR`;
`WARN` passes. All inputs reach the shell through environment variables, never through `${{ }}` inside a script.

## pre-commit

```yaml
repos:
  - repo: https://github.com/BFTYYR/aegis_detonator
    rev: v1.10.0
    hooks:
      - id: aegis-scan
      - id: aegis-verify-lock
```

## Portfolio audit (Enterprise)

```
aegis audit-portfolio repoA repoB repoC --html-out portfolio.html --json
```

One combined verdict (`ALLOW`, `WARN`, `BLOCK_PR`; exit 0, 1, 2), an OWASP Agentic 2026 matrix over all
repositories and one sealed A4 executive page (no scripts, no external requests).

## Licensing for the vendor

The signing key never lives in this repository. Run `python -m tools.fulfill_order keygen --out-dir <folder outside
the repo>` once, keep the `.pem` offline, and publish only the printed public key (`--pub-key`,
`AEGIS_LICENSE_PUB_KEY`, or the `VENDOR_PUBLIC_KEY_HEX` constant in a release commit). Per order:
`python -m tools.fulfill_order issue --key-path <pem> --org "Acme" --tier team --seats 10 --days 365 --order-id ORD-1 --out-dir <folder>`
writes the token and an English and Turkish delivery text, and verifies it offline before finishing. Both commands
refuse any path inside a git work tree.

Customers check a token with `aegis license verify <token-or-file> --pub-key <key>` and see their tier with
`aegis license status` (reads `AEGIS_LICENSE` or `AEGIS_LICENSE_FILE`).
