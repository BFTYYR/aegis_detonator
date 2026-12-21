"""Command line interface: scan, diff, replay-trace, gen-runner, self-demo, explain, mcp-diff, init-hook.

Every heavy module (scanners, reporters, crypto, MCP server, BOM) is imported by the sub-command that needs it, so
``aegis --version`` and ``aegis explain`` never pay for the scanner's rule tables.
"""

from __future__ import annotations

import sys
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    import argparse

from ._consts import (
    DEFAULT_IMAGE,
    LOCK_NAME,
    LOCK_SIG_NAME,
    PIN_DEFAULT_KID,
    PIN_NAME,
    PIN_SIG_NAME,
    RUNTIMES,
    TOOL_NAME,
    TOOL_VERSION,
)

EXIT_USAGE = 64
OUTPUT_FORMATS = ("text", "pr-markdown", "github-annotations")


def _write(path: str, content: str) -> None:
    from pathlib import Path

    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8", newline="\n")


def _add_outputs(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--json", action="store_true", help="print the JSON payload")
    parser.add_argument("--sarif", metavar="FILE", help="write SARIF 2.1.0")
    parser.add_argument("--html", metavar="FILE", help="write the sealed A4 HTML report")
    parser.add_argument("--format", choices=OUTPUT_FORMATS, default="text",
                        help="stdout format when --json is not given (github-annotations = ::error file=,line= lines)")
    parser.add_argument("--md", metavar="FILE", help="write the pull-request markdown comment")


def _add_baseline(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--baseline", metavar="FILE",
                        help="aegis.baseline/1 file: only findings NOT in it can fail; old debt is counted, not hidden")
    parser.add_argument("--write-baseline", metavar="FILE",
                        help="record the current findings as the baseline (exit 0) and print the entry count")


def _add_hosts(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--allow-host", action="append", default=[], metavar="HOST",
                        help="remote MCP host treated as approved (repeatable)")
    parser.add_argument("--strict-launchers", action="store_true",
                        help="unpinned npx/bunx/pnpx/uvx/pipx launchers are BLOCK_PR instead of WARN")


def _add_policy(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--policy", metavar="FILE", help="aegis.policy.json (aegis.policy/1); invalid means exit 64")


def _add_license_gate(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--require-license", metavar="TOKEN_OR_FILE",
                        help="AG1 licence token or file; absent means community mode with no gate")
    parser.add_argument("--pub-key", metavar="HEX_OR_FILE", help="vendor public key (default: AEGIS_LICENSE_PUB_KEY)")


def _license_gate(args: argparse.Namespace, features: list[str]) -> int | None:
    """None when allowed (or no gate requested); exit 2 with a one-line reason otherwise."""
    if not getattr(args, "require_license", None):
        return None
    from . import licensing

    key = getattr(args, "license_pub_key", None)
    if key is None and not getattr(args, "sig", None):
        key = args.pub_key
    result = licensing.check_license(args.require_license, key, features)
    if result.ok:
        return None
    sys.stderr.write(f"aegis: license {result.code}: {result.detail or 'not accepted'}\n")
    return 2


def _add_lock(sub: Any) -> None:
    lock = sub.add_parser("lock", help="pin SHA-256 digests and the capability graph (refuses BLOCK_PR trees)")
    lock.add_argument("path")
    lock.add_argument("--out", default=LOCK_NAME, metavar="FILE")
    _add_hosts(lock)


def _add_verify_lock(sub: Any) -> None:
    verify = sub.add_parser("verify-lock", help="block rug-pulls: changed files that gained a capability")
    verify.add_argument("path")
    verify.add_argument("--lock", default=LOCK_NAME, metavar="FILE")
    _add_hosts(verify)
    _add_outputs(verify)
    _add_license_gate(verify)
    _add_policy(verify)
    verify.add_argument("--sig", metavar="FILE", help="detached aegis.lock.sig; needs --pub-key (public key PEM)")
    verify.add_argument("--license-pub-key", metavar="HEX_OR_FILE", help="vendor key for --require-license")


def _add_bundle(sub: Any) -> None:
    bundle = sub.add_parser("bundle", help="build the portable release zip and SHA256SUMS.txt")
    bundle.add_argument("--root", default=".")
    bundle.add_argument("--out-dir", default="dist")


def _add_scan(sub: Any) -> None:
    scan = sub.add_parser("scan", help="extract the capability graph of a directory")
    scan.add_argument("path")
    scan.add_argument("--label")
    scan.add_argument("--out-graph", metavar="FILE", help="write capabilities.json")
    scan.add_argument("--allowlist", metavar="FILE",
                      help="SHA-256 bound suppressions (.aegis-allow.json); a changed file is never suppressed")
    _add_hosts(scan)
    _add_outputs(scan)
    _add_policy(scan)
    _add_baseline(scan)


def _add_diff(sub: Any) -> None:
    diff = sub.add_parser("diff", help="capability creep between two versions")
    diff.add_argument("old")
    diff.add_argument("new")
    _add_hosts(diff)
    _add_outputs(diff)
    _add_policy(diff)


def _add_replay_trace(sub: Any) -> None:
    replay = sub.add_parser("replay-trace", help="turn a Linux strace log into a capability graph")
    replay.add_argument("trace")
    replay.add_argument("--label")
    replay.add_argument("--baseline", metavar="PATH", help="capabilities.json or directory to diff against")
    _add_outputs(replay)


def _add_gen_runner(sub: Any) -> None:
    runner = sub.add_parser("gen-runner", help="write the rootless Linux detonation runner script")
    runner.add_argument("--out", required=True, metavar="FILE")
    runner.add_argument("cmd", nargs="...", help="-- command to detonate")


def _add_sign_lock(sub: Any) -> None:
    signer = sub.add_parser("sign-lock", help="write a detached ECDSA P-256 signature (aegis.lock.sig) for a lock")
    signer.add_argument("lock", metavar="AEGIS_LOCK_JSON")
    signer.add_argument("--key-path", required=True, metavar="PEM_OUTSIDE_REPO")
    signer.add_argument("--kid", required=True)
    signer.add_argument("--out", default=LOCK_SIG_NAME, metavar="FILE")


def _add_detonation_cmd(sub: Any) -> None:
    det = sub.add_parser("detonation-cmd", help="print the rootless docker/podman command that detonates a tree")
    det.add_argument("target")
    det.add_argument("--out-dir", default="aegis-trace", metavar="DIR", help="receives trace.log")
    det.add_argument("--runtime", choices=RUNTIMES, default="docker")
    det.add_argument("--image", default=DEFAULT_IMAGE)
    det.add_argument("--json", action="store_true", help="print the argument list as JSON")
    det.add_argument("cmd", nargs="*", help="-- command to run under strace (after a literal --)")


def _add_init(sub: Any) -> None:
    init = sub.add_parser("init", help="30-second setup: lock, PR workflow and allowlist template (dry run by default)")
    init.add_argument("path")
    mode = init.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="show the plan only (default)")
    mode.add_argument("--apply", action="store_true", help="write the files")
    init.add_argument("--force-overwrite", action="store_true", help="overwrite files that already exist")
    init.add_argument("--json", action="store_true")


def _add_init_hook(sub: Any) -> None:
    hook = sub.add_parser("init-hook", help="write a time-limited pre-commit hook or GitHub Actions gate")
    hook.add_argument("path", nargs="?", default=".", help="repository root (default: current directory)")
    hook.add_argument("--target", required=True, choices=("pre-commit", "github-actions"))
    hook.add_argument("--dry-run", action="store_true", help="print the file to stdout, write nothing")
    hook.add_argument("--force-overwrite", action="store_true", help="replace an existing hook file")
    hook.add_argument("--json", action="store_true")


def _add_explain(sub: Any) -> None:
    explain = sub.add_parser("explain", help="OWASP/CWE map, attack, fix and false-positive notes of a rule id")
    explain.add_argument("rule_id", nargs="?", metavar="RULE_ID")
    explain.add_argument("--list", action="store_true", help="list every rule id with its OWASP ASI codes")
    explain.add_argument("--lang", choices=("en", "tr"), default="en")
    explain.add_argument("--json", action="store_true")


def _add_bom(sub: Any) -> None:
    bom = sub.add_parser("bom", help="CycloneDX 1.6 AI-BOM of skills, MCP servers and dependencies")
    bom.add_argument("path")
    bom.add_argument("--out", metavar="FILE", help="write the .cdx.json (stdout when omitted)")
    bom.add_argument("--verify", metavar="BOM", help="compare BOM with the directory; exit 2 on any drift")
    _add_license_gate(bom)


def _add_audit_portfolio(sub: Any) -> None:
    port = sub.add_parser("audit-portfolio", help="scan several repositories into one verdict and A4 report")
    port.add_argument("paths", nargs="+", metavar="DIR")
    port.add_argument("--html-out", metavar="FILE", help="write the sealed single-page A4 executive HTML")
    port.add_argument("--json", action="store_true")
    port.add_argument("--strict-launchers", action="store_true")
    _add_policy(port)
    _add_license_gate(port)


def _add_doctor(sub: Any) -> None:
    doctor = sub.add_parser("doctor", help="deterministic self-check (python, dependencies, lock schema, demo)")
    doctor.add_argument("--json", action="store_true")


def _add_license(sub: Any) -> None:
    lic = sub.add_parser("license", help="offline AG1 licence tools (P-256, no network)")
    lic_sub = lic.add_subparsers(dest="license_command", required=True)
    lic_verify = lic_sub.add_parser("verify", help="verify a token or token file; exit 2 when not valid")
    lic_verify.add_argument("token")
    lic_verify.add_argument("--pub-key", metavar="HEX_OR_FILE")
    lic_verify.add_argument("--json", action="store_true")
    lic_status = lic_sub.add_parser("status", help="tier granted by AEGIS_LICENSE / AEGIS_LICENSE_FILE")
    lic_status.add_argument("--pub-key", metavar="HEX_OR_FILE")
    lic_status.add_argument("--json", action="store_true")


def _add_mcp_serve(sub: Any) -> None:
    mcp = sub.add_parser("mcp-serve", help="read-only MCP stdio server (2026-07-28, 2025-11-25) jailed in --root")
    mcp.add_argument("--root", required=True, metavar="DIR", help="the only folder the tools may read")


def _add_mcp_pin(sub: Any) -> None:
    pin = sub.add_parser("mcp-pin", help="pin a tools/list snapshot (order-independent SHA-256 per tool)")
    pin.add_argument("tools", metavar="TOOLS_LIST_JSON")
    pin.add_argument("--out", default=PIN_NAME, metavar="FILE", help=f"pin file to write (default {PIN_NAME})")
    pin.add_argument("--sign-key", metavar="PEM_OUTSIDE_REPO", help="P-256 private key PEM: also write a signature")
    pin.add_argument("--sig-out", metavar="FILE", help=f"signature file (default {PIN_SIG_NAME} next to --out)")
    pin.add_argument("--kid", metavar="LABEL", help=f"key label inside the signature (default {PIN_DEFAULT_KID})")


def _add_mcp_verify(sub: Any) -> None:
    mverify = sub.add_parser("mcp-verify", help="RUG_PULL_DETECTED when a tool was added, removed or changed")
    mverify.add_argument("tools", metavar="TOOLS_LIST_JSON")
    mverify.add_argument("--pin", required=True, metavar="FILE", help="aegis.mcp-pin/1 file from mcp-pin")
    mverify.add_argument("--sig", metavar="FILE", help="detached mcp.pin.sig; needs --pubkey")
    mverify.add_argument("--pubkey", "--pub-key", dest="pubkey", metavar="HEX_OR_FILE",
                         help="P-256 public key (PEM, hex or a file): signed, no-downgrade verification")
    mverify.add_argument("--json", action="store_true")


def _add_mcp_diff(sub: Any) -> None:
    mdiff = sub.add_parser("mcp-diff", help="silent rug-pull check between two tools/list snapshots (exit 2 on change)")
    mdiff.add_argument("old", metavar="OLD_TOOLS_LIST_JSON")
    mdiff.add_argument("new", metavar="NEW_TOOLS_LIST_JSON")
    mdiff.add_argument("--json", action="store_true")


def _add_scan_output(sub: Any) -> None:
    scan_out = sub.add_parser("scan-output", help="indirect prompt injection inside an MCP tool response or log")
    scan_out.add_argument("file", metavar="OUTPUT_FILE")
    scan_out.add_argument("--json", action="store_true")


def _add_self_demo(sub: Any) -> None:
    demo = sub.add_parser("self-demo", help="run the built-in positive and negative cases")
    demo.add_argument("--json", action="store_true")


_COMMAND_BUILDERS = {
    "lock": _add_lock,
    "verify-lock": _add_verify_lock,
    "bundle": _add_bundle,
    "scan": _add_scan,
    "diff": _add_diff,
    "replay-trace": _add_replay_trace,
    "gen-runner": _add_gen_runner,
    "sign-lock": _add_sign_lock,
    "detonation-cmd": _add_detonation_cmd,
    "init": _add_init,
    "init-hook": _add_init_hook,
    "explain": _add_explain,
    "bom": _add_bom,
    "audit-portfolio": _add_audit_portfolio,
    "doctor": _add_doctor,
    "license": _add_license,
    "mcp-serve": _add_mcp_serve,
    "mcp-pin": _add_mcp_pin,
    "mcp-verify": _add_mcp_verify,
    "mcp-diff": _add_mcp_diff,
    "scan-output": _add_scan_output,
    "self-demo": _add_self_demo,
}


def build_parser(only: str | None = None) -> argparse.ArgumentParser:
    """The full parser; ``only`` builds just one sub-command (the CLI does this to save start-up time)."""
    import argparse  # lazy: 29 ms that --version and explain never pay

    parser = argparse.ArgumentParser(prog="aegis", description="Zero-RCE capability graph and diff gate")
    parser.add_argument("--version", action="version", version=f"{TOOL_NAME} {TOOL_VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)
    for name, add in _COMMAND_BUILDERS.items():
        if only is None or name == only:
            add(sub)
    return parser


def _dump(payload: Any) -> str:
    import json

    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _emit(payload: dict[str, Any], args: argparse.Namespace, policy: Any = None, target: str = ".") -> int:
    from .models import EXIT_CODES
    from .reporters import to_github_annotations, to_pr_markdown, to_sarif, to_text, with_remediation

    if policy is not None:
        from .policy_engine import apply_policy

        payload = apply_policy(payload, policy)
    payload = with_remediation(payload, target)
    if args.sarif:
        _write(args.sarif, _dump(to_sarif(payload)))
    if args.html:
        from .report_html import to_html

        _write(args.html, to_html(payload))
    if args.md:
        _write(args.md, to_pr_markdown(payload))
    if args.json:
        sys.stdout.write(_dump(payload))
    elif args.format == "pr-markdown":
        sys.stdout.write(to_pr_markdown(payload))
    elif args.format == "github-annotations":
        sys.stdout.write(to_github_annotations(payload))
    else:
        sys.stdout.write(to_text(payload))
    return EXIT_CODES[payload["verdict"]]


def _signature_checked(payload: dict[str, Any], args: argparse.Namespace) -> dict[str, Any]:
    from pathlib import Path

    from .lock_signing import verify_signature
    from .lockfile import load_lock
    from .models import BLOCK_PR
    from .owasp_asi import asi_summary

    ok, detail = verify_signature(load_lock(args.lock), args.sig, args.pub_key)
    if ok:
        return payload
    finding = {"rule_id": "AEGIS-LOCK-SIGNATURE-INVALID", "severity": "critical", "capability": None,
               "message": f"LOCK_SIGNATURE_INVALID: {detail}", "path": Path(args.lock).name, "line": 1,
               "evidence": detail[:100]}
    findings = [*payload["findings"], finding]
    return {**payload, "verdict": BLOCK_PR, "findings": findings, "owasp_asi": asi_summary(findings),
            "reasons": [*payload["reasons"], f"LOCK_SIGNATURE_INVALID: {detail}"]}


def _run_lock(args: argparse.Namespace, hosts: frozenset[str], policy: Any = None) -> int:
    from .lockfile import build_lock, load_lock, lock_to_json, verify_lock, write_atomic
    from .models import BLOCK_PR, EXIT_CODES
    from .reporters import lock_payload

    strict = bool(args.strict_launchers)
    if args.command == "lock":
        lock = build_lock(args.path, hosts, strict)
        if lock["graph"]["verdict"] == BLOCK_PR:
            sys.stderr.write("aegis: refusing to lock a tree whose verdict is BLOCK_PR; nothing written\n")
            return EXIT_CODES[BLOCK_PR]
        write_atomic(args.out, lock_to_json(lock))
        sys.stdout.write(f"lock written: {args.out} files={len(lock['files'])} "
                         f"verdict={lock['graph']['verdict']} seal={lock['seal']}\n")
        return 0
    result, table, graph = verify_lock(args.path, load_lock(args.lock), hosts, strict)
    payload = lock_payload(graph, result, table)
    if args.sig:
        payload = _signature_checked(payload, args)
    return _emit(payload, args, policy, args.path)


def _run_license(args: argparse.Namespace) -> int:
    from . import licensing
    from .models import BLOCK_PR, EXIT_CODES

    if args.license_command == "status":
        status = licensing.current_status(licensing.read_public_key(args.pub_key))
        if args.json:
            sys.stdout.write(_dump(status))
        else:
            sys.stdout.write(f"license: tier={status['tier']} licensed={status['licensed']} "
                             f"features={','.join(status['features'])}\n")
        return 0
    result = licensing.verify_token(licensing.read_token(args.token), licensing.read_public_key(args.pub_key))
    if args.json:
        sys.stdout.write(_dump(result.to_dict()))
    else:
        sys.stdout.write(f"license {result.code}: tier={result.tier} org={result.org!r} seats={result.seats} "
                         f"exp={result.exp}\n" if result.ok else f"license {result.code}: {result.detail}\n")
    return 0 if result.ok else EXIT_CODES[BLOCK_PR]


def _run_explain(args: argparse.Namespace) -> int:
    from . import rule_catalog

    if args.list:
        if args.json:
            sys.stdout.write(_dump(rule_catalog.all_rule_ids()))
        else:
            sys.stdout.write(rule_catalog.render_list())
        return 0
    if not args.rule_id:
        sys.stderr.write("aegis: explain needs a RULE_ID (or --list)\n")
        return EXIT_USAGE
    rule_id = args.rule_id.strip().upper()
    if not rule_catalog.known(rule_id):
        sys.stderr.write(f"aegis: unknown rule id {args.rule_id[:80]!r}; run `aegis explain --list`\n")
        return EXIT_USAGE
    if args.json:
        sys.stdout.write(_dump(rule_catalog.describe(rule_id)))
    else:
        sys.stdout.write(rule_catalog.render_explain(rule_id, args.lang))
    return 0


def _run_mcp(args: argparse.Namespace) -> int:
    from pathlib import Path

    from . import licensing
    from .lockfile import write_atomic
    from .mcp_pin import (
        DEFAULT_KID,
        EXIT_FOR,
        build_pin,
        evaluate,
        load_tools,
        pin_to_json,
        render_text,
        sign_pin,
    )
    from .mcp_pin import SIG_NAME as PIN_SIG

    if args.command == "mcp-pin":
        pin_doc = build_pin(load_tools(args.tools))
        if not args.sign_key and (args.sig_out or args.kid):
            raise ValueError("--sig-out and --kid need --sign-key")
        write_atomic(args.out, pin_to_json(pin_doc))
        sys.stdout.write(f"mcp pin written: {args.out} tools={pin_doc['tool_count']} "
                         f"aggregate={pin_doc['aggregate']}\n")
        if args.sign_key:
            sig_out = args.sig_out or str(Path(args.out).with_name(PIN_SIG))
            document = sign_pin(args.out, args.sign_key, args.kid or DEFAULT_KID, sig_out)
            sys.stdout.write(f"mcp pin signature written: {sig_out} kid={document['kid']} "
                             f"pin_sha256={document['pin_sha256']}\n")
        return 0
    outcome = evaluate(load_tools(args.tools), args.pin, args.sig,
                       None if args.pubkey is None else licensing.read_public_key(args.pubkey))
    sys.stdout.write(_dump(outcome) if args.json else render_text(outcome))
    return EXIT_FOR[outcome["verdict"]]


def _run_scan(args: argparse.Namespace, hosts: frozenset[str], policy: Any) -> int:
    from .scanners import scan_path

    graph = scan_path(args.path, label=args.label, allowed_hosts=hosts, strict_launchers=args.strict_launchers)
    if args.allowlist:
        from .allowlist import apply_allowlist, load_allowlist

        graph = apply_allowlist(graph, args.path, load_allowlist(args.allowlist))
    if args.baseline and args.write_baseline:
        sys.stderr.write("aegis: --baseline and --write-baseline are mutually exclusive\n")
        return EXIT_USAGE
    if args.write_baseline:
        from .baseline import baseline_to_json, build_baseline

        document = build_baseline(graph)
        _write(args.write_baseline, baseline_to_json(document))
        sys.stdout.write(f"baseline written: {args.write_baseline} entries={document['count']} "
                         f"seal={document['seal']}\n")
        return 0
    suppressed: int | None = None
    if args.baseline:
        from .baseline import apply_baseline, load_baseline

        graph, suppressed = apply_baseline(graph, load_baseline(args.baseline))
    if args.out_graph:
        _write(args.out_graph, graph.to_json())
    from .reporters import scan_payload

    payload = scan_payload(graph)
    if suppressed is not None:
        payload["suppressed_baseline_count"] = suppressed
    return _emit(payload, args, policy, args.path)


def _run(args: argparse.Namespace) -> int:
    command = args.command
    if command == "explain":
        return _run_explain(args)
    if command == "init-hook":
        from .init_hook import init_hook

        report = init_hook(args.path, args.target, dry_run=args.dry_run, force=args.force_overwrite)
        if args.json:
            sys.stdout.write(_dump(report))
        elif args.dry_run:
            sys.stdout.write(report["content"])
        else:
            sys.stdout.write(f"aegis init-hook [{report['target']}] {report['path']}: {report['action']}"
                             f"{' (written)' if report['written'] else ''}\n")
        return 2 if report["action"] == "skip-exists" and not args.dry_run else 0
    if command == "mcp-diff":
        from .mcp_diff import diff_files, render_text

        report = diff_files(args.old, args.new)
        sys.stdout.write(_dump(report) if args.json else render_text(report))
        return int(report["exit_code"])
    if command == "mcp-serve":
        from .mcp_server import serve

        return serve(args.root)
    if command in ("mcp-pin", "mcp-verify"):
        return _run_mcp(args)
    if command == "scan-output":
        from pathlib import Path

        from .mcp_poison import read_output_file, scan_output_graph
        from .models import EXIT_CODES
        from .reporters import scan_payload, to_text

        graph = scan_output_graph(read_output_file(args.file), Path(args.file).name)
        payload = scan_payload(graph, kind="tool-output")
        sys.stdout.write(_dump(payload) if args.json else to_text(payload))
        return EXIT_CODES[payload["verdict"]]
    if command == "license":
        return _run_license(args)

    hosts = frozenset(getattr(args, "allow_host", []) or [])
    policy = None
    if getattr(args, "policy", None):
        from .policy_engine import load_policy

        policy = load_policy(args.policy)
        hosts = hosts | policy.allowed_registries
    if command == "verify-lock":
        denied = _license_gate(args, ["verify-lock", *(["strict-launchers"] if args.strict_launchers else [])])
        if denied is not None:
            return denied
    if command in ("lock", "verify-lock"):
        return _run_lock(args, hosts, policy)
    if command == "scan":
        return _run_scan(args, hosts, policy)
    return _run_other(args, hosts, policy)


def _run_other(args: argparse.Namespace, hosts: frozenset[str], policy: Any) -> int:
    from .models import BLOCK_PR, EXIT_CODES

    command = args.command
    if command == "sign-lock":
        from .lock_signing import sign_lock

        document = sign_lock(args.lock, args.key_path, args.kid, args.out)
        sys.stdout.write(f"signature written: {args.out} kid={document['kid']} seal={document['seal']}\n")
        return 0
    if command == "init":
        from .onboarding import run_init

        report = run_init(args.path, apply=args.apply, force=args.force_overwrite)
        if args.json:
            sys.stdout.write(_dump(report))
        else:
            sys.stdout.write(f"aegis init [{report['mode']}] {report['target']}: verdict={report['verdict']} "
                             f"findings={report['findings']}\n")
            for item in report["plan"]:
                sys.stdout.write(f"  {item['action']:<12} {item['path']}\n")
            if report["refused"]:
                sys.stdout.write(f"  REFUSED: {report['reason']}\n")
            elif not args.apply:
                sys.stdout.write("  dry run: nothing written (use --apply)\n")
            else:
                sys.stdout.write(f"  written: {', '.join(report['written']) or 'nothing'}\n")
        return EXIT_CODES[BLOCK_PR] if report["refused"] else 0
    if command == "audit-portfolio":
        from .policy_engine import apply_policy
        from .portfolio import audit_portfolio

        denied = _license_gate(args, ["audit-portfolio", *(["strict-launchers"] if args.strict_launchers else [])])
        if denied is not None:
            return denied
        payload = audit_portfolio(args.paths, strict_launchers=args.strict_launchers, allowed_hosts=hosts)
        if policy is not None:
            payload = apply_policy(payload, policy)
        if args.html_out:
            from .report_html import to_html

            _write(args.html_out, to_html(payload))
        if args.json:
            sys.stdout.write(_dump(payload))
        else:
            sys.stdout.write(f"portfolio: verdict={payload['verdict']} repos={len(payload['repos'])} "
                             f"findings={len(payload['findings'])}\n")
            for repo in payload["repos"]:
                sys.stdout.write(f"  {repo['verdict']:<8} {repo['name']} findings={repo['findings']} "
                                 f"critical={repo['critical']}\n")
        return EXIT_CODES[payload["verdict"]]
    if command == "bom":
        from .bom import bom_to_json, build_bom, verify_bom, write_bom

        denied = _license_gate(args, ["bom"])
        if denied is not None:
            return denied
        if args.verify:
            report = verify_bom(args.verify, args.path)
            for label in ("added", "removed", "changed"):
                for ref in report[label]:
                    sys.stdout.write(f"  {label:<8} {ref}\n")
            sys.stdout.write(f"bom verify: {'OK' if report['ok'] else 'DRIFT'} components={report['components']}\n")
            return 0 if report["ok"] else EXIT_CODES[BLOCK_PR]
        document = build_bom(args.path)
        if args.out:
            write_bom(document, args.out)
            sys.stdout.write(f"bom written: {args.out} components={len(document['components'])} "
                             f"serial={document['serialNumber']}\n")
        else:
            sys.stdout.write(bom_to_json(document))
        return 0
    if command == "doctor":
        from .onboarding import run_doctor

        result = run_doctor()
        if args.json:
            sys.stdout.write(_dump(result))
        else:
            for name, check in result["checks"].items():
                sys.stdout.write(f"{'PASS' if check['ok'] else 'FAIL'} {name}\n")
            sys.stdout.write(f"doctor: {'OK' if result['ok'] else 'FAILED'}\n")
        return 0 if result["ok"] else 1
    if command == "bundle":
        from .bundle import build_bundle

        info = build_bundle(args.root, args.out_dir, TOOL_VERSION)
        sys.stdout.write(f"bundle: {info['path']} bytes={info['bytes']} files={info['files']} "
                         f"CLEAN={info['clean']} sha256={info['sha256']}\n")
        return 0 if info["clean"] else 1
    if command == "diff":
        from .diff_engine import diff_graphs, load_graph
        from .reporters import diff_payload

        old = load_graph(args.old, allowed_hosts=hosts, strict_launchers=args.strict_launchers)
        new = load_graph(args.new, allowed_hosts=hosts, strict_launchers=args.strict_launchers)
        return _emit(diff_payload(old, new, diff_graphs(old, new, strict_launchers=args.strict_launchers)), args,
                     policy, args.new)
    if command == "replay-trace":
        from pathlib import Path

        from .diff_engine import diff_graphs, load_graph
        from .reporters import diff_payload, scan_payload
        from .trace_replay import trace_to_graph

        trace = Path(args.trace)
        graph = trace_to_graph(trace.read_text(encoding="utf-8", errors="replace"),
                               label=args.label or trace.name, trace_name=trace.name)
        if args.baseline:
            return _emit(diff_payload(load_graph(args.baseline), graph,
                                      diff_graphs(load_graph(args.baseline), graph)), args)
        return _emit(scan_payload(graph, kind="replay-trace"), args)
    if command == "detonation-cmd":
        import shlex

        from .container_spec import SpecError, build_run_args

        try:
            run_args = build_run_args(args.target, args.out_dir, args.cmd, runtime=args.runtime, image=args.image)
        except SpecError as exc:
            sys.stderr.write(f"aegis: refused: {exc}\n")
            return EXIT_USAGE
        sys.stdout.write(_dump(run_args) if args.json else shlex.join(run_args) + "\n")
        return 0
    if command == "gen-runner":
        from .trace_replay import render_runner_script

        cmd = args.cmd[1:] if args.cmd[:1] == ["--"] else args.cmd
        _write(args.out, render_runner_script(cmd))
        sys.stdout.write(f"runner written: {args.out}\n")
        return 0
    from .demo import run_self_demo

    result = run_self_demo()
    if args.json:
        sys.stdout.write(_dump(result))
    else:
        for case in result["cases"]:
            sys.stdout.write(f"{'PASS' if case['ok'] else 'FAIL'} {case['name']}: "
                             f"{case['verdict']} (expected {case['expected']})\n")
        sys.stdout.write(f"self-demo: {'OK' if result['all_ok'] else 'FAILED'}\n")
    return 0 if result["all_ok"] else 1


def _first_positional(argv: list[str]) -> int:
    """Index of the first token that is not an option (the sub-command), or -1."""
    for index, token in enumerate(argv):
        if not token.startswith("-"):
            return index
    return -1


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv == ["--version"]:  # cold-start fast path: no argparse, no scanner tables
        sys.stdout.write(f"{TOOL_NAME} {TOOL_VERSION}\n")
        return 0
    tail: list[str] = []
    if "detonation-cmd" in argv and "--" in argv:
        split = argv.index("--")
        argv, tail = argv[:split], argv[split + 1:]
    first = _first_positional(argv)
    only = argv[first] if first >= 0 and argv[first] in _COMMAND_BUILDERS else None
    args = build_parser(only).parse_args(argv)
    if tail:
        args.cmd = tail
    try:
        return _run(args)
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"aegis: error: {exc}\n")
        return EXIT_USAGE


if __name__ == "__main__":
    raise SystemExit(main())
