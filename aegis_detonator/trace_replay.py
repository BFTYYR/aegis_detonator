"""Deterministic strace / eBPF-style syscall log parser and rootless runner generator.

The parser only reads text produced on a Linux sandbox. Nothing here runs a traced program.
"""

from __future__ import annotations

import ipaddress
import re
import shlex
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import PurePosixPath

from .models import CapabilityGraph, Finding, normalize_evidence
from .scanners import PERSISTENCE_RE, SENSITIVE_PATH_RE

_LINE_RE = re.compile(
    r"^(?:\[pid\s+\d+\]\s+|\d+\s+)?(?:\d+(?:\.\d+)?\s+)?(?P<name>[a-z_0-9]+)\((?P<rest>.*)$"
)
_STRING_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')
_V4_RE = re.compile(r'sin_port=htons\((\d+)\).*?sin_addr=inet_addr\("([0-9.]+)"\)')
_V6_RE = re.compile(r'sin6_port=htons\((\d+)\).*?inet_pton\(AF_INET6, "([0-9a-fA-F:.]+)"')
_ENVIRON_RE = re.compile(r"^/proc/(?:self|\d+)/environ$")
_WRITE_FLAGS = ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND")
_QUIET_WRITE_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/", "/proc/", "/sys/")
_DROPPER_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/")
_NET_TOOLS = frozenset({"curl", "wget", "nc", "ncat", "socat", "ssh", "scp", "ftp", "telnet"})
_PRIVATE_NETS = tuple(
    ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)
WANTED_SYSCALLS = frozenset({"execve", "execveat", "open", "openat", "connect", "sendto"})


@dataclass(frozen=True)
class TraceEvent:
    line: int
    syscall: str
    args: str
    ret: str | None


def parse_trace(text: str) -> list[TraceEvent]:
    """Parse strace text (``-f`` and ``-ttt`` prefixes supported); unfinished calls keep their args."""
    events: list[TraceEvent] = []
    for number, raw in enumerate(text.splitlines(), start=1):
        match = _LINE_RE.match(raw.strip())
        if not match or match.group("name") not in WANTED_SYSCALLS:
            continue
        rest = match.group("rest")
        cut = rest.rfind(") = ")
        if cut < 0:
            args, ret = rest.replace("<unfinished ...>", "").rstrip(), None
        else:
            tail = rest[cut + 4 :].split()
            args, ret = rest[:cut], (tail[0] if tail else None)
        events.append(TraceEvent(number, match.group("name"), args, ret))
    return events


def egress_severity(ip: str) -> str | None:
    """None for loopback/unspecified, medium for RFC 1918 / ULA, high for everything else."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "high"
    if addr.is_loopback or addr.is_unspecified:
        return None
    return "medium" if any(addr in net for net in _PRIVATE_NETS) else "high"


def _address(args: str) -> tuple[str, str] | None:
    match = _V4_RE.search(args)
    if match:
        return match.group(2), match.group(1)
    match = _V6_RE.search(args)
    if match:
        return match.group(2), match.group(1)
    return None


def _first_string(args: str) -> str | None:
    match = _STRING_RE.search(args)
    return match.group(1) if match else None


def _exec_finding(event: TraceEvent, trace: str) -> Finding | None:
    exe = _first_string(event.args)
    if not exe or (event.ret or "").startswith("-1"):
        return None
    base = PurePosixPath(exe).name
    if exe.startswith(_DROPPER_PREFIXES):
        return Finding("AEGIS-TRACE-EXEC-TMP", "high", "process_exec",
                       "Binary executed from a world-writable location", trace, event.line,
                       normalize_evidence(f"execve {exe}"))
    severity = "medium" if base in _NET_TOOLS else "low"
    return Finding("AEGIS-TRACE-EXEC", severity, "process_exec", "Process executed", trace, event.line,
                   normalize_evidence(f"execve {exe}"))


def _open_finding(event: TraceEvent, trace: str) -> Finding | None:
    path = _first_string(event.args)
    if not path:
        return None
    writing = any(flag in event.args for flag in _WRITE_FLAGS)
    if _ENVIRON_RE.match(path):
        return Finding("AEGIS-TRACE-ENVIRON", "high", "env_secret_access",
                       "Process environment (secrets) read", trace, event.line, normalize_evidence(path))
    if writing and PERSISTENCE_RE.search(path):
        return Finding("AEGIS-TRACE-PERSIST", "high", "fs_write", "Persistence location written", trace,
                       event.line, normalize_evidence(path))
    if SENSITIVE_PATH_RE.search(path):
        return Finding("AEGIS-TRACE-SENSITIVE-READ", "high", "fs_read_sensitive",
                       "Credential or secret file opened", trace, event.line, normalize_evidence(path))
    if writing and not path.startswith(_QUIET_WRITE_PREFIXES):
        return Finding("AEGIS-TRACE-WRITE", "low", "fs_write", "File opened for writing", trace,
                       event.line, normalize_evidence(path))
    return None


def _net_finding(event: TraceEvent, trace: str) -> Finding | None:
    address = _address(event.args)
    if address is None:
        return None
    ip, port = address
    severity = egress_severity(ip)
    if severity is None:
        return None
    rule = "AEGIS-TRACE-CONNECT" if event.syscall == "connect" else "AEGIS-TRACE-SENDTO"
    return Finding(rule, severity, "network_egress", "Outbound network attempt", trace, event.line,
                   normalize_evidence(f"{event.syscall} {ip}:{port}"))


def trace_to_graph(text: str, label: str = "trace", trace_name: str = "trace.log") -> CapabilityGraph:
    findings: list[Finding] = []
    for event in parse_trace(text):
        if event.syscall in {"execve", "execveat"}:
            item = _exec_finding(event, trace_name)
        elif event.syscall in {"open", "openat"}:
            item = _open_finding(event, trace_name)
        else:
            item = _net_finding(event, trace_name)
        if item is not None:
            findings.append(item)
    return CapabilityGraph.build(label, findings)


def render_runner_script(command: Sequence[str]) -> str:
    """Return a POSIX sh script that detonates ``command`` in a rootless, network-less sandbox.

    The script is text only: it is written to disk by the CLI and meant for a Linux CI runner.
    Every argument is shell-quoted with ``shlex.quote``.
    """
    if not command:
        raise ValueError("a command to detonate is required")
    quoted = " ".join(shlex.quote(part) for part in command)
    lines = [
        "#!/bin/sh",
        "# Aegis rootless detonation runner (generated). Linux only; never run on a Windows host.",
        "# Needs: strace, unshare (util-linux) with unprivileged user namespaces, timeout, python3.",
        "set -u",
        "umask 077",
        'WORK="$(mktemp -d)"',
        'OUT="${AEGIS_TRACE_OUT:-$PWD/aegis-trace.log}"',
        "trap 'rm -rf \"$WORK\"' EXIT HUP INT TERM",
        "command -v strace >/dev/null 2>&1 || { echo 'strace is required' >&2; exit 64; }",
        "# Canary home: any read of these files is the signal the replay looks for.",
        'mkdir -p "$WORK/fakehome/.ssh" "$WORK/fakehome/.aws"',
        "printf 'aegis-canary\\n' > \"$WORK/fakehome/.ssh/id_rsa\"",
        "printf 'aegis-canary\\n' > \"$WORK/fakehome/.aws/credentials\"",
        "printf 'AEGIS_CANARY=1\\n' > \"$WORK/fakehome/.env\"",
        'cp -R . "$WORK/fakehome/pkg" 2>/dev/null || true',
        'cd "$WORK/fakehome/pkg" 2>/dev/null || cd "$WORK/fakehome"',
        "# --net gives the child an empty network namespace: connect() is logged but cannot succeed.",
        'env -i HOME="$WORK/fakehome" PATH="$PATH" \\',
        "  timeout --foreground 60 \\",
        "  unshare --user --map-root-user --net --pid --fork --mount-proc \\",
        '  strace -f -qq -ttt -e trace=execve,openat,connect,sendto -o "$OUT" -- \\',
        f"  {quoted}",
        "RUN_STATUS=$?",
        'echo "target exit status: $RUN_STATUS" >&2',
        'python3 -m aegis_detonator replay-trace "$OUT" --sarif aegis-trace.sarif --html aegis-trace.html',
        "exit $?",
        "",
    ]
    return "\n".join(lines)
