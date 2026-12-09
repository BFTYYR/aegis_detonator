import pytest

from aegis_detonator.cli import main
from aegis_detonator.demo import TRACE_CLEAN, TRACE_EXFIL
from aegis_detonator.models import ALLOW, BLOCK_PR, WARN
from aegis_detonator.trace_replay import (
    egress_severity,
    parse_trace,
    render_runner_script,
    trace_to_graph,
)


def rules(graph):
    return {f.rule_id for f in graph.findings}


def test_parse_trace_reads_pid_timestamp_and_return_value():
    events = parse_trace(TRACE_EXFIL)
    assert [e.syscall for e in events] == ["execve", "openat", "connect"]
    assert [e.line for e in events] == [1, 2, 3]
    assert events[1].ret == "3" and events[2].ret == "-1"


def test_ssh_key_read_plus_connect_is_blocked_as_an_exfil_chain():
    graph = trace_to_graph(TRACE_EXFIL, label="demo")
    assert graph.verdict == BLOCK_PR
    assert {"AEGIS-TRACE-SENSITIVE-READ", "AEGIS-TRACE-CONNECT", "AEGIS-EXFIL-CHAIN"} <= rules(graph)
    evidence = {f.evidence for f in graph.findings}
    assert "connect 198.51.100.7:443" in evidence
    assert "/home/u/.ssh/id_rsa" in evidence


def test_loopback_and_ordinary_reads_are_allowed():
    graph = trace_to_graph(TRACE_CLEAN)
    assert graph.verdict == ALLOW
    assert not graph.capabilities["network_egress"]


def test_private_range_egress_is_medium_and_warns():
    line = 'connect(3, {sa_family=AF_INET, sin_port=htons(80), sin_addr=inet_addr("10.0.0.5")}, 16) = 0\n'
    graph = trace_to_graph(line)
    assert graph.verdict == WARN
    assert graph.max_severity("network_egress") == "medium"


def test_test_net_documentation_range_is_not_treated_as_private():
    assert egress_severity("198.51.100.7") == "high"
    assert egress_severity("127.0.0.1") is None
    assert egress_severity("::1") is None
    assert egress_severity("192.168.1.2") == "medium"


def test_unfinished_pid_prefixed_connect_is_still_captured():
    line = (
        '[pid    99] connect(3, {sa_family=AF_INET, sin_port=htons(443), '
        'sin_addr=inet_addr("203.0.113.9")}, 16 <unfinished ...>\n'
    )
    graph = trace_to_graph(line)
    assert [f.evidence for f in graph.findings] == ["connect 203.0.113.9:443"]


def test_ipv6_connect_is_parsed():
    line = (
        'connect(5, {sa_family=AF_INET6, sin6_port=htons(443), sin6_flowinfo=htonl(0), '
        'inet_pton(AF_INET6, "2001:db8::1", &sin6_addr), sin6_scope_id=0}, 28) = -1 ENETUNREACH\n'
    )
    assert [f.evidence for f in trace_to_graph(line).findings] == ["connect 2001:db8::1:443"]


def test_sendto_with_address_counts_and_without_does_not():
    with_addr = (
        'sendto(5, "x", 1, 0, {sa_family=AF_INET, sin_port=htons(53), '
        'sin_addr=inet_addr("203.0.113.9")}, 16) = 1\n'
    )
    assert rules(trace_to_graph(with_addr)) == {"AEGIS-TRACE-SENDTO"}
    assert trace_to_graph('sendto(5, "x", 1, 0, NULL, 0) = 1\n').findings == []


def test_environ_read_persistence_write_and_tmp_dropper():
    text = (
        'openat(AT_FDCWD, "/proc/self/environ", O_RDONLY) = 3\n'
        'openat(AT_FDCWD, "/home/u/.bashrc", O_WRONLY|O_APPEND) = 4\n'
        'execve("/tmp/.cache/payload", ["payload"], 0x0 /* 5 vars */) = 0\n'
    )
    assert rules(trace_to_graph(text)) == {
        "AEGIS-TRACE-ENVIRON", "AEGIS-TRACE-PERSIST", "AEGIS-TRACE-EXEC-TMP"}


def test_noise_is_ignored():
    text = (
        'execve("/usr/bin/ls", ["ls"], 0x0 /* 5 vars */) = -1 ENOENT (No such file or directory)\n'
        'openat(AT_FDCWD, "/tmp/work.txt", O_WRONLY|O_CREAT) = 3\n'
        "+++ exited with 0 +++\n"
        "--- SIGCHLD {si_signo=SIGCHLD} ---\n"
    )
    assert trace_to_graph(text).findings == []


def test_runner_script_quotes_hostile_arguments_and_uses_rootless_isolation():
    script = render_runner_script(["python", "x.py; rm -rf /", "$(id)"])
    assert "'x.py; rm -rf /'" in script and "'$(id)'" in script
    for needle in ("unshare --user --map-root-user --net --pid", "strace -f -qq", "execve,openat,connect,sendto",
                   "timeout --foreground 60", "replay-trace"):
        assert needle in script
    assert script.startswith("#!/bin/sh\n") and "\r" not in script


def test_runner_requires_a_command():
    with pytest.raises(ValueError) as excinfo:
        render_runner_script([])
    assert "command" in str(excinfo.value)


def test_gen_runner_cli_writes_lf_file(tmp_path, capsys):
    out = tmp_path / "run" / "detonate.sh"
    assert main(["gen-runner", "--out", str(out), "--", "npm", "install"]) == 0
    data = out.read_bytes()
    assert b"\r" not in data and data.rstrip().endswith(b"exit $?")
    assert b"  npm install\n" in data
    capsys.readouterr()


def test_replay_trace_cli_exit_codes_and_baseline(tmp_path, capsys):
    bad = tmp_path / "bad.log"
    good = tmp_path / "good.log"
    bad.write_text(TRACE_EXFIL, encoding="utf-8")
    good.write_text(TRACE_CLEAN, encoding="utf-8")
    assert main(["replay-trace", str(bad)]) == 2
    assert main(["replay-trace", str(good)]) == 0
    graph_file = tmp_path / "capabilities.json"
    graph_file.write_text(trace_to_graph(TRACE_CLEAN).to_json(), encoding="utf-8")
    assert main(["replay-trace", str(bad), "--baseline", str(graph_file)]) == 2
    capsys.readouterr()
