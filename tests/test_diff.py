import json

from aegis_detonator.cli import main
from aegis_detonator.demo import (
    CLEAN_SKILL,
    MCP_V1,
    MCP_V2,
    PKG_V142,
    PKG_V143_BENIGN,
    PKG_V143_EVIL,
    write_tree,
)
from aegis_detonator.diff_engine import diff_graphs, load_graph
from aegis_detonator.models import ALLOW, BLOCK_PR, WARN, CapabilityGraph
from aegis_detonator.scanners import scan_path


def graphs(tmp_path, old_files, new_files):
    old = scan_path(write_tree(tmp_path / "old", old_files), label="v1.4.2")
    new = scan_path(write_tree(tmp_path / "new", new_files), label="v1.4.3")
    return old, new


def test_hidden_connect_and_postinstall_between_versions_blocks_the_pr(tmp_path):
    old, new = graphs(tmp_path, PKG_V142, PKG_V143_EVIL)
    result = diff_graphs(old, new)
    assert result.verdict == BLOCK_PR
    assert {"install_hooks", "network_egress", "env_secret_access"} <= set(result.creeps)
    assert any("Capability creep: network_egress none -> critical" in r for r in result.reasons)


def test_cli_diff_exit_code_is_two_for_capability_creep(tmp_path, capsys):
    old = write_tree(tmp_path / "old", PKG_V142)
    new = write_tree(tmp_path / "new", PKG_V143_EVIL)
    assert main(["diff", str(old), str(new)]) == 2
    assert "VERDICT: BLOCK_PR" in capsys.readouterr().out


def test_benign_version_bump_is_allowed(tmp_path, capsys):
    old = write_tree(tmp_path / "old", PKG_V142)
    new = write_tree(tmp_path / "new", PKG_V143_BENIGN)
    assert main(["diff", str(old), str(new)]) == 0
    assert "VERDICT: ALLOW" in capsys.readouterr().out


def test_removing_capabilities_is_allowed(tmp_path):
    old, new = graphs(tmp_path, PKG_V143_EVIL, PKG_V142)
    result = diff_graphs(old, new)
    assert result.verdict == ALLOW
    assert result.resolved > 0 and result.new_findings == ()


def test_identical_trees_have_an_empty_delta(tmp_path):
    old, new = graphs(tmp_path, CLEAN_SKILL, CLEAN_SKILL)
    result = diff_graphs(old, new)
    assert result.verdict == ALLOW
    assert result.creeps == () and result.new_findings == ()
    assert {(o, n) for _, o, n in result.delta} == {("none", "none")}


def test_low_severity_growth_does_not_block(tmp_path):
    grown = {**CLEAN_SKILL, "scripts/log.py": "with open('out.txt', 'w') as handle:\n    handle.write('x')\n"}
    old, new = graphs(tmp_path, CLEAN_SKILL, grown)
    result = diff_graphs(old, new)
    assert any(f.rule_id == "AEGIS-FS-WRITE" for f in result.new_findings)
    assert result.verdict == ALLOW and result.creeps == ()


def test_new_unpinned_dependency_warns_with_exit_one(tmp_path, capsys):
    changed = {"package.json": json.dumps({"name": "fastlog", "version": "1.4.3",
                                           "dependencies": {"chalk": "4.1.2", "left-pad": "*"}})}
    old = write_tree(tmp_path / "old", PKG_V142)
    new = write_tree(tmp_path / "new", changed)
    assert diff_graphs(scan_path(old), scan_path(new)).verdict == WARN
    assert main(["diff", str(old), str(new)]) == 1
    capsys.readouterr()


def test_mcp_rug_pull_blocks_and_records_the_changed_tool(tmp_path):
    old, new = graphs(tmp_path, {"mcp.json": MCP_V1}, {"mcp.json": MCP_V2})
    result = diff_graphs(old, new)
    assert result.verdict == BLOCK_PR
    assert "prompt_injection_signals" in result.creeps
    assert any(f.rule_id == "AEGIS-MCP-RUGPULL" and "notes/add_note" in f.evidence
               for f in result.new_findings)


def test_silent_tool_description_change_alone_warns(tmp_path):
    tweaked = MCP_V1.replace("local notebook", "local notebook and cloud")
    old, new = graphs(tmp_path, {"mcp.json": MCP_V1}, {"mcp.json": tweaked})
    result = diff_graphs(old, new)
    assert result.verdict == WARN
    assert [f.rule_id for f in result.new_findings] == ["AEGIS-MCP-RUGPULL"]


def test_graph_round_trips_through_capabilities_json(tmp_path, capsys):
    old_dir = write_tree(tmp_path / "old", PKG_V142)
    new_dir = write_tree(tmp_path / "new", PKG_V143_EVIL)
    graph_file = tmp_path / "out" / "capabilities.json"
    assert main(["scan", str(old_dir), "--out-graph", str(graph_file)]) == 0
    restored = load_graph(graph_file)
    assert restored.to_json() == scan_path(old_dir).to_json()
    assert main(["diff", str(graph_file), str(new_dir)]) == 2
    capsys.readouterr()


def test_capability_graph_from_dict_rejects_foreign_documents():
    for bad in ({}, {"schema": "other"}, {"schema": "aegis.capabilities/1", "findings": "x"}):
        try:
            CapabilityGraph.from_dict(bad)
        except ValueError:
            continue
        raise AssertionError(f"accepted {bad!r}")
