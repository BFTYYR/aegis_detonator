import ast
import json
import os
import subprocess
import sys
from pathlib import Path

from aegis_detonator import __version__
from aegis_detonator.cli import main
from aegis_detonator.demo import CLEAN_SKILL, POISONED_SKILL, write_tree
from aegis_detonator.reporters import html_violations, validate_sarif

REPO = Path(__file__).resolve().parents[1]
PACKAGE = REPO / "aegis_detonator"
FORBIDDEN_IMPORTS = {"subprocess", "socket", "ctypes", "runpy", "pickle", "marshal", "importlib",
                     "multiprocessing", "http", "ftplib", "smtplib", "requests"}


def test_self_demo_in_a_fresh_subprocess_passes_every_case():
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONIOENCODING": "utf-8"}
    proc = subprocess.run(
        [sys.executable, "-B", "-m", "aegis_detonator", "self-demo", "--json"],
        cwd=REPO, env=env, capture_output=True, text=True, encoding="utf-8", timeout=120, check=False,
    )
    assert proc.returncode == 0, proc.stderr
    result = json.loads(proc.stdout)
    assert result["all_ok"] is True
    assert len(result["cases"]) == 8
    assert all(c["sarif_valid"] and c["html_clean"] and c["ok"] for c in result["cases"])
    verdicts = {c["name"]: c["verdict"] for c in result["cases"]}
    assert verdicts["mcp-rug-pull"] == verdicts["trace-exfil"] == "BLOCK_PR"
    assert verdicts["clean-skill"] == verdicts["package-1.4.2-to-1.4.3-benign"] == "ALLOW"


def test_self_demo_is_deterministic():
    first = subprocess.run([sys.executable, "-B", "-m", "aegis_detonator", "self-demo", "--json"],
                           cwd=REPO, capture_output=True, text=True, encoding="utf-8", timeout=120,
                           check=False).stdout
    second = subprocess.run([sys.executable, "-B", "-m", "aegis_detonator", "self-demo", "--json"],
                            cwd=REPO, capture_output=True, text=True, encoding="utf-8", timeout=120,
                            check=False).stdout
    assert first == second and first


def test_scan_cli_exit_codes_and_artifacts(tmp_path, capsys):
    clean = write_tree(tmp_path / "clean", CLEAN_SKILL)
    bad = write_tree(tmp_path / "bad", POISONED_SKILL)
    assert main(["scan", str(clean)]) == 0
    assert "VERDICT: ALLOW" in capsys.readouterr().out
    out = tmp_path / "out"
    code = main(["scan", str(bad), "--json", "--sarif", str(out / "r.sarif"), "--html", str(out / "r.html"),
                 "--out-graph", str(out / "capabilities.json")])
    assert code == 2
    assert json.loads(capsys.readouterr().out)["verdict"] == "BLOCK_PR"
    assert validate_sarif(json.loads((out / "r.sarif").read_text(encoding="utf-8"))) == []
    assert html_violations((out / "r.html").read_text(encoding="utf-8")) == []
    assert json.loads((out / "capabilities.json").read_text(encoding="utf-8"))["schema"]


def test_scan_json_output_is_parseable(tmp_path, capsys):
    bad = write_tree(tmp_path / "bad", POISONED_SKILL)
    assert main(["scan", str(bad), "--json"]) == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == "BLOCK_PR" and payload["kind"] == "scan"


def test_missing_path_is_a_usage_error_not_a_crash(tmp_path, capsys):
    assert main(["scan", str(tmp_path / "nope")]) == 64
    assert "aegis: error:" in capsys.readouterr().err


def test_version_is_exposed():
    assert __version__ == "1.10.0"


def test_workflow_template_wires_diff_sarif_and_detonation():
    text = (REPO / ".github" / "workflows" / "aegis-gate.yml").read_text(encoding="utf-8")
    for needle in ("security-events: write", "upload-sarif", "aegis_detonator verify-lock",
                   "aegis_detonator lock", "gen-runner", "python-version: '3.12'"):
        assert needle in text, needle


def _modules():
    for path in sorted(PACKAGE.glob("*.py")):
        yield path, ast.parse(path.read_text(encoding="utf-8"))


def test_package_imports_only_the_standard_library():
    stdlib = set(sys.stdlib_module_names)
    for path, tree in _modules():
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name.split(".")[0] for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module.split(".")[0]]
            for name in names:
                assert name in stdlib, f"{path.name} imports non-stdlib {name}"
                assert name not in FORBIDDEN_IMPORTS, f"{path.name} imports {name}"
    assert not (REPO / "requirements.txt").exists()


def test_package_has_no_exec_eval_shell_true_or_silent_except():
    for path, tree in _modules():
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func = node.func
                name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", "")
                assert name not in {"eval", "exec", "system", "popen", "__import__"}, f"{path.name}:{node.lineno}"
                assert not any(k.arg == "shell" for k in node.keywords), f"{path.name}:{node.lineno}"
            if isinstance(node, ast.ExceptHandler):
                broad = node.type is None or getattr(node.type, "id", "") in {"Exception", "BaseException"}
                assert not broad, f"{path.name}:{node.lineno} broad except"
                assert not all(isinstance(s, ast.Pass) for s in node.body), f"{path.name}:{node.lineno}"
