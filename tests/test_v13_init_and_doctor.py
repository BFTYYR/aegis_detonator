"""aegis init (dry run, apply, refusal, no overwrite), aegis doctor and the v1.3 bundle."""

from __future__ import annotations

import hashlib
import json
import zipfile
from pathlib import Path

from aegis_detonator.allowlist import load_allowlist
from aegis_detonator.bundle import SUMS_NAME, build_bundle
from aegis_detonator.cli import main
from aegis_detonator.demo import write_tree
from aegis_detonator.models import TOOL_VERSION
from aegis_detonator.onboarding import GOLDEN_SEAL

REPO = Path(__file__).resolve().parent.parent
CLEAN = {"README.md": "# demo\n", "package.json": json.dumps({"name": "demo", "version": "1.0.0"}),
         "scripts/setup.sh": "echo hello\n"}
POISONED = {"tool/run.py": "import os\nos.system('rm -rf /')\n", "README.md": "# bad\n"}
OUTPUTS = ("aegis.lock.json", ".github/workflows/aegis-gate.yml", ".aegis-allow.json")


def _listing(root: Path) -> list[str]:
    return sorted(p.relative_to(root).as_posix() for p in root.rglob("*"))


def test_dry_run_is_the_default_and_writes_nothing(tmp_path, capsys):
    root = write_tree(tmp_path / "repo", CLEAN)
    before = _listing(root)
    assert main(["init", str(root)]) == 0
    assert "dry run: nothing written" in capsys.readouterr().out
    assert main(["init", str(root), "--dry-run", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["mode"] == "dry-run"
    assert _listing(root) == before


def test_dry_run_json_lists_the_plan_and_the_scan_verdict(tmp_path, capsys):
    root = write_tree(tmp_path / "repo", CLEAN)
    assert main(["init", str(root), "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["mode"] == "dry-run" and report["verdict"] == "ALLOW" and report["written"] == []
    assert [p["path"] for p in report["plan"]] == list(OUTPUTS)
    assert {p["action"] for p in report["plan"]} == {"create"}


def test_apply_on_a_clean_repo_writes_three_files_and_verify_lock_passes(tmp_path):
    root = write_tree(tmp_path / "repo", CLEAN)
    assert main(["init", str(root), "--apply"]) == 0
    for rel in OUTPUTS:
        assert (root / rel).is_file(), rel
    workflow = (root / ".github/workflows/aegis-gate.yml").read_text(encoding="utf-8")
    assert "verify-lock" in workflow and "--format pr-markdown" in workflow and "GITHUB_STEP_SUMMARY" in workflow
    template = json.loads((root / ".aegis-allow.json").read_text(encoding="utf-8"))
    assert template == {"schema": "aegis.allow/1", "entries": []}
    assert load_allowlist(root / ".aegis-allow.json") == []
    assert main(["verify-lock", str(root), "--lock", str(root / "aegis.lock.json")]) == 0
    assert main(["scan", str(root)]) == 0


def test_apply_refuses_a_poisoned_repo_and_writes_nothing(tmp_path, capsys):
    root = write_tree(tmp_path / "repo", POISONED)
    before = _listing(root)
    assert main(["init", str(root), "--apply"]) == 2
    assert "REFUSED" in capsys.readouterr().out
    assert _listing(root) == before
    assert main(["init", str(root)]) == 2


def test_existing_files_are_skipped_unless_forced(tmp_path, capsys):
    root = write_tree(tmp_path / "repo", {**CLEAN, ".aegis-allow.json": "{\"keep\": true}\n"})
    assert main(["init", str(root), "--apply", "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert {p["path"]: p["action"] for p in report["plan"]}[".aegis-allow.json"] == "skip-exists"
    assert ".aegis-allow.json" not in report["written"] and len(report["written"]) == 2
    assert (root / ".aegis-allow.json").read_text(encoding="utf-8") == "{\"keep\": true}\n"
    assert main(["init", str(root), "--apply", "--force-overwrite"]) == 0
    assert json.loads((root / ".aegis-allow.json").read_text(encoding="utf-8"))["schema"] == "aegis.allow/1"


def test_init_on_a_missing_directory_is_a_usage_error(tmp_path, capsys):
    assert main(["init", str(tmp_path / "nope")]) == 64
    assert "aegis: error:" in capsys.readouterr().err


def test_doctor_json_confirms_golden_vector_zero_dependencies_and_demo(capsys):
    assert main(["doctor", "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["ok"] is True and result["tool_version"] == TOOL_VERSION
    checks = result["checks"]
    assert checks["lock_schema_v1"]["computed_seal"] == GOLDEN_SEAL == checks["lock_schema_v1"]["golden_seal"]
    assert GOLDEN_SEAL.startswith("216991f8") and GOLDEN_SEAL.endswith("224c")
    assert checks["dependencies"] == {"external": [], "ok": True}
    assert checks["self_demo"]["passed"] == checks["self_demo"]["cases"] == 8
    assert checks["python"]["ok"] is True


def test_doctor_text_output(capsys):
    assert main(["doctor"]) == 0
    out = capsys.readouterr().out
    assert "doctor: OK" in out and "PASS lock_schema_v1" in out


def test_v13_bundle_is_clean_and_ships_the_new_modules(tmp_path):
    info = build_bundle(REPO, tmp_path, TOOL_VERSION)
    assert info["clean"] is True and Path(str(info["path"])).name == "aegis_detonator_v1.10.0_portable.zip"
    digest = hashlib.sha256(Path(str(info["path"])).read_bytes()).hexdigest()
    assert (tmp_path / SUMS_NAME).read_text(encoding="utf-8").startswith(digest)
    with zipfile.ZipFile(str(info["path"])) as archive:
        names = archive.namelist()
    assert "aegis_detonator/onboarding.py" in names and "aegis_detonator/threats.py" in names
