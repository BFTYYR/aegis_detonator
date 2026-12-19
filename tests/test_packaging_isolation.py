"""Phase 1: offline wheel build, isolated site-packages, and clean-CWD CLI verification."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from aegis_detonator import __version__

REPO = Path(__file__).resolve().parents[1]


def _clean_env(extra_path: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
    env["PYTHONPATH"] = str(extra_path)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def _run(args: list[str], cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def _build_offline_wheel(outdir: Path) -> Path:
    pytest.importorskip("build")
    proc = subprocess.run(
        [
            sys.executable,
            "-B",
            "-m",
            "build",
            "--wheel",
            "--no-isolation",
            "--skip-dependency-check",
            "--outdir",
            str(outdir),
            str(REPO),
        ],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert proc.returncode == 0, f"wheel build failed:\n{proc.stdout}\n{proc.stderr}"
    wheels = list(outdir.glob("aegis_detonator-*.whl"))
    assert len(wheels) == 1
    return wheels[0]


def test_offline_wheel_runs_from_isolated_site_and_clean_cwd(tmp_path: Path) -> None:
    wheel_dir = tmp_path / "wheelhouse"
    wheel_dir.mkdir()
    wheel = _build_offline_wheel(wheel_dir)

    isolated_site = tmp_path / "isolated_site"
    isolated_site.mkdir()
    with zipfile.ZipFile(wheel, "r") as zf:
        zf.extractall(isolated_site)

    clean_cwd = tmp_path / "clean_cwd"
    clean_cwd.mkdir()
    env = _clean_env(isolated_site)

    probe_code = "import aegis_detonator, pathlib; print(pathlib.Path(aegis_detonator.__file__).resolve())"
    probe = _run(["-c", probe_code], clean_cwd, env)
    assert probe.returncode == 0, f"{probe.stdout}\n{probe.stderr}"
    assert Path(probe.stdout.strip()).is_relative_to(isolated_site.resolve()), probe.stdout

    ver = _run(["-m", "aegis_detonator", "--version"], clean_cwd, env)
    assert ver.returncode == 0 and __version__ in ver.stdout

    doc = _run(["-m", "aegis_detonator", "doctor", "--json"], clean_cwd, env)
    assert doc.returncode == 0, f"{doc.stdout}\n{doc.stderr}"
    doctor = json.loads(doc.stdout)
    assert doctor["ok"] is True
    assert doctor["checks"]["dependencies"]["external"] == []

    demo = _run(["-m", "aegis_detonator", "self-demo", "--json"], clean_cwd, env)
    assert demo.returncode == 0, f"{demo.stdout}\n{demo.stderr}"
    assert json.loads(demo.stdout)["all_ok"] is True

    sample = tmp_path / "clean_fixture"
    sample.mkdir()
    (sample / "hello.py").write_text("def greet(name: str) -> str:\n    return f'hello {name}'\n", encoding="utf-8")
    scan = _run(["-m", "aegis_detonator", "scan", str(sample), "--json"], clean_cwd, env)
    assert scan.returncode == 0, f"{scan.stdout}\n{scan.stderr}"
    assert json.loads(scan.stdout)["verdict"] == "ALLOW"
