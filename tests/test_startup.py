"""Run Makefile startup with a fake Compose CLI; no containers are started."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
GIT_BIN = Path(os.environ.get("PROGRAMFILES", "C:/Program Files")) / "Git/usr/bin"
BASH = str(GIT_BIN / "bash.exe") if os.name == "nt" else shutil.which("bash")
MAKE = shutil.which("make")
pytestmark = pytest.mark.skipif(
    not (BASH and Path(BASH).is_file() and MAKE), reason="Bash and GNU make required"
)


def _startup(tmp_path: Path, target="up", *, import_failure=False, wait_failure=False):
    shutil.copyfile(ROOT / "Makefile", tmp_path / "Makefile")
    (tmp_path / ".env").write_text("# existing settings\nDASHBOARDS_PORT=7777\n", encoding="utf-8")
    (tmp_path / "compose_stub.sh").write_text(
        "#!/usr/bin/env bash\n"
        'printf "%s\\n" "$*" >> calls.txt\n'
        'if [[ "$*" == "run --rm --no-deps dashboards-import" && "$MOCK_IMPORT_FAIL" == 1 ]]; then exit 7; fi\n'
        'if [[ "$*" == *"--wait --wait-timeout"* && "$MOCK_WAIT_FAIL" == 1 ]]; then exit 8; fi\n',
        encoding="utf-8",
        newline="\n",
    )
    env = dict(
        os.environ,
        MOCK_IMPORT_FAIL=str(int(import_failure)),
        MOCK_WAIT_FAIL=str(int(wait_failure)),
    )
    if os.name == "nt":
        env["PATH"] = str(GIT_BIN) + os.pathsep + env["PATH"]
        env["MSYSTEM"] = "MINGW64"
    result = subprocess.run(
        [
            MAKE,
            "--no-print-directory",
            target,
            "COMPOSE=bash ./compose_stub.sh",
            f"SHELL={BASH}",
            "WAIT_TIMEOUT=17",
        ],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    calls = (tmp_path / "calls.txt").read_text(encoding="utf-8").splitlines()
    assert (tmp_path / ".env").read_text(
        encoding="utf-8"
    ) == "# existing settings\nDASHBOARDS_PORT=7777\n"
    return result, calls


def test_default_startup_stays_local_and_waits_before_import(tmp_path: Path) -> None:
    result, calls = _startup(tmp_path)
    assert result.returncode == 0, result.stdout + result.stderr
    assert len(calls) == 3
    assert calls[0].startswith("--profile demo up ")
    assert "--wait --wait-timeout 17" in calls[0]
    assert calls[1] == "run --rm --no-deps dashboards-import"
    assert calls[2] == "port opensearch-dashboards 5601"
    assert not any("gateway" in call or "--profile remote" in call for call in calls)


def test_remote_startup_explicitly_enables_gateway_after_local_setup(tmp_path: Path) -> None:
    result, calls = _startup(tmp_path, "remote")
    assert result.returncode == 0, result.stdout + result.stderr
    gateway = "--profile remote up -d --build gateway"
    assert gateway in calls
    assert calls.index("run --rm --no-deps dashboards-import") < calls.index(gateway)


def test_import_failure_prevents_success_output_and_remote_startup(tmp_path: Path) -> None:
    result, calls = _startup(tmp_path, "remote", import_failure=True)
    assert result.returncode != 0
    assert not any("gateway" in call for call in calls)
    assert "Local dashboard address:" not in result.stdout


def test_failed_health_wait_prevents_import(tmp_path: Path) -> None:
    result, calls = _startup(tmp_path, wait_failure=True)
    assert result.returncode != 0
    assert len(calls) == 1
    assert "Local dashboard address:" not in result.stdout
