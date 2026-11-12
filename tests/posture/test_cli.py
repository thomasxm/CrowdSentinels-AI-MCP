"""`crowdsentinel posture ...` run as a real subprocess (same style as tests/cli/test_cli_commands.py)."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(
    sys.version_info < (3, 11), reason="posture extra needs Python >= 3.11 (ansible-core controller floor)"
)

REPO_ROOT = Path(__file__).resolve().parents[2]
SECRET_FIXTURE_VALUE = "never-exposed-fixture-value"


def run_cli(home: Path, *args: str, timeout: int = 120) -> subprocess.CompletedProcess:
    script = f"import sys; sys.argv = ['crowdsentinel'] + {list(args)!r}; from src.cli.main import main; main()"
    env = {**os.environ, "CROWDSENTINEL_POSTURE_HOME": str(home)}
    return subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, timeout=timeout, env=env, cwd=REPO_ROOT
    )


@pytest.fixture
def live_scope_file(tmp_path, write_yaml, make_scope):
    return write_yaml(tmp_path / "incoming" / "scope.yaml", make_scope(datetime.now(timezone.utc)))


def test_doctor_on_empty_home_exits_1_and_reports_missing_scope(posture_home):
    result = run_cli(posture_home, "posture", "doctor", "-o", "json")
    assert result.returncode == 1, result.stderr
    report = json.loads(result.stdout)
    assert report["ready"] is False
    assert {c["name"]: c["status"] for c in report["checks"]}["scope"] == "fail"


def test_scope_import_is_idempotent_and_ledgered(posture_home, live_scope_file):
    first = run_cli(posture_home, "posture", "scope", "import", str(live_scope_file), "-o", "json")
    assert first.returncode == 0, first.stderr
    assert json.loads(first.stdout)["status"] == "imported"
    second = run_cli(posture_home, "posture", "scope", "import", str(live_scope_file), "-o", "json")
    assert second.returncode == 0, second.stderr
    assert json.loads(second.stdout)["status"] == "unchanged"
    ledger_lines = (posture_home / "state" / "ledger.jsonl").read_text().splitlines()
    assert len(ledger_lines) == 1
    assert stat.S_IMODE((posture_home / "config" / "scope.yaml").stat().st_mode) == 0o600


def test_scope_import_refuses_expired_scope(posture_home, tmp_path, write_yaml, make_scope):
    expired = write_yaml(tmp_path / "old.yaml", make_scope(datetime.now(timezone.utc) - timedelta(days=90)))
    result = run_cli(posture_home, "posture", "scope", "import", str(expired))
    assert result.returncode == 2
    assert "expired" in result.stderr
    assert not (posture_home / "config" / "scope.yaml").exists()


def test_scope_import_refuses_invalid_scope(posture_home, tmp_path, write_yaml, make_scope):
    broad = write_yaml(
        tmp_path / "broad.yaml", make_scope(datetime.now(timezone.utc), include={"cidrs": ["0.0.0.0/0"]})
    )
    result = run_cli(posture_home, "posture", "scope", "import", str(broad))
    assert result.returncode == 2
    assert "include" in result.stderr


def test_scope_import_refuses_when_ledger_is_damaged(posture_home, live_scope_file):
    ledger = posture_home / "state" / "ledger.jsonl"
    ledger.parent.mkdir(mode=0o700)
    ledger.write_text("{not json\n")
    result = run_cli(posture_home, "posture", "scope", "import", str(live_scope_file))
    assert result.returncode == 2
    assert "ledger damaged" in result.stderr
    assert not (posture_home / "config" / "scope.yaml").exists(), "a scope must never be installed unrecorded"


def test_inventory_resolve_refuses_out_of_scope_hosts(configured_home):
    result = run_cli(configured_home, "posture", "inventory", "resolve", "group:linux", "-o", "json")
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)
    assert [h["name"] for h in data["in_scope"]] == ["web01.corp.example"]
    refused = {r["name"]: r["reasons"] for r in data["refused"]}
    assert refused["plc01.corp.example"] == ["asset_class_excluded:ot_ics"]
    assert refused["ext01.example.net"] == ["not_included"]
    assert SECRET_FIXTURE_VALUE not in result.stdout + result.stderr


def test_invalid_selector_exits_2(configured_home):
    result = run_cli(configured_home, "posture", "inventory", "resolve", "group:../../etc")
    assert result.returncode == 2
    assert "selector" in result.stderr


@pytest.mark.parametrize("fmt", ["json", "table", "summary"])
@pytest.mark.parametrize(
    "command",
    [("posture", "doctor"), ("posture", "scope", "show"), ("posture", "inventory", "resolve", "all")],
)
def test_every_output_format_renders(configured_home, command, fmt):
    result = run_cli(configured_home, *command, "-o", fmt)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip()
    if fmt == "json":
        json.loads(result.stdout)
    assert SECRET_FIXTURE_VALUE not in result.stdout


def test_posture_without_subcommand_prints_help(posture_home):
    result = run_cli(posture_home, "posture")
    assert result.returncode == 0
    assert "doctor" in result.stdout


def test_ir_cli_still_lists_its_commands(posture_home):
    result = run_cli(posture_home, "--help")
    assert result.returncode == 0
    assert "hunt" in result.stdout and "posture" in result.stdout
