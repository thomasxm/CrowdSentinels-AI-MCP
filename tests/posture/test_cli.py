"""`crowdsentinel posture ...` run as a real subprocess (same style as tests/cli/test_cli_commands.py)."""

from __future__ import annotations

import argparse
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


# ── direct tests (CI policy: every public function named by a test) ──


def _filter_parser() -> argparse.ArgumentParser:
    from src.posture.cli import add_finding_filters

    parser = argparse.ArgumentParser(prog="findings list")
    add_finding_filters(parser)
    return parser


def test_add_finding_filters_adds_the_selection_flags_repeatable_where_documented():
    assert vars(_filter_parser().parse_args([])) == {
        "host": [], "layer": [], "state": None, "all_states": False, "severity": [], "issue": None, "scanner": None,
        "package": None, "conflict": False, "kev": False, "decision": [], "due_within": None}  # fmt: skip
    args = _filter_parser().parse_args(["--host", "web01", "--host", "db01", "--state", "new", "--state", "fixed",
                                        "--decision", "act", "--decision", "attend", "--due-within", "7", "--kev"])  # fmt: skip
    assert (args.host, args.state, args.decision, args.due_within, args.kev) == (
        ["web01", "db01"], ["new", "fixed"], ["act", "attend"], 7, True)  # fmt: skip


@pytest.mark.parametrize("argv, message", [
    (["--state", "new", "--all-states"], "--all-states: not allowed with argument --state"),
    (["--due-within", "soon"], "--due-within: invalid int value"),
])  # fmt: skip
def test_add_finding_filters_refuses_state_with_all_states_and_a_non_numeric_due_within(argv, message, capsys):
    with pytest.raises(SystemExit) as stopped:
        _filter_parser().parse_args(argv)
    assert stopped.value.code == 2 and message in capsys.readouterr().err


def test_finding_filters_turns_the_flags_into_validated_filters_and_risk_filters():
    from src.posture import service
    from src.posture.cli import finding_filters
    from src.posture.enrich.views import RiskFilters
    from src.posture.findings.store import Filters

    parser = _filter_parser()
    assert finding_filters(service, parser.parse_args([])) == (Filters(), RiskFilters()), "active states, no risk"
    args = parser.parse_args(["--host", " web01 ", "--layer", "config", "--state", "fixed", "--severity", "high",
                              "--issue", "CVE-2024-6387", "--scanner", "trivy", "--package", "openssh-server",
                              "--conflict", "--kev", "--decision", "ACT", "--due-within", "14"])  # fmt: skip
    filters, wanted = finding_filters(service, args, limit=10, offset=20)
    assert filters == Filters(hosts=("web01",), layers=("config",), states=("fixed",), severities=("high",),
                              issue="CVE-2024-6387", scanner="trivy", package="openssh-server", conflict_only=True,
                              limit=10, offset=20)  # fmt: skip
    assert wanted == RiskFilters(kev_only=True, decisions=("act",), due_within_days=14)
    assert finding_filters(service, parser.parse_args(["--all-states"]))[0].states == service.ALL_STATES


@pytest.mark.parametrize("argv, message", [
    (["--state", "gone"], "unknown state"),
    (["--layer", "kernel-ish"], "unknown layer"),
    (["--decision", "maybe"], "SSVC decision"),
    (["--due-within", "4000"], "due-within"),
])  # fmt: skip
def test_finding_filters_refuses_unknown_values_before_anything_is_read(argv, message):
    from src.posture import service
    from src.posture.cli import finding_filters
    from src.posture.errors import FindingsError

    with pytest.raises(FindingsError, match=message):
        finding_filters(service, _filter_parser().parse_args(argv))
