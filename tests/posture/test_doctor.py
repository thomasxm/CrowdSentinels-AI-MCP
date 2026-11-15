"""`posture doctor`: readiness is reported per check, and an unsafe or incomplete setup is never 'ready'."""

from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone

import pytest

from src.posture.doctor import run_doctor
from src.posture.ledger import append_entry
from src.posture.service import ServiceContext

pytestmark = pytest.mark.skipif(
    sys.version_info < (3, 11), reason="posture extra needs Python >= 3.11 (ansible-core controller floor)"
)


def _checks(report):
    return {check["name"]: check for check in report["checks"]}


def test_empty_home_is_not_ready_and_says_why(posture_home):
    report = run_doctor(ServiceContext.from_env())
    checks = _checks(report)
    assert report["ready"] is False
    assert checks["scope"]["status"] == "fail"
    assert "missing" in checks["scope"]["detail"]
    assert checks["posture_config"]["status"] == "warn"
    assert checks["ansible_core"]["status"] == "ok"
    assert checks["ansible_inventory"]["status"] == "ok"
    assert checks["remediation"]["status"] == "ok"
    assert report["summary"]["fail"] >= 1


def test_configured_home_is_ready(configured_home):
    report = run_doctor(ServiceContext.from_env())
    assert report["ready"] is True, report


def test_expired_scope_fails(posture_home, write_yaml, make_scope):
    write_yaml(posture_home / "config" / "scope.yaml", make_scope(datetime.now(timezone.utc) - timedelta(days=90)))
    checks = _checks(run_doctor(ServiceContext.from_env()))
    assert checks["scope"]["status"] == "fail"
    assert "expired" in checks["scope"]["detail"]


def test_invalid_posture_config_fails(posture_home):
    path = posture_home / "config" / "posture.yaml"
    path.parent.mkdir(parents=True)
    path.write_text("config_version: 1\nunknown_section: {}\n")
    checks = _checks(run_doctor(ServiceContext.from_env()))
    assert checks["posture_config"]["status"] == "fail"


def test_missing_inventory_source_fails(configured_home, write_yaml, tmp_path):
    write_yaml(
        configured_home / "config" / "posture.yaml",
        {"config_version": 1, "inventory": {"sources": [str(tmp_path / "gone.yml")]}},
    )
    checks = _checks(run_doctor(ServiceContext.from_env()))
    assert checks["inventory_sources"]["status"] == "fail"


def test_tampered_ledger_fails(configured_home):
    ledger = configured_home / "state" / "ledger.jsonl"
    append_entry(ledger, actor="a", action="x", subject="s", detail={"n": 1})
    append_entry(ledger, actor="a", action="x", subject="s", detail={"n": 2})
    lines = ledger.read_text().splitlines()
    ledger.write_text(lines[1] + "\n")
    checks = _checks(run_doctor(ServiceContext.from_env()))
    assert checks["ledger"]["status"] == "fail"


def test_world_writable_home_fails(configured_home):
    configured_home.chmod(0o777)
    try:
        checks = _checks(run_doctor(ServiceContext.from_env()))
    finally:
        configured_home.chmod(0o700)
    assert checks["home"]["status"] == "fail"
