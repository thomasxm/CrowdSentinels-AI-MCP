"""pfSense fixes (src/posture/remediation/pfsense_fix.py): a WAN rule disabled, HTTPS for the web
interface, SNMP off, SSH keys only, each through pfSense's own configuration code and each with an
undo. The fix and undo PHP run for real here (skipped without PHP), against a config.xml and stubs
of pfSense's config.inc that record what write_config() saved."""

from __future__ import annotations

import base64
import json
import os
import secrets
import shutil
import subprocess
from pathlib import Path

import pytest

from src.posture.remediation import pfsense_fix

IMAGE = "php:8.2-cli"
FACTS = Path(pfsense_fix.__file__).parents[1] / "ansible/playbooks/files/pfsense_fix_facts.php"
CONFIG = """<?xml version="1.0"?>
<pfsense><system><webgui><protocol>http</protocol><ssl-certref>5f1</ssl-certref></webgui>
<ssh><enable>enabled</enable></ssh><user><name>admin</name><uid>0</uid><authorizedkeys>c3NoLWVkMjU1MTk=</authorizedkeys></user></system>
<snmpd><enable/><rocommunity>public</rocommunity></snmpd>
<filter><rule><tracker>1700000001</tracker><type>pass</type><interface>wan</interface><descr>any</descr></rule>
<rule><tracker>1700000002</tracker><type>pass</type><interface>lan</interface></rule></filter></pfsense>
"""
STUBS = """<?php
$config = json_decode(file_get_contents(getenv('POSTURE_CONFIG_JSON')), true);
function write_config($why) { global $config; file_put_contents(getenv('POSTURE_SAVED'), json_encode($config)); }
function filter_configure() { file_put_contents(getenv('POSTURE_SAVED') . '.events', "filter\\n", FILE_APPEND); }
function send_event($e) { file_put_contents(getenv('POSTURE_SAVED') . '.events', "$e\\n", FILE_APPEND); }
function services_snmpd_configure() { file_put_contents(getenv('POSTURE_SAVED') . '.events', "snmp\\n", FILE_APPEND); }
"""
ARRAY = {"system": {"webgui": {"protocol": "http", "ssl-certref": "5f1"}, "ssh": {"enable": "enabled"}},
         "snmpd": {"enable": True, "rocommunity": "public"},
         "filter": {"rule": [{"tracker": "1700000001", "type": "pass", "interface": "wan"},
                             {"tracker": "1700000002", "type": "pass", "interface": "lan"}]}}  # fmt: skip


def _finding(rule: str, path: str) -> dict:
    return {"rule": {"id": rule}, "package": {"path": path}, "posture": {"fingerprint": secrets.token_hex(32)}}


def _sandbox(tmp_path: Path) -> dict[str, str]:
    """pfSense's files in the sandbox, each written once (a test changes them between runs)."""
    for name, text in (("config.xml", CONFIG), ("config.json", json.dumps(ARRAY)), ("config.inc", STUBS),
                       ("util.inc", "<?php\n"), ("filter.inc", "<?php\n"), ("services.inc", "<?php\n")):  # fmt: skip
        if not (tmp_path / name).exists():
            (tmp_path / name).write_text(text)
    return {"POSTURE_CONFIG_JSON": str(tmp_path / "config.json"), "POSTURE_SAVED": str(tmp_path / "saved.json"),
            "PATH": "/usr/bin:/bin"}  # fmt: skip


def _php(script: str, tmp_path: Path, *args: str) -> subprocess.CompletedProcess:
    """The script run by PHP 8.2 (with SimpleXML, as pfSense's), in a container with no network,
    pfSense's config.xml path pointing at the sandbox's copy."""
    if shutil.which("docker") is None:
        pytest.skip("docker is not installed")
    if subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True, check=False).returncode:
        pytest.skip(f"the {IMAGE} image is not here (docker pull {IMAGE})")
    env = _sandbox(tmp_path)
    script = script.replace("/cf/conf/config.xml", "/w/config.xml").replace("/var/db/crowdsentinel-posture", "/w/done")
    (tmp_path / "script.php").write_text(script)
    return subprocess.run(["docker", "run", "--rm", "--network", "none", "-v", f"{tmp_path}:/w", "-w", "/w",
                           "-e", "POSTURE_CONFIG_JSON=/w/config.json", "-e", "POSTURE_SAVED=/w/saved.json",
                           "--user", f"{os.getuid()}:{os.getgid()}", IMAGE, "php", "-d", "include_path=/w",
                           "/w/script.php", *args], capture_output=True, text=True, timeout=120, check=False)  # fmt: skip


@pytest.mark.container_runtime  # PHP with SimpleXML, as pfSense ships it
def test_the_check_reads_each_target_by_the_hosts_own_php(tmp_path):
    requests = [{"t": "rule", "n": 1}, {"t": "rule", "n": 9}, {"t": "webgui"}, {"t": "ssh"}, {"t": "snmp"}]
    ran = _php(FACTS.read_text(), tmp_path, base64.b64encode(json.dumps(requests).encode()).decode())
    rule, gone, webgui, ssh, snmp = json.loads(ran.stdout)["a"]
    assert len(rule["sha256"]) == 64 and rule["tracker"] == "1700000001" and not rule["disabled"]
    assert gone == {"ok": True, "exists": False}
    assert webgui == {"ok": True, "protocol": "http", "cert": True, "port": "", "antilockout": True}
    assert ssh["keys"] == 1 and ssh["enabled"] and snmp == {"ok": True, "enabled": True, "public": True}


@pytest.mark.container_runtime  # PHP with SimpleXML, as pfSense ships it
def test_each_fix_and_its_undo_through_pfsenses_own_config(tmp_path):
    findings = [_finding("network.wan_any_rule", "config.xml filter rule 1 (any)"), _finding("config.webgui_http", "config.xml webgui"),
                _finding("config.snmp_public", "config.xml snmpd"), _finding("config.ssh_password", "config.xml ssh"),
                _finding("access.default_password", "config.xml user admin")]  # fmt: skip
    notes: list[str] = []
    wanted, requests = pfsense_fix.intents(findings, notes)
    facts = json.loads(
        _php(FACTS.read_text(), tmp_path, base64.b64encode(json.dumps(requests).encode()).decode()).stdout
    )
    items = pfsense_fix.steps(wanted, facts["a"], notes)
    assert [s["op"] for s in items] == ["rule_off", "https", "snmp_off", "ssh_keys"]
    assert any("never chooses a password" in n for n in notes)
    fix, undo = pfsense_fix.scripts("plan-20261123T000000Z-0000abcd", "fw1", items)
    ran = _php(fix, tmp_path)
    assert ran.returncode == 0 and "posture: host fixes done" in ran.stdout, ran.stdout + ran.stderr
    saved = json.loads((tmp_path / "saved.json").read_text())
    assert saved["filter"]["rule"][0]["disabled"] is True and "disabled" not in saved["filter"]["rule"][1]
    assert saved["system"]["webgui"]["protocol"] == "https" and "enable" not in saved["snmpd"]
    assert saved["system"]["ssh"]["sshdkeyonly"] == "enabled"
    assert (tmp_path / "saved.json.events").read_text().split() == ["filter", "service", "restart", "webgui", "service",
                                                                     "restart", "sshd", "snmp"]  # fmt: skip
    (tmp_path / "config.json").write_text(json.dumps(saved))
    ran = _php(undo, tmp_path)
    assert ran.returncode == 0, ran.stdout + ran.stderr
    assert json.loads((tmp_path / "saved.json").read_text()) == {**ARRAY, "snmpd": {**ARRAY["snmpd"], "enable": True}}


@pytest.mark.container_runtime  # PHP with SimpleXML, as pfSense ships it
def test_a_rule_that_changed_since_the_plan_is_left_alone(tmp_path):
    items = [{"op": "rule_off", "index": 0, "sha256": "0" * 64, "tracker": "1700000001", "findings": []}]
    fix, _ = pfsense_fix.scripts("plan-20261123T000000Z-0000abcd", "fw1", items)
    ran = _php(fix, tmp_path)
    assert "skipped" in ran.stdout and not (tmp_path / "saved.json").exists()


def test_what_posture_will_not_risk_is_left_to_a_person():
    notes: list[str] = []
    wanted, _ = pfsense_fix.intents([_finding("network.wan_management", "config.xml webgui anti-lockout")], notes)
    assert wanted == [] and "lock you out" in notes[0]
    assert pfsense_fix.steps([{"op": "ssh_keys", "fp": "f", "ask": 0}], [{"ok": True, "enabled": True, "keyonly": "", "keys": 0}],
                             notes) == [] and "no administrator holds a key" in notes[-1]  # fmt: skip
    assert pfsense_fix.steps([{"op": "https", "fp": "f", "ask": 0}], [{"ok": True, "protocol": "http", "cert": False}],
                             notes) == [] and "no certificate" in notes[-1]  # fmt: skip


def _ruled(tmp_path):
    """The fix and undo of one WAN rule, as planned now."""
    findings = [_finding("network.wan_any_rule", "config.xml filter rule 1 (any)")]
    notes: list[str] = []
    wanted, requests = pfsense_fix.intents(findings, notes)
    facts = json.loads(
        _php(FACTS.read_text(), tmp_path, base64.b64encode(json.dumps(requests).encode()).decode()).stdout
    )
    return pfsense_fix.steps(
        wanted, facts["a"], notes, {("network.wan_any_rule", "config.xml filter rule 1 (any)")}
    ), notes


@pytest.mark.container_runtime  # PHP with SimpleXML, as pfSense ships it
def test_the_undo_reopens_only_what_the_fix_closed(tmp_path):
    items, _ = _ruled(tmp_path)
    (tmp_path / "config.json").write_text(json.dumps({**ARRAY, "filter": {"rule": [{**ARRAY["filter"]["rule"][0], "disabled": True},
                                                                                     ARRAY["filter"]["rule"][1]]}}))  # fmt: skip
    fix, undo = pfsense_fix.scripts("plan-20261123T000000Z-0000abcd", "fw1", items)
    (tmp_path / "config.xml").write_text(CONFIG.replace("<descr>any</descr>", "<descr>any</descr><disabled/>"))
    assert "skipped" in _php(fix, tmp_path).stdout, "an admin disabled it after the plan: the fix skips it"
    ran = _php(undo, tmp_path)
    assert "not as the fix left it" in ran.stdout and not (tmp_path / "saved.json").exists(), (
        "and the undo leaves it shut"
    )


@pytest.mark.container_runtime  # PHP with SimpleXML, as pfSense ships it
def test_a_rule_whose_tracker_differs_in_the_live_configuration_is_left_alone(tmp_path):
    items, _ = _ruled(tmp_path)
    moved = {**ARRAY, "filter": {"rule": [{**ARRAY["filter"]["rule"][1]}, {**ARRAY["filter"]["rule"][0]}]}}
    (tmp_path / "config.json").write_text(json.dumps(moved))  # config.cache out of step with config.xml
    fix, _ = pfsense_fix.scripts("plan-20261123T000000Z-0000abcd", "fw1", items)
    assert "skipped" in _php(fix, tmp_path).stdout and not (tmp_path / "saved.json").exists()


def test_a_rule_the_scan_no_longer_finds_there_is_not_planned():
    wanted = [
        {
            "op": "rule_off",
            "fp": "f",
            "n": 1,
            "rule": "network.wan_any_rule",
            "label": "config.xml filter rule 1 (any)",
            "ask": 0,
        }
    ]
    fact = [{"ok": True, "exists": True, "sha256": "a" * 64, "tracker": "1", "disabled": False}]
    notes: list[str] = []
    assert pfsense_fix.steps(wanted, fact, notes, set()) == [] and "re-scan" in notes[0]


def test_host_values_never_reach_the_php_and_odd_answers_are_notes():
    notes: list[str] = []
    hostile = [{"ok": True, "enabled": True, "keyonly": "'.`id`.'", "keys": 1}]
    assert (
        pfsense_fix.steps([{"op": "ssh_keys", "fp": "f", "ask": 0}], hostile, notes) == []
        and "not read safely" in notes[-1]
    )
    for odd in ([], None, 1, "x", [{"ok": True, "enabled": True, "keyonly": "", "keys": "9" * 5000}]):
        pfsense_fix.steps([{"op": "ssh_keys", "fp": "f", "ask": 0}], odd if isinstance(odd, list) else [odd], notes)
    assert pfsense_fix.steps([{"op": "rule_off", "fp": "f", "n": 1, "rule": "network.wan_any_rule", "label": "x", "ask": 0}],
                             [{"ok": True, "exists": True, "sha256": "a" * 64, "tracker": "", "disabled": False}],
                             notes) == [] and "no tracker" in notes[-1]  # fmt: skip
