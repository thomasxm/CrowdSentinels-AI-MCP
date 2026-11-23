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
from types import SimpleNamespace

import pytest

from src.posture.remediation import pfsense_fix

IMAGE = "php:8.2-cli"
FILES = Path(pfsense_fix.__file__).parents[1] / "ansible/playbooks/files"
FACTS = FILES / "pfsense_fix_facts.php"
READER = FILES / "pfsense_facts.php"
WAN_RULE = ("<rule><tracker>1700000001</tracker><type>pass</type><interface>wan</interface><ipprotocol>inet</ipprotocol>"
            "<source><any/></source><destination><any/></destination><descr>any</descr></rule>")  # fmt: skip
CONFIG = f"""<?xml version="1.0"?>
<pfsense><system><webgui><protocol>http</protocol><ssl-certref>5f1</ssl-certref></webgui>
<ssh><enable>enabled</enable></ssh>
<group><name>admins</name><member>0</member><member>2000</member><priv>page-all</priv></group>
<user><name>admin</name><uid>0</uid><authorizedkeys>c3NoLWVkMjU1MTk=</authorizedkeys></user>
<user><name>ops</name><uid>2000</uid><authorizedkeys>c3NoLWVkMjU1MTk=</authorizedkeys></user>
<user><name>viewer</name><uid>2001</uid><authorizedkeys>c3NoLWVkMjU1MTk=</authorizedkeys></user></system>
<interfaces><wan><if>em0</if></wan><lan><if>em1</if></lan></interfaces>
<snmpd><enable/><rocommunity>public</rocommunity></snmpd>
<filter>{WAN_RULE}
<rule><tracker>1700000002</tracker><type>pass</type><interface>lan</interface></rule></filter></pfsense>
"""
# pfSense's config.inc as far as the scripts use it: $config parsed from config.xml as pfSense's
# xmlparse does (an empty element is ""; rules, users, groups are lists), write_config() writing it
# back (a flag set to true becomes <x></x>) and parsing it again
STUBS = """<?php
const CS_LISTS = ['rule', 'user', 'group', 'member', 'priv'];
function cs_parse($node) {
    if (count($node->children()) === 0) { return (string)$node; }
    $out = [];
    foreach ($node->children() as $name => $child) {
        if (in_array($name, CS_LISTS, true)) { $out[$name][] = cs_parse($child); } else { $out[$name] = cs_parse($child); }
    }
    return $out;
}
function cs_xml($name, $v) {
    if (is_array($v) && array_is_list($v) && in_array($name, CS_LISTS, true)) {
        return implode('', array_map(fn($x) => cs_xml($name, $x), $v));
    }
    if (is_array($v)) { $in = ''; foreach ($v as $k => $x) { $in .= cs_xml($k, $x); } return "<$name>$in</$name>"; }
    return "<$name>" . ($v === true ? '' : htmlspecialchars((string)$v)) . "</$name>";
}
$config = file_exists('/w/cache.json') ? json_decode(file_get_contents('/w/cache.json'), true)
    : cs_parse(simplexml_load_file('/w/config.xml'));
function write_config($why) {
    global $config;
    if (file_exists('/w/fail-save')) { return -1; }
    file_put_contents('/w/config.xml', "<?xml version=\\"1.0\\"?>\\n" . cs_xml('pfsense', $config));
    $config = cs_parse(simplexml_load_file('/w/config.xml'));
    file_put_contents('/w/saved.json', json_encode($config));
    return $config;
}
function filter_configure() { file_put_contents('/w/events', "filter\\n", FILE_APPEND); }
function send_event($e) { file_put_contents('/w/events', "$e\\n", FILE_APPEND); }
function services_snmpd_configure() { file_put_contents('/w/events', "snmp\\n", FILE_APPEND); }
"""
INTERFACES = (
    "<?php\nfunction get_real_interface($i, $f = 'all') { return ['wan' => 'em0', 'lan' => 'em1'][$i] ?? ''; }\n"
)
ROUTE = ("#!/bin/sh\ncase \"$3\" in 198.51.100.7) echo '  interface: em0';; 198.51.100.9) echo '  interface: ovpns1';; 198.51.100.11) echo '  interface: tailscale0';;\n"
         "*) echo '  interface: em1';; esac\n")  # fmt: skip
# sudo clears SSH_CONNECTION: the script finds it in a process above it (ps, procstat -e)
PS = '#!/bin/sh\n[ "$4" = 4242 ] && echo 1 || echo 4242\n'
PROCSTAT = "#!/bin/sh\nprintf '  PID COMM ENVIRONMENT\\n 4242 sudo PATH=/bin %s USER=patch\\n' \"$(cat /w/parent-env 2>/dev/null)\"\n"
IFCONFIG = ("#!/bin/sh\ncase \"$1\" in em0) echo '\tinet 203.0.113.1 netmask 0xffffff00';;\n"
            "em1) echo '\tinet 192.0.2.1 netmask 0xffffff00';; *) exit 1;; esac\n")  # fmt: skip
LAN = "192.0.2.50 50000 192.0.2.1 22"  # posture's SSH session, from the LAN side
WAN = "198.51.100.7 50000 203.0.113.1 22"  # ... from outside, through the WAN
PLAN = "plan-20261123T000000Z-0000abcd"
ARRAY = {"system": {"webgui": {"protocol": "http", "ssl-certref": "5f1"}, "ssh": {"enable": "enabled"}},
         "snmpd": {"enable": "", "rocommunity": "public"}}  # fmt: skip


def _finding(rule: str, path: str) -> dict:
    return {"rule": {"id": rule}, "package": {"path": path}, "posture": {"fingerprint": secrets.token_hex(32)}}


def _sandbox(tmp_path: Path) -> None:
    """pfSense's files in the sandbox, each written once (a test changes them between runs)."""
    for name, text in (("config.xml", CONFIG), ("config.inc", STUBS), ("interfaces.inc", INTERFACES),
                       ("util.inc", "<?php\n"), ("filter.inc", "<?php\n"), ("services.inc", "<?php\n"),
                       ("route", ROUTE), ("ifconfig", IFCONFIG), ("ps", PS), ("procstat", PROCSTAT)):  # fmt: skip
        if not (tmp_path / name).exists():
            (tmp_path / name).write_text(text)
    for name in ("route", "ifconfig", "ps", "procstat"):
        (tmp_path / name).chmod(0o755)


def _php(script: str, tmp_path: Path, *args: str, session: str = LAN) -> subprocess.CompletedProcess:
    """The script run by PHP 8.2 (with SimpleXML, as pfSense's), in a container with no network,
    pfSense's paths pointing into the sandbox."""
    if shutil.which("docker") is None:
        pytest.skip("docker is not installed")
    if subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True, check=False).returncode:
        pytest.skip(f"the {IMAGE} image is not here (docker pull {IMAGE})")
    _sandbox(tmp_path)
    for real, here in (("/cf/conf/", "/w/"), ("/sbin/route", "/w/route"), ("/sbin/ifconfig", "/w/ifconfig"),
                       ("/bin/ps", "/w/ps"), ("/usr/bin/procstat", "/w/procstat")):  # fmt: skip
        script = script.replace(real, here)
    (tmp_path / "script.php").write_text(script)
    return subprocess.run(["docker", "run", "--rm", "--init", "--network", "none", "-v", f"{tmp_path}:/w", "-w", "/w",
                           "-e", f"SSH_CONNECTION={session}", "--user", f"{os.getuid()}:{os.getgid()}", IMAGE,
                           "php", "-d", "include_path=/w", "/w/script.php", *args],
                          capture_output=True, text=True, timeout=120, check=False)  # fmt: skip


def _saved(tmp_path: Path) -> dict:
    return json.loads((tmp_path / "saved.json").read_text())


@pytest.mark.container_runtime  # PHP with SimpleXML, as pfSense ships it
def test_the_check_reads_each_target_by_the_hosts_own_php(tmp_path):
    requests = [{"t": "rule", "n": 1}, {"t": "rule", "n": 9}, {"t": "webgui"}, {"t": "ssh"}, {"t": "snmp"}]
    ran = _php(FACTS.read_text(), tmp_path, base64.b64encode(json.dumps(requests).encode()).decode())
    rule, gone, webgui, ssh, snmp = json.loads(ran.stdout)["a"]
    assert len(rule["sha256"]) == 64 and rule["tracker"] == "1700000001" and not rule["disabled"]
    assert gone == {"ok": True, "exists": False}
    assert webgui == {"ok": True, "protocol": "http", "cert": True, "port": "", "antilockout": True}
    assert ssh["keys"] == 2, "admin (uid 0) and ops (a member of a page-all group); never viewer"
    assert ssh["enabled"] and snmp == {"ok": True, "enabled": True, "public": True}


def _planned(tmp_path: Path, findings: list[dict], monkeypatch) -> tuple[list[dict], list[str]]:
    """The plan's steps through `_facts`: both readers run by PHP, the WAN rules judged again by the
    pfSense check's own code."""
    notes: list[str] = []
    wanted, requests = pfsense_fix.intents(findings, notes)
    facts = _php(FACTS.read_text(), tmp_path, base64.b64encode(json.dumps(requests).encode()).decode()).stdout
    reader = _php(READER.read_text(), tmp_path).stdout
    run = SimpleNamespace(hosts=[SimpleNamespace(host="fw1", status="ok")], unexpected_hosts=(),
                          outputs={"fw1": {"facts": {"stdout": facts}, "pfsense": {"stdout": reader}}})  # fmt: skip
    monkeypatch.setattr(pfsense_fix, "_recorded_run", lambda *a, **k: (run, None))
    host = SimpleNamespace(name="fw1", host_id="fw1")
    answers, now = pfsense_fix._facts(None, None, (host,), "tester", {"fw1": requests})["fw1"]
    return pfsense_fix.steps(wanted, answers, notes, now), notes


ALL = [("network.wan_any_rule", "config.xml filter rule 1 (any)"), ("config.webgui_http", "config.xml webgui"),
       ("config.snmp_public", "config.xml snmpd"), ("config.ssh_password", "config.xml ssh"),
       ("access.default_password", "config.xml user admin")]  # fmt: skip


@pytest.mark.container_runtime  # PHP with SimpleXML, as pfSense ships it
def test_each_fix_and_its_undo_through_pfsenses_own_config(tmp_path, monkeypatch):
    items, notes = _planned(tmp_path, [_finding(*f) for f in ALL], monkeypatch)
    assert [s["op"] for s in items] == ["rule_off", "https", "snmp_off", "ssh_keys"]
    assert any("never chooses a password" in n for n in notes)
    fix, undo = pfsense_fix.scripts(PLAN, "fw1", items)
    ran = _php(fix, tmp_path)
    assert ran.returncode == 0 and "posture: host fixes done" in ran.stdout, ran.stdout + ran.stderr
    saved = _saved(tmp_path)
    assert saved["filter"]["rule"][0]["disabled"] == "" and "disabled" not in saved["filter"]["rule"][1], (
        "pfSense reads its saved flag back as an empty string")  # fmt: skip
    assert saved["system"]["webgui"]["protocol"] == "https" and "enable" not in saved["snmpd"]
    assert saved["system"]["ssh"]["sshdkeyonly"] == "enabled"
    assert (tmp_path / "events").read_text().split() == ["filter", "service", "restart", "webgui", "service",
                                                         "restart", "sshd", "snmp"]  # fmt: skip
    ran = _php(undo, tmp_path)
    assert ran.returncode == 0 and ran.stdout.count(" done ") == 4, ran.stdout + ran.stderr
    saved = _saved(tmp_path)
    assert "disabled" not in saved["filter"]["rule"][0] and saved["system"]["webgui"]["protocol"] == "http"
    assert saved["snmpd"] == ARRAY["snmpd"] and "sshdkeyonly" not in saved["system"]["ssh"]


@pytest.mark.container_runtime  # PHP with SimpleXML, as pfSense ships it
@pytest.mark.parametrize(
    "session",
    [WAN, "198.51.100.7 50000 192.0.2.1 22", "198.51.100.9 50000 192.0.2.1 22", "198.51.100.11 50000 192.0.2.1 22", ""],
    ids=["wan", "routed-in-by-wan", "through-a-vpn-tunnel", "through-an-unassigned-interface", "unknown"],
)
def test_a_rule_on_the_interface_posture_comes_in_on_is_never_disabled(tmp_path, monkeypatch, session):
    items, _ = _planned(tmp_path, [_finding(*ALL[0])], monkeypatch)
    ran = _php(pfsense_fix.scripts(PLAN, "fw1", items)[0], tmp_path, session=session)
    assert "posture's own session comes in on this rule's interface" in ran.stdout
    assert not (tmp_path / "saved.json").exists(), "from outside, or when it cannot be told, nothing changes"


def test_a_management_rule_is_left_to_a_person():
    notes: list[str] = []
    wanted, _ = pfsense_fix.intents([_finding("network.wan_management", "config.xml filter rule 3 (gui)")], notes)
    assert wanted == [] and "how the firewall is managed from the WAN" in notes[0]


@pytest.mark.container_runtime  # PHP with SimpleXML, as pfSense ships it
def test_no_receipt_no_change_and_an_unsaved_configuration_leaves_no_receipt(tmp_path, monkeypatch):
    items, _ = _planned(tmp_path, [_finding(*f) for f in ALL[1:3]], monkeypatch)
    fix, _undo = pfsense_fix.scripts(PLAN, "fw1", items)
    (tmp_path / "crowdsentinel-posture").write_text("in the way")
    ran = _php(fix, tmp_path)
    assert ran.returncode == 1 and "its receipt could not be written: nothing changed" in ran.stdout
    assert not (tmp_path / "saved.json").exists()
    (tmp_path / "crowdsentinel-posture").unlink()
    (tmp_path / "fail-save").write_text("")
    ran = _php(fix, tmp_path)
    assert ran.returncode == 1 and "the configuration was not saved" in ran.stdout
    assert (tmp_path / "crowdsentinel-posture" / PLAN / "done").read_text() == "", "the undo will not act on them"


@pytest.mark.container_runtime  # PHP with SimpleXML, as pfSense ships it
def test_a_rule_that_changed_since_the_plan_is_left_alone(tmp_path):
    items = [{"op": "rule_off", "index": 0, "sha256": "0" * 64, "tracker": "1700000001", "findings": []}]
    ran = _php(pfsense_fix.scripts(PLAN, "fw1", items)[0], tmp_path)
    assert "skipped" in ran.stdout and not (tmp_path / "saved.json").exists()


def test_what_posture_will_not_risk_is_left_to_a_person():
    notes: list[str] = []
    wanted, _ = pfsense_fix.intents([_finding("network.wan_management", "config.xml webgui anti-lockout")], notes)
    assert wanted == [] and "lock you out" in notes[0]
    ssh = [{"op": "ssh_keys", "fp": "f", "ask": 0}]
    assert pfsense_fix.steps(ssh, [{"ok": True, "enabled": True, "keyonly": "", "keys": 0}], notes, set()) == []
    assert "no administrator holds a key" in notes[-1]
    https = [{"op": "https", "fp": "f", "ask": 0}]
    assert pfsense_fix.steps(https, [{"ok": True, "protocol": "http", "cert": False}], notes, set()) == []
    assert "no certificate" in notes[-1]
    off = [{"ok": True, "protocol": "http", "cert": True, "port": "", "antilockout": False}]
    assert pfsense_fix.steps(https, off, notes, set()) == [] and "anti-lockout rule off" in notes[-1]


@pytest.mark.container_runtime  # PHP with SimpleXML, as pfSense ships it
def test_the_undo_reopens_only_what_the_fix_closed(tmp_path, monkeypatch):
    items, _ = _planned(tmp_path, [_finding(*ALL[0])], monkeypatch)
    fix, undo = pfsense_fix.scripts(PLAN, "fw1", items)
    (tmp_path / "config.xml").write_text(CONFIG.replace("<descr>any</descr>", "<descr>any</descr><disabled/>"))
    assert "skipped" in _php(fix, tmp_path).stdout, "an admin disabled it after the plan: the fix skips it"
    ran = _php(undo, tmp_path)
    assert "not as the fix left it" in ran.stdout and not (tmp_path / "saved.json").exists(), "it stays shut"


@pytest.mark.container_runtime  # PHP with SimpleXML, as pfSense ships it
def test_a_rule_whose_tracker_differs_in_the_live_configuration_is_left_alone(tmp_path, monkeypatch):
    items, _ = _planned(tmp_path, [_finding(*ALL[0])], monkeypatch)
    rules = [{"tracker": "1700000002", "type": "pass", "interface": "lan"}, {"tracker": "1700000001"}]
    (tmp_path / "cache.json").write_text(json.dumps({"filter": {"rule": rules}}))  # config.cache out of step
    ran = _php(pfsense_fix.scripts(PLAN, "fw1", items)[0], tmp_path)
    assert "skipped" in ran.stdout and not (tmp_path / "saved.json").exists()


def test_a_rule_the_scan_no_longer_finds_there_is_not_planned():
    wanted = [{"op": "rule_off", "fp": "f", "n": 1, "rule": "network.wan_any_rule",
               "label": "config.xml filter rule 1 (any)", "ask": 0}]  # fmt: skip
    fact = [{"ok": True, "exists": True, "sha256": "a" * 64, "tracker": "1", "disabled": False}]
    notes: list[str] = []
    assert pfsense_fix.steps(wanted, fact, notes, set()) == [] and "re-scan" in notes[0]


def test_host_values_never_reach_the_php_and_odd_answers_are_notes():
    notes: list[str] = []
    ssh = [{"op": "ssh_keys", "fp": "f", "ask": 0}]
    hostile = [{"ok": True, "enabled": True, "keyonly": "'.`id`.'", "keys": 1}]
    assert pfsense_fix.steps(ssh, hostile, notes, set()) == [] and "not read safely" in notes[-1]
    for odd in ([], [None], [1], ["x"], [{"ok": True, "enabled": True, "keyonly": "", "keys": "9" * 5000}]):
        assert pfsense_fix.steps(ssh, odd, notes, set()) == []
    rule = [{"op": "rule_off", "fp": "f", "n": 1, "rule": "network.wan_any_rule", "label": "x", "ask": 0}]
    untracked = [{"ok": True, "exists": True, "sha256": "a" * 64, "tracker": "", "disabled": False}]
    assert pfsense_fix.steps(rule, untracked, notes, {("network.wan_any_rule", "x")}) == []
    assert "no tracker" in notes[-1]


def test_an_answer_that_cannot_be_read_is_that_hosts_row(monkeypatch):
    for facts, reader in (("[]", "{}"), ('{"a": 1}', "{}"), ('{"a": []}', "[" * 100000), ('{"a": []}', '{"v": 2}')):
        run = SimpleNamespace(hosts=[SimpleNamespace(host="fw1", status="ok")], unexpected_hosts=(),
                              outputs={"fw1": {"facts": {"stdout": facts}, "pfsense": {"stdout": reader}}})  # fmt: skip
        monkeypatch.setattr(pfsense_fix, "_recorded_run", lambda *a, run=run, **k: (run, None))
        got = pfsense_fix._facts(
            None, None, (SimpleNamespace(name="fw1", host_id="fw1"),), "t", {"fw1": [{"t": "ssh"}]}
        )
        assert isinstance(got["fw1"], str), facts


@pytest.mark.container_runtime  # PHP with SimpleXML, as pfSense ships it
@pytest.mark.parametrize(("parent", "disabled"), [(f"SSH_CONNECTION={LAN}", True), (f"SSH_CONNECTION={WAN}", False)],
                         ids=["lan-session-above", "wan-session-above"])  # fmt: skip
def test_the_session_is_found_above_sudo_which_clears_it(tmp_path, monkeypatch, parent, disabled):
    items, _ = _planned(tmp_path, [_finding(*ALL[0])], monkeypatch)
    (tmp_path / "parent-env").write_text(parent)
    ran = _php(pfsense_fix.scripts(PLAN, "fw1", items)[0], tmp_path, session="")
    assert ("1 done filter rule 1 disabled" in ran.stdout) is disabled, ran.stdout + ran.stderr


@pytest.mark.container_runtime  # PHP with SimpleXML, as pfSense ships it
def test_an_undo_clears_the_receipts_it_acted_on(tmp_path, monkeypatch):
    items, _ = _planned(tmp_path, [_finding(*f) for f in ALL[1:3]], monkeypatch)
    fix, undo = pfsense_fix.scripts(PLAN, "fw1", items)
    assert _php(fix, tmp_path).returncode == 0
    done = tmp_path / "crowdsentinel-posture" / PLAN / "done"
    assert done.read_text().split() == ["1", "2"]
    assert _php(undo, tmp_path).returncode == 0 and done.read_text() == "", "a later undo acts only after a new fix"
    assert "not as the fix left it" in _php(undo, tmp_path).stdout
