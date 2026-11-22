"""pfSense configuration: the reader the host's own PHP runs (files/pfsense_facts.php) on pfSense's
factory configuration (fixtures/pfsense/config.factory.xml, from pfSense's sources) and on a
planted copy, and the judge on its facts (src/posture/scanners/pfsense.py)."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from src.posture.scanners import pfsense

ROOT = Path(__file__).resolve().parents[2]
READER = ROOT / "src/posture/ansible/playbooks/files/pfsense_facts.php"
FACTORY = Path(__file__).parent / "fixtures/pfsense/config.factory.xml"
IMAGE = "php:8.2-cli"


def _planted(text: str) -> str:
    text = text.replace("<protocol>https</protocol>", "<protocol>http</protocol>")
    text = text.replace("<snmpd>", "<snmpd>\n\t\t<enable></enable>")
    text = text.replace("<bogons>", "<ssh><enable>enabled</enable><port>22</port></ssh>\n\t\t<bogons>")
    rules = """<filter>
        <rule><type>pass</type><interface>wan</interface><descr>open</descr>
            <source><any></any></source><destination><any></any></destination></rule>
        <rule><type>pass</type><interface>wan</interface><protocol>tcp</protocol><descr>gui</descr>
            <source><any></any></source><destination><network>(self)</network><port>80</port></destination></rule>
        <rule><type>pass</type><interface>wan</interface><disabled></disabled>
            <source><any></any></source><destination><any></any></destination></rule>
        <rule><type>pass</type><interface>wan</interface>
            <source><address>198.51.100.7</address></source><destination><any></any></destination></rule>"""
    text = text.replace("<filter>", rules)
    forward = """<rule><interface>wan</interface><protocol>tcp</protocol><source><any></any></source>
            <destination><network>wanip</network><port>3389</port></destination><target>192.168.1.20</target>
            <local-port>3389</local-port></rule>
        <outbound>"""
    return text.replace("<outbound>", forward)


def _read(tmp_path: Path, text: str) -> dict:
    """The reader's facts for this config.xml, run by PHP as the host's PHP would run it."""
    if shutil.which("docker") is None:
        pytest.skip("docker is not installed")
    if subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True, check=False).returncode:  # noqa: S607
        pytest.skip(f"the {IMAGE} image is not here (docker pull {IMAGE})")
    conf = tmp_path / "cf/conf"
    conf.mkdir(parents=True)
    (conf / "config.xml").write_text(text)
    done = subprocess.run(  # noqa: S603
        ["docker", "run", "--rm", "--network", "none", "-v", f"{tmp_path / 'cf'}:/cf:ro", "-v", f"{READER}:/r.php:ro",  # noqa: S607
         IMAGE, "php", "/r.php"], capture_output=True, text=True, timeout=120, check=False,
    )  # fmt: skip
    assert done.returncode == 0, done.stderr
    return pfsense.parse(done.stdout)


def _rules(found: list[dict]) -> set[tuple[str, str]]:
    return {(f["rule"]["id"], f["rule"]["severity"]) for f in found}


@pytest.mark.container_runtime  # the reader runs in the PHP image, as the host's PHP runs it
class TestReader:
    def test_the_factory_configuration(self, tmp_path):
        facts = _read(tmp_path, FACTORY.read_text())
        assert facts["users"] == [{"name": "admin", "uid": "0", "disabled": False, "groups": "admins", "shell": True,
                                   "factory": True}], "the factory admin accepts the documented password"  # fmt: skip
        assert facts["webgui"]["protocol"] == "https" and not facts["ssh"]["enabled"] and not facts["snmp"]["enabled"]
        assert _rules(pfsense.judge("h", facts)) == {("access.default_password", "critical")}

    def test_a_planted_configuration(self, tmp_path):
        found = pfsense.judge("h", _read(tmp_path, _planted(FACTORY.read_text())))
        assert _rules(found) == {("access.default_password", "critical"), ("config.webgui_http", "medium"),
                                 ("config.snmp_public", "medium"), ("config.ssh_password", "low"),
                                 ("network.wan_any_rule", "high"), ("network.wan_management", "high"),
                                 ("network.wan_port_forward", "info")}  # fmt: skip
        assert sum(f["rule"]["id"] == "network.wan_any_rule" for f in found) == 1, "a disabled or narrowed rule is not"

    def test_a_changed_password_and_no_secret_in_the_answer(self, tmp_path):
        text = FACTORY.read_text().replace("$6$11c32b48b6beed58$", "$6$0123456789abcdef$")
        facts = _read(tmp_path, text)
        assert facts["users"][0]["factory"] is False
        assert "$6$" not in json.dumps(facts) and "hash" not in json.dumps(facts), "no password hash leaves the host"

    def test_a_configuration_it_cannot_read_is_said(self, tmp_path):
        with pytest.raises(pfsense.PfsenseError, match="unparsable"):
            _read(tmp_path, "<pfsense><unclosed>")


class TestJudge:
    BASE = {"v": 1, "version": "2.7.2-RELEASE", "webgui": {"protocol": "https", "port": "", "antilockout": True},
            "ssh": {"enabled": False, "keyonly": "", "port": ""}, "snmp": {"enabled": False, "public": True},
            "users": [], "rules": [], "forwards": []}  # fmt: skip

    def _rule(self, **destination):
        return {"interface": "wan", "type": "pass", "disabled": False, "source": {"any": True},
                "destination": {"any": False, "network": "", "port": "", "not": False, **destination}}  # fmt: skip

    def test_a_clean_configuration_gives_nothing(self):
        assert pfsense.judge("h", {**self.BASE, "users": [{"name": "admin", "uid": "0", "factory": False}]}) == []

    @pytest.mark.parametrize(
        ("destination", "expected"),
        [({"network": "(self)", "port": "443"}, {"network.wan_management"}), ({"network": "wanip"}, {"network.wan_management"}),
         ({"network": "(self)", "port": "400:500"}, {"network.wan_management"}), ({"network": "(self)", "port": "53"}, set()),
         ({"network": "lan", "port": "443"}, set()), ({"any": True}, {"network.wan_any_rule"}),
         ({"any": True, "not": True}, set()), ({"network": "(self)", "port": "WebAlias"}, set())],
    )  # fmt: skip
    def test_wan_rules(self, destination, expected):
        assert {
            f["rule"]["id"] for f in pfsense.judge("h", {**self.BASE, "rules": [self._rule(**destination)]})
        } == expected

    def test_ssh_on_wan_counts_as_management_when_ssh_is_on(self):
        facts = {**self.BASE, "ssh": {"enabled": True, "keyonly": "enabled", "port": "2222"},
                 "rules": [self._rule(network="(self)", port="2222")]}  # fmt: skip
        assert {f["rule"]["id"] for f in pfsense.judge("h", facts)} == {"network.wan_management"}

    def test_a_disabled_or_other_account(self):
        users = [{"name": "ops", "uid": "2000", "groups": "", "factory": True},
                 {"name": "old", "uid": "2001", "factory": True, "disabled": True}]  # fmt: skip
        assert _rules(pfsense.judge("h", {**self.BASE, "users": users})) == {("access.default_password", "high")}

    @pytest.mark.parametrize(
        "stdout", ["", "nope", '{"v": 2}', "[]", '{"v": 1, "error": "unreadable"}', "x" * (5 << 20)]
    )
    def test_an_answer_it_did_not_write_is_an_error(self, stdout):
        with pytest.raises(pfsense.PfsenseError):
            pfsense.parse(stdout)

    def test_hostile_facts_are_bounded(self):
        facts = {**self.BASE, "rules": [self._rule(any=True)] * 100_000, "users": "x", "forwards": [1, "x", None]}
        assert len(pfsense.judge("h", facts)) == pfsense.MAX_ITEMS


def test_the_collector_writes_nothing_and_reads_only_facts():
    (play,) = yaml.safe_load((ROOT / "src/posture/ansible/playbooks/collect_pfsense_config.yml").read_text())
    command = play["tasks"][0]["ansible.builtin.raw"]
    assert play["pre_tasks"][0]["ansible.builtin.import_tasks"] == "scope_pin.yml"
    assert "files/pfsense_facts.php" in command and "base64_decode(stream_get_contents(STDIN))" in command
    assert "/etc/platform" in command
    plain = command.replace("2>/dev/null", "")
    assert not re.search(r"[^?]>\s*[/\w$~]", plain), "no redirection into a file (PHP's own `?>` aside)"
    assert "config.inc" not in plain, "never pfSense's config library"
    for program in ("tee", "cp", "mv", "rm", "dd", "install"):
        assert not re.search(rf"(?:^|[\s;|&]){program}\s", plain), program
    reader = READER.read_text()
    assert "LIBXML_NONET" in reader and "file_put_contents" not in reader and "config.inc" not in reader
