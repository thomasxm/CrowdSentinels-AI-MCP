"""pfSense configuration: the reader the host's own PHP runs (files/pfsense_facts.php) on pfSense's
factory configuration (fixtures/pfsense/config.factory.xml, from pfSense's sources) and on a
planted copy, and the judge on its facts (src/posture/scanners/pfsense.py)."""

from __future__ import annotations

import hashlib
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
            <destination><network>wanip</network><port>3389</port></destination><target>198.51.100.20</target>
            <local-port>3389</local-port></rule>
        <outbound>"""
    return text.replace("<outbound>", forward)


def _read(tmp_path: Path, text: str, image: str = IMAGE) -> dict:
    """The reader's facts for this config.xml, run by PHP as the host's PHP would run it."""
    if shutil.which("docker") is None:
        pytest.skip("docker is not installed")
    if subprocess.run(["docker", "image", "inspect", image], capture_output=True, check=False).returncode:  # noqa: S607
        pytest.skip(f"the {image} image is not here (docker pull {image})")
    conf = tmp_path / "cf/conf"
    conf.mkdir(parents=True)
    (conf / "config.xml").write_text(text)
    done = subprocess.run(  # noqa: S603
        ["docker", "run", "--rm", "--network", "none", "-v", f"{tmp_path / 'cf'}:/cf:ro", "-v", f"{READER}:/r.php:ro",  # noqa: S607
         *(["-v", "/etc/services:/etc/services:ro"] if Path("/etc/services").is_file() else []),  # pfSense has one
         image, "php", "/r.php"], capture_output=True, text=True, timeout=120, check=False,
    )  # fmt: skip
    assert done.returncode == 0, done.stderr
    return pfsense.parse(done.stdout)


def _rules(found: list[dict]) -> set[tuple[str, str]]:
    return {(f["rule"]["id"], f["rule"]["severity"]) for f in found}


@pytest.mark.container_runtime  # the reader runs in the PHP image, as the host's PHP runs it
class TestReader:
    def test_the_factory_configuration(self, tmp_path):
        facts = _read(tmp_path, FACTORY.read_text())
        admin = {"name": "admin", "uid": "0", "disabled": False, "groups": "admins", "shell": True, "admin": True,
                 "expired": False, "factory": True, "unchecked": False}  # fmt: skip
        assert facts["users"] == [admin], "the factory password"
        assert facts["cut"] == [] and facts["interfaces"] == 2 and pfsense.limits(facts) == []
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

    def test_rules_as_filter_inc_reads_them(self, tmp_path):
        """ICMP, ESP and UDP carry no TCP management; a floating rule out lets nothing in; NOT the
        firewall keeps it out; a port Python calls a digit is not one."""

        def rule(body: str) -> str:
            return f"<rule><type>pass</type><interface>wan</interface>{body}<source><any></any></source></rule>"

        rules = "".join(rule(b) for b in (
            "<protocol>icmp</protocol><icmptype>echoreq</icmptype><destination><network>wanip</network></destination>",
            "<protocol>esp</protocol><destination><network>(self)</network></destination>",
            "<protocol>udp</protocol><destination><network>(self)</network><port>443</port></destination>",
            "<protocol>icmp</protocol><destination><any></any></destination>",
            "<protocol>tcp</protocol><destination><network>(self)</network><not></not><port>443</port></destination>",
            "<floating>yes</floating><direction>out</direction><gateway>WAN2</gateway><destination><any></any>"
            "</destination>",
        ))  # fmt: skip
        facts = _read(tmp_path, FACTORY.read_text().replace("<filter>", "<filter>" + rules))
        assert _rules(pfsense.judge("h", facts)) == {("access.default_password", "critical")}

    def test_admins_by_group_hash_costs_cuts_and_text(self, tmp_path):
        text = FACTORY.read_text()
        admin = re.search(r"<user>.*?</user>", text, re.S)[0]  # type: ignore[index]
        ops = admin.replace("<name>admin</name>", "<name>ops</name>").replace("<uid>0</uid>", "<uid>2000</uid>")
        ops = re.sub(r"<groupname>.*?</groupname>", "", ops)
        costly = ops.replace("<name>ops</name>", "<name>slow</name>").replace("<uid>2000</uid>", "<uid>2001</uid>")
        costly = re.sub(r"<sha512-hash>.*?</sha512-hash>", "<bcrypt-hash>$2y$31$" + "a" * 53 + "</bcrypt-hash>", costly)
        text = text.replace("</user>", "</user>" + ops + costly, 1)
        text = re.sub(
            r"(<name>admins</name>.*?)<member>0</member>",
            r"\1<member>0</member><member>2000</member>",
            text,
            count=1,
            flags=re.S,
        )  # fmt: skip (in admins, not in all)
        text = text.replace("<filter>", "<filter><rule><descr>" + "a" + "\u00e9" * 130 + "</descr></rule>")
        facts = _read(tmp_path, text)
        users = {u["name"]: u for u in facts["users"]}
        assert users["ops"]["admin"] and users["ops"]["factory"] and users["slow"]["unchecked"]
        found = pfsense.judge("h", facts)
        assert ("access.default_password", "critical") in _rules(found) and len(found) == 2, "ops is an administrator"
        assert pfsense.limits(facts) == ["the factory password was not tried on slow (a costly hash)"]

    def test_a_single_interface_pfsense_opens_its_management_on_wan(self, tmp_path):
        text = re.sub(r"<lan>.*?</lan>", "", FACTORY.read_text(), count=1, flags=re.S)
        facts = _read(tmp_path, text)
        assert facts["interfaces"] == 1
        assert ("network.wan_management", "high") in _rules(pfsense.judge("h", facts))
        noal = _read(tmp_path / "b", text.replace("<webgui>", "<webgui><noantilockout></noantilockout>"))
        assert ("network.wan_management", "high") not in _rules(pfsense.judge("h", noal))

    def test_ports_as_filter_inc_writes_them(self, tmp_path):
        """A service name is its port (the host's own services database); a port alias is expanded;
        "0" is no port at all; anything else pfSense skips the rule for (an unresolvable alias)."""

        def rule(port: str) -> str:
            return ("<rule><type>pass</type><interface>wan</interface><protocol>tcp</protocol><source><any></any>"
                    f"</source><destination><network>(self)</network><port>{port}</port></destination></rule>")  # fmt: skip

        aliases = ("<aliases><alias><name>Mgmt</name><type>port</type><address>443 2222</address></alias>"
                   "<alias><name>Web</name><type>port</type><address>Mgmt 80</address></alias>"
                   "<alias><name>Other</name><type>port</type><address>5000:5100</address></alias></aliases>")  # fmt: skip
        cases = {"https": True, "Web": True, "Other": False, "0": True, "http": False,  # skipped by pfSense:
                 "\u00b2": False, "NoSuch": False, "http-alt": False, "00": False, "ms-wbt-server": False}  # fmt: skip
        for port, expected in cases.items():
            text = (
                FACTORY.read_text()
                .replace("<filter>", "<filter>" + rule(port))
                .replace("<filter>", aliases + "<filter>", 1)
            )
            facts = _read(tmp_path / f"p{abs(hash(port))}", text)
            found = ("network.wan_management", "high") in _rules(pfsense.judge("h", facts))
            assert found is expected, port

    def test_hashes_it_does_not_try_and_the_old_md5_field(self, tmp_path):
        text = FACTORY.read_text()
        admin = re.search(r"<user>.*?</user>", text, re.S)[0]  # type: ignore[index]
        users = ""
        for n, hashed in enumerate(("$6$rounds=0000999999999$abcdefgh$" + "a" * 86, "_zzzzabcd" + "a" * 11,
                                    "$2x$10$" + "a" * 53)):  # fmt: skip
            user = admin.replace("<name>admin</name>", f"<name>c{n}</name>").replace(
                "<uid>0</uid>", f"<uid>{3000 + n}</uid>"
            )
            users += re.sub(r"<sha512-hash>.*?</sha512-hash>", f"<password>{hashed}</password>", user)
        old = admin.replace("<name>admin</name>", "<name>old</name>").replace("<uid>0</uid>", "<uid>3100</uid>")
        md5 = hashlib.md5(b"pfsense").hexdigest()  # noqa: S324 - pfSense's own pre-2.3 field
        users += re.sub(r"<sha512-hash>.*?</sha512-hash>", f"<md5-hash>{md5}</md5-hash>", old)
        facts = _read(tmp_path, text.replace("</user>", "</user>" + users, 1))
        by_name = {u["name"]: u for u in facts["users"]}
        assert all(by_name[f"c{n}"]["unchecked"] and not by_name[f"c{n}"]["factory"] for n in range(3))
        assert by_name["old"]["factory"], "pfSense before 2.3 kept md5() of the password"

    def test_a_configuration_without_interfaces(self, tmp_path):
        facts = _read(tmp_path, re.sub(r"<interfaces>.*?</interfaces>", "", FACTORY.read_text(), count=1, flags=re.S))
        assert facts["interfaces"] == 0 and _rules(pfsense.judge("h", facts)) == {
            ("access.default_password", "critical")
        }

    def test_a_configuration_it_cannot_read_is_said(self, tmp_path):
        with pytest.raises(pfsense.PfsenseError, match="unparsable"):
            _read(tmp_path, "<pfsense><unclosed>")


class TestJudge:
    BASE = {"v": 1, "version": "2.7.2-RELEASE", "webgui": {"protocol": "https", "port": "", "antilockout": True},
            "ssh": {"enabled": False, "keyonly": "", "port": ""}, "snmp": {"enabled": False, "public": True},
            "users": [], "rules": [], "forwards": []}  # fmt: skip

    def _rule(self, **destination):
        return {"interface": "wan", "type": "pass", "disabled": False, "protocol": "tcp", "source": {"any": True},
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

    @pytest.mark.parametrize(
        ("rule", "expected"),
        [({"protocol": "icmp"}, set()), ({"protocol": "udp", "destination": {"network": "(self)", "port": "443"}}, set()),
         ({"protocol": "tcp", "destination": {"any": True, "port": "443"}}, set()),
         ({"protocol": "tcp", "destination": {"any": True}}, {"network.wan_any_rule"}),
         ({"protocol": "", "destination": {"any": True, "port": "443"}}, {"network.wan_any_rule"}),
         ({"floating": True, "direction": "out"}, set()), ({"floating": True, "direction": "any"}, {"network.wan_any_rule"}),
         ({"protocol": "tcp", "destination": {"network": "(self)", "port": "\u00b2"}}, set()),
         ({"protocol": "tcp", "destination": {"network": "(self)", "port": "9" * 5000}}, set()),
         ({"protocol": "tcp", "destination": {"network": "(self)", "not": True}}, set()),
         ({"protocol": "icmp", "destination": {"network": "wanip"}}, set()),
         ({"protocol": "tcp/udp", "destination": {"network": "wanip", "port": "443"}}, {"network.wan_management"}),
         ({"protocol": "tcp", "destination": {"any": True, "port": "1-65535"}}, {"network.wan_any_rule"}),
         ({"protocol": "tcp/udp", "destination": {"network": "(self)", "port": "1:65535"}}, {"network.wan_management"}),
         ({"floating": True, "interface": "any"}, {"network.wan_any_rule"}),
         ({"floating": True, "interface": ""}, {"network.wan_any_rule"}),
         ({"interface": "any"}, set()), ({"floating": True, "interface": "lan"}, set())],
    )  # fmt: skip
    def test_protocols_directions_and_ports(self, rule, expected):
        full = {"interface": "wan", "type": "pass", "source": {"any": True}, "destination": {"any": True}, **rule}
        assert {f["rule"]["id"] for f in pfsense.judge("h", {**self.BASE, "rules": [full]})} == expected

    @pytest.mark.parametrize("facts", [{"rules": 5}, {"rules": True}, {"webgui": {"port": "\u00b2"}},
                                       {"ssh": {"enabled": True, "port": "9" * 5000}}, {"cut": 5}, {"interfaces": "1"},
                                       {"users": [{"unchecked": True, "name": 5}]}])  # fmt: skip
    def test_facts_in_any_shape_never_raise(self, facts):
        found = pfsense.judge("h", {**self.BASE, **facts})
        assert isinstance(found, list) and isinstance(pfsense.limits({**self.BASE, **facts}), list)
        assert pfsense.rule_count({**self.BASE, **facts}) in (0, 1)

    def test_what_the_reader_cut_is_said(self):
        facts = {**self.BASE, "cut": ["rules", "users"], "users": [{"name": "slow", "unchecked": True}]}
        assert pfsense.limits(facts) == ["the rules list was cut short", "the users list was cut short",
                                         "the factory password was not tried on slow (a costly hash)"]  # fmt: skip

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


class TestFollowUps:
    """The third review of PR #37's follow-ups, each as filter.inc and auth.inc have it."""

    BASE = TestJudge.BASE

    def _rule(self, **more):
        return {"interface": "wan", "type": "pass", "protocol": "tcp", "source": {"any": True},
                "destination": {"any": True}, **more}  # fmt: skip

    @pytest.mark.parametrize(
        ("more", "expected"),
        [({"type": ""}, True), ({"type": "legacy"}, True), ({"type": "reject"}, False), ({"type": "match"}, False),
         ({"floating": True, "floating_value": "1", "direction": "out", "interface": "wan"}, True),
         ({"floating": True, "floating_value": "yes", "direction": "out", "interface": "wan"}, False),
         ({"floating": True, "interface": "ANY"}, False), ({"interface": "WAN"}, False)],
    )  # fmt: skip
    def test_types_floating_values_and_names(self, more, expected):
        found = pfsense.judge("h", {**self.BASE, "rules": [self._rule(**more)]})
        assert any(f["rule"]["id"] == "network.wan_any_rule" for f in found) is expected

    def test_an_expired_account_cannot_log_in_but_uid_0_still_can(self):
        users = [{"name": "old", "uid": "2000", "factory": True, "expired": True}]
        assert pfsense.judge("h", {**self.BASE, "users": users}) == []
        admin = [{"name": "admin", "uid": "0", "factory": True, "expired": True}]
        assert _rules(pfsense.judge("h", {**self.BASE, "users": admin})) == {("access.default_password", "critical")}

    def test_administrators_by_privilege_not_by_group_name(self):
        users = [{"name": "ops", "uid": "2000", "groups": "admins", "factory": True, "admin": False}]
        assert _rules(pfsense.judge("h", {**self.BASE, "users": users})) == {("access.default_password", "high")}

    def test_the_anti_lockout_rule_lists_the_redirect(self):
        facts = {**self.BASE, "interfaces": 1, "webgui": {"protocol": "https", "port": "", "antilockout": True}}
        (found,) = pfsense.judge("h", facts)
        assert "TCP 80, 443" in found["title"]
        facts["webgui"] = {**facts["webgui"], "redirect": False}
        assert "TCP 443)" in pfsense.judge("h", facts)[0]["title"]

    @pytest.mark.container_runtime
    def test_hashes_pfsense_writes_and_the_ones_at_the_limits(self, tmp_path):
        code = ("foreach (['$2y$10$', '$2b$10$', '$2y$12$'] as $p) echo crypt('pfsense', $p . str_repeat('a', 22)), \"\\n\";"
                "echo crypt('pfsense', '$6$rounds=0000020000$abcdefgh$'), \"\\n\", crypt('pfsense', '$1$abcdefgh$'), \"\\n\","
                " crypt('pfsense', 'ab'), \"\\n\";")  # fmt: skip
        hashes = subprocess.run(["docker", "run", "--rm", "--network", "none", IMAGE, "php", "-r", code],  # noqa: S607
                                capture_output=True, text=True, timeout=120, check=True).stdout.split()  # fmt: skip
        text = FACTORY.read_text()
        admin = re.search(r"<user>.*?</user>", text, re.S)[0]  # type: ignore[index]
        users = ""
        for n, hashed in enumerate(hashes):
            user = admin.replace("<name>admin</name>", f"<name>h{n}</name>").replace(
                "<uid>0</uid>", f"<uid>{4000 + n}</uid>"
            )
            field = (
                "bcrypt-hash" if hashed.startswith("$2") else ("sha512-hash" if hashed.startswith("$6") else "password")
            )
            users += re.sub(r"<sha512-hash>.*?</sha512-hash>", f"<{field}>{hashed}</{field}>", user)
        facts = _read(tmp_path, text.replace("</user>", "</user>" + users, 1))
        assert all(u["factory"] for u in facts["users"] if u["name"].startswith("h")), facts["users"]


@pytest.mark.container_runtime
@pytest.mark.parametrize(
    "image", ["php:7.3-cli", "php:7.4-cli"]
)  # pfSense 2.4.5 ships PHP 7.3, 2.5.2 and 2.6.0 PHP 7.4
def test_the_reader_runs_on_older_pfsense_php(tmp_path, image):
    alias = "<aliases><alias><name>Web</name><type>port</type><address>80 443 https</address></alias></aliases>"
    facts = _read(tmp_path, FACTORY.read_text().replace("<filter>", alias + "<filter>", 1), image)
    assert facts["aliases"]["Web"]["entries"] == "80 443 443"
    assert _rules(pfsense.judge("h", facts)) == {("access.default_password", "critical")}
