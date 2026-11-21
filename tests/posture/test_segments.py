"""Segmented networks: hosts reached only through their zone's jump host (src/posture/segments.py)."""

from __future__ import annotations

import getpass
import json
import shutil
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from src.posture import segments
from src.posture.config.loader import load_posture_config
from src.posture.config.models import PostureConfig, Segment
from src.posture.errors import PostureError
from src.posture.executors import runner as runner_module
from src.posture.inventory.models import Host
from src.posture.inventory.resolve import Admission, Resolution, Selector
from src.posture.ledger import read_entries
from src.posture.service import ServiceContext, check_access, scope_import

pytestmark = pytest.mark.skipif(sys.version_info < (3, 11), reason="posture extra needs Python >= 3.11")

JUMP = {"host": "198.51.100.5", "user": "jump", "identity": "jump_key"}


def _host(name: str, target: str, connection: str | None = None, resolved: tuple[str, ...] = ()) -> Host:
    return Host(name=name, host_id=name, fqdn=None, addresses=(), groups=(), asset_class="server",
                connection=connection, connect_target=target, resolved_addresses=resolved)  # fmt: skip


def _segments(*items: dict) -> tuple[Segment, ...]:
    return PostureConfig.model_validate({"segments": list(items)}).segments


def _home(tmp_path: Path, mode: int = 0o600) -> SimpleNamespace:
    root = tmp_path / "home"
    (root / "ssh").mkdir(parents=True, mode=0o700)
    (root / "ssh" / "jump_key").write_text("key\n")
    (root / "ssh" / "jump_key").chmod(mode)
    return SimpleNamespace(root=root, known_hosts=root / "ssh" / "known_hosts")


class TestConfig:
    def test_overlapping_networks_are_refused(self):
        with pytest.raises(ValidationError, match="overlap"):
            _segments({"name": "a", "networks": ["198.51.100.0/24"]}, {"name": "b", "networks": ["198.51.100.128/25"]})

    def test_one_suffix_in_two_segments_is_refused(self):
        with pytest.raises(ValidationError, match="two segments"):
            _segments(
                {"name": "a", "fqdn_suffixes": ["corp.example"]}, {"name": "b", "fqdn_suffixes": ["CORP.example."]}
            )

    def test_a_segment_must_hold_something(self):
        with pytest.raises(ValidationError, match="no networks or fqdn_suffixes"):
            _segments({"name": "a", "jump": JUMP})

    def test_a_jump_host_behind_another_jump_host_is_refused(self):
        with pytest.raises(ValidationError, match="chained jump hosts"):
            _segments({"name": "a", "networks": ["192.0.2.0/24"], "jump": {**JUMP, "host": "203.0.113.9"}},
                      {"name": "b", "networks": ["203.0.113.0/24"], "jump": JUMP})  # fmt: skip

    def test_a_jump_host_inside_its_own_zone_is_fine(self):
        assert _segments({"name": "a", "networks": ["198.51.100.0/24"], "jump": JUMP})[0].jump.host == "198.51.100.5"

    @pytest.mark.parametrize(
        "field, value",
        [("identity", "../id_ed25519"), ("identity", "/etc/ssh/key"), ("host", "-oProxyCommand=x"),
         ("host", "a b"), ("user", "root;id"), ("port", 0)],
    )  # fmt: skip
    def test_jump_fields_take_no_paths_options_or_shell(self, field, value):
        with pytest.raises(ValidationError):
            _segments({"name": "a", "networks": ["192.0.2.0/24"], "jump": {**JUMP, field: value}})


class TestMembership:
    zones = None

    def setup_method(self):
        self.zones = _segments(
            {"name": "dmz", "networks": ["192.0.2.0/24"], "jump": JUMP, "max_parallel": 3},
            {"name": "corp", "fqdn_suffixes": ["corp.example"], "max_parallel": 10},
        )

    def test_an_address_target_falls_in_its_network(self):
        assert segments.jump_segment(_host("a", "192.0.2.7"), self.zones).name == "dmz"
        assert segments.jump_segment(_host("b", "203.0.113.7"), self.zones) is None

    def test_a_name_target_by_suffix_or_by_its_dns_answer(self):
        assert [s.name for s in segments.matches(_host("a", "db1.corp.example"), self.zones)] == ["corp"]
        assert [
            s.name for s in segments.matches(_host("b", "web.other.example", resolved=("192.0.2.9",)), self.zones)
        ] == ["dmz"]
        assert segments.matches(_host("c", "xcorp.example"), self.zones) == ()  # a suffix, not a substring

    def test_a_name_s_suffix_beats_the_controller_s_dns_answer(self):  # review of 413d548
        host = _host("a", "app.corp.example", resolved=("192.0.2.10",))  # corp by name, dmz by DNS
        assert [s.name for s in segments.matches(host, self.zones)] == ["corp"]
        nested = _segments({"name": "corp", "fqdn_suffixes": ["corp.example"]},
                           {"name": "lab", "fqdn_suffixes": ["lab.corp.example"], "jump": JUMP})  # fmt: skip
        assert [s.name for s in segments.matches(_host("b", "x.lab.corp.example"), nested)] == ["lab"]

    def test_dns_answers_in_two_zones_are_two_routes(self):
        zones = _segments({"name": "a", "networks": ["192.0.2.0/25"], "jump": JUMP},
                          {"name": "b", "networks": ["192.0.2.128/25"]})  # fmt: skip
        host = _host("h", "app.example", resolved=("192.0.2.1", "192.0.2.200"))
        result = Resolution(Selector("all", None, "all"), 1, (Admission(host, ()),), ())
        assert segments.screen(result, zones).refused[0].reasons == ("segment_ambiguous:a,b",)

    def test_screen_refuses_winrm_behind_a_jump_only(self):
        hosts = [_host("win", "192.0.2.11", "psrp"), _host("winssh", "192.0.2.12", "ssh"),
                 _host("direct-win", "db.corp.example", "winrm")]  # fmt: skip
        result = Resolution(Selector("all", None, "all"), len(hosts), tuple(Admission(h, ()) for h in hosts), ())
        screened = segments.screen(result, self.zones)
        assert [a.host.name for a in screened.admitted] == ["winssh", "direct-win"]
        assert [r.reasons[0].split(" ")[0] for r in screened.refused] == ["segment_no_route:dmz:psrp"]

    def test_forks_take_the_smallest_cap_of_the_segments_involved(self):
        dmz, corp, out = _host("a", "192.0.2.1"), _host("b", "x.corp.example"), _host("c", "203.0.113.1")
        assert segments.forks(None, [dmz, corp], self.zones) == 3
        assert segments.forks(2, [dmz], self.zones) == 2
        assert segments.forks(None, [corp, out], self.zones) == 10
        assert segments.forks(None, [out], self.zones) is None


class TestProxyCommand:
    def test_the_jump_hop_keeps_posture_s_rules(self, tmp_path):
        zone = _segments({"name": "dmz", "networks": ["192.0.2.0/24"], "jump": {**JUMP, "port": 2222}})[0]
        command = segments.proxy_command(zone, _home(tmp_path), "/usr/bin/ssh")
        for wanted in ("-F /dev/null", "StrictHostKeyChecking=yes", "ForwardAgent=no", "ControlPath=none",
                       "IdentitiesOnly=yes", "IdentityAgent=none", "BatchMode=yes", "KnownHostsCommand=none",
                       f"UserKnownHostsFile={tmp_path}/home/ssh/known_hosts", "GlobalKnownHostsFile=/etc/ssh/ssh_known_hosts",
                       f"-i {tmp_path}/home/ssh/jump_key", "ServerAliveInterval=15", "-p 2222 -l jump -W '[%h]:%p' -- 198.51.100.5"):  # fmt: skip
            assert wanted in command
        assert command.endswith("-- 198.51.100.5")

    def test_args_only_set_proxycommand_and_only_for_hosts_behind_a_jump(self, tmp_path):
        zone = _segments({"name": "dmz", "networks": ["192.0.2.0/24"], "jump": JUMP})
        found = segments.jump_args(
            [_host("in", "192.0.2.1"), _host("out", "203.0.113.1")], zone, _home(tmp_path), "/usr/bin/ssh"
        )
        assert list(found) == ["in"] and found["in"].startswith("-o 'ProxyCommand=/usr/bin/ssh -F /dev/null ")

    @pytest.mark.parametrize("mode", [0o640, 0o604])
    def test_a_key_others_can_read_is_refused(self, tmp_path, mode):
        zone = _segments({"name": "dmz", "networks": ["192.0.2.0/24"], "jump": JUMP})[0]
        with pytest.raises(segments.SegmentError, match="readable by others"):
            segments.proxy_command(zone, _home(tmp_path, mode), "/usr/bin/ssh")

    def test_a_missing_or_linked_key_is_refused(self, tmp_path):
        zone = _segments({"name": "dmz", "networks": ["192.0.2.0/24"], "jump": JUMP})[0]
        home = _home(tmp_path)
        key = home.root / "ssh" / "jump_key"
        key.unlink()
        with pytest.raises(segments.SegmentError, match="missing"):
            segments.proxy_command(zone, home, "/usr/bin/ssh")
        key.symlink_to(tmp_path)
        with pytest.raises(segments.SegmentError, match="not a regular file"):
            segments.proxy_command(zone, home, "/usr/bin/ssh")

    @pytest.mark.parametrize("bad", ["with space", "pct%h", "brace{{x}}", "semi;colon"])
    def test_a_path_ssh_or_a_shell_would_expand_is_refused(self, tmp_path, bad):
        zone = _segments({"name": "dmz", "networks": ["192.0.2.0/24"], "jump": JUMP})[0]
        home = _home(tmp_path)
        home = SimpleNamespace(root=home.root, known_hosts=tmp_path / bad / "known_hosts")
        with pytest.raises(segments.SegmentError, match="letters, digits"):
            segments.proxy_command(zone, home, "/usr/bin/ssh")


class TestRunRequest:
    def _request(self, **jumps):
        return runner_module.RunRequest(run_id="20261117T000000Z-0000abcd", playbook="check_access_posix.yml",
                                        hosts=("a",), sources=(), job_timeout=60, idle_timeout=60,
                                        pins={"a": {"target": "192.0.2.1", "connection": "ssh"}}, jumps=jumps)  # fmt: skip

    def test_a_route_for_a_host_outside_the_run_is_refused(self):
        with pytest.raises(ValueError, match="does not include"):
            runner_module._validate(self._request(b="-o 'ProxyCommand=ssh x'"))

    def test_a_route_may_set_nothing_but_proxycommand(self):
        with pytest.raises(ValueError, match="only set ProxyCommand"):
            runner_module._validate(self._request(a="-o StrictHostKeyChecking=no"))

    def test_routes_reach_ansible_as_a_per_host_template_over_the_inventory(self, monkeypatch, tmp_path):
        seen = {}
        monkeypatch.setattr(runner_module, "run_envvars", lambda *a, **k: {})
        fake = SimpleNamespace(run=lambda **kw: seen.update(kw))
        home = SimpleNamespace(known_hosts=tmp_path / "kh", root=tmp_path)
        runner_module._invoke(fake, self._request(a="-o 'ProxyCommand=ssh x'"), home, tmp_path, None, {})
        extravars = seen["extravars"]
        assert extravars["ansible_ssh_common_args"] == segments.COMMON_ARGS_TEMPLATE
        assert extravars[segments.JUMP_ARGS_VAR] == {"a": "-o 'ProxyCommand=ssh x'"}
        seen.clear()
        runner_module._invoke(fake, self._request(), home, tmp_path, None, {})
        assert seen["extravars"]["ansible_ssh_common_args"] == "" and segments.JUMP_ARGS_VAR not in seen["extravars"]


def test_semaphore_never_runs_a_host_behind_a_jump():
    from src.posture.config.models import ExecutorConfig
    from src.posture.service import _remote_executor

    remote = ExecutorConfig.model_validate(
        {"default": "semaphore", "semaphore": {"url": "http://127.0.0.1:1", "token_file": "/t", "project_id": 1}}
    )
    assert _remote_executor(remote, "collect_integrity.yml", None, routed=False)
    assert _remote_executor(remote, "collect_integrity.yml", None, routed=True) is None


def test_network_scans_and_discovery_leave_jump_zones_alone(
    posture_home, tmp_path, write_yaml, make_scope, monkeypatch
):
    from src.posture import discovery, network

    zone = {"name": "dmz", "networks": ["127.0.0.2/32"], "jump": {**JUMP, "host": "127.0.0.1"}}
    write_yaml(posture_home / "config" / "posture.yaml",
               {"config_version": 1, "segments": [zone], "network": {"discovery_cidrs": ["127.0.0.0/30"]}})  # fmt: skip
    scope = make_scope(datetime.now(timezone.utc), include={"cidrs": ["127.0.0.0/8"]}, exclude={},
                       network_scanning={"allowed": True})  # fmt: skip
    ctx = ServiceContext.from_env()
    scope_import(ctx, write_yaml(tmp_path / "scope.yaml", scope), actor="tester@test")
    monkeypatch.setattr(network.shutil, "which", lambda _name: "/usr/bin/nmap")
    monkeypatch.setattr(network, "_nmap", lambda *a: pytest.fail("nmap must not run for a host behind a jump"))
    _summary, _warning, rows, _ = network.scan_network(ctx, None, (_host("t", "127.0.0.2"),), "tester@test")
    assert rows[0]["status"] == "not_run" and "jump host" in rows[0]["detail"]
    with pytest.raises(PostureError, match="overlaps segment dmz"):
        discovery.discover(ctx, "tester@test")


# --- end to end: two real OpenSSH servers on loopback, the target reached only through the jump


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _sshd(base: Path, address: str, client_pub: str, extra: str = "") -> SimpleNamespace:
    binary = shutil.which("sshd") or "/usr/sbin/sshd"
    if not Path(binary).is_file():
        pytest.skip("sshd (openssh-server) is not installed on this machine")
    base.mkdir(mode=0o700)
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(base / "host_key")], check=True)
    (base / "authorized_keys").write_text(client_pub)
    port = _free_port()
    (base / "sshd_config").write_text(
        f"Port {port}\nListenAddress {address}\nHostKey {base / 'host_key'}\nPidFile {base / 'sshd.pid'}\n"
        f"AuthorizedKeysFile {base / 'authorized_keys'}\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n"
        f"PubkeyAuthentication yes\nStrictModes no\nUsePAM no\nLogLevel VERBOSE\nAllowUsers {getpass.getuser()}\n{extra}"
    )
    log = (base / "sshd.log").open("w")
    process = subprocess.Popen(
        [binary, "-D", "-e", "-f", str(base / "sshd_config")], stdout=subprocess.DEVNULL, stderr=log
    )
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            socket.create_connection((address, port), timeout=0.5).close()
            break
        except OSError:
            time.sleep(0.1)
    else:
        process.terminate()
        pytest.fail(f"sshd did not start: {(base / 'sshd.log').read_text()}")
    key_type, key = (base / "host_key.pub").read_text().split()[:2]
    return SimpleNamespace(port=port, process=process, log=base / "sshd.log", handle=log,
                           known=f"[{address}]:{port} {key_type} {key}\n")  # fmt: skip


@pytest.fixture
def jump_lab(tmp_path, posture_home):
    keys = tmp_path / "keys"
    keys.mkdir(mode=0o700)
    for name in ("client", "jump"):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(keys / name)], check=True)
    jump = _sshd(tmp_path / "jump", "127.0.0.1", (keys / "jump.pub").read_text(),
                 "AllowTcpForwarding local\nPermitTTY no\nForceCommand /bin/false\n")  # fmt: skip
    target = _sshd(tmp_path / "target", "127.0.0.2", (keys / "client.pub").read_text())
    (posture_home / "ssh").mkdir(mode=0o700, exist_ok=True)
    shutil.copyfile(keys / "jump", posture_home / "ssh" / "lab_jump")
    (posture_home / "ssh" / "lab_jump").chmod(0o600)
    (posture_home / "ssh" / "known_hosts").write_text(jump.known + target.known)
    yield SimpleNamespace(jump=jump, target=target, client_key=keys / "client")
    for server in (jump, target):
        server.process.terminate()
        server.process.wait(timeout=5)
        server.handle.close()


def _lab_home(lab, posture_home, tmp_path, write_yaml, make_scope, jump: dict | None) -> ServiceContext:
    host = {"ansible_host": "127.0.0.2", "ansible_port": lab.target.port, "ansible_user": getpass.getuser(),
            "ansible_ssh_private_key_file": str(lab.client_key), "ansible_python_interpreter": sys.executable}  # fmt: skip
    inventory = write_yaml(tmp_path / "inv" / "hosts.yml", {"all": {"hosts": {"inner": host}}})
    config = {"config_version": 1, "inventory": {"sources": [str(inventory)]}}
    if jump is not None:
        config["segments"] = [{"name": "inner", "networks": ["127.0.0.2/32"], "jump": jump, "max_parallel": 1}]
    write_yaml(posture_home / "config" / "posture.yaml", config)
    scope = make_scope(datetime.now(timezone.utc), include={"cidrs": ["127.0.0.0/8"]}, exclude={})
    ctx = ServiceContext.from_env()
    scope_import(ctx, write_yaml(tmp_path / "scope.yaml", scope), actor="tester@test")
    return ctx


class TestThroughARealJumpHost:
    def _jump(self, lab, **over) -> dict:
        return {"host": "127.0.0.1", "port": lab.jump.port, "user": getpass.getuser(), "identity": "lab_jump", **over}

    def test_the_target_is_reached_through_the_jump(self, jump_lab, posture_home, tmp_path, write_yaml, make_scope):
        ctx = _lab_home(jump_lab, posture_home, tmp_path, write_yaml, make_scope, self._jump(jump_lab))
        row = check_access(ctx, "all", actor="tester@test")["results"][0]
        assert row["status"] == "ok", row
        assert "Accepted publickey" in jump_lab.jump.log.read_text()  # the jump carried the connection
        started = [e for e in read_entries(ctx.home.ledger_file) if e["action"] == "run_started"][-1]
        assert started["detail"]["jump_routes"] == {
            "inner": f"inner via {getpass.getuser()}@127.0.0.1:{jump_lab.jump.port}"
        }
        command = json.loads(next(ctx.home.runs_dir.glob("*/artifacts/*/command")).read_text())["command"]
        assert command[command.index("--forks") + 1] == "1"  # the zone's max_parallel

    def test_a_winrm_host_in_the_zone_is_refused_before_any_run(self, jump_lab, posture_home, tmp_path, write_yaml,
                                                                 make_scope):  # fmt: skip
        ctx = _lab_home(jump_lab, posture_home, tmp_path, write_yaml, make_scope, self._jump(jump_lab))
        inventory = Path(load_posture_config(ctx.home).config.inventory.sources[0])
        write_yaml(inventory, {"all": {"hosts": {"win": {"ansible_host": "127.0.0.2", "ansible_connection": "psrp"}}}})
        result = check_access(ctx, "all", actor="tester@test")
        assert not result["results"] and result["refused"][0]["reasons"][0].startswith("segment_no_route:inner:psrp")
        assert not [e for e in read_entries(ctx.home.ledger_file) if e["action"] == "run_started"]

    def test_without_its_jump_host_the_target_is_never_reached(self, jump_lab, posture_home, tmp_path, write_yaml,
                                                               make_scope):  # fmt: skip
        jump_lab.jump.process.terminate()  # the jump host is down; the target itself still answers directly
        jump_lab.jump.process.wait(timeout=5)
        ctx = _lab_home(jump_lab, posture_home, tmp_path, write_yaml, make_scope, self._jump(jump_lab))
        row = check_access(ctx, "all", actor="tester@test")["results"][0]
        assert row["status"] == "unreachable", row
        assert "Accepted publickey" not in jump_lab.target.log.read_text()

    def test_an_ipv6_target_is_reached_through_the_jump(self, tmp_path, posture_home, write_yaml, make_scope,
                                                         jump_lab):  # fmt: skip  # review of 413d548
        if not socket.has_ipv6:
            pytest.skip("no IPv6 on this machine")
        try:
            target6 = _sshd(tmp_path / "target6", "::1", (tmp_path / "keys" / "client.pub").read_text())
        except Exception as exc:  # noqa: BLE001 - no IPv6 loopback
            pytest.skip(f"no IPv6 loopback: {exc}")
        try:
            known = (posture_home / "ssh" / "known_hosts").read_text() + target6.known
            (posture_home / "ssh" / "known_hosts").write_text(known)
            host = {"ansible_host": "::1", "ansible_port": target6.port, "ansible_user": getpass.getuser(),
                    "ansible_ssh_private_key_file": str(jump_lab.client_key),
                    "ansible_python_interpreter": sys.executable}  # fmt: skip
            inventory = write_yaml(tmp_path / "inv6" / "hosts.yml", {"all": {"hosts": {"six": host}}})
            write_yaml(posture_home / "config" / "posture.yaml", {
                "config_version": 1, "inventory": {"sources": [str(inventory)]},
                "segments": [{"name": "six", "networks": ["::1/128"], "jump": self._jump(jump_lab)}]})  # fmt: skip
            scope = make_scope(datetime.now(timezone.utc), include={"cidrs": ["::1/128"]}, exclude={})
            ctx = ServiceContext.from_env()
            scope_import(ctx, write_yaml(tmp_path / "scope6.yaml", scope), actor="tester@test")
            row = check_access(ctx, "all", actor="tester@test")["results"][0]
            assert row["status"] == "ok", row
            assert "Accepted publickey" in jump_lab.jump.log.read_text()
        finally:
            target6.process.terminate()
            target6.process.wait(timeout=5)
            target6.handle.close()

    def test_an_unknown_jump_host_key_stops_the_connection(
        self, jump_lab, posture_home, tmp_path, write_yaml, make_scope
    ):
        (posture_home / "ssh" / "known_hosts").write_text(jump_lab.target.known)  # the target's key only
        ctx = _lab_home(jump_lab, posture_home, tmp_path, write_yaml, make_scope, self._jump(jump_lab))
        row = check_access(ctx, "all", actor="tester@test")["results"][0]
        assert row["status"] == "unreachable" and "Host key verification failed" in row["detail"], row
        assert "Accepted publickey" not in jump_lab.jump.log.read_text()


# ── direct tests (CI policy: every public function named by a test) ──


def test_identity_path_is_the_jump_key_under_the_home_s_ssh_folder(tmp_path):
    zone = _segments({"name": "dmz", "networks": ["192.0.2.0/24"], "jump": JUMP})[0]
    home = _home(tmp_path)
    assert segments.identity_path(home, zone.jump) == tmp_path / "home" / "ssh" / "jump_key"
    assert f"-i {segments.identity_path(home, zone.jump)} " in segments.proxy_command(zone, home, "/usr/bin/ssh")


def test_jump_networks_lists_each_network_behind_a_jump_host_only():
    import ipaddress

    zones = _segments({"name": "dmz", "networks": ["192.0.2.0/24", "2001:db8::/64"], "jump": {**JUMP, "host": "192.0.2.5"}},
                      {"name": "lan", "networks": ["203.0.113.0/24"]},  # reached directly
                      {"name": "ot", "networks": ["198.51.100.0/24"], "jump": JUMP})  # fmt: skip
    assert segments.jump_networks(zones) == [("dmz", ipaddress.ip_network("192.0.2.0/24")),
                                             ("dmz", ipaddress.ip_network("2001:db8::/64")),
                                             ("ot", ipaddress.ip_network("198.51.100.0/24"))]  # fmt: skip
    assert segments.jump_networks(_segments({"name": "lan", "networks": ["203.0.113.0/24"]})) == []
    assert segments.jump_networks(()) == []
