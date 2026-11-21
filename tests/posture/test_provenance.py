"""What root runs or loads automatically, judged by where it comes from.

Names of programs, units, modules and paths are random for every run: no check may depend on one."""

import base64
import secrets

import pytest

from src.posture.scanners import provenance


def _name(prefix: str = "") -> str:
    return prefix + secrets.token_hex(4)


def _output(entries=(), files=(), listeners=(), unreadable=(), expected=None, rc=0):
    """What collect: autorun prints: entries (mechanism, path, text), files (path, owned, mode[, uid, gid])."""
    lines = [f"N\t{len(entries) + len(unreadable) if expected is None else expected}"]
    lines += [f"E\t{m}\t{base64.b64encode(t.encode()).decode()}\t{p}" for m, p, t in entries]
    lines += [f"R\t{p}" for p in unreadable]
    lines += [f"L\t{pid}\t{port}\t{exe}\t{unit}" for pid, port, exe, unit in listeners]
    for item in files:
        path, owned, mode, uid, gid = (*item, "0", "0")[:5]
        lines.append(f"C\t{'O' if owned else 'U'}\t{mode:o}\t{uid}\t{gid}\t{path}")
    return {"package_manager": {"msg": "dpkg"}, "autorun": {"stdout": "\n".join(lines) + "\n", "rc": rc},
            "verify": {"stdout": "", "rc": 0}}  # fmt: skip


def _found(outputs) -> set[tuple[str, str]]:
    return {(f["rule"]["id"], f["package"]["path"]) for f in provenance.findings("h", outputs)}


UNIT = "[Unit]\nDescription=x\n[Service]\nExecStart={cmd}\n[Install]\nWantedBy=multi-user.target\n"


class TestUnits:
    def test_a_unit_no_package_installed_and_its_program_are_both_high(self):
        unit, program = f"/etc/systemd/system/{_name()}.service", f"/usr/local/bin/{_name()}"
        outputs = _output(
            [("systemd", unit, UNIT.format(cmd=program))], [(unit, False, 0o644), (program, False, 0o755)]
        )
        assert _found(outputs) == {("persistence.unowned_autorun", unit), ("persistence.unowned_autorun", program)}

    def test_a_packaged_unit_running_a_packaged_program_is_fine(self):
        unit, program = f"/usr/lib/systemd/system/{_name()}.service", f"/usr/sbin/{_name()}"
        outputs = _output([("systemd", unit, UNIT.format(cmd=f"-{program} --flag /etc/{_name()}"))],
                          [(unit, True, 0o644), (program, True, 0o755)])  # fmt: skip
        assert _found(outputs) == set()

    def test_an_interpreter_s_script_is_judged_not_only_the_interpreter(self):
        unit, script = f"/usr/lib/systemd/system/{_name()}.service", f"/opt/{_name()}/{_name()}.py"
        outputs = _output([("systemd", unit, UNIT.format(cmd=f"/usr/bin/python3 -u {script}"))],
                          [(unit, True, 0o644), ("/usr/bin/python3", True, 0o755), (script, False, 0o644)])  # fmt: skip
        assert _found(outputs) == {("persistence.unowned_autorun", script)}

    def test_a_program_whose_content_differs_from_its_package_is_high(self):
        unit, program = f"/usr/lib/systemd/system/{_name()}.service", f"/usr/sbin/{_name()}"
        outputs = _output([("systemd", unit, UNIT.format(cmd=program))], [(unit, True, 0o644), (program, True, 0o755)])
        outputs["verify"] = {"stdout": f"??5?????? {program}\n", "rc": 1}
        assert _found(outputs) == {("persistence.unowned_autorun", program)}


class TestCron:
    def test_what_a_root_cron_line_runs_is_judged_and_what_it_only_names_is_not(self):
        crontab, watched, runner = "/var/spool/cron/crontabs/root", f"/usr/local/bin/{_name()}", f"/etc/{_name()}.py"
        text = f"@reboot python3 {runner}\n*/5 * * * * pgrep -f {watched} >/dev/null || {watched} &\n"
        outputs = _output([("cron", crontab, text)], [(crontab, False, 0o600), ("/usr/bin/python3", True, 0o755),
                          ("/usr/bin/pgrep", True, 0o755), (runner, False, 0o777), (watched, False, 0o755)])  # fmt: skip
        assert _found(outputs) == {("persistence.unowned_autorun", runner), ("persistence.hijackable_autorun", runner),
                                   ("persistence.unowned_autorun", watched)}  # fmt: skip

    def test_a_system_crontab_s_user_field_is_not_a_program(self):
        user, program = _name("u"), f"/usr/bin/{_name()}"
        outputs = _output([("cron", "/etc/cron.d/x", f"0 * * * * {user} {program}\n")],
                          [("/etc/cron.d/x", True, 0o644), (program, True, 0o755), (f"/usr/bin/{user}", False, 0o755)])  # fmt: skip
        assert _found(outputs) == set()


class TestPamPreloadAndConfig:
    def test_pam_exec_programs_and_unknown_modules_are_high_standard_ones_fine(self):
        pam, hook = "/etc/pam.d/common-auth", f"/usr/bin/{_name()}"
        module = f"pam_{_name()}.so"
        text = (f"auth [success=1 default=ignore] pam_unix.so nullok\nauth optional pam_exec.so quiet expose_authtok {hook}\n"
                f"session optional {module}\n")  # fmt: skip
        security = "/usr/lib/x86_64-linux-gnu/security"
        outputs = _output([("pam", pam, text)], [(pam, False, 0o644), (f"{security}/pam_unix.so", True, 0o644),
                          (f"{security}/pam_exec.so", True, 0o644), (hook, False, 0o751), (f"{security}/{module}", False, 0o644)])  # fmt: skip
        assert _found(outputs) == {
            ("persistence.unowned_autorun", hook),
            ("persistence.unowned_autorun", f"{security}/{module}"),
        }

    def test_a_preload_in_a_login_script_and_the_library_it_loads(self):
        script, library = f"/etc/profile.d/{_name()}.sh", f"/lib/x86_64-linux-gnu/{_name()}.so"
        outputs = _output([("script", script, f"export LD_PRELOAD={library}\n")],
                          [(script, False, 0o644), (f"/usr{library}", False, 0o644)])  # fmt: skip
        assert _found(outputs) == {
            ("persistence.unowned_autorun", script),
            ("persistence.unowned_autorun", f"/usr{library}"),
        }

    def test_an_nss_module_no_package_installed_is_high(self):
        name = _name("n")
        outputs = _output([("config", "/etc/nsswitch.conf", f"passwd: files {name}\n")],
                          [("/etc/nsswitch.conf", False, 0o644), ("/usr/lib/x86_64-linux-gnu/libnss_files.so.2", True, 0o644),
                           (f"/usr/lib/x86_64-linux-gnu/libnss_{name}.so.2", False, 0o644)])  # fmt: skip
        assert _found(outputs) == {("persistence.unowned_autorun", f"/usr/lib/x86_64-linux-gnu/libnss_{name}.so.2")}

    def test_a_library_folder_others_may_change_is_hijackable(self):
        folder = f"/opt/{_name()}/lib"
        outputs = _output([("libpath", "/etc/ld.so.conf.d/x.conf", f"{folder}\n/usr/local/lib\n")],
                          [("/etc/ld.so.conf.d/x.conf", False, 0o644), (folder, False, 0o777), ("/usr/local/lib", False, 0o755)])  # fmt: skip
        assert _found(outputs) == {("persistence.hijackable_autorun", folder)}


class TestListeners:
    def test_a_packaged_program_under_a_unit_override_no_package_installed(self):
        name, exe = _name(), f"/usr/bin/{_name()}"
        override, packaged = f"/etc/systemd/system/{name}.service", f"/usr/lib/systemd/system/{name}.service"
        outputs = _output([("systemd", override, UNIT.format(cmd=exe)), ("systemd", packaged, UNIT.format(cmd=exe))],
                          [(override, False, 0o644), (packaged, True, 0o644), (exe, True, 0o755)],
                          listeners=[("70", "7000", exe, f"{name}.service")])  # fmt: skip
        assert ("persistence.unowned_listener", exe) in _found(outputs)

    def test_a_listener_whose_program_no_package_installed(self):
        exe = f"/opt/{_name()}"
        outputs = _output([], [(exe, False, 0o755)], listeners=[("9", "4444", exe, "init.scope")])
        assert _found(outputs) == {("persistence.unowned_listener", exe)}


@pytest.mark.parametrize(
    ("change", "why"),
    [({"unreadable": ["/var/spool/cron/crontabs/root"]}, "not readable"), ({"expected": 5}, "came back whole"),
     ({"rc": 2}, "did not finish")],
)  # fmt: skip
def test_anything_short_of_a_whole_reading_retires_nothing(change, why):
    assert any(why in g for g in provenance.gaps(_output([("pam", "/etc/pam.d/x", "")], [], **change)))


def test_a_complete_reading_has_no_gap_and_a_missing_collector_does():
    assert provenance.gaps(_output([("pam", "/etc/pam.d/x", "")], [])) == []
    assert provenance.gaps({"package_manager": {"msg": "dpkg"}}) == ["autorun: did not report"]
