"""What root runs or loads automatically, judged by where it comes from: two steps, the host's
collection of autostart files and the exact lookup of what they name.

Names of programs, units, modules and paths are random for every run: no check may depend on one.
The judging tests answer the controller's own request plan from a stand-in file table (the
lookup's line format); the host scripts themselves run in TestHostScripts."""

from __future__ import annotations

import base64
import os
import secrets
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from src.posture.scanners import provenance
from src.posture.scanners import provenance_refs as refs

UNIT = "[Unit]\nDescription=x\n[Service]\nExecStart={cmd}\n[Install]\nWantedBy=multi-user.target\n"
PLAYBOOKS = Path(provenance.__file__).parents[1] / "ansible" / "playbooks"


def _name(prefix: str = "") -> str:
    return prefix + secrets.token_hex(4)


def _file(owner="O", mode=0o755, uid="0", gid="0", kind="x", real=None, inode="8:1"):
    return {"owner": owner, "mode": mode, "uid": uid, "gid": gid, "kind": kind, "real": real, "inode": inode}


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def _outputs(entries=(), table=None, listeners=(), identity="0", unreadable=(), expected=None, sizes=None,
             libraries=None, cut=False, sockets="ok", odd=(), dangling=None, texts=None):  # fmt: skip
    """The two steps' outputs for these entries (mechanism, path, text), answering the controller's
    own plan from `table` {path: _file(...)} (anything absent is not there) and `texts` {path: text}
    (the text of a file root's shell reads in; one absent is not readable)."""
    table, libraries = table or {}, libraries or {}
    dangling = dangling or {}
    total = len(entries) + len(unreadable) + len(odd) + len(dangling)
    lines = [f"I\t{identity}", f"N\t{total if expected is None else expected}"]
    for mech, path, text in entries:
        lines += [f"Z\t{(sizes or {}).get(path, len(text.encode()))}\t{path}",
                  f"E\t{mech}\t{base64.b64encode(text.encode()).decode()}\t{path}"]  # fmt: skip
    lines += [f"R\t{p}" for p in unreadable] + [f"W\t{p}" for p in odd] + ([f"P\t{sockets}"] if sockets else [])
    lines += [f"G\t{_b64(target)}\t{link}" for link, target in dangling.items()]
    for (
        item
    ) in listeners:  # (pid, port, unit, command line (words, or one string split at spaces), exe[, inode, cwd, ns])
        defaults = ("8:1", "/", "same")
        pid, port, unit, cmdline, exe, inode, cwd, ns = (*item, *defaults[len(item) - 5 :])
        words = cmdline.split(" ") if isinstance(cmdline, str) else list(cmdline)
        argv = base64.b64encode(b"".join(w.encode() + b"\0" for w in words)).decode()
        lines.append(f"L\t{pid}\t{port}\t{_b64(unit)}\t{argv}\t{inode}\t{_b64(cwd)}\t{ns}\t{_b64(exe)}")
    lines += ["T\tlisteners"] if cut else []
    outputs = {"package_manager": {"msg": "dpkg"}, "autorun": {"stdout": "\n".join(lines) + "\n", "rc": 0},
               "verify": {"stdout": "", "rc": 0}}  # fmt: skip
    answered = []
    for n, request in enumerate(provenance.requests(outputs), 1):
        kind, path = request.split(" ", 1)
        if kind == "L":
            for library, (shadows, info) in libraries.get(path, {}).items():
                answered.append(
                    f"D\t{n}\t{info['owner']}\t{int(shadows)}\t{info['mode']:o}\t{info['uid']}\t{info['gid']}\t{library}"
                )
            answered.append(f"K\t{n}")
        elif kind == "R":
            text = (texts or {}).get(path)  # its text, or (text, True) for one longer than the lookup sends
            body, cut = text if isinstance(text, tuple) else (text, False)
            answered.append(f"R\t{n}\t{int(cut)}\t{_b64(body)}" if body is not None else f"X\t{n}")
        elif path in table and (kind != "S" or table[path]["kind"] == "l"):
            f = table[path]
            answered.append(f"C\t{n}\t{f['owner']}\t{f['mode']:o}\t{f['uid']}\t{f['gid']}\t{f['kind']}\t{f['inode']}\t"
                            f"{f['real'] or path}")  # fmt: skip
        else:
            answered.append(f"M\t{n}\t{_nearest(path, table)}")
    answered.append(f"Q\t{len(provenance.requests(outputs))}")
    return {**outputs, "lookup": {"stdout": "\n".join(answered) + "\n", "rc": 0}}


def _nearest(path: str, table: dict) -> str:
    """The lookup's answer for a path not there: the nearest folder of it in `table` (else /)."""
    parent = path
    while (up := os.path.dirname(parent)) != parent:  # dirname("//") is "//": stop where it goes no higher
        parent = up
        if (info := table.get(parent)) and info["kind"] == "d":
            return f"{info['mode']:o} {info['uid']} {info['gid']}\t{_b64(parent)}"
    return f"755 0 0\t{_b64('/')}"


def _found(outputs) -> set[tuple[str, str]]:
    return {(f["rule"]["id"].split(".")[1], f["package"]["path"]) for f in provenance.findings("h", outputs)}


class TestUnits:
    def test_a_unit_no_package_installed_and_its_program_are_both_reported(self):
        unit, program = f"/etc/systemd/system/{_name()}.service", f"/usr/local/bin/{_name()}"
        outputs = _outputs([("systemd", unit, UNIT.format(cmd=program))],
                           {unit: _file("U", 0o644, kind="-"), program: _file("U")})  # fmt: skip
        assert _found(outputs) == {("unowned_autorun", unit), ("unowned_autorun", program)}
        assert provenance.gaps(outputs) == []

    def test_any_exec_prefix_is_read_and_a_helper_others_may_change_is_reported(self):
        unit, program, helper = (
            f"/usr/lib/systemd/system/{_name()}.service",
            f"/usr/sbin/{_name()}",
            f"/usr/libexec/{_name()}",
        )
        text = UNIT.format(cmd=f"-{program} --flag") + f"ExecStartPre=-+{helper}\n"
        outputs = _outputs([("systemd", unit, text)], {unit: _file(kind="-"), program: _file(),
                                                         helper: _file(mode=0o775, gid="1000")})  # fmt: skip
        assert _found(outputs) == {("hijackable_autorun", helper)}

    def test_an_interpreters_script_is_judged_not_only_the_interpreter(self):
        unit, script = f"/usr/lib/systemd/system/{_name()}.service", f"/opt/{_name()}/{_name()}.py"
        outputs = _outputs([("systemd", unit, UNIT.format(cmd=f"/usr/bin/python3 -W ignore {script} /etc/x.yaml"))],
                           {unit: _file(kind="-"), "/usr/bin/python3": _file(), script: _file("U", 0o644, kind="-"),
                            "/etc/x.yaml": _file("U", 0o644, kind="-")})  # fmt: skip
        assert _found(outputs) == {("unowned_autorun", script)}, "the script, not the script's own arguments"

    def test_a_link_is_judged_by_what_it_points_at_and_a_masked_unit_by_nothing(self):
        alias, linked, masked = (f"/etc/systemd/system/{_name()}.service" for _ in range(3))
        target = f"/opt/{_name()}.service"
        outputs = _outputs([("systemd", alias, UNIT.format(cmd="/usr/bin/true")), ("systemd", linked, ""),
                            ("systemd", masked, "")],
                           {alias: _file("O", 0o644, kind="-", real="/usr/lib/systemd/system/x.service"),
                            linked: _file("U", 0o644, kind="-", real=target), masked: _file("U", 0o666, kind="-", real="/dev/null"),
                            "/usr/bin/true": _file()})  # fmt: skip
        assert _found(outputs) == {("unowned_autorun", linked)}

    def test_what_systemd_generates_at_run_time_is_judged_by_what_it_runs(self):
        generated, program = f"/run/systemd/system/{_name()}.service.d/10-x.conf", f"/opt/{_name()}"
        outputs = _outputs([("systemd", generated, f"[Service]\nExecStartPost={program}\n")],
                           {generated: _file("U", 0o644, kind="-"), program: _file("U")})  # fmt: skip
        assert _found(outputs) == {("unowned_autorun", program)}

    def test_a_program_a_local_diversion_put_in_its_packages_place_or_that_changed(self):
        unit, diverted, changed = (
            f"/usr/lib/systemd/system/{_name()}.service",
            f"/usr/sbin/{_name()}",
            f"/usr/sbin/{_name()}",
        )
        text = UNIT.format(cmd=diverted) + f"ExecReload={changed}\n"
        outputs = _outputs([("systemd", unit, text)], {unit: _file(kind="-"), diverted: _file("L"), changed: _file()})
        outputs["verify"] = {"stdout": f"??5?????? {changed}\n", "rc": 1}
        assert _found(outputs) == {("unowned_autorun", diverted), ("unowned_autorun", changed)}


class TestCron:
    def test_a_system_crontab_no_package_installed_and_what_its_lines_run(self):
        crontab, runner, rel = f"/etc/cron.d/{_name()}", f"/etc/{_name()}.py", _name()
        folder, piped = f"/opt/{_name()}", f"/opt/{_name()}"
        text = (f"@reboot root python3 {runner}\n*/5 * * * * root cd {folder} && ./{rel}\n"
                f"0 * * * * root /bin/sh < {piped}\n")  # fmt: skip
        outputs = _outputs([("cron", crontab, text)],
                           {crontab: _file("U", 0o644, kind="-"), "/usr/bin/python3": _file(), "/bin/sh": _file(),
                            runner: _file("U", 0o777, kind="-"), f"{folder}/{rel}": _file("U"), piped: _file("U", 0o644, kind="-")})  # fmt: skip
        assert _found(outputs) == {("unowned_autorun", crontab), ("unowned_autorun", runner), ("hijackable_autorun", runner),
                                   ("unowned_autorun", f"{folder}/{rel}"), ("unowned_autorun", piped)}  # fmt: skip

    def test_a_crontabs_own_path_decides_where_bare_commands_are_found(self):
        crontab, folder, command = "/var/spool/cron/crontabs/root", f"/opt/{_name()}", _name()
        outputs = _outputs([("cron", crontab, f"PATH={folder}:/usr/bin\n0 * * * * {command}\n")],
                           {crontab: _file("U", 0o600, gid="105", kind="-"), f"{folder}/{command}": _file("U"),
                            f"/usr/bin/{command}": _file()})  # fmt: skip
        assert _found(outputs) == {("unowned_autorun", f"{folder}/{command}")}, "root's own crontab is not a package's"

    def test_a_users_own_crontab_runs_as_that_user(self):
        user = _name("u")
        crontab, script, shared = f"/var/spool/cron/crontabs/{user}", f"/home/{user}/bin/{_name()}", f"/srv/{_name()}"
        outputs = _outputs([("cron", crontab, f"0 * * * * {script}\n5 * * * * {shared}\n")],
                           {crontab: _file("U", 0o600, uid="1001", gid="105", kind="-"),
                            script: _file("U", 0o755, uid="1001"), shared: _file("U", 0o777, uid="1002")})  # fmt: skip
        assert _found(outputs) == {("hijackable_autorun", shared)}, "only what others may change, never 'root runs'"


class TestLoadersAndConfig:
    def test_pam_modules_in_any_spelling_and_pam_exec_programs(self):
        pam, hook, module, odd = "/etc/pam.d/common-auth", f"/usr/bin/{_name()}", f"pam_{_name()}.so", f"{_name()}.so"
        security = refs.PAM_DIRS[0]
        text = (f"AUTH [success=1 default=ignore] pam_unix.so nullok\nauth optional pam_exec.so quiet {hook}\n"
                f"session optional {module}\n-session optional ../../../opt/{odd}\n")  # fmt: skip
        outputs = _outputs([("pam", pam, text)], {pam: _file("U", 0o644, kind="-"), f"{security}/pam_unix.so": _file(kind="e"),
                                                    f"{security}/pam_exec.so": _file(kind="e"), hook: _file("U"),
                                                    f"{security}/{module}": _file("U", 0o644, kind="e"),
                                                    f"{security}/../../../opt/{odd}": _file("U", 0o644, kind="e", real=f"/opt/{odd}")})  # fmt: skip
        assert _found(outputs) == {("unowned_autorun", hook), ("unowned_autorun", f"{security}/{module}"),
                                   ("unowned_autorun", f"/opt/{odd}")}  # fmt: skip

    def test_a_bare_preload_is_found_where_the_loader_looks_and_a_shadowing_library_reported(self):
        folder, bare, shadow = f"/opt/{_name()}/lib", f"lib{_name()}.so", f"{_name()}.so.6"
        entries = [("libpath", "/etc/ld.so.conf.d/x.conf", f"{folder}/\n/usr/local/lib\n"),
                   ("preload", "/etc/ld.so.preload", f"{bare}\n")]  # fmt: skip
        outputs = _outputs(entries, {"/etc/ld.so.conf.d/x.conf": _file("U", 0o644, kind="-"),
                                     "/etc/ld.so.preload": _file("U", 0o644, kind="-"), folder: _file("U", 0o755, kind="d"),
                                     f"{folder}/{bare}": _file("U", 0o644, kind="e"), "/usr/local/lib": _file("O", 0o755, kind="d")},
                           libraries={folder: {f"{folder}/{shadow}": (True, _file("U", 0o644)),
                                               f"{folder}/other.so": (False, _file("U", 0o644))}})  # fmt: skip
        assert _found(outputs) == {("unowned_autorun", f"{folder}/{bare}"), ("unowned_autorun", f"{folder}/{shadow}")}

    def test_an_unowned_interpreter_autoload_file_is_a_lead_but_a_packaged_one_is_not(self):
        site = "/usr/local/lib/python3.12/dist-packages"
        planted, packaged = f"{site}/zz-{_name()}.pth", f"{site}/distutils-precedence.pth"
        custom = f"{site}/sitecustomize.py"
        entries = [("autoload", planted, "import os; os.environ.setdefault('X', '1')\n"),
                   ("autoload", packaged, "import sys\n"),
                   ("autoload", custom, "import sys\n")]  # fmt: skip
        table = {planted: _file("U", 0o644, kind="-"), packaged: _file("O", 0o644, kind="-"),
                 custom: _file("O", 0o644, kind="-")}  # fmt: skip
        assert _found(_outputs(entries, table)) == {("unowned_autorun", planted)}, (
            "an unowned .pth/sitecustomize is a lead; a package's own is not"
        )

    def test_an_unowned_world_writable_autoload_file_is_both_unowned_and_hijackable(self):
        # the unowned_autorun half needs autoload to be self-judged (the SELF_JUDGED change); the
        # hijackable half comes from the 0o666 mode. Both must fire for an unowned, writable .pth.
        pth = f"/usr/lib/python3/dist-packages/{_name()}.pth"
        outputs = _outputs([("autoload", pth, "import sys\n")], {pth: _file("U", 0o666, kind="-")})
        assert _found(outputs) == {("unowned_autorun", pth), ("hijackable_autorun", pth)}

    def test_udev_apt_sysctl_and_modprobe_programs_in_every_spelling(self):
        tool, hook, piped, installer = _name(), f"/opt/{_name()}", f"/opt/{_name()}", f"/opt/{_name()}"
        entries = [("udev", "/etc/udev/rules.d/90-x.rules", f'ACTION=="add", RUN:="{tool} --x", RUN{{builtin}}+="kmod load"\n'),
                   ("apt", "/etc/apt/apt.conf.d/99x", f'dpkg {{ post-invoke {{ "{hook} || true"; }}; }};\n'),
                   ("config", "/etc/sysctl.d/90-x.conf", f"kernel.core_pattern = |{piped} %p\n"),
                   ("config", "/etc/modprobe.d/x.conf", f"install usb-storage {installer} --now\n")]  # fmt: skip
        table = {p: _file("O", 0o644, kind="-") for _m, p, _t in entries}
        table |= {f"/usr/lib/udev/{tool}": _file("U"), hook: _file("U"), piped: _file("U"), installer: _file("U")}
        assert _found(_outputs(entries, table)) == {
            ("unowned_autorun", p) for p in (f"/usr/lib/udev/{tool}", hook, piped, installer)
        }

    def test_any_other_path_counts_only_when_it_is_a_program_script_or_library(self):
        conf, program, data = "/etc/logrotate.d/x", f"/opt/{_name()}", f"/var/log/{_name()}.log"
        text = f"{data} {{\n  daily\n  postrotate\n    {program} reload\n  endscript\n}}\n# /opt/old-tool\n"
        outputs = _outputs([("config", conf, text)], {conf: _file("O", 0o644, kind="-"), program: _file("U"),
                                                       data: _file("U", 0o644, kind="-"), "/opt/old-tool": _file("U")})  # fmt: skip
        assert _found(outputs) == {("unowned_autorun", program)}, "data files and comments are not programs"

    def test_nss_modules_in_folders_the_loader_is_told_about(self):
        source = _name("n")
        entries = [("libpath", "/etc/ld.so.conf.d/l.conf", "/usr/local/lib\n"),
                   ("config", "/etc/nsswitch.conf", f"passwd: files {source}\n")]  # fmt: skip
        outputs = _outputs(entries, {p: _file("O", 0o644, kind="-") for _m, p, _t in entries}
                           | {"/usr/local/lib": _file("O", 0o755, kind="d"), f"/usr/local/lib/libnss_{source}.so.2": _file("U", 0o644, kind="e")})  # fmt: skip
        assert _found(outputs) == {("unowned_autorun", f"/usr/local/lib/libnss_{source}.so.2")}


class TestListeners:
    def test_a_program_no_package_installed_or_no_longer_on_disk(self):
        exe, gone = f"/opt/{_name()}", f"/tmp/{_name()} (deleted)"
        outputs = _outputs([], {exe: _file("U")}, listeners=[("9", "4444", "init.scope", exe, exe),
                                                             ("10", "5555", "init.scope", "x", gone)])  # fmt: skip
        assert _found(outputs) == {("unowned_listener", f"{exe}:4444"), ("unowned_listener", f"{gone}:5555")}

    def test_an_interpreter_serving_a_script_no_package_installed(self):
        script = f"/opt/{_name()}.py"
        outputs = _outputs([], {"/usr/bin/python3.12": _file(), script: _file("U", 0o644, kind="-")},
                           listeners=[("7", "9001", "cron.service", f"python3 {script} 9001", "/usr/bin/python3.12")])  # fmt: skip
        (finding,) = provenance.findings("h", outputs)
        assert script in finding["title"] and finding["rule"]["id"] == "persistence.unowned_listener"


@pytest.mark.parametrize(("change", "why"), [
    ({"identity": "1000"}, "only root"), ({"unreadable": ["/var/spool/cron/crontabs"]}, "not readable"),
    ({"expected": 5}, "came back whole"), ({"sizes": {"/etc/pam.d/x": 2 << 20}}, "larger than"),
    ({"cut": True}, "listening processes"),
])  # fmt: skip
def test_anything_short_of_a_whole_collection_retires_nothing(change, why):
    outputs = _outputs([("pam", "/etc/pam.d/x", "")], {"/etc/pam.d/x": _file(kind="-")}, **change)
    assert any(why in g for g in provenance.gaps(outputs)), provenance.gaps(outputs)


@pytest.mark.parametrize("damage", ["missing", "unanswered", "count", "unreadable", "rc"])
def test_anything_short_of_a_whole_lookup_retires_nothing(damage):
    outputs = _outputs([("pam", "/etc/pam.d/x", "auth required pam_unix.so\n")], {"/etc/pam.d/x": _file(kind="-")})
    lines = outputs["lookup"]["stdout"].splitlines()
    outputs["lookup"] = {"missing": None, "unanswered": {"stdout": "\n".join(lines[1:]), "rc": 0},
                         "count": {"stdout": "\n".join(lines[:-1] + ["Q\t1"]), "rc": 0},
                         "unreadable": {"stdout": "\n".join(["X\t2", *lines[:1], *lines[2:]]), "rc": 0},
                         "rc": {**outputs["lookup"], "rc": 2}}[damage]  # fmt: skip
    if outputs["lookup"] is None:
        del outputs["lookup"]
    assert provenance.gaps(outputs), damage


def test_a_whole_reading_has_no_gap_and_a_missing_collector_does():
    assert provenance.gaps(_outputs([("pam", "/etc/pam.d/x", "")], {"/etc/pam.d/x": _file(kind="-")})) == []
    assert provenance.gaps({"package_manager": {"msg": "dpkg"}}) == ["autorun: did not report"]


def _script(playbook: str, task: str) -> str:
    tasks = {t["name"]: t for t in yaml.safe_load((PLAYBOOKS / playbook).read_text())[0]["tasks"]}
    return tasks[task]["vars"]["script"]


@pytest.mark.skipif(not Path("/var/lib/dpkg/info").is_dir(), reason="needs a dpkg host")
class TestHostScripts:
    """The real host scripts, on this machine."""

    def test_the_collection_counts_and_sizes_everything_it_sends(self):
        run = subprocess.run(["sh", "-c", _script("collect_integrity.yml", "collect: autorun"), "posture-autorun"],
                             capture_output=True, text=True, timeout=300, env={**os.environ, "LC_ALL": "C"})  # fmt: skip
        collected = provenance.parse({"stdout": run.stdout, "rc": run.returncode})
        assert run.returncode == 0 and collected.identity == str(os.getuid()) and collected.entries
        assert collected.expected == len(collected.entries) + len(collected.unreadable), "every file sent or said"
        assert all(path in collected.sizes for _m, path, _t in collected.entries)

    def test_the_lookup_answers_every_request_by_its_line(self, tmp_path):
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        diverted = tmp_path / "diverted"
        diverted.write_text("x")
        (bin_dir / "dpkg-divert").write_text(f"#!/bin/sh\necho 'local diversion of {diverted} to {diverted}.real'\n")
        (bin_dir / "dpkg-divert").chmod(0o755)
        script, link, folder = tmp_path / "s.sh", tmp_path / "link", tmp_path / "lib"
        script.write_text("#!/bin/sh\n")
        link.symlink_to(script)
        folder.mkdir()
        shutil.copy("/etc/hostname" if Path("/etc/hostname").exists() else script, folder / "libc.so.6")
        ls = shutil.which("ls") or "/usr/bin/ls"
        requests = [
            f"P {script}",
            f"P {link}",
            f"P {tmp_path}/nope",
            f"P {diverted}",
            f"L {folder}",
            "bogus",
            f"P {ls}",
        ]
        run = subprocess.run(["sh", "-c", _script("collect_provenance.yml", "collect: lookup"), "posture-lookup", "dpkg"],
                             input="\n".join(requests) + "\n", capture_output=True, text=True, timeout=120,
                             env={**os.environ, "PATH": f"{bin_dir}:/usr/bin:/bin", "LC_ALL": "C"})  # fmt: skip
        got = provenance.answers({"stdout": run.stdout})
        assert got.count == len(requests) and got.files[1].kind == "s" and got.files[1].owner == "U"
        assert got.files[2].real == str(script) and 3 in got.missing and got.files[4].owner == "L"
        assert 5 in got.listed and any(shadows for _lib, shadows, _info in got.libraries[5]) and 6 in got.unreadable
        assert got.files[7].owner == "O" and got.files[7].kind == "x"


def test_snap_units_and_programs_are_judged_against_the_images_snapd_mounted():
    snap = _name("s")
    unit, mount = f"/etc/systemd/system/snap.{snap}.daemon.service", f"/snap/{snap}/123"
    fake = f"/etc/systemd/system/snap.{_name('f')}.daemon.service"
    text = f"[Unit]\nX-Snappy=yes\n[Service]\nExecStart=/usr/bin/snap run {snap}.daemon\n"
    entries = [("systemd", unit, text), ("systemd", fake, text)]
    outputs = _outputs(entries, {unit: _file("U", 0o644, kind="-"), fake: _file("U", 0o644, kind="-"),
                                 "/usr/bin/snap": _file(), f"{mount}/bin/daemon": _file("U")},
                       listeners=[("4", "8080", f"snap.{snap}.daemon.service", "x", f"{mount}/bin/daemon")])  # fmt: skip
    outputs["autorun"]["stdout"] += f"S\t{mount}\n"
    assert _found(outputs) == {("unowned_autorun", fake)}, "a snap unit for a snap snapd has not mounted is not one"


class TestThirdReview:
    """What a hostile host tried, and what it now gets."""

    def test_a_small_loader_configuration_cannot_make_the_plan_large(self):
        import time

        folders = "".join(f"/opt/f{i}\n" for i in range(2000))
        names = "".join(f"lib{i}.so\n" for i in range(2000))
        outputs = _outputs([("libpath", "/etc/ld.so.conf.d/x.conf", folders), ("preload", "/etc/ld.so.preload", names)])
        start = time.monotonic()
        planned = provenance.plan(provenance.parse(outputs["autorun"]))
        assert time.monotonic() - start < 5 and len(planned.lines) <= provenance.MAX_LOOKUPS and planned.over
        assert provenance.requests(outputs) == [] and any("library folders" in g for g in provenance.gaps(outputs))

    def test_control_characters_stay_in_their_line_and_a_listed_file_not_found_is_a_gap(self):
        odd = f"/etc/profile.d/{_name()}\x1c.sh"
        outputs = _outputs([("script", odd, "true\n")], {})
        assert provenance.parse(outputs["autorun"]).entries[0][1] == odd
        assert any("listed could not be looked up" in g for g in provenance.gaps(outputs))

    def test_dev_shm_is_looked_at_and_devices_are_not_programs(self):
        planted = f"/dev/shm/.{_name()}.so"
        outputs = _outputs([("preload", "/etc/ld.so.preload", f"{planted}\n"),
                            ("cron", "/etc/crontab", "* * * * * root /usr/bin/x < /dev/null\n")],
                           {"/etc/ld.so.preload": _file("U", 0o644, kind="-"), "/etc/crontab": _file(kind="-"),
                            planted: _file("U", 0o644, kind="e"), "/usr/bin/x": _file(), "/dev/null": _file("U", 0o666, kind="c")})  # fmt: skip
        assert _found(outputs) == {("unowned_autorun", planted)}

    def test_any_program_name_and_any_length_of_command_is_followed(self):
        name = f"ev@{_name()}"
        text = f'DPkg::Post-Invoke {{"{name}";}};\nAPT::Update::Pre-Invoke {{"{" " * 9000}/opt/{name}";}};\n'
        outputs = _outputs([("apt", "/etc/apt/apt.conf.d/99x", text)],
                           {"/etc/apt/apt.conf.d/99x": _file(kind="-"), f"/usr/local/sbin/{name}": _file("U"),
                            f"/opt/{name}": _file("U")})  # fmt: skip
        assert _found(outputs) == {("unowned_autorun", f"/usr/local/sbin/{name}"), ("unowned_autorun", f"/opt/{name}")}

    @pytest.mark.parametrize(("change", "why"), [({"sockets": "missing"}, "no list of listening sockets"),
                                                 ({"sockets": None}, "not reported"),
                                                 ({"odd": ["/etc/systemd/system-generators"]}, "line break or a tab")])  # fmt: skip
    def test_no_socket_list_or_a_name_no_line_can_carry_is_a_gap(self, change, why):
        outputs = _outputs([("pam", "/etc/pam.d/x", "")], {"/etc/pam.d/x": _file(kind="-")}, **change)
        assert any(why in g for g in provenance.gaps(outputs)), provenance.gaps(outputs)

    def test_a_listener_whose_path_now_names_another_file_or_whose_relative_script_is_not_packaged(self):
        exe, script = "/usr/sbin/sshd", f"{_name()}.py"
        folder = f"/srv/{_name()}"
        outputs = _outputs([], {exe: _file(inode="8:100"), "/usr/bin/python3": _file(), f"{folder}/{script}": _file("U", 0o644, kind="-")},
                           listeners=[("5", "22", "ssh.service", f"{exe} -D", exe, "8:999", "/"),
                                      ("6", "8000", "x.service", f"python3 {script}", "/usr/bin/python3", "8:1", folder)])  # fmt: skip
        titles = {f["package"]["path"]: f["title"] for f in provenance.findings("h", outputs)}
        assert "not the file" in titles[f"{exe}:22"] and script in titles["/usr/bin/python3:8000"]


@pytest.mark.skipif(not Path("/var/lib/dpkg/info").is_dir(), reason="needs a dpkg host")
def test_the_lookup_keeps_a_tab_in_a_real_path_and_counts_every_library_it_finds(tmp_path):
    target = tmp_path / "bash_completion\tx"
    target.write_text("#!/bin/sh\n")
    target.chmod(0o755)
    link = tmp_path / "entry.sh"
    link.symlink_to(target)
    folder = tmp_path / "lib"
    folder.mkdir()
    for i in range(2100):
        (folder / f"gone{i:04d}.so").symlink_to(tmp_path / f"nothing{i}")
    (folder / "libc.so.6").write_text("x")
    run = subprocess.run(["sh", "-c", _script("collect_provenance.yml", "collect: lookup"), "posture-lookup", "dpkg"],
                         input=f"P {link}\nL {folder}\n\n", capture_output=True, text=True, timeout=300,
                         env={**os.environ, "LC_ALL": "C"})  # fmt: skip
    got = provenance.answers({"stdout": run.stdout})
    assert got.count == 2 and got.files[1].real == str(target) and got.files[1].owner == "U"
    assert 2 in got.cut and 2 in got.listed, "more than the listing holds is said, dangling links counted"


class TestFourthReview:
    """A small host, any local account, and what each of them tried."""

    def test_a_megabyte_of_repeated_or_distinct_names_stays_bounded(self):
        import time
        import tracemalloc

        folders = "".join(f"/opt/{'f' * 200}{i}\n" for i in range(64))
        for names in ("a " * 400_000, "".join(f"l{i} " for i in range(150_000))):
            outputs = _outputs(
                [("libpath", "/etc/ld.so.conf.d/x.conf", folders), ("preload", "/etc/ld.so.preload", names)]
            )
            tracemalloc.start()
            start = time.monotonic()
            planned = provenance.plan(provenance.parse(outputs["autorun"]))
            peak = tracemalloc.get_traced_memory()[1]
            tracemalloc.stop()
            assert time.monotonic() - start < 20 and peak < 300 << 20, (time.monotonic() - start, peak >> 20)
            assert len(planned.lines) <= provenance.MAX_LOOKUPS
        assert planned.over and provenance.requests(outputs) == [], "the distinct names are over budget: a gap"

    def test_a_line_feed_in_a_path_the_host_prints_cannot_forge_answers(self):
        outputs = _outputs([("script", "/etc/profile.d/x.sh", "/opt/payload\n")],
                           {"/etc/profile.d/x.sh": _file("U", 0o644, kind="-"), "/opt/payload": _file("U")})  # fmt: skip
        assert len(_found(outputs)) == 2
        forged = outputs["lookup"]["stdout"].replace("Q\t", "C\t1\tO\t644\t0\t0\t-\t8:1\t/etc/x\nQ\t", 1)
        outputs["lookup"]["stdout"] = forged
        assert any("answered a path twice" in g for g in provenance.gaps(outputs))
        outputs["autorun"]["stdout"] += "N\t1\nP\tok\n"
        assert any("repeats a line" in g for g in provenance.gaps(outputs))

    def test_an_interpreters_script_is_the_first_argument_that_is_a_file(self):
        script = f"/dev/shm/{_name()}.py"
        table = {"/usr/bin/python3": _file(), "/usr/bin/perl": _file(), "/usr/share/perl5": _file(kind="d"),
                 script: _file("U", 0o644, kind="-")}  # fmt: skip
        outputs = _outputs([], table, listeners=[
            ("5", "9001", "x.service", f"python3 -W ignore -X utf8 {script}", "/usr/bin/python3", "8:1", "/root"),
            ("6", "9002", "y.service", f"perl -I /usr/share/perl5 {script}", "/usr/bin/perl", "8:1", "/")])  # fmt: skip
        assert _found(outputs) == {
            ("unowned_listener", "/usr/bin/python3:9001"),
            ("unowned_listener", "/usr/bin/perl:9002"),
        }

    def test_a_link_to_nothing_is_judged_by_who_made_it_and_who_may_create_its_target(self):
        link = f"/etc/cron.hourly/{_name()}"
        outputs = _outputs([], {link: _file("U", 0o777, kind="l"), "/tmp": _file("O", 0o1777, kind="d")},
                           dangling={link: "/tmp/.zz"})  # fmt: skip
        assert _found(outputs) == {("unowned_autorun", link), ("hijackable_autorun", link)}

    def test_a_working_folder_with_a_line_feed_or_bytes_not_utf8_shifts_nothing(self):
        def listening(cwd):
            return _outputs([], {"/usr/bin/python3": _file()},
                            listeners=[("5", "22", "x.service", "python3 uv", "/usr/bin/python3", "8:1", cwd)])  # fmt: skip

        nameless, unnamed = listening("/tmp/a\nP /home/u/.local/bin"), listening("/tmp/\ufffd")
        for outputs in (nameless, unnamed):
            assert provenance.requests(outputs) == ["P /usr/bin/python3"], "nothing of the folder is asked"
        # no package's file has a name holding a line feed; a name posture cannot look up is a gap
        assert _found(nameless) == {("unowned_listener", "/usr/bin/python3:22")} and provenance.gaps(nameless) == []
        assert _found(unnamed) == set() and any("cannot look up exactly" in g for g in provenance.gaps(unnamed))

    def test_a_listener_whose_program_is_nowhere_or_in_another_namespace(self):
        outputs = _outputs([], {}, listeners=[("5", "4444", "x.service", "x", "/opt/x"),
                                              ("6", "8080", "cri-containerd.scope", "x", "/app/server", "8:1", "/", "other")])  # fmt: skip
        found = {(f["rule"]["id"], f["rule"]["severity"]) for f in provenance.findings("h", outputs)}
        assert found == {("persistence.unowned_listener", "high"), ("persistence.namespaced_listener", "info")}

    def test_dnf_actions_and_tmpfiles_kernel_settings_run_their_commands(self):
        tool, piped = _name(), f"/opt/{_name()}"
        entries = [("config", "/etc/dnf/plugins/post-transaction-actions.d/x.action", f"*:any:{tool} --now\n"),
                   ("config", "/etc/tmpfiles.d/x.conf", f"w /proc/sys/kernel/core_pattern - - - - |{piped} %p\n")]  # fmt: skip
        table = {p: _file("O", 0o644, kind="-") for _m, p, _t in entries} | {
            f"/usr/bin/{tool}": _file("U"),
            piped: _file("U"),
        }
        assert _found(_outputs(entries, table)) == {("unowned_autorun", f"/usr/bin/{tool}"), ("unowned_autorun", piped)}
