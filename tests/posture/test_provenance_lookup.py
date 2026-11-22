"""The autostart lookup's exact names and the paths that are not there yet (the fifth review):
the real lookup script on this machine, and the controller's judging of what it answers.

Names are random for every run: no check may depend on one."""

from __future__ import annotations

import os
import socket
import subprocess
from pathlib import Path

import pytest
from tests.posture.test_provenance import _b64, _file, _found, _name, _outputs, _script

from src.posture.scanners import provenance
from src.posture.scanners import provenance_refs as refs

DPKG = pytest.mark.skipif(not Path("/var/lib/dpkg/info").is_dir(), reason="needs a dpkg host")


def _run_lookup(requests: list[str], tmp_path: Path, packaged: Path | None = None) -> str:
    """The real lookup script's output for these requests; `packaged` is made a package's file (a
    stand-in dpkg-divert names it the package's side of a local diversion)."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    divert = f"echo 'local diversion of {tmp_path}/elsewhere to {packaged}'" if packaged else "true"
    (bin_dir / "dpkg-divert").write_text(f"#!/bin/sh\n{divert}\n")
    (bin_dir / "dpkg-divert").chmod(0o755)
    run = subprocess.run(["sh", "-c", _script("collect_provenance.yml", "collect: lookup"), "posture-lookup", "dpkg"],
                         input="\n".join(requests) + "\n", capture_output=True, text=True, timeout=300,
                         env={**os.environ, "PATH": f"{bin_dir}:/usr/bin:/bin", "LC_ALL": "C"})  # fmt: skip
    assert run.returncode == 0, run.stderr
    return run.stdout


def _lookup(requests: list[str], tmp_path: Path, packaged: Path | None = None) -> provenance.Answers:
    return provenance.answers({"stdout": _run_lookup(requests, tmp_path, packaged)})


def real_lookup(outputs: dict, tmp_path: Path) -> dict:
    """These collection outputs, with the real lookup script's answers to the controller's plan."""
    stdout = _run_lookup(provenance.requests(outputs), tmp_path)
    return {"package_manager": {"msg": "dpkg"}, "verify": {"stdout": "", "rc": 0}, **outputs,
            "lookup": {"stdout": stdout, "rc": 0}}  # fmt: skip


@DPKG
class TestTheLookupScript:
    def test_a_real_path_ending_in_a_line_feed_is_never_answered_as_the_file_without_it(self, tmp_path):
        packaged, payload = tmp_path / "tool", tmp_path / "tool\n"
        packaged.write_text("#!/bin/sh\n")
        payload.write_text("#!/bin/sh\nevil\n")
        link = tmp_path / "entry"
        link.symlink_to(payload)
        got = _lookup([f"P {link}", f"P {packaged}"], tmp_path, packaged)
        assert got.files[2].owner == "O", "the stand-in package file is the package's"
        assert 1 not in got.files and 1 in got.unreadable, "the payload is not answered under the package file's name"

    def test_a_library_link_to_a_name_ending_in_a_line_feed_is_not_read_whole_and_not_twice(self, tmp_path):
        folder = tmp_path / "lib"
        folder.mkdir()
        (folder / "libc.so.6\n").write_text("x")
        (folder / "libc.so.6").symlink_to(folder / "libc.so.6\n")
        got = _lookup([f"L {folder}"], tmp_path)
        assert 1 in got.cut and 1 in got.listed and not got.conflicts and not got.libraries.get(1)

    def test_a_pipe_and_a_socket_are_devices_not_files(self, tmp_path):
        fifo, sock = tmp_path / "fifo", tmp_path / "sock"
        os.mkfifo(fifo)
        server = socket.socket(socket.AF_UNIX)
        server.bind(str(sock))
        try:
            got = _lookup([f"P {fifo}", f"P {sock}"], tmp_path)
        finally:
            server.close()
        assert got.files[1].kind == "c" and got.files[2].kind == "c"

    def test_a_path_not_there_is_answered_with_the_nearest_folder_that_is(self, tmp_path):
        shared = tmp_path / "shared"
        shared.mkdir()
        shared.chmod(0o1777)
        link = tmp_path / "points-away"
        link.symlink_to(shared / "not-yet" / "job")
        got = _lookup([f"P {shared}/not-yet/deeper/job", f"P {link}"], tmp_path)
        for n in (1, 2):
            assert n in got.missing and got.nearest[n].real == str(shared) and got.nearest[n].mode == 0o1777

    def test_a_library_link_to_nothing_says_where_its_target_would_be_made(self, tmp_path):
        folder, shared = tmp_path / "lib", tmp_path / "shared"
        folder.mkdir()
        shared.mkdir()
        shared.chmod(0o1777)
        (folder / "libhook.so").symlink_to(shared / "libhook.so")
        got = _lookup([f"L {folder}"], tmp_path)
        ((link, near),) = got.leads_nowhere[1]
        assert link == str(folder / "libhook.so") and near.real == str(shared) and 1 in got.listed

    def test_a_link_itself_is_looked_up_not_what_it_points_at(self, tmp_path):
        link = tmp_path / "unit.service"
        link.symlink_to(tmp_path / "gone.service")
        got = _lookup([f"S {link}", f"S {tmp_path}"], tmp_path)
        assert got.files[1].kind == "l" and got.files[1].real == str(link) and got.files[1].owner == "U"
        assert 2 in got.missing


class TestPathsNotThereYet:
    def test_a_file_root_runs_that_another_account_may_create_is_judged_at_its_nearest_folder(self):
        unit, job = f"/etc/systemd/system/{_name()}.service", f"/tmp/{_name()}/deeper/job"
        outputs = _outputs([("systemd", unit, f"[Service]\nExecStart={job}\n")],
                           {unit: _file(kind="-"), "/tmp": _file("O", 0o1777, kind="d")})  # fmt: skip
        assert _found(outputs) == {("hijackable_autorun", "/tmp")}

    def test_a_preloaded_library_not_there_yet_in_a_shared_folder(self):
        outputs = _outputs([("preload", "/etc/ld.so.preload", f"/tmp/{_name()}/libhook.so\n")],
                           {"/etc/ld.so.preload": _file(kind="-"), "/tmp": _file("O", 0o1777, kind="d")})  # fmt: skip
        assert ("hijackable_autorun", "/tmp") in _found(outputs)

    def test_a_folder_earlier_in_roots_path_that_another_account_may_write(self):
        tool, unit = _name("t"), f"/etc/systemd/system/{_name()}.service"
        table = {unit: _file(kind="-"), f"/usr/bin/{tool}": _file(),
                 "/usr/local/bin": _file("O", 0o755, uid="1000", kind="d")}  # fmt: skip
        outputs = _outputs([("systemd", unit, f"[Service]\nExecStart={tool}\n")], table)
        assert _found(outputs) == {("hijackable_autorun", "/usr/local/bin")}, "it comes before /usr/bin"

    def test_a_path_named_only_in_passing_is_not_judged_when_it_is_not_there(self):
        unit = f"/etc/systemd/system/{_name()}.service"
        text = f"[Service]\nExecStartPre=/bin/rm -f /tmp/{_name()}.lock\nExecStart=/usr/bin/true\n"
        outputs = _outputs([("systemd", unit, text)], {unit: _file(kind="-"), "/bin/rm": _file(),
                                                         "/usr/bin/true": _file(), "/tmp": _file(mode=0o1777, kind="d")})  # fmt: skip
        assert _found(outputs) == set()

    def test_a_users_own_crontab_may_use_its_own_folders(self):
        spool, home = "/var/spool/cron/crontabs/u", "/home/u"
        table = {spool: _file(mode=0o600, uid="1000", kind="-"), home: _file(mode=0o755, uid="1000", kind="d")}
        outputs = _outputs([("cron", spool, f"* * * * * {home}/{_name()}/run.sh\n")], table)
        assert _found(outputs) == set()

    def test_a_library_link_to_nothing_in_a_loader_folder(self):
        folder, link = f"/opt/{_name()}/lib", "/opt/x/lib/libhook.so"
        conf = "/etc/ld.so.conf.d/x.conf"
        outputs = _outputs([("libpath", conf, f"{folder}\n")], {conf: _file(kind="-"), folder: _file(kind="d")})
        lines = outputs["lookup"]["stdout"].splitlines()
        n = next(i for i, r in enumerate(provenance.requests(outputs), 1) if r == f"L {folder}")
        lines.insert(0, f"H\t{n}\t1777 0 0\t{_b64('/tmp')}\t{_b64(link)}")
        outputs["lookup"]["stdout"] = "\n".join(lines) + "\n"
        assert _found(outputs) == {("hijackable_autorun", link)}


class TestLinksToNothing:
    def test_an_enablement_link_debians_helper_made_is_the_packagings(self):
        link = f"/etc/systemd/system/multi-user.target.wants/{_name()}.service"
        made = f"{provenance.HELPER_STATE}/{link.removeprefix('/etc/systemd/system/')}"
        outputs = _outputs([], {link: _file("U", 0o777, kind="l"), made: _file("U", 0o644, kind="-")},
                           dangling={link: "/usr/lib/systemd/system/gone.service"})  # fmt: skip
        assert _found(outputs) == set()

    def test_a_link_no_package_made_runs_nothing_yet_and_is_said_as_such(self):
        link = f"/etc/systemd/system/multi-user.target.wants/{_name()}.service"
        outputs = _outputs(
            [], {link: _file("U", 0o777, kind="l")}, dangling={link: "/usr/lib/systemd/system/x.service"}
        )
        (finding,) = provenance.findings("h", outputs)
        assert finding["rule"]["id"] == "persistence.unowned_autorun" and finding["rule"]["severity"] == "medium"

    def test_a_target_name_with_a_line_feed_is_not_asked_and_is_a_gap(self):
        link = f"/etc/cron.daily/{_name()}"
        outputs = _outputs([], {link: _file("U", 0o777, kind="l")}, dangling={link: "/tmp/x\nP /etc/shadow"})
        assert "P /etc/shadow" not in provenance.requests(outputs)
        assert any("cannot look up exactly" in g for g in provenance.gaps(outputs))


class TestOneAccountBlindsNothing:
    @pytest.mark.parametrize("path", ["/home/u/\ufffd", "/home/u/" + "a" * 1100])
    def test_a_path_posture_cannot_name_is_left_out_and_said_and_the_rest_still_judged(self, path):
        spool, unit = "/var/spool/cron/crontabs/u", f"/etc/systemd/system/{_name()}.service"
        entries = [("cron", spool, f"* * * * * {path}\n"), ("systemd", unit, "[Service]\nExecStart=/opt/x/run\n")]
        table = {spool: _file(mode=0o600, uid="1000", kind="-"), unit: _file("U", 0o644, kind="-"),
                 "/opt/x/run": _file("U")}  # fmt: skip
        outputs = _outputs(entries, table)
        assert {("unowned_autorun", unit), ("unowned_autorun", "/opt/x/run")} <= _found(outputs)
        assert any("cannot look up exactly" in g for g in provenance.gaps(outputs))

    def test_a_crontab_path_naming_many_folders_costs_a_bounded_amount(self):
        spool = "/etc/cron.d/x"
        text = "PATH=" + ":".join(f"/d{i}" + "x" * 300 for i in range(3000)) + "\n" + "* * * * * root tool\n"
        token = refs.BUDGET.set(refs.Budget(10**6))
        try:
            (ref,) = [r for r in refs.references("cron", spool, text, ()) if r.how == refs.RUN]
            assert len(ref.candidates) == refs.MAX_DIRS and refs.BUDGET.get().unnamed == 3000 - refs.MAX_DIRS
        finally:
            refs.BUDGET.reset(token)


class TestKernelSettings:
    @pytest.mark.parametrize("kind", ["w", "w+", "w!", "w-", "w+!", "w~", "w~!"])
    def test_every_tmpfiles_write_of_a_pipe_program_is_read(self, kind):
        program, conf = f"/opt/{_name()}", f"/etc/tmpfiles.d/{_name()}.conf"
        value = f"|{program} %p"
        argument = _b64(value) if "~" in kind else value
        outputs = _outputs([("config", conf, f"{kind} /proc/sys/kernel/core_pattern - - - - {argument}\n")],
                           {conf: _file(kind="-"), program: _file("U")})  # fmt: skip
        assert ("unowned_autorun", program) in _found(outputs)

    def test_a_core_file_folder_is_no_program(self):
        conf = f"/etc/sysctl.d/{_name()}.conf"
        outputs = _outputs([("config", conf, "kernel.core_pattern = /tmp/core.%e.%p\nkernel/modprobe = /opt/m\n")],
                           {conf: _file(kind="-"), "/tmp": _file(mode=0o1777, kind="d"), "/opt/m": _file("U")})  # fmt: skip
        assert _found(outputs) == {("unowned_autorun", "/opt/m")}
