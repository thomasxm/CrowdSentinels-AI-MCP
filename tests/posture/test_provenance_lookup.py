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
        assert 1 not in got.files and 1 in got.linefeed, "the payload is not answered under the package file's name"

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
        assert finding["rule"]["id"] == "persistence.unowned_autorun" and finding["rule"]["severity"] == "low"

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


def _answer_as(outputs: dict, path: str, kind: str) -> dict:
    """The lookup's answer for `path` replaced by `kind` (N: a file whose name holds a line feed;
    X: there but not readable)."""
    n = provenance.requests(outputs).index(f"P {path}") + 1
    lines = [line for line in outputs["lookup"]["stdout"].splitlines()
             if line[:1] not in ("C", "M", "X") or line.split("\t")[1] != str(n)]  # fmt: skip
    outputs["lookup"]["stdout"] = "\n".join([f"{kind}\t{n}", *lines]) + "\n"
    return outputs


class TestWhatTheTextSays:
    def test_backticks_are_commands_and_a_glob_is_no_path_to_run(self):
        conf = f"/etc/logrotate.d/{_name()}"
        text = ("/var/log/app/app.log {\n postrotate\n  if [ -s /run/app/app.pid ]; then kill -1 `cat /run/app/app.pid`; fi\n"
                "  logs=`ls /var/log/app/app.log.*`\n  chown app:app $logs\n endscript\n}\n")  # fmt: skip
        table = {conf: _file(kind="-"), "/var/log/app": _file(mode=0o755, uid="999", gid="999", kind="d")}
        for tool in ("cat", "kill", "ls", "chown", "["):
            table[f"/usr/bin/{tool}"] = _file()
        outputs = _outputs([("config", conf, text)], table)
        assert _found(outputs) == set(), "no glob or pid file is a program, and cat is"
        assert "P /usr/bin/cat" in provenance.requests(outputs)

    def test_an_autostart_interpreter_is_read_with_its_own_options(self):
        script = f"/opt/{_name()}.py"
        outputs = _outputs([("script", "/root/.bashrc", f"/usr/bin/python3 -X /usr/bin/ls {script}\n")],
                           {"/root/.bashrc": _file(kind="-"), "/usr/bin/python3": _file(), "/usr/bin/ls": _file(),
                            script: _file("U", 0o644, kind="-")})  # fmt: skip
        assert _found(outputs) == {("unowned_autorun", script)}

    @pytest.mark.parametrize("kind", ["w~", "f+~", "F~"])
    def test_tmpfiles_fields_are_read_as_systemd_tmpfiles_reads_them(self, kind):
        """Quotes taken off, and a base64 argument: nothing of the program is in the file's text."""
        program, conf = f"/opt/{_name()}", f"/etc/tmpfiles.d/{_name()}.conf"
        line = f'{kind} "/proc/sys/kernel/core_pattern" - - - - "{_b64(f"|{program} %p")}"\n'
        outputs = _outputs([("config", conf, line)], {conf: _file(kind="-"), program: _file("U")})
        assert ("unowned_autorun", program) in _found(outputs)

    def test_a_glob_root_runs_is_judged_by_the_folder_it_expands_in(self):
        script = f"/etc/cron.daily/{_name()}"
        outputs = _outputs([("script", script, "for job in /var/spool/jobs/*.sh; do :; done\n/var/spool/jobs/*.sh\n")],
                           {script: _file(kind="s"), "/var/spool/jobs": _file(mode=0o1777, kind="d")})  # fmt: skip
        assert ("hijackable_autorun", "/var/spool/jobs") in _found(outputs)

    def test_a_real_path_with_a_line_feed_is_no_packages(self):
        unit, tool = f"/etc/systemd/system/{_name()}.service", f"/usr/bin/{_name()}"
        outputs = _outputs(
            [("systemd", unit, f"[Service]\nExecStart={tool}\n")], {unit: _file(kind="-"), tool: _file()}
        )
        found = _found(_answer_as(outputs, tool, "N"))
        assert found == {("unowned_autorun", tool)} and provenance.gaps(outputs) == []

    def test_a_candidate_that_cannot_be_read_is_the_one_used(self):
        tool, unit = _name("t"), f"/etc/systemd/system/{_name()}.service"
        table = {unit: _file(kind="-"), f"/usr/bin/{tool}": _file("U")}
        outputs = _answer_as(_outputs([("systemd", unit, f"[Service]\nExecStart={tool}\n")], table),
                             f"/usr/local/sbin/{tool}", "X")  # fmt: skip
        assert _found(outputs) == set(), "the later one is not what runs"
        assert any("could not be read" in g for g in provenance.gaps(outputs))

    def test_a_link_targets_trailing_line_feed_is_kept(self):
        link = f"/etc/cron.daily/{_name()}"
        outputs = _outputs([], {link: _file("U", 0o777, kind="l")}, dangling={link: "/usr/bin/true\n"})
        assert "P /usr/bin/true" not in provenance.requests(outputs)
        assert any("cannot look up exactly" in g for g in provenance.gaps(outputs))


class TestAccountsCannotCrowdOutRoot:
    def test_an_accounts_own_crontab_naming_more_than_posture_reads_leaves_roots_entries_judged(self):
        spool, unit = "/var/spool/cron/crontabs/u", f"/etc/systemd/system/{_name()}.service"
        text = "".join(f"* * * * * /home/u/{i}/x /home/u/{i}/y\n" for i in range(15000))
        entries = [("cron", spool, text), ("systemd", unit, "[Service]\nExecStart=/opt/planted/run\n")]
        table = {spool: _file(mode=0o600, uid="1000", kind="-"), unit: _file("U", 0o644, kind="-"),
                 "/opt/planted/run": _file("U")}  # fmt: skip
        outputs = _outputs(entries, table)
        assert {("unowned_autorun", unit), ("unowned_autorun", "/opt/planted/run")} <= _found(outputs)
        assert len(provenance.requests(outputs)) <= provenance.OWN_LOOKUPS + 10
        assert any("cannot look up exactly" in g for g in provenance.gaps(outputs))

    def test_queued_jobs_without_number_cannot_crowd_out_roots_entries_either(self):
        unit = f"/etc/systemd/system/{_name()}.service"
        jobs = [
            ("atjob", f"/var/spool/cron/atjobs/a{i:05x}", "#!/bin/sh\ntrue\n") for i in range(provenance.MAX_LOOKUPS)
        ]
        table = {unit: _file("U", 0o644, kind="-")}
        outputs = _outputs([*jobs, ("systemd", unit, "[Service]\nExecStart=/usr/bin/true\n")], table)
        assert ("unowned_autorun", unit) in _found(outputs)
        assert not any("more paths to look up than posture reads" in g for g in provenance.gaps(outputs))


class TestScriptsAsTheShellReadsThem:
    def _runs(self, text: str) -> set[str]:
        return {r.candidates[-1] for r in refs.references("script", "/etc/init.d/x", text, ()) if r.how == refs.RUN}

    def test_a_here_documents_body_is_data(self):
        text = "cat << EOF\n/opt/not/a/command here\nEOF\ncat <<-'END'\n\t/opt/nor/this\n\tEND\n/opt/real\n"
        assert self._runs(text) >= {"/opt/real"} and not self._runs(text) & {"/opt/not/a/command", "/opt/nor/this"}

    def test_a_continued_line_is_one_command(self):
        assert "/run/x.pid" not in self._runs("start-stop-daemon --stop --pidfile \\\n    /run/x.pid --name x\n")

    def test_redirections_are_never_words_and_input_is_code_only_for_an_interpreter(self):
        runs = self._runs("while read a b; do :; done < /etc/crypttab\nfoo >/dev/null 2>&1 </etc/motd\n")
        assert not runs & {"/etc/crypttab", "/etc/motd", "/dev/null"}
        found = refs.references("script", "/etc/init.d/x", "sh < /opt/setup.sh\n", ())
        assert any(r.how == refs.SOURCED and r.candidates == ("/opt/setup.sh",) for r in found)

    def test_case_patterns_are_words_to_match_and_their_commands_run(self):
        text = 'case "$1" in\n  start|/dev/zram*) /opt/a/run ;;\n  (stop) /opt/b/run;;\n  *) case $y in z) /opt/c ;; esac ;;\nesac\n'
        assert self._runs(text) == {"/opt/a/run", "/opt/b/run", "/opt/c"}

    def test_a_file_a_packaged_script_sources_is_the_vendors_and_one_a_planted_script_sources_is_judged(self):
        sourced = f"/etc/default/{_name()}"
        text = f". {sourced}\n"
        shipped, planted = f"/etc/init.d/{_name()}", f"/etc/init.d/{_name()}"
        table = {shipped: _file(kind="s"), planted: _file("U", kind="s"), sourced: _file("U", 0o644, kind="-")}
        outputs = _outputs([("script", shipped, text), ("script", planted, text)], table)
        assert _found(outputs) == {("unowned_autorun", planted), ("unowned_autorun", sourced)}
        (finding,) = [f for f in provenance.findings("h", outputs) if f["package"]["path"] == sourced]
        assert planted in finding["title"] and shipped not in finding["title"]
