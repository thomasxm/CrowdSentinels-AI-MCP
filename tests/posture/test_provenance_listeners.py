"""Listening programs and the code an interpreter serving a socket runs (the fifth review): the
controller's judging of the collection's listener lines, and the real collection script with
real listeners on this machine.

Names are random for every run: no check may depend on one."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
from tests.posture.test_provenance import _file, _name, _outputs, _script
from tests.posture.test_provenance_lookup import real_lookup

from src.posture.scanners import provenance

PY = "/usr/bin/python3.12"


def _rules(outputs) -> dict[str, str]:
    return {f["package"]["path"]: f["rule"]["id"].split(".")[1] for f in provenance.findings("h", outputs)}


class TestInterpreterCode:
    """What any local account can make its listener's command line say."""

    @pytest.mark.parametrize("argv", [
        ["python3", "-X", "/usr/bin/ls", "{s}"],
        ["nginx", "{s}"],  # argv[0] renamed: the interpreter is the program the kernel runs
        ["python3", *["-X", "o1"] * 8, "{s}"],
        ["python3", "-uW", "ignore", "{s}", "--port", "1"],
    ])  # fmt: skip
    def test_its_script_is_found_whatever_comes_before_it(self, argv):
        script = f"/tmp/{_name()} x.py"  # a space: the host sends the words as they are
        argv = [w.replace("{s}", script) for w in argv]
        table = {PY: _file(), "/usr/bin/ls": _file(), script: _file("U", 0o644, kind="-")}
        outputs = _outputs([], table, listeners=[("7", "9001", "x.service", argv, PY)])
        assert _rules(outputs) == {f"{PY}:9001": "unowned_listener"}

    @pytest.mark.parametrize(("argv", "program"), [
        (["ruby", "--enable", "/usr/bin/x", "{s}"], "/usr/bin/ruby3.3"),  # --enable and --disable take a value
        (["zsh", "--emulate", "/usr/bin/x", "{s}"], "/usr/bin/zsh"),
        (["perl", "-l0", "-w", "{s}"], "/usr/bin/perl"),
    ])  # fmt: skip
    def test_an_options_value_is_never_taken_for_the_script(self, argv, program):
        script = f"/tmp/{_name()}"
        argv = [w.replace("{s}", script) for w in argv]
        table = {program: _file(), "/usr/bin/x": _file(kind="s"), script: _file("U", 0o644, kind="-")}
        outputs = _outputs([], table, listeners=[("7", "9001", "x.service", argv, program)])
        assert _rules(outputs) == {f"{program}:9001": "unowned_listener"}

    def test_a_script_deleted_after_it_started(self):
        outputs = _outputs(
            [], {PY: _file()}, listeners=[("7", "9001", "x.service", ["python3", f"/tmp/{_name()}.py"], PY)]
        )
        (finding,) = provenance.findings("h", outputs)
        assert "no longer on disk" in finding["title"] and finding["rule"]["severity"] == "high"

    @pytest.mark.parametrize(("argv", "cwd"), [
        (["python3", "-c", "import socket"], "/"),
        (["python3", "-m", "gunicorn", "-c", "/etc/gunicorn.conf.py", "app:app"], "/srv"),
        (["python3"], "/"),
        (["perl", "-MEvil", "/usr/bin/x"], "/"),  # a module it finds by searching
        (["perl", "-I", "/tmp/m", "/usr/bin/x"], "/"),  # a folder it finds modules in
        (["perl", "-S", "x"], "/"),  # its own PATH
        (["perl", "-x -e1", "/usr/bin/x"], "/"),  # a switch word holding a blank
        (["node", "--import", "data:text/javascript,1", "/usr/bin/x"], "/"),
        (["node", "-r", "dotenv/config", "/usr/bin/x"], "/"),
        (["php", "-d", "auto_prepend_file=/tmp/a.php", "/usr/bin/x"], "/"),
        (["php", "-c", "/tmp/php.ini", "/usr/bin/x"], "/"),
    ])  # fmt: skip
    def test_code_that_cannot_be_named_is_said_not_passed_and_blinds_nothing(self, argv, cwd):
        program = {
            "perl": "/usr/bin/perl",
            "node": "/usr/bin/node",
            "php": "/usr/bin/php8.2",
            "ruby": "/usr/bin/ruby",
        }.get(argv[0], PY)
        table = {program: _file(), "/etc/gunicorn.conf.py": _file("U", 0o644, kind="-"), "/usr/bin/x": _file(kind="s")}
        outputs = _outputs([], table, listeners=[("7", "9001", "x.service", argv, program, "8:1", cwd)])
        (finding,) = provenance.findings("h", outputs)
        assert finding["rule"]["id"] == "persistence.untraced_listener" and finding["rule"]["severity"] == "info"
        assert provenance.gaps(outputs) == []

    def test_a_file_of_code_an_option_loads(self):
        pre, node = f"/srv/{_name()}/pre.js", "/usr/bin/node"
        table = {node: _file(), pre: _file("U", 0o644, kind="-"), "/srv/app/server.js": _file(kind="-")}
        argv = ["node", "--enable-source-maps", "-r", pre, "--require", "dotenv/config", "server.js"]
        outputs = _outputs([], table, listeners=[("7", "3000", "x.service", argv, node, "8:1", "/srv/app")])
        assert pre in provenance.findings("h", outputs)[0]["title"]


class TestPrograms:
    def test_a_private_mount_running_this_hosts_file_is_judged_and_a_containers_is_not(self):
        mine, theirs = f"/opt/{_name()}", "/app/server"
        table = {mine: _file("U", inode="8:5"), theirs: _file("U", inode="8:6")}
        outputs = _outputs([], table, listeners=[("5", "4444", "x.service", "x", mine, "8:5", "/", "other"),
                                                 ("6", "8080", "c.scope", "x", theirs, "9:1", "/", "other")])  # fmt: skip
        assert _rules(outputs) == {f"{mine}:4444": "unowned_listener", f"{theirs}:8080": "namespaced_listener"}

    def test_a_program_whose_name_holds_a_line_feed_is_no_packages(self):
        exe = f"/usr/bin/{_name()}\n"
        outputs = _outputs([], {}, listeners=[("5", "4444", "x.service", "x", exe)])
        assert _rules(outputs) == {f"{exe}:4444": "unowned_listener"} and provenance.gaps(outputs) == []

    def test_a_unit_whose_name_is_escaped_is_its_unit_file(self):
        unit = f"{_name()}\\x2dweb.service"
        path = f"/etc/systemd/system/{unit}"
        outputs = _outputs([("systemd", path, "[Service]\nExecStart=/usr/bin/true\n")],
                           {path: _file("U", 0o644, kind="-"), "/usr/bin/true": _file()},
                           listeners=[("5", "80", unit, "x", "/usr/bin/true")])  # fmt: skip
        assert _rules(outputs)["/usr/bin/true:80"] == "unowned_listener"


SERVER = """import socket, sys, time
if len(sys.argv) > 2:
    import ctypes
    ctypes.CDLL(None).prctl(15, sys.argv[2].encode(), 0, 0, 0)  # PR_SET_NAME: the name the process chooses
s = socket.socket()
s.bind(("127.0.0.1", 0))
s.listen()
print(s.getsockname()[1], flush=True)
time.sleep(120)
"""


@pytest.mark.skipif(
    not Path("/var/lib/dpkg/info").is_dir() or not Path("/usr/bin/python3").exists(),
    reason="needs a dpkg host and its packaged python3",
)
class TestTheCollectionScript:
    """The real collection, with real listeners of this test's own."""

    @pytest.fixture(scope="class")
    def collected(self, tmp_path_factory):
        folder = tmp_path_factory.mktemp("srv")
        (folder / "srv.py").write_text(SERVER)
        (folder / "my app.py").write_text(SERVER)
        python = os.path.realpath("/usr/bin/python3")  # a package's: what it runs is what is judged
        runs = [([python, "srv.py"], "relative"), ([python, "srv.py", "ab\ncd"], "named"),
                ([python, str(folder / "my app.py")], "spaced")]  # fmt: skip
        servers = {}
        try:
            for argv, label in runs:
                process = subprocess.Popen(argv, cwd=folder, stdout=subprocess.PIPE, text=True)
                servers[label] = (process, process.stdout.readline().strip())
            run = subprocess.run(["sh", "-c", _script("collect_integrity.yml", "collect: autorun"), "posture-autorun"],
                                 capture_output=True, text=True, timeout=300, env={**os.environ, "LC_ALL": "C"})  # fmt: skip
        finally:
            for process, _port in servers.values():
                process.kill()
                process.wait()
        assert run.returncode == 0, run.stderr
        by_pid = {str(p.pid): label for label, (p, _port) in servers.items()}
        return folder, python, by_pid, servers, run.stdout

    def test_every_listener_is_found_by_its_socket_whatever_its_name(self, collected):
        _folder, _python, by_pid, servers, stdout = collected
        found = {listener.pid: listener for listener in provenance.parse({"stdout": stdout}).listeners}
        for pid, label in by_pid.items():
            assert pid in found, f"the {label} listener has its line"
            assert found[pid].port == servers[label][1]

    def test_its_folder_program_and_words_come_back_exactly(self, collected):
        folder, python, by_pid, _servers, stdout = collected
        found = {listener.pid: listener for listener in provenance.parse({"stdout": stdout}).listeners}
        mine = {label: found[pid] for pid, label in by_pid.items()}
        assert mine["relative"].cwd == str(folder) and mine["relative"].exe == python
        assert mine["relative"].argv == (python, "srv.py") and mine["spaced"].argv == (
            python,
            str(folder / "my app.py"),
        )
        assert not provenance.parse({"stdout": stdout}).socket_lines

    def test_its_script_is_judged_through_the_real_lookup(self, collected, tmp_path):
        folder, _python, by_pid, _servers, stdout = collected
        keep = [line for line in stdout.splitlines() if line.startswith(("I\t", "P\t"))]
        keep += [line for line in stdout.splitlines() if line.startswith("L\t") and line.split("\t")[1] in by_pid]
        outputs = real_lookup({"autorun": {"stdout": "N\t0\n" + "\n".join(keep) + "\n", "rc": 0}}, tmp_path)
        titles = {f["title"] for f in provenance.findings("h", outputs)}
        for script in (folder / "srv.py", folder / "my app.py"):
            assert any(f"it runs {script}, which no package installed" in t for t in titles), titles


def test_this_hosts_interpreter_in_another_namespace_is_said_not_judged_through_this_hosts_files():
    script = "/usr/lib/app/server.py"  # packaged here; what the process sees at that path is its own namespace's
    table = {PY: _file(inode="8:7"), script: _file(kind="-")}
    outputs = _outputs([], table, listeners=[("7", "9001", "x.service", ["python3", script], PY, "8:7", "/", "other")])
    assert _rules(outputs) == {f"{PY}:9001": "namespaced_listener"}
