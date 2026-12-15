"""ansible-runner executor: real playbook runs, scope-limited, with enforced host verification."""

from __future__ import annotations

import getpass
import json
import os
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from src.posture.config.models import AnsibleRunnerConfig
from src.posture.executors import collections as collections_module
from src.posture.executors import runner as runner_module
from src.posture.executors.limits import addressable
from src.posture.executors.runner import RunRequest, run_playbook
from src.posture.executors.settings import (
    CONTROL_DIR_IN_IMAGE,
    CONTROL_PERSIST_SECONDS,
    SOCKET_PATH_MAX,
    SSH_CONTROL_NAME,
    enforced_extravars,
    run_envvars,
    ssh_args,
)
from src.posture.ledger import read_entries
from src.posture.service import ServiceContext, check_access, scope_import

pytestmark = pytest.mark.skipif(
    sys.version_info < (3, 11), reason="posture extra needs Python >= 3.11 (ansible-core controller floor)"
)

LOOPBACK_SCOPE = {"include": {"cidrs": ["127.0.0.0/8"]}, "exclude": {}}


def _home(posture_home: Path, tmp_path: Path, write_yaml, make_scope, hosts: dict, **config) -> ServiceContext:
    inventory = write_yaml(tmp_path / "inv" / "hosts.yml", {"all": {"hosts": hosts}})
    write_yaml(
        posture_home / "config" / "posture.yaml",
        {"config_version": 1, "inventory": {"sources": [str(inventory)]}, **config},
    )
    scope = write_yaml(tmp_path / "scope.yaml", make_scope(datetime.now(timezone.utc), **LOOPBACK_SCOPE))
    ctx = ServiceContext.from_env()
    scope_import(ctx, scope, actor="tester@test")
    return ctx


def _local(address: str, **extra) -> dict:
    return {
        "ansible_connection": "local",
        "ansible_host": address,
        "ansible_python_interpreter": sys.executable,
        **extra,
    }


def _by_host(result: dict) -> dict:
    return {row["host"]: row for row in result["results"]}


class TestEnforcedSettings:
    def test_inventory_cannot_weaken_host_verification(self, tmp_path):
        known_hosts = tmp_path / "ssh" / "known_hosts"
        extra = enforced_extravars(known_hosts)
        assert extra["ansible_host_key_checking"] is True
        assert extra["ansible_ssh_host_key_checking"] is True
        assert extra["ansible_psrp_cert_validation"] == "validate"
        assert extra["ansible_winrm_server_cert_validation"] == "validate"
        for flag in (
            "StrictHostKeyChecking=yes",
            "ForwardAgent=no",
            "ForwardX11=no",
            f"UserKnownHostsFile={known_hosts}",
        ):
            assert flag in extra["ansible_ssh_args"]
        env = run_envvars(known_hosts, None)
        assert env["ANSIBLE_HOST_KEY_CHECKING"] == "True"
        assert env["ANSIBLE_RETRY_FILES_ENABLED"] == "False"
        assert "ANSIBLE_CONFIG" not in env

    @pytest.mark.parametrize(
        ("name", "ok"),
        [
            ("web01.corp.example", True),
            ("db_02", True),
            ("*", False),
            ("web*", False),
            ("web[01:09]", False),
            ("prod:&linux", False),
            ("!excluded", False),
            ("2001:db8::5", False),
            ("-x", False),
            ("a,b", False),
        ],
    )
    def test_only_plain_names_are_addressable(self, name, ok):
        assert addressable(name) is ok


class TestCheckAccessLocal:
    def test_runs_only_admitted_hosts_and_records_the_run(
        self, posture_home, tmp_path, write_yaml, make_scope, monkeypatch
    ):
        monkeypatch.setattr(collections_module, "installed_collections", lambda **_: frozenset())
        hosts = {
            "controller": _local("127.0.0.1", posture_asset_class="server_general"),
            "outsider": _local("198.51.100.50"),  # would succeed if run: must be refused, never run
            "win01": {"ansible_connection": "psrp", "ansible_host": "127.0.0.2"},
        }
        ctx = _home(posture_home, tmp_path, write_yaml, make_scope, hosts)
        result = check_access(ctx, "all", actor="tester@test")
        rows = _by_host(result)
        assert rows["controller"]["status"] == "ok"
        assert rows["win01"]["status"] == "not_run"
        assert rows["win01"]["detail"] == "collection_missing:ansible.windows"
        assert [r["name"] for r in result["refused"]] == ["outsider"]
        assert "outsider" not in rows
        (run,) = result["runs"]
        assert run["playbook"] == "check_access_posix.yml" and run["hosts"] == ["controller"]
        actions = [entry["action"] for entry in read_entries(ctx.home.ledger_file)]
        assert actions == ["scope_imported", "run_started", "run_finished"]
        run_dir = ctx.home.runs_dir / run["run_id"]
        assert run_dir.is_dir() and stat.S_IMODE(run_dir.stat().st_mode) == 0o700

    def test_nothing_admitted_means_nothing_runs(self, posture_home, tmp_path, write_yaml, make_scope):
        ctx = _home(posture_home, tmp_path, write_yaml, make_scope, {"outsider": _local("198.51.100.50")})
        result = check_access(ctx, "all", actor="tester@test")
        assert result["runs"] == [] and result["results"] == []
        assert [e["action"] for e in read_entries(ctx.home.ledger_file)] == ["scope_imported"]

    def test_name_colliding_with_a_group_is_not_run(self, posture_home, tmp_path, write_yaml, make_scope):
        inventory = write_yaml(
            tmp_path / "inv" / "hosts.yml",
            {
                "all": {
                    "hosts": {"linux": _local("127.0.0.1")},
                    "children": {"linux": {"hosts": {"other": _local("127.0.0.3")}}},
                }
            },
        )
        write_yaml(
            posture_home / "config" / "posture.yaml", {"config_version": 1, "inventory": {"sources": [str(inventory)]}}
        )
        scope = write_yaml(tmp_path / "scope.yaml", make_scope(datetime.now(timezone.utc), **LOOPBACK_SCOPE))
        ctx = ServiceContext.from_env()
        scope_import(ctx, scope, actor="tester@test")
        rows = _by_host(check_access(ctx, "host:linux", actor="tester@test"))
        assert rows["linux"] == {"host": "linux", "status": "not_run", "detail": "name_collides_with_group"}


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture
def sshd(tmp_path):
    """A real, unprivileged OpenSSH server on loopback with its own host and client keys."""
    binary = shutil.which("sshd") or "/usr/sbin/sshd"
    if not Path(binary).is_file():
        pytest.skip("sshd (openssh-server) is not installed on this machine")
    base = tmp_path / "sshd"
    base.mkdir(mode=0o700)
    for key in ("host_key", "client_key"):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(base / key)], check=True)
    (base / "authorized_keys").write_text((base / "client_key.pub").read_text())
    port = _free_port()
    config = base / "sshd_config"
    config.write_text(
        f"Port {port}\nListenAddress 127.0.0.1\nHostKey {base / 'host_key'}\nPidFile {base / 'sshd.pid'}\n"
        f"AuthorizedKeysFile {base / 'authorized_keys'}\nPasswordAuthentication no\n"
        "KbdInteractiveAuthentication no\nPubkeyAuthentication yes\nStrictModes no\nUsePAM no\n"
        f"AllowUsers {getpass.getuser()}\n"
    )
    log = (base / "sshd.log").open("w")
    process = subprocess.Popen([binary, "-D", "-e", "-f", str(config)], stdout=subprocess.DEVNULL, stderr=log)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            break
        except OSError:
            time.sleep(0.1)
    else:
        process.terminate()
        pytest.fail(f"sshd did not start: {(base / 'sshd.log').read_text()}")
    key_type, key = (base / "host_key.pub").read_text().split()[:2]
    yield SimpleNamespace(
        port=port,
        client_key=base / "client_key",
        known_hosts_line=f"[127.0.0.1]:{port} {key_type} {key}\n",
        log=base / "sshd.log",
    )
    process.terminate()
    process.wait(timeout=5)
    log.close()


def _ssh_host(target, **extra) -> dict:
    return {
        "ansible_host": "127.0.0.1",
        "ansible_port": target.port,
        "ansible_user": getpass.getuser(),
        "ansible_ssh_private_key_file": str(target.client_key),
        "ansible_python_interpreter": sys.executable,
        **extra,
    }


class TestCheckAccessOverRealSsh:
    def test_known_host_key_connects(self, sshd, posture_home, tmp_path, write_yaml, make_scope):
        ctx = _home(posture_home, tmp_path, write_yaml, make_scope, {"ssh01": _ssh_host(sshd)})
        ctx.home.known_hosts.parent.mkdir(mode=0o700)
        ctx.home.known_hosts.write_text(sshd.known_hosts_line)
        rows = _by_host(check_access(ctx, "all", actor="tester@test"))
        assert rows["ssh01"]["status"] == "ok", rows

    def test_inventory_cannot_turn_off_host_key_checking(self, sshd, posture_home, tmp_path, write_yaml, make_scope):
        weakened = _ssh_host(
            sshd, ansible_host_key_checking=False, ansible_ssh_common_args="-o StrictHostKeyChecking=no"
        )
        ctx = _home(posture_home, tmp_path, write_yaml, make_scope, {"ssh01": weakened})
        row = _by_host(check_access(ctx, "all", actor="tester@test"))["ssh01"]
        assert row["status"] == "unreachable"
        assert "Host key verification failed" in row["detail"]


def _ssh_options(args: str) -> set[str]:
    """The `-o` values of an ssh argument string."""
    argv = shlex.split(args)
    return {argv[i + 1] for i, arg in enumerate(argv[:-1]) if arg == "-o"}


def _request(**extra) -> RunRequest:
    fields = {"run_id": "20261208T000001Z-0000abcd", "playbook": "check_access_posix.yml", "hosts": ("controller",),
              "sources": (), "job_timeout": 60, "idle_timeout": 60,
              "pins": {"controller": {"target": "127.0.0.1", "connection": "local"}}}  # fmt: skip
    return RunRequest(**{**fields, **extra})


@pytest.fixture
def runtime_dir(monkeypatch):
    """A short, private stand-in for /run/user/<uid>, the login session's own directory."""
    path = Path(tempfile.mkdtemp(prefix="run-", dir="/tmp"))
    monkeypatch.setattr(runner_module, "RUNTIME_DIR", str(path))
    yield path
    shutil.rmtree(path, ignore_errors=True)


def _record_control_dir(monkeypatch, seen: dict, then=None):
    """Stand in for _invoke: note the socket directory the run was given (and its mode), then fail."""

    def invoke(*_args, control_dir=None, **_kwargs):
        seen["dir"] = control_dir
        if control_dir is not None:
            seen["mode"] = stat.S_IMODE(os.stat(control_dir).st_mode)
            seen["owner"] = os.stat(control_dir).st_uid
        raise RuntimeError("stop here")

    monkeypatch.setattr(runner_module, "_invoke", then or invoke)


class TestPipeliningAndConnectionReuse:
    """Pipelining (one SSH login per module run instead of about six) is on unless posture.yaml turns
    it off. Reusing one connection per host for a whole run is off unless posture.yaml turns it on;
    then only the run's own socket, in a fresh private directory removed after the run, is used."""

    def test_config_and_run_requests_default_to_pipelining_without_reuse(self):
        settings = AnsibleRunnerConfig()
        assert settings.pipelining is True and settings.ssh_connection_reuse is False
        request = _request()
        assert request.pipelining is True and request.ssh_reuse is False

    def test_pipelining_is_on_by_default(self, tmp_path):
        # both of the ssh plugin's names for it: an inventory could otherwise set the other one
        known_hosts = tmp_path / "known_hosts"
        extra = enforced_extravars(known_hosts)
        assert extra["ansible_pipelining"] is True and extra["ansible_ssh_pipelining"] is True
        assert run_envvars(known_hosts, None)["ANSIBLE_PIPELINING"] == "True"

    def test_pipelining_can_be_turned_off(self, tmp_path):
        known_hosts = tmp_path / "known_hosts"
        extra = enforced_extravars(known_hosts, pipelining=False)
        assert extra["ansible_pipelining"] is False and extra["ansible_ssh_pipelining"] is False
        assert run_envvars(known_hosts, None, pipelining=False)["ANSIBLE_PIPELINING"] == "False"

    def test_without_reuse_every_connection_logs_in_as_before(self, tmp_path):
        known_hosts = tmp_path / "known_hosts"
        assert ssh_args(known_hosts) == ssh_args(known_hosts, None)
        options = _ssh_options(ssh_args(known_hosts))
        assert {"ControlMaster=no", "ControlPath=none"} <= options
        assert not any(option.startswith("ControlPersist") for option in options)

    def test_reuse_uses_only_the_run_s_own_socket_directory(self, tmp_path):
        known_hosts, control_dir = tmp_path / "known_hosts", "/run/user/1000/pcm-abc12345"
        for args in (
            ssh_args(known_hosts, control_dir),
            enforced_extravars(known_hosts, control_dir=control_dir)["ansible_ssh_args"],
            run_envvars(known_hosts, None, control_dir=control_dir)["ANSIBLE_SSH_ARGS"],
        ):
            options = _ssh_options(args)
            assert {
                "ControlMaster=auto",
                f"ControlPath={control_dir}/%C",
                f"ControlPersist={CONTROL_PERSIST_SECONDS}s",
            } <= options
            assert "ControlPath=none" not in options and "ControlMaster=no" not in options
            assert {"StrictHostKeyChecking=yes", "ForwardAgent=no", f"UserKnownHostsFile={known_hosts}"} <= options

    def test_a_socket_directory_with_a_space_stays_one_argument(self, tmp_path):
        assert "ControlPath=/tmp/pcm dir/%C" in shlex.split(ssh_args(tmp_path / "known_hosts", "/tmp/pcm dir"))

    def test_no_socket_directory_without_reuse(self, posture_home, tmp_path, write_yaml, make_scope, monkeypatch):
        ctx = _home(posture_home, tmp_path, write_yaml, make_scope, {"controller": _local("127.0.0.1")})
        seen: dict = {}
        _record_control_dir(monkeypatch, seen)
        with pytest.raises(RuntimeError, match="stop here"):
            run_playbook(_request(), ctx.home)
        assert seen["dir"] is None

    def test_socket_directory_is_private_short_and_removed_even_when_the_run_fails(
        self, posture_home, tmp_path, write_yaml, make_scope, monkeypatch, runtime_dir
    ):
        ctx = _home(posture_home, tmp_path, write_yaml, make_scope, {"controller": _local("127.0.0.1")})
        seen: dict = {}
        _record_control_dir(monkeypatch, seen)
        with pytest.raises(RuntimeError, match="stop here"):
            run_playbook(_request(ssh_reuse=True), ctx.home)
        control_dir = Path(seen["dir"])
        assert control_dir.parent == runtime_dir and control_dir.name.startswith("pcm-")
        assert seen["mode"] == 0o700 and seen["owner"] == os.getuid()
        # a master first binds <socket>.<16 characters>: that name must fit too
        assert len(f"{control_dir}/") + SSH_CONTROL_NAME + runner_module.SSH_BIND_SUFFIX <= SOCKET_PATH_MAX
        assert not control_dir.exists()

    @pytest.mark.parametrize("problem", ["too long", "open to others", "missing", "only in the environment"])
    def test_an_unusable_runtime_directory_falls_back_to_tmp(
        self, posture_home, tmp_path, write_yaml, make_scope, monkeypatch, problem
    ):
        ctx = _home(posture_home, tmp_path, write_yaml, make_scope, {"controller": _local("127.0.0.1")})
        made = Path(tempfile.mkdtemp(prefix="run-", dir="/tmp"))  # private, short
        try:
            if problem == "too long":  # 37+ characters leave no room for the name a master binds first
                long_dir = made / ("x" * 40)
                long_dir.mkdir(mode=0o700)
                monkeypatch.setattr(runner_module, "RUNTIME_DIR", str(long_dir))
            elif problem == "open to others":
                made.chmod(0o750)
                monkeypatch.setattr(runner_module, "RUNTIME_DIR", str(made))
            elif problem == "missing":
                monkeypatch.setattr(runner_module, "RUNTIME_DIR", str(made / "absent"))
            else:  # a usable directory named only in XDG_RUNTIME_DIR: the environment never steers sockets
                monkeypatch.setattr(runner_module, "RUNTIME_DIR", str(made / "absent"))
                monkeypatch.setenv("XDG_RUNTIME_DIR", str(made))
            seen: dict = {}
            _record_control_dir(monkeypatch, seen)
            with pytest.raises(RuntimeError, match="stop here"):
                run_playbook(_request(ssh_reuse=True), ctx.home)
            assert Path(seen["dir"]).parent == Path("/tmp") and seen["mode"] == 0o700
            assert not Path(seen["dir"]).exists()
        finally:
            shutil.rmtree(made, ignore_errors=True)

    def test_runs_through_jump_hosts_never_reuse(self):
        # %C names a socket by user, address and port only: two routes can lead to the same address
        jumped = _request(ssh_reuse=True, jumps={"controller": "-o ProxyCommand=none"})
        with runner_module._ssh_control_dir(jumped, ee=None) as control_dir:
            assert control_dir is None

    def test_the_run_s_socket_directory_and_pipelining_reach_ansible(
        self, posture_home, tmp_path, write_yaml, make_scope
    ):
        ctx = _home(posture_home, tmp_path, write_yaml, make_scope, {"controller": _local("127.0.0.1")})
        captured: dict = {}
        fake_runner = SimpleNamespace(run=lambda **kwargs: captured.update(kwargs))
        request = _request(pipelining=False)
        runner_module._invoke(fake_runner, request, ctx.home, tmp_path / "run", None, {}, control_dir="/tmp/pcm-x")
        for args in (captured["extravars"]["ansible_ssh_args"], captured["envvars"]["ANSIBLE_SSH_ARGS"]):
            assert "ControlPath=/tmp/pcm-x/%C" in _ssh_options(args)
        assert captured["extravars"]["ansible_pipelining"] is False
        assert captured["envvars"]["ANSIBLE_PIPELINING"] == "False"

    def test_closing_the_masters_is_bounded_and_touches_only_sockets(self, monkeypatch):
        directory = Path(tempfile.mkdtemp(prefix="pcm-", dir="/tmp"))
        silent = []  # listeners that never answer, as a stopped or swapped-out master
        started = []
        real_popen = subprocess.Popen

        def popen(argv, **kwargs):
            started.append(argv)
            return real_popen(argv, **kwargs)

        try:
            for name in ("a" * SSH_CONTROL_NAME, "b" * SSH_CONTROL_NAME, "c" * SSH_CONTROL_NAME):
                listener = socket.socket(socket.AF_UNIX)
                listener.bind(str(directory / name))
                listener.listen()
                silent.append(listener)
            (directory / "not-a-socket").write_text("x")
            (directory / "a-link").symlink_to(directory / ("a" * SSH_CONTROL_NAME))
            monkeypatch.setattr(subprocess, "Popen", popen)
            monkeypatch.setattr(runner_module, "MASTER_EXIT_TIMEOUT", 1)
            begin = time.monotonic()
            runner_module._close_masters(str(directory))
            assert time.monotonic() - begin < 2.5  # all at once: three silent masters cost one timeout
            paths = sorted(argv[argv.index("-o") + 1].removeprefix("ControlPath=") for argv in started)
            assert [Path(p).name for p in paths] == [
                "a" * SSH_CONTROL_NAME,
                "b" * SSH_CONTROL_NAME,
                "c" * SSH_CONTROL_NAME,
            ]
        finally:
            for listener in silent:
                listener.close()
            shutil.rmtree(directory)
        runner_module._close_masters(str(directory))  # gone already: nothing to do, no error

    def test_an_execution_environment_keeps_its_sockets_inside_the_container(self):
        request = _request(ssh_reuse=True)
        with runner_module._ssh_control_dir(request, ee=SimpleNamespace(image="ee", runtime="/usr/bin/podman")) as d:
            assert d == CONTROL_DIR_IN_IMAGE
        with runner_module._ssh_control_dir(_request(), ee=SimpleNamespace(image="ee", runtime="/usr/bin/podman")) as d:
            assert d is None

    def test_posture_yaml_settings_reach_the_run_request(
        self, posture_home, tmp_path, write_yaml, make_scope, monkeypatch
    ):
        from src.posture import service
        from src.posture.errors import ExecutorError

        ctx = _home(
            posture_home, tmp_path, write_yaml, make_scope, {"controller": _local("127.0.0.1")},
            executor={"ansible_runner": {"pipelining": False, "ssh_connection_reuse": True}},
        )  # fmt: skip
        seen = []

        def capture(request, _home, _ee=None):
            seen.append(request)
            raise RuntimeError("stop here")

        monkeypatch.setattr(service, "run_playbook", capture)
        with pytest.raises(ExecutorError):
            check_access(ctx, "all", actor="tester@test")
        assert seen[0].pipelining is False and seen[0].ssh_reuse is True
        started = [e for e in read_entries(ctx.home.ledger_file) if e["action"] == "run_started"]
        assert started[-1]["detail"]["ssh_connection_reuse"] is True  # the ledger says so


class TestSshLoginsOverRealSsh:
    """What the settings do on the wire: SSH logins one access check (one module run) makes."""

    @pytest.mark.parametrize(
        ("pipelining", "reuse", "fewest", "most"),
        [
            (False, False, 3, 10),  # today's default before pipelining: a temp dir, an upload, a run
            (True, False, 1, 1),  # pipelining: the module goes over the one session's input
            (False, True, 1, 1),  # reuse: every step rides on the run's one connection
        ],
    )
    def test_logins_per_access_check(
        self, sshd, posture_home, tmp_path, write_yaml, make_scope, runtime_dir, pipelining, reuse, fewest, most
    ):
        ctx = _home(
            posture_home, tmp_path, write_yaml, make_scope, {"ssh01": _ssh_host(sshd)},
            executor={"ansible_runner": {"pipelining": pipelining, "ssh_connection_reuse": reuse}},
        )  # fmt: skip
        ctx.home.known_hosts.parent.mkdir(mode=0o700)
        ctx.home.known_hosts.write_text(sshd.known_hosts_line)
        before = sshd.log.read_text().count("Accepted publickey")
        rows = _by_host(check_access(ctx, "all", actor="tester@test"))
        assert rows["ssh01"]["status"] == "ok", rows
        logins = sshd.log.read_text().count("Accepted publickey") - before
        assert fewest <= logins <= most, (logins, sshd.log.read_text()[-2000:])
        assert list(runtime_dir.iterdir()) == []  # the run's socket directory is gone
        # no ssh master outlives the run (a master names its socket in its title; `-O exit` is
        # answered before the master is gone, so give it a moment)
        deadline = time.monotonic() + 5
        while _masters_under(runtime_dir) and time.monotonic() < deadline:
            time.sleep(0.1)
        assert _masters_under(runtime_dir) == []
        started = [e for e in read_entries(ctx.home.ledger_file) if e["action"] == "run_started"]
        assert started[-1]["detail"].get("ssh_connection_reuse", False) is reuse


def _masters_under(directory: Path) -> list[Path]:
    return [p for p in Path("/proc").glob("[0-9]*") if str(directory) in _cmdline(p)]


def _cmdline(proc: Path) -> str:
    try:
        return (proc / "cmdline").read_bytes().replace(b"\0", b" ").decode(errors="replace")
    except OSError:
        return ""


def test_check_access_cli_formats(posture_home, tmp_path, write_yaml, make_scope):
    _home(posture_home, tmp_path, write_yaml, make_scope, {"controller": _local("127.0.0.1")})
    for fmt in ("json", "table", "summary"):
        script = f"import sys; sys.argv = ['crowdsentinel', 'posture', 'check-access', 'all', '-o', '{fmt}']; from src.cli.main import main; main()"
        result = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=300)
        assert result.returncode == 0, result.stderr
        if fmt == "json":
            assert json.loads(result.stdout)["results"][0] == {"host": "controller", "status": "ok", "detail": None}
        elif fmt == "table":
            assert "OK" in result.stdout and "controller" in result.stdout
        else:  # summary: counts, plus a line per problem host only
            assert result.stdout.startswith("all: 1 ok, 0 not ok, 0 refused (scope or IR hold)")


class TestEligibility:
    @staticmethod
    def _host(name="h1", connection=None, addresses=("192.0.2.10",), connect_name=None):
        from src.posture.inventory.models import Host

        return Host(
            name=name,
            host_id=name,
            fqdn=None,
            addresses=tuple(addresses),
            groups=(),
            asset_class="unknown",
            connection=connection,
            connect_name=connect_name,
        )

    @pytest.mark.parametrize(
        ("connection", "addresses", "connect_name", "expected"),
        [
            (None, ("192.0.2.10",), None, None),  # Ansible's default: ssh
            ("ssh", ("192.0.2.10",), None, None),
            ("local", ("127.0.0.1",), None, None),
            ("local", (), "localhost", None),
            ("local", ("192.0.2.10",), None, "local_connection_for_remote_host"),
            ("paramiko", ("192.0.2.10",), None, "connection_not_supported:paramiko"),
            ("community.docker.docker", ("192.0.2.10",), None, "connection_not_supported:community.docker.docker"),
        ],
    )
    def test_connection_rules(self, connection, addresses, connect_name, expected):
        from src.posture.executors.eligibility import run_problem

        host = self._host(connection=connection, addresses=addresses, connect_name=connect_name)
        assert run_problem(host, frozenset({"all", "ungrouped"})) == expected

    def test_missing_python_dependency_is_reported(self):
        from src.posture.executors.eligibility import run_problem

        host = self._host(connection="psrp")
        assert run_problem(host, frozenset(), available=lambda _m: False) == "python_dependency_missing:pypsrp"
        assert run_problem(host, frozenset(), available=lambda _m: True) is None

    def test_builtin_connection_names_are_normalised(self):
        from src.posture.inventory.ansible_source import parse_inventory_json

        data = {
            "_meta": {"hostvars": {"w1": {"ansible_connection": "ansible.builtin.psrp"}}},
            "ungrouped": {"hosts": ["w1"]},
        }
        (host,) = parse_inventory_json(data)
        assert host.connection == "psrp" and host.is_windows


def test_failure_details_are_single_line():
    from src.posture.executors.runner import _failure_details

    runner = SimpleNamespace(
        events=[
            {"event": "runner_on_unreachable", "event_data": {"host": "h1", "res": {"msg": "line one\nline two"}}},
            {"event": "runner_on_ok", "event_data": {"host": "h2", "res": {}}},
        ]
    )
    assert _failure_details(runner) == {"h1": "line one line two"}


class TestSecondReviewFixes:
    def test_runtime_inventory_change_is_never_contacted(self, posture_home, tmp_path, write_yaml, make_scope):
        """A dynamic source answers 127.0.0.1 when scope-checked, then an out-of-scope address at
        run time. The scope pin fails the host on the controller: 'failed', not 'unreachable'."""
        script = tmp_path / "inv" / "moving.py"
        script.parent.mkdir()
        script.write_text(
            f"#!{sys.executable}\n"
            "import json, pathlib, sys\n"
            "counter = pathlib.Path(__file__).with_suffix('.count')\n"
            "calls = int(counter.read_text()) if counter.exists() else 0\n"
            "if '--list' in sys.argv:\n"
            "    counter.write_text(str(calls + 1))\n"
            "    target = '127.0.0.1' if calls == 0 else '192.0.2.99'\n"
            "    hostvars = {'moving': {'ansible_host': target, 'ansible_connection': 'ssh'}}\n"
            "    print(json.dumps({'_meta': {'hostvars': hostvars}, 'all': {'hosts': ['moving']}}))\n"
            "else:\n"
            "    print('{}')\n"
        )
        script.chmod(0o755)
        write_yaml(
            posture_home / "config" / "posture.yaml", {"config_version": 1, "inventory": {"sources": [str(script)]}}
        )
        scope = write_yaml(tmp_path / "scope.yaml", make_scope(datetime.now(timezone.utc), **LOOPBACK_SCOPE))
        ctx = ServiceContext.from_env()
        scope_import(ctx, scope, actor="tester@test")
        row = _by_host(check_access(ctx, "all", actor="tester@test"))["moving"]
        assert row["status"] == "failed"
        assert "not the one the scope check admitted" in row["detail"]

    def test_conflicting_connect_targets_are_refused(self):
        from src.posture.config.models import ScopeFile
        from src.posture.inventory.ansible_source import parse_inventory_json
        from src.posture.scope import ScopeGuard

        data = {
            "_meta": {"hostvars": {"h1": {"ansible_host": "127.0.0.1", "ansible_ssh_host": "203.0.113.9"}}},
            "ungrouped": {"hosts": ["h1"]},
        }
        (host,) = parse_inventory_json(data)
        assert host.target_problem == "connect_target_ambiguous"
        now = datetime.now(timezone.utc)
        scope = ScopeFile.model_validate(
            {
                "version": 1,
                "authorised_by": "test",
                "valid_from": now.replace(year=now.year - 1).isoformat(),
                "valid_until": now.replace(year=now.year + 1).isoformat(),
                "include": {"cidrs": ["127.0.0.0/8"]},
            }
        )
        assert ScopeGuard(scope).check(host).reasons == ("connect_target_ambiguous",)

    def test_plugin_specific_target_alias_is_what_gets_checked(self):
        from src.posture.inventory.ansible_source import parse_inventory_json

        data = {
            "_meta": {"hostvars": {"web01.corp.example": {"ansible_ssh_host": "203.0.113.9"}}},
            "ungrouped": {"hosts": ["web01.corp.example"]},
        }
        (host,) = parse_inventory_json(data)
        assert host.connect_target == "203.0.113.9" and host.addresses == ("203.0.113.9",)

    def test_a_run_that_cannot_execute_is_closed_in_the_ledger(
        self, posture_home, tmp_path, write_yaml, make_scope, monkeypatch
    ):
        from src.posture import service
        from src.posture.errors import ExecutorError

        ctx = _home(posture_home, tmp_path, write_yaml, make_scope, {"controller": _local("127.0.0.1")})

        def broken(_request, _home, _ee=None):
            raise RuntimeError("ansible-runner exploded\nwith detail")

        monkeypatch.setattr(service, "run_playbook", broken)
        with pytest.raises(ExecutorError, match="failed to execute"):
            check_access(ctx, "all", actor="tester@test")
        entries = read_entries(ctx.home.ledger_file)
        assert [e["action"] for e in entries] == ["scope_imported", "run_started", "run_finished"]
        assert entries[-1]["detail"]["status"] == "error"
        assert entries[-1]["detail"]["error"] == "RuntimeError: ansible-runner exploded with detail"

    def test_no_terminal_is_ever_requested(self, tmp_path):
        # Ansible adds `ssh -tt` by default; a key restricted with `restrict`/`no-pty` (common on
        # scan accounts) then fails. Posture needs no terminal: it never answers a sudo prompt.
        assert enforced_extravars(tmp_path / "known_hosts")["ansible_ssh_use_tty"] is False

    def test_inventory_ssh_args_and_binary_are_pinned(self, tmp_path):
        extra = enforced_extravars(tmp_path / "known_hosts")
        assert extra["ansible_ssh_common_args"] == "" and extra["ansible_ssh_extra_args"] == ""
        assert extra["ansible_scp_extra_args"] == "" and extra["ansible_sftp_extra_args"] == ""
        assert extra["ansible_ssh_executable"] == (shutil.which("ssh") or "ssh")
        for flag in (
            "ControlPath=none",
            "ControlMaster=no",
            "KnownHostsCommand=none",
            "VerifyHostKeyDNS=no",
            "UpdateHostKeys=no",
        ):
            assert flag in extra["ansible_ssh_args"]

    def test_run_ids_and_timeouts(self):
        from src.posture.executors.runner import BUILTIN_PLAYBOOKS, RUN_ID, _host_results

        assert {
            "check_access_posix.yml",
            "check_access_windows.yml",
            "collect_os_packages.yml",
            "collect_integrity.yml",
            "collect_openscap.yml",
            "collect_provenance.yml",
            "remediate_hostfix_check.yml",
            "remediate_check.yml",
            "remediate_apply.yml",
            "collect_health.yml",
            "remediate_config_check.yml",
            "remediate_windows_apply.yml",
            "remediate_windows_check.yml",
            "remediate_config_apply.yml",
            "remediate_windows_fix_collect.yml",
            "remediate_windows_fix_facts.yml",
            "remediate_windows_fix_apply.yml",
            "remediate_pfsense_check.yml",
            "remediate_pfsense_apply.yml",
            "collect_kernel.yml",
            "collect_systemd.yml",
            "collect_checksec.yml",
            "collect_lynis.yml",
            "collect_inventory.yml",
            "collect_windows_os.yml",
            "collect_windows_config.yml",
            "collect_windows_autostart.yml",
            "collect_windows_files.yml",
            "audit_windows_autostart.yml",
            "audit_windows_files.yml",
            "audit_windows_config.yml",
            "collect_windows_ad.yml",
            "check_access_freebsd.yml",
            "collect_freebsd_os.yml",
            "collect_pfsense_config.yml",
            "collect_bloodhound.yml",
            "collect_triage.yml",
            "collect_services.yml",
            "onboard_check.yml",
            "onboard_apply.yml",
        } == BUILTIN_PLAYBOOKS
        assert RUN_ID.fullmatch("20261112T224207Z-10044f5a")
        assert not RUN_ID.fullmatch("../../etc")
        (row,) = _host_results({}, {}, ("h1",), "timeout")
        assert row.detail == "run timeout before this host finished"

    def test_inventory_ssh_args_cannot_redirect_host_key_lookup(
        self, sshd, posture_home, tmp_path, write_yaml, make_scope
    ):
        hostile = _ssh_host(
            sshd,
            ansible_ssh_common_args="-o HostKeyAlias=not-this-host -o UserKnownHostsFile=/dev/null",
            ansible_ssh_extra_args="-o GlobalKnownHostsFile=/dev/null",
        )
        ctx = _home(posture_home, tmp_path, write_yaml, make_scope, {"ssh01": hostile})
        ctx.home.known_hosts.parent.mkdir(mode=0o700)
        ctx.home.known_hosts.write_text(sshd.known_hosts_line)
        assert _by_host(check_access(ctx, "all", actor="tester@test"))["ssh01"]["status"] == "ok"


def test_runs_use_postures_own_ansible(monkeypatch, tmp_path):
    """Whatever ansible-playbook is first on PATH may be another ansible-core without posture's
    dependencies; runs must use the one installed next to posture's interpreter."""
    import os

    import ansible_runner

    from src.posture.executors import runner as runner_module
    from src.posture.home import PostureHome

    captured = {}

    def spy(**kwargs):
        captured.update(kwargs)
        raise RuntimeError("stop after capturing the invocation")

    monkeypatch.setattr(ansible_runner, "run", spy)
    request = runner_module.RunRequest(
        run_id="20261112T224207Z-10044f5a",
        playbook="check_access_posix.yml",
        hosts=("h1",),
        sources=("/srv/inventory.yml",),
        job_timeout=60,
        idle_timeout=60,
        pins={"h1": {"target": "h1", "connection": "ssh"}},
    )
    with pytest.raises(RuntimeError, match="stop after capturing"):
        runner_module.run_playbook(request, PostureHome(tmp_path))
    own_bin = Path(sys.executable).parent
    assert "binary" not in captured, "binary= switches ansible-runner to raw mode and drops the playbook"
    assert captured["envvars"]["PATH"].split(os.pathsep)[0] == str(own_bin)
    assert captured["extravars"]["posture_pins"] == {"h1": {"target": "h1", "connection": "ssh"}}
    # pinned collections win over an operator's ANSIBLE_COLLECTIONS_PATH, and no bytecode is written
    assert captured["envvars"]["ANSIBLE_COLLECTIONS_PATH"].startswith(f"{tmp_path}/ansible/collections:")
    assert captured["envvars"]["PYTHONDONTWRITEBYTECODE"] == "1"


def test_run_artefacts_do_not_keep_environment_secrets(posture_home, tmp_path, write_yaml, make_scope, monkeypatch):
    monkeypatch.setenv("POSTURE_TEST_CLOUD_SECRET", "never-on-disk-a1b2c3")
    ctx = _home(posture_home, tmp_path, write_yaml, make_scope, {"controller": _local("127.0.0.1")})
    (run,) = check_access(ctx, "all", actor="tester@test")["runs"]
    run_dir = ctx.home.runs_dir / run["run_id"]
    leaked = [p for p in run_dir.rglob("*") if p.is_file() and b"never-on-disk-a1b2c3" in p.read_bytes()]
    assert leaked == []
    (command,) = run_dir.glob("artifacts/*/command")
    record = json.loads(command.read_text())
    assert record["env"]["POSTURE_TEST_CLOUD_SECRET"] == "<redacted>"


class TestCollectionBudget:
    def _request(self, **extravars):
        from src.posture.executors import runner as runner_module

        return runner_module.RunRequest(
            run_id="20261114T000000Z-0000beef", playbook="collect_kernel.yml", hosts=("h1", "h2"),
            sources=("/srv/inventory.yml",), job_timeout=60, idle_timeout=60, extravars=extravars,
            pins={h: {"target": h, "connection": "ssh"} for h in ("h1", "h2")},
        )  # fmt: skip

    def test_budget_follows_the_playbook_inputs(self):
        from src.posture.executors import runner as runner_module

        assert runner_module.collect_budget(self._request()) is None, "a playbook that fetches nothing has none"
        slack = runner_module.BUDGET_SLACK
        assert runner_module.collect_budget(self._request(posture_collect_max_bytes=100)) == 200 + slack
        both = self._request(posture_collect_max_bytes=100, posture_collect_budget_bytes=1000)
        assert runner_module.collect_budget(both) == 2000 + slack
        assert runner_module.collect_budget(self._request(posture_collect_max_bytes=True)) is None

    def test_a_run_that_outgrows_it_is_stopped(self, tmp_path, monkeypatch):
        import ansible_runner

        from src.posture.executors import runner as runner_module
        from src.posture.home import PostureHome

        class FakeRunner:  # what a killed run leaves: no stats, no events
            status, rc, events, stats = "canceled", 254, (), {}

        def fake_invoke(module, request, home, data_dir, managed_cfg, optional, ee=None, *, control_dir=None):
            guard = optional["cancel_callback"]
            assert guard() is False
            folder = data_dir / "artifacts" / "job_events"  # module output counts, not only fetched files
            folder.mkdir(parents=True)
            with (folder / "1-event.json").open("wb") as handle:
                handle.truncate(runner_module.BUDGET_SLACK + 10_000)
            monkeypatch.setattr(runner_module, "BUDGET_CHECK_SECONDS", 0.0)
            assert guard() is True and guard() is True
            return FakeRunner()

        monkeypatch.setattr(ansible_runner, "Runner", FakeRunner)
        monkeypatch.setattr(runner_module, "_invoke", fake_invoke)
        monkeypatch.setattr(runner_module, "ansible_tool", lambda name: "/usr/bin/ansible-playbook")
        outcome = runner_module.run_playbook(self._request(posture_collect_max_bytes=100), PostureHome(tmp_path))
        assert outcome.status == runner_module.BUDGET_STATUS
        assert all(h.status != "ok" for h in outcome.hosts) and len(outcome.hosts) == 2

    def test_ctrl_c_still_cancels_while_the_guard_is_installed(self, tmp_path):
        from src.posture.executors import runner as runner_module

        pressed = {"now": False}
        guard = runner_module._BudgetGuard((tmp_path,), 10**9, lambda: pressed["now"])
        assert guard() is False
        pressed["now"] = True
        assert guard() is True and guard.exceeded is False, "a signal cancels without blaming the budget"

    def test_the_callback_is_polled_every_second(self, monkeypatch, tmp_path):
        import ansible_runner

        from src.posture.executors import runner as runner_module
        from src.posture.home import PostureHome

        captured = {}

        def spy(**kwargs):
            captured.update(kwargs)
            raise RuntimeError("stop after capturing the invocation")

        monkeypatch.setattr(ansible_runner, "run", spy)
        monkeypatch.setattr(runner_module, "ansible_tool", lambda name: "/usr/bin/ansible-playbook")
        with pytest.raises(RuntimeError, match="stop after capturing"):
            runner_module.run_playbook(self._request(posture_collect_max_bytes=100), PostureHome(tmp_path))
        assert captured["settings"]["pexpect_timeout"] == 1 and callable(captured["cancel_callback"])


def test_a_failed_step_is_failed_even_when_ansible_leaves_the_flag_out():
    """ansible-core 2.19 reports a failed command without `failed` in its result: the event type
    says it (found live: a failed snapshot read as "unknown" instead of "untouched")."""
    from src.posture.executors.runner import _collected_outputs

    class Runner:
        events = [
            {"event": "runner_on_failed", "event_data": {"task": "collect: snapshot", "host": "h1",
                                                         "res": {"rc": 3, "msg": "non-zero return code", "stderr": "x"}}},
            {"event": "runner_on_ok", "event_data": {"task": "collect: refresh", "host": "h1", "res": {"rc": 0}}},
        ]  # fmt: skip

    outputs = _collected_outputs(Runner, ("h1",))
    assert outputs["h1"]["snapshot"]["failed"] is True and outputs["h1"]["refresh"]["failed"] is False
    from src.posture.remediation.apply import _not_installed

    assert _not_installed({"host": "h1"}, outputs["h1"], "failed")["status"] == "untouched"
