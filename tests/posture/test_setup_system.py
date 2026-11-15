"""System mode with the layout relocated into a temporary directory.

Account management, visudo, uv and runuser are stand-ins here, so these run unprivileged; the real
thing runs as root in a container (see the E2E notes in the slice report).
"""

from __future__ import annotations

import dataclasses
import grp
import json
import os
import pwd
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from src.posture.errors import ConfigError
from src.posture.setup import answers as answers_module
from src.posture.setup.answers import load_answers, resolve_settings
from src.posture.setup.engine import EXIT_MANUAL, EXIT_PREFLIGHT, SetupContext, run_setup
from src.posture.setup.layout import MANAGED_HEADER, SystemLayout
from src.posture.setup.scripts import OPERATOR_COMMANDS, managed_files
from src.posture.setup.steps import SYSTEM_STEPS, SYSTEM_UNINSTALL_STEPS, system_access, system_mode
from src.posture.setup.steps.system_access import delegated_changes
from src.posture.setup.steps.system_mode import (
    _record_digest,
    checkout_problems,
    installed_differences,
    wheel_files,
    writable_by_others,
)

ME = os.geteuid()


class FakeAccounts:
    """pwd/grp lookups plus the commands that change them."""

    def __init__(self, var_dir: Path) -> None:
        self.var_dir = var_dir
        self.users: dict[str, pwd.struct_passwd] = {"alice": self._user("alice", "/home/alice", "/bin/bash")}
        self.groups: dict[str, grp.struct_group] = {}
        self.calls: list[list[str]] = []
        self.delegate_reports: list[tuple[int, dict]] = []
        self.visudo_rc = 0

    def _user(self, name: str, home: str, shell: str) -> pwd.struct_passwd:
        return pwd.struct_passwd((name, "x", ME, os.getegid(), "", home, shell))

    def run(self, argv, timeout=120, env=None, input=None, cwd=None):  # noqa: A002
        self.calls.append([Path(argv[0]).name, *argv[1:]])
        self.contexts = getattr(self, "contexts", []) + [(Path(argv[0]).name, env, cwd)]
        tool = Path(argv[0]).name
        if tool == "groupadd":
            self.groups[argv[-1]] = grp.struct_group((argv[-1], "x", os.getegid(), []))
        elif tool == "useradd":
            self.users[argv[-1]] = self._user(argv[-1], str(self.var_dir), "/usr/sbin/nologin")
        elif tool == "usermod":
            group = self.groups[argv[-2]]
            self.groups[argv[-2]] = grp.struct_group((group.gr_name, "x", group.gr_gid, [*group.gr_mem, argv[-1]]))
        elif tool == "visudo":
            return subprocess.CompletedProcess(argv, self.visudo_rc, "", "parse error" if self.visudo_rc else "")
        elif tool == "runuser":
            self.inputs = getattr(self, "inputs", []) + [input]
            code, report = self.delegate_reports.pop(0)
            return subprocess.CompletedProcess(argv, code, json.dumps(report), "")
        return subprocess.CompletedProcess(argv, 0, "", "")


@pytest.fixture
def system(tmp_path, monkeypatch):
    layout = SystemLayout(
        prefix=tmp_path / "opt" / "crowdsentinel" / "posture",
        var_dir=tmp_path / "var" / "lib" / "crowdsentinel",
        bin_dir=tmp_path / "usr" / "local" / "bin",
        sbin_dir=tmp_path / "usr" / "local" / "sbin",
        sudoers_dir=tmp_path / "etc" / "sudoers.d",
        log_dir=tmp_path / "var" / "log" / "crowdsentinel",
        systemd_dir=tmp_path / "etc" / "systemd" / "system",
        root_uid=ME,
    )
    accounts = FakeAccounts(layout.var_dir)
    for module in (system_mode, system_access):
        monkeypatch.setattr(module, "lookup_user", lambda name: accounts.users.get(name))
    monkeypatch.setattr(system_mode, "lookup_group", lambda name: accounts.groups.get(name))
    monkeypatch.setattr(system_mode, "NOLOGIN", ("/usr/sbin/nologin", "/sbin/nologin"))
    # this worktree is the developer's (umask 002); the ownership check has its own test below
    monkeypatch.setattr(system_mode, "checkout_problems", lambda root, owner: [])

    def ctx(
        check: bool = False, operators=("alice",), purge: bool = False, lock_request=None, **posture
    ) -> SetupContext:
        data = {"setup_version": 1, "install": {"mode": "system", "operators": list(operators)}, "posture": posture}
        settings = resolve_settings(
            answers_module.Answers.model_validate(data),
            env={"HOME": str(tmp_path / "root")},
            layout=layout,
            purge=purge,
        )
        return SetupContext.create(
            settings,
            check=check,
            actor="root@controller",
            run=accounts.run,
            which=lambda name: None if name == "podman" else f"/usr/bin/{name}",  # podman: TestSubordinateIds
            lock_request=lock_request,
        )

    return type("System", (), {"layout": layout, "accounts": accounts, "ctx": staticmethod(ctx)})


def _statuses(report):
    return {step["id"]: step["status"] for step in report["steps"]}


def _step(report, step_id):
    return next(step for step in report["steps"] if step["id"] == step_id)


class TestServiceAccount:
    def test_account_group_operators_and_home_are_created_once(self, system):
        report = run_setup(system.ctx(), SYSTEM_STEPS, only=frozenset({"service_account"}))
        assert _step(report, "service_account")["status"] == "changed", report
        assert system.accounts.calls == [
            ["groupadd", "--system", "crowdsentinel"],
            [
                "useradd",
                "--system",
                "--gid",
                "crowdsentinel",
                "--home-dir",
                str(system.layout.var_dir),
                "--no-create-home",
                "--shell",
                "/usr/sbin/nologin",
                "crowdsentinel",
            ],
            ["groupadd", "--system", "crowdsentinel-posture"],
            ["usermod", "--append", "--groups", "crowdsentinel-posture", "alice"],
        ]
        assert oct(system.layout.var_dir.stat().st_mode & 0o777) == "0o750"
        again = run_setup(system.ctx(), SYSTEM_STEPS, only=frozenset({"service_account"}))
        assert _step(again, "service_account")["status"] == "ok" and len(system.accounts.calls) == 4

    def test_a_foreign_account_with_the_same_name_is_never_modified(self, system):
        system.accounts.users["crowdsentinel"] = system.accounts._user(
            "crowdsentinel", "/home/crowdsentinel", "/bin/bash"
        )
        report = run_setup(system.ctx(), SYSTEM_STEPS, only=frozenset({"service_account"}))
        assert "not posture's service account" in _step(report, "service_account")["detail"]
        assert not any(call[0] == "useradd" for call in system.accounts.calls)

    def test_unknown_operators_fail(self, system):
        report = run_setup(system.ctx(operators=("mallory",)), SYSTEM_STEPS, only=frozenset({"service_account"}))
        assert "operator mallory is not a local user" in _step(report, "service_account")["detail"]


class TestAccess:
    def _converge_account(self, system):
        run_setup(system.ctx(), SYSTEM_STEPS, only=frozenset({"service_account"}))

    def _access(self, system, **kwargs):
        # system_venv is a requirement; mark it converged by skipping it (it is tested on its own)
        return run_setup(
            system.ctx(**kwargs), SYSTEM_STEPS, only=frozenset({"access"}), skip=frozenset({"system_venv"})
        )

    def test_wrappers_entry_points_and_a_validated_sudoers_drop_in(self, system):
        self._converge_account(system)
        report = run_setup(
            system.ctx(), SYSTEM_STEPS, only=frozenset({"service_account", "access"}), skip=frozenset({"system_venv"})
        )
        assert _step(report, "access")["status"] == "changed", report
        layout = system.layout
        sudoers = layout.sudoers.read_text()
        assert f'Cmnd_Alias CROWDSENTINEL_POSTURE = {layout.cli_entry}, {layout.mcp_entry} ""' in sudoers
        assert "Defaults!CROWDSENTINEL_POSTURE env_reset, !setenv" in sudoers
        assert "%crowdsentinel-posture ALL=(crowdsentinel) NOPASSWD: CROWDSENTINEL_POSTURE" in sudoers
        assert str(layout.admin_entry) not in sudoers, "the administrator entry point is never in sudoers"
        assert oct(layout.sudoers.stat().st_mode & 0o777) == "0o440"
        assert f'exec sudo -n -u crowdsentinel {layout.cli_entry} "$@"' in layout.cli_wrapper.read_text()
        assert layout.mcp_wrapper.read_text().rstrip().endswith(f"exec sudo -n -u crowdsentinel {layout.mcp_entry}")
        entry = layout.cli_entry.read_text()
        assert f"CROWDSENTINEL_POSTURE_HOME={layout.home}" in entry and "umask 077" in entry and "env -i" in entry
        assert "--transport stdio" in layout.mcp_entry.read_text()
        assert all(MANAGED_HEADER in path.read_text() for path in managed_files(layout))
        visudo = [call for call in system.accounts.calls if call[0] == "visudo"]
        assert len(visudo) == 1 and visudo[0][1:3] == ["-c", "-f"] and Path(visudo[0][3]).name.startswith(".")
        again = run_setup(
            system.ctx(), SYSTEM_STEPS, only=frozenset({"service_account", "access"}), skip=frozenset({"system_venv"})
        )
        assert again["changed"] == 0

    def test_temp_files_a_killed_run_left_are_removed(self, system):
        self._converge_account(system)
        steps = {"only": frozenset({"service_account", "access"}), "skip": frozenset({"system_venv"})}
        assert run_setup(system.ctx(), SYSTEM_STEPS, **steps)["exit_code"] == 0
        layout = system.layout
        stale = [
            layout.sudoers.with_name(".crowdsentinel-posture.ab12cd_3.part"),
            layout.cli_entry.with_name(".posture-cli.zz99yy00.part"),
        ]
        for path in stale:
            path.write_text("half written")
        unrelated = layout.sudoers.with_name(".someone-else.ab12cd_3.part")
        unrelated.write_text("not ours")
        check = run_setup(system.ctx(check=True), SYSTEM_STEPS, **steps)
        assert {c["target"] for c in _step(check, "access")["changes"]} == {str(p) for p in stale}
        report = run_setup(system.ctx(), SYSTEM_STEPS, **steps)
        assert _step(report, "access")["status"] == "changed" and not any(p.exists() for p in stale)
        assert unrelated.exists(), "only temp copies of files setup manages are removed"

    def test_a_rejected_sudoers_file_is_never_installed(self, system):
        self._converge_account(system)
        system.accounts.visudo_rc = 1
        report = run_setup(
            system.ctx(), SYSTEM_STEPS, only=frozenset({"service_account", "access"}), skip=frozenset({"system_venv"})
        )
        assert "visudo rejected" in _step(report, "access")["detail"]
        assert not system.layout.sudoers.exists() and not list(system.layout.sudoers_dir.glob(".*"))

    def test_an_edited_wrapper_is_rewritten(self, system):
        self._converge_account(system)
        run_setup(
            system.ctx(), SYSTEM_STEPS, only=frozenset({"service_account", "access"}), skip=frozenset({"system_venv"})
        )
        system.layout.cli_wrapper.write_text("#!/bin/sh\nexec /bin/sh\n")
        report = run_setup(
            system.ctx(), SYSTEM_STEPS, only=frozenset({"service_account", "access"}), skip=frozenset({"system_venv"})
        )
        assert _step(report, "access")["changes"] == [
            {"action": "update", "target": str(system.layout.cli_wrapper), "detail": "0o755", "manual": False}
        ]


def _report(*steps):
    return {"steps": [{"id": i, "status": s, "detail": d, "changes": c} for i, s, d, c in steps]}


class TestServiceHome:
    def _prepared(self, system):
        system.accounts.users["crowdsentinel"] = system.accounts._user(
            "crowdsentinel", str(system.layout.var_dir), "/usr/sbin/nologin"
        )
        system.layout.admin_entry.parent.mkdir(parents=True)
        system.layout.admin_entry.write_text("#!/bin/sh\n")

    def _run(self, system, check=False, lock_request=None):
        return run_setup(
            system.ctx(check=check, scope_file="/etc/crowdsentinel/scope.yaml", lock_request=lock_request),
            SYSTEM_STEPS,
            only=frozenset({"service_home"}),
            skip=frozenset({"preflight", "service_account", "system_venv", "access"}),
        )

    def test_the_home_converges_as_the_service_account(self, system):
        self._prepared(system)
        scope = {"action": "import_scope", "target": "scope.yaml", "detail": "from x", "manual": False}
        system.accounts.delegate_reports = [
            (
                10,
                _report(
                    ("dirs", "pending", "", [{"action": "create_dir", "target": "d", "detail": "", "manual": False}]),
                    ("scope", "pending", "", [scope]),
                ),
            ),
            (0, _report(("dirs", "changed", "", []))),
            (0, _report(("dirs", "ok", "", []), ("scope", "ok", "", []))),
        ]
        report = self._run(system)
        assert _step(report, "service_home")["status"] == "changed", report
        runuser = [call for call in system.accounts.calls if call[0] == "runuser"]
        assert runuser[0][1:4] == ["-u", "crowdsentinel", "--"] and runuser[0][4] == str(system.layout.admin_entry)
        _, env, cwd = next(c for c in system.accounts.contexts if c[0] == "runuser")
        assert cwd == "/" and set(env) == {"PATH", "LANG", "SUDO_USER"}, "root's environment never reaches the account"
        assert "--check" in runuser[0] and "--check" not in runuser[1] and "--answers" in runuser[0]
        delegated = load_answers(Path("-"), system.accounts.inputs[0].encode())
        assert delegated.install.mode == "user" and delegated.posture.scope_file == "/etc/crowdsentinel/scope.yaml"
        assert delegated.posture.mcp_clients == ("none",)

    def test_upgrade_is_passed_to_the_service_account(self, system):
        self._prepared(system)
        system.accounts.delegate_reports = [(0, _report(("generation", "ok", "", [])))]
        report = self._run(system, lock_request="upgrade")
        assert _step(report, "service_home")["status"] == "ok", report
        runuser = [call for call in system.accounts.calls if call[0] == "runuser"]
        assert runuser and all(call[-1] == "--upgrade" for call in runuser)

    def test_rollback_is_refused_in_system_mode(self, system):
        with pytest.raises(ConfigError, match="system mode rolls back the package"):
            system.ctx(lock_request="rollback")

    def test_entry_points_mark_system_mode_so_home_pins_are_ignored(self, system):
        for entry in (system.layout.cli_entry, system.layout.mcp_entry, system.layout.admin_entry):
            assert "CROWDSENTINEL_POSTURE_SYSTEM=1" in managed_files(system.layout)[entry][0]

    def test_manual_items_in_the_home_surface_as_manual(self, system):
        self._prepared(system)
        manual = {"action": "import_scope", "target": "scope.yaml", "detail": "no scope imported", "manual": True}
        system.accounts.delegate_reports = [(4, _report(("scope", "manual", "", [manual])))]
        report = self._run(system)
        assert report["exit_code"] == EXIT_MANUAL
        assert _step(report, "service_home")["changes"][0]["detail"] == "no scope imported"

    def test_failures_in_the_home_fail_the_step(self, system):
        self._prepared(system)
        system.accounts.delegate_reports = [(1, _report(("tool_store", "failed", "download failed", [])))]
        report = self._run(system)
        assert "tool_store failed: download failed" in _step(report, "service_home")["detail"]

    def test_check_before_the_account_exists_is_pending(self, system):
        report = self._run(system, check=True)
        assert _step(report, "service_home")["status"] == "pending" and not system.accounts.calls


class TestVenv:
    def test_wheel_records_are_checked_file_by_file(self, tmp_path):
        files = {"src/posture/a.py": b"print('a')\n", "src/rules/r.yml": b"r: 1\n"}
        record = "".join(f"{name},{_record_digest(data)},{len(data)}\n" for name, data in files.items())
        record += "pkg-1.0.dist-info/RECORD,,\n"
        wheel = tmp_path / "pkg-1.0-py3-none-any.whl"
        with zipfile.ZipFile(wheel, "w") as archive:
            for name, data in files.items():
                archive.writestr(name, data)
            archive.writestr("pkg-1.0.dist-info/RECORD", record)
        expected = wheel_files(wheel)
        assert set(expected) == set(files)
        site = tmp_path / "site"
        for name, data in files.items():
            (site / name).parent.mkdir(parents=True, exist_ok=True)
            (site / name).write_bytes(data)
        assert installed_differences(site, expected) == []
        (site / "src/posture/a.py").write_text("import os  # tampered\n")
        (site / "src/rules/r.yml").unlink()
        assert installed_differences(site, expected) == ["modified src/posture/a.py", "missing src/rules/r.yml"]

    def test_writable_files_are_found(self, tmp_path):
        (tmp_path / "x").write_text("x")
        assert writable_by_others(tmp_path, ME) == [] or all(
            os.stat(p).st_mode & 0o022 for p in writable_by_others(tmp_path, ME)
        )
        (tmp_path / "x").chmod(0o666)
        assert str(tmp_path / "x") in writable_by_others(tmp_path, ME)

    def test_a_missing_venv_is_created_from_the_checkout_with_hash_pinned_requirements(self, system, monkeypatch):
        calls = system.accounts.calls

        def build(self, ctx, out_dir):  # noqa: ARG001
            wheel = out_dir / "x.whl"
            with zipfile.ZipFile(wheel, "w") as archive:
                archive.writestr("x.dist-info/RECORD", "")
            return wheel

        monkeypatch.setattr(system_mode.SystemVenvStep, "build_wheel", build)
        report = run_setup(system.ctx(), SYSTEM_STEPS, only=frozenset({"system_venv"}), skip=frozenset({"preflight"}))
        step = _step(report, "system_venv")
        assert [c["action"] for c in step["changes"]][-3:] == ["create_venv", "install_requirements", "install_package"]
        uv = [call for call in calls if call[0] == "uv"]
        assert all(call[1] == "--no-config" for call in uv), "the checkout's [tool.uv] config must not apply"
        assert all(cwd == "/" for tool, _, cwd in system.accounts.contexts if tool == "uv")
        assert uv[0][2:4] == ["python", "install"] and uv[1][2] == "venv"
        assert {"--require-hashes", "--no-deps"} <= set(uv[2]) and uv[2][-1].endswith("requirements-posture.lock.txt")
        assert "--no-deps" in uv[3] and "--reinstall" in uv[3]
        assert step["status"] == "failed", "the stand-in uv installs nothing, so it must not converge"
        assert oct(system.layout.prefix.stat().st_mode & 0o777) == "0o755"


class TestPreflightAndUninstall:
    def test_system_mode_needs_root(self, system, monkeypatch):
        layout = dataclasses.replace(system.layout, root_uid=ME + 1)
        ctx = system.ctx()
        ctx = type(ctx)(
            **{**ctx.__dict__, "settings": type(ctx.settings)(**{**ctx.settings.__dict__, "layout": layout})}
        )
        report = run_setup(ctx, SYSTEM_STEPS, only=frozenset({"preflight"}))
        assert report["exit_code"] == EXIT_PREFLIGHT and "needs root" in _step(report, "preflight")["detail"]

    def test_uninstall_removes_only_what_setup_wrote(self, system):
        run_setup(
            system.ctx(), SYSTEM_STEPS, only=frozenset({"service_account", "access"}), skip=frozenset({"system_venv"})
        )
        foreign = system.layout.mcp_wrapper
        foreign.write_text("#!/bin/sh\n# someone else's tool\n")
        (system.layout.venv / "bin").mkdir(parents=True)
        report = run_setup(system.ctx(), SYSTEM_UNINSTALL_STEPS, uninstall=True)
        statuses = _statuses(report)
        assert statuses["unregister_clients"] == "skipped" and statuses["purge_home"] == "skipped"
        assert statuses["remove_access"] == "manual" and foreign.exists()
        assert not system.layout.cli_wrapper.exists() and not system.layout.sudoers.exists()
        assert statuses["remove_venv"] == "changed" and not system.layout.prefix.exists()
        assert system.layout.var_dir.exists(), "the account's home and data stay without --purge"

    def test_remove_venv_refuses_an_unexpected_prefix(self, system, tmp_path):
        import dataclasses

        ctx = system.ctx()
        # only the prefix is odd: every other path stays in the fixture's relocated layout (a fresh
        # SystemLayout would point the rest at the real /etc and /usr/local, as on a CI runner)
        odd = dataclasses.replace(ctx.settings.layout, prefix=tmp_path / "srv" / "tools")
        (odd.prefix).mkdir(parents=True)
        ctx = type(ctx)(**{**ctx.__dict__, "settings": type(ctx.settings)(**{**ctx.settings.__dict__, "layout": odd})})
        report = run_setup(ctx, SYSTEM_UNINSTALL_STEPS, uninstall=True, only=frozenset({"remove_venv"}))
        assert "not posture's install prefix" in _step(report, "remove_venv")["detail"] and odd.prefix.exists()


def test_cli_system_mode_as_a_normal_user_is_a_preflight_failure(tmp_path):
    if ME == 0:
        pytest.skip("runs as root")
    repo = Path(__file__).resolve().parents[2]
    script = "import sys; sys.argv = ['crowdsentinel', 'posture', 'setup', '--mode', 'system', '--check', '-o', 'json']; from src.cli.main import main; main()"
    env = {k: v for k, v in os.environ.items() if k != "CROWDSENTINEL_POSTURE_HOME"} | {"HOME": str(tmp_path)}
    result = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, timeout=120, env=env, cwd=repo
    )
    assert result.returncode == EXIT_PREFLIGHT, result.stderr
    assert "system mode needs root" in json.loads(result.stdout)["steps"][0]["detail"]


def test_actor_names_the_operator_behind_sudo(monkeypatch):
    from src.posture import actors, cli

    monkeypatch.setenv("SUDO_USER", "alice")
    monkeypatch.setattr(actors.getpass, "getuser", lambda: "crowdsentinel")
    assert cli._actor().startswith("alice as crowdsentinel@")
    monkeypatch.delenv("SUDO_USER")
    assert cli._actor().startswith("crowdsentinel@")


class TestOperatorSurface:
    """The review's HIGH findings: operators get read and check commands only, and root never
    builds a checkout that someone else could change."""

    @pytest.fixture
    def entries(self, system):
        layout = system.layout
        for path, (content, mode) in managed_files(layout).items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
            path.chmod(mode)
        stub = layout.venv / "bin" / "crowdsentinel"
        stub.parent.mkdir(parents=True)
        stub.write_text('#!/bin/sh\necho "ARGS $*"\nenv | sort\n')
        stub.chmod(0o755)
        return layout

    def _sh(self, script, *args, **env):
        environment = {"PATH": "/usr/bin:/bin", "PYTHONPATH": "/tmp/evil", "ANSIBLE_CONFIG": "/tmp/evil.cfg", **env}
        return subprocess.run(["sh", str(script), *args], capture_output=True, text=True, env=environment, timeout=30)

    @pytest.mark.parametrize("command", [c.split() for c in OPERATOR_COMMANDS])
    def test_operators_run_read_and_check_commands_in_a_clean_environment(self, entries, command):
        result = self._sh(entries.cli_entry, *command, "-o", "json", SUDO_USER="alice")
        assert result.returncode == 0, result.stderr
        assert f"ARGS posture {' '.join(command)} -o json" in result.stdout
        assert "CROWDSENTINEL_POSTURE_OPERATOR=1" in result.stdout and "SUDO_USER=alice" in result.stdout
        assert "PYTHONPATH" not in result.stdout and "ANSIBLE_CONFIG" not in result.stdout

    @pytest.mark.parametrize(
        "command",
        [
            ["setup", "--uninstall", "--purge", "--yes"],
            ["scope", "import", "x.yaml"],
            ["findings", "import", "b.json"],
            ["tools", "install"],
            ["--help"],
            [],
            ["doctorx"],
            ["scope"],
        ],
    )
    def test_administrator_commands_are_refused_to_operators(self, entries, command):
        result = self._sh(entries.cli_entry, *command)
        assert result.returncode == 2 and "operators may run" in result.stderr and "ARGS" not in result.stdout

    def test_the_administrator_entry_runs_anything_without_the_operator_marker(self, entries):
        result = self._sh(entries.admin_entry, "setup", "--check")
        assert "ARGS posture setup --check" in result.stdout and "CROWDSENTINEL_POSTURE_OPERATOR" not in result.stdout

    @pytest.mark.skipif(ME == 0, reason="runs as root")
    def test_the_administrator_wrapper_is_for_root_only(self, entries):
        result = self._sh(entries.admin_wrapper, "doctor")
        assert result.returncode == 2 and "run it as root" in result.stderr

    @pytest.mark.parametrize(
        "args",
        [("setup", "--check"), ("scope", "import", "/x.yaml"), ("findings", "import", "/b.json"), ("tools", "install")],
    )
    def test_the_cli_itself_refuses_administrator_actions_to_operators(self, tmp_path, args):
        repo = Path(__file__).resolve().parents[2]
        script = f"import sys; sys.argv = ['crowdsentinel', 'posture', *{list(args)!r}]; from src.cli.main import main; main()"
        env = {
            **os.environ,
            "HOME": str(tmp_path),
            "CROWDSENTINEL_POSTURE_HOME": str(tmp_path / "ph"),
            "CROWDSENTINEL_POSTURE_OPERATOR": "1",
        }
        result = subprocess.run(
            [sys.executable, "-c", script], capture_output=True, text=True, timeout=120, env=env, cwd=repo
        )
        assert result.returncode == 2 and "administrator action" in result.stderr
        assert not (tmp_path / "ph").exists()

    def test_a_checkout_others_can_change_is_refused(self, tmp_path):
        checkout = tmp_path / "checkout"
        (checkout / "src").mkdir(parents=True)
        (checkout / "src" / "a.py").write_text("x = 1\n")
        for path in (checkout, checkout / "src"):
            path.chmod(0o755)
        (checkout / "src" / "a.py").chmod(0o644)
        assert checkout_problems(checkout, ME) == []
        (checkout / "src" / "a.py").chmod(0o664)
        problems = checkout_problems(checkout, ME)
        assert problems and "a.py" in problems[0] and "chown -R root:root" in problems[0]
        (checkout / "src" / "a.py").chmod(0o644)
        assert "belong to root alone" in checkout_problems(checkout, ME + 1)[0]

    def test_python_probes_run_isolated_from_root(self, system, monkeypatch):
        python = system.layout.venv / "bin" / "python"
        python.parent.mkdir(parents=True)
        python.write_text("#!/bin/sh\n")
        monkeypatch.setattr(system_mode.SystemVenvStep, "build_wheel", lambda self, ctx, out: _empty_wheel(out))
        run_setup(system.ctx(check=True), SYSTEM_STEPS, only=frozenset({"system_venv"}), skip=frozenset({"preflight"}))
        probes = [c for c in system.accounts.calls if c[0] == "python"]
        assert probes and all(call[1] == "-I" for call in probes)
        assert all(cwd == "/" for tool, _, cwd in system.accounts.contexts if tool == "python")

    @pytest.mark.parametrize("report", [None, [], {"steps": "x"}, {"steps": [1]}, {"steps": [{"changes": "x"}]}])
    def test_malformed_reports_from_the_service_account_fail_cleanly(self, report):
        from src.posture.setup.engine import StepError

        with pytest.raises(StepError, match="failed"):
            delegated_changes(1, report, "boom\x1b[2J", "crowdsentinel")

    def test_service_account_text_is_stripped_of_control_characters(self):
        change = {"action": "x", "target": "t", "detail": "evil\x1b]0;owned\x07", "manual": True}
        report = {"steps": [{"id": "scope", "status": "manual", "detail": "", "changes": [change]}]}
        (result,) = delegated_changes(4, report, "", "crowdsentinel")
        assert result.detail == "evil]0;owned"


def _empty_wheel(out_dir: Path) -> Path:
    wheel = out_dir / "x.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr("x.dist-info/RECORD", "")
    return wheel


class TestSystemService:
    ONLY = frozenset({"service"})
    SKIP = frozenset({"preflight", "service_account", "system_venv", "access", "service_home"})

    def _run(self, system, **posture):
        return run_setup(system.ctx(**posture), SYSTEM_STEPS, only=self.ONLY, skip=self.SKIP)

    def test_http_installs_a_sandboxed_unit_run_as_the_service_account(self, system):
        report = self._run(system, service={"transport": "streamable-http"})
        assert _step(report, "service")["status"] == "changed", report
        layout = system.layout
        unit = layout.system_unit.read_text()
        for line in (
            "User=crowdsentinel",
            f"ExecStart={layout.http_entry}",
            f"ReadWritePaths={layout.home}",
            "ProtectSystem=strict",
            "NoNewPrivileges=yes",
            "CapabilityBoundingSet=",
            "SystemCallFilter=@system-service",
        ):
            assert line in unit.splitlines(), line
        systemctl = [call[1:] for call in system.accounts.calls if call[0] == "systemctl"]
        assert ["daemon-reload"] in systemctl and ["enable", "crowdsentinel-posture.service"] in systemctl
        assert not any("--user" in call for call in systemctl)
        assert self._run(system, service={"transport": "streamable-http"})["changed"] == 0

    def test_a_reinstalled_package_restarts_the_service(self, system):
        self._run(system, service={"transport": "streamable-http"})
        record = (
            system.layout.venv
            / "lib"
            / "python3.13"
            / "site-packages"
            / "crowdsentinel_mcp_server-0.6.0.dist-info"
            / "RECORD"
        )
        record.parent.mkdir(parents=True)
        record.write_text("src/posture/x.py,sha256=abc,1\n")
        system.accounts.calls.clear()
        report = self._run(system, service={"transport": "streamable-http"})
        assert _step(report, "service")["status"] == "changed"
        assert ["systemctl", "restart", "crowdsentinel-posture.service"] in system.accounts.calls

    def test_switching_back_to_stdio_removes_the_unit(self, system):
        self._run(system, service={"transport": "streamable-http"})
        report = self._run(system, service={"transport": "stdio"})
        assert _step(report, "service")["status"] == "changed" and not system.layout.system_unit.exists()

    def test_uninstall_removes_the_unit(self, system):
        self._run(system, service={"transport": "streamable-http"})
        report = run_setup(system.ctx(), SYSTEM_UNINSTALL_STEPS, only=frozenset({"remove_service"}), uninstall=True)
        assert _step(report, "remove_service")["status"] == "changed" and not system.layout.system_unit.exists()

    def test_the_http_entry_point_is_system_managed(self, system):
        content = managed_files(system.layout)[system.layout.http_entry][0]
        assert "CROWDSENTINEL_POSTURE_SYSTEM=1" in content and "--transport streamable-http" in content
        assert "CROWDSENTINEL_POSTURE_OPERATOR" not in content


def test_uv_lock_file_is_the_one_writable_exception(tmp_path):
    """uv makes `.venv/.lock` 0666 whatever the umask; anything else writable is still refused."""
    root = tmp_path / "checkout"
    (root / ".venv" / "bin").mkdir(parents=True)
    lock = root / ".venv" / ".lock"
    lock.write_text("")
    lock.chmod(0o666)
    for path in (root, root / ".venv", root / ".venv" / "bin"):
        path.chmod(0o755)
    assert system_mode.checkout_problems(root, ME) == []
    script = root / ".venv" / "bin" / "crowdsentinel"
    script.write_text("#!/bin/sh\n")
    script.chmod(0o666)
    assert system_mode.checkout_problems(root, ME) and str(script) in system_mode.checkout_problems(root, ME)[0]
    script.chmod(0o755)
    (root / ".venv").chmod(0o777)
    problems = system_mode.checkout_problems(root, ME)
    assert problems and str(root / ".venv") in problems[0]


def test_system_service_refuses_files_its_sandbox_cannot_read(system):
    report = run_setup(
        system.ctx(
            service={
                "transport": "streamable-http",
                "host": "0.0.0.0",
                "tls_cert_file": "/home/alice/c.pem",
                "tls_key_file": "/etc/crowdsentinel/k.pem",
            }
        ),
        SYSTEM_STEPS,
        only=TestSystemService.ONLY,
        skip=TestSystemService.SKIP,
    )
    step = _step(report, "service")
    assert (
        step["status"] == "failed" and "/home/alice/c.pem" in step["detail"] and "/etc/crowdsentinel" in step["detail"]
    )


class TestSubordinateIds:
    def test_free_ranges_never_overlap_existing_ones(self, tmp_path):
        subuid, subgid = tmp_path / "subuid", tmp_path / "subgid"
        subuid.write_text("kali:100000:65536\nbob:165536:65536\n")
        subgid.write_text("kali:100000:65536\nweird:900000:10\n")
        assert system_mode.free_subid_start((subuid, subgid)) == 917504  # past 900010, 65536-aligned
        assert system_mode.free_subid_start((tmp_path / "none",)) == 131072
        assert system_mode.free_subid_start((tmp_path / "none",), known_ids=[200000]) == 262144, "never over a real id"

    def test_the_account_gets_ids_when_podman_is_installed(self, system, tmp_path, monkeypatch):
        monkeypatch.setattr(system_mode, "known_ids", lambda: [1000, 65534])
        layout = dataclasses.replace(system.layout, subuid_file=tmp_path / "subuid", subgid_file=tmp_path / "subgid")
        settings = dataclasses.replace(system.ctx().settings, layout=layout)

        def run(argv, **kwargs):
            if Path(argv[0]).name == "usermod" and "--add-subuids" in argv:
                system.accounts.calls.append(["usermod", *argv[1:]])
                start, end = (int(n) for n in argv[2].split("-"))
                for path in (layout.subuid_file, layout.subgid_file):
                    path.write_text(f"{argv[-1]}:{start}:{end - start + 1}\n")
                return subprocess.CompletedProcess(argv, 0, "", "")
            return system.accounts.run(argv, **kwargs)

        ctx = SetupContext.create(settings, check=False, actor="root", run=run, which=lambda n: f"/usr/bin/{n}")
        report = run_setup(ctx, SYSTEM_STEPS, only=frozenset({"service_account"}), skip=frozenset({"preflight"}))
        step = _step(report, "service_account")
        change = next((c for c in step["changes"] if c["action"] == "add_subids"), None)
        assert change and change["detail"].startswith("131072-196607 "), step
        usermod = next(call for call in system.accounts.calls if call[0] == "usermod" and "--add-subuids" in call)
        assert usermod[1:] == ["--add-subuids", "131072-196607", "--add-subgids", "131072-196607", "crowdsentinel"]

    def test_no_ids_when_the_ee_is_off_or_podman_absent(self, system, tmp_path):
        layout = dataclasses.replace(system.layout, subuid_file=tmp_path / "subuid", subgid_file=tmp_path / "subgid")
        for posture, which in (
            ({"ee": {"mode": "off"}}, lambda n: f"/usr/bin/{n}"),
            ({}, lambda n: None if n == "podman" else f"/usr/bin/{n}"),
        ):
            settings = dataclasses.replace(system.ctx(**posture).settings, layout=layout)
            ctx = SetupContext.create(settings, check=True, actor="root", run=system.accounts.run, which=which)
            report = run_setup(ctx, SYSTEM_STEPS, only=frozenset({"service_account"}), skip=frozenset({"preflight"}))
            assert not any(c["action"] == "add_subids" for c in _step(report, "service_account")["changes"])
