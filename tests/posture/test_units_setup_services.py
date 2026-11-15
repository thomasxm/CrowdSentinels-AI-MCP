"""Direct unit tests for the setup steps that install services and timers.

Covers the public helpers of src/posture/setup/steps/{clients,service,system,system_access,
system_service,timers}.py: unit-file path checks and rendering, the restart stamp, signing-key
and revocation-list writes, unit planning/applying against a stand-in systemctl, the user-manager
check, preflight's disk and module probes, cleaning the service account's report, the system
unit's transport/package digest, and OnCalendar handling. systemctl and systemd-analyze are never
run: every call goes through a fake runner, and every file lands under pytest's tmp_path.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import serialization

from src.posture.auth import (
    generate_signing_pair,
    public_from_private,
    revocation_path,
    signing_key_path,
    signing_public_path,
)
from src.posture.config.models import ScheduleConfig, ServiceConfig
from src.posture.setup.answers import Answers, resolve_settings
from src.posture.setup.engine import Change, SetupContext, StepError
from src.posture.setup.files import UnsafeFileError
from src.posture.setup.layout import MANAGED_HEADER, SystemLayout
from src.posture.setup.steps import clients, system
from src.posture.setup.steps.clients import ENTRY_POINT, claude_code_config, server_command
from src.posture.setup.steps.service import (
    SANDBOX,
    UNIT,
    Systemd,
    apply_keys,
    apply_unit,
    stamp,
    unit_changes,
    unit_path,
    user_manager_problem,
    user_unit,
    user_unit_file,
)
from src.posture.setup.steps.system import free_bytes, missing_modules
from src.posture.setup.steps.system_access import report_steps
from src.posture.setup.steps.system_service import (
    installed_package,
    remove_system_unit,
    rendered_unit,
    system_transport,
)
from src.posture.setup.steps.timers import check_calendars, on_calendar, user_unit_dir
from src.version import __version__

ME = os.geteuid()


class FakeSystemctl:
    """systemctl / systemd-analyze as the steps see them; every argv is recorded, nothing runs."""

    def __init__(
        self,
        *,
        environment: str = "",
        reachable: bool = True,
        enabled: bool = False,
        active: bool = False,
        fail: frozenset[str] = frozenset(),
        calendars: frozenset[str] = frozenset(),
        binaries: frozenset[str] = frozenset({"systemctl", "systemd-analyze"}),
    ) -> None:
        self.environment, self.reachable = environment, reachable
        self.enabled, self.active, self.fail = enabled, active, fail
        self.calendars, self.binaries = calendars, binaries
        self.calls: list[list[str]] = []

    def run(self, argv, timeout=120, env=None, input=None, cwd=None):  # noqa: A002 - mirrors run_command
        self.calls.append(list(argv))
        if argv[0].endswith("systemd-analyze"):  # `calendar EXPR`
            valid = argv[2] in self.calendars
            return subprocess.CompletedProcess(argv, 0 if valid else 1, "", "" if valid else "Failed to parse")
        if not self.reachable:
            return subprocess.CompletedProcess(argv, 1, "", "Failed to connect to bus")
        verb = next(arg for arg in argv[1:] if arg != "--user")
        if verb in self.fail:
            return subprocess.CompletedProcess(argv, 1, "", f"  {verb}: Unit {UNIT} is masked.\n")
        if verb == "show-environment":
            return subprocess.CompletedProcess(argv, 0, self.environment, "")
        if verb == "is-enabled":
            return subprocess.CompletedProcess(argv, 0 if self.enabled else 1, "", "")
        if verb == "is-active":
            return subprocess.CompletedProcess(argv, 0 if self.active else 3, "", "")
        return subprocess.CompletedProcess(argv, 0, "", "")

    def which(self, name: str) -> str | None:
        return f"/usr/bin/{name}" if name in self.binaries else None

    def verbs(self) -> list[list[str]]:
        """The systemctl calls without the binary and `--user`."""
        return [[arg for arg in call[1:] if arg != "--user"] for call in self.calls if call[0].endswith("systemctl")]


@pytest.fixture
def entry_bin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A bin directory holding the MCP server entry point, as the venv would."""
    folder = tmp_path / "venv-bin"
    folder.mkdir()
    (folder / ENTRY_POINT).write_text("#!/bin/sh\n")
    monkeypatch.setattr(clients, "bin_dir", lambda: folder)
    return folder


@pytest.fixture
def user_ctx(tmp_path: Path, posture_home: Path, monkeypatch: pytest.MonkeyPatch):
    """Factory: a user-mode SetupContext (HOME=<tmp>/user, home=posture_home) on a fake runner."""
    monkeypatch.delenv("CROWDSENTINEL_POSTURE_SYSTEM", raising=False)
    user = tmp_path / "user"
    user.mkdir()

    def make(fake: FakeSystemctl | None = None, **env_extra: str) -> SetupContext:
        runner = fake or FakeSystemctl()
        answers = Answers.model_validate({"setup_version": 1, "posture": {"mcp_clients": ["none"]}})
        env = {"HOME": str(user), "CROWDSENTINEL_POSTURE_HOME": str(posture_home), **env_extra}
        settings = resolve_settings(answers, env=env)
        return SetupContext.create(settings, check=False, actor="tester", run=runner.run, which=runner.which)

    return make


@pytest.fixture
def layout(tmp_path: Path) -> SystemLayout:
    return SystemLayout(
        prefix=tmp_path / "opt" / "crowdsentinel" / "posture",
        var_dir=tmp_path / "var" / "lib" / "crowdsentinel",
        systemd_dir=tmp_path / "etc" / "systemd" / "system",
        root_uid=ME,
    )


@pytest.fixture
def system_ctx(tmp_path: Path, layout: SystemLayout):
    """Factory: a system-mode SetupContext with the layout under tmp_path; `service` = answers."""

    def make(
        fake: FakeSystemctl | None = None, service: dict | None = None, where: SystemLayout = layout
    ) -> SetupContext:
        runner = fake or FakeSystemctl()
        data = {
            "setup_version": 1,
            "install": {"mode": "system", "operators": ["alice"]},
            "posture": {"service": service} if service else {},
        }
        settings = resolve_settings(Answers.model_validate(data), env={"HOME": str(tmp_path / "root")}, layout=where)
        return SetupContext.create(settings, check=False, actor="root@controller", run=runner.run, which=runner.which)

    return make


@pytest.fixture(scope="module")
def signing_pair() -> tuple[bytes, bytes]:
    return generate_signing_pair()


def _record(layout: SystemLayout, dist: str, content: bytes, python: str = "python3.12") -> Path:
    path = layout.venv / "lib" / python / "site-packages" / f"{dist}.dist-info" / "RECORD"
    path.parent.mkdir(parents=True)
    path.write_bytes(content)
    return path


# --- clients.py ---------------------------------------------------------------------------------


class TestServerCommand:
    def test_returns_the_entry_point_beside_the_interpreter(self, entry_bin):
        assert server_command() == str(entry_bin / ENTRY_POINT)

    def test_a_missing_entry_point_says_to_install_the_extra(self, tmp_path, monkeypatch):
        monkeypatch.setattr(clients, "bin_dir", lambda: tmp_path)
        with pytest.raises(StepError, match=rf"{ENTRY_POINT} not found: install the package with the posture extra"):
            server_command()

    def test_a_directory_of_that_name_is_not_an_entry_point(self, tmp_path, monkeypatch):
        (tmp_path / ENTRY_POINT).mkdir()
        monkeypatch.setattr(clients, "bin_dir", lambda: tmp_path)
        with pytest.raises(StepError, match="not found"):
            server_command()


class TestClaudeCodeConfig:
    def test_defaults_to_the_users_home(self, user_ctx, tmp_path):
        assert claude_code_config(user_ctx()) == tmp_path / "user" / ".claude.json"

    def test_follows_claude_config_dir(self, user_ctx, tmp_path):
        ctx = user_ctx(CLAUDE_CONFIG_DIR=str(tmp_path / "cfg"))
        assert claude_code_config(ctx) == tmp_path / "cfg" / ".claude.json"

    def test_an_empty_claude_config_dir_falls_back_to_home(self, user_ctx, tmp_path):
        assert claude_code_config(user_ctx(CLAUDE_CONFIG_DIR="")) == tmp_path / "user" / ".claude.json"


# --- service.py ---------------------------------------------------------------------------------


class TestUnitPath:
    @pytest.mark.parametrize("value", ["/opt/crowdsentinel/posture/libexec/posture-http", "/a/b_c/d-e.f+g", "rel/x"])
    def test_safe_paths_pass_through_as_text(self, value):
        assert unit_path(value) == value
        assert unit_path(Path(value)) == value

    @pytest.mark.parametrize(
        "value",
        ["/home/a user/ph", "/srv/%h/ph", '/srv/"q"', "/srv/it's", "/srv/semi;colon", "/srv/new\nline", ""],
    )
    def test_spaces_specifiers_quotes_and_empty_are_refused(self, value):
        with pytest.raises(StepError, match=r"unit files need paths of letters, digits and /\._\+- only"):
            unit_path(value)


class TestStamp:
    def test_format_is_a_comment_with_the_settings_digest_and_package(self):
        service = ServiceConfig(transport="streamable-http")
        digest = hashlib.sha256(json.dumps(service.model_dump(mode="json"), sort_keys=True).encode()).hexdigest()
        assert stamp(service, "0.6.0") == f"# settings {digest[:16]}, package 0.6.0"

    def test_equal_settings_give_equal_stamps(self):
        assert stamp(ServiceConfig(port=8443), "p") == stamp(ServiceConfig(port=8443), "p")

    @pytest.mark.parametrize(
        "changed",
        [{"port": 8443}, {"host": "127.0.0.2"}, {"transport": "streamable-http"}, {"auth": {"audience": "other"}}],
    )
    def test_any_setting_that_needs_a_restart_changes_the_digest(self, changed):
        before, after = stamp(ServiceConfig(), "p"), stamp(ServiceConfig.model_validate(changed), "p")
        assert before != after and before.endswith(", package p") and after.endswith(", package p")

    def test_a_new_package_changes_only_the_package_part(self):
        old, new = stamp(ServiceConfig(), "aaaa"), stamp(ServiceConfig(), "bbbb")
        assert old.split(",")[0] == new.split(",")[0] and old != new


class TestUserUnit:
    def test_runs_the_entry_point_over_http_against_the_home(self, user_ctx, entry_bin, posture_home, write_yaml):
        write_yaml(
            posture_home / "config" / "posture.yaml",
            {"config_version": 1, "service": {"transport": "streamable-http", "port": 8443}},
        )
        lines = user_unit(user_ctx()).splitlines()
        assert lines[0] == f"# {MANAGED_HEADER}."
        assert lines[1] == stamp(ServiceConfig(transport="streamable-http", port=8443), __version__)
        assert f"ExecStart={entry_bin / ENTRY_POINT} --transport streamable-http" in lines
        assert f"Environment=CROWDSENTINEL_POSTURE_HOME={posture_home}" in lines
        assert {"UMask=0077", "NoNewPrivileges=yes", "Restart=on-failure", "WantedBy=default.target"} <= set(lines)

    def test_the_stamp_follows_the_installed_settings(self, user_ctx, entry_bin, posture_home, write_yaml):
        config = posture_home / "config" / "posture.yaml"
        write_yaml(config, {"config_version": 1, "service": {"transport": "streamable-http"}})
        first = user_unit(user_ctx())
        write_yaml(config, {"config_version": 1, "service": {"transport": "streamable-http", "port": 9001}})
        second = user_unit(user_ctx())
        assert first.splitlines()[1] != second.splitlines()[1]
        assert first.splitlines()[2:] == second.splitlines()[2:]

    def test_a_home_path_unsafe_for_units_is_refused(self, user_ctx, entry_bin, tmp_path):
        spaced = tmp_path / "my home"
        spaced.mkdir()
        with pytest.raises(StepError, match="unit files need paths"):
            user_unit(user_ctx(CROWDSENTINEL_POSTURE_HOME=str(spaced)))

    def test_a_broken_posture_yaml_stops_the_render(self, user_ctx, entry_bin, posture_home):
        (posture_home / "config").mkdir()
        (posture_home / "config" / "posture.yaml").write_text("service: [not, a, mapping\n")
        with pytest.raises(StepError, match="posture.yaml: invalid YAML"):
            user_unit(user_ctx())


class TestApplyKeys:
    def test_no_changes_write_nothing(self, user_ctx, posture_home):
        apply_keys(user_ctx(), ())
        assert list(posture_home.iterdir()) == []

    def test_creates_an_empty_private_revocation_list(self, user_ctx, posture_home):
        (posture_home / "state").mkdir()
        ctx = user_ctx()
        apply_keys(ctx, (Change("create_revocation_list", str(revocation_path(ctx.home))),))
        path = revocation_path(ctx.home)
        assert path.read_text() == "{}\n" and oct(path.stat().st_mode & 0o777) == "0o600"
        assert not signing_key_path(ctx.home).exists(), "only the listed action runs"

    def test_never_clobbers_a_list_written_in_the_meantime(self, user_ctx, posture_home):
        (posture_home / "state").mkdir()
        ctx = user_ctx()
        revocation_path(ctx.home).write_text('{"jti-1": 1900000000}\n')
        apply_keys(ctx, (Change("create_revocation_list", "x"),))
        assert revocation_path(ctx.home).read_text() == '{"jti-1": 1900000000}\n'

    def test_never_follows_a_symlink_planted_at_the_list(self, user_ctx, posture_home, tmp_path):
        (posture_home / "state").mkdir()
        ctx = user_ctx()
        elsewhere = tmp_path / "elsewhere.json"
        revocation_path(ctx.home).symlink_to(elsewhere)
        apply_keys(ctx, (Change("create_revocation_list", "x"),))
        assert not elsewhere.exists() and revocation_path(ctx.home).is_symlink()

    def test_generates_a_3072_bit_pair_both_0600(self, user_ctx):
        ctx = user_ctx()
        apply_keys(ctx, (Change("generate_signing_key", str(signing_key_path(ctx.home))),))
        private, public = signing_key_path(ctx.home).read_bytes(), signing_public_path(ctx.home).read_bytes()
        assert public == public_from_private(private)
        assert serialization.load_pem_private_key(private, password=None).key_size == 3072
        for path in (signing_key_path(ctx.home), signing_public_path(ctx.home)):
            assert oct(path.stat().st_mode & 0o777) == "0o600"

    def test_rewrites_only_the_public_half_from_the_kept_private_key(self, user_ctx, signing_pair):
        ctx = user_ctx()
        private, public = signing_pair
        signing_key_path(ctx.home).parent.mkdir(mode=0o700)
        signing_key_path(ctx.home).write_bytes(private)
        signing_public_path(ctx.home).write_bytes(b"stale\n")
        apply_keys(ctx, (Change("write_public_key", str(signing_public_path(ctx.home))),))
        assert signing_key_path(ctx.home).read_bytes() == private
        assert signing_public_path(ctx.home).read_bytes() == public


class TestUnitChanges:
    def _systemd(self, user_ctx, **state) -> Systemd:
        return Systemd(user_ctx(FakeSystemctl(**state)), user=True)

    def test_a_missing_unit_is_created_then_enabled(self, user_ctx, tmp_path):
        changes = unit_changes(self._systemd(user_ctx), tmp_path / UNIT, "[Unit]\n")
        assert changes == [
            Change("write_unit", str(tmp_path / UNIT), "created"),
            Change("enable_now", UNIT, "enabled: False, active: False"),
        ]

    def test_an_unchanged_running_unit_needs_nothing(self, user_ctx, tmp_path):
        (tmp_path / UNIT).write_text("[Unit]\n")
        assert unit_changes(self._systemd(user_ctx, enabled=True, active=True), tmp_path / UNIT, "[Unit]\n") == []

    def test_an_unchanged_but_stopped_unit_is_only_started(self, user_ctx, tmp_path):
        (tmp_path / UNIT).write_text("[Unit]\n")
        changes = unit_changes(self._systemd(user_ctx, enabled=True), tmp_path / UNIT, "[Unit]\n")
        assert changes == [Change("enable_now", UNIT, "enabled: True, active: False")]

    def test_a_changed_running_unit_is_rewritten_and_restarted(self, user_ctx, tmp_path):
        (tmp_path / UNIT).write_text("[Unit]\nold\n")
        changes = unit_changes(self._systemd(user_ctx, enabled=True, active=True), tmp_path / UNIT, "[Unit]\n")
        assert [(c.action, c.detail) for c in changes] == [
            ("write_unit", "updated"),
            ("enable_now", "enabled: True, active: True"),
        ]

    def test_a_unit_owned_by_another_uid_is_refused(self, user_ctx, tmp_path):
        (tmp_path / UNIT).write_text("[Unit]\n")
        with pytest.raises(UnsafeFileError, match=f"owned by uid {ME}"):
            unit_changes(self._systemd(user_ctx), tmp_path / UNIT, "[Unit]\n", owner=ME + 1)

    def test_a_symlinked_unit_is_refused(self, user_ctx, tmp_path):
        (tmp_path / "real").write_text("[Unit]\n")
        (tmp_path / UNIT).symlink_to(tmp_path / "real")
        with pytest.raises(UnsafeFileError, match="is a symlink"):
            unit_changes(self._systemd(user_ctx), tmp_path / UNIT, "[Unit]\n")


class TestApplyUnit:
    def _run(self, user_ctx, actions: tuple[str, ...], **state) -> tuple[FakeSystemctl, list[str]]:
        fake, written = FakeSystemctl(**state), []
        changes = tuple(Change(action, UNIT) for action in actions)
        apply_unit(Systemd(user_ctx(fake), user=True), changes, lambda: written.append("unit"))
        return fake, written

    def test_a_new_unit_is_written_reloaded_enabled_and_restarted(self, user_ctx):
        fake, written = self._run(user_ctx, ("write_unit", "enable_now"))
        assert written == ["unit"]
        assert fake.verbs() == [["daemon-reload"], ["enable", UNIT], ["restart", UNIT]]
        assert all(call[1] == "--user" for call in fake.calls)

    def test_an_unchanged_unit_is_only_enabled_and_started(self, user_ctx):
        fake, written = self._run(user_ctx, ("enable_now",))
        assert written == [] and fake.verbs() == [["enable", UNIT], ["start", UNIT]]

    def test_a_rewrite_alone_only_reloads(self, user_ctx):
        fake, written = self._run(user_ctx, ("write_unit",))
        assert written == ["unit"] and fake.verbs() == [["daemon-reload"]]

    def test_no_changes_touch_nothing(self, user_ctx):
        fake, written = self._run(user_ctx, ())
        assert written == [] and fake.calls == []

    def test_a_failing_systemctl_raises_with_its_message(self, user_ctx):
        with pytest.raises(StepError, match=rf"systemctl --user enable {UNIT}: enable: Unit {UNIT} is masked\.$"):
            self._run(user_ctx, ("enable_now",), fail=frozenset({"enable"}))


class TestUserManagerProblem:
    def _problem(self, user_ctx, environment: str, directory: Path, **state) -> str | None:
        ctx = user_ctx(FakeSystemctl(environment=environment, **state))
        return user_manager_problem(ctx, Systemd(ctx, user=True), directory)

    def test_the_manager_reading_this_directory_is_fine(self, user_ctx, tmp_path):
        directory = tmp_path / "user" / ".config" / "systemd" / "user"
        assert self._problem(user_ctx, f"HOME={tmp_path / 'user'}\nLANG=C\n", directory) is None

    def test_an_absolute_xdg_config_home_wins_over_home(self, user_ctx, tmp_path):
        env = f"HOME={tmp_path / 'user'}\nXDG_CONFIG_HOME={tmp_path / 'xdg'}\n"
        assert self._problem(user_ctx, env, tmp_path / "xdg" / "systemd" / "user") is None
        problem = self._problem(user_ctx, env, tmp_path / "user" / ".config" / "systemd" / "user")
        assert problem == (
            f"the systemd user manager reads {tmp_path / 'xdg' / 'systemd' / 'user'}, "
            f"not {tmp_path / 'user' / '.config' / 'systemd' / 'user'}: not touching it"
        )

    def test_a_relative_xdg_config_home_is_ignored_as_systemd_does(self, user_ctx, tmp_path):
        env = f"HOME={tmp_path / 'user'}\nXDG_CONFIG_HOME=relative/cfg\n"
        assert self._problem(user_ctx, env, tmp_path / "user" / ".config" / "systemd" / "user") is None

    def test_a_manager_for_another_home_is_named(self, user_ctx, tmp_path):
        problem = self._problem(user_ctx, "HOME=/home/someone-else\n", tmp_path / "user" / ".config/systemd/user")
        assert problem.startswith("the systemd user manager reads /home/someone-else/.config/systemd/user, not ")

    @pytest.mark.parametrize("environment", ["", "HOME=relative\n", "LANG=C\n"])
    def test_no_usable_home_reads_nothing(self, user_ctx, tmp_path, environment):
        problem = self._problem(user_ctx, environment, tmp_path / "d")
        assert problem == f"the systemd user manager reads None, not {tmp_path / 'd'}: not touching it"

    def test_an_unreachable_manager_reads_nothing(self, user_ctx, tmp_path):
        problem = self._problem(user_ctx, f"HOME={tmp_path}\n", tmp_path / ".config/systemd/user", reachable=False)
        assert problem is not None and "reads None" in problem

    def test_symlinks_are_resolved_before_comparing(self, user_ctx, tmp_path):
        real = tmp_path / "real-home"
        (real / ".config" / "systemd" / "user").mkdir(parents=True)
        (tmp_path / "link-home").symlink_to(real)
        directory = tmp_path / "link-home" / ".config" / "systemd" / "user"
        assert self._problem(user_ctx, f"HOME={real}\n", directory) is None


class TestUserUnitFile:
    def test_lives_in_the_users_systemd_user_directory(self, user_ctx, tmp_path):
        assert user_unit_file(user_ctx()) == tmp_path / "user" / ".config" / "systemd" / "user" / UNIT

    def test_does_not_follow_xdg_config_home_from_the_environment(self, user_ctx, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
        assert user_unit_file(user_ctx()).is_relative_to(tmp_path / "user")


# --- system.py ----------------------------------------------------------------------------------


class TestFreeBytes:
    def _measure(self, monkeypatch) -> list[Path]:
        measured: list[Path] = []

        def disk_usage(path):
            measured.append(Path(path))
            return SimpleNamespace(total=10, used=3, free=7)

        monkeypatch.setattr(system.shutil, "disk_usage", disk_usage)
        return measured

    def test_measures_an_existing_path_itself(self, tmp_path, monkeypatch):
        measured = self._measure(monkeypatch)
        assert free_bytes(tmp_path) == 7 and measured == [tmp_path]

    def test_a_missing_path_is_measured_at_its_nearest_existing_parent(self, tmp_path, monkeypatch):
        measured = self._measure(monkeypatch)
        assert free_bytes(tmp_path / "not" / "yet" / "made") == 7 and measured == [tmp_path]

    def test_the_real_filesystem_reports_a_positive_count(self, tmp_path):
        free = free_bytes(tmp_path / "missing")
        assert isinstance(free, int) and 0 < free <= system.shutil.disk_usage(tmp_path).total


class TestMissingModules:
    def test_names_the_packages_of_absent_modules_in_order(self, monkeypatch):
        modules = {"json": "stdlib", "posture_absent_mod_a": "pkg-a", "os": "stdlib", "posture_absent_mod_b": "pkg-b"}
        monkeypatch.setattr(system, "MODULES", modules)
        assert missing_modules() == ["pkg-a", "pkg-b"]

    def test_nothing_missing_is_an_empty_list(self, monkeypatch):
        monkeypatch.setattr(system, "MODULES", {"json": "stdlib", "pathlib": "stdlib"})
        assert missing_modules() == []

    def test_every_module_absent_names_every_install_package(self, monkeypatch):
        monkeypatch.setattr(system, "MODULES", {f"posture_absent_{p}": p for p in ("ansible-core", "PyYAML")})
        assert missing_modules() == ["ansible-core", "PyYAML"]

    def test_the_real_module_names_resolve_with_the_posture_extra(self):
        """The posture extra is installed wherever these tests run (the Preflight-driven setup
        tests need it too), so a misspelt import name in MODULES shows up here."""
        assert set(system.MODULES.values()) == {"ansible-core", "ansible-runner", "PyYAML"}
        assert missing_modules() == []


# --- system_access.py ---------------------------------------------------------------------------


class TestReportSteps:
    @pytest.mark.parametrize(
        "report",
        [
            None,
            [],
            "steps",
            {},
            {"steps": None},
            {"steps": {"id": "dirs"}},
            {"steps": [{"id": "dirs"}, "config"]},
            {"steps": [{"id": "dirs", "changes": "create_dir"}]},
            {"steps": [{"id": "dirs", "changes": None}]},
        ],
    )
    def test_malformed_reports_are_none(self, report):
        assert report_steps(report) is None

    def test_an_empty_step_list_is_valid(self):
        assert report_steps({"steps": []}) == []

    def test_a_well_formed_report_keeps_only_the_known_fields(self):
        report = {
            "exit_code": 0,
            "steps": [
                {
                    "id": "dirs",
                    "status": "pending",
                    "detail": "ok",
                    "extra": "dropped",
                    "changes": [{"action": "create_dir", "target": "/p", "detail": "0700", "manual": False, "x": 1}],
                }
            ],
        }
        assert report_steps(report) == [
            {
                "id": "dirs",
                "status": "pending",
                "detail": "ok",
                "changes": [{"action": "create_dir", "target": "/p", "detail": "0700", "manual": False}],
            }
        ]

    def test_control_and_bidi_characters_are_stripped(self):
        step = {"id": "do\x1b[31mctor", "status": "ok\n", "detail": "a\tb‮c\r\x00d", "changes": []}
        cleaned = report_steps({"steps": [step]})[0]
        assert cleaned == {"id": "do[31mctor", "status": "ok", "detail": "abcd", "changes": []}

    def test_fields_are_cut_to_their_limits(self):
        change = {"action": "a" * 100, "target": "t" * 600, "detail": "d" * 3000}
        step = {"id": "i" * 100, "status": "s" * 30, "detail": "x" * 3000, "changes": [change]}
        cleaned = report_steps({"steps": [step]})[0]
        assert (len(cleaned["id"]), len(cleaned["status"]), len(cleaned["detail"])) == (64, 16, 2000)
        got = cleaned["changes"][0]
        assert (len(got["action"]), len(got["target"]), len(got["detail"])) == (64, 512, 2000)

    @pytest.mark.parametrize(("manual", "expected"), [(True, True), (False, False), ("yes", False), (1, False)])
    def test_manual_must_be_literally_true(self, manual, expected):
        step = {"id": "s", "status": "pending", "changes": [{"action": "a", "target": "t", "manual": manual}]}
        assert report_steps({"steps": [step]})[0]["changes"][0]["manual"] is expected

    def test_non_mapping_changes_are_dropped_and_missing_fields_stringified(self):
        step = {"changes": ["junk", 3, {"action": "a"}]}
        assert report_steps({"steps": [step]}) == [
            {
                "id": "None",
                "status": "None",
                "detail": "None",
                "changes": [{"action": "a", "target": "None", "detail": "None", "manual": False}],
            }
        ]


# --- system_service.py --------------------------------------------------------------------------


class TestSystemTransport:
    def test_no_home_and_no_answer_is_stdio(self, system_ctx):
        assert system_transport(system_ctx()) == "stdio"

    def test_the_answers_choose_http(self, system_ctx):
        assert system_transport(system_ctx(service={"transport": "streamable-http"})) == "streamable-http"

    def test_the_installed_posture_yaml_is_kept_without_an_answer(self, system_ctx, layout, write_yaml):
        write_yaml(
            layout.home / "config" / "posture.yaml", {"config_version": 1, "service": {"transport": "streamable-http"}}
        )
        assert system_transport(system_ctx()) == "streamable-http"
        assert system_transport(system_ctx(service={"transport": "stdio"})) == "stdio", "the answer wins"

    def test_an_unreadable_posture_yaml_is_refused_never_the_defaults(self, system_ctx, layout):
        """As for the schedule: falling back to the defaults (stdio) would stop a running HTTP service."""
        (layout.home / "config").mkdir(parents=True)
        (layout.home / "config" / "posture.yaml").write_text("service: {transport: streamable-http\n")
        with pytest.raises(StepError, match="the service home's posture.yaml"):
            system_transport(system_ctx())

    def test_settings_the_model_refuses_are_a_step_error(self, system_ctx, layout, write_yaml):
        write_yaml(layout.home / "config" / "posture.yaml", {"config_version": 1})
        with pytest.raises(StepError, match="service settings: "):
            system_transport(system_ctx(service={"transport": "streamable-http", "host": "not a host!"}))


class TestInstalledPackage:
    def test_no_venv_is_none(self, system_ctx):
        assert installed_package(system_ctx()) == "none"

    def test_the_record_digest_identifies_the_install(self, system_ctx, layout):
        _record(layout, "crowdsentinel_mcp_server-0.6.0", b"src/a.py,sha256=x,1\n")
        assert installed_package(system_ctx()) == hashlib.sha256(b"src/a.py,sha256=x,1\n").hexdigest()[:16]

    def test_a_reinstall_changes_the_digest(self, system_ctx, layout):
        record = _record(layout, "crowdsentinel_mcp_server-0.6.0", b"one\n")
        before = installed_package(system_ctx())
        record.write_bytes(b"two\n")
        assert installed_package(system_ctx()) != before

    def test_several_records_are_hashed_in_path_order(self, system_ctx, layout):
        _record(layout, "crowdsentinel_mcp_server-0.6.1", b"B", python="python3.12")
        _record(layout, "crowdsentinel_mcp_server-0.6.0", b"A", python="python3.11")
        assert installed_package(system_ctx()) == hashlib.sha256(b"AB").hexdigest()[:16]

    def test_other_distributions_are_ignored(self, system_ctx, layout):
        _record(layout, "crowdsentinel_other-1.0", b"x")
        _record(layout, "pyyaml-6.0", b"y", python="python3.11")
        assert installed_package(system_ctx()) == "none"


class TestRenderedUnit:
    def test_runs_the_http_entry_as_the_account_in_the_sandbox(self, system_ctx, layout):
        lines = rendered_unit(system_ctx(service={"transport": "streamable-http"})).splitlines()
        assert lines[0] == f"# {MANAGED_HEADER}."
        assert lines[1] == stamp(ServiceConfig(transport="streamable-http"), "none")
        assert {f"User={layout.account}", f"Group={layout.account}", f"ExecStart={layout.http_entry}"} <= set(lines)
        assert f"ReadWritePaths={layout.home}" in lines and "WantedBy=multi-user.target" in lines
        assert set(SANDBOX) <= set(lines)

    def test_a_reinstall_changes_the_unit(self, system_ctx, layout):
        before = rendered_unit(system_ctx(service={"transport": "streamable-http"}))
        _record(layout, "crowdsentinel_mcp_server-0.6.0", b"new\n")
        after = rendered_unit(system_ctx(service={"transport": "streamable-http"}))
        assert before != after and after.splitlines()[1].endswith(hashlib.sha256(b"new\n").hexdigest()[:16])

    def test_a_layout_path_unsafe_for_units_is_refused(self, system_ctx, tmp_path):
        spaced = SystemLayout(prefix=tmp_path / "opt dir" / "posture", var_dir=tmp_path / "var", root_uid=ME)
        with pytest.raises(StepError, match="unit files need paths"):
            rendered_unit(system_ctx(where=spaced))


class TestRemoveSystemUnit:
    def test_a_running_unit_is_stopped_deleted_and_reloaded(self, system_ctx, tmp_path):
        unit = tmp_path / UNIT
        unit.write_text("[Unit]\n")
        fake = FakeSystemctl()
        remove_system_unit(Systemd(system_ctx(fake), user=False), unit)
        assert not unit.exists()
        assert fake.verbs() == [
            ["show-environment"],
            ["disable", "--now", UNIT],
            ["show-environment"],
            ["daemon-reload"],
        ]

    def test_without_systemd_the_file_still_goes(self, system_ctx, tmp_path):
        unit = tmp_path / UNIT
        unit.write_text("[Unit]\n")
        fake = FakeSystemctl(binaries=frozenset())
        remove_system_unit(Systemd(system_ctx(fake), user=False), unit)
        assert not unit.exists() and fake.calls == []

    def test_an_unreachable_manager_is_not_asked_to_stop_anything(self, system_ctx, tmp_path):
        fake = FakeSystemctl(reachable=False)
        remove_system_unit(Systemd(system_ctx(fake), user=False), tmp_path / UNIT)
        assert fake.verbs() == [["show-environment"], ["show-environment"]]

    def test_an_absent_unit_is_fine(self, system_ctx, tmp_path):
        fake = FakeSystemctl()
        remove_system_unit(Systemd(system_ctx(fake), user=False), tmp_path / UNIT)
        assert ["daemon-reload"] in fake.verbs()

    def test_a_failed_reload_is_reported(self, system_ctx, tmp_path):
        fake = FakeSystemctl(fail=frozenset({"daemon-reload"}))
        with pytest.raises(StepError, match="systemctl daemon-reload: daemon-reload: Unit"):
            remove_system_unit(Systemd(system_ctx(fake), user=False), tmp_path / UNIT)


# --- timers.py ----------------------------------------------------------------------------------


class TestOnCalendar:
    @pytest.mark.parametrize(
        ("value", "hour", "expected"),
        [
            ("daily", 1, "*-*-* 01:00:00"),
            ("daily", 0, "*-*-* 00:00:00"),
            ("daily", 23, "*-*-* 23:00:00"),
            ("weekly", 4, "Sun *-*-* 04:00:00"),
        ],
    )
    def test_shorthands_run_at_the_jobs_hour(self, value, hour, expected):
        assert on_calendar(value, hour) == expected

    @pytest.mark.parametrize("value", ["Mon..Fri *-*-* 02:30:00", "*:0/15", "hourly", "Daily", ""])
    def test_anything_else_is_passed_through_unchanged(self, value):
        assert on_calendar(value, 7) == value


class TestCheckCalendars:
    def test_shorthands_need_no_check(self, user_ctx):
        fake = FakeSystemctl()
        check_calendars(user_ctx(fake), ScheduleConfig(feeds="off", sbom_rematch="weekly"))
        check_calendars(user_ctx(fake), ScheduleConfig())
        assert fake.calls == []

    def test_each_expression_is_checked_with_systemd_analyze(self, user_ctx):
        fake = FakeSystemctl(calendars=frozenset({"Mon *-*-* 02:00:00", "*-*-* 05:30:00"}))
        check_calendars(user_ctx(fake), ScheduleConfig(feeds="Mon *-*-* 02:00:00", sbom_rematch="*-*-* 05:30:00"))
        assert fake.calls == [
            ["/usr/bin/systemd-analyze", "calendar", "Mon *-*-* 02:00:00"],
            ["/usr/bin/systemd-analyze", "calendar", "*-*-* 05:30:00"],
        ]

    def test_an_expression_systemd_rejects_is_refused_by_job(self, user_ctx):
        fake = FakeSystemctl(calendars=frozenset({"*-*-* 05:30:00"}))
        schedule = ScheduleConfig(feeds="*-*-* 05:30:00", sbom_rematch="*-*-* 25:00:00")
        with pytest.raises(StepError, match=r"schedule\.sbom_rematch '\*-\*-\* 25:00:00' is not a valid OnCalendar"):
            check_calendars(user_ctx(fake), schedule)

    def test_the_first_bad_job_stops_the_check(self, user_ctx):
        fake = FakeSystemctl()
        with pytest.raises(StepError, match=r"schedule\.feeds"):
            check_calendars(user_ctx(fake), SimpleNamespace(feeds="bogus", sbom_rematch="also-bogus"))
        assert len(fake.calls) == 1

    def test_without_systemd_analyze_nothing_is_checked(self, user_ctx):
        fake = FakeSystemctl(binaries=frozenset({"systemctl"}))
        check_calendars(user_ctx(fake), SimpleNamespace(feeds="bogus", sbom_rematch="*-*-* 99:00:00"))
        assert fake.calls == []


class TestUserUnitDir:
    def test_is_the_users_systemd_user_directory(self, user_ctx, tmp_path):
        assert user_unit_dir(user_ctx()) == tmp_path / "user" / ".config" / "systemd" / "user"

    def test_matches_where_the_service_unit_goes(self, user_ctx):
        ctx = user_ctx()
        assert user_unit_dir(ctx) == user_unit_file(ctx).parent

    def test_follows_the_home_in_the_settings_not_the_process(self, user_ctx, tmp_path, monkeypatch):
        monkeypatch.setenv("HOME", str(tmp_path / "process-home"))
        assert user_unit_dir(user_ctx(HOME=str(tmp_path / "other"))) == tmp_path / "other" / ".config/systemd/user"
