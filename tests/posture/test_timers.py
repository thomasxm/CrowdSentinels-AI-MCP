"""P2: scheduled jobs (setup/steps/timers.py): the units, the user step against a stand-in
systemctl that tracks every unit, `schedule: off`, refusing a user manager that reads another
home, the system-mode jobs entry's allowlist and schedule answers. The real thing (systemd in a
container, user and system mode, a timer firing) is recorded in the slice's commit."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from src.posture.setup.answers import Answers, resolve_settings
from src.posture.setup.engine import SetupContext, run_setup
from src.posture.setup.layout import MANAGED_HEADER, SystemLayout
from src.posture.setup.steps import STEPS, UNINSTALL_STEPS, timers


class Units:
    """systemctl --user as the step sees it: per-unit enabled/active, files read from disk."""

    def __init__(self, home: Path | None, reachable: bool = True) -> None:
        self.home, self.reachable = home, reachable
        self.enabled: set[str] = set()
        self.calls: list[list[str]] = []

    def run(self, argv, timeout=120, env=None, input=None, cwd=None):  # noqa: A002 - mirrors run_command
        if argv[0].endswith("systemd-analyze"):  # `calendar EXPR`: hours beyond 23 are invalid
            valid = not any(part.split(":")[0].isdigit() and int(part.split(":")[0]) > 23 for part in argv[2].split())
            return subprocess.CompletedProcess(argv, 0 if valid else 1, "", "" if valid else "Failed to parse")
        args = [a for a in argv[1:] if a != "--user"]
        self.calls.append(args)
        if not self.reachable:
            return subprocess.CompletedProcess(argv, 1, "", "Failed to connect to bus")
        verb, rest = args[0], [a for a in args[1:] if a != "--now"]
        if verb == "show-environment":
            return subprocess.CompletedProcess(argv, 0, f"HOME={self.home}\n", "")
        if verb in {"is-enabled", "is-active"}:
            return subprocess.CompletedProcess(argv, 0 if rest[0] in self.enabled else 1, "", "")
        if verb == "enable":
            self.enabled.update(rest)
        elif verb == "disable":
            self.enabled.difference_update(rest)
        return subprocess.CompletedProcess(argv, 0, "", "")

    def which(self, name: str) -> str | None:
        if name in {"systemctl", "systemd-analyze"}:
            return f"/usr/bin/{name}"
        return shutil.which(name)


@pytest.fixture
def make_ctx(tmp_path, write_yaml, make_scope):
    from datetime import datetime, timezone

    user = tmp_path / "user"
    user.mkdir()
    scope = write_yaml(tmp_path / "op" / "scope.yaml", make_scope(datetime.now(timezone.utc)))

    def make(units: Units, service: dict | None = None, **schedule) -> SetupContext:
        posture = {"scope_file": str(scope), "mcp_clients": ["none"], "schedule": schedule}
        answers = Answers.model_validate(
            {"setup_version": 1, "posture": {**posture, **({"service": service} if service else {})}}
        )
        env = {"HOME": str(user), "CROWDSENTINEL_POSTURE_HOME": str(tmp_path / "ph")}
        ctx = SetupContext.create(resolve_settings(answers, env=env), check=False, actor="tester")
        return type(ctx)(**{**ctx.__dict__, "run": units.run, "which": units.which})

    return make, user


def _only(*ids: str) -> tuple[str, ...]:
    return tuple(step.id for step in STEPS if step.id in {"preflight", "dirs", "config", "scope", *ids})


def _timers_step(report):
    return next(step for step in report["steps"] if step["id"] == "timers")


class TestUnits:
    def test_timers_run_daily_at_their_hour_with_jitter_and_catch_up(self):
        feeds, rematch = timers.JOBS
        text = timers.timer_unit(feeds, "daily")
        assert "OnCalendar=*-*-* 01:00:00" in text and "RandomizedDelaySec=1h" in text and "Persistent=true" in text
        assert "OnCalendar=Sun *-*-* 04:00:00" in timers.timer_unit(rematch, "weekly")
        assert "OnCalendar=Mon..Fri *-*-* 02:30:00" in timers.timer_unit(feeds, "Mon..Fri *-*-* 02:30:00")
        assert text.startswith(f"# {MANAGED_HEADER}")

    def test_system_jobs_run_as_the_account_through_the_jobs_entry_sandboxed(self):
        layout = SystemLayout()
        text = timers.system_service_unit(timers.JOBS[1], layout)
        assert f"User={layout.account}" in text and f"ExecStart={layout.jobs_entry} sbom rematch -o summary" in text
        assert (
            "NoNewPrivileges=yes" in text and "ProtectSystem=strict" in text and f"ReadWritePaths={layout.home}" in text
        )
        assert "Type=oneshot" in text

    def test_the_system_worker_keeps_the_full_sandbox(self):
        layout = SystemLayout()
        text = timers.system_service_unit(timers.WORKER, layout)
        assert f"ExecStart={layout.jobs_entry} jobs run-queue -o summary" in text
        assert "NoNewPrivileges=yes" in text and "ProtectSystem=strict" in text, "nothing relaxed on a guess"

    def test_user_jobs_run_the_posture_cli_against_the_home(self, tmp_path):
        text = timers.user_service_unit(timers.JOBS[0], tmp_path / "ph")
        assert "posture data refresh -o summary" in text and f"CROWDSENTINEL_POSTURE_HOME={tmp_path / 'ph'}" in text


class TestUserStep:
    def test_installs_enables_and_converges(self, make_ctx):
        make, user = make_ctx
        units = Units(user)
        report = run_setup(make(units), STEPS, only=_only("timers"))
        step = _timers_step(report)
        assert step["status"] == "changed" and report["exit_code"] == 0
        unit_dir = user / ".config" / "systemd" / "user"
        assert sorted(p.name for p in unit_dir.iterdir()) == [
            "crowdsentinel-posture-feeds.service",
            "crowdsentinel-posture-feeds.timer",
            "crowdsentinel-posture-rematch.service",
            "crowdsentinel-posture-rematch.timer",
        ]
        assert units.enabled == {"crowdsentinel-posture-feeds.timer", "crowdsentinel-posture-rematch.timer"}
        again = run_setup(make(units), STEPS, only=_only("timers"))
        assert _timers_step(again)["status"] == "ok" and again["changed"] == 0

    def test_a_job_switched_off_is_stopped_and_removed(self, make_ctx):
        make, user = make_ctx
        units = Units(user)
        run_setup(make(units), STEPS, only=_only("timers"))
        report = run_setup(make(units, sbom_rematch="off"), STEPS, only=_only("timers"))
        actions = [c["action"] for c in _timers_step(report)["changes"]]
        assert actions == ["remove_job"] and units.enabled == {"crowdsentinel-posture-feeds.timer"}
        assert not (user / ".config/systemd/user/crowdsentinel-posture-rematch.timer").exists()

    def test_a_changed_schedule_rewrites_and_restarts_the_timer(self, make_ctx):
        make, user = make_ctx
        units = Units(user)
        run_setup(make(units), STEPS, only=_only("timers"))
        report = run_setup(make(units, feeds="weekly"), STEPS, only=_only("timers"))
        changes = _timers_step(report)["changes"]
        assert ("restart_timer", "crowdsentinel-posture-feeds.timer") in [(c["action"], c["target"]) for c in changes]
        assert ["restart", "crowdsentinel-posture-feeds.timer"] in units.calls
        assert [c["target"].rsplit("/", 1)[-1] for c in changes if c["action"] == "write_unit"] == [
            "crowdsentinel-posture-feeds.timer"
        ]
        assert "Sun *-*-* 01:00:00" in (user / ".config/systemd/user/crowdsentinel-posture-feeds.timer").read_text()

    def test_a_manager_reading_another_home_is_left_alone(self, make_ctx, tmp_path):
        make, user = make_ctx
        units = Units(tmp_path / "someone-else")
        report = run_setup(make(units), STEPS, only=_only("timers"))
        step = _timers_step(report)
        assert step["status"] == "skipped" and "not touching it" in step["detail"] and "cron" in step["detail"]
        assert units.calls == [["show-environment"], ["show-environment"]] or all(
            c[0] == "show-environment" for c in units.calls
        )
        assert report["exit_code"] == 0

    def test_without_a_user_manager_the_step_says_what_to_cron(self, make_ctx):
        make, user = make_ctx
        report = run_setup(make(Units(user, reachable=False)), STEPS, only=_only("timers"))
        step = _timers_step(report)
        assert step["status"] == "skipped" and "crowdsentinel posture sbom rematch" in step["detail"]

    def test_an_invalid_calendar_fails_before_anything_is_written(self, make_ctx):
        make, user = make_ctx
        report = run_setup(make(Units(user), feeds="*-*-* 25:00:00"), STEPS, only=_only("timers"))
        step = _timers_step(report)
        assert step["status"] == "failed" and "not a valid OnCalendar" in step["detail"]
        assert not (user / ".config/systemd/user").exists()

    def test_a_unit_setup_did_not_create_is_left_alone(self, make_ctx):
        make, user = make_ctx
        unit_dir = user / ".config/systemd/user"
        unit_dir.mkdir(parents=True)
        (unit_dir / "crowdsentinel-posture-feeds.timer").write_text("[Timer]\nOnCalendar=hourly\n")
        report = run_setup(make(Units(user)), STEPS, only=_only("timers"))
        assert [c["action"] for c in _timers_step(report)["changes"]] == ["foreign_unit"]
        assert (unit_dir / "crowdsentinel-posture-feeds.timer").read_text() == "[Timer]\nOnCalendar=hourly\n"

    def test_uninstall_with_another_manager_deletes_files_but_never_stops_its_timers(self, make_ctx, tmp_path):
        make, user = make_ctx
        run_setup(make(Units(user)), STEPS, only=_only("timers"))
        foreign = Units(tmp_path / "the-real-session")
        foreign.enabled = {"crowdsentinel-posture-feeds.timer"}
        run_setup(make(foreign), UNINSTALL_STEPS, uninstall=True)
        assert not list((user / ".config/systemd/user").glob("crowdsentinel-posture-*"))
        assert foreign.enabled == {"crowdsentinel-posture-feeds.timer"}, "the session's own timer untouched"
        assert not [c for c in foreign.calls if c[0] in {"disable", "daemon-reload"}]

    def test_the_http_service_gets_the_scan_worker_and_stdio_does_not(self, make_ctx):
        make, user = make_ctx
        units = Units(user)
        unit_dir = user / ".config/systemd/user"
        run_setup(make(units, service={"transport": "streamable-http"}), STEPS, only=_only("timers"))
        assert (unit_dir / "crowdsentinel-posture-worker.path").is_file()
        path_unit = (unit_dir / "crowdsentinel-posture-worker.path").read_text()
        assert "DirectoryNotEmpty=" in path_unit and path_unit.rstrip().endswith("WantedBy=paths.target")
        assert "posture jobs run-queue" in (unit_dir / "crowdsentinel-posture-worker.service").read_text()
        assert "crowdsentinel-posture-worker.path" in units.enabled
        report = run_setup(make(units, service={"transport": "stdio"}), STEPS, only=_only("timers"))
        assert ("remove_job", "crowdsentinel-posture-worker.path") in [
            (c["action"], c["target"]) for c in _timers_step(report)["changes"]
        ]
        assert (
            not (unit_dir / "crowdsentinel-posture-worker.path").exists()
            and "crowdsentinel-posture-worker.path" not in units.enabled
        )

    def test_uninstall_removes_the_jobs(self, make_ctx):
        make, user = make_ctx
        units = Units(user)
        run_setup(make(units), STEPS, only=_only("timers"))
        report = run_setup(make(units), UNINSTALL_STEPS, uninstall=True)
        removed = next(s for s in report["steps"] if s["id"] == "remove_timers")
        assert removed["status"] == "changed" and len(removed["changes"]) == 4
        assert not list((user / ".config/systemd/user").glob("crowdsentinel-posture-*")) and units.enabled == set()


def test_the_jobs_entry_runs_only_the_scheduled_jobs_and_the_worker(tmp_path):
    from src.posture.setup.scripts import _job_allowlist

    script = tmp_path / "jobs.sh"
    script.write_text(_job_allowlist() + "echo ALLOWED\n")
    outcomes = {
        args: subprocess.run(["sh", str(script), *args.split()], capture_output=True, text=True).stdout.strip()
        for args in (
            "data refresh -o summary",
            "sbom rematch -o summary",
            "jobs run-queue -o summary",
            "data status",
            "scan all",
            "jobs cancel x",
            "token create x",
        )
    }
    assert outcomes == {
        "data refresh -o summary": "ALLOWED",
        "sbom rematch -o summary": "ALLOWED",
        "jobs run-queue -o summary": "ALLOWED",
        "data status": "",
        "jobs cancel x": "",
        "scan all": "",
        "token create x": "",
    }


@pytest.mark.parametrize("value", ["daily; rm -rf /", "$(id)", "%h", "x" * 70])
def test_unsafe_schedules_are_refused(value):
    from src.posture.config.models import ScheduleConfig

    with pytest.raises(ValueError):
        ScheduleConfig(feeds=value)


def test_schedule_keywords_are_case_insensitive():
    from src.posture.config.models import ScheduleConfig

    assert ScheduleConfig(feeds="Daily", sbom_rematch="OFF") == ScheduleConfig(feeds="daily", sbom_rematch="off")


def test_a_broken_service_home_config_stops_system_timers(tmp_path, monkeypatch):
    from src.posture.errors import ConfigError
    from src.posture.setup.engine import StepError
    from src.posture.setup.steps import system_service

    def broken(home):
        raise ConfigError("posture.yaml: schedule.feeds: bad")

    monkeypatch.setattr(system_service, "load_posture_config", broken)
    ctx = type("Ctx", (), {"settings": type("S", (), {"layout": SystemLayout(), "config_overrides": ()})()})()
    with pytest.raises(StepError, match="posture.yaml"):
        system_service.system_schedule(ctx)


def test_an_unreadable_inventory_store_is_a_problem_not_nothing(tmp_path):
    import os

    from src.posture import sboms
    from src.posture.home import PostureHome

    home = PostureHome(tmp_path)
    root = home.state_dir / "sboms"
    root.mkdir(parents=True)
    root.chmod(0)
    try:
        if os.access(root, os.R_OK):
            pytest.skip("running as root: permissions do not apply")
        records, problems = sboms.all_records(home)
    finally:
        root.chmod(0o700)
    assert records == [] and "not readable" in problems[0]
