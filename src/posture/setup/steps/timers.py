"""Scheduled jobs: refresh the vulnerability data, then re-match stored inventories.

Two systemd timers, each with a oneshot service:
- `crowdsentinel-posture-feeds`: `posture data refresh` (scanner databases and the KEV, EPSS and
  Vulnrichment feeds), by default daily at 01:00.
- `crowdsentinel-posture-rematch`: `posture sbom rematch`, by default daily at 04:00, after the
  data is fresh (a re-match refuses stale data rather than using it).
Both: `RandomizedDelaySec=1h` (controllers do not all hit the feeds at once), `Persistent=true`
(a missed run happens at the next boot). `schedule.<job>: off` removes the job.

User mode installs user units (they run while the user is logged in, or always with linger, as
for the HTTP service); without a systemd user manager the step is skipped and says what to put in
cron. System mode installs system units that run as the service account, under the HTTP
service's sandbox, through `<libexec>/posture-jobs`, which runs exactly these two commands.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path

from src.posture.generations import pins_honoured
from src.posture.home import ENV_HOME
from src.posture.setup.engine import Change, SetupContext, Step, StepError
from src.posture.setup.files import atomic_write, read_regular
from src.posture.setup.layout import MANAGED_HEADER, SystemLayout
from src.posture.setup.steps.config import planned_config
from src.posture.setup.steps.service import SANDBOX, Systemd, unit_path, user_manager_problem
from src.posture.tooling import bin_dir


@dataclass(frozen=True)
class Job:
    key: str  # schedule.<key>
    name: str  # unit base name
    command: tuple[str, ...]
    hour: int  # for daily / weekly
    description: str
    trigger: str = "timer"  # timer | path (the worker: started when a scan is queued)


JOBS = (
    Job("feeds", "crowdsentinel-posture-feeds", ("data", "refresh"), 1, "refresh vulnerability data and feeds"),
    Job("sbom_rematch", "crowdsentinel-posture-rematch", ("sbom", "rematch"), 4, "re-match stored inventories"),
)
# The scan worker: with the HTTP service, scans queued over MCP run here, not in the
# server's sandbox. A path unit starts it whenever the queue directory has an entry.
WORKER = Job("worker", "crowdsentinel-posture-worker", ("jobs", "run-queue"), 0, "run queued scans", "path")
JOB_COMMANDS = (*(" ".join(job.command) for job in JOBS), " ".join(WORKER.command))  # what posture-jobs may run


def named_jobs(home: object) -> tuple[tuple[Job, ...], Job]:
    """JOBS and WORKER as this home names them: a tenant's units carry its name (home.named)."""
    rename = getattr(home, "named", lambda base: base)
    return tuple(replace(job, name=rename(job.name)) for job in JOBS), replace(WORKER, name=rename(WORKER.name))


def path_unit(queue: Path, wanted_by: str = "paths.target", worker: str = WORKER.name) -> str:
    return "\n".join(
        [
            f"# {MANAGED_HEADER}.",
            "[Unit]",
            "Description=CrowdSentinel posture: start the worker when a scan is queued",
            "",
            "[Path]",
            f"DirectoryNotEmpty={unit_path(queue)}",
            f"Unit={worker}.service",
            "",
            "[Install]",
            f"WantedBy={wanted_by}",
            "",
        ]
    )


def on_calendar(value: str, hour: int) -> str:
    return {"daily": f"*-*-* {hour:02d}:00:00", "weekly": f"Sun *-*-* {hour:02d}:00:00"}.get(value, value)


def timer_unit(job: Job, schedule: str, wanted_by: str = "timers.target") -> str:
    return "\n".join(
        [
            f"# {MANAGED_HEADER}.",
            "[Unit]",
            f"Description=CrowdSentinel posture: {job.description} ({schedule})",
            "",
            "[Timer]",
            f"OnCalendar={on_calendar(schedule, job.hour)}",
            "RandomizedDelaySec=1h",
            "Persistent=true",
            f"Unit={job.name}.service",
            "",
            "[Install]",
            f"WantedBy={wanted_by}",
            "",
        ]
    )


def user_service_unit(job: Job, home: Path) -> str:
    cli = unit_path(bin_dir() / "crowdsentinel")
    return "\n".join(
        [
            f"# {MANAGED_HEADER}.",
            "[Unit]",
            f"Description=CrowdSentinel posture: {job.description}",
            "After=network-online.target",
            "",
            "[Service]",
            "Type=oneshot",
            f"ExecStart={cli} posture {' '.join(job.command)} -o summary",
            f"Environment={ENV_HOME}={unit_path(home)}",
            "UMask=0077",
            "NoNewPrivileges=yes",
            "Nice=10",
            "IOSchedulingClass=idle",
            "",
        ]
    )


# The worker keeps the full sandbox. Execution-environment playbooks under it (rootless podman needs
# the setuid newuidmap, which NoNewPrivileges and an empty capability set both stop) are
# not yet verified, so nothing is relaxed on a guess; with the HTTP service, set ee.mode off until
# that check.
WORKER_SANDBOX = SANDBOX


def system_service_unit(job: Job, layout: SystemLayout) -> str:
    return "\n".join(
        [
            f"# {MANAGED_HEADER}.",
            "[Unit]",
            f"Description=CrowdSentinel posture: {job.description}",
            "After=network-online.target",
            "Wants=network-online.target",
            "",
            "[Service]",
            "Type=oneshot",
            f"User={layout.account}",
            f"Group={layout.account}",
            f"ExecStart={unit_path(layout.jobs_entry)} {' '.join(job.command)} -o summary",
            f"ReadWritePaths={unit_path(layout.home)}",
            *(WORKER_SANDBOX if job.key == WORKER.key else SANDBOX),
            "Nice=10",
            "IOSchedulingClass=idle",
            "",
        ]
    )


Files = dict[Path, str]


def _wanted(
    schedule: object, directory: Path, render: Callable[[Job], str], queue: Path | None = None, home: object = None
) -> tuple[Files, list[Job], list[Job]]:
    """(unit files to have, enabled jobs, disabled jobs). `queue`: the worker is wanted (HTTP
    service) and watches this directory. Unit names are `home`'s (a tenant's carry its name)."""
    files: Files = {}
    enabled, disabled = [], []
    jobs, worker = named_jobs(home)
    if queue is not None:
        enabled.append(worker)
        files[directory / f"{worker.name}.service"] = render(worker)
        files[directory / f"{worker.name}.path"] = path_unit(queue, worker=worker.name)
    else:
        disabled.append(worker)
    for job in jobs:
        value = getattr(schedule, job.key)
        if value == "off":
            disabled.append(job)
            continue
        enabled.append(job)
        files[directory / f"{job.name}.service"] = render(job)
        files[directory / f"{job.name}.timer"] = timer_unit(job, value)
    return files, enabled, disabled


def _ours(path: Path, owner: int | None) -> bool:
    try:
        return MANAGED_HEADER.encode() in (read_regular(path, owner=owner) or b"")
    except (OSError, ValueError):
        return False


def check_calendars(ctx: SetupContext, schedule: object) -> None:
    """Refuse an OnCalendar expression systemd would not accept, before any file is written."""
    analyze = ctx.which("systemd-analyze")
    for job in JOBS:
        value = getattr(schedule, job.key)
        if value in {"off", "daily", "weekly"} or analyze is None:
            continue
        result = ctx.run([analyze, "calendar", value])
        if result.returncode != 0:
            raise StepError(
                f"schedule.{job.key} {value!r} is not a valid OnCalendar expression (systemd-analyze calendar)"
            )


def _plan(
    systemd: Systemd, files: Files, enabled: list[Job], disabled: list[Job], owner: int | None, directory: Path
) -> list[Change]:
    changes = []
    for path, content in files.items():
        current = read_regular(path, owner=owner)
        if current is not None and MANAGED_HEADER.encode() not in current:
            detail = "a unit of that name not created by setup: left in place (move it away to let setup manage it)"
            return [Change("foreign_unit", str(path), detail, manual=True)]
        if current != content.encode():
            changes.append(Change("write_unit", str(path), "created" if current is None else "updated"))
    rewritten = {Path(c.target).name for c in changes}
    for job in enabled:
        timer = f"{job.name}.{job.trigger}"
        on = systemd.run("is-enabled", timer).returncode == 0 and systemd.run("is-active", timer).returncode == 0
        if timer in rewritten and on:
            changes.append(Change("restart_timer", timer, "schedule changed: restart it"))
        elif not on or changes:
            changes.append(Change("enable_timer", timer, "enable and start"))
    for job in disabled:
        stale = [directory / f"{job.name}.{kind}" for kind in ("service", job.trigger)]
        if any(path.exists() and _ours(path, owner) for path in stale):
            reason = "schedule is off" if job.key != WORKER.key else "not the HTTP service"
            changes.append(Change("remove_job", f"{job.name}.{job.trigger}", f"{reason}: stop, disable and delete"))
    return changes


def _apply(systemd: Systemd, changes: tuple[Change, ...], files: Files, directory: Path, mode: int = 0o644) -> None:
    for change in changes:
        if change.action == "remove_job":
            systemd.run("disable", "--now", change.target)
            base = change.target.rsplit(".", 1)[0]
            for kind in ("service", change.target.rsplit(".", 1)[1]):
                (directory / f"{base}.{kind}").unlink(missing_ok=True)
    for change in changes:
        if change.action == "write_unit":
            atomic_write(Path(change.target), files[Path(change.target)].encode(), mode)
    if any(c.action in {"write_unit", "remove_job"} for c in changes):
        systemd.must("daemon-reload")
    for change in changes:
        if change.action == "enable_timer":
            systemd.must("enable", "--now", change.target)
        elif change.action == "restart_timer":
            systemd.must("restart", change.target)  # an active timer keeps its old next run until restarted


def _remove_all(systemd: Systemd, directory: Path, owner: int | None, home: object = None) -> list[Change]:
    jobs, worker = named_jobs(home)
    found = [directory / f"{job.name}.{kind}" for job in (*jobs, worker) for kind in ("service", job.trigger)]
    return [
        Change("remove_unit", str(path), "stop, disable and delete")
        for path in found
        if path.exists() and _ours(path, owner)
    ]


def _apply_removal(systemd: Systemd, changes: tuple[Change, ...], manager_owns: bool = True) -> None:
    """Delete our units; stop them through the manager only if it is the one that reads them."""
    reachable = manager_owns and systemd.reachable()
    for change in changes:
        if reachable and change.target.endswith((".timer", ".path")):
            systemd.run("disable", "--now", Path(change.target).name)
        Path(change.target).unlink(missing_ok=True)
    if reachable and changes:
        systemd.must("daemon-reload")


def user_unit_dir(ctx: SetupContext) -> Path:
    return ctx.settings.user_home / ".config" / "systemd" / "user"


class TimersStep(Step):
    id = "timers"
    requires = ("dirs", "config")

    def skip_reason(self, ctx: SetupContext) -> str | None:
        if not pins_honoured():
            return "a system-mode home: root installs the system timers"
        systemd = Systemd(ctx, user=True)
        problem = (
            user_manager_problem(ctx, systemd, user_unit_dir(ctx)) if systemd.reachable() else "no systemd user manager"
        )
        if problem:
            jobs = "; ".join(f"crowdsentinel posture {' '.join(job.command)}" for job in JOBS)
            return f"{problem}; run these daily from cron instead ({ENV_HOME}={ctx.home.root}): {jobs}"
        return None

    def _wanted(self, ctx: SetupContext) -> tuple[Files, list[Job], list[Job]]:
        config = planned_config(ctx)
        queue = ctx.home.state_dir / "jobs" / "queued" if config.service.transport == "streamable-http" else None
        return _wanted(config.schedule, user_unit_dir(ctx), lambda job: user_service_unit(job, ctx.home.root), queue,
                       ctx.home)  # fmt: skip

    def plan(self, ctx: SetupContext) -> tuple[Change, ...]:
        check_calendars(ctx, planned_config(ctx).schedule)
        files, enabled, disabled = self._wanted(ctx)
        return tuple(_plan(Systemd(ctx, user=True), files, enabled, disabled, None, user_unit_dir(ctx)))

    def apply(self, ctx: SetupContext, changes: tuple[Change, ...]) -> None:
        _apply(Systemd(ctx, user=True), changes, self._wanted(ctx)[0], user_unit_dir(ctx))

    def describe(self, ctx: SetupContext) -> str:
        schedule = planned_config(ctx).schedule
        return "scheduled: " + ", ".join(f"{job.key} {getattr(schedule, job.key)}" for job in JOBS)


class RemoveTimersStep(Step):
    id = "remove_timers"

    def plan(self, ctx: SetupContext) -> tuple[Change, ...]:
        return tuple(_remove_all(Systemd(ctx, user=True), user_unit_dir(ctx), None, ctx.home))

    def apply(self, ctx: SetupContext, changes: tuple[Change, ...]) -> None:
        systemd = Systemd(ctx, user=True)
        owns = systemd.reachable() and user_manager_problem(ctx, systemd, user_unit_dir(ctx)) is None
        _apply_removal(systemd, changes, manager_owns=owns)  # never stop the session's own timers


class SystemTimersStep(Step):
    id = "timers"
    requires = ("access", "service_home")
    privilege = "root"

    def _wanted(self, ctx: SetupContext) -> tuple[Files, list[Job], list[Job]]:
        from src.posture.setup.steps.system_service import system_schedule, system_transport

        layout = ctx.settings.layout
        queue = layout.home / "state" / "jobs" / "queued" if system_transport(ctx) == "streamable-http" else None
        render = lambda job: system_service_unit(job, layout)  # noqa: E731
        return _wanted(system_schedule(ctx), layout.systemd_dir, render, queue, ctx.home)

    def skip_reason(self, ctx: SetupContext) -> str | None:
        return None if Systemd(ctx, user=False).reachable() else "systemd is not running here: no timers"

    def plan(self, ctx: SetupContext) -> tuple[Change, ...]:
        from src.posture.setup.steps.system_service import system_schedule

        check_calendars(ctx, system_schedule(ctx))
        layout = ctx.settings.layout
        files, enabled, disabled = self._wanted(ctx)
        return tuple(_plan(Systemd(ctx, user=False), files, enabled, disabled, layout.root_uid, layout.systemd_dir))

    def apply(self, ctx: SetupContext, changes: tuple[Change, ...]) -> None:
        _apply(Systemd(ctx, user=False), changes, self._wanted(ctx)[0], ctx.settings.layout.systemd_dir)

    def describe(self, ctx: SetupContext) -> str:
        from src.posture.setup.steps.system_service import system_schedule

        schedule = system_schedule(ctx)
        account = ctx.settings.layout.account
        return f"scheduled as {account}: " + ", ".join(f"{job.key} {getattr(schedule, job.key)}" for job in JOBS)


class RemoveSystemTimersStep(Step):
    id = "remove_timers"
    privilege = "root"

    def plan(self, ctx: SetupContext) -> tuple[Change, ...]:
        layout = ctx.settings.layout
        return tuple(_remove_all(Systemd(ctx, user=False), layout.systemd_dir, layout.root_uid, ctx.home))

    def apply(self, ctx: SetupContext, changes: tuple[Change, ...]) -> None:
        _apply_removal(Systemd(ctx, user=False), changes)
