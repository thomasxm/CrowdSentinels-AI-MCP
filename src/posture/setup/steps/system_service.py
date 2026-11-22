"""System mode, step 16: root installs and runs the HTTP service unit.

The unit runs `<libexec>/posture-http` as the service account under its systemd sandbox.
The transport comes from the answers, else from the service home's posture.yaml. Switching back
to stdio stops and removes the unit. The signing key was made by the service account's own run
(service_home), so root never handles it.
"""

from __future__ import annotations

import hashlib
from functools import reduce
from pathlib import Path

from src.posture.config.loader import load_posture_config
from src.posture.config.models import ScheduleConfig, ServiceConfig
from src.posture.errors import ConfigError
from src.posture.home import PostureHome
from src.posture.setup.engine import Change, SetupContext, Step, StepError
from src.posture.setup.files import atomic_write, read_regular
from src.posture.setup.layout import MANAGED_HEADER
from src.posture.setup.steps.config import _set
from src.posture.setup.steps.service import Systemd, apply_unit, stamp, system_unit, unit_changes, unit_name


def system_service(ctx: SetupContext) -> ServiceConfig:
    """The service settings the unit will run with: the home's posture.yaml with the answers'
    `service` values applied (as the service account's run writes them)."""
    try:
        installed = load_posture_config(PostureHome(ctx.settings.layout.home)).config.service.model_dump()
    except ConfigError as exc:  # never fall back to the defaults: that would stop a running HTTP service
        raise StepError(f"the service home's posture.yaml: {exc}") from exc
    except OSError:
        installed = ServiceConfig().model_dump()  # no home yet (first install)
    wanted = [(key[1:], value) for key, value in ctx.settings.config_overrides if key[0] == "service"]
    try:
        return ServiceConfig.model_validate(reduce(_set, wanted, installed))
    except ValueError as exc:
        raise StepError(f"service settings: {exc}") from exc


def system_schedule(ctx: SetupContext) -> ScheduleConfig:
    """The schedule the system timers follow: the home's posture.yaml with the answers' values."""
    try:
        installed = load_posture_config(PostureHome(ctx.settings.layout.home)).config.schedule.model_dump()
    except ConfigError as exc:  # never fall back to the defaults: that would re-enable jobs set to off
        raise StepError(f"the service home's posture.yaml: {exc}") from exc
    except OSError:
        installed = ScheduleConfig().model_dump()  # no home yet (first install)
    wanted = [(key[1:], value) for key, value in ctx.settings.config_overrides if key[0] == "schedule"]
    try:
        return ScheduleConfig.model_validate(reduce(_set, wanted, installed))
    except ValueError as exc:
        raise StepError(f"schedule: {exc}") from exc


def system_transport(ctx: SetupContext) -> str:
    return system_service(ctx).transport


def installed_package(ctx: SetupContext) -> str:
    """Digest of the system venv's posture distribution RECORD: changes with every reinstall."""
    site = ctx.settings.layout.venv / "lib"
    records = sorted(site.glob("python3*/site-packages/crowdsentinel_mcp_server-*.dist-info/RECORD"))
    if not records:
        return "none"
    return hashlib.sha256(b"".join(path.read_bytes() for path in records)).hexdigest()[:16]


def rendered_unit(ctx: SetupContext) -> str:
    return system_unit(ctx.settings.layout, stamp(system_service(ctx), installed_package(ctx)))


def _ours(path: Path, owner: int) -> bool:
    try:
        return MANAGED_HEADER.encode() in (read_regular(path, owner=owner) or b"")
    except (OSError, ValueError):
        return False


class SystemServiceStep(Step):
    id = "service"
    requires = ("access", "service_home")
    privilege = "root"

    def plan(self, ctx: SetupContext) -> tuple[Change, ...]:
        layout = ctx.settings.layout
        systemd = Systemd(ctx, user=False)
        if system_transport(ctx) != "streamable-http":
            if layout.system_unit.exists() and _ours(layout.system_unit, layout.root_uid):
                return (Change("remove_unit", str(layout.system_unit), "transport is stdio: stop, disable and delete"),)
            return ()
        hidden = system_service(ctx).hidden_from_system_sandbox()
        if hidden:
            raise StepError(
                f"the service's sandbox (ProtectHome) cannot read {', '.join(hidden)}: "
                "keep TLS and issuer keys under /etc/crowdsentinel, readable by the service account"
            )
        if not systemd.reachable():
            raise StepError("systemd is not running here: the HTTP service needs it (or use stdio)")
        return tuple(unit_changes(systemd, layout.system_unit, rendered_unit(ctx), owner=layout.root_uid))

    def apply(self, ctx: SetupContext, changes: tuple[Change, ...]) -> None:
        layout = ctx.settings.layout
        systemd = Systemd(ctx, user=False)
        if any(change.action == "remove_unit" for change in changes):
            remove_system_unit(systemd, layout.system_unit)
            return
        apply_unit(systemd, changes, lambda: atomic_write(layout.system_unit, rendered_unit(ctx).encode(), 0o644))

    def describe(self, ctx: SetupContext) -> str:
        if system_transport(ctx) != "streamable-http":
            return "stdio: no unit (operators start the server through the MCP wrapper)"
        return f"{unit_name(ctx.home)} enabled and running as {ctx.settings.layout.account} (sandboxed)"


def remove_system_unit(systemd: Systemd, path: Path) -> None:
    if systemd.reachable():
        systemd.run("disable", "--now", unit_name(systemd.ctx.home))
    path.unlink(missing_ok=True)
    if systemd.reachable():
        systemd.must("daemon-reload")


class RemoveSystemUnitStep(Step):
    id = "remove_service"
    privilege = "root"

    def plan(self, ctx: SetupContext) -> tuple[Change, ...]:
        layout = ctx.settings.layout
        if not layout.system_unit.exists():
            return ()
        if not _ours(layout.system_unit, layout.root_uid):
            return (Change("remove", str(layout.system_unit), "not created by setup: left in place", manual=True),)
        return (Change("remove_unit", str(layout.system_unit), "stop, disable and delete"),)

    def apply(self, ctx: SetupContext, _changes: tuple[Change, ...]) -> None:
        remove_system_unit(Systemd(ctx, user=False), ctx.settings.layout.system_unit)
