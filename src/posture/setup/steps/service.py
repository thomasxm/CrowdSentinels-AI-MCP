"""Step 16: the HTTP service, only when posture.yaml says streamable-http.

- Token signing key (local issuer only): an RS256 key pair in `<home>/secrets`, generated once,
  never overwritten; the public half is re-derived if missing. `posture token create` signs with
  it; the server checks tokens against the public half.
- User mode: `~/.config/systemd/user/crowdsentinel-posture.service`, enabled and started with
  `systemctl --user`; restarted when the unit changes. Without a reachable user manager the
  step reports the command to run instead. Without lingering the service stops at logout,
  which is reported as a manual action (enabling it needs root).
- System mode: root installs `/etc/systemd/system/crowdsentinel-posture.service`, run as the
  service account under its systemd sandbox (SystemServiceStep). The service account's
  own run only makes the signing key.

stdio needs no unit: MCP clients start the server themselves.
"""

from __future__ import annotations

import getpass
import hashlib
import json
import os
import re
from pathlib import Path

from src.posture.auth import (
    generate_signing_pair,
    public_from_private,
    revocation_path,
    signing_key_path,
    signing_public_path,
)
from src.posture.config.models import ServiceConfig
from src.posture.generations import pins_honoured
from src.posture.home import ENV_HOME
from src.posture.setup.engine import Change, SetupContext, Step, StepError
from src.posture.setup.files import atomic_write, read_regular
from src.posture.setup.layout import MANAGED_HEADER, SystemLayout
from src.posture.setup.steps.clients import server_command
from src.posture.setup.steps.config import planned_config
from src.version import __version__

UNIT = "crowdsentinel-posture.service"  # the default home's; a tenant's carries its name (unit_name)


def unit_name(home: object) -> str:
    return getattr(home, "named", lambda base: base)("crowdsentinel-posture") + ".service"


_UNIT_SAFE = re.compile(r"[A-Za-z0-9/._+-]+")  # paths written into unit files: no spaces, %, quotes
# NoNewPrivileges stays on: the HTTP server never runs playbooks. Spike S16 (2026-11-14, Ubuntu
# 22.04, podman 3.4): a cold rootless podman start needs the setuid newuidmap, which
# NoNewPrivileges=yes blocks ("cannot setup namespace using newuidmap"); a unit that runs
# execution-environment playbooks itself must set NoNewPrivileges=no and keep the rest.
SANDBOX = (
    "UMask=0077",
    "NoNewPrivileges=yes",
    "ProtectSystem=strict",
    "ProtectHome=yes",
    "PrivateTmp=yes",
    "PrivateDevices=yes",
    "ProtectKernelTunables=yes",
    "ProtectKernelModules=yes",
    "ProtectControlGroups=yes",
    "RestrictSUIDSGID=yes",
    "RestrictRealtime=yes",
    "LockPersonality=yes",
    "SystemCallArchitectures=native",
    "SystemCallFilter=@system-service",
    "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
    "CapabilityBoundingSet=",
)


def unit_path(value: Path | str) -> str:
    text = str(value)
    if not _UNIT_SAFE.fullmatch(text):
        raise StepError(f"{text}: unit files need paths of letters, digits and /._+- only")
    return text


def stamp(service: ServiceConfig, package: str) -> str:
    """A comment line that changes whenever the running server must be restarted: its settings
    (bind, TLS, auth) or the installed package. A changed unit is reloaded and restarted."""
    digest = hashlib.sha256(json.dumps(service.model_dump(mode="json"), sort_keys=True).encode()).hexdigest()
    return f"# settings {digest[:16]}, package {package}"


def user_unit(ctx: SetupContext) -> str:
    return "\n".join(
        [
            f"# {MANAGED_HEADER}.",
            stamp(planned_config(ctx).service, __version__),
            "[Unit]",
            "Description=CrowdSentinel posture MCP server (streamable-http, token auth)",
            "After=network-online.target",
            "",
            "[Service]",
            f"ExecStart={unit_path(server_command())} --transport streamable-http",
            f"Environment={ENV_HOME}={unit_path(ctx.home.root)}",
            "UMask=0077",
            "NoNewPrivileges=yes",
            "Restart=on-failure",
            "RestartSec=5",
            "",
            "[Install]",
            "WantedBy=default.target",
            "",
        ]
    )


def system_unit(layout: SystemLayout, revision: str) -> str:
    return "\n".join(
        [
            f"# {MANAGED_HEADER}.",
            revision,
            "[Unit]",
            "Description=CrowdSentinel posture MCP server (streamable-http, token auth)",
            "After=network-online.target",
            "Wants=network-online.target",
            "",
            "[Service]",
            f"User={layout.account}",
            f"Group={layout.account}",
            f"ExecStart={unit_path(layout.http_entry)}",
            f"ReadWritePaths={unit_path(layout.home)}",
            *SANDBOX,
            "Restart=on-failure",
            "RestartSec=5",
            "",
            "[Install]",
            "WantedBy=multi-user.target",
            "",
        ]
    )


def _key_changes(ctx: SetupContext, service: ServiceConfig) -> list[Change]:
    if not service.auth.local_issuer:
        return []
    private, public = read_regular(signing_key_path(ctx.home)), read_regular(signing_public_path(ctx.home))
    if private is None:
        if public is not None:
            raise StepError(f"{signing_public_path(ctx.home)} exists without its private key: move it away")
        return [Change("generate_signing_key", str(signing_key_path(ctx.home)), "RS256 token signing key (3072-bit)")]
    if public != public_from_private(private):
        return [Change("write_public_key", str(signing_public_path(ctx.home)), "derived from the signing key")]
    return []


def _revocation_changes(ctx: SetupContext) -> list[Change]:
    """An empty revocation list from the start: the server then treats its disappearance as an
    error (every token refused), never as "nothing revoked"."""
    if revocation_path(ctx.home).exists():
        return []
    return [Change("create_revocation_list", str(revocation_path(ctx.home)), "empty")]


def apply_keys(ctx: SetupContext, changes: tuple[Change, ...]) -> None:
    actions = {change.action for change in changes}
    if "create_revocation_list" in actions:
        path = revocation_path(ctx.home)
        try:  # O_EXCL: never clobbers a list `token revoke` wrote in the meantime
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            pass
        else:
            with os.fdopen(fd, "w") as handle:
                handle.write("{}\n")
    if "generate_signing_key" in actions:
        private, public = generate_signing_pair()
        atomic_write(signing_key_path(ctx.home), private)
        atomic_write(signing_public_path(ctx.home), public)
    elif "write_public_key" in actions:
        private = read_regular(signing_key_path(ctx.home)) or b""
        atomic_write(signing_public_path(ctx.home), public_from_private(private))


class Systemd:
    """systemctl for one scope (`--user` or the system manager) through the context's runner."""

    def __init__(self, ctx: SetupContext, *, user: bool) -> None:
        self.ctx, self.scope = ctx, ["--user"] if user else []
        self.binary = ctx.which("systemctl")

    def run(self, *args: str):
        return self.ctx.run([self.binary or "systemctl", *self.scope, *args])

    def reachable(self) -> bool:
        return self.binary is not None and self.run("show-environment").returncode == 0

    def state(self) -> tuple[bool, bool]:
        """(enabled, active)."""
        unit = unit_name(self.ctx.home)
        return self.run("is-enabled", unit).returncode == 0, self.run("is-active", unit).returncode == 0

    def unit_dir(self) -> Path | None:
        """Where this user manager reads user units (from its own environment), or None."""
        result = self.run("show-environment")
        if result.returncode != 0:
            return None
        env = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
        xdg = env.get("XDG_CONFIG_HOME", "")
        config = (
            xdg if xdg.startswith("/") else (f"{env['HOME']}/.config" if env.get("HOME", "").startswith("/") else None)
        )
        return Path(config) / "systemd" / "user" if config else None  # systemd ignores relative values

    def must(self, *args: str) -> None:
        result = self.run(*args)
        if result.returncode != 0:
            raise StepError(
                f"systemctl {' '.join([*self.scope, *args])}: {(result.stderr or result.stdout).strip()[:200]}"
            )


def unit_changes(systemd: Systemd, path: Path, content: str, owner: int | None = None) -> list[Change]:
    current = read_regular(path, owner=owner)
    changes = []
    if current != content.encode():
        changes.append(Change("write_unit", str(path), "created" if current is None else "updated"))
    enabled, active = systemd.state()
    if not (enabled and active) or changes:
        changes.append(Change("enable_now", unit_name(systemd.ctx.home), f"enabled: {enabled}, active: {active}"))
    return changes


def apply_unit(systemd: Systemd, changes: tuple[Change, ...], write) -> None:  # noqa: ANN001 - writer callable
    actions = {change.action for change in changes}
    if "write_unit" in actions:
        write()
        systemd.must("daemon-reload")
    if "enable_now" in actions:
        unit = unit_name(systemd.ctx.home)
        systemd.must("enable", unit)
        systemd.must("restart" if "write_unit" in actions else "start", unit)


def user_manager_problem(ctx: SetupContext, systemd: Systemd, directory: Path) -> str | None:
    """Why user units written to `directory` would not be seen by this user manager (setup run
    with another HOME than the user's session, as tests do), or None."""
    reads = systemd.unit_dir()
    if reads is None or reads.resolve() != directory.resolve():
        return f"the systemd user manager reads {reads}, not {directory}: not touching it"
    return None


def user_unit_file(ctx: SetupContext) -> Path:
    return ctx.settings.user_home / ".config" / "systemd" / "user" / unit_name(ctx.home)


class ServiceStep(Step):
    id = "service"
    requires = ("dirs", "config")

    def _service(self, ctx: SetupContext) -> ServiceConfig:
        return planned_config(ctx).service

    def skip_reason(self, ctx: SetupContext) -> str | None:
        if self._service(ctx).transport == "stdio":
            return "stdio: MCP clients start the server (no listener, no unit)"
        return None

    def _linger(self, ctx: SetupContext) -> list[Change]:
        user = getpass.getuser()
        loginctl = ctx.which("loginctl")
        result = ctx.run([loginctl, "show-user", user, "--property=Linger", "--value"]) if loginctl else None
        if result is not None and result.returncode == 0 and result.stdout.strip() == "yes":
            return []
        detail = f"sudo loginctl enable-linger {user}  (otherwise the service stops when {user} logs out)"
        return [Change("enable_linger", user, detail, manual=True)]

    def plan(self, ctx: SetupContext) -> tuple[Change, ...]:
        changes = _key_changes(ctx, self._service(ctx)) + _revocation_changes(ctx)
        if not pins_honoured():  # a system-mode home: root installs the system unit
            return tuple(changes)
        systemd = Systemd(ctx, user=True)
        problem = None if not systemd.reachable() else user_manager_problem(ctx, systemd, user_unit_file(ctx).parent)
        if not systemd.reachable() or problem:
            command = f"{ENV_HOME}={ctx.home.root} {server_command()} --transport streamable-http"
            reason = problem or "no systemd user manager"
            return (*changes, Change("start_by_hand", unit_name(ctx.home), f"{reason}: run {command}", manual=True))
        content = user_unit(ctx)
        return (*changes, *unit_changes(systemd, user_unit_file(ctx), content), *self._linger(ctx))

    def apply(self, ctx: SetupContext, changes: tuple[Change, ...]) -> None:
        apply_keys(ctx, changes)
        if pins_honoured():
            systemd = Systemd(ctx, user=True)
            apply_unit(systemd, changes, lambda: atomic_write(user_unit_file(ctx), user_unit(ctx).encode(), 0o644))

    def describe(self, ctx: SetupContext) -> str:
        service = self._service(ctx)
        scheme = "https" if service.tls else "http"
        issuer = "local signing key" if service.auth.local_issuer else "identity provider"
        return f"{scheme}://{service.host}:{service.port}{service.path} with RS256 tokens ({issuer})"


class RemoveUserUnitStep(Step):
    id = "remove_service"

    def plan(self, ctx: SetupContext) -> tuple[Change, ...]:
        path = user_unit_file(ctx)
        if not path.exists():
            return ()
        current = read_regular(path) or b""
        if MANAGED_HEADER.encode() not in current:
            return (Change("remove", str(path), "not created by setup: left in place", manual=True),)
        return (Change("remove_unit", str(path), "stop, disable and delete"),)

    def apply(self, ctx: SetupContext, changes: tuple[Change, ...]) -> None:
        systemd = Systemd(ctx, user=True)
        path = user_unit_file(ctx)
        reachable = systemd.reachable() and user_manager_problem(ctx, systemd, path.parent) is None
        if reachable:  # only the manager that reads this unit: never the session's own one
            systemd.run("disable", "--now", unit_name(ctx.home))  # absent or stopped already: nothing to undo
        for change in changes:
            Path(change.target).unlink(missing_ok=True)
        if reachable:
            systemd.must("daemon-reload")
