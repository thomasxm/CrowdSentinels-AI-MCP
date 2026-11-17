"""Steps 17 and 18: MCP client registration, then doctor.

Only the `crowdsentinel-posture` entry is ever added or replaced. The IR server's entry and every
other entry are left exactly as they are.
"""

from __future__ import annotations

import json
import platform
import shlex
import stat
from pathlib import Path
from typing import Any

from src.posture.home import ENV_HOME
from src.posture.setup.engine import Change, SetupContext, Step, StepError
from src.posture.setup.files import atomic_write, read_regular
from src.posture.setup.steps._common import backup_dir
from src.posture.tooling import bin_dir

SERVER_NAME = "crowdsentinel-posture"  # the default home's entry; a tenant's carries its name


def server_name(home: object) -> str:
    return getattr(home, "named", lambda base: base)(SERVER_NAME)


ENTRY_POINT = "crowdsentinel-posture-mcp-server"
MAX_CLIENT_CONFIG_BYTES = 256 * 1024 * 1024  # ~/.claude.json carries history and grows large; only read
OPERATOR_CHECKS = frozenset({"scope", "elasticsearch"})  # doctor failures only an operator can clear
LATER_STEP_CHECKS = frozenset({"generation"})  # converged after doctor, by the generation step


def server_command() -> str:
    path = bin_dir() / ENTRY_POINT
    if not path.is_file():
        raise StepError(f"{path} not found: install the package with the posture extra")
    return str(path)


def _entry(ctx: SetupContext) -> dict[str, Any]:
    return {"command": server_command(), "args": [], "env": {ENV_HOME: str(ctx.home.root)}}


def _normalised(entry: Any) -> dict[str, Any] | None:
    if not isinstance(entry, dict) or entry.get("type", "stdio") != "stdio":
        return None
    return {"command": entry.get("command"), "args": list(entry.get("args") or []), "env": dict(entry.get("env") or {})}


def _read_json(path: Path) -> dict[str, Any] | None:
    raw = read_regular(path, MAX_CLIENT_CONFIG_BYTES)
    if raw is None:
        return None
    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise StepError(f"{path} is not valid JSON; setup does not touch it") from exc
    if not isinstance(data, dict):
        raise StepError(f"{path} is not a JSON object; setup does not touch it")
    return data


def _registered(data: dict[str, Any] | None, name: str = SERVER_NAME) -> Any:
    servers = (data or {}).get("mcpServers")
    return servers.get(name) if isinstance(servers, dict) else None


def _output(result: Any) -> str:
    return (result.stderr or result.stdout or "").strip()[:200]


def claude_code_config(ctx: SetupContext) -> Path:
    """Where `claude mcp add-json --scope user` writes: $CLAUDE_CONFIG_DIR/.claude.json, else ~/.claude.json."""
    return ctx.settings.claude_config_dir / ".claude.json"


def claude_desktop_config(ctx: SetupContext) -> Path:
    if platform.system() == "Darwin":
        return ctx.settings.user_home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"
    return ctx.settings.user_home / ".config" / "Claude" / "claude_desktop_config.json"


class McpClientsStep(Step):
    id = "mcp_clients"
    requires = ("dirs",)

    def _clients(self, ctx: SetupContext) -> tuple[str, ...]:
        return tuple(client for client in ctx.settings.mcp_clients if client != "none")

    def skip_reason(self, ctx: SetupContext) -> str | None:
        return None if self._clients(ctx) else "mcp_clients: none"

    def _plan_claude_code(self, ctx: SetupContext, desired: dict[str, Any]) -> list[Change]:
        current = _registered(_read_json(claude_code_config(ctx)), server_name(ctx.home))
        if _normalised(current) == desired:
            return []
        if ctx.which("claude") is None:
            command = shlex.join(
                ["claude", "mcp", "add-json", "--scope", "user", server_name(ctx.home), json.dumps(desired)]
            )
            return [
                Change(
                    "register", "claude-code", f"Claude Code CLI not found; once installed, run: {command}", manual=True
                )
            ]
        return [
            Change("register", "claude-code", "replace the user-scope entry" if current else "add a user-scope entry")
        ]

    def _plan_desktop(self, ctx: SetupContext, desired: dict[str, Any]) -> list[Change]:
        path = claude_desktop_config(ctx)
        if _normalised(_registered(_read_json(path), server_name(ctx.home))) == desired:
            return []
        return [Change("register", "claude-desktop", str(path))]

    def plan(self, ctx: SetupContext) -> tuple[Change, ...]:
        desired = _entry(ctx)
        changes: list[Change] = []
        for client in self._clients(ctx):
            plan = self._plan_claude_code if client == "claude-code" else self._plan_desktop
            changes += plan(ctx, desired)
        return tuple(changes)

    def _register_claude_code(self, ctx: SetupContext) -> None:
        claude = ctx.which("claude")
        if claude is None:
            raise StepError("Claude Code CLI not found")
        previous = _registered(_read_json(claude_code_config(ctx)), server_name(ctx.home))
        if previous is not None:  # add-json refuses an existing name, so replace = remove + add
            removed = ctx.run([claude, "mcp", "remove", "--scope", "user", server_name(ctx.home)])
            if removed.returncode != 0:
                raise StepError(f"claude mcp remove failed: {_output(removed)}")
        entry = {"type": "stdio", **_entry(ctx)}
        result = ctx.run([claude, "mcp", "add-json", "--scope", "user", server_name(ctx.home), json.dumps(entry)])
        if result.returncode != 0:
            if previous is not None:  # put the old entry back rather than leave none
                ctx.run([claude, "mcp", "add-json", "--scope", "user", server_name(ctx.home), json.dumps(previous)])
            raise StepError(f"claude mcp add-json failed: {_output(result)}")

    def _register_desktop(self, ctx: SetupContext) -> None:
        path = claude_desktop_config(ctx)
        data = _read_json(path) or {}
        found = data.get("mcpServers")
        servers = found if isinstance(found, dict) else {}
        updated = {**data, "mcpServers": {**servers, server_name(ctx.home): _entry(ctx)}}
        mode = 0o600
        if path.exists():
            mode = stat.S_IMODE(path.stat().st_mode)
            atomic_write(backup_dir(ctx) / path.name, path.read_bytes())
        atomic_write(path, json.dumps(updated, indent=2).encode() + b"\n", mode)

    def apply(self, ctx: SetupContext, changes: tuple[Change, ...]) -> None:
        for change in changes:
            if change.target == "claude-code":
                self._register_claude_code(ctx)
            elif change.target == "claude-desktop":
                self._register_desktop(ctx)

    def describe(self, ctx: SetupContext) -> str:
        return f"{server_name(ctx.home)} registered with {', '.join(self._clients(ctx))} (other entries untouched)"


class DoctorStep(Step):
    """Readiness after setup. A missing or expired scope is a manual action; anything else that
    doctor fails is a failed setup."""

    id = "doctor"
    requires = ("dirs", "config")

    def _report(self, ctx: SetupContext) -> dict[str, Any]:
        from src.posture.doctor import run_doctor
        from src.posture.service import ServiceContext

        return run_doctor(ServiceContext(home=ctx.home, now=ctx.now, lock=ctx.active_lock))

    def plan(self, ctx: SetupContext) -> tuple[Change, ...]:
        checks = self._report(ctx)["checks"]
        failures = [c for c in checks if c["status"] == "fail" and c["name"] not in LATER_STEP_CHECKS]
        hard = [check for check in failures if check["name"] not in OPERATOR_CHECKS]
        if hard:
            raise StepError("doctor: " + "; ".join(f"{check['name']}: {check['detail']}" for check in hard))
        return tuple(Change("operator", check["name"], check["detail"], manual=True) for check in failures)

    def describe(self, ctx: SetupContext) -> str:
        warnings = [check["name"] for check in self._report(ctx)["checks"] if check["status"] == "warn"]
        return f"{len(warnings)} warning(s): {', '.join(warnings)}" if warnings else "ready, no warnings"
