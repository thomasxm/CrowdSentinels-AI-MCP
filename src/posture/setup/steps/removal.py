"""Uninstall: undo what setup created, idempotently.

- The `crowdsentinel-posture` entries are removed from the MCP clients. No other entry is touched.
- `<home>` (config, scope, ledger, findings, logs, tool store, keys) stays unless `--purge` is given.
  Purge removes it only if it really is a posture home, never a symlink, `/` or a user's home.
- The Python environment is never removed: in a checkout it is shared with the IR toolset.
- Elasticsearch/OpenSearch indices are never deleted (retention belongs to ILM/ISM).
"""

from __future__ import annotations

import json
import os
import shutil
import stat
from pathlib import Path

from src.posture.setup.engine import Change, SetupContext, Step, StepError
from src.posture.setup.files import atomic_write, read_regular
from src.posture.setup.steps.clients import (
    MAX_CLIENT_CONFIG_BYTES,
    _read_json,
    _registered,
    claude_code_config,
    claude_desktop_config,
    server_name,
)
from src.posture.setup.steps.system import HOME_MARKER, HOME_MARKER_TEXT


class UnregisterClientsStep(Step):
    id = "unregister_clients"

    def skip_reason(self, ctx: SetupContext) -> str | None:
        if ctx.system:
            return f"each operator removes their own entry: claude mcp remove --scope user {server_name(ctx.home)}"
        return None

    def plan(self, ctx: SetupContext) -> tuple[Change, ...]:
        changes = []
        if _registered(_read_json(claude_code_config(ctx)), server_name(ctx.home)) is not None:
            if ctx.which("claude") is None:
                command = f"claude mcp remove --scope user {server_name(ctx.home)}"
                changes.append(
                    Change("unregister", "claude-code", f"Claude Code CLI not found: run {command}", manual=True)
                )
            else:
                changes.append(Change("unregister", "claude-code", "remove the user-scope entry"))
        desktop = claude_desktop_config(ctx)
        if _registered(_read_json(desktop), server_name(ctx.home)) is not None:
            backup = f"{desktop}; the previous file is kept as {desktop.name}.posture-backup-<UTC time> (0600)"
            changes.append(Change("unregister", "claude-desktop", backup))
        return tuple(changes)

    def apply(self, ctx: SetupContext, changes: tuple[Change, ...]) -> None:
        for change in changes:
            if change.target == "claude-code":
                result = ctx.run(
                    [ctx.which("claude") or "claude", "mcp", "remove", "--scope", "user", server_name(ctx.home)]
                )
                if result.returncode != 0:
                    raise StepError(f"claude mcp remove failed: {(result.stderr or result.stdout).strip()[:200]}")
            elif change.target == "claude-desktop":
                self._remove_desktop_entry(ctx, claude_desktop_config(ctx))

    def _remove_desktop_entry(self, ctx: SetupContext, path: Path) -> None:
        current = read_regular(path, MAX_CLIENT_CONFIG_BYTES) or b"{}"
        data = json.loads(current)
        servers = data.get("mcpServers") if isinstance(data, dict) else None
        if not isinstance(servers, dict):
            raise StepError(f"{path}: mcpServers is not a JSON object; setup does not touch it")
        kept = {name: entry for name, entry in servers.items() if name != server_name(ctx.home)}
        stamp = ctx.now().strftime("%Y%m%dT%H%M%SZ")
        atomic_write(path.with_name(f"{path.name}.posture-backup-{stamp}"), current)  # 0600; may hold env values
        updated = json.dumps({**data, "mcpServers": kept}, indent=2, ensure_ascii=False)
        atomic_write(path, updated.encode() + b"\n", stat.S_IMODE(path.stat().st_mode))

    def describe(self, ctx: SetupContext) -> str:
        return f"no {server_name(ctx.home)} entry in any MCP client config"


class PurgeHomeStep(Step):
    id = "purge_home"
    requires = ("unregister_clients",)

    def skip_reason(self, ctx: SetupContext) -> str | None:
        if ctx.settings.purge:
            return None
        return f"{ctx.home.root} kept (config, ledger, findings, keys); --purge --yes removes it"

    def _owner(self, ctx: SetupContext) -> int:
        """The posture user: the service account in system mode (setup itself runs as root)."""
        if ctx.system:
            from src.posture.setup.steps.system_mode import lookup_user

            account = lookup_user(ctx.settings.layout.account)
            if account is None:
                raise StepError(f"service account {ctx.settings.layout.account} not found")
            return account.pw_uid
        return os.geteuid()

    def _refusal(self, ctx: SetupContext) -> str | None:
        root = ctx.home.root
        if root.is_symlink():
            return f"{root} is a symlink: remove it and its target by hand"
        resolved = root.resolve()
        if resolved != root:
            return f"{root} resolves to {resolved} (a symlinked parent): remove it by hand"
        protected = {Path("/"), ctx.settings.user_home.resolve(), *ctx.settings.user_home.resolve().parents}
        if resolved in protected:
            return f"refusing to remove {root}: it is / or a home directory"
        teams = [p.name for p in (root / "tenants").iterdir() if p.is_dir()] if (root / "tenants").is_dir() else []
        if teams:
            return (f"refusing to remove {root}: it holds the homes of team(s) {', '.join(sorted(teams))}; purge each "
                    "(posture --tenant NAME setup --uninstall --purge) or move tenants/ away first")  # fmt: skip
        if read_regular(root / HOME_MARKER, owner=self._owner(ctx)) != HOME_MARKER_TEXT:
            return f"refusing to remove {root}: no {HOME_MARKER} marker, so it is not a posture home setup created"
        return None

    def plan(self, ctx: SetupContext) -> tuple[Change, ...]:
        root = ctx.home.root
        if not root.exists() and not root.is_symlink():
            return ()
        refusal = self._refusal(ctx)
        if refusal:
            raise StepError(refusal)
        entries = sorted(path.name for path in root.iterdir())
        return (Change("remove_home", str(root), f"contains: {', '.join(entries) or '(empty)'}"),)

    def apply(self, ctx: SetupContext, changes: tuple[Change, ...]) -> None:
        refusal = self._refusal(ctx)  # again, immediately before deleting
        if refusal:
            raise StepError(refusal)
        for change in changes:
            shutil.rmtree(change.target)

    def describe(self, ctx: SetupContext) -> str:
        return f"{ctx.home.root} removed (Elasticsearch/OpenSearch indices are never deleted by setup)"
