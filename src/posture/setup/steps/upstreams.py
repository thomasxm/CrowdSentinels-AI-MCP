"""The `upstreams` setup step (plan §5.1, §17): the upstream MCP servers the answers name
(`posture.upstreams`: name, preset, allowed tools) are in posture.yaml (the config step writes them),
each has its private working directory `<home>/upstreams/<name>/artefacts`, and its preset's tool is
in posture's tool store (the tool_store step installs bundled tools; a preset whose tool was left out
of `tools.bundled` is refused with the fix). Nothing is started: posture runs an upstream only when
a caller uses one of its allowed tools.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

from src.posture.home import ensure_private_dir
from src.posture.setup.engine import Change, SetupContext, Step, StepError
from src.posture.setup.steps.config import planned_config

PRIVATE_DIR = 0o700


class UpstreamsStep(Step):
    id = "upstreams"
    requires = ("config", "tool_store")

    def _dirs(self, ctx: SetupContext) -> list[Path]:
        root = ctx.home.root / "upstreams"
        names = [u.name for u in planned_config(ctx).upstreams]
        return [root, *(root / n for n in names), *(root / n / "artefacts" for n in names)] if names else []

    def skip_reason(self, ctx: SetupContext) -> str | None:
        return None if planned_config(ctx).upstreams else "no upstream configured (posture.upstreams)"

    def plan(self, ctx: SetupContext) -> tuple[Change, ...]:
        from src.posture.upstreams import PRESETS

        changes = []
        for upstream in planned_config(ctx).upstreams:
            preset = PRESETS[upstream.preset]
            bundled = ctx.settings.bundled_tools
            for tool in (preset.tool_id, *preset.helpers):
                if bundled != "all" and tool not in bundled:
                    raise StepError(
                        f"upstream {upstream.name} ({upstream.preset}) runs {tool}: add it to tools.bundled"
                    )
        for path in self._dirs(ctx):
            try:
                info = os.lstat(path)
            except FileNotFoundError:
                changes.append(Change("create_dir", str(path), "0700"))
                continue
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
                raise StepError(f"{path} is not a directory posture owns")
            if stat.S_IMODE(info.st_mode) != PRIVATE_DIR:
                changes.append(Change("chmod", str(path), f"{oct(stat.S_IMODE(info.st_mode))} -> 0o700"))
        return tuple(changes)

    def apply(self, ctx: SetupContext, changes: tuple[Change, ...]) -> None:
        for change in changes:
            path = Path(change.target)
            if change.action == "create_dir":
                ensure_private_dir(path)
            else:
                os.chmod(path, PRIVATE_DIR, follow_symlinks=False)

    def describe(self, ctx: SetupContext) -> str:
        from src.posture.service import ServiceContext
        from src.posture.upstreams import status

        rows = status(ServiceContext(home=ctx.home))
        return "; ".join(f"{r['name']} ({r['preset']}): {'ready' if r['ready'] else 'tool not installed'}, "
                         f"{len(r['allowed'])} tool(s) allowed" for r in rows) or "no upstream"  # fmt: skip
