"""System mode, operator access and the posture home (plan §17.6), plus system uninstall (§17.8).

- `access`: the libexec entry points, the operator and administrator wrappers, and a sudoers
  drop-in validated with `visudo -cf` before it is installed (contents: setup/scripts.py).
- `service_home`: the home's steps (dirs, config, scope, collections, tools, keys, doctor) run as
  the service account through the installed administrator entry point, so the code that converges
  the home is the code that will operate it. Its answers go over stdin and can never carry a
  secret. Its report comes from a less privileged account, so root checks its shape and strips
  control characters before using it.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import tempfile
from pathlib import Path

from src.posture.errors import PostureError
from src.posture.setup.answers import delegated_answers
from src.posture.setup.engine import Change, SetupContext, Step, StepError
from src.posture.setup.files import is_setup_temp, read_regular
from src.posture.setup.layout import MANAGED_HEADER, SystemLayout
from src.posture.setup.scripts import managed_files
from src.posture.setup.steps.system_mode import lookup_user

DELEGATE_TIMEOUT = 3600
CLEAN_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"}  # the entry point resets it too


def _state(path: Path, layout: SystemLayout) -> tuple[bytes | None, int | None]:
    try:
        return read_regular(path, owner=layout.root_uid), stat.S_IMODE(path.lstat().st_mode)
    except FileNotFoundError:
        return None, None


def _stale_temps(path: Path) -> list[Path]:
    """Temp copies of `path` a killed run left beside it (`.<name>.<random>.part`)."""
    if not path.parent.is_dir():
        return []
    return sorted(p for p in path.parent.glob(f".{path.name}.*.part") if is_setup_temp(p.name))


class AccessStep(Step):
    id = "access"
    requires = ("service_account", "system_venv")
    privilege = "root"

    def plan(self, ctx: SetupContext) -> tuple[Change, ...]:
        layout = ctx.settings.layout
        changes = []
        for path, (content, mode) in managed_files(layout).items():
            current, current_mode = _state(path, layout)
            if current is None:
                changes.append(Change("create", str(path), oct(mode)))
            elif current != content.encode() or current_mode != mode:
                changes.append(Change("update", str(path), oct(mode)))
            for stale in _stale_temps(path):
                changes.append(Change("remove_temp", str(stale), "left by an interrupted setup run"))
        return tuple(changes)

    def _install(self, ctx: SetupContext, path: Path, content: str, mode: int) -> None:
        path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        # a dot in the temp name: sudo ignores such files in sudoers.d until the rename
        fd, temp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".part")
        try:
            with os.fdopen(fd, "w") as handle:
                handle.write(content)
            os.chown(temp, ctx.settings.layout.root_uid, -1)
            os.chmod(temp, mode)
            if path == ctx.settings.layout.sudoers:
                check = ctx.run([ctx.which("visudo") or "visudo", "-c", "-f", temp])
                if check.returncode != 0:
                    detail = (check.stderr or check.stdout).strip()[:200]
                    raise StepError(f"visudo rejected the sudoers drop-in: {detail}")
            os.replace(temp, path)
        finally:
            Path(temp).unlink(missing_ok=True)

    def apply(self, ctx: SetupContext, changes: tuple[Change, ...]) -> None:
        files = managed_files(ctx.settings.layout)
        for change in changes:
            if change.action == "remove_temp":
                Path(change.target).unlink(missing_ok=True)
                continue
            content, mode = files[Path(change.target)]
            self._install(ctx, Path(change.target), content, mode)

    def describe(self, ctx: SetupContext) -> str:
        layout = ctx.settings.layout
        return (
            f"operators ({layout.operators_group}): {layout.cli_wrapper}, {layout.mcp_wrapper}; "
            f"root: {layout.admin_wrapper}; sudo drop-in {layout.sudoers}"
        )


def _text(value: object, limit: int = 2000) -> str:
    return "".join(ch for ch in str(value) if ch.isprintable())[:limit]


def _clean_change(change: dict) -> dict:
    return {
        "action": _text(change.get("action"), 64),
        "target": _text(change.get("target"), 512),
        "detail": _text(change.get("detail")),
        "manual": change.get("manual") is True,
    }


def report_steps(report: object) -> list[dict] | None:
    """[{id, status, detail, changes}] from the service account's report, or None if malformed."""
    steps = report.get("steps") if isinstance(report, dict) else None
    if not isinstance(steps, list) or not all(isinstance(s, dict) for s in steps):
        return None
    cleaned = []
    for step in steps:
        changes = step.get("changes", [])
        if not isinstance(changes, list):
            return None
        cleaned.append(
            {
                "id": _text(step.get("id"), 64),
                "status": _text(step.get("status"), 16),
                "detail": _text(step.get("detail")),
                "changes": [_clean_change(c) for c in changes if isinstance(c, dict)],
            }
        )
    return cleaned


def delegated_changes(code: int, report: object, stderr: str, account: str) -> tuple[Change, ...]:
    steps = report_steps(report)
    if steps is None:
        raise StepError(f"posture setup as {account} failed (exit {code}): {_text(stderr)[-300:]}")
    broken = [s for s in steps if s["status"] in {"failed", "blocked"}]
    if broken:
        raise StepError("; ".join(f"{s['id']} {s['status']}: {s['detail']}" for s in broken))
    changes: list[Change] = []
    for step in steps:
        if step["status"] == "pending":
            pending = "; ".join(f"{c['action']} {c['target']}" for c in step["changes"] if not c["manual"])
            changes.append(Change("converge", step["id"], pending[:400]))
        changes += [Change(c["action"], c["target"], c["detail"], manual=True) for c in step["changes"] if c["manual"]]
    return tuple(dict.fromkeys(changes))


class ServiceHomeStep(Step):
    id = "service_home"
    requires = ("service_account", "system_venv", "access")
    privilege = "root"

    def _delegate(self, ctx: SetupContext, *, check: bool) -> tuple[int, object, str]:
        layout = ctx.settings.layout
        argv = [ctx.which("runuser") or "runuser", "-u", layout.account, "--", str(layout.admin_entry), "setup"]
        argv += ["--non-interactive", "--mode", "user", "--answers", "-", "--json", *(["--check"] if check else [])]
        argv += [f"--{ctx.lock_request}"] if ctx.lock_request in {"rollback", "upgrade"} else []
        answers = delegated_answers(ctx.settings)
        env = {**CLEAN_ENV, "SUDO_USER": os.environ.get("SUDO_USER") or "root"}  # the ledger names the administrator
        result = ctx.run(argv, timeout=DELEGATE_TIMEOUT, input=answers, env=env, cwd="/")
        try:
            report = json.loads(result.stdout)
        except ValueError:
            report = None
        return result.returncode, report, result.stderr or ""

    def plan(self, ctx: SetupContext) -> tuple[Change, ...]:
        layout = ctx.settings.layout
        if lookup_user(layout.account) is None or not layout.admin_entry.exists():
            if ctx.check:
                detail = f"runs as {layout.account} once the account and venv exist"
                return (Change("converge", str(layout.home), detail),)
            raise StepError(f"the service account or {layout.admin_entry} is missing")
        return delegated_changes(*self._delegate(ctx, check=True), layout.account)

    def apply(self, ctx: SetupContext, changes: tuple[Change, ...]) -> None:
        code, report, stderr = self._delegate(ctx, check=False)
        if code not in {0, 4}:
            delegated_changes(code, report, stderr, ctx.settings.layout.account)  # raises with the details
            raise StepError(f"posture setup as {ctx.settings.layout.account} exited {code}")

    def describe(self, ctx: SetupContext) -> str:
        layout = ctx.settings.layout
        return f"{layout.home} converged as {layout.account}; operators run: {layout.cli_wrapper.name} doctor"


class SystemClientsStep(Step):
    """MCP clients belong to each operator, not to root."""

    id = "mcp_clients"
    privilege = "root"

    def skip_reason(self, ctx: SetupContext) -> str | None:
        wrapper = ctx.settings.layout.mcp_wrapper
        entry = json.dumps({"type": "stdio", "command": str(wrapper), "args": []})
        return f"each operator registers it: claude mcp add-json --scope user crowdsentinel-posture '{entry}'"


class RemoveAccessStep(Step):
    id = "remove_access"
    privilege = "root"

    def plan(self, ctx: SetupContext) -> tuple[Change, ...]:
        changes = []
        for path in managed_files(ctx.settings.layout):
            if not path.exists() and not path.is_symlink():
                continue
            try:
                current = read_regular(path, owner=ctx.settings.layout.root_uid) or b""
            except (OSError, PostureError):
                current = b""  # a link, another owner or something odd: never ours to delete
            if MANAGED_HEADER.encode() in current:
                changes.append(Change("remove", str(path)))
            else:
                changes.append(Change("remove", str(path), "not created by setup: left in place", manual=True))
        return tuple(changes)

    def apply(self, ctx: SetupContext, changes: tuple[Change, ...]) -> None:
        for change in changes:
            Path(change.target).unlink(missing_ok=True)


class RemoveVenvStep(Step):
    id = "remove_venv"
    requires = ("remove_access",)
    privilege = "root"

    def plan(self, ctx: SetupContext) -> tuple[Change, ...]:
        prefix = ctx.settings.layout.prefix
        if not prefix.exists() and not prefix.is_symlink():
            return ()
        if prefix.is_symlink() or prefix.parts[-2:] != ("crowdsentinel", "posture"):
            raise StepError(f"refusing to remove {prefix}: not posture's install prefix")
        return (Change("remove", str(prefix), "venv, Python and entry points"),)

    def apply(self, ctx: SetupContext, changes: tuple[Change, ...]) -> None:
        for change in changes:
            shutil.rmtree(change.target)

    def describe(self, ctx: SetupContext) -> str:
        layout = ctx.settings.layout
        kept = f"account {layout.account} and group {layout.operators_group} kept (userdel/groupdel to remove)"
        return f"{layout.prefix} removed; {kept}"
