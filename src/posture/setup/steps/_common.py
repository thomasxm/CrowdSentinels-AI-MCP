"""Helpers shared by setup steps: managed files as changes, backups, and private-path checks."""

from __future__ import annotations

import os
import stat
from pathlib import Path

from src.posture.setup.engine import Change, SetupContext, StepError
from src.posture.setup.files import atomic_write, plan_managed, write_managed

PRIVATE_FILE, PRIVATE_DIR = 0o600, 0o700


def backup_dir(ctx: SetupContext) -> Path:
    return ctx.home.state_dir / "backups" / f"{ctx.now().strftime('%Y%m%dT%H%M%SZ')}-{ctx.run_id[:8]}"


def managed_changes(ctx: SetupContext, path: Path, content: bytes, what: str) -> tuple[Change, ...]:
    """Changes that bring a setup-managed file to `content` (see setup/files.py for ownership)."""
    changes = []
    for planned in plan_managed(ctx.state, path, content):
        if planned.action == "review":
            detail = (
                f"{path.name} has local edits, so setup left it alone: merge {planned.path.name} into it "
                f"(see the diff), then delete {planned.path.name}"
            )
            changes.append(Change("review", str(planned.path), detail, manual=True, diff=planned.diff))
        else:
            changes.append(Change(planned.action, str(planned.path), what, diff=planned.diff, payload=content))
    return tuple(changes)


def apply_managed(ctx: SetupContext, changes: tuple[Change, ...], mode: int = PRIVATE_FILE) -> None:
    for change in changes:
        if change.payload is None:
            continue
        target = Path(change.target)
        if change.action in {"create", "update"}:
            write_managed(ctx.state, target, change.payload, backup_dir(ctx), mode)
        elif change.action == "write_new":
            atomic_write(target, change.payload, mode)


def owned_problem(path: Path, info: os.stat_result) -> str | None:
    if stat.S_ISLNK(info.st_mode):
        return f"{path} is a symlink: setup never follows links inside the posture home"
    if info.st_uid != os.geteuid():
        return f"{path} is owned by uid {info.st_uid}, not by the posture user"
    return None


def chmod_nofollow(path: Path, mode: int) -> None:
    """chmod without following a symlink (Linux has no lchmod): open O_NOFOLLOW, then fchmod."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | (os.O_DIRECTORY if path.is_dir() else os.O_NONBLOCK)
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid():
            raise StepError(f"{path} is owned by uid {info.st_uid}, not by the posture user")
        os.fchmod(fd, mode)
    finally:
        os.close(fd)
