"""Steps 1 and 4 (plan §17.6): preflight (read-only) and the posture home layout."""

from __future__ import annotations

import importlib.util
import os
import platform
import shutil
import stat
import sys
from pathlib import Path

from src.posture.home import ensure_private_dir
from src.posture.ledger import locked_ledger
from src.posture.setup.engine import Change, SetupContext, Step, StepError
from src.posture.setup.files import atomic_write, is_ledger_temp, is_setup_temp, read_regular
from src.posture.setup.steps._common import PRIVATE_DIR, chmod_nofollow, owned_problem

MIN_PYTHON = (3, 11)  # controller floor of the ansible-core range in the posture extra
MIN_FREE_BYTES = 1024**3  # pinned tools plus run artefacts; vulnerability databases arrive with P2
SUPPORTED = {("linux", "x86_64"), ("linux", "aarch64"), ("darwin", "arm64"), ("darwin", "x86_64")}
MODULES = {"ansible": "ansible-core", "ansible_runner": "ansible-runner", "yaml": "PyYAML"}
BINARIES = {"ssh": "openssh-client (Debian/Ubuntu) or openssh-clients (EL)"}
BINARIES["ssh-keygen"] = BINARIES["ssh"]
HOME_DIRS = ("config", "state", "runs", "tool-store", "cache", "logs", "secrets", "ansible", "ssh")
JOB_DIRS = ("state/jobs", "state/jobs/queued")  # the scan queue (src/posture/jobs.py); the worker unit watches it
HOME_MARKER = ".posture-home"  # identifies a posture home; uninstall --purge removes nothing without it
HOME_MARKER_TEXT = b"CrowdSentinel posture home (written by setup; `setup --uninstall --purge` checks for it)\n"
NOT_SCANNED = frozenset({"tool-store", "runs", "collections"})  # managed by their own locks, or not ours
MAX_STALE = 200


def controller() -> tuple[str, str]:
    return platform.system().lower(), platform.machine().lower()


def free_bytes(path: Path) -> int:
    existing = next(p for p in (path, *path.parents) if p.exists())
    return shutil.disk_usage(existing).free


def missing_modules() -> list[str]:
    return [package for module, package in MODULES.items() if importlib.util.find_spec(module) is None]


class Preflight(Step):
    """Can posture run here at all? Read-only; a failure stops setup with exit 3."""

    id = "preflight"

    def plan(self, ctx: SetupContext) -> tuple[Change, ...]:
        problems = []
        system, machine = controller()
        if (system, machine) not in SUPPORTED:
            problems.append(f"unsupported controller {system}/{machine} (Linux x86_64/aarch64; macOS for development)")
        if sys.version_info[:2] < MIN_PYTHON:
            problems.append(f"Python {sys.version.split()[0]}: posture needs >= {MIN_PYTHON[0]}.{MIN_PYTHON[1]}")
        modules = missing_modules()
        if modules:
            problems.append(f"missing {', '.join(modules)}: install the posture extra")
        for binary, package in BINARIES.items():
            if ctx.which(binary) is None:
                problems.append(f"{binary} not found: install {package}")
        free = free_bytes(ctx.home.root)
        if free < MIN_FREE_BYTES:
            problems.append(
                f"{free // 1024**2} MiB free under {ctx.home.root}; posture needs {MIN_FREE_BYTES // 1024**2}"
            )
        if problems:
            raise StepError("; ".join(dict.fromkeys(problems)))
        return ()

    def describe(self, ctx: SetupContext) -> str:
        system, machine = controller()
        return f"{system}/{machine}, Python {sys.version.split()[0]}, {free_bytes(ctx.home.root) // 1024**3} GiB free"


class Dirs(Step):
    """`<home>` and its subdirectories exist, are real directories owned by us, and are 0700."""

    id = "dirs"
    requires = ("preflight",)

    def _paths(self, ctx: SetupContext) -> tuple[Path, ...]:
        return (ctx.home.root, *(ctx.home.root / name for name in (*HOME_DIRS, *JOB_DIRS)))

    def plan(self, ctx: SetupContext) -> tuple[Change, ...]:
        changes = []
        for path in self._paths(ctx):
            try:
                info = os.stat(path) if path == ctx.home.root else os.lstat(path)
            except FileNotFoundError:
                changes.append(Change("create_dir", str(path), "0700"))
                continue
            problem = owned_problem(path, info) or (
                None if stat.S_ISDIR(info.st_mode) else f"{path} is not a directory"
            )
            if problem:
                raise StepError(problem)
            mode = stat.S_IMODE(info.st_mode)
            if mode != PRIVATE_DIR:
                changes.append(Change("chmod", str(path), f"{oct(mode)} -> {oct(PRIVATE_DIR)}"))
        marker = ctx.home.root / HOME_MARKER
        if read_regular(marker) != HOME_MARKER_TEXT:
            changes.append(Change("write_marker", str(marker), "marks this directory as a posture home"))
        changes += [Change("remove_temp", str(p), "left by an interrupted run") for p in self._stale(ctx)]
        return tuple(changes)

    def _stale(self, ctx: SetupContext) -> list[Path]:
        """atomic_write temp files a killed run left in the home (never followed through links)."""
        if not ctx.home.root.is_dir():
            return []
        found = []
        for directory, dirnames, filenames in os.walk(ctx.home.root, followlinks=False):
            dirnames[:] = [name for name in dirnames if name not in NOT_SCANNED]
            found += [Path(directory) / name for name in filenames if is_setup_temp(name) or is_ledger_temp(name)]
            if len(found) >= MAX_STALE:
                break
        return sorted(found)[:MAX_STALE]

    def _remove_temps(self, ctx: SetupContext, paths: list[Path]) -> None:
        """Our run lock covers atomic_write's temps; the ledger lock covers the others."""
        for path in (p for p in paths if is_setup_temp(p.name)):
            path.unlink(missing_ok=True)
        ledger_temps = [p for p in paths if is_ledger_temp(p.name)]
        if ledger_temps:
            with locked_ledger(ctx.home.ledger_file):
                for path in ledger_temps:
                    path.unlink(missing_ok=True)

    def apply(self, ctx: SetupContext, changes: tuple[Change, ...]) -> None:
        self._remove_temps(ctx, [Path(c.target) for c in changes if c.action == "remove_temp"])
        for change in changes:
            path = Path(change.target)
            if change.action == "remove_temp":
                continue
            if change.action == "write_marker":
                atomic_write(path, HOME_MARKER_TEXT)
                continue
            if change.action == "create_dir":
                ensure_private_dir(path)
            if path == ctx.home.root and path.is_symlink():
                os.chmod(path.resolve(strict=True), PRIVATE_DIR)  # the operator pointed the home elsewhere
            else:
                chmod_nofollow(path, PRIVATE_DIR)

    def describe(self, ctx: SetupContext) -> str:
        return f"{ctx.home.root} and {len(HOME_DIRS)} subdirectories, all 0700"
