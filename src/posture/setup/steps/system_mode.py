"""System mode, root steps (plan §17.6 steps 1-3): preflight, the service account, and the
root-owned, hash-pinned venv under /opt (see setup/layout.py for the whole layout).

The venv is installed from the checkout: dependencies with `uv pip install --require-hashes` from
requirements-posture.lock.txt, then posture itself from a wheel built from that checkout. Probes are
the truth: the wheel is rebuilt and every file it would install is compared, by digest, with what is
installed, so an edited or tampered file in the venv is reinstalled.
"""

from __future__ import annotations

import base64
import csv
import grp
import hashlib
import io
import json
import os
import platform
import pwd
import shutil
import stat
import sys
import tempfile
import zipfile
from collections.abc import Iterable, Sequence
from pathlib import Path

from src.posture.setup.engine import Change, SetupContext, Step, StepError
from src.posture.setup.layout import SystemLayout
from src.posture.setup.steps.packages import checkout_root
from src.posture.setup.steps.system import missing_modules

NOLOGIN = ("/usr/sbin/nologin", "/sbin/nologin")
SYSTEM_TOOLS = {
    "useradd": "passwd (Debian/Ubuntu) or shadow-utils (EL)",
    "groupadd": "passwd (Debian/Ubuntu) or shadow-utils (EL)",
    "usermod": "passwd (Debian/Ubuntu) or shadow-utils (EL)",
    "runuser": "util-linux",
    "sudo": "sudo",
    "visudo": "sudo",
    "uv": "uv (https://docs.astral.sh/uv/), on root's PATH",
    "ssh-keygen": "openssh-client (Debian/Ubuntu) or openssh-clients (EL)",
}
DRIFT_SCRIPT = (
    "import json; from src.posture.setup.steps.packages import environment_drift, REQUIREMENTS; "
    "print(json.dumps(environment_drift(REQUIREMENTS)))"
)
VERSION_SCRIPT = "import sys; print('%d.%d.%d' % sys.version_info[:3])"
PUBLIC_DIR = 0o755


def lookup_user(name: str) -> pwd.struct_passwd | None:
    try:
        return pwd.getpwnam(name)
    except KeyError:
        return None


def lookup_group(name: str) -> grp.struct_group | None:
    try:
        return grp.getgrnam(name)
    except KeyError:
        return None


def python_version() -> str:
    major, minor, micro = sys.version_info[:3]
    return f"{major}.{minor}.{micro}"


CHECKOUT_SKIP = frozenset({".git", "__pycache__", ".pytest_cache", ".ruff_cache", ".mypy_cache"})


def _uv_lock(root: Path, path: Path, info: os.stat_result, owner: int) -> bool:
    """uv creates `.venv/.lock` mode 0666 whatever the umask. It is an empty file uv only flocks,
    never executed or imported, in a directory only root can change: writable content there is
    harmless, so it is the one exception."""
    if path != root / ".venv" / ".lock" or not stat.S_ISREG(info.st_mode) or info.st_uid != owner:
        return False
    parent = path.parent.lstat()
    return parent.st_uid == owner and not parent.st_mode & (stat.S_IWGRP | stat.S_IWOTH)


def checkout_problems(root: Path, owner: int, limit: int = 3) -> list[str]:
    """Root runs and builds code from the checkout, so nobody but root may be able to change it:
    every file and directory must be owned by root and not writable by group or others."""
    found: list[str] = []
    for directory, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in CHECKOUT_SKIP]
        for name in [".", *dirnames, *filenames]:
            path = Path(directory) / name if name != "." else Path(directory)
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode):
                continue
            writable = info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
            if writable and _uv_lock(root, path, info, owner):
                writable = 0
            if info.st_uid != owner or writable:
                found.append(str(path))
                if len(found) >= limit:
                    break
        if len(found) >= limit:
            break
    if not found:
        return []
    return [
        f"the checkout must belong to root alone, because root builds and runs it (e.g. {', '.join(found)}): "
        f"sudo chown -R root:root {root} && sudo chmod -R go-w {root}"
    ]


class SystemPreflight(Step):
    id = "preflight"
    privilege = "root"

    def plan(self, ctx: SetupContext) -> tuple[Change, ...]:
        layout = ctx.settings.layout
        problems = []
        if os.geteuid() != layout.root_uid:
            problems.append("system mode needs root: run it with sudo")
        if platform.system() != "Linux":
            problems.append("system mode is for Linux controllers")
        if sys.version_info[:2] < (3, 11):
            problems.append(f"Python {python_version()}: posture needs >= 3.11")
        problems += [f"missing {name}: install the posture extra" for name in missing_modules()]
        problems += [
            f"{tool} not found: install {package}" for tool, package in SYSTEM_TOOLS.items() if not ctx.which(tool)
        ]
        root = checkout_root()
        if root is None:
            problems.append("system mode installs from a source checkout: run ./setup.sh from one")
        else:
            problems += checkout_problems(root, layout.root_uid)
        if problems:
            raise StepError("; ".join(problems))
        return ()

    def describe(self, ctx: SetupContext) -> str:
        return f"root on Linux, Python {python_version()}, installing from {checkout_root()}"


SUBID_COUNT = 65536
SUBID_FLOOR = 100000


def _ranges(path: Path) -> list[tuple[str, int, int]]:
    try:
        lines = path.read_text().splitlines()
    except FileNotFoundError:
        return []
    found = []
    for line in lines:
        parts = line.strip().split(":")
        if len(parts) == 3 and parts[1].isdigit() and parts[2].isdigit():
            found.append((parts[0], int(parts[1]), int(parts[2])))
    return found


def _has_subids(path: Path, account: str) -> bool:
    return any(name == account and count >= SUBID_COUNT for name, _, count in _ranges(path))


def free_subid_start(paths: Sequence[Path], known_ids: Iterable[int] = ()) -> int:
    """The first 65536-aligned start above every subordinate range in `paths` and every uid/gid
    the system knows (`known_ids`), so it overlaps neither. Directory ids that NSS cannot list
    (some LDAP/AD setups) are not seen: such sites allocate the range themselves."""
    ends = [start + count for path in paths for _, start, count in _ranges(path)]
    end = max([SUBID_FLOOR, *ends, *(n + 1 for n in known_ids)])
    return -(-end // SUBID_COUNT) * SUBID_COUNT


def known_ids() -> list[int]:
    """Every uid and gid the name service lists (users and groups, local and enumerable remote)."""
    return [entry.pw_uid for entry in pwd.getpwall()] + [entry.gr_gid for entry in grp.getgrall()]


class ServiceAccountStep(Step):
    """The `crowdsentinel` system account (no login), its home, and the operators group. Existing
    accounts that are not posture's are never modified."""

    id = "service_account"
    requires = ("preflight",)
    privilege = "root"

    def _account_changes(self, layout: SystemLayout) -> list[Change]:
        changes = []
        if lookup_group(layout.account) is None:
            changes.append(Change("create_group", layout.account, "service account's group"))
        user = lookup_user(layout.account)
        if user is None:
            changes.append(Change("create_user", layout.account, f"system account, home {layout.var_dir}, no login"))
        elif user.pw_dir != str(layout.var_dir) or user.pw_shell not in NOLOGIN:
            raise StepError(
                f"user {layout.account} exists but is not posture's service account (home {user.pw_dir}, "
                f"shell {user.pw_shell}); setup does not modify other accounts"
            )
        return changes

    def _operator_changes(self, ctx: SetupContext) -> list[Change]:
        layout = ctx.settings.layout
        group = lookup_group(layout.operators_group)
        changes = [] if group else [Change("create_group", layout.operators_group, "operators who may run posture")]
        members = set(group.gr_mem) if group else set()
        for name in ctx.settings.operators:
            if lookup_user(name) is None:
                raise StepError(f"operator {name} is not a local user")
            if name not in members:
                changes.append(Change("add_operator", name, f"to {layout.operators_group}"))
        return changes

    def _var_dir_changes(self, layout: SystemLayout) -> list[Change]:
        var_dir = layout.var_dir
        if not var_dir.exists():
            return [Change("create_var_dir", str(var_dir), f"0750, owned by {layout.account}")]
        info = var_dir.lstat()
        user = lookup_user(layout.account)
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise StepError(f"{var_dir} is not a directory")
        if (user and info.st_uid != user.pw_uid) or stat.S_IMODE(info.st_mode) != 0o750:
            return [Change("fix_var_dir", str(var_dir), f"0750, owned by {layout.account}")]
        return []

    def _subid_changes(self, ctx: SetupContext) -> list[Change]:
        """Rootless podman (the execution environment) needs subordinate ids, which system
        accounts do not get. Only added when podman is installed and the EE is not switched off."""
        layout = ctx.settings.layout
        overrides = dict(ctx.settings.config_overrides)
        mode = overrides.get(("executor", "ansible_runner", "ee", "mode"), "auto")
        runtime = overrides.get(("executor", "ansible_runner", "ee", "runtime"), "auto")
        if mode == "off" or runtime == "docker" or ctx.which("podman") is None:
            return []
        if all(_has_subids(path, layout.account) for path in (layout.subuid_file, layout.subgid_file)):
            return []
        start = free_subid_start((layout.subuid_file, layout.subgid_file), known_ids())
        detail = f"{start}-{start + SUBID_COUNT - 1} for rootless podman (the execution environment)"
        return [Change("add_subids", layout.account, detail)]

    def plan(self, ctx: SetupContext) -> tuple[Change, ...]:
        layout = ctx.settings.layout
        changes = self._account_changes(layout) + self._operator_changes(ctx) + self._var_dir_changes(layout)
        return tuple(changes + self._subid_changes(ctx))

    def _run(self, ctx: SetupContext, argv: list[str]) -> None:
        result = ctx.run(argv)
        if result.returncode != 0:
            raise StepError(f"{argv[0]} failed: {(result.stderr or result.stdout).strip()[:200]}")

    def _argv(self, ctx: SetupContext, change: Change) -> list[str]:
        layout = ctx.settings.layout
        if change.action == "add_subids":  # computed again now: the files may have changed since the plan
            start = free_subid_start((layout.subuid_file, layout.subgid_file), known_ids())
            span = f"{start}-{start + SUBID_COUNT - 1}"
            return [ctx.which("usermod") or "usermod", "--add-subuids", span, "--add-subgids", span, change.target]
        if change.action == "create_group":
            return [ctx.which("groupadd") or "groupadd", "--system", change.target]
        if change.action == "create_user":
            nologin = next((path for path in NOLOGIN if Path(path).exists()), NOLOGIN[0])
            home = ["--home-dir", str(layout.var_dir), "--no-create-home", "--shell", nologin]
            return [ctx.which("useradd") or "useradd", "--system", "--gid", layout.account, *home, layout.account]
        return [ctx.which("usermod") or "usermod", "--append", "--groups", layout.operators_group, change.target]

    def _own_var_dir(self, layout: SystemLayout) -> None:
        """The account's home: 0750 and its own, changed through an fd opened without following links."""
        user = lookup_user(layout.account)
        if user is None:
            raise StepError(f"user {layout.account} missing")
        layout.var_dir.mkdir(mode=0o750, parents=True, exist_ok=True)
        fd = os.open(layout.var_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fchown(fd, user.pw_uid, user.pw_gid)
            os.fchmod(fd, 0o750)
        finally:
            os.close(fd)

    def apply(self, ctx: SetupContext, changes: tuple[Change, ...]) -> None:
        for change in changes:
            if change.action in {"create_var_dir", "fix_var_dir"}:
                self._own_var_dir(ctx.settings.layout)
            else:
                self._run(ctx, self._argv(ctx, change))

    def describe(self, ctx: SetupContext) -> str:
        layout = ctx.settings.layout
        group = lookup_group(layout.operators_group)
        members = ", ".join(sorted(group.gr_mem)) if group and group.gr_mem else "none yet"
        return f"{layout.account} (no login), home {layout.var_dir}; {layout.operators_group}: {members}"


def _record_digest(data: bytes) -> str:
    return "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()


def wheel_files(wheel: Path) -> dict[str, str]:
    """{installed relative path: RECORD digest} for everything a wheel installs into site-packages."""
    with zipfile.ZipFile(wheel) as archive:
        record = next(name for name in archive.namelist() if name.endswith(".dist-info/RECORD"))
        rows = csv.reader(io.StringIO(archive.read(record).decode()))
        return {path: digest for path, digest, *_ in rows if digest and ".dist-info/" not in path}


def installed_differences(site: Path, expected: dict[str, str], limit: int = 5) -> list[str]:
    differences = []
    for relative, digest in sorted(expected.items()):
        path = site / relative
        if path.is_symlink() or not path.is_file():
            differences.append(f"missing {relative}")
        elif _record_digest(path.read_bytes()) != digest:
            differences.append(f"modified {relative}")
        if len(differences) >= limit:
            break
    return differences


def writable_by_others(root: Path, owner: int) -> list[str]:
    found = []
    for directory, dirnames, filenames in os.walk(root, followlinks=False):
        for name in [".", *dirnames, *filenames]:
            path = Path(directory) / name if name != "." else Path(directory)
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode):
                continue
            writable = info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
            if writable and _uv_lock(root, path, info, owner):
                writable = 0
            if info.st_uid != owner or writable:
                found.append(str(path))
                if len(found) >= 5:
                    return found
    return found


class SystemVenvStep(Step):
    id = "system_venv"
    requires = ("preflight",)
    privilege = "root"

    def _python(self, layout: SystemLayout) -> Path:
        return layout.venv / "bin" / "python"

    def _site(self, layout: SystemLayout) -> Path:
        return layout.venv / "lib" / f"python{sys.version_info[0]}.{sys.version_info[1]}" / "site-packages"

    def build_wheel(self, ctx: SetupContext, out_dir: Path) -> Path:
        root = checkout_root()
        if root is None:
            raise StepError("system mode installs from a source checkout")
        argv = [
            ctx.which("uv") or "uv",
            "--no-config",
            "build",
            "--wheel",
            "--quiet",
            "--out-dir",
            str(out_dir),
            str(root),
        ]
        result = ctx.run(argv, timeout=900, cwd="/")
        wheels = sorted(out_dir.glob("*.whl"))
        if result.returncode != 0 or not wheels:
            raise StepError(f"building the posture wheel failed: {(result.stderr or result.stdout).strip()[-300:]}")
        return wheels[-1]

    def _dir_changes(self, layout: SystemLayout) -> list[Change]:
        changes = []
        for directory in (layout.prefix.parent, layout.prefix):
            info = directory.lstat() if directory.exists() or directory.is_symlink() else None
            if info is None:
                changes.append(Change("fix_dir", str(directory), "create, 0755 root"))
            elif stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                raise StepError(f"{directory} is not a directory")
            elif info.st_uid != layout.root_uid or stat.S_IMODE(info.st_mode) != PUBLIC_DIR:
                changes.append(Change("fix_dir", str(directory), "0755 root"))
        return changes

    def _venv_changes(self, ctx: SetupContext) -> list[Change]:
        layout = ctx.settings.layout
        python = self._python(layout)
        # -I and cwd "/": nothing on the way (cwd, PYTHON* variables, user site) is imported as root
        version = ctx.run([str(python), "-I", "-c", VERSION_SCRIPT], cwd="/") if python.exists() else None
        if version is None or version.returncode != 0 or version.stdout.strip() != python_version():
            return [
                Change("create_venv", str(layout.venv), f"Python {python_version()}"),
                Change("install_requirements", str(layout.venv), "hash-pinned (requirements-posture.lock.txt)"),
                Change("install_package", str(layout.venv), "built from the checkout"),
            ]
        changes = []
        drift = ctx.run([str(python), "-I", "-c", DRIFT_SCRIPT], cwd="/")
        try:
            drifted = json.loads(drift.stdout) if drift.returncode == 0 else ["posture not importable"]
        except ValueError:
            drifted = ["posture not importable"]
        with tempfile.TemporaryDirectory(prefix="posture-wheel-") as scratch:
            differences = installed_differences(self._site(layout), wheel_files(self.build_wheel(ctx, Path(scratch))))
        if drifted or differences:
            changes.append(Change("install_requirements", str(layout.venv), ", ".join(drifted[:5]) or "re-checked"))
        if differences:
            changes.append(Change("install_package", str(layout.venv), ", ".join(differences)))
        return changes

    def plan(self, ctx: SetupContext) -> tuple[Change, ...]:
        layout = ctx.settings.layout
        changes = self._dir_changes(layout)
        changes += self._venv_changes(ctx)
        if layout.prefix.is_dir() and not changes and writable_by_others(layout.prefix, layout.root_uid):
            changes.append(Change("fix_permissions", str(layout.prefix), "root-owned, not group/world-writable"))
        return tuple(changes)

    def _uv(self, ctx: SetupContext, args: list[str]) -> None:
        """uv without project or user config: the checkout's [tool.uv] settings (its dependency
        overrides, for one) must not change what lands in the system venv."""
        env = {**os.environ, "UV_PYTHON_INSTALL_DIR": str(ctx.settings.layout.python_dir)}
        result = ctx.run([ctx.which("uv") or "uv", "--no-config", *args], timeout=900, env=env, cwd="/")
        if result.returncode != 0:
            raise StepError(f"uv {args[0]} failed: {(result.stderr or result.stdout).strip()[-300:]}")

    def _fix_dir(self, layout: SystemLayout, directory: str) -> None:
        Path(directory).mkdir(mode=PUBLIC_DIR, parents=True, exist_ok=True)
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fchown(fd, layout.root_uid, -1)
            os.fchmod(fd, PUBLIC_DIR)
        finally:
            os.close(fd)

    def _create_venv(self, ctx: SetupContext) -> None:
        shutil.rmtree(ctx.settings.layout.venv, ignore_errors=True)
        self._uv(ctx, ["python", "install", python_version()])
        self._uv(ctx, ["venv", "--quiet", "--python", python_version(), str(ctx.settings.layout.venv)])

    def _install_requirements(self, ctx: SetupContext) -> None:
        root = checkout_root()
        if root is None:
            raise StepError("system mode installs from a source checkout")
        requirements = root / "src" / "posture" / "setup" / "requirements-posture.lock.txt"
        python = str(self._python(ctx.settings.layout))
        # uv.lock's complete resolution: exactly that set, hash-checked, nothing re-resolved
        self._uv(
            ctx,
            ["pip", "install", "--quiet", "--python", python, "--require-hashes", "--no-deps", "-r", str(requirements)],
        )

    def _install_package(self, ctx: SetupContext) -> None:
        python = str(self._python(ctx.settings.layout))
        with tempfile.TemporaryDirectory(prefix="posture-wheel-") as scratch:
            wheel = self.build_wheel(ctx, Path(scratch))
            self._uv(ctx, ["pip", "install", "--quiet", "--python", python, "--no-deps", "--reinstall", str(wheel)])

    def apply(self, ctx: SetupContext, changes: tuple[Change, ...]) -> None:
        layout = ctx.settings.layout
        actions = {change.action for change in changes}
        for change in changes:
            if change.action == "fix_dir":
                self._fix_dir(layout, change.target)
        if "create_venv" in actions:
            self._create_venv(ctx)
        if "install_requirements" in actions:
            self._install_requirements(ctx)
        if "install_package" in actions:
            self._install_package(ctx)
        self._tighten(layout)

    def _tighten(self, layout: SystemLayout) -> None:
        for directory, dirnames, filenames in os.walk(layout.prefix, followlinks=False):
            for name in [".", *dirnames, *filenames]:
                path = Path(directory) / name if name != "." else Path(directory)
                info = path.lstat()
                if stat.S_ISLNK(info.st_mode):
                    continue
                if info.st_uid != layout.root_uid:
                    os.chown(path, layout.root_uid, -1, follow_symlinks=False)
                if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                    os.chmod(path, stat.S_IMODE(info.st_mode) & ~(stat.S_IWGRP | stat.S_IWOTH))

    def describe(self, ctx: SetupContext) -> str:
        layout = ctx.settings.layout
        return f"{layout.venv} (Python {python_version()}, root-owned, matches the checkout and the release lock)"
