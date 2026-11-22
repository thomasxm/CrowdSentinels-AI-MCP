"""Steps 3 and 8: the Python environment matches the release lock, and the pinned
Ansible collections are installed and intact.

`requirements-posture.lock.txt` is exported from uv.lock (`uv export --frozen --no-dev --extra
posture --no-emit-project`, hashes included) and checked against it by the test suite. Setup
compares the running environment with it. From a checkout it can bring the environment back with
`uv sync --frozen` (hash-checked against uv.lock; `--inexact`, so the IR extras stay installed);
any other install is reported as a manual action.
"""

from __future__ import annotations

import importlib.metadata
import sys
from pathlib import Path

from src.posture.config.loader import load_posture_config
from src.posture.ledger import append_entry
from src.posture.setup.engine import Change, SetupContext, Step, StepError
from src.posture.toolstore import galaxy
from src.posture.toolstore.lockfile import Lockfile

REQUIREMENTS = Path(__file__).resolve().parent.parent / "requirements-posture.lock.txt"
PROJECT_NAME = 'name = "crowdsentinel-mcp-server"'
COLLECTION_INSTALLED = "collection_installed"
SHOWN_DRIFT = 5


def pinned_requirements(text: str) -> list[tuple[str, str, str | None]]:
    """(name, version, marker) for each `name==version [; marker]` line, continuations joined."""
    pins = []
    for line in text.replace("\\\n", " ").splitlines():
        requirement = line.split("--hash", 1)[0].strip()
        if not requirement or requirement.startswith(("#", "-")):
            continue
        spec, _, marker = requirement.partition(";")
        name, sep, version = spec.strip().partition("==")
        if not sep:
            raise StepError(f"{REQUIREMENTS.name}: unpinned requirement {name.strip()!r}")
        pins.append((name.strip(), version.strip(), marker.strip() or None))
    return pins


def environment_drift(requirements: Path) -> list[str]:
    from packaging.markers import Marker
    from packaging.version import Version

    drift = []
    for name, version, marker in pinned_requirements(requirements.read_text()):
        if marker and not Marker(marker).evaluate():
            continue
        try:
            installed = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            drift.append(f"{name} missing (want {version})")
            continue
        if Version(installed) != Version(version):
            drift.append(f"{name} {installed} (want {version})")
    return drift


def checkout_root() -> Path | None:
    """The source checkout whose `.venv` runs this setup, if that is how posture is installed."""
    root = Path(sys.prefix).parent
    pyproject = root / "pyproject.toml"
    from_here = Path(__file__).resolve().is_relative_to(root.resolve())  # this code is that checkout's
    if from_here and (root / "uv.lock").is_file() and pyproject.is_file() and PROJECT_NAME in pyproject.read_text():
        return root
    return None


class PythonEnvStep(Step):
    id = "python_env"
    requires = ("preflight",)

    def plan(self, ctx: SetupContext) -> tuple[Change, ...]:
        drift = environment_drift(REQUIREMENTS)
        if not drift:
            return ()
        more = f" and {len(drift) - SHOWN_DRIFT} more" if len(drift) > SHOWN_DRIFT else ""
        detail = f"{len(drift)} distribution(s) differ from the release lock: {', '.join(drift[:SHOWN_DRIFT])}{more}"
        if ctx.settings.bundle is not None:
            return (Change("sync", str(ctx.settings.bundle), detail + " (pip install from the bundle's wheels)"),)
        root = checkout_root()
        if root is not None and ctx.which("uv"):
            return (Change("sync", str(root), detail + " (uv sync --frozen)"),)
        manual = f"{detail}; reinstall with ./setup.sh --only posture"
        return (Change("sync", sys.prefix, manual, manual=True),)

    def _argv(self, ctx: SetupContext, change: Change) -> list[str]:
        bundle = ctx.settings.bundle
        if bundle is not None:  # no index; every wheel by the hash in posture's own (installed) lock
            return [sys.executable, "-I", "-m", "pip", "install", "--isolated", "--no-index", "--only-binary=:all:",
                    "--find-links",
                    str(bundle / "wheels"), "--require-hashes", "-r", str(REQUIREMENTS)]  # fmt: skip
        uv = ctx.which("uv")
        if uv is None:
            raise StepError("uv not found")
        return [uv, "sync", "--frozen", "--inexact", "--no-dev", "--extra", "posture", "--project", change.target]

    def apply(self, ctx: SetupContext, changes: tuple[Change, ...]) -> None:
        for change in changes:
            argv = self._argv(ctx, change)
            result = ctx.run(argv, timeout=900)
            if result.returncode != 0:
                tool = "pip install" if ctx.settings.bundle is not None else "uv sync"
                raise StepError(f"{tool} failed: {(result.stderr or result.stdout).strip()[-300:]}")

    def describe(self, _ctx: SetupContext) -> str:
        count = len(pinned_requirements(REQUIREMENTS.read_text()))
        return f"{sys.prefix} matches the release lock ({count} pinned distributions, Python {sys.version.split()[0]})"


class CollectionsStep(Step):
    """Pinned collections live under `<home>/ansible/collections`, first on posture's collection
    path, and every installed file is verified against the pinned artefact's manifest."""

    id = "collections"
    requires = ("dirs", "config", "ansible_config")

    def _lock(self, ctx: SetupContext) -> Lockfile:
        return ctx.active_lock

    def skip_reason(self, ctx: SetupContext) -> str | None:
        return None if self._lock(ctx).collections else "no collections in this release's lockfile"

    def plan(self, ctx: SetupContext) -> tuple[Change, ...]:
        changes = []
        for name, pinned in sorted(self._lock(ctx).collections.items()):
            problem = galaxy.collection_problem(ctx.home, name, pinned)
            if problem:
                changes.append(Change("install_collection", name, f"{pinned.version}: {problem}"))
        return tuple(changes)

    def apply(self, ctx: SetupContext, changes: tuple[Change, ...]) -> None:
        settings = load_posture_config(ctx.home).config.tool_store
        lock = self._lock(ctx)
        for change in changes:
            pinned = lock.collections[change.target]
            tarball = galaxy.fetch(ctx.home, change.target, pinned, settings)
            galaxy.install(ctx.home, change.target, pinned, tarball)
            append_entry(
                ctx.home.ledger_file,
                actor=ctx.actor,
                action=COLLECTION_INSTALLED,
                subject=f"{change.target} {pinned.version}",
                detail={
                    "collection": change.target,
                    "version": pinned.version,
                    "artifact_sha256": pinned.sha256,
                    "manifest_sha256": pinned.manifest_sha256,
                },
            )

    def describe(self, ctx: SetupContext) -> str:
        pinned = sorted(self._lock(ctx).collections.items())
        return ", ".join(f"{name} {c.version}" for name, c in pinned) + " pinned; every installed file verified"
