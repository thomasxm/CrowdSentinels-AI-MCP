"""Step 10: the execution environment image (src/posture/ee.py).

Probe: the image named for the lockfile's EE digest carries that digest in its label, and its id
is the one setup recorded in the ledger when it built it (a retagged image never passes).
Apply: the build context (Containerfile, hash-pinned requirements, collection tarballs checked
against the lockfile, the entrypoint) is written to a private directory and built from scratch
(`--no-cache`), with the base image pulled by digest. The ledger records the image id and the apt
versions the build installed. Older images stay, so a rollback finds its image again.
"""

from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path

from src.posture import bundle_ee, ee
from src.posture.config.loader import load_posture_config
from src.posture.errors import PostureError
from src.posture.home import ensure_private_dir
from src.posture.ledger import append_entry, read_entries
from src.posture.setup.engine import Change, SetupContext, Step, StepError
from src.posture.setup.files import atomic_write, read_regular
from src.posture.setup.steps.config import planned_config
from src.posture.toolstore import galaxy

BUILD_TIMEOUT = 1800


class EeImageStep(Step):
    id = "ee_image"
    requires = ("dirs", "config")

    def _choice(self, ctx: SetupContext) -> ee.EeChoice:
        return ee.resolve(planned_config(ctx).executor.ansible_runner.ee, ctx.which)

    def skip_reason(self, ctx: SetupContext) -> str | None:
        choice = self._choice(ctx)
        return None if choice.enabled else choice.reason

    def _runtime(self, ctx: SetupContext) -> str:
        runtime = self._choice(ctx).runtime
        if runtime is None:
            raise StepError("ee.mode is on, but no container runtime is installed (install podman)")
        return runtime

    def _env(self, ctx: SetupContext, runtime: str) -> dict[str, str]:
        return ee.runtime_env(runtime, ctx.home, ctx.run)

    def _check(self, ctx: SetupContext, runtime: str) -> ee.ImageCheck:
        target = ee.expected(ctx.active_lock)
        recorded = ee.builds(read_entries(ctx.home.ledger_file)) if ctx.home.ledger_file.exists() else []
        return ee.verify_image(ctx.run, runtime, target.reference, target.digest, recorded, self._env(ctx, runtime))

    def plan(self, ctx: SetupContext) -> tuple[Change, ...]:
        runtime = self._runtime(ctx)
        changes = []
        if self._env(ctx, runtime) and read_regular(ee.containers_conf(ctx.home)) != ee.CONTAINERS_CONF_TEXT.encode():
            changes.append(Change("write_containers_conf", str(ee.containers_conf(ctx.home)), "cgroupfs, file events"))
        check = self._check(ctx, runtime)
        if changes or check.state != "ok":
            reason = "not built" if check.state == "missing" else "not the image setup recorded"
            reference = ee.expected(ctx.active_lock).reference
            if bundle_ee.archive_in(ctx.settings.bundle):
                changes.append(Change("load_image", reference, f"{reason}; from the bundle, with {Path(runtime).name}"))
            else:
                changes.append(Change("build_image", reference, f"{reason}; with {Path(runtime).name}"))
        return tuple(changes)

    def _load(self, ctx: SetupContext, runtime: str, env: dict[str, str], archive: Path) -> ee.BuildContext:
        """The bundle's image: an archive of one image tagged only with this release's name (so a
        load can retag nothing else), kept only if its label carries this release's digest and its
        id is the archive's."""
        target = ee.expected(ctx.active_lock)
        with tempfile.TemporaryDirectory(prefix="ee-load-", dir=ensure_private_dir(ctx.home.root / "cache")) as scratch:
            clean = Path(scratch) / "image.tar"  # only the one image, tagged only with this release's name
            try:
                image = bundle_ee.normalise(archive, target.reference, clean)
            except PostureError as exc:
                raise StepError(str(exc)) from exc
            loaded = ctx.run([runtime, "load", "--input", str(clean)], timeout=BUILD_TIMEOUT, env=env)
        if loaded.returncode != 0:
            raise StepError(f"{Path(runtime).name} load failed: {(loaded.stderr or loaded.stdout).strip()[-400:]}")
        label = ee.image_label(ctx.run, runtime, target.reference, self._env(ctx, runtime))
        current = ee.image_id(ctx.run, runtime, target.reference, self._env(ctx, runtime))
        if label != target.digest or current != image:
            removed = ctx.run([runtime, "rmi", "--force", target.reference], env=env)  # never left under posture's name
            outcome = (
                "removed" if removed.returncode == 0 else f"and NOT removed ({(removed.stderr or '').strip()[-200:]})"
            )
            raise StepError(f"the bundle's image is not this release's ({target.reference} labelled {label}, id "
                            f"{current}; this release wants {target.digest}, the archive {image}): {outcome}")  # fmt: skip
        return target

    def _tarballs(self, ctx: SetupContext) -> dict[str, bytes]:
        settings = load_posture_config(ctx.home).config.tool_store
        found = {}
        for name, pinned in sorted(ctx.active_lock.collections.items()):
            path = galaxy.fetch(ctx.home, name, pinned, settings)  # checked against the lockfile sha256
            found[pinned.filename] = path.read_bytes()  # and again by ee.build_files
        return found

    def _build(self, ctx: SetupContext, runtime: str, env: dict[str, str]) -> ee.BuildContext:
        context = ee.build_files(ctx.active_lock, self._tarballs(ctx))
        directory = ctx.home.root / "cache" / "ee-build" / context.digest[:16]
        shutil.rmtree(directory, ignore_errors=True)
        for name, content in context.files.items():
            atomic_write(directory / name, content, 0o644)
        argv = [runtime, "build", "--no-cache", "--tag", context.reference, "--file", str(directory / "Containerfile")]
        result = ctx.run([*argv, str(directory)], timeout=BUILD_TIMEOUT, env=env)
        shutil.rmtree(directory, ignore_errors=True)
        if result.returncode != 0:
            raise StepError(f"{Path(runtime).name} build failed: {(result.stderr or result.stdout).strip()[-400:]}")
        return context

    def apply(self, ctx: SetupContext, changes: tuple[Change, ...]) -> None:
        runtime = self._runtime(ctx)
        if any(change.action == "write_containers_conf" for change in changes):
            atomic_write(ee.containers_conf(ctx.home), ee.CONTAINERS_CONF_TEXT.encode())
        if self._check(ctx, runtime).state == "ok":
            return
        env = {**os.environ, **self._env(ctx, runtime)}
        archive = bundle_ee.archive_in(ctx.settings.bundle)
        context = self._load(ctx, runtime, env, archive) if archive else self._build(ctx, runtime, env)
        image = ee.image_id(ctx.run, runtime, context.reference, self._env(ctx, runtime))
        cat = [runtime, "run", "--rm", "--pull=never", "--entrypoint", "cat", context.reference, ee.PACKAGES_FILE]
        packages = ctx.run(cat, env=env)
        append_entry(
            ctx.home.ledger_file,
            actor=ctx.actor,
            action=ee.EE_IMAGE_BUILT,
            subject=context.reference,
            detail={
                "digest": context.digest,
                "image_id": image,
                "runtime": Path(runtime).name,
                "source": "bundle" if archive else "build",
                "apt_packages": [line for line in packages.stdout.splitlines() if line][:20]
                if packages.returncode == 0
                else [],
            },
        )

    def describe(self, ctx: SetupContext) -> str:
        target = ee.expected(ctx.active_lock)
        return f"{target.reference} built from the lockfile (playbooks run in it, {self._choice(ctx).reason})"
