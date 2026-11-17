"""The execution-environment image in an offline bundle (plan §17.9, P9). Playbooks run in this
image when the controller has a container runtime; setup builds it from a base image pinned by
digest, which needs a registry and a package index the offline controller does not have.

The bundle build builds it fresh on the connected host (no cache), from the collection tarballs
the bundle carries (each checked against the lockfile again), and saves it as `ee/image.tar`. On
the offline controller setup's image step loads that instead of building, keeps it only when its
label carries the digest this posture release computes for its own lockfile, and records it in the
ledger as setup records a build, so runs accept it as they accept a built one.
"""

from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path
from typing import Any

from src.posture.bundle import BundleError

ARCHIVE = "ee/image.tar"
SAVE_TIMEOUT = 1800


def build_runtime(which: Any = shutil.which) -> str | None:
    """The connected host's engine for the bundle build: podman, else docker."""
    return which("podman") or which("docker")


def collect(ctx: Any, root: Path, run: Any = None, which: Any = shutil.which) -> dict[str, Any]:
    """Build the image for this release into the host's engine, then save it to `<root>/ee/image.tar`."""
    from src.posture import ee
    from src.posture.service import active_lock
    from src.posture.setup.engine import run_command
    from src.posture.setup.steps.ee import BUILD_TIMEOUT

    run = run or run_command
    runtime = build_runtime(which)
    if runtime is None:
        raise BundleError("no podman or docker here to build the execution-environment image: install one, or "
                          "build with --no-ee")  # fmt: skip
    lock = active_lock(ctx)
    if lock.ee is None:
        raise BundleError("this release's lockfile pins no execution environment: build with --no-ee")
    tarballs = {}
    for name, collection in lock.collections.items():
        path = root / "mirror" / "collections" / name / collection.version / collection.filename
        tarballs[collection.filename] = path.read_bytes()
    try:
        context = ee.build_files(lock, tarballs)  # every tarball hashed again against the lockfile
    except Exception as exc:
        raise BundleError(f"execution environment: {exc}") from exc
    conf = ee.containers_conf(ctx.home)
    env = {**os.environ, **(ee.runtime_env(runtime, ctx.home, run) if conf.is_file() else {})}
    with tempfile.TemporaryDirectory(prefix=".bundle-ee-", dir=root.parent) as scratch:
        for name, content in context.files.items():
            target = Path(scratch) / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
        argv = [runtime, "build", "--no-cache", "--tag", context.reference, "--file", str(Path(scratch) / "Containerfile"),
                scratch]  # fmt: skip
        built = run(argv, timeout=BUILD_TIMEOUT, env=env)
    if built.returncode != 0:
        raise BundleError(f"building the execution-environment image failed: {(built.stderr or built.stdout)[-400:]}")
    if ee.image_label(run, runtime, context.reference, env) != context.digest:
        raise BundleError(f"{context.reference}: the built image does not carry this release's digest")
    (root / "ee").mkdir()
    saved = run([runtime, "save", "--output", str(root / ARCHIVE), context.reference], timeout=SAVE_TIMEOUT, env=env)
    if saved.returncode != 0 or not (root / ARCHIVE).is_file():
        raise BundleError(f"saving the execution-environment image failed: {(saved.stderr or saved.stdout)[-400:]}")
    (root / ARCHIVE).chmod(0o644)  # readable like the bundle's other files (save writes it 0600)
    return {"reference": context.reference, "digest": context.digest,
            "image_id": ee.image_id(run, runtime, context.reference, env), "built_with": Path(runtime).name}  # fmt: skip


def archive_in(bundle: Path | None) -> Path | None:
    """The bundle's saved image, if it carries one."""
    if bundle is None:
        return None
    archive = bundle / ARCHIVE
    return archive if archive.is_file() and not archive.is_symlink() else None
