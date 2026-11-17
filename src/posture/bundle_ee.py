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

import hashlib
import json
import os
import shutil
import tarfile
import tempfile
from pathlib import Path
from typing import Any

from src.posture.bundle import BundleError

ARCHIVE = "ee/image.tar"
SAVE_TIMEOUT = 1800
MAX_MANIFEST_BYTES = 1 << 20
MAX_CONFIG_BYTES = 8 << 20


def _member(tar: tarfile.TarFile, name: str, limit: int) -> bytes:
    info = tar.getmember(name)
    if not info.isreg() or info.size > limit:
        raise BundleError(f"{name}: not a regular file of at most {limit} bytes")
    handle = tar.extractfile(info)
    if handle is None:
        raise BundleError(f"{name}: cannot be read")
    with handle:
        return handle.read()


def archive_image(archive: Path) -> tuple[list[str], str]:
    """(tags, image id) of the one image a saved archive (docker-archive) holds; the id is its
    config's SHA-256, what podman calls the image id. BundleError for anything else."""
    try:
        with tarfile.open(archive) as tar:
            entries = json.loads(_member(tar, "manifest.json", MAX_MANIFEST_BYTES))
            if not isinstance(entries, list) or len(entries) != 1 or not isinstance(entries[0], dict):
                raise BundleError(f"{archive.name}: holds {len(entries) if isinstance(entries, list) else 'no'} "
                                  "images, not one")  # fmt: skip
            tags = entries[0].get("RepoTags") or []
            config = _member(tar, str(entries[0].get("Config", "")), MAX_CONFIG_BYTES)
    except BundleError:
        raise
    except (OSError, KeyError, tarfile.TarError, ValueError) as exc:
        raise BundleError(f"{archive.name}: not a saved image ({type(exc).__name__}: {exc})") from None
    if not isinstance(tags, list) or not all(isinstance(t, str) for t in tags):
        raise BundleError(f"{archive.name}: its tags are not a list of names")
    return tags, "sha256:" + hashlib.sha256(config).hexdigest()


def build_runtime(which: Any = shutil.which) -> str | None:
    """The connected host's engine for the bundle build: podman, else docker."""
    return which("podman") or which("docker")


def collect(ctx: Any, root: Path, run: Any = None, which: Any = shutil.which) -> dict[str, Any]:
    """Build the image for this release into the host's engine, then save it to `<root>/ee/image.tar`."""
    from src.posture import ee
    from src.posture.service import active_lock
    from src.posture.setup.engine import run_command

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
    previous = ee.image_id(run, runtime, context.reference, env)  # this host's own image under the name, if any
    try:
        return _build_and_save(run, runtime, env, context, root)
    finally:  # this host's own image back under the name; the one built for the bundle removed
        built = ee.image_id(run, runtime, context.reference, env)
        if previous and built != previous:
            run([runtime, "tag", previous, context.reference], env=env)
        if built and built != previous:
            run([runtime, "rmi", built] if previous else [runtime, "rmi", context.reference], env=env)


def _build_and_save(run: Any, runtime: str, env: dict[str, str], context: Any, root: Path) -> dict[str, Any]:
    from src.posture import ee
    from src.posture.setup.steps.ee import BUILD_TIMEOUT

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
    tags, image = archive_image(root / ARCHIVE)
    if tags != [context.reference]:
        raise BundleError(f"the saved image is tagged {tags}, not just {context.reference}")
    return {"reference": context.reference, "digest": context.digest, "image_id": image,
            "built_with": Path(runtime).name}  # fmt: skip


def archive_in(bundle: Path | None) -> Path | None:
    """The bundle's saved image, if it carries one."""
    if bundle is None:
        return None
    archive = bundle / ARCHIVE
    return archive if archive.is_file() and not archive.is_symlink() else None
