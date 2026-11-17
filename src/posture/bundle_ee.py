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
import io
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


MAX_IMAGE_BYTES = 16 << 30  # one image's config and layers, unpacked into the load archive
MAX_MEMBERS = 10_000  # a saved image holds a few dozen files


def _safe_name(name: str) -> bool:
    parts = name.split("/")
    return bool(name) and not name.startswith("/") and all(p not in ("", ".", "..") for p in parts)


def normalise(archive: Path, reference: str, out: Path) -> str:
    """Write to `out` a docker-archive of exactly the one image the bundle's archive describes in
    its manifest.json (its config and layers), tagged only `reference`; nothing else of the archive
    (index.json, oci-layout, repositories, annotations) goes in, so no engine can read another name
    or image from it. Returns the image id. BundleError for anything else."""
    try:
        return _normalise(archive, reference, out)
    except BundleError:
        raise
    except (OSError, KeyError, tarfile.TarError, ValueError, TypeError) as exc:
        raise BundleError(f"{archive.name}: not a saved image ({type(exc).__name__}: {exc})") from None


def _normalise(archive: Path, reference: str, out: Path) -> str:
    tags, image = archive_image(archive)
    if tags != [reference]:
        raise BundleError(f"the bundle's image archive is tagged {tags}, not just {reference}: not loaded")
    with tarfile.open(archive) as tar:
        members: dict[str, tarfile.TarInfo] = {}  # built in place: one pass, linear in the members
        for info in tar:
            if info.name in members:
                raise BundleError(f"{archive.name}: {info.name} appears twice")
            if len(members) >= MAX_MEMBERS:
                raise BundleError(f"{archive.name}: more than {MAX_MEMBERS} members: not a saved image")
            members[info.name] = info
        entry = json.loads(_member(tar, "manifest.json", MAX_MANIFEST_BYTES))[0]
        layers = entry.get("Layers") or []
        config = str(entry["Config"])
        if config in layers or "manifest.json" in (config, *layers):
            raise BundleError(f"{archive.name}: its manifest names the config or manifest.json as a layer")
        wanted = list(dict.fromkeys([config, *[str(layer) for layer in layers]]))
        if not all(_safe_name(name) and name in members and members[name].isreg() for name in wanted):
            raise BundleError(f"{archive.name}: its manifest names a file it does not hold as a regular file")
        if sum(members[name].size for name in wanted) > MAX_IMAGE_BYTES:
            raise BundleError(f"{archive.name}: larger than {MAX_IMAGE_BYTES} bytes")
        manifest = json.dumps([{"Config": entry["Config"], "RepoTags": [reference], "Layers": layers}]).encode()
        with tarfile.open(out, "w") as dest:
            info = tarfile.TarInfo("manifest.json")
            info.size = len(manifest)
            dest.addfile(info, io.BytesIO(manifest))
            for name in wanted:
                source = tar.extractfile(members[name])
                if source is None:
                    raise BundleError(f"{archive.name}: {name} cannot be read")
                with source:
                    copy = tarfile.TarInfo(name)
                    copy.size = members[name].size
                    dest.addfile(copy, source)
    return image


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
        result = _build_and_save(run, runtime, env, context, root)
    except BaseException:
        _restore(run, runtime, env, context.reference, previous)  # best effort: the build's own error stands
        raise
    problem = _restore(run, runtime, env, context.reference, previous)
    if problem:
        raise BundleError(problem)
    return result


def _restore(run: Any, runtime: str, env: dict[str, str], reference: str, previous: str | None) -> str | None:
    """This host's own image back under `reference` and the one built for the bundle removed; what
    went wrong, or None. Never raises: a build's own error is the one to report."""
    from src.posture import ee

    try:
        built = ee.image_id(run, runtime, reference, env)
        if previous and built != previous:
            tagged = run([runtime, "tag", previous, reference], env=env)
            if tagged.returncode != 0:  # the built one stays too: nothing of this host's is lost
                return (f"this host's own image {previous} could not be put back under {reference} "
                        f"({(tagged.stderr or '').strip()[-200:]}): `{Path(runtime).name} tag {previous} {reference}`")  # fmt: skip
        if built and built != previous:
            run([runtime, "rmi", built] if previous else [runtime, "rmi", reference], env=env)
    except Exception as exc:  # noqa: BLE001 - reported, never raised over the build's own error
        return f"this host's images under {reference} could not be checked ({type(exc).__name__}: {exc})"
    return None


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
