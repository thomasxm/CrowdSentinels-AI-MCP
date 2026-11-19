"""Python environments for upstreams that ship no binary (the `cac` preset: ComplianceAsCode
content-mcp).

An environment lives in `<home>/upstreams/<name>/runtime/`:
- `venv/`: a virtual environment with posture's Python, its packages installed by pip with
  `--require-hashes --only-binary=:all: --no-deps` from posture's lock
  (`setup/requirements-content-mcp.lock.txt`), the server itself from its pinned source
  (a content pack, hash-checked by the content store) with `--no-index --no-build-isolation`;
- `data/<content id>/`: the pinned content the server reads, extracted by the content store;
- `MANIFEST.json`: what it was built from (the lock's digest, the packs' digests) and the
  SHA-256 of every file.

It is built in `runtime.new/` and swapped in whole; posture checks the manifest against the
lock and every file against the manifest before each start (a changed file, an extra one or a
link that was not there refuses the call). The manifest's own SHA-256 is kept next to the tree
(`runtime.manifest.sha256`) and in the ledger entry of the install. This detects drift and
accidents; code running as the posture user could change posture itself, so it is out of scope. Runs use `python -I -B`: no user site, no environment
variables, no bytecode written, so the tree stays as built.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from src.posture.errors import PostureError

SETUP = Path(__file__).resolve().parent / "setup"
MANIFEST = "MANIFEST.json"
INSTALL_TIMEOUT = 900


class UpstreamRuntimeError(PostureError):
    """An upstream environment is missing, outdated, or does not match its manifest."""


@dataclass(frozen=True)
class Runtime:
    requirements: Path  # hash-pinned
    source: str  # the content pack holding the server's source
    data: tuple[str, ...]  # content packs extracted under data/
    module: str  # run as `python -I -B -m <module>`


RUNTIMES = {
    "content-mcp": Runtime(SETUP / "requirements-content-mcp.lock.txt", "content-mcp", ("ssg-source",), "content_agent")
}


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:  # noqa: PTH123
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def wanted(runtime: Runtime, store: Any) -> dict[str, str]:
    """What an environment must be built from: the requirements lock, the packs, and the Python it
    is based on (its version and binary; a changed base Python means a rebuild)."""
    packs = {pack: store.lock.content[pack].sha256 for pack in (runtime.source, *runtime.data)}
    base = os.path.realpath(getattr(sys, "_base_executable", sys.executable))
    return {"requirements": _sha256(runtime.requirements), **packs, "python": sys.version.split()[0],
            "python_sha256": _sha256(Path(base))}  # fmt: skip


def _entries(root: Path) -> list[tuple[str, Path, os.stat_result]]:
    """Every entry under `root` but the manifest, by lstat (links are entries, never followed)."""
    found = []
    for directory, dirnames, filenames in os.walk(root):
        for name in sorted(dirnames + filenames):
            path = Path(directory) / name
            relative = str(path.relative_to(root))
            if relative != MANIFEST:
                found.append((relative, path, path.lstat()))
        dirnames[:] = [d for d in dirnames if not (Path(directory) / d).is_symlink()]
    return found


def files(root: Path) -> dict[str, str]:
    """Every entry under `root` (but the manifest): a file's SHA-256 and mode, a directory's mode,
    a link's target ("-> t"); anything else is refused."""
    found = {}
    for relative, path, info in _entries(root):
        mode = f"{stat.S_IMODE(info.st_mode):o}"
        if stat.S_ISLNK(info.st_mode):
            found[relative] = "-> " + os.readlink(path)
        elif stat.S_ISREG(info.st_mode):
            found[relative] = f"{_sha256(path)} {mode}"
        elif stat.S_ISDIR(info.st_mode):
            found[relative] = f"d {mode}"
        else:
            raise UpstreamRuntimeError(f"{relative}: not a file, directory or link")
    return found


def _signatures(root: Path) -> dict[str, tuple[int, ...]]:
    """What a later stat pass compares (userspace cannot set a file's ctime back)."""
    return {rel: (i.st_mode, i.st_size, i.st_mtime_ns, i.st_ctime_ns, i.st_ino) for rel, _p, i in _entries(root)}


_VERIFIED: dict[str, tuple[str, dict[str, tuple[int, ...]]]] = {}  # root -> (manifest digest, signatures)


def digest_file(root: Path) -> Path:
    """The manifest's SHA-256, kept outside the tree it describes."""
    return root.with_name(root.name + ".manifest.sha256")


def problem(root: Path, runtime: Runtime, store: Any) -> str | None:
    """Why the environment at `root` cannot be used, or None. A full check hashes every file; in a
    long-running server a later check of the same tree is a stat pass while nothing changed."""
    for directory in (root, root / "venv", root / "data"):
        if directory.is_symlink() or not directory.is_dir():
            return "not installed (`posture setup` installs it)"
    try:
        raw = (root / MANIFEST).read_bytes()
        recorded = json.loads(raw)
        expected = digest_file(root).read_text().strip()
    except (OSError, ValueError):
        return "not installed (`posture setup` installs it)"
    digest = hashlib.sha256(raw).hexdigest()
    if digest != expected:
        return "does not match its recorded manifest: reinstall with `posture setup`"
    if recorded.get("wanted") != wanted(runtime, store):
        return "built from another lock or Python (`posture setup` rebuilds it)"
    try:
        signatures = _signatures(root)
        if _VERIFIED.get(str(root)) == (digest, signatures):
            return None
        current = files(root)
    except (OSError, UpstreamRuntimeError) as exc:
        return f"cannot be checked: {exc}"
    if current != recorded.get("files"):
        changed = sorted({name for name, _ in set(current.items()) ^ set(recorded.get("files", {}).items())})[:3]
        return f"does not match its manifest ({', '.join(changed)}): reinstall with `posture setup`"
    _VERIFIED[str(root)] = (digest, signatures)
    return None


def _run(argv: list[str], what: str) -> None:
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "PIP_DISABLE_PIP_VERSION_CHECK": "1"}
    try:
        result = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=INSTALL_TIMEOUT, check=False)  # noqa: S603
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise UpstreamRuntimeError(f"{what} failed: {type(exc).__name__}") from exc
    if result.returncode != 0:
        tail = " ".join((result.stderr or result.stdout).split()[-40:])
        raise UpstreamRuntimeError(f"{what} failed (exit {result.returncode}): {tail}")


def install(root: Path, runtime: Runtime, store: Any, index_url: str | None = None) -> dict[str, Any]:
    """Build the environment in `<root>.new/`, record its manifest, swap it in for `root`; one
    install at a time."""
    lock = os.open(root.with_name(".runtime.lock"), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        return _install(root, runtime, store, index_url)
    finally:
        os.close(lock)


def _install(root: Path, runtime: Runtime, store: Any, index_url: str | None) -> dict[str, Any]:
    new, old = root.with_name(root.name + ".new"), root.with_name(root.name + ".old")
    for leftover in (new, old):
        if leftover.exists() or leftover.is_symlink():
            shutil.rmtree(leftover)
    new.mkdir(mode=0o700)
    for pack in (runtime.source, *runtime.data):
        store.install(pack)  # from upstream or the mirror, checked against the lock (a no-op when present)
    python = new / "venv" / "bin" / "python"
    _run([sys.executable, "-I", "-m", "venv", str(new / "venv")], "creating the environment")
    pip = [str(python), "-I", "-m", "pip", "install", "--isolated", "--no-input", "--no-deps", "--no-cache-dir"]
    index = ["--index-url", index_url] if index_url else []
    _run(
        [*pip, *index, "--require-hashes", "--only-binary=:all:", "-r", str(runtime.requirements)],
        "installing the packages",
    )
    source = store.materialize(runtime.source, new / "src")
    _run(
        [*pip, "--no-index", "--no-build-isolation", str(source)], "installing the server"
    )  # the pack's root, extracted
    shutil.rmtree(new / "src")
    for pack in runtime.data:
        store.materialize(pack, new / "data")
    manifest = {"wanted": wanted(runtime, store), "files": files(new)}
    raw = json.dumps(manifest, sort_keys=True).encode()
    (new / MANIFEST).write_bytes(raw)
    if root.exists():
        root.rename(old)
    new.rename(root)
    digest_file(root).write_text(hashlib.sha256(raw).hexdigest() + "\n")
    if old.exists():
        shutil.rmtree(old)
    return {"files": len(manifest["files"]), "built_from": manifest["wanted"],
            "manifest_sha256": hashlib.sha256(raw).hexdigest()}  # fmt: skip


def data_dir(root: Path, pack: str) -> Path:
    """Where a data pack is (the content store extracts its root directory's contents there)."""
    return root / "data" / pack
