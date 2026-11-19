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
link that was not there refuses the call). Runs use `python -I -B`: no user site, no environment
variables, no bytecode written, so the tree stays as built.
"""

from __future__ import annotations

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
    """What an environment must be built from: the requirements lock and the packs, by digest."""
    packs = {pack: store.lock.content[pack].sha256 for pack in (runtime.source, *runtime.data)}
    return {"requirements": _sha256(runtime.requirements), **packs}


def files(root: Path) -> dict[str, str]:
    """Every entry under `root` (but the manifest): a file's SHA-256, a link's target ("-> t");
    anything else is refused."""
    found = {}
    for directory, dirnames, filenames in os.walk(root):
        for name in sorted(dirnames + filenames):
            path = Path(directory) / name
            relative = str(path.relative_to(root))
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode):
                found[relative] = "-> " + os.readlink(path)
            elif stat.S_ISREG(info.st_mode):
                if relative != MANIFEST:
                    found[relative] = _sha256(path)
            elif not stat.S_ISDIR(info.st_mode):
                raise UpstreamRuntimeError(f"{relative}: not a file, directory or link")
        dirnames[:] = [d for d in dirnames if not (Path(directory) / d).is_symlink()]
    return found


def problem(root: Path, runtime: Runtime, store: Any) -> str | None:
    """Why the environment at `root` cannot be used, or None."""
    try:
        recorded = json.loads((root / MANIFEST).read_text())
    except (OSError, ValueError):
        return "not installed (`posture setup` installs it)"
    if recorded.get("wanted") != wanted(runtime, store):
        return "built from another lock (`posture setup` rebuilds it)"
    try:
        current = files(root)
    except (OSError, UpstreamRuntimeError) as exc:
        return f"cannot be checked: {exc}"
    if current != recorded.get("files"):
        changed = sorted({name for name, _ in set(current.items()) ^ set(recorded.get("files", {}).items())})[:3]
        return f"does not match its manifest ({', '.join(changed)}): reinstall with `posture setup`"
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
    """Build the environment in `<root>.new/`, record its manifest, swap it in for `root`."""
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
    (new / MANIFEST).write_text(json.dumps(manifest, sort_keys=True))
    if root.exists():
        root.rename(old)
    new.rename(root)
    if old.exists():
        shutil.rmtree(old)
    return {"files": len(manifest["files"]), "built_from": manifest["wanted"]}


def data_dir(root: Path, pack: str) -> Path:
    """Where a data pack is (the content store extracts its root directory's contents there)."""
    return root / "data" / pack
