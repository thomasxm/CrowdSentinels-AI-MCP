"""File handling for the setup engine: atomic writes, setup-owned versus operator-owned
files, and managed blocks inside files that others also edit.

- Writes go to a temp file in the target directory, are fsync'd, get their mode before the
  rename, then `os.replace` the target. A killed run never leaves a truncated file.
- A file setup wrote, and nobody has edited since, may be rewritten (after a backup). A file the
  operator wrote or edited is never rewritten: the new content lands next to it as `<file>.new`
  and the step reports a manual action with the diff.
- Nothing here follows a symlink: a link where a file belongs is refused.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from src.posture.errors import PostureError
from src.posture.home import ensure_private_dir

STATE_VERSION = 1
MAX_MANAGED_BYTES = 4 * 1024 * 1024  # config files and the like; anything bigger is not ours
KEPT_DIGESTS = 20  # digests remembered per file: enough to cover interrupted runs and recent history


class UnsafeFileError(PostureError, RuntimeError):
    """A path setup manages is a symlink, not a regular file, or owned by someone else."""


def sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def read_regular(path: Path, max_bytes: int = MAX_MANAGED_BYTES, owner: int | None = None) -> bytes | None:
    """Content of a regular file owned by `owner` (default: us), None if absent. Never follows a
    symlink."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if path.is_symlink():
            raise UnsafeFileError(f"{path} is a symlink: setup never writes through links") from exc
        raise
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):  # checked before wrapping: a directory cannot be wrapped, and the fd is closed
        os.close(fd)
        raise UnsafeFileError(f"{path} is not a regular file")
    with os.fdopen(fd, "rb") as handle:
        if info.st_uid != (os.geteuid() if owner is None else owner):
            raise UnsafeFileError(f"{path} is owned by uid {info.st_uid}, not by the posture user")
        if info.st_size > max_bytes:
            raise UnsafeFileError(f"{path} is larger than {max_bytes} bytes")
        return handle.read()


TEMP_SUFFIX = ".part"
_TEMP_NAME = re.compile(r"^\..+\.[a-z0-9_]{8}\.part$")  # what atomic_write's mkstemp names look like


_LEDGER_TEMP_NAME = re.compile(r"^\..+\.[a-z0-9_]{8}\.tmp$")  # scope import and the ledger head


def is_setup_temp(name: str) -> bool:
    """Whether `name` is one of atomic_write's temp files. Only setup writes them, under its run
    lock, so a lock holder that finds one knows a killed run left it behind."""
    return bool(_TEMP_NAME.match(name))


def is_ledger_temp(name: str) -> bool:
    """Whether `name` is a temp file of the scope import or the ledger head. Both are written only
    under the ledger lock, so one found while holding that lock was left by a killed process."""
    return bool(_LEDGER_TEMP_NAME.match(name))


def atomic_write(path: Path, content: bytes, mode: int = 0o600) -> None:
    ensure_private_dir(path.parent)
    if path.is_symlink():
        raise UnsafeFileError(f"{path} is a symlink: setup never writes through links")
    fd, temp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=TEMP_SUFFIX)
    try:
        with os.fdopen(fd, "wb") as handle:
            os.fchmod(handle.fileno(), mode)
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, path)
    except BaseException:
        Path(temp_name).unlink(missing_ok=True)
        raise
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def _diff_lines(data: bytes) -> list[str]:
    text = data.decode("utf-8", errors="replace")
    return text[:-1].split("\n") if text.endswith("\n") else (text.split("\n") if text else [])


def text_diff(old: bytes, new: bytes, name: str) -> str:
    """A unified diff, one line per line (split on newlines only), whether or not either side
    ends with a newline; a change in the final newline alone is said, not hidden."""
    head = [f"--- {name} (installed)", f"+++ {name} (setup)"]
    lines = list(difflib.unified_diff(_diff_lines(old), _diff_lines(new), head[0][4:], head[1][4:], lineterm=""))
    if old and new and old.endswith(b"\n") != new.endswith(b"\n"):
        change = "removed" if old.endswith(b"\n") else "added"
        lines = (lines or head) + [f"\\ final newline {change} by setup"]
    return "\n".join(lines) + "\n" if lines else ""


class SetupState:
    """`state/setup-state.json`: digests of the content setup wrote to each file, so a later run
    can tell setup's own content from operator edits. A digest is recorded *before* the write, and
    the last few are kept, so a run killed between the two steps still recognises either version.
    A missing or unreadable state means "setup wrote nothing", which errs towards keeping files
    (operator-owned) rather than rewriting them."""

    def __init__(self, path: Path, *, writable: bool) -> None:
        self._path = path
        self._writable = writable

    def _load(self) -> dict[str, Any]:
        try:
            raw = read_regular(self._path)
            data = json.loads(raw) if raw is not None else {}
        except (OSError, ValueError, PostureError):
            return {}
        if not isinstance(data, dict) or data.get("setup_state_version") != STATE_VERSION:
            return {}
        return data

    def _digests(self, data: dict[str, Any], path: Path) -> list[str]:
        managed = data.get("managed_files")
        found = managed.get(str(path)) if isinstance(managed, dict) else None
        return [d for d in found if isinstance(d, str)] if isinstance(found, list) else []

    def written_by_setup(self, path: Path, digest: str) -> bool:
        return digest in self._digests(self._load(), path)

    def record(self, path: Path, digest: str) -> None:
        if not self._writable:
            raise PostureError("setup state is read-only in check mode")
        data = self._load()
        found = data.get("managed_files")
        managed = found if isinstance(found, dict) else {}
        kept = [d for d in self._digests(data, path) if d != digest][-(KEPT_DIGESTS - 1) :]
        digests = [*kept, digest]
        updated = {"setup_state_version": STATE_VERSION, "managed_files": {**managed, str(path): digests}}
        atomic_write(self._path, json.dumps(updated, indent=2, sort_keys=True).encode() + b"\n")


@dataclass(frozen=True)
class ManagedPlan:
    """What to do with one managed file: action is create, update, write_new or review."""

    action: str
    path: Path
    diff: str | None = None


def plan_managed(state: SetupState, path: Path, content: bytes) -> tuple[ManagedPlan, ...]:
    current = read_regular(path)
    if current == content:
        return ()
    if current is None:
        return (ManagedPlan("create", path),)
    diff = text_diff(current, content, path.name)
    if state.written_by_setup(path, sha256(current)):
        return (ManagedPlan("update", path, diff),)
    new_path = path.with_name(path.name + ".new")
    review = ManagedPlan("review", new_path, diff)
    if read_regular(new_path) == content:
        return (review,)
    return (ManagedPlan("write_new", new_path), review)


def write_managed(state: SetupState, path: Path, content: bytes, backups: Path, mode: int = 0o600) -> None:
    """Create or rewrite a setup-owned file, backing up the previous content first. The new digest
    is recorded before the write, so an interrupted run never orphans setup's own content."""
    previous = read_regular(path)
    if previous is not None:
        atomic_write(ensure_private_dir(backups) / path.name, previous)
    state.record(path, sha256(content))
    atomic_write(path, content, mode)


def replace_block(text: str, begin: str, end: str, body: str) -> str:
    """`text` with the lines between the `begin` and `end` marker lines replaced by `body` (the
    block is appended if absent). Lines outside the markers are kept exactly."""
    lines = text.splitlines(keepends=True)
    block = [begin + "\n", *(line + "\n" for line in body.splitlines()), end + "\n"]
    starts = [i for i, line in enumerate(lines) if line.rstrip("\r\n") == begin]
    ends = [i for i, line in enumerate(lines) if line.rstrip("\r\n") == end]
    if len(starts) > 1 or len(ends) > 1 or (starts and ends and ends[0] < starts[0]) or len(starts) != len(ends):
        raise UnsafeFileError(f"managed block markers are damaged ({begin!r}); fix the file by hand")
    if starts:
        return "".join(lines[: starts[0]] + block + lines[ends[0] + 1 :])
    prefix = "".join(lines)
    return prefix + ("" if not prefix or prefix.endswith("\n") else "\n") + "".join(block)
