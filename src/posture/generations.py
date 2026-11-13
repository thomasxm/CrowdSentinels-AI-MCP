"""Generations and rollback (plan §17.8).

Every setup run that converges records a generation when what it converged to differs from the
newest one: the lockfile it installed tools and collections from, and the package version.
`state/generations/` holds:

- `<n>.json`: one generation (number, time, actor, run id, lockfile digest, package version and
  the tool and collection versions it pinned).
- `lock-<sha256>.json`: the lockfile itself, so a generation can be re-applied after the release
  that shipped it is gone. The name is the SHA-256 of the file's bytes, re-checked on every read.
- `pin.json`: present only after `setup --rollback`. While it exists, setup and the runtime use
  the pinned generation's lockfile instead of this release's (tool store slots of every version
  stay installed, so the runtime must be told which one to run). `setup --upgrade` removes it.

`--rollback` is idempotent: it selects the newest generation when this release never converged
(a failed upgrade), else the newest one older than it whose lockfile differs, so running it twice
does not walk further back. Rolling back the code itself is a package matter: a checkout install
checks out the previous release.

Trust: in user mode the home and the checkout belong to the same user, so a pin adds no new
trust. In system mode the root-owned package is the trust root and the home belongs to the
service account, so pins there are never honoured (the entry points set SYSTEM_ENV), setup
removes them, and system mode rolls back by installing the previous release.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from src.posture.errors import ConfigError, PostureError
from src.posture.home import PostureHome
from src.posture.setup.files import atomic_write, read_regular
from src.posture.toolstore.lockfile import Lockfile, load_lockfile

KEPT_GENERATIONS = 10
MAX_LOCK_BYTES = 1024 * 1024
_RECORD = re.compile(r"^([1-9][0-9]{0,8})\.json$")
_LOCK_COPY = re.compile(r"^lock-([0-9a-f]{64})\.json$")
PIN = "pin.json"
SYSTEM_ENV = "CROWDSENTINEL_POSTURE_SYSTEM"  # set by the system-mode entry points


class GenerationError(PostureError, RuntimeError):
    """A generation record, lockfile copy or pin is unreadable or does not match its digest."""


class _Frozen(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Generation(_Frozen):
    generation: int = Field(ge=1)
    created_at: datetime
    actor: str = Field(max_length=256)
    run_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    lockfile_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    package_version: str = Field(max_length=64)
    tools: dict[str, str] = {}
    collections: dict[str, str] = {}

    @property
    def key(self) -> tuple[str, str]:
        return self.lockfile_sha256, self.package_version


class Pin(_Frozen):
    generation: int = Field(ge=1)
    lockfile_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    pinned_at: datetime
    actor: str = Field(max_length=256)

    def same_target(self, other: Pin | None) -> bool:
        return other is not None and (other.generation, other.lockfile_sha256) == (
            self.generation,
            self.lockfile_sha256,
        )


def generations_dir(home: PostureHome) -> Path:
    return home.state_dir / "generations"


def canonical_lock(lock: Lockfile) -> bytes:
    """The bytes a lockfile is stored as; their SHA-256 is the lockfile's digest."""
    return json.dumps(lock.model_dump(mode="json"), sort_keys=True, separators=(",", ":")).encode() + b"\n"


def lock_digest(lock: Lockfile) -> str:
    return hashlib.sha256(canonical_lock(lock)).hexdigest()


def _read(path: Path, max_bytes: int = MAX_LOCK_BYTES) -> bytes | None:
    try:
        return read_regular(path, max_bytes=max_bytes)
    except (OSError, PostureError) as exc:
        raise GenerationError(f"{path}: unreadable ({exc})") from exc


def list_generations(home: PostureHome) -> tuple[Generation, ...]:
    """Every recorded generation, oldest first. A damaged record is an error, never skipped."""
    directory = generations_dir(home)
    if not directory.is_dir():
        return ()
    found = []
    for path in directory.iterdir():
        match = _RECORD.match(path.name)
        if not match:
            continue
        raw = _read(path)
        try:
            record = Generation.model_validate_json(raw or b"")
        except ValidationError as exc:
            raise GenerationError(f"{path}: invalid generation record") from exc
        if record.generation != int(match.group(1)):
            raise GenerationError(f"{path}: records generation {record.generation}")
        found.append(record)
    return tuple(sorted(found, key=lambda record: record.generation))


def read_pin(home: PostureHome) -> Pin | None:
    raw = _read(generations_dir(home) / PIN)
    if raw is None:
        return None
    try:
        return Pin.model_validate_json(raw)
    except ValidationError as exc:
        raise GenerationError(f"{generations_dir(home) / PIN}: invalid pin") from exc


def load_generation_lock(home: PostureHome, digest: str) -> Lockfile:
    path = generations_dir(home) / f"lock-{digest}.json"
    raw = _read(path)
    if raw is None:
        raise GenerationError(f"{path} is missing: that generation can no longer be re-applied")
    if hashlib.sha256(raw).hexdigest() != digest:
        raise GenerationError(f"{path} does not match its digest: refusing to use it")
    try:
        return load_lockfile(text=raw.decode())
    except (ConfigError, UnicodeDecodeError) as exc:
        raise GenerationError(f"{path}: {exc}") from exc


def active_lockfile(
    home: PostureHome, release: Lockfile | None = None, environ: Mapping[str, str] | None = None
) -> Lockfile:
    """The lockfile the runtime uses: the pinned generation's after a rollback, else the release's
    (always the release's in system mode)."""
    pin = read_pin(home) if pins_honoured(environ) else None
    if pin is None:
        return release or load_lockfile()
    return load_generation_lock(home, pin.lockfile_sha256)


def rollback_target(generations: tuple[Generation, ...], release_digest: str) -> Generation | None:
    """Where `--rollback` goes, chosen the same way every time (so a second rollback is a no-op):
    the newest generation when this release never converged (a failed upgrade), else the newest
    one older than it with a different lockfile."""
    if not generations:
        return None
    newest = generations[-1]
    if newest.lockfile_sha256 != release_digest:
        return newest
    older = [g for g in generations[:-1] if g.lockfile_sha256 != newest.lockfile_sha256]
    return older[-1] if older else None


def pins_honoured(environ: Mapping[str, str] | None = None) -> bool:
    """False in system mode, which the entry points mark. There the package, owned by root, is the
    trust root: a pin in the service account's home could name any lockfile, so it is ignored and
    setup removes it. System mode rolls back by installing the previous release."""
    return (os.environ if environ is None else environ).get(SYSTEM_ENV) != "1"


@dataclass(frozen=True)
class LockChoice:
    """What one setup run converges to. `pin` is the pin in force once the run succeeds (None:
    this release's lockfile)."""

    lock: Lockfile
    sha256: str
    pin: Pin | None
    request: str | None = None  # "rollback" | "upgrade" | None
    honour_pins: bool = True


def choose_lock(
    home: PostureHome,
    release: Lockfile,
    request: str | None,
    *,
    now: datetime,
    actor: str,
    honour_pins: bool = True,
) -> LockChoice:
    """The lockfile for this run. ConfigError when a rollback has nothing to go back to, or in
    system mode."""
    release_choice = LockChoice(release, lock_digest(release), None, request, honour_pins)
    if not honour_pins:
        if request == "rollback":
            raise ConfigError(
                "system mode rolls back the package, not a pin: check out the previous release "
                "and run its setup as root"
            )
        return release_choice
    if request == "upgrade":  # leaving any pin, even a damaged one: it is never read
        return release_choice
    current = read_pin(home)
    if request is None:
        if current is None:
            return release_choice
        return LockChoice(load_generation_lock(home, current.lockfile_sha256), current.lockfile_sha256, current)
    target = rollback_target(list_generations(home), release_choice.sha256)
    if target is None:
        raise ConfigError("nothing to roll back to: no earlier generation with a different lockfile")
    lock = load_generation_lock(home, target.lockfile_sha256)
    if current is not None and current.generation == target.generation:
        return LockChoice(lock, target.lockfile_sha256, current, request)
    pin = Pin(generation=target.generation, lockfile_sha256=target.lockfile_sha256, pinned_at=now, actor=actor)
    return LockChoice(lock, target.lockfile_sha256, pin, request)


def record_generation(home: PostureHome, record: Generation, lock: Lockfile) -> None:
    """Store the lockfile copy first, then the record, so a record never names a missing lockfile."""
    directory = generations_dir(home)
    content = canonical_lock(lock)
    if hashlib.sha256(content).hexdigest() != record.lockfile_sha256:
        raise GenerationError("generation record does not match its lockfile")
    copy = directory / f"lock-{record.lockfile_sha256}.json"
    if _read(copy) != content:
        atomic_write(copy, content)
    atomic_write(directory / f"{record.generation}.json", record.model_dump_json(indent=2).encode() + b"\n")


def write_pin(home: PostureHome, pin: Pin | None) -> None:
    path = generations_dir(home) / PIN
    if pin is None:
        path.unlink(missing_ok=True)
    else:
        atomic_write(path, pin.model_dump_json(indent=2).encode() + b"\n")


def prune(home: PostureHome) -> list[Path]:
    """Keep the newest KEPT_GENERATIONS records and the pinned one; drop lockfile copies nothing
    kept refers to. Returns what was removed."""
    generations = list_generations(home)
    pin = read_pin(home)
    keep = {g.generation for g in generations[-KEPT_GENERATIONS:]} | ({pin.generation} if pin else set())
    removed = []
    directory = generations_dir(home)
    for record in generations:
        if record.generation not in keep:
            path = directory / f"{record.generation}.json"
            path.unlink(missing_ok=True)
            removed.append(path)
    wanted = {g.lockfile_sha256 for g in generations if g.generation in keep} | (
        {pin.lockfile_sha256} if pin else set()
    )
    for path in directory.iterdir():
        match = _LOCK_COPY.match(path.name)
        if match and match.group(1) not in wanted:
            path.unlink(missing_ok=True)
            removed.append(path)
    return removed
