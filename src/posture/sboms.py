"""Stored host inventories: each scanner's CycloneDX SBOM of a host plus a record.

`state/sboms/<host id>/`:
- `trivy.cdx.json`: Trivy's SBOM; the inventory gate, and what `trivy sbom` re-matches.
- `grype.cdx.json`: Grype's own SBOM (its embedded matches stripped). It keeps the source
  package data that lets Grype re-match RPM hosts as fully as a scan of the files did.
- `inventory.json`: when and by which run the files were collected, the OS, the package count,
  whether the scan could claim complete coverage, whether each scanner's SBOM re-matches exactly
  what the scan found (`exact`), and each SBOM's sha256. Written last, so a crash leaves the
  previous record, whose hashes then no longer match: such a host is reported damaged and needs
  a new scan, never re-matched against the wrong inventory.

Writers and readers of one host take its lock (`.<host id>.lock` beside the directories); readers
copy the files they verified (`snapshot`), so what a scanner reads is what was checked.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import shutil
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import datetime
from pathlib import Path
from typing import Any

from src.posture.errors import PostureError
from src.posture.home import PostureHome, ensure_private_dir
from src.posture.setup.files import atomic_write

SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,200}")  # a directory name and a findings host id
RECORD = "inventory.json"
MAX_FILE_BYTES = 256 * 1024 * 1024


class SbomError(PostureError, ValueError):
    """A stored inventory is missing, damaged or does not belong to this host."""


@dataclass(frozen=True)
class HostInventory:
    host_id: str
    host_name: str
    collected_at: datetime  # also the observed_at of the scan's findings batches
    run_id: str
    os: str
    packages: int
    complete: bool  # the scan that collected it could claim complete coverage
    files: dict[str, str] = field(default_factory=dict)  # scanner -> sha256 of its SBOM
    exact: dict[str, bool] = field(default_factory=dict)  # scanner -> its SBOM re-matches the scan exactly
    applications: int = 0  # components of the full inventory beyond OS packages (applications.cdx.json)
    applications_complete: bool = False  # that inventory was taken as root and finished: it may retire
    # component count of the last inventory that could judge the host (complete, or held back only
    # because it shrank): the next one is compared with it, whatever scans failed in between
    applications_baseline: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "host_id": self.host_id,
            "host_name": self.host_name,
            "collected_at": self.collected_at.isoformat(),
            "run_id": self.run_id,
            "os": self.os,
            "packages": self.packages,
            "complete": self.complete,
            "files": dict(sorted(self.files.items())),
            "exact": dict(sorted(self.exact.items())),
            "applications": self.applications,
            "applications_complete": self.applications_complete,
            "applications_baseline": self.applications_baseline,
        }

    def retires(self, scanner: str) -> bool:
        """Whether re-matching this scanner's SBOM may retire findings (complete and exact)."""
        return self.complete and self.exact.get(scanner, False)


def _root(home: PostureHome) -> Path:
    return home.state_dir / "sboms"


def host_dir(home: PostureHome, host_id: str) -> Path:
    if not SAFE_ID.fullmatch(host_id) or ".." in host_id:
        raise SbomError(f"host id {host_id!r} cannot name an inventory")
    path = _root(home) / host_id.lower()
    if path.is_symlink():
        raise SbomError(f"{path} is a symlink: posture never follows links in its state")
    return path


def sbom_file(home: PostureHome, host_id: str, scanner: str) -> Path:
    return host_dir(home, host_id) / f"{scanner}.cdx.json"


@contextmanager
def host_lock(home: PostureHome, host_id: str) -> Iterator[None]:
    """Serialise writers and snapshotting readers of one host's inventory."""
    root = ensure_private_dir(_root(home))
    name = host_dir(home, host_id).name
    lock = os.open(root / f".{name}.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield
    finally:
        os.close(lock)


def _read(path: Path) -> bytes:
    """A regular file's bytes, never through a symlink, never more than MAX_FILE_BYTES."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        raise SbomError(f"{path}: {exc.strerror or exc}") from exc
    with os.fdopen(fd, "rb") as handle:
        content = handle.read(MAX_FILE_BYTES + 1)
    if len(content) > MAX_FILE_BYTES:
        raise SbomError(f"{path} is larger than {MAX_FILE_BYTES} bytes")
    return content


def strip_matches(sbom: bytes) -> bytes:
    """Grype writes its matches into its CycloneDX output; the stored inventory keeps components only."""
    try:
        document = json.loads(sbom)
    except ValueError as exc:
        raise SbomError("the SBOM is not JSON") from exc
    if not isinstance(document, dict) or not isinstance(document.get("components"), list):
        raise SbomError("the SBOM has no component list")
    document.pop("vulnerabilities", None)
    return json.dumps(document, sort_keys=True).encode()


def save(home: PostureHome, record: HostInventory, sboms: dict[str, bytes]) -> HostInventory:
    """Replace a host's inventory: SBOMs first, the record last. Files of scanners that did not
    produce one this time are removed, so the record and the files always describe one scan."""
    files = {scanner: hashlib.sha256(content).hexdigest() for scanner, content in sboms.items()}
    final = replace(record, files=files, exact={s: record.exact.get(s, False) for s in files})
    with host_lock(home, record.host_id):
        directory = host_dir(home, record.host_id)
        for scanner, content in sboms.items():
            atomic_write(directory / f"{scanner}.cdx.json", content)
        atomic_write(directory / RECORD, json.dumps(final.to_dict(), sort_keys=True, indent=1).encode())
        for stale in directory.glob("*.cdx.json"):
            if stale.name.removesuffix(".cdx.json") not in files:
                stale.unlink(missing_ok=True)
    return final


def forget(home: PostureHome, host_id: str) -> None:
    """Drop a host's inventory (a scan that could not store its own must not leave an older one
    to be re-matched as if it were current)."""
    with host_lock(home, host_id):
        shutil.rmtree(host_dir(home, host_id), ignore_errors=True)


def _record(path: Path) -> HostInventory:
    try:
        data = json.loads(_read(path))
        return HostInventory(
            host_id=str(data["host_id"]),
            host_name=str(data["host_name"]),
            collected_at=datetime.fromisoformat(data["collected_at"]),
            run_id=str(data["run_id"]),
            os=str(data["os"]),
            packages=int(data["packages"]),
            complete=bool(data["complete"]),
            files={str(k): str(v) for k, v in dict(data["files"]).items()},
            exact={str(k): v is True for k, v in dict(data.get("exact") or {}).items()},
            applications=int(data.get("applications") or 0),
            applications_complete=data.get("applications_complete") is True,
            applications_baseline=max(0, int(data.get("applications_baseline") or 0)),
        )
    except (SbomError, ValueError, KeyError, TypeError) as exc:
        raise SbomError(f"{path}: unreadable inventory record ({type(exc).__name__})") from exc


def load(home: PostureHome, host_id: str) -> HostInventory | None:
    """The host's inventory record, or None if it was never scanned. Does not check the files."""
    path = host_dir(home, host_id) / RECORD
    if not path.exists():
        return None
    record = _record(path)
    if record.host_id.lower() != host_id.lower():
        raise SbomError(f"{path}: the record is for {record.host_id!r}")
    return record


def snapshot(
    home: PostureHome, host_id: str, scanners: tuple[str, ...], into: Path
) -> tuple[HostInventory, dict[str, Path | str]]:
    """Under the host's lock: its current record, and for each scanner either a private copy of
    its SBOM, checked against the record's sha256, or why there is none."""
    with host_lock(home, host_id):
        record = load(home, host_id)
        if record is None:
            raise SbomError(f"no stored inventory for {host_id}")
        copies: dict[str, Path | str] = {}
        for scanner in scanners:
            expected = record.files.get(scanner)
            if expected is None:
                copies[scanner] = f"no {scanner} SBOM in the last scan of {record.host_name}"
                continue
            source = sbom_file(home, record.host_id, scanner)
            content = _read(source)
            if hashlib.sha256(content).hexdigest() != expected:
                copies[scanner] = (
                    f"{source} does not match its inventory record (damaged or replaced): scan the host again"
                )
                continue
            copy = into / f"{record.host_id.lower()}.{scanner}.cdx.json"
            copy.write_bytes(content)
            copies[scanner] = copy
    return record, copies


def all_records(home: PostureHome) -> tuple[list[HostInventory], list[str]]:
    """Every stored inventory, and the problems of those that could not be used."""
    root = _root(home)
    records, problems = [], []
    if root.exists() and not os.access(root, os.R_OK | os.X_OK):
        return [], [f"{root}: not readable by this user: no inventory can be re-matched"]
    for path in sorted(root.glob(f"*/{RECORD}")) if root.is_dir() else []:
        try:
            record = _record(path)
        except SbomError as exc:
            problems.append(str(exc))
            continue
        if path.parent.is_symlink() or path.parent.name != record.host_id.lower():
            problems.append(f"{path}: not the record of {path.parent.name!r} (moved or copied): ignored")
            continue
        records.append(record)
    return records, problems
