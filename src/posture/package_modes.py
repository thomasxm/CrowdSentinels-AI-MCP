"""What a Debian or Ubuntu package itself sets on its files: their modes, read from the package file.

dpkg's database records each package file's checksum but not its mode, so a SUID bit added to a
packaged program, or a package file made writable by every account, cannot be judged from it
(RPM records modes, and `rpm -V` says when one changed). The package file (.deb) carries every
file's mode. For the few packages that own a flagged file, the controller fetches the installed
version's .deb over HTTPS and reads its file list: nothing in it is run or unpacked as a program.

Trust: a host decides nothing about where packages come from or what they say.
- Sources: only the distribution's own archives and the archives the configuration names
  (`data_sources.package_archives`: an internal mirror), never an address a host gives.
- Before a package is read at all, its SHA-256 must equal the one the host's apt lists give
  (apt took it from the archive's signed index). A host without apt lists gets the distribution's
  official copy, and that is used only when its files' checksums equal the ones the host's
  package database recorded at install. Its control file must name the same package, version and
  architecture.
- The result is kept per package build (state/package-modes/<package>_<version>_<arch>_<sha256>):
  a host is judged by an entry only when its own facts (the SHA-256, or the recorded checksums)
  match that entry. One host's answers never vouch for another host's.
- Every step is bounded (download, decompression size and time, member counts and sizes, packages
  and seconds per host), and any failure is a reason, never an exception the scan stops on.
"""

from __future__ import annotations

import bz2
import gzip
import hashlib
import io
import json
import lzma
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
import zlib
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any

from src.posture.home import PostureHome, ensure_private_dir
from src.posture.setup.files import atomic_write
from src.shared.download import DownloadError, download

MAX_PACKAGE_BYTES = 256 * 1024 * 1024
MAX_DATA_BYTES = 512 * 1024 * 1024  # the file system inside, uncompressed
MAX_CONTROL_BYTES = 4 * 1024 * 1024
MAX_MEMBERS = 200_000
MAX_CHECKSUM_MEMBER = 64 * 1024 * 1024  # larger files are not checksummed (so cannot confirm a package)
MAX_PACKAGES_PER_HOST = 64
HOST_SECONDS = 600  # all of one host's package reading
DOWNLOAD_SECONDS = 120
DECOMPRESS_SECONDS = 180
CACHE_VERSION = 3  # 3: per package build, with each file's checksum
OFFICIAL = {
    "ubuntu": ("https://archive.ubuntu.com/ubuntu", "https://security.ubuntu.com/ubuntu",
               "https://ports.ubuntu.com/ubuntu-ports"),
    "debian": ("https://deb.debian.org/debian", "https://deb.debian.org/debian-security"),
}  # fmt: skip
BY_NAME = {"ubuntu": "https://launchpad.net/ubuntu/+archive/primary/+files/{name}"}  # any published version
_NAME = re.compile(r"[a-z0-9][a-z0-9+.-]{0,127}")
_VERSION = re.compile(r"[0-9][A-Za-z0-9.+~:-]{0,127}")
_ARCH = re.compile(r"[a-z0-9-]{1,32}")
_POOL = re.compile(r"pool/(?!.*\.\.)[A-Za-z0-9._+/-]{1,400}\.deb")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_MD5 = re.compile(r"[0-9a-f]{32}")
# what a package's own install script sets on a file: `chmod 2755 /usr/bin/x`, `chmod g+s /x`,
# `dpkg-statoverride --update --add root group 4754 /x` (commented-out lines are not read)
_SCRIPT_CHMOD = re.compile(r"\bchmod\s+(?:-[a-zA-Z]+\s+)*(0?[0-7]{3,4}|[ugoa]*[+=][rwxXst]+)\s+(/[^\s;&|'\"]+)")
_SCRIPT_OVERRIDE = re.compile(r"\bdpkg-statoverride\b[^\n]*?--add\s+\S+\s+\S+\s+(0?[0-7]{3,4})\s+(/[^\s;&|'\"]+)")
_ROOT_URL = re.compile(r"https://[A-Za-z0-9.-]{1,253}(?::\d{1,5})?(?:/[A-Za-z0-9._~+/-]{0,400})?")
_READ_ERRORS = (PermissionError, OSError, EOFError, ValueError, tarfile.TarError, lzma.LZMAError, zlib.error,
                subprocess.SubprocessError, UnicodeError, KeyError, IndexError)  # fmt: skip


class PackageError(Exception):
    """This package's modes could not be read (the reason is safe to show)."""


@dataclass(frozen=True)
class Facts:
    """What the host says about one installed package (all of it untrusted until verified)."""

    name: str
    version: str
    arch: str
    filename: str = ""  # pool path, from the host's apt lists
    sha256: str = ""  # of the .deb, from the host's apt lists
    md5: dict[str, str] = field(default_factory=dict)  # path -> checksum dpkg recorded at install

    def key(self) -> str:
        return f"{self.name}_{self.version.replace(':', '%3a')}_{self.arch}"

    def deb_name(self) -> str:
        return f"{self.name}_{self.version.split(':', 1)[-1]}_{self.arch}.deb"

    def valid(self) -> bool:
        return bool(_NAME.fullmatch(self.name) and _VERSION.fullmatch(self.version) and _ARCH.fullmatch(self.arch)
                    and (not self.filename or _POOL.fullmatch(self.filename))
                    and (not self.sha256 or _SHA256.fullmatch(self.sha256)))  # fmt: skip


@dataclass(frozen=True)
class Read:
    """One package build, read: its SHA-256, {path: mode}, {path: md5} of its regular files."""

    sha256: str
    modes: dict[str, int]
    md5: dict[str, str]

    def matches(self, facts: Facts, flagged: set[str]) -> bool:
        """Whether this build is the one the host has: the same SHA-256, or the same checksums of
        every flagged file the host recorded (at least one)."""
        if facts.sha256:
            return facts.sha256 == self.sha256
        wanted = {p: m for p, m in facts.md5.items() if p in flagged and _MD5.fullmatch(m)}
        return bool(wanted) and all(self.md5.get(p) == m for p, m in wanted.items())


def _cache_dir(home: PostureHome) -> Path:
    return home.state_dir / "package-modes"


def _load(path: Path) -> Read | None:
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("version") != CACHE_VERSION:
        return None
    modes, md5, sha256 = data.get("modes"), data.get("md5"), data.get("sha256")
    if not (
        isinstance(modes, dict) and isinstance(md5, dict) and isinstance(sha256, str) and _SHA256.fullmatch(sha256)
    ):
        return None
    return Read(sha256, {str(p): int(m) for p, m in modes.items() if isinstance(m, int)},
                {str(p): str(m) for p, m in md5.items()})  # fmt: skip


def _cached(home: PostureHome, facts: Facts, flagged: set[str]) -> Read | None:
    """A kept reading of this exact build, when the host's facts match it."""
    folder = _cache_dir(home)
    paths = (
        [folder / f"{facts.key()}_{facts.sha256}.json"]
        if facts.sha256
        else sorted(folder.glob(f"{facts.key()}_*.json"))
    )
    for path in paths[:16]:
        found = _load(path)
        if found is not None and found.matches(facts, flagged):
            return found
    return None


def _candidates(facts: Facts, distro: str, archives: list[str]) -> list[str]:
    """The addresses to try: the configured archives, then the distribution's own (HTTPS only)."""
    roots = [a.rstrip("/") for a in archives if _ROOT_URL.fullmatch(a)]
    roots += [r for r in OFFICIAL.get(distro, ()) if r not in roots]
    urls = [f"{root}/{facts.filename}" for root in roots if facts.filename]
    if distro in BY_NAME:
        urls.append(BY_NAME[distro].format(name=facts.deb_name()))
    return list(dict.fromkeys(urls))


def _members(handle: IO[bytes], size: int) -> dict[str, tuple[int, int]]:
    """The ar archive's members: name -> (offset, size). Malformed headers stop it, never loop."""
    if handle.read(8) != b"!<arch>\n":
        raise PackageError("not a Debian package")
    found: dict[str, tuple[int, int]] = {}
    offset = 8
    while offset + 60 <= size and len(found) < 16:
        handle.seek(offset)
        header = handle.read(60)
        field_text = header[48:58].decode("ascii", "replace").strip()
        if len(header) < 60 or header[58:60] != b"`\n" or not field_text.isdigit():
            raise PackageError("a malformed Debian package")
        length = int(field_text)
        if offset + 60 + length > size:
            raise PackageError("a cut Debian package")
        found[header[:16].decode("ascii", "replace").strip().rstrip("/")] = (offset + 60, length)
        offset += 60 + length + (length % 2)
    return found


def _copy(source: IO[bytes] | io.BufferedIOBase, out: IO[bytes], limit: int, deadline: float) -> None:
    total = 0
    while chunk := source.read(1 << 20):
        total += len(chunk)
        if total > limit:
            raise PackageError("a package member is larger than posture reads")
        if time.monotonic() > deadline:
            raise PackageError("a package took too long to read")
        out.write(chunk)


def _decompressed(raw: Path, name: str, scratch: Path, limit: int) -> Path:
    """A member (data.tar.*, control.tar.*) as a plain tar file in `scratch`, bounded in size and time."""
    target, deadline = scratch / f"{name.split('.', 1)[0]}.tar", time.monotonic() + DECOMPRESS_SECONDS
    if name.endswith(".zst"):
        if not shutil.which("zstd"):
            raise PackageError("the package is compressed with zstd and the controller has no zstd program")
        process = subprocess.Popen(["zstd", "-dcq", "--", str(raw)], stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)  # fmt: skip
        try:
            with target.open("wb") as out:
                _copy(process.stdout, out, limit, deadline)  # type: ignore[arg-type]
            if process.wait(timeout=max(1.0, deadline - time.monotonic())) != 0:
                raise PackageError("the package's file list could not be decompressed")
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
        return target
    openers: dict[str, Callable[..., io.BufferedIOBase]] = {".gz": gzip.open, ".xz": lzma.open, ".bz2": bz2.open}
    opener = openers.get(Path(name).suffix)
    if opener is None and not name.endswith(".tar"):
        raise PackageError(f"unknown package compression ({name[:40]})")
    with opener(raw, "rb") if opener else raw.open("rb") as source, target.open("wb") as out:
        _copy(source, out, limit, deadline)
    return target


def _extract(handle: IO[bytes], members: dict[str, tuple[int, int]], name: str, scratch: Path, limit: int) -> Path:
    offset, length = members[name]
    raw = scratch / f"{name.split('.', 1)[0]}.raw"
    handle.seek(offset)
    with raw.open("wb") as out:
        left = length
        while left > 0 and (chunk := handle.read(min(left, 1 << 20))):
            out.write(chunk)
            left -= len(chunk)
    return _decompressed(raw, name, scratch, limit)


_SCOPES = {"u": (0o4000, 0o400, 0o200, 0o100), "g": (0o2000, 0o040, 0o020, 0o010), "o": (0, 0o004, 0o002, 0o001)}


def _bits(mode: str) -> int:
    """The bits a chmod argument may set (numeric: all of them; symbolic such as g+s or o+w)."""
    if mode.isdigit():
        return int(mode, 8)
    who, _, what = re.split(r"([+=])", mode, maxsplit=1)
    bits = 0
    for scope in (who or "a").replace("a", "ugo"):
        setid, read, write, execute = _SCOPES[scope]
        bits |= (setid if "s" in what else 0) | (read if "r" in what else 0) | (write if "w" in what else 0)
        bits |= execute if "x" in what or "X" in what else 0
    return bits


def _control(control_tar: Path) -> tuple[dict[str, str], dict[str, int]]:
    """(the control file's fields, {path: mode bits} the install scripts set)."""
    fields: dict[str, str] = {}
    scripted: dict[str, int] = {}
    with tarfile.open(control_tar, "r:") as archive:
        for count, member in enumerate(archive):
            if count > 64:
                break
            name = member.name.removeprefix("./")
            if not member.isfile() or member.size > MAX_CONTROL_BYTES or name not in ("control", "postinst", "preinst"):
                continue
            extracted = archive.extractfile(member)
            text = extracted.read().decode("utf-8", "replace") if extracted else ""
            if name == "control":
                fields = {
                    k.strip(): v.strip() for k, _, v in (line.partition(":") for line in text.splitlines()[:200]) if v
                }
                continue
            live = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
            for mode, path in _SCRIPT_CHMOD.findall(live) + _SCRIPT_OVERRIDE.findall(live):
                scripted[path] = scripted.get(path, 0) | _bits(mode)
    return fields, scripted


def read_modes(deb: Path, scratch: Path) -> tuple[dict[str, str], dict[str, int], dict[str, str]]:
    """(control fields, {path: mode} of every file and directory with the set-id and write bits its
    install scripts add, {path: md5} of its regular files up to MAX_CHECKSUM_MEMBER)."""
    size = deb.stat().st_size
    scratch = ensure_private_dir(scratch)
    with deb.open("rb") as handle:
        members = _members(handle, size)
        data = next((n for n in members if n.startswith("data.tar")), None)
        control = next((n for n in members if n.startswith("control.tar")), None)
        if data is None or control is None:
            raise PackageError("the package has no file system or no control file")
        fields, scripted = _control(_extract(handle, members, control, scratch, MAX_CONTROL_BYTES))
        tar_path = _extract(handle, members, data, scratch, MAX_DATA_BYTES)
    modes: dict[str, int] = {}
    md5: dict[str, str] = {}
    with tarfile.open(tar_path, "r:") as archive:
        for count, member in enumerate(archive):
            if count >= MAX_MEMBERS:
                raise PackageError("the package lists more files than posture reads")
            # what was read is not kept: one entry at a time (TarFile.members, which typeshed leaves out)
            archive.members = []  # type: ignore[attr-defined]
            path = "/" + member.name.removeprefix("./").lstrip("/")
            if member.isfile() or member.isdir():
                modes[path.rstrip("/") or "/"] = member.mode & 0o7777
            if member.isfile() and member.size <= MAX_CHECKSUM_MEMBER and (extracted := archive.extractfile(member)):
                digest = hashlib.md5(usedforsecurity=False)
                while chunk := extracted.read(1 << 20):
                    digest.update(chunk)
                md5[path] = digest.hexdigest()
    for path, bits in scripted.items():  # what the scripts may set is the package's too (either state)
        if path in modes:
            modes[path] |= bits & 0o7777
    return fields, modes, md5


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def _same_package(fields: dict[str, str], facts: Facts) -> bool:
    version = fields.get("Version", "")
    return (
        fields.get("Package") == facts.name
        and version == facts.version
        and fields.get("Architecture") in (facts.arch, "all")
    )


def _fetch_one(url: str, facts: Facts, flagged: set[str], scratch: Path, ca_bundle: str | None,
               seconds: float = DOWNLOAD_SECONDS) -> Read:  # fmt: skip
    deb = scratch / "package.deb"
    download(url, deb, max_bytes=MAX_PACKAGE_BYTES, timeout=max(1, int(seconds)), ca_bundle=ca_bundle)
    sha256 = _sha256(deb)
    if facts.sha256 and sha256 != facts.sha256:  # checked before anything in it is read
        raise PackageError("not the installed package (its SHA-256 differs)")
    fields, modes, md5 = read_modes(deb, scratch / "work")
    if not _same_package(fields, facts):
        raise PackageError("the package file names another package or version")
    found = Read(sha256, modes, md5)
    if not found.matches(facts, flagged):
        raise PackageError("not the installed package (its files' checksums differ)")
    return found


def modes(home: PostureHome, facts: Facts, distro: str, archives: list[str], flagged: set[str],
          ca_bundle: str | None = None, deadline: float | None = None) -> dict[str, int]:  # fmt: skip
    """{path: mode} the installed build of this package sets. Raises PackageError."""
    if not facts.valid():
        raise PackageError("the host gave an unusable package name, version or file")
    if (cached := _cached(home, facts, flagged)) is not None:
        return cached.modes
    reasons = []
    for url in _candidates(facts, distro, archives):
        if deadline is not None and time.monotonic() > deadline:
            reasons.append("out of time for this host")
            break
        with tempfile.TemporaryDirectory(prefix="posture-deb-") as scratch:
            try:
                left = DOWNLOAD_SECONDS if deadline is None else min(DOWNLOAD_SECONDS, deadline - time.monotonic())
                found = _fetch_one(url, facts, flagged, Path(scratch), ca_bundle, left)
            except PackageError as exc:
                reasons.append(str(exc))
                continue
            except (DownloadError, *_READ_ERRORS) as exc:
                reasons.append(type(exc).__name__)
                continue
        target = _cache_dir(home) / f"{facts.key()}_{found.sha256}.json"
        ensure_private_dir(target.parent)
        atomic_write(target, json.dumps({"version": CACHE_VERSION, "package": facts.key(), "sha256": found.sha256,
                                         "modes": found.modes, "md5": found.md5}, sort_keys=True).encode())  # fmt: skip
        return found.modes
    raise PackageError(
        f"no verified copy of {facts.deb_name()} ({'; '.join(dict.fromkeys(reasons[:4])) or 'no source'})"
    )


def parse_facts(lines: list[str]) -> tuple[str, dict[str, Facts]]:
    """(distribution id, {package: Facts}) from the owner lookup's O/P/F/H/M lines."""
    distro = ""
    raw: dict[str, dict[str, Any]] = {}
    for line in lines:
        parts = line.split("\t")
        if parts[0] == "O" and len(parts) == 2:
            distro = parts[1].strip().strip('"').lower()[:32]
        elif parts[0] == "P" and len(parts) == 5:
            raw.setdefault(parts[1], {"md5": {}}).update(
                name=parts[2].split(":", 1)[0], version=parts[3], arch=parts[4]
            )
        elif parts[0] in ("F", "H") and len(parts) == 3 and parts[1] in raw:
            raw[parts[1]]["filename" if parts[0] == "F" else "sha256"] = parts[2].strip()
        elif parts[0] == "M" and len(parts) == 3 and parts[1] in raw:
            checksum, _, path = parts[2].partition("  ")
            if path and len(raw[parts[1]]["md5"]) < 20_000:
                raw[parts[1]]["md5"]["/" + path.lstrip("/")] = checksum.strip()
    found = {}
    for package, data in list(raw.items())[: MAX_PACKAGES_PER_HOST * 4]:
        if {"name", "version", "arch"} <= set(data):
            found[package] = Facts(data["name"], data["version"], data["arch"], data.get("filename", ""),
                                   data.get("sha256", ""), data["md5"])  # fmt: skip
    return distro, found


def summary(errors: dict[str, str]) -> list[str]:
    return [f"package modes: {package}: {why}"[:300] for package, why in sorted(errors.items())][:20]
