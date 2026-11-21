"""What a Debian or Ubuntu package itself sets on its files: their modes, read from the package file.

dpkg's database records each package file's checksum but not its mode, so a SUID bit added to a
packaged program, or a package file made writable by every account, cannot be judged from it
(RPM records modes, and `rpm -V` says when one changed). The package file (.deb) carries every
file's mode. For the few packages that own a flagged file, the controller fetches the exact
installed version's .deb over HTTPS, from the host's own archive or the distribution's official
ones, and reads its file list: nothing in it is run or unpacked to disk as a program.

A downloaded package vouches for nothing until it is shown to be the installed one: its SHA-256
must equal the one the host's apt lists give (which apt took from the archive's signed index),
or, when the host has no lists, the checksums of the flagged files in it must equal the ones the
host's package database recorded at install. The result, {path: mode}, is kept per package
version in posture's home (state/package-modes), shared by every host with that version.
"""

from __future__ import annotations

import bz2
import gzip
import hashlib
import json
import lzma
import re
import shutil
import subprocess
import tarfile
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO

from src.posture.home import PostureHome, ensure_private_dir
from src.posture.setup.files import atomic_write
from src.shared.download import DownloadError, download

MAX_PACKAGE_BYTES = 256 * 1024 * 1024
MAX_DATA_BYTES = 2 * 1024 * 1024 * 1024  # the file system inside, uncompressed
MAX_MEMBERS = 200_000
DOWNLOAD_SECONDS = 120
DECOMPRESS_SECONDS = 300
CACHE_VERSION = 2  # 2: modes the package's install script sets count too
OFFICIAL = {
    "ubuntu": ("https://archive.ubuntu.com/ubuntu", "https://security.ubuntu.com/ubuntu",
               "https://ports.ubuntu.com/ubuntu-ports"),
    "debian": ("https://deb.debian.org/debian", "https://deb.debian.org/debian-security"),
}  # fmt: skip
BY_NAME = {"ubuntu": "https://launchpad.net/ubuntu/+archive/primary/+files/{name}"}  # any published version
_NAME = re.compile(r"[a-z0-9][a-z0-9+.-]{0,127}")
_VERSION = re.compile(r"[0-9][A-Za-z0-9.+~:-]{0,127}")
_ARCH = re.compile(r"[a-z0-9-]{1,32}")
_POOL = re.compile(r"pool/[A-Za-z0-9._+/-]{1,400}\.deb")
_SHA256 = re.compile(r"[0-9a-f]{64}")
# what a package's own install script sets on a file: `chmod 2755 /usr/bin/x`, `chmod g+s /x`,
# `dpkg-statoverride --update --add root group 4754 /x` (numeric modes and set-id bits only)
_SCRIPT_CHMOD = re.compile(r"\bchmod\s+(?:-[a-zA-Z]+\s+)*([0-7]{3,4}|[ugoa]*[+=][rwxXst]+)\s+(/[^\s;&|'\"]+)")
_SCRIPT_OVERRIDE = re.compile(r"\bdpkg-statoverride\b[^\n]*?--add\s+\S+\s+\S+\s+([0-7]{3,4})\s+(/[^\s;&|'\"]+)")
_URI = re.compile(r"https?://[A-Za-z0-9.-]{1,253}(?::\d{1,5})?(?:/[A-Za-z0-9._~+/-]{0,400})?")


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


def _cache_file(home: PostureHome, facts: Facts) -> Path:
    return home.state_dir / "package-modes" / f"{facts.key()}.json"


def _cached(home: PostureHome, facts: Facts) -> dict[str, int] | None:
    try:
        data = json.loads(_cache_file(home, facts).read_text())
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("version") != CACHE_VERSION or not isinstance(data.get("modes"), dict):
        return None
    return {str(path): int(mode) for path, mode in data["modes"].items() if isinstance(mode, int)}


def _candidates(facts: Facts, distro: str, bases: list[str]) -> list[str]:
    """HTTPS addresses to try: the host's own archives (as HTTPS), then the distribution's."""
    roots = [b.rstrip("/").replace("http://", "https://", 1) for b in bases if _URI.fullmatch(b)]
    roots += [b for b in OFFICIAL.get(distro, ()) if b not in roots]
    urls = [f"{root}/{facts.filename}" for root in roots if facts.filename]
    if distro in BY_NAME:
        urls.append(BY_NAME[distro].format(name=facts.deb_name()))
    return list(dict.fromkeys(u for u in urls if u.startswith("https://")))


def _members(handle: IO[bytes], size: int) -> dict[str, tuple[int, int]]:
    """The ar archive's members: name -> (offset, size)."""
    if handle.read(8) != b"!<arch>\n":
        raise PackageError("not a Debian package")
    found, offset = {}, 8
    while offset + 60 <= size and len(found) < 16:
        handle.seek(offset)
        header = handle.read(60)
        if len(header) < 60 or header[58:60] != b"`\n":
            break
        name = header[:16].decode("ascii", "replace").strip().rstrip("/")
        length = int(header[48:58].decode("ascii", "replace").strip() or "0")
        found[name] = (offset + 60, length)
        offset += 60 + length + (length % 2)
    return found


def _decompressed(raw: Path, name: str, scratch: Path) -> Path:
    """A member (data.tar.*, control.tar.*) as a plain tar file in `scratch`, bounded in size and time."""
    target = scratch / "member.tar"
    if name.endswith(".zst"):
        if not shutil.which("zstd"):
            raise PackageError("the package is compressed with zstd and the controller has no zstd program")
        with target.open("wb") as out:
            process = subprocess.Popen(["zstd", "-dcq", "--", str(raw)], stdout=subprocess.PIPE,  # noqa: S603, S607
                                       stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)  # fmt: skip
            _copy(process.stdout, out)  # type: ignore[arg-type]
            process.stdout.close()  # type: ignore[union-attr]
            if process.wait(timeout=DECOMPRESS_SECONDS) != 0:
                raise PackageError("the package's file list could not be decompressed")
        return target
    opener = {".gz": gzip.open, ".xz": lzma.open, ".bz2": bz2.open}.get(Path(name).suffix)
    if opener is None and name != "data.tar":
        raise PackageError(f"unknown package compression ({name[:40]})")
    with opener(raw, "rb") if opener else raw.open("rb") as source, target.open("wb") as out:
        _copy(source, out)
    return target


def _copy(source: IO[bytes], out: IO[bytes]) -> None:
    total = 0
    while chunk := source.read(1 << 20):
        total += len(chunk)
        if total > MAX_DATA_BYTES:
            raise PackageError("the package's file system is larger than posture reads")
        out.write(chunk)


def _extract(handle: IO[bytes], members: dict[str, tuple[int, int]], name: str, scratch: Path) -> Path:
    offset, length = members[name]
    raw = scratch / f"{name.split('.', 1)[0]}.raw"
    handle.seek(offset)
    with raw.open("wb") as out:
        left = length
        while left > 0 and (chunk := handle.read(min(left, 1 << 20))):
            out.write(chunk)
            left -= len(chunk)
    work = ensure_private_dir(scratch / name.split(".", 1)[0])
    return _decompressed(raw, name, work)


def _scripted(control_tar: Path) -> dict[str, int]:
    """{path: mode} the package's own install scripts set (chmod, dpkg-statoverride)."""
    found: dict[str, int] = {}
    with tarfile.open(control_tar, "r:") as archive:
        for member in archive:
            if member.isfile() and member.name.removeprefix("./") in ("postinst", "preinst") and member.size < 1 << 20:
                extracted = archive.extractfile(member)
                text = extracted.read().decode("utf-8", "replace") if extracted else ""
                for mode, path in _SCRIPT_CHMOD.findall(text) + _SCRIPT_OVERRIDE.findall(text):
                    found[path] = found.get(path, 0) | _bits(mode)
    return found


def _bits(mode: str) -> int:
    """The set-id and write bits a chmod argument sets (numeric, or symbolic such as g+s)."""
    if mode.isdigit():
        return int(mode, 8)
    who, _, what = re.split(r"([+=])", mode, maxsplit=1)
    bits = 0
    for scope in who or "a":
        bits |= {"u": 0o4000, "g": 0o2000}.get(scope, 0o6000 if scope == "a" else 0) if "s" in what else 0
        bits |= {"o": 0o002, "a": 0o002}.get(scope, 0) if "w" in what else 0
    return bits


def read_modes(deb: Path, wanted_md5: set[str], scratch: Path) -> tuple[dict[str, int], dict[str, str]]:
    """({path: mode} of every file and directory in the package, with the set-id and write bits its
    install scripts add, {path: md5} of `wanted_md5`)."""
    size = deb.stat().st_size
    scratch = ensure_private_dir(scratch)
    with deb.open("rb") as handle:
        members = _members(handle, size)
        data = next((n for n in members if n.startswith("data.tar")), None)
        control = next((n for n in members if n.startswith("control.tar")), None)
        if data is None:
            raise PackageError("the package has no file system")
        tar_path = _extract(handle, members, data, scratch)
        scripted = _scripted(_extract(handle, members, control, scratch)) if control else {}
    modes: dict[str, int] = {}
    md5: dict[str, str] = {}
    with tarfile.open(tar_path, "r:") as archive:
        for count, member in enumerate(archive):
            if count >= MAX_MEMBERS:
                raise PackageError("the package lists more files than posture reads")
            path = "/" + member.name.removeprefix("./").lstrip("/")
            if member.isfile() or member.isdir():
                modes[path.rstrip("/") or "/"] = member.mode & 0o7777
            if member.isfile() and path in wanted_md5:
                extracted = archive.extractfile(member)
                md5[path] = hashlib.md5(extracted.read(), usedforsecurity=False).hexdigest() if extracted else ""
    for path, bits in scripted.items():
        if path in modes:
            modes[path] |= bits & 0o6002
    return modes, md5


def _verified(facts: Facts, deb: Path, md5: dict[str, str]) -> bool:
    if facts.sha256:
        digest = hashlib.sha256()
        with deb.open("rb") as handle:
            while chunk := handle.read(1 << 20):
                digest.update(chunk)
        return digest.hexdigest() == facts.sha256
    wanted = {p: m for p, m in facts.md5.items() if p in md5}
    return bool(wanted) and all(md5[p] == m for p, m in wanted.items())


def modes(home: PostureHome, facts: Facts, distro: str, bases: list[str], flagged: set[str],
          ca_bundle: str | None = None) -> dict[str, int]:  # fmt: skip
    """{path: mode} the installed version of this package sets. Raises PackageError."""
    if not facts.valid():
        raise PackageError("the host gave an unusable package name, version or file")
    if (cached := _cached(home, facts)) is not None:
        return cached
    reasons = []
    for url in _candidates(facts, distro, bases):
        with tempfile.TemporaryDirectory(prefix="posture-deb-") as scratch:
            deb = Path(scratch) / "package.deb"
            try:
                download(url, deb, max_bytes=MAX_PACKAGE_BYTES, timeout=DOWNLOAD_SECONDS, ca_bundle=ca_bundle)
                found, md5 = read_modes(deb, flagged & set(facts.md5), Path(scratch))
            except (DownloadError, PackageError, OSError, tarfile.TarError, EOFError, lzma.LZMAError,
                    subprocess.TimeoutExpired, ValueError) as exc:  # fmt: skip
                reasons.append(type(exc).__name__)
                continue
            if not _verified(facts, deb, md5):
                reasons.append("not the installed package")
                continue
        target = _cache_file(home, facts)
        ensure_private_dir(target.parent)
        atomic_write(target, json.dumps({"version": CACHE_VERSION, "package": facts.key(), "modes": found},
                                        sort_keys=True).encode())  # fmt: skip
        return found
    raise PackageError(
        f"no verified copy of {facts.deb_name()} could be fetched ({', '.join(reasons[:3]) or 'no source'})"
    )


def parse_facts(lines: list[str]) -> tuple[str, dict[str, Facts]]:
    """(distribution id, {package: Facts}) from the owner lookup's O/P/F/H/M lines."""
    distro, raw = "", {}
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
    for package, data in raw.items():
        if {"name", "version", "arch"} <= set(data):
            found[package] = Facts(data["name"], data["version"], data["arch"], data.get("filename", ""),
                                   data.get("sha256", ""), data["md5"])  # fmt: skip
    return distro, found


def apt_bases(repos: list[str]) -> list[str]:
    """Archive URIs from the host's apt sources (one-line and deb822)."""
    found = []
    for text in repos:
        for line in text.splitlines():
            line = line.split("#", 1)[0].strip()
            words = re.sub(r"\[[^\]]*\]", "", line).split()
            if words[:1] == ["deb"] and len(words) >= 2:
                found.append(words[1])
            elif line.lower().startswith("uris:"):
                found += line[5:].split()
    return list(dict.fromkeys(u for u in found if _URI.fullmatch(u)))[:20]


def summary(errors: dict[str, str]) -> list[str]:
    return [f"package modes: {package}: {why}"[:300] for package, why in sorted(errors.items())][:20]
