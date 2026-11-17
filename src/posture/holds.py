"""IR host holds, read side. Schema: src/shared/holds_schema.py.

- The holds file is IR's state. Posture reads it and never writes it.
- Fail closed: a configured holds file that is unreadable, invalid, a symlink, owned by an
  untrusted user, or replaceable by one (any directory up to / owned by an untrusted user,
  world-writable without the sticky bit, or writable by a group with untrusted members) stops
  host selection (HoldsError) instead of being
  ignored. Trusted owners: root, the posture user and `ir_bridge.holds_owners`. A missing file
  means IR has recorded no holds (doctor warns), unless `ir_bridge.holds_required` is set.
- Matching errs towards holding: a hold applies to a host when any identifier agrees (host id,
  any address, or a name; a short name matches the first label of an FQDN). A hold that can be
  neither matched nor ruled out (it names only addresses and the host's are unknown, or only
  names and the host has none) holds the host too (`ir_hold_unverifiable`).
- An operator acknowledges holds per run by naming the investigation (CLI only, recorded in the
  ledger). Remediation ignores acknowledgements: it waits for IR to release the hold.
"""

from __future__ import annotations

import errno
import grp
import json
import os
import pwd
import stat
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from src.posture.config.models import PostureConfig
from src.posture.errors import HoldsError, validation_problems
from src.posture.inventory.models import Host
from src.posture.net import canonical_ip, canonical_name
from src.shared.holds_schema import Hold, HoldsFile

MAX_HOLDS_BYTES = 16 * 1024 * 1024


@dataclass(frozen=True)
class LoadedHolds:
    path: Path | None  # None: no holds source configured
    present: bool
    holds: tuple[Hold, ...] = ()

    def active(self, now: datetime) -> tuple[Hold, ...]:
        return tuple(hold for hold in self.holds if hold.active(now))


NOT_CONFIGURED = LoadedHolds(path=None, present=False)


def trusted_owners(names: Iterable[str] = ()) -> frozenset[int]:
    uids = {0, os.geteuid()}
    for name in names:
        try:
            uids.add(pwd.getpwnam(name).pw_uid)
        except KeyError as exc:
            raise HoldsError(f"ir_bridge.holds_owners: no such user {name!r}") from exc
    return frozenset(uids)


def _group_is_private(gid: int, owners: frozenset[int]) -> bool:
    """A user-private group (Debian/Ubuntu, umask 002): everyone who can be in it is trusted."""
    try:
        explicit = grp.getgrgid(gid).gr_mem
    except KeyError:
        return False
    members = {pwd.getpwnam(name).pw_uid for name in explicit if _user_exists(name)}
    members |= {entry.pw_uid for entry in pwd.getpwall() if entry.pw_gid == gid}
    return members <= owners and len(explicit) == len({n for n in explicit if _user_exists(n)})


def _user_exists(name: str) -> bool:
    try:
        pwd.getpwnam(name)
    except KeyError:
        return False
    return True


def _unsafe_mode(info: os.stat_result, owners: frozenset[int]) -> str | None:
    if info.st_mode & stat.S_IWOTH and not info.st_mode & stat.S_ISVTX:
        return "world-writable"
    if info.st_mode & stat.S_IWGRP and not _group_is_private(info.st_gid, owners):
        return "writable by a group with untrusted members"
    return None


def _check_directories(path: Path, owners: frozenset[int]) -> None:
    """Whoever can write a directory on the path can replace the file, and with it remove a hold."""
    directory = path.parent.resolve(strict=True)
    for current in (directory, *directory.parents):
        info = current.stat()
        if info.st_uid not in owners:
            raise HoldsError(
                f"{current} is owned by an untrusted user (uid {info.st_uid}): IR holds there cannot be trusted"
            )
        problem = _unsafe_mode(info, owners)
        if problem:
            raise HoldsError(f"{current} is {problem}: IR holds there cannot be trusted")


def _read(path: Path, owners: frozenset[int]) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise HoldsError(f"{path} is a symlink: IR holds must be a regular file") from exc
        raise HoldsError(f"{path}: cannot read IR holds ({exc.strerror})") from exc
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):
        os.close(fd)
        raise HoldsError(f"{path} is not a regular file")
    with os.fdopen(fd, "rb") as handle:
        if info.st_uid not in owners:
            raise HoldsError(
                f"{path} is owned by uid {info.st_uid}, not root, the posture user or ir_bridge.holds_owners"
            )
        if info.st_mode & stat.S_IWOTH or _unsafe_mode(info, owners):
            raise HoldsError(f"{path} is writable by others ({oct(stat.S_IMODE(info.st_mode))}): chmod 644 or 600 it")
        if info.st_size > MAX_HOLDS_BYTES:
            raise HoldsError(f"{path} is larger than {MAX_HOLDS_BYTES} bytes")
        return handle.read(MAX_HOLDS_BYTES + 1)


def parse_holds(content: bytes, origin: Path) -> tuple[Hold, ...]:
    try:
        data = json.loads(content.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise HoldsError(f"{origin}: IR holds file is not valid JSON") from exc
    try:
        return HoldsFile.model_validate(data).holds
    except ValidationError as exc:
        raise HoldsError(f"{origin}: invalid IR holds file: {validation_problems(exc)}") from exc


def load_holds(path: Path | None, *, required: bool = False, owners: Iterable[str] = ()) -> LoadedHolds:
    if path is None:
        return NOT_CONFIGURED
    trusted = trusted_owners(owners)
    try:
        missing = not path.exists() and not path.is_symlink()
        if missing:
            if required:
                raise HoldsError(f"{path}: IR holds file missing and ir_bridge.holds_required is set")
            return LoadedHolds(path=path, present=False)
        _check_directories(path, trusted)
    except OSError as exc:
        raise HoldsError(f"{path}: cannot check IR holds ({exc.strerror or exc})") from exc
    return LoadedHolds(path=path, present=True, holds=parse_holds(_read(path, trusted), path))


def load_ir_holds(config: PostureConfig) -> LoadedHolds:
    """The holds source configured in posture.yaml (`ir_bridge`)."""
    bridge = config.ir_bridge
    path = Path(bridge.holds_file).expanduser() if bridge.holds_file else None
    return load_holds(path, required=bridge.holds_required, owners=bridge.holds_owners)


def _split(values: Iterable[str | None]) -> tuple[set[str], set[str]]:
    """(names, addresses): an identifier that parses as an IP address is an address."""
    names, addresses = set(), set()
    for value in values:
        if not value:
            continue
        address = canonical_ip(value)
        if address:
            addresses.add(address)
            continue
        name = canonical_name(value)
        if name:
            names.add(name)
    return names, addresses


def _names_agree(left: set[str], right: set[str]) -> bool:
    for a in left:
        for b in right:
            if a == b:
                return True
            if ("." not in a or "." not in b) and a.split(".", 1)[0] == b.split(".", 1)[0]:
                return True
    return False


def _identifiers(host: Host) -> tuple[set[str], set[str]]:
    return _split((host.name, host.fqdn, host.connect_name, *host.addresses, *host.resolved_addresses))


def identifies(named: Any, host: Host) -> bool:
    """Whether a host as IR names it (id, name, FQDN, addresses: a hold's or a handoff's) is this
    inventory host."""
    if named.id and named.id.lower() == host.host_id.lower():
        return True
    held_names, held_addresses = _split((named.name, named.fqdn, *named.addresses))
    names, addresses = _identifiers(host)
    return bool(held_addresses & addresses) or _names_agree(held_names, names)


def applies_to(hold: Hold, host: Host) -> bool:
    return identifies(hold.host, host)


def decidable(hold: Hold, host: Host) -> bool:
    """Can this host be ruled out? Only if it has an identifier of a kind the hold names."""
    held_names, held_addresses = _split((hold.host.name, hold.host.fqdn, *hold.host.addresses))
    names, addresses = _identifiers(host)
    return bool(held_names and names) or bool(held_addresses and addresses)


@dataclass(frozen=True)
class HostHolds:
    held: tuple[str, ...]  # investigations whose hold matches the host
    unverifiable: tuple[str, ...]  # investigations whose hold can be neither matched nor ruled out

    @property
    def investigations(self) -> tuple[str, ...]:
        return tuple(sorted({*self.held, *self.unverifiable}))


def holds_on(host: Host, active: Iterable[Hold]) -> HostHolds:
    held, unverifiable = set(), set()
    for hold in active:
        if applies_to(hold, host):
            held.add(hold.investigation_id)
        elif not decidable(hold, host):
            unverifiable.add(hold.investigation_id)
    return HostHolds(held=tuple(sorted(held)), unverifiable=tuple(sorted(unverifiable - held)))


def needs_addresses(active: Iterable[Hold]) -> bool:
    """Holds that name addresses can only be checked against resolved connection targets."""
    return any(hold.host.addresses for hold in active)
