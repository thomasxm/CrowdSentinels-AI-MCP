"""The package transaction a check-mode run simulated, parsed on the controller. Host output is
untrusted: only lines in the package managers' exact forms are taken, and every
name and version must match the forms the apply step will pass back to apt/dnf.

- apt (`ansible.builtin.apt`, check mode): `apt-get -s` stdout,
  `Inst <name> [<old>] (<new> <archives> [<arch>])` (upgrade), `Inst <name> (<new> ...)`
  (new dependency), `Remv <name> [<old>]` (removal). apt may append any number of bracketed
  dependency notes to each, e.g. `... [amd64]) [libpam-modules:amd64 on libpam-modules-bin:amd64]
  [libpam-modules:amd64 ]` when a PAM update is ordered; nothing else may follow them.
- dnf (`ansible.builtin.dnf`, check mode): `results`, `Installed: <name>-[<epoch>:]<ver>-<rel>.<arch>`
  and `Removed: ...`; an Installed/Removed pair with the same name and arch is an upgrade.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9+._-]{0,127}")
VERSION = re.compile(r"[0-9a-zA-Z][0-9a-zA-Z.+~:_-]{0,127}")
ARCH = re.compile(r"[a-z0-9_]{1,16}")
_TRAILER = r"(?: \[[^\]]*\])*"  # apt's dependency notes, any number: `... [amd64]) [a on b] [a ]`
_APT_UPGRADE = re.compile(rf"Inst (\S+) \[(\S+)\] \((\S+) .*\[(\S+)\]\){_TRAILER}")
_APT_INSTALL = re.compile(rf"Inst (\S+) \((\S+) .*\[(\S+)\]\){_TRAILER}")
_APT_REMOVE = re.compile(rf"Remv (\S+) \[(\S+)\]{_TRAILER}")
_DNF = re.compile(r"(Installed|Removed): (\S+)")
_NEVRA = re.compile(r"(.+)-([^-]+)-([^-]+)\.([^.]+)")


@dataclass(frozen=True)
class Change:
    name: str
    arch: str
    old: str | None  # None: newly installed
    new: str | None  # None: removed

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "arch": self.arch, "from": self.old, "to": self.new}


@dataclass
class Transaction:
    upgrades: list[Change] = field(default_factory=list)
    installs: list[Change] = field(default_factory=list)
    removals: list[Change] = field(default_factory=list)
    unparsed: int = 0  # lines that looked like a transaction entry but not in a usable form

    def to_dict(self) -> dict[str, Any]:
        return {
            "upgrades": [c.to_dict() for c in self.upgrades],
            "installs": [c.to_dict() for c in self.installs],
            "removals": [c.to_dict() for c in self.removals],
        }


def _valid(name: str, arch: str, *versions: str | None) -> bool:
    return bool(
        NAME.fullmatch(name) and ARCH.fullmatch(arch) and all(v is None or VERSION.fullmatch(v) for v in versions)
    )


APT_SUMMARY = re.compile(r"\d+ upgraded, \d+ newly installed, \d+ to remove", re.MULTILINE)


def _apt_name(token: str, arch: str) -> tuple[str, str] | None:
    """`libc6` or multiarch `libc6:i386` -> (name, arch); None if unusable."""
    name, _, qualifier = token.partition(":")
    if qualifier and (not ARCH.fullmatch(qualifier) or qualifier != arch):
        return None
    return name, arch


def _apt_line(line: str) -> Change | None:
    if (m := _APT_UPGRADE.fullmatch(line)) and (named := _apt_name(m[1], m[4])):
        return Change(named[0], named[1], m[2], m[3]) if _valid(*named, m[2], m[3]) else None
    if (m := _APT_INSTALL.fullmatch(line)) and (named := _apt_name(m[1], m[3])):
        return Change(named[0], named[1], None, m[2]) if _valid(*named, m[2]) else None
    if (m := _APT_REMOVE.fullmatch(line)) and _valid(m[1].partition(":")[0], "all", m[2]):
        return Change(m[1].partition(":")[0], "all", m[2], None)
    return None


def parse_apt(stdout: str) -> Transaction:
    found = Transaction()
    for raw in stdout.splitlines():
        line = raw.strip()
        if not line.startswith(("Inst ", "Remv ")):
            continue
        change = _apt_line(line)
        if change is None:
            found.unparsed += 1
        elif change.new is None:
            found.removals.append(change)
        else:
            (found.upgrades if change.old else found.installs).append(change)
    return found


def _nevra(text: str) -> tuple[str, str, str] | None:
    """`openssl-1:3.5.8-2.el9_8.x86_64` -> ("openssl", "x86_64", "1:3.5.8-2.el9_8")."""
    m = _NEVRA.fullmatch(text)
    if not m or not _valid(m[1], m[4], f"{m[2]}-{m[3]}"):
        return None
    return m[1], m[4], f"{m[2]}-{m[3]}"


def parse_dnf(results: list[str]) -> Transaction:
    installed: dict[tuple[str, str], str] = {}
    removed: dict[tuple[str, str], str] = {}
    found = Transaction()
    for raw in results:
        m = _DNF.fullmatch(str(raw).strip())
        parsed = _nevra(m[2]) if m else None
        if not m or not parsed:
            found.unparsed += 1 if str(raw).strip() else 0
            continue
        name, arch, version = parsed
        (installed if m[1] == "Installed" else removed)[(name, arch)] = version
    for key, new in sorted(installed.items()):
        old = removed.pop(key, None)
        (found.upgrades if old else found.installs).append(Change(key[0], key[1], old, new))
    found.removals = [Change(n, a, v, None) for (n, a), v in sorted(removed.items())]
    return found
