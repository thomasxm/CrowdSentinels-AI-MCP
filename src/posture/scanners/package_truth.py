"""File modes and unowned files against the package manager's own record (the integrity layer).

Input: the `collect: suid`, `writable`, `owners`, `unowned` and `verify` outputs of
collect_integrity.yml, and, for dpkg hosts, each owning package's own modes as read from its
package file (src/posture/package_modes.py). Every byte from the host is data.

No list of programs or paths: each file is judged against what its package says.
- `integrity.unexpected_suid` (high): SUID or SGID on a package file whose package does not set
  it (the package file's modes on dpkg; `rpm -V`'s mode flag on RPM). Medium when the package's
  own mode could not be read: then it is reported, saying so.
- `integrity.mode_drift` (high): a package file any account may write, which its package
  installs read-only (medium when the package's mode could not be read).
- `integrity.writable_file` (high): a file no package installed that any account may write,
  outside the temporary folders (the account list, a script root runs...).
- `integrity.unowned_program` (high): a program or library in a system folder no package
  installed; under /usr/local (where people install their own) inventory, info.
- `integrity.mode_override` (info): a SUID, SGID or writable mode dpkg was told to set by an
  override (dpkg-statoverride: how packages set SUID/SGID at install, and how a person can):
  recorded, so listed, never hidden.
"""

from __future__ import annotations

import re
from typing import Any

from src.posture.scanners.integrity import INTEGRITY, MAX_PATH, _alias, _lines, _rule, _suid_paths, _verify_entries

MAX_FINDINGS = 1000  # per check per host: beyond it the most recent run is partial
_OWNER = re.compile(r"^(\d{1,3})\t([01])\t([0-7]{1,4}|-)\t([^\t]*)\t(/.*)$")
_NOT_THERE = re.compile(r"^find: [‘'][^’']*[’']: No such file or directory$")
_DENIED = re.compile(r"Permission denied")
LOCAL = ("/usr/local/",)


def owners(outputs: dict[str, Any]) -> dict[str, tuple[int | None, str]]:
    """path -> (its mode, the package owning it or "") from the owner lookup's 5-field lines."""
    found = {}
    for line in str((outputs.get("owners") or {}).get("stdout") or "").splitlines():
        if match := _OWNER.match(line):
            rc, diverted, mode, packages, path = match.groups()
            package = packages.split(", ")[0].strip() if rc == "0" and diverted == "0" else ""
            found[path[:MAX_PATH]] = (int(mode, 8) if mode != "-" else None, package)
    return found


_OVERRIDE = re.compile(r"^S\t(\S{1,64}) (\S{1,64}) ([0-7]{3,5}) (/.*)$")


def overrides(outputs: dict[str, Any]) -> dict[str, tuple[str, str, int]]:
    """path -> (owner, group, mode) from dpkg's statoverride record."""
    found = {}
    for line in str((outputs.get("owners") or {}).get("stdout") or "").splitlines():
        if match := _OVERRIDE.match(line):
            found[match[4][:MAX_PATH]] = (match[1], match[2], int(match[3], 8))
    return found


def _writable(outputs: dict[str, Any]) -> list[str]:
    return sorted(p for p in _lines(outputs.get("writable")) if p.startswith("/"))[:MAX_FINDINGS]


def flagged(outputs: dict[str, Any]) -> dict[str, set[str]]:
    """{package: its flagged paths}: the SUID/SGID and writable files packages own."""
    by_package: dict[str, set[str]] = {}
    known = owners(outputs)
    for path in set(_suid_paths(outputs)) | set(_writable(outputs)):
        _mode, package = known.get(path) or known.get(_alias(path)) or (None, "")
        if package:
            by_package.setdefault(package, set()).update({path, _alias(path)})
    return by_package


def _expected(modes: dict[str, int] | None, path: str) -> int | None:
    if modes is None:
        return None
    return modes.get(path, modes.get(_alias(path)))


def _mode_findings(host_id: str, outputs: dict[str, Any], references: dict[str, dict[str, int] | None],
                   rpm: bool) -> list[dict[str, Any]]:  # fmt: skip
    known, recorded = owners(outputs), overrides(outputs)
    changed = {
        path for flags, path, _config in _verify_entries(outputs) if len(flags) == 9 and flags[1] == "M"
    }  # rpm -V
    found = []
    for path, writable in [(p, False) for p in _suid_paths(outputs)] + [(p, True) for p in _writable(outputs)]:
        mode, package = known.get(path) or known.get(_alias(path)) or (None, "")
        if mode is None and not writable:
            continue
        if not package:
            if writable:
                found.append(_rule(host_id, INTEGRITY, "integrity.writable_file", "File any account may write", "high",
                                   path, f"any account may write {path} (mode {mode:o}); no package installed it"
                                   if mode is not None else f"any account may write {path}", "(not packaged)"))  # fmt: skip
            continue  # unowned SUID: integrity.unowned_suid
        bits = 0o002 if writable else 0o6000
        override = recorded.get(path) or recorded.get(_alias(path))
        if not rpm and override and (mode or 0) & bits & ~override[2] == 0:
            owner, group, set_mode = override
            found.append(_rule(host_id, INTEGRITY, "integrity.mode_override", "Mode set by a dpkg override", "info", path,
                               f"{path} is {set_mode:o} {owner}:{group} by a recorded dpkg override", package))  # fmt: skip
            continue
        if rpm:
            drifted, confirmed = path in changed, True
        else:
            expected = _expected(references.get(package), path)
            confirmed = expected is not None
            drifted = (mode or 0) & bits & ~(expected or 0) != 0 if confirmed else True
        if not drifted:
            continue
        severity = "high" if confirmed else "medium"
        unsure = "" if confirmed else " (the package's own mode could not be read, so this is not confirmed)"
        if writable:
            found.append(_rule(host_id, INTEGRITY, "integrity.mode_drift", "Package file any account may write",
                               severity, path, f"any account may write {path}, a file of {package}{unsure}", package))  # fmt: skip
        else:
            found.append(_rule(host_id, INTEGRITY, "integrity.unexpected_suid", "SUID/SGID its package does not set",
                               severity, path, f"{path} (of {package}) runs as its owner for anyone: its package does not "
                               f"set SUID/SGID{unsure}", package))  # fmt: skip
    return found


def _unowned(host_id: str, outputs: dict[str, Any]) -> list[dict[str, Any]]:
    found = []
    for path in sorted(p for p in _lines(outputs.get("unowned")) if p.startswith("/"))[:MAX_FINDINGS]:
        local = path.startswith(LOCAL)
        title = (f"program or library no package installed, in a system folder: {path}" if not local
                 else f"program or library installed outside the package manager: {path}")  # fmt: skip
        found.append(_rule(host_id, INTEGRITY, "integrity.unowned_program", "Program no package installed",
                           "info" if local else "high", path, title, "(not packaged)"))  # fmt: skip
    return found


def findings(
    host_id: str, outputs: dict[str, Any], references: dict[str, dict[str, int] | None]
) -> list[dict[str, Any]]:
    """`references`: {package: {path: mode} or None (could not be read)} for dpkg hosts."""
    rpm = str((outputs.get("package_manager") or {}).get("msg") or "").strip() == "rpm"
    return _mode_findings(host_id, outputs, references, rpm) + _unowned(host_id, outputs)


def gaps(outputs: dict[str, Any]) -> list[str]:
    """Why these checks cannot retire anything on this host this time."""
    found = []
    manager = str((outputs.get("package_manager") or {}).get("msg") or "").strip()
    for name in ("writable", "unowned") if manager in ("dpkg", "rpm") else ("writable",):
        result = outputs.get(name)
        if result is None:
            found.append(f"{name}: did not report")
            continue
        stderr = [line for line in str(result.get("stderr") or "").splitlines() if line.strip()]
        if any(_DENIED.search(line) for line in stderr):
            found.append(f"{name}: some folders are not readable by the scan identity")
        elif [line for line in stderr if not _NOT_THERE.match(line.strip())]:
            found.append(f"{name}: {' '.join(stderr[0].split())[:100]}")
    if len(_lines(outputs.get("unowned"))) >= 2000:
        found.append("unowned: more files than posture reads")
    return found
