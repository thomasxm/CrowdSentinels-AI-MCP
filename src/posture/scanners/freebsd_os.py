"""FreeBSD vulnerabilities: a host's base system and packages matched against FreeBSD's VuXML
(src/posture/enrich/vuxml.py), on the controller, as `pkg audit` would match them.

The host reports (collect_freebsd_os.yml, untrusted, validated here) labelled lines: `uname
-s`/`-m`, whether it is a jail, its installed kernel, running kernel and userland
(`freebsd-version -k/-r/-u`, e.g. 14.4-RELEASE-p3), then `pkg query '%n %v'` (or that pkg is not
installed, or that its database could not be read). VuXML names the base system as the packages
`FreeBSD` (userland) and `FreeBSD-kernel`, versioned 14.4_3 for 14.4-RELEASE-p3. The kernel
matched is the RUNNING one: a fixed kernel installed but not booted still leaves the host
exposed (the finding says to reboot). A jail's kernel is its host's: not matched for the jail.

Completeness (src/posture/freebsd.py): VuXML covers every package and every supported release.
Advisories stop listing a release branch once it is past its end of life, so such a host is
partial, as is one whose branch has no lifecycle data, whose base system is not a -RELEASE build,
whose package database could not be read or whose package lines were not all usable.
"""

from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path
from typing import Any

from src.posture.enrich import vuxml

LAYER = "os_packages"
MAX_INVENTORY_BYTES = 4 << 20
MAX_PACKAGES = 20_000
BASE_USERLAND, BASE_KERNEL = "FreeBSD", "FreeBSD-kernel"
MARKER, PACKAGES, NO_PKG, PKG_FAILED = "---POSTURE-FREEBSD---", "---PKG---", "---NOPKG---", "---PKG-FAILED---"
FIELDS = ("os", "arch", "jailed", "kernel", "running", "userland")
_RELEASE = re.compile(r"(\d{1,3})\.(\d{1,2})-(RELEASE|STABLE|CURRENT|PRERELEASE|BETA\d{0,2}|RC\d{0,2}|ALPHA\d{0,2})"
                      r"(?:-p(\d{1,4}))?")  # fmt: skip
_ARCH = re.compile(r"[a-z0-9_]{2,16}")
_PKG_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+@-]{0,127}")
_PKG_VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z.,_+*:~-]{0,63}")


class FreebsdInventoryError(ValueError):
    """The host's inventory is not usable."""


def _release(text: str, what: str) -> dict[str, Any]:
    match = _RELEASE.fullmatch(text)
    if not match:
        raise FreebsdInventoryError(f"{what}: not a FreeBSD version")
    major, minor, kind, patch = match.groups()
    return {"text": text, "branch": f"{int(major)}.{int(minor)}", "kind": kind, "patch": int(patch or 0)}


def pkg_version(release: dict[str, Any]) -> str:
    """The VuXML version of a -RELEASE build: 14.4 for -p0, 14.4_3 for -p3."""
    return release["branch"] + (f"_{release['patch']}" if release["patch"] else "")


def _packages(lines: list[str]) -> tuple[list[tuple[str, str]], int]:
    """(packages, lines not used): beyond MAX_PACKAGES or not a valid name and version."""
    found = []
    for line in lines[:MAX_PACKAGES]:
        name, _, version = line.partition(" ")
        if _PKG_NAME.fullmatch(name) and _PKG_VERSION.fullmatch(version):
            found.append((name, version))
    return sorted(set(found)), len(lines) - len(found)


def _fields(lines: list[str]) -> tuple[dict[str, str], list[str]]:
    """(the labelled identity lines, what follows them)."""
    fields: dict[str, str] = {}
    for index, line in enumerate(lines):
        key, sep, value = line.partition("=")
        if not sep or key not in FIELDS or key in fields:
            return fields, lines[index:]
        fields[key] = value
    return fields, []


def _package_section(rest: list[str]) -> tuple[list[tuple[str, str]], str, int]:
    """(packages, pkg state: ok | absent | failed, lines not used)."""
    if rest[:1] == [NO_PKG] and len(rest) == 1:
        return [], "absent", 0
    if rest[:1] != [PACKAGES]:
        raise FreebsdInventoryError("the package section is missing")
    body = rest[1:]
    failed = bool(body) and body[-1] == PKG_FAILED
    packages, dropped = _packages(body[:-1] if failed else body)
    return packages, "failed" if failed else "ok", dropped


def parse_inventory(stdout: str) -> dict[str, Any]:
    """The validated identity and packages (raises FreebsdInventoryError, never anything else).
    Messages are fixed: nothing the host printed is repeated."""
    if len(stdout.encode("utf-8", errors="replace")) > MAX_INVENTORY_BYTES:
        raise FreebsdInventoryError("inventory larger than posture reads")
    lines = [line.strip() for line in stdout.replace("\r", "").split("\n") if line.strip()]
    if MARKER not in lines:
        raise FreebsdInventoryError("the host returned no FreeBSD inventory")
    fields, rest = _fields(lines[lines.index(MARKER) + 1 :])
    if missing := [name for name in FIELDS if name not in fields]:
        raise FreebsdInventoryError(f"inventory fields missing: {', '.join(missing)}")
    if fields["os"] != "FreeBSD":
        raise FreebsdInventoryError("the host does not report FreeBSD (uname -s)")
    if not _ARCH.fullmatch(fields["arch"]):
        raise FreebsdInventoryError("unusable architecture")
    jailed = fields["jailed"] == "1"
    userland = _release(fields["userland"], "userland")
    running = None if jailed else _release(fields["running"], "running kernel")
    installed = None if jailed else _release(fields["kernel"], "installed kernel")
    packages, pkg, dropped = _package_section(rest)
    return {"arch": fields["arch"], "jailed": jailed, "installed_kernel": installed, "running_kernel": running,
            "userland": userland, "packages": packages, "pkg": pkg, "dropped": dropped}  # fmt: skip


def open_feed(path: Path) -> sqlite3.Connection:
    return sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)


def subjects(inventory: dict[str, Any]) -> list[tuple[str, str, str]]:
    """(VuXML package name, version, kind) for everything matched: base (RELEASE only) and packages."""
    base = []
    if inventory["userland"]["kind"] == "RELEASE":
        base.append((BASE_USERLAND, pkg_version(inventory["userland"]), "freebsd-base"))
    kernel = inventory["running_kernel"]  # None in a jail: the kernel is the host's
    if kernel is not None and kernel["kind"] == "RELEASE":
        base.append((BASE_KERNEL, pkg_version(kernel), "freebsd-base"))
    return base + [(name, version, "freebsd-pkg") for name, version in inventory["packages"]]


def matches(db: sqlite3.Connection, items: list[tuple[str, str, str]]) -> list[dict[str, Any]]:
    """Each (VuXML entry, package) whose ranges include the installed version."""
    found = []
    for name, version, kind in items:
        rows = db.execute(
            "SELECT vid, ranges, cves, topic, advisory FROM data WHERE name = ? ORDER BY vid", (name,)
        ).fetchall()
        for vid, ranges, cves, topic, advisory in rows:
            bounds = vuxml.affected_by(version, json.loads(ranges))
            if bounds is not None:
                found.append({"vid": vid, "name": name, "version": version, "kind": kind, "cves": json.loads(cves),
                              "topic": topic, "advisory": advisory, "fixed": vuxml.fixed_in(bounds)})  # fmt: skip
    return found


def findings(host_id: str, matched: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One finding per CVE of each matched entry (the VuXML id when it names none)."""
    found = []
    for match in matched:
        fixed = match["fixed"]
        reference = f"https://vuxml.freebsd.org/freebsd/{match['vid']}.html"
        for issue in match["cves"] or [match["vid"]]:
            title = f"{issue}: {match['name']} {match['version']}: {match['topic']}"
            found.append({
                "host_id": host_id, "layer": LAYER, "confidence": "high",
                "vulnerability": {"id": issue, "severity": "unknown", "reference": reference,
                                  "description": match["topic"][:4000] or None},
                "package": {"name": match["name"], "version": match["version"], "type": match["kind"]},
                "fix": {"available": fixed is not None, "version": fixed, "state": "fixed" if fixed else "unknown"},
                "control_refs": [ref for ref in (match["advisory"], f"vuxml:{match['vid']}") if ref],
                "title": title[:300],
            })  # fmt: skip
    return found
