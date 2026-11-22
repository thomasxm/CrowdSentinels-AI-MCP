"""Integrity and host hardening checks, analysed on the controller.

Input: the `collect: <name>` outputs of collect_integrity.yml (src/posture/executors/runner.py
`RunOutcome.outputs`). Every byte comes from the host and is treated as data.

Findings (`rule` observations, ruleset `posture`):
- integrity layer, each an IR lead:
  - `integrity.unowned_suid`: a SUID/SGID file no package owns. Ownership is one lookup per path
    (and its merged-/usr alias on dpkg hosts), its exit code the answer; a path with glob
    characters or under a dpkg diversion counts as unowned;
  - `integrity.modified_package_file`: a package file (not a config file) whose content differs
    from the package database (`5` digest or `S` size).
- hardening layer: `hardening.repo_unsigned`, `hardening.repo_tls_unverified`,
  `hardening.world_writable_dir`, `hardening.mac_disabled`.

Complete coverage (which retires what a host no longer shows) needs every collector to have run
to the end with an accepted exit code and nothing cut by a cap. A scan user that cannot read
some directories (a non-root `find`) still counts, unless a lead posture already holds lies under
one of them, or a held lead shows as unverifiable (`?`) in the package verification: those
cannot be judged this time, so nothing is retired.
"""

from __future__ import annotations

import base64
import configparser
import re
from typing import Any

RULESET = "posture"
INTEGRITY, HARDENING = "integrity", "hardening"
MAX_PATHS = 300  # SUID/SGID paths looked up per host (playbook: posture_collect_max_paths)
MAX_PER_CHECK = 200  # findings of one check on one host; beyond that the host is partial
_VERIFY = re.compile(r"^(?P<flags>[.?SM5DLUGTP]{9}|missing)\s+(?P<config>[cdglr] )?\s*(?P<path>/\S.*)$")
_DENIED = re.compile(r"^find: [‘'](?P<path>/.*)[’']: Permission denied$")
_GLOB = re.compile(r"[*?\[\\]")
_ALIAS = re.compile(r"^/usr/(bin|sbin|lib|lib32|lib64)/")
_APT_OPTIONS = re.compile(r"\[(?P<options>[^\]]*)\]")
_INSECURE_APT = {"trusted": "yes", "allow-insecure": "yes", "allow-weak": "yes", "allow-downgrade-to-insecure": "yes"}
_TRUE, _FALSE = {"1", "true", "yes"}, {"0", "false", "no"}
MAX_PATH = 1024


def _rule(  # noqa: PLR0913 - one finding's fields, given by every scanner (36 calls)
    host_id: str, layer: str, rule_id: str, name: str, severity: str, path: str, title: str, package: str
) -> dict[str, Any]:
    return {
        "host_id": host_id,
        "layer": layer,
        "rule": {"id": rule_id, "name": name, "ruleset": RULESET, "severity": severity},
        "package": {"name": package, "path": path[:MAX_PATH]},
        "title": title[:300],
        "confidence": "high",
    }


def _lines(output: dict[str, Any] | None) -> list[str]:
    return [line.rstrip("\n") for line in str((output or {}).get("stdout") or "").split("\n") if line.strip()]


def _alias(path: str) -> str:
    return _ALIAS.sub(r"/\1/", path)


def _suid_paths(outputs: dict[str, Any]) -> list[str]:
    return sorted(p for p in _lines(outputs.get("suid")) if p.startswith("/"))[:MAX_PATHS]


def owned_paths(outputs: dict[str, Any], suid: list[str]) -> set[str]:
    """SUID paths a package owns: a lookup of the path (or, on dpkg, its merged-/usr alias)
    exited 0 and was not answered by a diversion."""
    owned_by = {path: rc == "0" and diverted == "0" for rc, diverted, path in _owner_lines(outputs)}
    stdout = str((outputs.get("owners") or {}).get("stdout") or "")
    # a lookup that predates the merged-/usr line keeps the old behaviour (alias on dpkg)
    alias = "Y\tmerged" in stdout.splitlines() or "Y\t" not in stdout
    for item in (outputs.get("owners") or {}).get("results", []):  # an older collector: one result per path
        stdout = str(item.get("stdout") or "")
        owned_by[item.get("item")] = item.get("rc") == 0 and "diversion" not in stdout
    return {p for p in suid if not _GLOB.search(p) and (owned_by.get(p) or (alias and owned_by.get(_alias(p))))}


_OWNER5 = re.compile(r"^(\d{1,3})\t([01])\t(?:[0-7]{1,4}|-)\t[^\t]*\t(/.*)$")  # rc, diversion, mode, packages, path


def _owner_lines(outputs: dict[str, Any]) -> list[tuple[str, str, str]]:
    """The host-side loop's `rc<TAB>diversion<TAB>mode<TAB>packages<TAB>path` lines (or an older
    collector's `rc<TAB>diversion<TAB>path`); a path may hold tabs: it is last."""
    found = []
    for line in str((outputs.get("owners") or {}).get("stdout") or "").splitlines():
        if match := _OWNER5.match(line):
            found.append((match[1], match[2], match[3]))
            continue
        parts = line.split("\t", 2)
        if len(parts) == 3 and parts[0].isdigit() and parts[1] in ("0", "1") and parts[2].startswith("/"):
            found.append((parts[0], parts[1], parts[2]))
    return found


def unowned_suid(host_id: str, outputs: dict[str, Any]) -> list[dict[str, Any]]:
    suid = _suid_paths(outputs)
    if not suid or "owners" not in outputs:
        return []
    owned = owned_paths(outputs, suid)
    return [
        _rule(
            host_id,
            INTEGRITY,
            "integrity.unowned_suid",
            "SUID/SGID file not owned by any package",
            "high",
            path,
            f"SUID/SGID file no package owns: {path}",
            "(not packaged)",
        )
        for path in suid
        if path not in owned
    ]


def _verify_entries(outputs: dict[str, Any]) -> list[tuple[str, str, bool]]:
    entries = []
    for line in _lines(outputs.get("verify")):
        m = _VERIFY.match(line)
        if m:
            entries.append((m.group("flags"), m.group("path"), bool(m.group("config"))))
    return entries


def modified_package_files(host_id: str, outputs: dict[str, Any]) -> list[dict[str, Any]]:
    found = []
    for flags, path, config in _verify_entries(outputs):
        if config or flags == "missing" or not ("5" in flags or flags[0] == "S"):
            continue  # config changes are expected; ?, mode-only and capability-only are not leads
        found.append(
            _rule(
                host_id,
                INTEGRITY,
                "integrity.modified_package_file",
                "Package file differs from the package database",
                "high",
                path,
                f"package file content changed: {path} ({flags})",
                "(package file)",
            )
        )
    return found


def _decoded(item: dict[str, Any]) -> str:
    try:
        return base64.b64decode(item.get("content") or "", validate=False).decode("utf-8", "replace")
    except ValueError:
        return ""


def _apt_findings(host_id: str, path: str, text: str) -> list[dict[str, Any]]:
    found = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        options: dict[str, str] = {}
        if line.startswith(("deb ", "deb-src ")):
            m = _APT_OPTIONS.search(line)
            for option in m.group("options").split() if m else []:
                key, _, value = option.partition("=")
                options[key.lower()] = value.lower()
        elif ":" in line:  # deb822 .sources: `Trusted: yes`, `Allow-Insecure: yes`
            key, _, value = line.partition(":")
            options[key.strip().lower()] = value.strip().lower()
        bad = [k for k, v in _INSECURE_APT.items() if options.get(k) == v]
        if bad:
            title = f"apt source {path} sets {', '.join(bad)}: its packages are not verified"
            found.append(
                _rule(
                    host_id,
                    HARDENING,
                    "hardening.repo_unsigned",
                    "Package source not signature-checked",
                    "high",
                    path,
                    title,
                    "(repository)",
                )
            )
    return found


def _flag(value: str | None, default: bool) -> bool:
    text = (value or "").strip().lower()
    return True if text in _TRUE else False if text in _FALSE else default


def _dnf_findings(host_id: str, path: str, text: str, main_gpgcheck: bool) -> list[dict[str, Any]]:
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        parser.read_string(text)
    except configparser.Error:
        return []
    found = []
    for section in parser.sections():
        if section == "main":
            continue
        repo = parser[section]
        if not _flag(repo.get("enabled"), True):
            continue
        where = f"{path} [{section}]"
        if not _flag(repo.get("gpgcheck"), main_gpgcheck):
            title = f"dnf repository {section} ({path}) has gpgcheck off: its packages are not verified"
            found.append(
                _rule(
                    host_id,
                    HARDENING,
                    "hardening.repo_unsigned",
                    "Package source not signature-checked",
                    "high",
                    where,
                    title,
                    "(repository)",
                )
            )
        if not _flag(repo.get("sslverify"), True):
            title = f"dnf repository {section} ({path}) has sslverify off"
            found.append(
                _rule(
                    host_id,
                    HARDENING,
                    "hardening.repo_tls_unverified",
                    "Package source TLS not verified",
                    "medium",
                    where,
                    title,
                    "(repository)",
                )
            )
    return found


def repo_trust(host_id: str, outputs: dict[str, Any]) -> list[dict[str, Any]]:
    results = (outputs.get("repos") or {}).get("results", [])
    files = {item["item"]: _decoded(item) for item in results if not item.get("failed")}
    main = configparser.ConfigParser(interpolation=None, strict=False)
    for conf in ("/etc/dnf/dnf.conf", "/etc/yum.conf"):
        try:
            main.read_string(files.get(conf, ""))
        except configparser.Error:
            continue
    main_gpgcheck = _flag(main.get("main", "gpgcheck", fallback=None), False)  # dnf's own default: off
    found = []
    for path, text in sorted(files.items()):
        if path.endswith(".repo"):
            found += _dnf_findings(host_id, path, text, main_gpgcheck)
        elif path.endswith((".list", ".sources")):
            found += _apt_findings(host_id, path, text)
    return found


def world_writable(host_id: str, outputs: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        _rule(
            host_id,
            HARDENING,
            "hardening.world_writable_dir",
            "World-writable directory without the sticky bit",
            "medium",
            path,
            f"world-writable directory without the sticky bit: {path}",
            "(directory)",
        )
        for path in sorted(p for p in _lines(outputs.get("world_writable")) if p.startswith("/"))
    ]


def mac_status(host_id: str, outputs: dict[str, Any]) -> list[dict[str, Any]]:
    results = (outputs.get("mac") or {}).get("results", [])
    values = {item["item"]: _decoded(item).strip() for item in results if not item.get("failed")}
    apparmor = values.get("/sys/module/apparmor/parameters/enabled", "").upper() == "Y"
    selinux = values.get("/sys/fs/selinux/enforce", "") == "1"
    if apparmor or selinux:
        return []
    return [
        _rule(
            host_id,
            HARDENING,
            "hardening.mac_disabled",
            "No mandatory access control enforcing",
            "medium",
            "/",
            "neither AppArmor nor SELinux is enforcing",
            "(kernel)",
        )
    ]


CHECKS = (unowned_suid, modified_package_files, repo_trust, world_writable, mac_status)


def _timed_out(output: dict[str, Any]) -> bool:
    msg = str(output.get("msg") or "").lower()
    return "timed out" in msg or "expected time frame" in msg


def _denied(output: dict[str, Any]) -> list[str]:
    return [
        m.group("path") for line in str(output.get("stderr") or "").splitlines() if (m := _DENIED.match(line.strip()))
    ]


def _find_complete(output: dict[str, Any] | None, held: set[str]) -> str | None:
    """None if this `find` covered what it could and no held lead lies where it could not look."""
    if output is None or output.get("skipped") or _timed_out(output) or output.get("truncated"):
        return "did not finish"
    if output.get("rc") == 0:
        return None
    errors = [line for line in str(output.get("stderr") or "").splitlines() if line.strip()]
    denied = _denied(output)
    if output.get("rc") != 1 or len(denied) != len(errors):
        return f"failed (exit {output.get('rc')})"
    hidden = sorted(p for p in held if any(p == d or p.startswith(d.rstrip("/") + "/") for d in denied))
    return f"could not read where held leads are: {', '.join(hidden[:3])}" if hidden else None


def _owners_complete(outputs: dict[str, Any]) -> str | None:
    owners = outputs.get("owners")
    if owners is None:
        return None if not _suid_paths(outputs) else "did not run"
    results = owners.get("results", [])
    if any(r.get("rc") not in {0, 1} or (r.get("failed") and r.get("rc") is None) for r in results):
        return "a lookup did not finish"
    if not results:  # the host-side loop: it ran to its end, and every path has its own answer
        if owners.get("rc") != 0 or owners.get("truncated") or _timed_out(owners):
            return "the lookups did not finish"
        lines = _owner_lines(outputs)
        if any(rc not in ("0", "1") for rc, _d, _p in lines):
            return "a lookup did not finish"
        answered = {path for _rc, _d, path in lines}
        if any(p not in answered and _alias(p) not in answered for p in _suid_paths(outputs) if not _GLOB.search(p)):
            return "a path was not looked up"
    if len(_lines(outputs.get("suid"))) > MAX_PATHS:
        return f"more than {MAX_PATHS} SUID/SGID files: only the first {MAX_PATHS} were looked up"
    return None


def _verify_complete(outputs: dict[str, Any], held: set[str]) -> str | None:
    verify = outputs.get("verify")
    if verify is None or verify.get("skipped") or _timed_out(verify) or verify.get("truncated"):
        return "did not finish"
    if verify.get("rc") not in {0, 1}:
        return f"failed (exit {verify.get('rc')})"
    # the checksum (the third flag) could not be checked: dpkg prints `?` in every other position
    # always (it checks checksums only), so a `?` there says nothing about this file
    unverifiable = {path for flags, path, _ in _verify_entries(outputs) if len(flags) == 9 and flags[2] == "?"}
    hidden = sorted(held & unverifiable)
    return f"could not check held leads: {', '.join(hidden[:3])}" if hidden else None


def _repos_complete(outputs: dict[str, Any]) -> str | None:
    counts = str((outputs.get("repo_count") or {}).get("msg") or "").split()
    if "repos" not in outputs or len(counts) != 2:
        return "did not run"
    total, oversized = int(counts[0]), int(counts[1])
    if total - oversized > 200 or oversized:
        return f"{total} source files, {oversized} over 1 MiB: not all were read"
    return None


def _capped(found: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[str]]:
    kept: list[dict[str, Any]] = []
    over: list[str] = []
    per: dict[str, int] = {}
    for finding in found:
        rule = finding["rule"]["id"]
        per[rule] = per.get(rule, 0) + 1
        if per[rule] <= MAX_PER_CHECK:
            kept.append(finding)
        elif per[rule] == MAX_PER_CHECK + 1:
            over.append(f"{rule}: more than {MAX_PER_CHECK} findings, the rest not reported")
    return kept, over


def observations(
    host_id: str, outputs: dict[str, Any], held: set[str] | None = None
) -> tuple[list[dict[str, Any]], list[str]]:
    """(findings, why coverage is not complete). `held`: paths of the host's active integrity and
    hardening findings, which must not be retired on a collection that could not see them."""
    held = held or set()
    reasons = {
        "suid": _find_complete(outputs.get("suid"), held),
        "owners": _owners_complete(outputs),
        "verify": _verify_complete(outputs, held),
        "world_writable": _find_complete(outputs.get("world_writable"), held),
        "repos": _repos_complete(outputs),
        "mac": None if "mac" in outputs else "did not run",
    }
    found, over = _capped([o for check in CHECKS for o in check(host_id, outputs)])
    return found, [f"{name}: {why}" for name, why in reasons.items() if why] + over
