"""What root runs or loads without anyone asking, traced back to the packages (the integrity layer).

Input: the `collect: autorun` output of collect_integrity.yml (every file an autostart mechanism
of the OS reads, the listening sockets' programs and units, and whether a package owns each file
those name, with its mode and owner) and `collect: verify` (package files whose content changed).
Every byte is the host's: data only.

No list of names, paths or "bad programs": the OS's autostart mechanisms are a fixed, documented
set (systemd, cron, at, rc.local, init and profile scripts, PAM, the loader's preload and library
paths, udev, package-manager hooks, NSS, inetd), all of them are read, and what each entry runs or
loads is judged by where it comes from:
- `persistence.unowned_autorun` (high): an autostart entry no package installed (a unit file, a
  script in an autostart folder), or a program, script or library an entry makes root run or load
  that no package installed, or whose content differs from its package;
- `persistence.hijackable_autorun` (high): any of those files an account other than root may
  change (writable by others, or by a group or owner other than root);
- `persistence.unowned_listener` (high): a listening socket served by a program no package
  installed, or started by a unit no package installed (root sees which process holds a port).

Config files package tools generate (PAM's common files, nsswitch.conf, inetd.conf, root's shell
files) are judged by what they make root run or load, not by who wrote them.
"""

from __future__ import annotations

import base64
import binascii
import posixpath
import re
import shlex
from dataclasses import dataclass, field
from typing import Any

from src.posture.scanners.integrity import INTEGRITY, MAX_PATH, _rule, _verify_entries
from src.posture.scanners.triage import INTERPRETERS, _command, _cron_kind, _inner, _program, _tokens

MAX_FINDINGS = 1000
MAX_ENTRY_BYTES = 262_144
PATH_DIRS = ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin")
PAM_DIRS = ("/usr/lib/x86_64-linux-gnu/security", "/usr/lib/aarch64-linux-gnu/security", "/lib/security",
            "/lib64/security", "/usr/lib/security", "/usr/lib64/security", "/lib/x86_64-linux-gnu/security")  # fmt: skip
LIB_DIRS = ("/usr/lib/x86_64-linux-gnu", "/usr/lib/aarch64-linux-gnu", "/lib/x86_64-linux-gnu", "/usr/lib64", "/lib64")
UDEV_DIRS = ("/usr/lib/udev", "/lib/udev")
# files an autostart mechanism reads that package tools generate (or people keep): judged by what
# they make root run or load, never by who wrote them
CONFIG_SCRIPTS = ("/etc/profile", "/etc/bash.bashrc", "/etc/bashrc", "/etc/environment", "/root/.bashrc",
                  "/root/.profile", "/root/.bash_profile", "/root/.bash_login")  # fmt: skip
PROGRAM_MECHANISMS = ("systemd", "script")  # the entry file is itself what root runs
_EXEC = re.compile(r"^\s*Exec(?:Start|StartPre|StartPost|Reload|Stop|StopPost|Condition)\s*=\s*(.*)$")
_PRELOAD = re.compile(r"\bLD_(?:PRELOAD|LIBRARY_PATH|AUDIT)\s*=\s*[\"']?([^\"'\s;]+)")
_UDEV = re.compile(r"\b(?:RUN|PROGRAM|IMPORT\{program\})\s*(?:\{program\})?\+?==?\s*\"([^\"]*)\"")
_APT = re.compile(r"(?:Pre|Post)-Invoke(?:-Success)?|Pre-Install-Pkgs")
_QUOTED = re.compile(r"\"((?:[^\"\\]|\\.)*)\"")
_IGNORED = ("/dev/", "/proc/", "/sys/", "/run/")
_PAM_TYPES = {"auth", "account", "password", "session", "-auth", "-account", "-password", "-session"}
_PAM_OPTIONS = re.compile(r"^(?:debug|expose_authtok|seteuid|quiet|quiet_log|stdout|log=\S*|type=\S*)$")


@dataclass(frozen=True)
class File:
    owned: bool
    mode: int
    uid: str
    gid: str


@dataclass
class Collected:
    entries: list[tuple[str, str, str]] = field(default_factory=list)  # (mechanism, path, text)
    listeners: list[tuple[str, str, str, str]] = field(default_factory=list)  # (pid, port, exe, unit)
    files: dict[str, File] = field(default_factory=dict)
    expected: int | None = None
    broken: int = 0
    unreadable: int = 0  # files the scan identity may not read (root's crontab, its shell files)


def parse(output: dict[str, Any] | None) -> Collected:
    found = Collected()
    for line in str((output or {}).get("stdout") or "").splitlines():
        kind = line[:2]
        if kind == "N\t" and line[2:].isdigit():
            found.expected = int(line[2:])
        elif kind == "E\t":
            parts = line.split("\t", 3)
            if len(parts) != 4 or not parts[3].startswith("/"):
                found.broken += 1
                continue
            try:
                text = base64.b64decode(parts[2], validate=True)[:MAX_ENTRY_BYTES].decode("utf-8", "replace")
            except (binascii.Error, ValueError):
                found.broken += 1
                continue
            found.entries.append((parts[1][:16], parts[3][:MAX_PATH], text))
        elif kind == "R\t":
            found.unreadable += 1
        elif kind == "L\t":
            parts = line.split("\t")
            if len(parts) == 5 and parts[1].isdigit():
                found.listeners.append((parts[1], parts[2][:8], parts[3][:MAX_PATH], parts[4][:256]))
        elif kind == "C\t":
            parts = line.split("\t", 5)
            if (
                len(parts) == 6
                and parts[1] in ("O", "U")
                and re.fullmatch(r"[0-7]{1,5}", parts[2])
                and parts[5].startswith("/")
            ):
                found.files[parts[5][:MAX_PATH]] = File(parts[1] == "O", int(parts[2], 8), parts[3][:12], parts[4][:12])
    return found


def _canonical(path: str, files: dict[str, File]) -> str:
    """One name per file on a merged-/usr host: /lib/x and /usr/lib/x are the same file."""
    if re.match(r"^/(?:bin|sbin|lib|lib32|lib64)/", path) and f"/usr{path}" in files:
        return f"/usr{path}"
    return path


def _resolve(word: str, files: dict[str, File], dirs: tuple[str, ...] = PATH_DIRS) -> str | None:
    """A word as the path the host has: absolute as given (normalised), bare looked up in `dirs`."""
    word = word.strip("'\"`")
    if word.startswith("/"):
        path = posixpath.normpath(word)
        return None if path.startswith(_IGNORED) else _canonical(path, files)
    if not word or not re.fullmatch(r"[A-Za-z0-9._+-]{1,255}", word):
        return None
    return next((f"{d}/{word}" for d in dirs if f"{d}/{word}" in files), None)


def _shell(command: str, files: dict[str, File], depth: int = 0) -> list[str]:
    """The programs a shell command line runs, and the scripts its interpreters (or `source`) read."""
    found, segment = [], []
    for token in [*_tokens(command[:4096]), ";"]:
        if token not in (";", "&&", "||", "|", "&", "(", ")", ";;"):
            segment.append(token)
            continue
        raw, segment = segment, []
        if depth < 3:
            for inner in _inner(raw):
                found += _shell(inner, files, depth + 1)
        words = _program(raw)
        if not words or words[0] in ("cd", "test", "[", "true", "false", "exit", "echo", "export", "set", ":"):
            continue
        program = words[0].strip("`")
        name = program.rsplit("/", 1)[-1]
        if program in (".", "source") or INTERPRETERS.fullmatch(name) or name == "env":
            args = [w for w in words[1:] if not w.startswith("-")]
            found += [p for p in [_resolve(args[0], files)] if p] if args and "-c" not in words[1:] else []
        if program not in (".", "source"):
            found += [p for p in [_resolve(program, files)] if p]
    return found


def _systemd(text: str, files: dict[str, File]) -> list[str]:
    found = []
    for line in text.splitlines():
        if match := _EXEC.match(line):
            found += _shell(re.sub(r"^[@\-:+!|]+", "", match[1].strip()), files)
        found += [p for p in (_resolve(v, files) for v in _PRELOAD.findall(line)) if p]
    return found


def _cron(path: str, text: str, files: dict[str, File]) -> list[str]:
    kind, found = _cron_kind(path), []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*=", stripped):
            continue
        found += _shell(_command(stripped, kind), files)
    return found


def _pam(text: str, files: dict[str, File]) -> list[str]:
    found = []
    for line in text.splitlines():
        words = line.split("#", 1)[0].split()
        if len(words) < 3 or words[0] not in _PAM_TYPES:
            continue
        control_end = 2
        if words[1].startswith("["):  # [success=1 default=ignore]
            control_end = next((i + 1 for i, w in enumerate(words[1:], 1) if w.endswith("]")), len(words))
        if control_end >= len(words):
            continue
        module, args = words[control_end], words[control_end + 1 :]
        found += [p for p in [_resolve(module, files, PAM_DIRS)] if p]
        if module.rsplit("/", 1)[-1] == "pam_exec.so":
            rest = [a for a in args if not _PAM_OPTIONS.match(a)]
            found += _shell(" ".join(shlex.quote(a) for a in rest), files) if rest else []
    return found


def _references(mechanism: str, path: str, text: str, files: dict[str, File]) -> list[str]:
    """The programs, scripts and libraries this entry makes root run or load."""
    if mechanism == "systemd":
        return _systemd(text, files)
    if mechanism == "cron":
        return _cron(path, text, files)
    if mechanism == "pam":
        return _pam(text, files)
    if mechanism == "preload":
        return [p for p in (_resolve(w, files) for w in re.split(r"[\s:]+", text.split("#", 1)[0])) if p]
    if mechanism == "libpath":
        return []  # folders: judged by who may change them (_folders), not by a package listing them
    if mechanism == "udev":
        return [p for cmd in _UDEV.findall(text) for p in _shell(cmd, files)]
    if mechanism == "apt":
        return [p for line in text.splitlines() if _APT.search(line) for cmd in _QUOTED.findall(line)
                for p in _shell(cmd, files)]  # fmt: skip
    if mechanism == "script":
        found = [p for p in (_resolve(v, files) for v in _PRELOAD.findall(text)) if p]
        if path in CONFIG_SCRIPTS:  # what they run is shell code like any other: its absolute programs
            found += [p for line in text.splitlines() if not line.lstrip().startswith("#")
                      for p in _shell(line, files) if p.startswith("/")]  # fmt: skip
        return found
    if mechanism == "config":
        return _config(path, text, files)
    return []


def _config(path: str, text: str, files: dict[str, File]) -> list[str]:
    found = []
    for line in text.splitlines():
        words = line.split("#", 1)[0].split()
        if path.endswith("nsswitch.conf") and words and words[0].endswith(":"):
            for name in (w for w in words[1:] if not w.startswith("[")):
                found += [p for p in [_resolve(f"libnss_{name}.so.2", files, LIB_DIRS)] if p]
        elif path.endswith("inetd.conf") and len(words) >= 6:
            found += _shell(" ".join(shlex.quote(w) for w in words[5:]), files)
        elif "/xinetd.d/" in path and len(words) >= 3 and words[0] == "server" and words[1] == "=":
            found += [p for p in [_resolve(words[2], files)] if p]
        elif "/autostart/" in path and line.startswith("Exec="):
            found += _shell(line[5:], files)
    return found


def _folders(text: str, files: dict[str, File]) -> list[str]:
    """Library folders a loader configuration names that an account other than root may change."""
    found = []
    for line in text.splitlines():
        words = line.split("#", 1)[0].split()
        if words and not words[0].startswith("include") and words[0].startswith("/"):
            info = files.get(_canonical(posixpath.normpath(words[0]), files))
            if info is not None and _writable_by_others(info):
                found.append(words[0])
    return found


def _writable_by_others(info: File) -> bool:
    return bool(info.mode & 0o002) or info.uid != "0" or (bool(info.mode & 0o020) and info.gid != "0")


def _changed(outputs: dict[str, Any]) -> set[str]:
    """Package files whose content differs from the package (dpkg --verify, rpm -V)."""
    return {posixpath.normpath(path) for flags, path, _config in _verify_entries(outputs)
            if len(flags) == 9 and flags[2] == "5"}  # fmt: skip


def _finding(host_id: str, rule: str, path: str, title: str, package: str = "(not packaged)") -> dict[str, Any]:
    names = {"persistence.unowned_autorun": "Autostart entry or program no package installed",
             "persistence.hijackable_autorun": "Autostart file another account may change",
             "persistence.unowned_listener": "Listening program or unit no package installed"}  # fmt: skip
    return _rule(host_id, INTEGRITY, rule, names[rule], "high", path, title[:300], package)


def findings(host_id: str, outputs: dict[str, Any]) -> list[dict[str, Any]]:
    collected, changed = parse(outputs.get("autorun")), _changed(outputs)
    files, found, seen = collected.files, [], set()

    def add(rule: str, path: str, title: str) -> None:
        if (rule, path) not in seen and len(found) < MAX_FINDINGS:
            seen.add((rule, path))
            found.append(_finding(host_id, rule, path, title))

    for mechanism, path, text in collected.entries:
        own = files.get(path)
        if mechanism in PROGRAM_MECHANISMS and path not in CONFIG_SCRIPTS and own is not None:
            if not own.owned:
                add("persistence.unowned_autorun", path, f"{mechanism} entry no package installed: {path}")
            elif path in changed:
                add("persistence.unowned_autorun", path, f"{mechanism} entry differs from its package: {path}")
        if own is not None and _writable_by_others(own):
            add("persistence.hijackable_autorun", path, f"{path} ({mechanism}, read by root) may be changed by "
                f"another account (mode {own.mode:o}, owner {own.uid}:{own.gid})")  # fmt: skip
        if mechanism == "libpath":
            for folder in _folders(text, files):
                add("persistence.hijackable_autorun", folder, f"{path} makes every program load libraries from "
                    f"{folder}, which another account may change")  # fmt: skip
        for ref in dict.fromkeys(_references(mechanism, path, text, files)):
            info = files.get(ref)
            if info is None:
                continue
            if not info.owned:
                add("persistence.unowned_autorun", ref, f"{path} ({mechanism}) makes root run or load {ref}, "
                    "which no package installed")  # fmt: skip
            elif ref in changed:
                add("persistence.unowned_autorun", ref, f"{path} ({mechanism}) makes root run or load {ref}, "
                    "which differs from its package")  # fmt: skip
            if _writable_by_others(info):
                add("persistence.hijackable_autorun", ref, f"{ref} (run or loaded by root through {path}) may be "
                    f"changed by another account (mode {info.mode:o}, owner {info.uid}:{info.gid})")  # fmt: skip
    found += _listeners(host_id, collected, changed, seen)
    return found


def _listeners(host_id: str, collected: Collected, changed: set[str], seen: set) -> list[dict[str, Any]]:
    units: dict[str, str] = {}
    for mechanism, path, _text in collected.entries:  # in systemd's order: the first of a name is the one it runs
        if mechanism == "systemd":
            units.setdefault(path.rsplit("/", 1)[-1], path)
    found = []
    for _pid, port, exe, unit in collected.listeners:
        info = collected.files.get(exe)
        unit_path = units.get(unit, "")
        unit_info = collected.files.get(unit_path)
        why = ("no package installed its program" if info is not None and not info.owned
               else "its program differs from its package" if exe in changed
               else f"no package installed its unit {unit}" if unit_info is not None and not unit_info.owned
               else None)  # fmt: skip
        if why and ("persistence.unowned_listener", f"{exe}:{port}") not in seen:
            seen.add(("persistence.unowned_listener", f"{exe}:{port}"))
            found.append(_finding(host_id, "persistence.unowned_listener", exe or unit_path,
                                  f"port {port} is served by {exe or '?'} ({unit or 'no unit'}): {why}"))  # fmt: skip
    return found


def gaps(outputs: dict[str, Any]) -> list[str]:
    output = outputs.get("autorun")
    if output is None:
        manager = str((outputs.get("package_manager") or {}).get("msg") or "").strip()
        return ["autorun: did not report"] if manager in ("dpkg", "rpm") else []
    collected = parse(output)
    if output.get("truncated") or output.get("rc") not in (0, None):
        return ["autorun: did not finish"]
    if collected.unreadable:
        return [f"autorun: {collected.unreadable} autostart files are not readable by the scan identity"]
    if collected.expected is None or collected.broken or len(collected.entries) < collected.expected:
        return ["autorun: not every autostart file came back whole"]
    return []
