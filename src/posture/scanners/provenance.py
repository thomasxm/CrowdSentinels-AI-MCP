"""What root runs or loads without anyone asking, traced back to the packages (the integrity layer).

Two steps, so the host never decides what is looked at:
1. `collect: autorun` (collect_integrity.yml): every file an autostart mechanism of the OS reads,
   with its size, and the listening sockets' processes (program, unit, command line).
2. The controller works out everything those files make root run, load or read
   (provenance_refs.py) and `collect: lookup` (collect_provenance.yml) looks up exactly those
   paths: owner package, mode, owner account, what kind of file, the path it really is.

Every limit on either side is said, and anything short of a whole reading is a gap: the host
then retires nothing.

No list of names, paths or "bad programs": what each entry runs or loads is judged by where it
comes from:
- `persistence.unowned_autorun` (high): an autostart entry no package installed (a unit, a system
  crontab, a script in an autostart folder, a service definition), or a program, script or
  library an entry makes root run or load that no package installed, that a local dpkg diversion
  put in a package's place, or whose content differs from its package;
- `persistence.hijackable_autorun` (high): any of those files, or a file or library folder root
  reads through them, that an account other than root may change;
- `persistence.unowned_listener` (high): a listening socket served by a program no package
  installed (or no longer on disk), by an interpreter running such a script, or started by a
  unit no package installed.

Configuration that package tools generate or people keep (PAM, the loader's and udev's, apt's,
sysctl's, modprobe's, logrotate's, root's shell files) and anything systemd generates at run
time (/run) are judged by what they make root run or load, not by who wrote them. A user's own
crontab or queued job runs as that user: only its being changeable by other accounts is judged.
"""

from __future__ import annotations

import base64
import binascii
import posixpath
import re
from dataclasses import dataclass, field
from typing import Any

from src.posture.scanners import provenance_refs as refs
from src.posture.scanners.integrity import INTEGRITY, MAX_PATH, _rule, _verify_entries
from src.posture.scanners.triage import INTERPRETERS

MAX_FINDINGS = 2000
MAX_LOOKUPS = 20_000
MAX_ENTRY_BYTES = 1 << 20  # what the host sends of each file
SELF_JUDGED = ("systemd", "script", "cron", "config")  # mechanisms whose files are themselves checked against packages
_CONFIG_SELF = re.compile(r"^/etc/(?:xinetd\.d|xdg/autostart)/|^/usr/share/dbus-1/system-services/")
_SYSTEM_CRON = re.compile(r"^/etc/(?:crontab|anacrontab|cron\.d/.+)$")
_SPOOL = re.compile(r"^/var/spool/cron/(?:crontabs/|tabs/)?([^/]+)$")
_SNAP_MOUNT = re.compile(r"/snap/[a-z0-9][a-z0-9-]{0,39}(?:_[a-z0-9]{1,40})?/[A-Za-z0-9.]{1,20}")
_SNAP_UNIT = re.compile(r"^/etc/systemd/system/snap[.-]([a-z0-9][a-z0-9-]{0,39})(?:_[a-z0-9]+)?[.-][^/]*$")


@dataclass(frozen=True)
class Answer:
    owner: str  # O a package's, U no package's, L put in a package's place by a local diversion
    mode: int
    uid: str
    gid: str
    kind: str  # x executable, s script, e ELF, d folder, - other
    real: str


@dataclass
class Collected:
    entries: list[tuple[str, str, str]] = field(default_factory=list)  # (mechanism, path, text)
    sizes: dict[str, int] = field(default_factory=dict)
    listeners: list[tuple[str, str, str, str, str]] = field(default_factory=list)  # (pid, port, unit, cmdline, exe)
    identity: str | None = None
    expected: int | None = None
    broken: int = 0
    unreadable: list[str] = field(default_factory=list)
    cut_listeners: bool = False
    snaps: list[str] = field(default_factory=list)  # mount points of the snap images snapd mounted


def parse(output: dict[str, Any] | None) -> Collected:
    found = Collected()
    for line in str((output or {}).get("stdout") or "").splitlines():
        kind, _, rest = line.partition("\t")
        if kind == "I":
            found.identity = rest.strip()[:12]
        elif kind == "N" and rest.isdigit():
            found.expected = int(rest)
        elif kind == "Z":
            size, _, path = rest.partition("\t")
            found.sizes[path[:MAX_PATH]] = int(size) if size.isdigit() else -1
        elif kind == "E":
            parts = rest.split("\t", 2)
            if len(parts) != 3 or not parts[2].startswith("/"):
                found.broken += 1
                continue
            try:
                text = base64.b64decode(parts[1], validate=True)[:MAX_ENTRY_BYTES].decode("utf-8", "replace")
            except (binascii.Error, ValueError):
                found.broken += 1
                continue
            found.entries.append((parts[0][:16], parts[2][:MAX_PATH], text))
        elif kind == "R":
            found.unreadable.append(rest[:MAX_PATH])
        elif kind == "L":
            parts = rest.split("\t", 4)
            if len(parts) == 5 and parts[0].isdigit():
                try:
                    cmdline = base64.b64decode(parts[3], validate=True)[:4096].decode("utf-8", "replace")
                except (binascii.Error, ValueError):
                    cmdline = ""
                found.listeners.append((parts[0], parts[1][:8], parts[2][:256], cmdline, parts[4][:MAX_PATH]))
        elif kind == "T" and rest == "listeners":
            found.cut_listeners = True
        elif kind == "S" and _SNAP_MOUNT.fullmatch(rest):
            found.snaps.append(rest)
    return found


def _interpreted(cmdline: str) -> list[str]:
    """The script an interpreter serving a socket runs (`python3 /srv/app.py`)."""
    words = cmdline.split()
    if not words or not INTERPRETERS.fullmatch(words[0].rsplit("/", 1)[-1]):
        return []
    return [w for w in words[1:] if w.startswith("/")][:1]


def plan(collected: Collected) -> tuple[list[str], dict[str, int], list[tuple[str, str, str, refs.Ref]]]:
    """(the host's request lines, {request: index}, [(mechanism, entry path, run-as, reference)]):
    the same for the same collection, so the answers are read back by line number."""
    loader = refs.folders(collected.entries)
    lines: dict[str, int] = {}

    def ask(line: str) -> None:
        if "\n" not in line and line not in lines:
            lines[line] = len(lines) + 1

    wanted = []
    for mechanism, path, text in collected.entries:
        ask(f"P {path}")
        for ref in refs.references(mechanism, path, text, loader):
            wanted.append((mechanism, path, ref))
            for candidate in ref.candidates:
                ask(f"P {candidate}")
            if ref.how == refs.FOLDER and not refs.trusted(ref.candidates[0]):
                ask(f"L {ref.candidates[0]}")
    for _pid, _port, _unit, cmdline, exe in collected.listeners:
        for path in [exe, *_interpreted(cmdline)]:
            if path.startswith("/") and not path.endswith(" (deleted)"):
                ask(f"P {path}")
    return list(lines), lines, wanted


@dataclass
class Answers:
    files: dict[int, Answer] = field(default_factory=dict)
    missing: set[int] = field(default_factory=set)
    unreadable: set[int] = field(default_factory=set)
    listed: set[int] = field(default_factory=set)
    libraries: dict[int, list[tuple[str, bool, Answer]]] = field(default_factory=dict)
    cut: set[int] = field(default_factory=set)
    count: int | None = None


def answers(output: dict[str, Any] | None) -> Answers:
    found = Answers()
    for line in str((output or {}).get("stdout") or "").splitlines():
        parts = line.split("\t")
        kind, number = parts[0], parts[1] if len(parts) > 1 else ""
        if not number.isdigit():
            continue
        n = int(number)
        if kind == "C" and len(parts) >= 8 and re.fullmatch(r"[0-7]{1,5}", parts[3]):
            found.files[n] = Answer(parts[2][:1], int(parts[3], 8), parts[4][:12], parts[5][:12], parts[6][:1],
                                    "\t".join(parts[7:])[:MAX_PATH])  # fmt: skip
        elif kind == "D" and len(parts) >= 8 and re.fullmatch(r"[0-7]{1,5}", parts[4]):
            library = Answer(parts[2][:1], int(parts[4], 8), parts[5][:12], parts[6][:12], "e", "\t".join(parts[7:]))
            found.libraries.setdefault(n, []).append((library.real, parts[3] == "1", library))
        elif kind == "M":
            found.missing.add(n)
        elif kind == "X":
            found.unreadable.add(n)
        elif kind == "K":
            found.listed.add(n)
        elif kind == "T":
            found.cut.add(n)
        elif kind == "Q":
            found.count = n
    return found


def _others_may_change(info: Answer, also: str | None = None) -> bool:
    """Writable by everyone, or owned (or group-writable) by an account other than root (and `also`)."""
    owners = {"0", also} if also else {"0"}
    return bool(info.mode & 0o002) or info.uid not in owners or (bool(info.mode & 0o020) and info.gid != "0")


def _changed(outputs: dict[str, Any]) -> set[str]:
    """Package files whose content differs from the package (dpkg --verify, rpm -V), by real path."""
    found = set()
    for flags, path, _config in _verify_entries(outputs):
        if len(flags) == 9 and flags[2] == "5":
            path = posixpath.normpath(path)
            found |= {path, f"/usr{path}" if re.match(r"^/(?:bin|sbin|lib|lib32|lib64)/", path) else path}
    return found


def _run_as(mechanism: str, path: str, entry: Answer | None) -> str | None:
    """The account an entry's commands run as: root, or (a user's crontab or queued job) its uid."""
    if mechanism == "atjob":
        return entry.uid if entry else None
    spool = _SPOOL.match(path)
    if mechanism == "cron" and spool and spool[1] != "root":
        return entry.uid if entry else None
    return "0"


def _self_judged(mechanism: str, path: str) -> bool:
    if mechanism not in SELF_JUDGED or path.startswith("/run/"):
        return False
    if mechanism == "script":
        return path not in refs.SHELL_FILES
    if mechanism == "cron":
        return bool(_SYSTEM_CRON.match(path))
    return mechanism == "systemd" or (mechanism == "config" and bool(_CONFIG_SELF.match(path)))


def _finding(host_id: str, rule: str, path: str, title: str) -> dict[str, Any]:
    names = {"persistence.unowned_autorun": "Autostart entry or program no package installed",
             "persistence.hijackable_autorun": "Autostart file another account may change",
             "persistence.unowned_listener": "Listening program or unit no package installed"}  # fmt: skip
    return _rule(host_id, INTEGRITY, rule, names[rule], "high", path, title[:300], "(not packaged)")


def _not_packaged(info: Answer, changed: set[str]) -> str | None:
    if info.owner == "U":
        return "which no package installed"
    if info.owner == "L":
        return "which a local dpkg diversion put in its package's place"
    return "which differs from its package" if info.real in changed else None


class _Judge:
    def __init__(self, host_id: str, collected: Collected, got: Answers, index: dict[str, int], changed: set[str]):
        self.host_id, self.collected, self.got, self.index, self.changed = host_id, collected, got, index, changed
        self.found: list[dict[str, Any]] = []
        self.seen: set[tuple[str, str]] = set()
        self.overflow = False
        self.snaps = {m.split("/")[2].split("_")[0] for m in collected.snaps}
        self.texts = {path: text for _m, path, text in collected.entries}

    def packaged_why(self, info: Answer) -> str | None:
        """Why a file is not its package's, or None; files inside a snap image snapd mounted are
        that snap's (read-only, from snapd's store)."""
        if any(info.real.startswith(f"{mount}/") for mount in self.collected.snaps):
            return None
        return _not_packaged(info, self.changed)

    def snap_unit(self, path: str) -> bool:
        """A unit snapd wrote for a snap it has mounted (snapd marks its own: X-Snappy=yes)."""
        match = _SNAP_UNIT.match(path)
        return bool(match and match[1] in self.snaps and "X-Snappy=yes" in self.texts.get(path, ""))

    def add(self, rule: str, path: str, title: str) -> None:
        if (rule, path) in self.seen:
            return
        if len(self.found) >= MAX_FINDINGS:
            self.overflow = True
            return
        self.seen.add((rule, path))
        self.found.append(_finding(self.host_id, rule, path, title))

    def answer(self, path: str) -> Answer | None:
        return self.got.files.get(self.index.get(f"P {path}", -1))

    def resolved(self, ref: refs.Ref) -> Answer | None:
        """The first candidate that exists (the one the mechanism uses)."""
        return next((a for a in map(self.answer, ref.candidates) if a is not None), None)

    def entry(self, mechanism: str, path: str) -> None:
        own = self.answer(path)
        if own is None or own.real in ("/dev/null", ""):
            return
        run_as = _run_as(mechanism, path, own)
        if (
            run_as == "0"
            and _self_judged(mechanism, path)
            and not self.snap_unit(path)
            and (why := self.packaged_why(own))
        ):
            where = path if own.real == path else f"{path} ({own.real})"
            self.add("persistence.unowned_autorun", path, f"{mechanism} entry {where}, read by root, {why}")
        if _others_may_change(own, None if run_as == "0" else run_as):
            self.add("persistence.hijackable_autorun", path, f"{path} ({mechanism}, read by root) may be changed "
                     f"by another account (mode {own.mode:o}, owner {own.uid}:{own.gid})")  # fmt: skip

    def reference(self, mechanism: str, path: str, ref: refs.Ref) -> None:
        info = self.resolved(ref)
        if info is None or info.kind == "d" and ref.how != refs.FOLDER:
            return
        own = self.answer(path)
        run_as = _run_as(mechanism, path, own)
        if ref.how == refs.FOLDER:
            self.folder(path, ref.candidates[0], info)
            return
        if ref.how == refs.NAMED and info.kind not in ("x", "s", "e"):
            return
        if run_as == "0" and ref.how != refs.READ and (why := self.packaged_why(info)):
            self.add("persistence.unowned_autorun", info.real, f"{path} ({mechanism}) makes root run or load "
                     f"{info.real}, {why}")  # fmt: skip
        if run_as is not None and _others_may_change(info, None if run_as == "0" else run_as):
            self.add("persistence.hijackable_autorun", info.real, f"{info.real} (run or read through {path}) may be "
                     f"changed by another account (mode {info.mode:o}, owner {info.uid}:{info.gid})")  # fmt: skip

    def folder(self, path: str, folder: str, info: Answer) -> None:
        if _others_may_change(info):
            self.add("persistence.hijackable_autorun", folder, f"{path} makes programs load libraries from {folder}, "
                     "which another account may change")  # fmt: skip
        for library, shadows, lib in self.got.libraries.get(self.index.get(f"L {folder}", -1), []):
            if shadows and lib.owner != "O":
                self.add("persistence.unowned_autorun", library, f"{library}, which no package installed, is loaded "
                         f"instead of the system library of its name ({path} names {folder})")  # fmt: skip
            if _others_may_change(lib):
                self.add("persistence.hijackable_autorun", library, f"{library} (loaded through {path}) may be "
                         f"changed by another account (mode {lib.mode:o}, owner {lib.uid}:{lib.gid})")  # fmt: skip

    def listeners(self) -> None:
        units: dict[str, str] = {}
        for mechanism, path, _text in self.collected.entries:  # systemd's order: the first of a name is the one it runs
            if mechanism == "systemd":
                units.setdefault(path.rsplit("/", 1)[-1], path)
        for _pid, port, unit, cmdline, exe in self.collected.listeners:
            info = self.answer(exe) if exe.startswith("/") else None
            script = next((a for a in map(self.answer, _interpreted(cmdline)) if a is not None), None)
            unit_info = self.answer(units.get(unit, ""))
            why = ("its program is no longer on disk" if exe.endswith(" (deleted)") or exe.startswith("/memfd:")
                   else f"its program {exe}, {w}" if info and (w := self.packaged_why(info))
                   else f"its script {script.real}, {w}" if script and (w := self.packaged_why(script))
                   else f"its unit {unit}, which no package installed" if unit_info and unit_info.owner != "O"
                   and not units.get(unit, "").startswith("/run/") and not self.snap_unit(units.get(unit, ""))
                   else None)  # fmt: skip
            if why:
                self.add("persistence.unowned_listener", f"{exe or unit}:{port}", f"port {port} is served by "
                         f"{exe or '?'} ({unit or 'no unit'}): {why}")  # fmt: skip


def findings(host_id: str, outputs: dict[str, Any]) -> list[dict[str, Any]]:
    collected = parse(outputs.get("autorun"))
    _lines, index, wanted = plan(collected)
    judge = _Judge(host_id, collected, answers(outputs.get("lookup")), index, _changed(outputs))
    for mechanism, path, _text in collected.entries:
        judge.entry(mechanism, path)
    for mechanism, path, ref in wanted:
        judge.reference(mechanism, path, ref)
    judge.listeners()
    return judge.found


def requests(outputs: dict[str, Any]) -> list[str]:
    """The lookups this host's collection needs (empty when there is nothing to look up)."""
    return plan(parse(outputs.get("autorun")))[0]


def _collection_gaps(output: dict[str, Any], collected: Collected) -> list[str]:
    found = []
    if output.get("truncated") or output.get("rc") not in (0, None):
        return ["autorun: did not finish"]
    if collected.identity != "0":
        found.append("autorun: only root sees every autostart file and listening process")
    if collected.unreadable:
        found.append(f"autorun: {len(collected.unreadable)} autostart files or folders are not readable")
    if (
        collected.expected is None
        or collected.broken
        or len(collected.entries) + len(collected.unreadable) < collected.expected
    ):
        found.append("autorun: not every autostart file came back whole")
    if any(size < 0 or size > MAX_ENTRY_BYTES for size in collected.sizes.values()):
        found.append("autorun: an autostart file is larger than posture reads")
    if collected.cut_listeners:
        found.append("autorun: more listening processes than posture reads")
    return found


def gaps(outputs: dict[str, Any]) -> list[str]:
    output = outputs.get("autorun")
    if output is None:
        manager = str((outputs.get("package_manager") or {}).get("msg") or "").strip()
        return ["autorun: did not report"] if manager in ("dpkg", "rpm") else []
    collected = parse(output)
    found = _collection_gaps(output, collected)
    lines, _index, _wanted = plan(collected)
    if len(lines) > MAX_LOOKUPS:
        return [*found, "autorun: more paths to look up than posture reads"]
    lookup = outputs.get("lookup")
    if lines and lookup is None:
        return [*found, "autorun: the lookup did not run"]
    if lookup is not None and (lookup.get("truncated") or lookup.get("rc") not in (0, None)):
        return [*found, "autorun: the lookup did not finish"]
    got = answers(lookup)
    answered = set(got.files) | got.missing | got.listed
    numbers = set(range(1, len(lines) + 1))
    if lines and (got.count != len(lines) or numbers - answered - got.unreadable):
        found.append("autorun: not every path was looked up")
    if got.unreadable & numbers or got.cut:
        found.append("autorun: some paths or library folders could not be read whole")
    judge_overflow = len(findings("h", outputs)) >= MAX_FINDINGS
    return [*found, *(["autorun: more findings than posture reports"] if judge_overflow else [])]
