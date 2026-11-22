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
  installed (or no longer on disk, or not the file its path now names), by an interpreter
  running such a script, or started by a unit no package installed.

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
MAX_LOADER_FOLDERS = 64  # folders ld.so.conf names: each bare library name is looked for in every one
MAX_SCRIPT_ARGS = 8  # an interpreter's arguments that may be its script
MAX_ENTRY_BYTES = 1 << 20  # what the host sends of each file
SELF_JUDGED = ("systemd", "script", "cron", "config")  # mechanisms whose files are themselves checked against packages
_CONFIG_SELF = re.compile(r"^/etc/(?:xinetd\.d|xdg/autostart)/|^/usr/share/dbus-1/system-services/")
_SYSTEM_CRON = re.compile(r"^/etc/(?:crontab|anacrontab|cron\.d/.+)$")
_SPOOL = re.compile(r"^/var/spool/cron/(?:crontabs/|tabs/)?([^/]+)$")
_SNAP_MOUNT = re.compile(r"/snap/[a-z0-9][a-z0-9-]{0,39}(?:_[a-z0-9]{1,40})?/[A-Za-z0-9.]{1,20}")
_SNAP_UNIT = re.compile(r"^/etc/systemd/system/snap[.-]([a-z0-9][a-z0-9-]{0,39})(?:_[a-z0-9]+)?[.-][^/]*$")
_INODE = re.compile(r"[0-9]{1,20}:[0-9]{1,20}")


def _lines(output: dict[str, Any] | None) -> list[str]:
    """The host's lines, split at line feeds only: any other control character stays in its line."""
    return str((output or {}).get("stdout") or "").split("\n")


def _b64(text: str, limit: int) -> str | None:
    try:
        return base64.b64decode(text, validate=True)[:limit].decode("utf-8", "replace")
    except (binascii.Error, ValueError):
        return None


@dataclass(frozen=True)
class Answer:
    owner: str  # O a package's, U no package's, L put in a package's place by a local diversion
    mode: int
    uid: str
    gid: str
    kind: str  # x executable, s script, e ELF, d folder, c device, - other
    real: str
    inode: str = "-"  # device:inode


@dataclass(frozen=True)
class Listener:
    pid: str
    port: str
    unit: str
    cmdline: str
    inode: str  # device:inode of the program the process runs
    cwd: str
    namespace: str  # same: the host's own mount namespace; other: a container's or a private one
    exe: str


@dataclass
class Collected:
    entries: list[tuple[str, str, str]] = field(default_factory=list)  # (mechanism, path, text)
    sizes: dict[str, int] = field(default_factory=dict)
    listeners: list[Listener] = field(default_factory=list)
    identity: str | None = None
    expected: int | None = None
    broken: int = 0
    unreadable: list[str] = field(default_factory=list)
    odd_names: list[str] = field(default_factory=list)  # folders holding a name with a line break or a tab
    dangling: dict[str, str] = field(default_factory=dict)  # link -> its target, which does not exist
    repeated: int = 0  # lines a whole reading has once (I, N, P) seen again: the output was tampered with
    cut_listeners: bool = False
    sockets: str | None = None  # ok, or why there is no socket list
    snaps: list[str] = field(default_factory=list)  # mount points of the snap images snapd mounted


def parse(output: dict[str, Any] | None) -> Collected:
    found = Collected()
    for line in _lines(output):
        kind, _, rest = line.partition("\t")
        if kind == "I":
            found.repeated += found.identity is not None
            found.identity = rest.strip()[:12]
        elif kind == "N" and rest.isdigit():
            found.repeated += found.expected is not None
            found.expected = int(rest)
        elif kind == "Z":
            size, _, path = rest.partition("\t")
            found.sizes[path[:MAX_PATH]] = int(size) if size.isdigit() else -1
        elif kind == "E":
            parts = rest.split("\t", 2)
            text = _b64(parts[1], MAX_ENTRY_BYTES) if len(parts) == 3 and parts[2].startswith("/") else None
            if text is None:
                found.broken += 1
                continue
            found.entries.append((parts[0][:16], parts[2][:MAX_PATH], text))
        elif kind == "R":
            found.unreadable.append(rest[:MAX_PATH])
        elif kind == "W":
            found.odd_names.append(rest[:MAX_PATH])
        elif kind == "G":
            target, _, link = rest.partition("\t")
            if link.startswith("/") and (text := _b64(target, MAX_PATH)) is not None:
                found.dangling[link[:MAX_PATH]] = posixpath.join(posixpath.dirname(link), text.strip("\n"))
            else:
                found.broken += 1
        elif kind == "P":
            found.repeated += found.sockets is not None
            found.sockets = rest.strip()[:16]
        elif kind == "L":
            parts = rest.split("\t")
            exe = _b64(parts[7], MAX_PATH) if len(parts) == 8 and parts[0].isdigit() else None
            if exe is None or "\n" in exe:
                found.broken += 1
                continue
            found.listeners.append(Listener(parts[0], parts[1][:8], parts[2][:256], _b64(parts[3], 4096) or "",
                                            parts[4] if _INODE.fullmatch(parts[4]) else "-",
                                            _b64(parts[5], MAX_PATH) or "", parts[6][:8], exe))  # fmt: skip
        elif kind == "T" and rest == "listeners":
            found.cut_listeners = True
        elif kind == "S" and _SNAP_MOUNT.fullmatch(rest):
            found.snaps.append(rest)
    return found


def _interpreted(listener: Listener) -> list[str]:
    """Where the script an interpreter serving a socket may be: each of its first arguments that is
    not an option, absolute or in the process's folder. The host says which exist; the first
    regular file among them is the script (an option's value, `-W ignore`, names nothing)."""
    words = listener.cmdline.split()
    if not words or not INTERPRETERS.fullmatch(words[0].rsplit("/", 1)[-1]):
        return []
    found = []
    for word in [w for w in words[1:] if not w.startswith("-")][:MAX_SCRIPT_ARGS]:
        if word.startswith("/"):
            found.append(word)
        elif listener.cwd.startswith("/"):
            found.append(f"{listener.cwd.rstrip('/')}/{word}")
    return found


@dataclass
class Plan:
    lines: list[str]  # the host's requests, in order: answered by line number
    index: dict[str, int]
    wanted: list[tuple[str, str, refs.Ref]]  # (mechanism, entry path, reference)
    over: str | None = None  # why the plan stopped short (then nothing is sent: the host is partial)


def plan(collected: Collected) -> Plan:
    """The same for the same collection, and bounded while it is built: every candidate path is
    charged to one budget where it is made (provenance_refs._ref), so a host cannot make it large."""
    loader = refs.folders(collected.entries)
    found = Plan([], {}, [])
    if len(loader) > MAX_LOADER_FOLDERS or any(len(f) > MAX_PATH for f in loader):
        found.over = "the loader is told about more, or longer, library folders than posture follows"
        return found

    def ask(line: str) -> None:
        if "\n" in line or "\ufffd" in line:  # one request per line; a byte not UTF-8 cannot be named back
            raise refs.Over("a referenced path holds a line feed or bytes posture cannot name exactly")
        if line not in found.index:
            if len(found.lines) >= MAX_LOOKUPS:
                raise refs.Over("more paths to look up than posture reads")
            found.index[line] = len(found.lines) + 1
            found.lines.append(line)

    token = refs.BUDGET.set(refs.Budget(MAX_LOOKUPS * 4))
    try:
        for mechanism, path, text in collected.entries:
            ask(f"P {path}")
            for ref in dict.fromkeys(refs.references(mechanism, path, text, loader)):
                found.wanted.append((mechanism, path, ref))
                for candidate in ref.candidates:
                    ask(f"P {candidate}")
                if ref.how == refs.FOLDER and not refs.trusted(ref.candidates[0]):
                    ask(f"L {ref.candidates[0]}")
        for link, target in collected.dangling.items():
            ask(f"S {link}")  # the link itself (who made it), and where its target would be made
            ask(f"P {posixpath.dirname(target) or '/'}")
        for listener in collected.listeners:
            for candidate in [listener.exe, *_interpreted(listener)]:
                if candidate.startswith("/") and not candidate.endswith(" (deleted)"):
                    ask(f"P {candidate}")
    except refs.Over as exc:
        found.over = str(exc)
    finally:
        refs.BUDGET.reset(token)
    return found


@dataclass
class Answers:
    files: dict[int, Answer] = field(default_factory=dict)
    missing: set[int] = field(default_factory=set)
    unreadable: set[int] = field(default_factory=set)
    listed: set[int] = field(default_factory=set)
    libraries: dict[int, list[tuple[str, bool, Answer]]] = field(default_factory=dict)
    cut: set[int] = field(default_factory=set)
    count: int | None = None
    conflicts: set[int] = field(default_factory=set)  # numbers answered twice (0: the count itself)


def answers(output: dict[str, Any] | None) -> Answers:
    """The lookup's answers by request number. A number answered twice (C, M, X or K) means the
    output was tampered with: `conflicts` (a gap), and neither answer is used."""
    found = Answers()
    once: dict[int, int] = {}
    for line in _lines(output):
        parts = line.split("\t")
        kind, number = parts[0], parts[1] if len(parts) > 1 else ""
        if not number.isdigit():
            continue
        n = int(number)
        if kind in ("C", "M", "X", "K"):
            once[n] = once.get(n, 0) + 1
        if kind == "C" and len(parts) >= 9 and re.fullmatch(r"[0-7]{1,5}", parts[3]):
            found.files[n] = Answer(parts[2][:1], int(parts[3], 8), parts[4][:12], parts[5][:12], parts[6][:1],
                                    "\t".join(parts[8:])[:MAX_PATH], parts[7] if _INODE.fullmatch(parts[7]) else "-")  # fmt: skip
        elif kind == "D" and len(parts) >= 8 and re.fullmatch(r"[0-7]{1,5}", parts[4]):
            library = Answer(
                parts[2][:1], int(parts[4], 8), parts[5][:12], parts[6][:12], "e", "\t".join(parts[7:])[:MAX_PATH]
            )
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
            found.conflicts |= {0} if found.count is not None else set()
            found.count = n
    found.conflicts |= {n for n, seen in once.items() if seen > 1}
    for n in found.conflicts:
        found.files.pop(n, None)
        found.missing.discard(n)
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
             "persistence.unowned_listener": "Listening program or unit no package installed",
             "persistence.namespaced_listener": "Listening program in another mount namespace"}  # fmt: skip
    severity = "info" if rule == "persistence.namespaced_listener" else "high"
    return _rule(host_id, INTEGRITY, rule, names[rule], severity, path, title[:300], "(not packaged)")


def _not_packaged(info: Answer, changed: set[str]) -> str | None:
    if info.owner == "U":
        return "which no package installed"
    if info.owner == "L":
        return "which a local dpkg diversion put in its package's place"
    return "which differs from its package" if info.real in changed else None


class _Judge:
    def __init__(self, host_id: str, collected: Collected, got: Answers, index: dict[str, int], changed: set[str]):  # noqa: PLR0913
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
        if info is None or info.kind == "c" or (info.kind == "d" and ref.how != refs.FOLDER):
            return  # not there, a device, or a folder where a file is meant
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
        for listener in self.collected.listeners:
            exe, unit, port = listener.exe, listener.unit, listener.port
            if listener.namespace != "same":  # its paths are another mount namespace's: shown, not judged by ours
                self.add("persistence.namespaced_listener", f"{exe or unit}:{port}", f"port {port} is served by "
                         f"{exe or '?'} ({unit or 'no unit'}) from another mount namespace (a container or a private "
                         "mount): its program cannot be checked against this host's packages")  # fmt: skip
                continue
            info = self.answer(exe) if exe.startswith("/") else None
            gone = exe.startswith("/") and self.index.get(f"P {exe}", -1) in self.got.missing
            scripts = (self.answer(c) for c in _interpreted(listener))
            script = next((a for a in scripts if a is not None and a.kind not in ("d", "c")), None)
            unit_path = units.get(unit, "")
            unit_info = self.answer(unit_path)
            swapped = info is not None and "-" not in (info.inode, listener.inode) and info.inode != listener.inode
            why = ("its program is no longer on disk" if exe.endswith(" (deleted)") or exe.startswith("/memfd:") or gone
                   else f"the program it runs is not the file {exe} names now" if swapped
                   else f"its program {exe}, {w}" if info and (w := self.packaged_why(info))
                   else f"its script {script.real}, {w}" if script and (w := self.packaged_why(script))
                   else f"its unit {unit}, which no package installed" if unit_info and unit_info.owner != "O"
                   and not unit_path.startswith("/run/") and not self.snap_unit(unit_path)
                   else None)  # fmt: skip
            if why:
                self.add("persistence.unowned_listener", f"{exe or unit}:{port}", f"port {port} is served by "
                         f"{exe or '?'} ({unit or 'no unit'}): {why}")  # fmt: skip

    def dangling(self) -> None:
        """A link to nothing in an autostart folder: who made it, and who may create what it points at."""
        for link, target in self.collected.dangling.items():
            made = self.got.files.get(self.index.get(f"S {link}", -1))
            folder = self.answer(posixpath.dirname(target) or "/")
            if made is not None and made.owner != "O":
                self.add("persistence.unowned_autorun", link, f"{link}, a link no package installed, points at "
                         f"{target}, which does not exist yet")  # fmt: skip
            if folder is not None and _others_may_change(folder):
                self.add("persistence.hijackable_autorun", link, f"{link} points at {target}, which does not exist: "
                         f"another account may create it in {folder.real} (mode {folder.mode:o}, owner "
                         f"{folder.uid}:{folder.gid})")  # fmt: skip


def judge(host_id: str, outputs: dict[str, Any], planned: Plan | None = None) -> tuple[list[dict[str, Any]], list[str]]:
    """(findings, gaps) for one host, from one reading of both steps (`planned`: the plan its
    lookup was sent with, so it is built once)."""
    output = outputs.get("autorun")
    if output is None:
        manager = str((outputs.get("package_manager") or {}).get("msg") or "").strip()
        return [], ["autorun: did not report"] if manager in ("dpkg", "rpm") else []
    collected = parse(output)
    planned = planned or plan(collected)
    got = answers(outputs.get("lookup"))
    judge_ = _Judge(host_id, collected, got, planned.index, _changed(outputs))
    for mechanism, path, _text in collected.entries:
        judge_.entry(mechanism, path)
    for mechanism, path, ref in planned.wanted:
        judge_.reference(mechanism, path, ref)
    judge_.listeners()
    judge_.dangling()
    found = _collection_gaps(output, collected) + _lookup_gaps(outputs, collected, planned, got)
    return judge_.found, found + (["autorun: more findings than posture reports"] if judge_.overflow else [])


def findings(host_id: str, outputs: dict[str, Any]) -> list[dict[str, Any]]:
    return judge(host_id, outputs)[0]


def gaps(outputs: dict[str, Any]) -> list[str]:
    return judge("h", outputs)[1]


def plan_for(outputs: dict[str, Any]) -> Plan:
    return plan(parse(outputs.get("autorun")))


def requests(outputs: dict[str, Any], planned: Plan | None = None) -> list[str]:
    """The lookups this host's collection needs; none when the plan stopped short (the host is partial)."""
    planned = planned or plan_for(outputs)
    return [] if planned.over else planned.lines


def _collection_gaps(output: dict[str, Any], collected: Collected) -> list[str]:
    found = []
    if output.get("truncated") or output.get("rc") not in (0, None):
        return ["autorun: did not finish"]
    if collected.identity != "0":
        found.append("autorun: only root sees every autostart file and listening process")
    if collected.unreadable:
        found.append(f"autorun: {len(collected.unreadable)} autostart files or folders are not readable")
    if collected.odd_names:
        found.append(f"autorun: {len(collected.odd_names)} autostart folders hold a name with a line break or a tab")
    if (
        collected.expected is None
        or collected.broken
        or len(collected.entries) + len(collected.unreadable) + len(collected.odd_names) + len(collected.dangling)
        < collected.expected
    ):
        found.append("autorun: not every autostart file came back whole")
    if any(size < 0 or size > MAX_ENTRY_BYTES for size in collected.sizes.values()):
        found.append("autorun: an autostart file is larger than posture reads")
    if collected.repeated:
        found.append("autorun: the collection repeats a line it writes once: the output was tampered with")
    if collected.sockets != "ok":
        found.append(f"autorun: no list of listening sockets ({collected.sockets or 'not reported'})")
    if collected.cut_listeners:
        found.append("autorun: more listening processes than posture reads")
    return found


def _lookup_gaps(outputs: dict[str, Any], collected: Collected, planned: Plan, got: Answers) -> list[str]:
    if planned.over:
        return [f"autorun: {planned.over}"]
    lookup = outputs.get("lookup")
    if planned.lines and lookup is None:
        return ["autorun: the lookup did not run"]
    if lookup is not None and (lookup.get("truncated") or lookup.get("rc") not in (0, None)):
        return ["autorun: the lookup did not finish"]
    found = []
    numbers = set(range(1, len(planned.lines) + 1))
    if planned.lines and (
        got.count != len(planned.lines) or numbers - set(got.files) - got.missing - got.listed - got.unreadable
    ):
        found.append("autorun: not every path was looked up")
    if got.conflicts:
        found.append("autorun: the lookup answered a path twice: the output was tampered with")
    if got.unreadable & numbers or got.cut:
        found.append("autorun: some paths or library folders could not be read whole")
    listed = {planned.index.get(f"P {path}") for _m, path, _t in collected.entries}
    if listed & (got.missing | got.unreadable):
        found.append("autorun: an autostart file the host listed could not be looked up")
    return found
