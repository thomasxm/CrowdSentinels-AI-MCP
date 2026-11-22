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

from src.posture.scanners import interpreted
from src.posture.scanners import provenance_refs as refs
from src.posture.scanners.integrity import INTEGRITY, MAX_PATH, _rule, _verify_entries

MAX_FINDINGS = 2000
MAX_LOOKUPS = 20_000
MAX_LOADER_FOLDERS = 64  # folders ld.so.conf names: each bare library name is looked for in every one
MAX_ENTRY_BYTES = 1 << 20  # what the host sends of each file
MAX_CMDLINE = 4096  # bytes of a process's command line the host sends (it reads one more, to say a cut)
OWN_LOOKUPS = 4000  # lookups the entries accounts own (their crontabs, queued jobs) may cost together: beyond, left out
# Debian's systemd helper records every enablement link it makes (deb-systemd-helper(1)): a link it
# made is the packaging's, also once the package that asked for it is removed and the link leads nowhere
HELPER_STATE = "/var/lib/systemd/deb-systemd-helper-enabled"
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
    argv: tuple[str, ...]  # its command line, word by word (as the process keeps it)
    inode: str  # device:inode of the program the process runs
    cwd: str
    namespace: str  # same: the host's own mount namespace; other: a container's or a private one
    exe: str
    cut: bool = False  # its command line is longer than the host sends


def _argv(text: str) -> tuple[tuple[str, ...], bool]:
    """A command line sent as base64 of its bytes (words end at NUL): (its words, whether it was cut)."""
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return (), False
    words = raw[:MAX_CMDLINE].split(b"\0")
    if words and words[-1] == b"":
        words = words[:-1]
    return tuple(w.decode("utf-8", "replace") for w in words), len(raw) > MAX_CMDLINE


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
    socket_lines: bool = False  # the socket list holds a line posture cannot read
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
                found.dangling[link[:MAX_PATH]] = posixpath.join(posixpath.dirname(link), text)
            else:
                found.broken += 1
        elif kind == "P":
            found.repeated += found.sockets is not None
            found.sockets = rest.strip()[:16]
        elif kind == "L":
            parts = rest.split("\t")
            exe = _b64(parts[7], MAX_PATH) if len(parts) == 8 and parts[0].isdigit() else None
            if exe is None:
                found.broken += 1
                continue
            argv, cut = _argv(parts[3])
            found.listeners.append(Listener(parts[0], parts[1][:8], (_b64(parts[2], 256) or "").strip(), argv,
                                            parts[4] if _INODE.fullmatch(parts[4]) else "-",
                                            _b64(parts[5], MAX_PATH) or "", parts[6][:8], exe, cut))  # fmt: skip
        elif kind == "T" and rest == "listeners":
            found.cut_listeners = True
        elif kind == "T" and rest == "socketlines":
            found.socket_lines = True
        elif kind == "S" and _SNAP_MOUNT.fullmatch(rest):
            found.snaps.append(rest)
    return found


def _nameable(path: str) -> bool:
    """A path one request line can carry and the host can look up as it is."""
    return path.startswith("/") and "\n" not in path and "\ufffd" not in path and len(path) <= refs.MAX_CANDIDATE


@dataclass(frozen=True)
class Code:
    """What an interpreter serving a socket runs: each file of code its command line names, as the
    path to look up, and what posture can only say of the rest."""

    files: tuple[tuple[str, tuple[str, ...]], ...]  # (word as given, candidate paths)
    script: str | None
    untraced: str | None  # code it runs that is no file posture can name: said (info)
    nameless: str | None = None  # a file of code whose name holds a line feed: no package's file has one
    unnamed: int = 0  # files of code whose names posture cannot look up exactly (a gap)


def _code(listener: Listener) -> Code | None:
    """The interpreter is the program the kernel runs (its exe), never the name the process gives itself."""
    program = listener.exe if listener.exe.startswith("/") else (listener.argv[0] if listener.argv else "")
    found = interpreted.code(list(listener.argv), program, listener.cut)
    if found is None:
        return None
    files, why, nameless, unnamed = [], found.untraced, None, 0
    for word in found.files[: interpreted.MAX_CODE_FILES]:
        if not word:
            why = why or "its command line names no script"
            continue
        if found.searched and word == found.script and "/" not in word:
            continue  # found in the process's own PATH, which posture does not see: said (untraced)
        path = word if word.startswith("/") else (posixpath.join(listener.cwd, word) if listener.cwd else "")
        if "\n" in path:
            nameless = nameless or path
        elif _nameable(path):
            files.append((word, (path,)))
        else:
            unnamed += 1
    if len(found.files) > interpreted.MAX_CODE_FILES:
        why = why or "its command line names more files of code than posture follows"
    return Code(tuple(files), found.script, why, nameless, unnamed)


@dataclass
class Plan:
    lines: list[str]  # the host's requests, in order: answered by line number
    index: dict[str, int]
    wanted: list[tuple[str, str, refs.Ref]]  # (mechanism, entry path, reference)
    over: str | None = None  # why the plan stopped short (then nothing is sent: the host is partial)
    unnamed: int = 0  # referenced paths posture cannot name exactly: left out (the host is partial)


def plan(collected: Collected) -> Plan:
    """The same for the same collection, and bounded while it is built: every candidate path is
    charged to one budget where it is made (provenance_refs._ref), so a host cannot make it large."""
    loader = refs.folders(collected.entries)
    found = Plan([], {}, [])
    if len(loader) > MAX_LOADER_FOLDERS or any(len(f) > MAX_PATH for f in loader):
        found.over = "the loader is told about more, or longer, library folders than posture follows"
        return found

    def ask(kind: str, path: str, own: list[int] | None = None) -> None:
        """One request; `own`: what is left of the share the accounts' own entries have."""
        if not _nameable(path):  # one request per line; a byte not UTF-8 cannot be named back
            found.unnamed += 1
            return
        line = f"{kind} {path}"
        if line not in found.index:
            if own is not None:
                if own[0] <= 0:
                    found.unnamed += 1
                    return
                own[0] -= 1
            if len(found.lines) >= MAX_LOOKUPS:
                raise refs.Over("more paths to look up than posture reads")
            found.index[line] = len(found.lines) + 1
            found.lines.append(line)

    budget, own_budget, own = refs.Budget(MAX_LOOKUPS * 4), refs.Budget(OWN_LOOKUPS * 4), [OWN_LOOKUPS]
    token = refs.BUDGET.set(budget)
    try:
        for mechanism, path, text in collected.entries:
            share = own if _owned(mechanism, path) else None  # an account's own: one share for them all
            ask("P", path, share)
            for ref in dict.fromkeys(_references(mechanism, path, text, loader, own_budget if share else None)):
                if not ref.candidates:
                    continue
                found.wanted.append((mechanism, path, ref))
                for candidate in ref.candidates:
                    ask("P", candidate, share)
                if ref.how == refs.FOLDER and not refs.trusted(ref.candidates[0]):
                    ask("L", ref.candidates[0], share)
        for link, target in collected.dangling.items():
            ask("S", link)  # the link itself (who made it), and where its target would be made
            ask("P", target)
            if link.startswith("/etc/systemd/system/"):
                ask("P", f"{HELPER_STATE}/{link.removeprefix('/etc/systemd/system/')}")
        for listener in collected.listeners:
            if listener.exe.startswith("/") and not listener.exe.endswith(" (deleted)") and "\n" not in listener.exe:
                ask("P", listener.exe)  # a name with a line feed is no package's: judged as it is
            for _word, candidates in code.files if (code := _code(listener)) else ():
                for candidate in candidates:
                    ask("P", candidate)
    except refs.Over as exc:
        found.over = str(exc)
    finally:
        refs.BUDGET.reset(token)
    found.unnamed += budget.unnamed + own_budget.unnamed
    return found


def _owned(mechanism: str, path: str) -> bool:
    """An entry an account other than root owns, as far as its path says: a user's crontab, a queued job."""
    spool = _SPOOL.match(path)
    return mechanism == "atjob" or (mechanism == "cron" and bool(spool) and spool[1] != "root")


def _references(mechanism: str, path: str, text: str, loader: tuple[str, ...], share: refs.Budget | None) -> list:
    """An entry's references. The accounts' own entries are charged to their one share, and what is
    past it is left out (counted as unnamed): no account can make the plan stop short of root's."""
    if share is None:
        return refs.references(mechanism, path, text, loader)
    token = refs.BUDGET.set(share)
    try:
        return refs.references(mechanism, path, text, loader)
    except refs.Over:
        share.unnamed += 1
        return []
    finally:
        refs.BUDGET.reset(token)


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
    linefeed: set[int] = field(default_factory=set)  # paths that are really a file whose name holds a line feed
    nearest: dict[int, Answer] = field(default_factory=dict)  # a path not there: the nearest folder of it that is
    leads_nowhere: dict[int, list[tuple[str, Answer]]] = field(default_factory=dict)  # library links to nothing


def _folder(fields: list[str]) -> Answer | None:
    """`mode uid gid` and a base64 folder (the lookup's M and H lines) as the folder's answer."""
    stat = fields[0].split(" ") if fields else []
    folder = _b64(fields[1], MAX_PATH) if len(fields) > 1 else None
    if len(stat) != 3 or not re.fullmatch(r"[0-7]{1,5}", stat[0]) or not folder or not folder.startswith("/"):
        return None
    return Answer("-", int(stat[0], 8), stat[1][:12], stat[2][:12], "d", folder)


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
        if kind in ("C", "M", "X", "K", "N"):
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
            if (near := _folder(parts[2:4])) is not None:
                found.nearest[n] = near
        elif kind == "H" and len(parts) == 5 and (near := _folder(parts[2:4])) and (link := _b64(parts[4], MAX_PATH)):
            found.leads_nowhere.setdefault(n, []).append((link, near))
        elif kind == "X":
            found.unreadable.add(n)
        elif kind == "N":
            found.linefeed.add(n)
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
        found.linefeed.discard(n)
        found.nearest.pop(n, None)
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


_NAMES = {"persistence.unowned_autorun": "Autostart entry or program no package installed",
          "persistence.hijackable_autorun": "Autostart file another account may change",
          "persistence.unowned_listener": "Listening program or unit no package installed",
          "persistence.namespaced_listener": "Listening program in another mount namespace",
          "persistence.untraced_listener": "Listening interpreter whose code posture cannot name"}  # fmt: skip
_INFO = ("persistence.namespaced_listener", "persistence.untraced_listener")


def _finding(host_id: str, rule: str, path: str, title: str, severity: str | None = None) -> dict[str, Any]:
    severity = severity or ("info" if rule in _INFO else "high")
    return _rule(host_id, INTEGRITY, rule, _NAMES[rule], severity, path, title[:300], "(not packaged)")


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
        self.unnamed = 0  # files of code listeners run whose names posture cannot look up exactly
        self.present = set(got.files) | got.linefeed | got.unreadable  # request numbers of paths that are there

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

    def add(self, rule: str, path: str, title: str, severity: str | None = None) -> None:
        if (rule, path) in self.seen:
            return
        if len(self.found) >= MAX_FINDINGS:
            self.overflow = True
            return
        self.seen.add((rule, path))
        self.found.append(_finding(self.host_id, rule, path, title, severity))

    def answer(self, path: str) -> Answer | None:
        return self.got.files.get(self.index.get(f"P {path}", -1))

    def resolved(self, ref: refs.Ref) -> Answer | None:
        """The first candidate that is there (the one the mechanism uses); None when it is not there,
        cannot be read or is a file whose name holds a line feed (said by `nameless`)."""
        for candidate in ref.candidates:
            n = self.index.get(f"P {candidate}", -1)
            if n in self.got.files:
                return self.got.files[n]
            if n in self.got.unreadable or n in self.got.linefeed:
                return None
        return None

    def nameless(self, path: str) -> bool:
        """The path is really a file whose name holds a line feed: no package's file has one."""
        return self.index.get(f"P {path}", -1) in self.got.linefeed

    def entry(self, mechanism: str, path: str) -> None:
        if self.nameless(path) and _run_as(mechanism, path, None) == "0":
            self.add("persistence.unowned_autorun", path, f"{mechanism} entry {path}, read by root, is really a file "
                     "whose name holds a line feed, which no package's file has")  # fmt: skip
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
        own = self.answer(path)
        run_as = _run_as(mechanism, path, own)
        first = next((c for c in ref.candidates if self.index.get(f"P {c}", -1) in self.present), None)
        if first is not None and self.nameless(first) and run_as == "0" and ref.how != refs.NAMED:
            self.add("persistence.unowned_autorun", first, f"{path} ({mechanism}) makes root run or load {first}, "
                     "which is really a file whose name holds a line feed, which no package's file has")  # fmt: skip
        if ref.how != refs.NAMED:
            self.creatable(path, ref, run_as)
        info = self.resolved(ref)
        if info is None or info.kind == "c" or (info.kind == "d" and ref.how != refs.FOLDER):
            return  # not there, a device, or a folder where a file is meant
        if ref.how == refs.FOLDER:
            self.folder(path, ref.candidates[0], info)
            return
        if ref.how == refs.NAMED and info.kind not in ("x", "s", "e"):
            return
        vendors = ref.how == refs.SOURCED and own is not None and self.packaged_why(own) is None  # the vendor's design
        if run_as == "0" and ref.how != refs.READ and not vendors and (why := self.packaged_why(info)):
            self.add("persistence.unowned_autorun", info.real, f"{path} ({mechanism}) makes root run or load "
                     f"{info.real}, {why}")  # fmt: skip
        if run_as is not None and _others_may_change(info, None if run_as == "0" else run_as):
            self.add("persistence.hijackable_autorun", info.real, f"{info.real} (run or read through {path}) may be "
                     f"changed by another account (mode {info.mode:o}, owner {info.uid}:{info.gid})")  # fmt: skip

    def creatable(self, path: str, ref: refs.Ref, run_as: str | None) -> None:
        """A path the mechanism would use that is not there yet, in a folder another account may
        change: whoever creates it there is run (every candidate before the one that exists counts)."""
        for candidate in ref.candidates:
            n = self.index.get(f"P {candidate}", -1)
            if n in self.present:
                return  # the one it uses: those after it are never reached
            near = self.got.nearest.get(n)
            if near is not None and run_as is not None and _others_may_change(near, None if run_as == "0" else run_as):
                self.add("persistence.hijackable_autorun", near.real, f"{path} makes {_account(run_as)} use {candidate}, "
                         f"which is not there: another account may create it in {near.real} (mode {near.mode:o}, "
                         f"owner {near.uid}:{near.gid})")  # fmt: skip

    def folder(self, path: str, folder: str, info: Answer) -> None:
        if _others_may_change(info):
            self.add("persistence.hijackable_autorun", folder, f"{path} makes programs load libraries from {folder}, "
                     "which another account may change")  # fmt: skip
        n = self.index.get(f"L {folder}", -1)
        for library, shadows, lib in self.got.libraries.get(n, []):
            if shadows and lib.owner != "O":
                self.add("persistence.unowned_autorun", library, f"{library}, which no package installed, is loaded "
                         f"instead of the system library of its name ({path} names {folder})")  # fmt: skip
            if _others_may_change(lib):
                self.add("persistence.hijackable_autorun", library, f"{library} (loaded through {path}) may be "
                         f"changed by another account (mode {lib.mode:o}, owner {lib.uid}:{lib.gid})")  # fmt: skip
        for link, near in self.got.leads_nowhere.get(n, []):
            if _others_may_change(near):
                self.add("persistence.hijackable_autorun", link, f"{link} (a library {path} makes programs load) "
                         f"leads nowhere yet: another account may create what it points at in {near.real} (mode "
                         f"{near.mode:o}, owner {near.uid}:{near.gid})")  # fmt: skip

    def listeners(self) -> None:
        units: dict[str, str] = {}
        for mechanism, path, _text in self.collected.entries:  # systemd's order: the first of a name is the one it runs
            if mechanism == "systemd":
                units.setdefault(path.rsplit("/", 1)[-1], path)
        for listener in self.collected.listeners:
            self.listener(listener, units)

    def listener(self, listener: Listener, units: dict[str, str]) -> None:
        exe, unit, port = listener.exe, listener.unit, listener.port
        where = f"{exe or unit}:{port}"
        info = self.answer(exe) if exe.startswith("/") else None
        ours = info is not None and "-" not in (info.inode, listener.inode) and info.inode == listener.inode
        if listener.namespace != "same" and not ours:  # another root's file: not judged by this host's packages
            self.add("persistence.namespaced_listener", where, f"port {port} is served by {exe or '?'} "
                     f"({unit or 'no unit'}) from another mount namespace, whose program is not the file of that "
                     "name here (a container): it cannot be checked against this host's packages")  # fmt: skip
            return
        code = _code(listener)
        if listener.namespace != "same" and code is not None:  # this host's interpreter, code seen through its mounts
            why = self.program_why(listener, info)
            if why:
                self.add("persistence.unowned_listener", where, f"port {port} is served by {exe} ({unit or 'no unit'}): "
                         f"{why}")  # fmt: skip
            else:
                self.add("persistence.namespaced_listener", where, f"port {port} is served by {exe} "
                         f"({unit or 'no unit'}), this host's interpreter, from another mount namespace: the code it "
                         "runs is seen through that namespace's mounts and cannot be checked here")  # fmt: skip
            return
        self.unnamed += code.unnamed if code else 0
        why = self.program_why(listener, info) or self.code_why(listener, code)
        unit_path = units.get(unit, "")
        unit_info = self.answer(unit_path)
        if why is None and unit_info and unit_info.owner != "O" and not unit_path.startswith("/run/"):
            why = None if self.snap_unit(unit_path) else f"its unit {unit}, which no package installed"
        if why:
            self.add("persistence.unowned_listener", where, f"port {port} is served by {exe or '?'} "
                     f"({unit or 'no unit'}): {why}")  # fmt: skip
        elif (untraced := self.untraced(listener)) is not None:
            self.add("persistence.untraced_listener", where, f"port {port} is served by {exe or '?'} "
                     f"({unit or 'no unit'}): {untraced}")  # fmt: skip

    def program_why(self, listener: Listener, info: Answer | None) -> str | None:
        exe = listener.exe
        gone = exe.startswith("/") and self.index.get(f"P {exe}", -1) in self.got.missing
        if exe.endswith(" (deleted)") or exe.startswith("/memfd:") or gone:
            return "its program is no longer on disk"
        if "\n" in exe:
            return "its program's name holds a line feed, which no package's file has"
        if info is not None and "-" not in (info.inode, listener.inode) and info.inode != listener.inode:
            return f"the program it runs is not the file {exe} names now"
        return f"its program {exe}, {w}" if info and (w := self.packaged_why(info)) else None

    def code_why(self, listener: Listener, code: Code | None) -> str | None:
        """An interpreter's script (or other code file) no package installed, or gone from where it was named."""
        if code is not None and code.nameless:
            return f"it runs {code.nameless!r}, a file whose name holds a line feed, which no package's file has"
        for word, candidates in code.files if code else ():
            found = next((a for a in map(self.answer, candidates) if a is not None), None)
            if found is not None and found.kind not in ("d", "c") and (w := self.packaged_why(found)):
                return f"it runs {found.real}, {w}"
            gone = all(self.index.get(f"P {c}", -1) in self.got.missing for c in candidates)
            if found is None and gone and word == code.script and word.startswith("/") and listener.namespace == "same":
                return f"its script {word} is no longer on disk"
        return None

    def untraced(self, listener: Listener) -> str | None:
        """Why an interpreter's code cannot be named from its command line, if so (shown, not judged)."""
        code = _code(listener)
        if code is None:
            return None
        if code.untraced:
            return code.untraced
        for word, candidates in code.files:
            found = next((a for a in map(self.answer, candidates) if a is not None), None)
            if word == code.script and (found is None or found.kind in ("d", "c")):
                return f"its script {word[:200]!r} is not a file where its command line says (now)"
        return None

    def dangling(self) -> None:
        """A link to nothing in an autostart folder: who made it, and who may create what it points at."""
        for link, target in self.collected.dangling.items():
            made = self.got.files.get(self.index.get(f"S {link}", -1))
            near = self.got.nearest.get(self.index.get(f"P {target}", -1))
            helper = self.answer(f"{HELPER_STATE}/{link.removeprefix('/etc/systemd/system/')}")
            if made is not None and made.owner != "O" and not (link.startswith("/etc/systemd/system/") and helper):
                self.add("persistence.unowned_autorun", link, f"{link}, a link no package made, points at {target}, "
                         "which does not exist (it runs nothing now; whatever is put there will run)", "low")  # fmt: skip
            if near is not None and _others_may_change(near):
                self.add("persistence.hijackable_autorun", link, f"{link} points at {target}, which does not exist: "
                         f"another account may create it in {near.real} (mode {near.mode:o}, owner "
                         f"{near.uid}:{near.gid})")  # fmt: skip


def _account(run_as: str) -> str:
    return "root" if run_as == "0" else f"account {run_as}"


def judge(host_id: str, outputs: dict[str, Any], planned: Plan | None = None) -> tuple[list[dict[str, Any]], list[str]]:
    """(findings, gaps) for one host, from one reading of both steps. The plan is built again from
    the same collection (it is the same: only its request lines are kept between the steps, so a
    scan holds one host's plan at a time)."""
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
    if planned.unnamed or judge_.unnamed:
        found.append(
            f"autorun: {planned.unnamed + judge_.unnamed} referenced paths have names posture cannot look up exactly"
        )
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
    if collected.socket_lines:
        found.append("autorun: the list of listening sockets holds lines posture cannot read")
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
        got.count != len(planned.lines)
        or numbers - set(got.files) - got.missing - got.listed - got.unreadable - got.linefeed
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
