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

import posixpath
import re
from dataclasses import dataclass
from typing import Any

from src.posture.scanners import interpreted, logins
from src.posture.scanners import provenance_refs as refs
from src.posture.scanners.integrity import INTEGRITY, MAX_PATH, _rule, _verify_entries
from src.posture.scanners.provenance_host import MAX_ENTRY_BYTES, Answer, Answers, Collected, Listener, answers, parse

__all__ = [
    "Answer",
    "Answers",
    "Collected",
    "Listener",
    "answers",
    "findings",
    "gaps",
    "judge",
    "parse",
    "plan",
    "requests",
]

MAX_FINDINGS = 2000
MAX_LOOKUPS = 20_000
MAX_LOADER_FOLDERS = 64  # folders ld.so.conf names: each bare library name is looked for in every one
OWN_LOOKUPS = 4000  # lookups the entries accounts own (their crontabs, queued jobs) may cost together: beyond, left out
MAX_SOURCED_TEXTS = 128  # files root's shell reads in (`.`, `source`) whose text is asked for: beyond, left out
_ROOT_JOB = re.compile(r"#!/bin/sh\n# atrun uid=0 gid=")
# Debian's systemd helper records every enablement link it makes (deb-systemd-helper(1)): a link it
# made is the packaging's, also once the package that asked for it is removed and the link leads nowhere
HELPER_STATE = "/var/lib/systemd/deb-systemd-helper-enabled"
SELF_JUDGED = (
    "systemd",
    "script",
    "cron",
    "config",
    "autoload",
)  # mechanisms whose files are themselves checked against packages
_CONFIG_SELF = re.compile(r"^/etc/(?:xinetd\.d|xdg/autostart)/|^/usr/share/dbus-1/system-services/")
_SYSTEM_CRON = re.compile(r"^/etc/(?:crontab|anacrontab|cron\.d/.+)$")
_SPOOL = re.compile(r"^/var/spool/cron/(?:crontabs/|tabs/)?([^/]+)$")
_SNAP_UNIT = re.compile(r"^/etc/systemd/system/snap[.-]([a-z0-9][a-z0-9-]{0,39})(?:_[a-z0-9]+)?[.-][^/]*$")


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
    left_out: int = 0  # references of the accounts' own entries past their share: left out (the host is partial)
    unread: int = 0  # files root's shell reads in past MAX_SOURCED_TEXTS: their text not asked for (partial)


class _Planner:
    """The requests one plan makes, each once, each bounded."""

    def __init__(self, found: Plan) -> None:
        self.found, self.own, self.texts = found, OWN_LOOKUPS, MAX_SOURCED_TEXTS

    def ask(self, kind: str, path: str, own: bool = False) -> None:
        """One request; `own`: charged to the share the accounts' own entries have."""
        found = self.found
        if not _nameable(path):  # one request per line; a byte not UTF-8 cannot be named back
            found.unnamed += 1
            return
        line = f"{kind} {path}"
        if line in found.index:
            return
        if own and self.own <= 0:
            found.left_out += 1
            return
        if len(found.lines) >= MAX_LOOKUPS:
            raise refs.Over("more paths to look up than posture reads")
        self.own -= own
        found.index[line] = len(found.lines) + 1
        found.lines.append(line)

    def entry(self, mechanism: str, path: str, text: str, loader: tuple[str, ...], share: refs.Budget) -> None:
        own = _owned(mechanism, path, text)  # an account's own: one share for them all
        self.ask("P", path, own)
        found, cut = _references(mechanism, path, text, loader, share if own else None)
        self.found.left_out += cut
        for ref in dict.fromkeys(found):
            if ref.how == refs.UNTRACED:
                self.found.wanted.append((mechanism, path, ref))
            elif ref.candidates:
                self.found.wanted.append((mechanism, path, ref))
                self.reference(ref, own)

    def reference(self, ref: refs.Ref, own: bool) -> None:
        for candidate in ref.candidates:
            self.ask("P", candidate, own)
        if ref.how == refs.FOLDER and not refs.trusted(ref.candidates[0]):
            self.ask("L", ref.candidates[0], own)
        if ref.how != refs.SOURCED or own:
            return
        for candidate in ref.candidates:  # its text: does it only set variables (each place `.` may find it)
            if f"R {candidate}" in self.found.index:
                continue
            if self.texts <= 0:
                self.found.unread += 1
                return
            self.texts -= 1
            self.ask("R", candidate)

    def dangling(self, collected: Collected) -> None:
        for link, target in collected.dangling.items():
            if link in collected.trust:
                continue  # a trust file that is a link: ruserok refuses it, whatever it points at
            self.ask("S", link)  # the link itself (who made it), and where its target would be made
            self.ask("P", target)
            if link.startswith("/etc/systemd/system/"):
                self.ask("P", f"{HELPER_STATE}/{link.removeprefix('/etc/systemd/system/')}")

    def listeners(self, collected: Collected) -> None:
        for listener in collected.listeners:
            if listener.exe.startswith("/") and not listener.exe.endswith(" (deleted)") and "\n" not in listener.exe:
                self.ask("P", listener.exe)  # a name with a line feed is no package's: judged as it is
            for _word, candidates in code.files if (code := _code(listener)) else ():
                for candidate in candidates:
                    self.ask("P", candidate)


def plan(collected: Collected) -> Plan:
    """The same for the same collection, and bounded while it is built: every candidate path is
    charged to one budget where it is made (provenance_refs._ref), so a host cannot make it large."""
    loader = refs.folders(collected.entries)
    found = Plan([], {}, [])
    if len(loader) > MAX_LOADER_FOLDERS or any(len(f) > MAX_PATH for f in loader):
        found.over = "the loader is told about more, or longer, library folders than posture follows"
        return found
    planner = _Planner(found)
    budget, share = refs.Budget(MAX_LOOKUPS * 4), refs.Budget(OWN_LOOKUPS * 4)
    token = refs.BUDGET.set(budget)
    try:
        for mechanism, path, text in collected.entries:
            planner.entry(mechanism, path, text, loader, share)
        planner.dangling(collected)
        planner.listeners(collected)
        if any(mechanism == "pam" for mechanism, _p, _t in collected.entries):
            for path in logins.FACTS:  # what pam_securetty and pam_nologin read
                planner.ask("P", path)
    except refs.Over as exc:
        found.over = str(exc)
    finally:
        refs.BUDGET.reset(token)
    found.unnamed += budget.unnamed + share.unnamed
    return found


def _owned(mechanism: str, path: str, text: str) -> bool:
    """An entry an account other than root owns: a user's crontab (by its name), a job another
    account queued (atd runs a job only as the uid its header names, at(1) writes that header)."""
    if mechanism == "atjob":
        return _ROOT_JOB.match(text) is None
    spool = _SPOOL.match(path)
    return mechanism == "cron" and spool is not None and spool[1] != "root"


def _references(
    mechanism: str, path: str, text: str, loader: tuple[str, ...], share: refs.Budget | None
) -> tuple[list[refs.Ref], bool]:
    """An entry's references, and whether they were left out. The accounts' own entries are charged
    to their one share, and what is past it is left out: no account can make the plan stop short of root's."""
    if share is None:
        return refs.references(mechanism, path, text, loader), False
    token = refs.BUDGET.set(share)
    try:
        return refs.references(mechanism, path, text, loader), False
    except refs.Over:
        return [], True
    finally:
        refs.BUDGET.reset(token)


def _others_may_change(info: Answer, also: str | None = None) -> bool:
    """Writable by everyone, or owned (or group-writable) by an account other than root (and `also`)."""
    owners = {"0", also} if also else {"0"}
    return bool(info.mode & 0o002) or info.uid not in owners or (bool(info.mode & 0o020) and info.gid != "0")


def _changed(outputs: dict[str, Any]) -> set[str]:
    """Package files whose content differs from the package (dpkg --verify, rpm -V), by real path."""
    found = set()
    for flags, listed, _config in _verify_entries(outputs):
        if len(flags) == 9 and flags[2] == "5":
            path = posixpath.normpath(listed)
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
    if mechanism == "autoload":
        return True  # a .pth, sitecustomize or site hook is itself the code the interpreter runs
    return mechanism == "systemd" or (mechanism == "config" and bool(_CONFIG_SELF.match(path)))


_NAMES = {"persistence.unowned_autorun": "Autostart entry or program no package installed",
          "persistence.hijackable_autorun": "Autostart file another account may change",
          "persistence.unowned_listener": "Listening program or unit no package installed",
          "persistence.namespaced_listener": "Listening program in another mount namespace",
          "persistence.untraced_listener": "Listening interpreter whose code posture cannot name",
          "persistence.untraced_autorun": "Autostart entry whose code posture cannot name",
          "access.passwordless_login": "A login service lets someone in with no password",  # pragma: allowlist secret
          "access.host_trust": "A trust file lets someone log in with no password"}  # fmt: skip
_INFO = ("persistence.namespaced_listener", "persistence.untraced_listener", "persistence.untraced_autorun")
_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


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
    def __init__(self, host_id: str, collected: Collected, got: Answers, index: dict[str, int], changed: set[str]):
        self.host_id, self.collected, self.got, self.index, self.changed = host_id, collected, got, index, changed
        self.found: list[dict[str, Any]] = []
        self.seen: dict[tuple[str, str], int] = {}  # (rule, path) -> its finding's place in `found`
        self.overflow = False
        self.snaps = {m.split("/")[2].split("_")[0] for m in collected.snaps}
        self.texts = {path: text for _m, path, text in collected.entries}
        self.kinds = {path: mechanism for mechanism, path, _t in collected.entries}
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
        """One finding per rule and path: the most severe of those met (whatever the order)."""
        finding = _finding(self.host_id, rule, path, title, severity)
        if (at := self.seen.get((rule, path))) is not None:
            if _RANK[finding["rule"]["severity"]] > _RANK[self.found[at]["rule"]["severity"]]:
                self.found[at] = finding
            return
        if len(self.found) >= MAX_FINDINGS:
            self.overflow = True
            return
        self.seen[(rule, path)] = len(self.found)
        self.found.append(finding)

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

    def exists(self, path: str) -> bool | None:
        """There, not there, or not known (not asked, or not answered)."""
        n = self.index.get(f"P {path}", -1)
        if n in self.got.files or n in self.got.unreadable:
            return True
        return False if n in self.got.missing else None

    def nameless(self, path: str) -> bool:
        """The path is really a file whose name holds a line feed: no package's file has one."""
        return self.index.get(f"P {path}", -1) in self.got.linefeed

    def entry(self, mechanism: str, path: str) -> None:
        if self.nameless(path) and _run_as(mechanism, path, None) == "0":
            self.add("persistence.unowned_autorun", path, f"{mechanism} entry {path}, read by root, is really a file "
                     "whose name holds a line feed, which no package's file has")  # fmt: skip
        own = self.answer(path)
        if mechanism == "trust" or own is None or own.real in ("/dev/null", ""):
            return  # a trust file is judged by who it lets in (logins.py): ruserok refuses one others may change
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
        if ref.how == refs.UNTRACED:
            self.untraced_code(mechanism, path, ref, own, run_as)
            return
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
        if run_as == "0" and ref.how != refs.READ:
            self.runs(f"{path} ({mechanism})", ref, own, info)
        if run_as is not None and _others_may_change(info, None if run_as == "0" else run_as):
            self.add("persistence.hijackable_autorun", info.real, f"{info.real} (run or read through {path}) may be "
                     f"changed by another account (mode {info.mode:o}, owner {info.uid}:{info.gid})")  # fmt: skip

    def runs(self, where: str, ref: refs.Ref, own: Answer | None, info: Answer) -> None:
        """A file root runs or loads that is not its package's. One the vendor's own unchanged script
        reads into its shell (`.`, `source`) is that script's settings: judged by what it does."""
        why = self.packaged_why(info)
        if why is None or any(self._shell_file(p) for p in (info.real, *ref.candidates)):
            return  # its package's, or itself a shell file judged by what it runs (root's .bashrc, read in by .profile)
        if not (ref.how == refs.SOURCED and own is not None and self.packaged_why(own) is None):
            self.add("persistence.unowned_autorun", info.real, f"{where} makes root run or load {info.real}, {why}")
            return
        used = next((c for c in ref.candidates if self.answer(c) == info), ref.candidates[0])
        said = self.settings(used, info)
        if said is not None:
            self.add("persistence.unowned_autorun", info.real, f"{where}, its package's own script, reads "
                     f"{info.real} into root's shell: {info.real} {why}, and {said[0]}", said[1])  # fmt: skip

    def _shell_file(self, path: str) -> bool:
        """A shell file that is itself an entry judged by what it runs, not by who installed it."""
        return self.kinds.get(path) == "script" and not _self_judged("script", path)

    def settings(self, candidate: str, info: Answer) -> tuple[str, str] | None:
        """(what, severity) for a settings file no package installed (or a package's, changed here),
        by its text: its commands run as root. A package's own settings file is its admin's to edit:
        said only when it runs commands."""
        edited = info.owner == "O"
        got = self.got.texts.get(self.index.get(f"R {candidate}", -1))
        if got is None:
            return None  # not read (a gap says so): nothing it does is known
        text, cut = got
        if programs := refs.commands_run(text):
            return f"it runs {', '.join(repr(p) for p in programs[:3])}", "medium" if edited else "high"
        if cut:
            return "it is too long for posture to read whole", "medium"
        return None if edited else ("it only sets variables", "info")

    def untraced_code(self, mechanism: str, path: str, ref: refs.Ref, own: Answer | None, run_as: str | None) -> None:
        """Code root runs that posture cannot name, said for an entry that is not its package's own
        unchanged file (a vendor's file is its package's design)."""
        if run_as == "0" and own is not None and self.packaged_why(own) is not None:
            self.add("persistence.untraced_autorun", path, f"{path} ({mechanism}) makes root run code posture "
                     f"cannot name: {ref.note}")  # fmt: skip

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
        if code is None:
            return None
        if code.nameless:
            return f"it runs {code.nameless!r}, a file whose name holds a line feed, which no package's file has"
        for word, candidates in code.files:
            if any(self.index.get(f"P {c}", -1) in self.got.linefeed for c in candidates):
                return (
                    f"it runs {word[:200]!r}, really a file whose name holds a line feed, which no package's file has"
                )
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
            if link in self.collected.trust:
                continue  # a trust file that is a link: ruserok refuses it, whatever it points at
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
    ways_in, unknown = logins.findings(
        collected.entries, collected.trust, judge_.answer, judge_.exists, judge_.packaged_why
    )
    for rule, path, title, severity in ways_in:
        judge_.add(rule, path, title, severity)
    found = _collection_gaps(output, collected) + _lookup_gaps(outputs, collected, planned, got)
    found += [f"autorun: {why}" for why in unknown] + (
        ["autorun: more trust files than posture reads"] if collected.cut_trust else []
    )
    if planned.unnamed or judge_.unnamed:
        found.append(
            f"autorun: {planned.unnamed + judge_.unnamed} referenced paths have names posture cannot look up exactly"
        )
    if planned.unread:
        found.append(f"autorun: {planned.unread} files root's shell reads in were not read: more than posture reads")
    if planned.left_out:
        found.append(f"autorun: {planned.left_out} references of the accounts' own entries (crontabs, queued jobs) "
                     "were left out: more than posture looks up for them")  # fmt: skip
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
        or numbers - set(got.files) - got.missing - got.listed - got.unreadable - got.linefeed - set(got.texts)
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
