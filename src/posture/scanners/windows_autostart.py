"""The Windows autostart check, judged on the controller (src/posture/windows_autostart.py runs the
two collectors): everything Windows starts by itself (scanners/windows_entries.py), each file it
runs or loads found with Windows' own rules (scanners/windows_commands.py), and judged against
what the host itself says about that file:

- `persistence.unsigned_autorun` (high): the program, library or script has no valid Authenticode
  signature and is not one of Windows' own files: no publisher stands behind it, or it was changed
  after signing. Windows' own files are known by their hard link into the component store
  (%SystemRoot%\\WinSxS, which servicing keeps): a non-administrator connected over the network
  cannot check catalog signatures, which is how Windows signs most of its files;
- `persistence.hijackable_autorun` (high): an account that is not an administrator may change what
  runs (scanners/windows_acl.py): the file; for a program, its folder (Windows loads a program's
  libraries from its own folder first); a path Windows tries before the real one (an unquoted path
  with blanks, a folder searched first) that such an account may create; the service's registry
  key or the service itself (its descriptor lets it be reconfigured); a startup folder; a folder
  of the machine PATH;
- `persistence.replaced_program` (high): a program that is a byte-for-byte copy of the program its
  own version resource names (in its folder or a system folder): that program under this name (a
  logon-screen program replaced by a shell);
- `persistence.redirected_program` (medium, high for a logon-screen program): Image File Execution
  Options or silent-exit monitoring start another program whenever this one starts;
- `persistence.encoded_autorun` (high): an entry runs PowerShell code it hides in an encoded command
  (-EncodedCommand); posture decodes it, quotes it in the finding and judges the scripts it names;
- `persistence.untraced_autorun` (info): what posture cannot name (code given on a command line,
  a URL, a relative path) is said, never guessed;
- `integrity.unsigned_system_file` (high): an executable in a system folder with no valid
  signature that is not one of Windows' own files.

What only an administrator may read (WMI subscriptions, the task cache, some keys and files) is
returned apart: a run as the scan identity says it; a run as the audit identity counts it.

Host data only: whatever the hosts sent gives findings and gaps, never an exception.
"""

from __future__ import annotations

import itertools
import json
from dataclasses import dataclass
from typing import Any

from src.posture.scanners import windows_acl as acl
from src.posture.scanners import windows_commands as wc
from src.posture.scanners import windows_entries as we
from src.posture.scanners.integrity import INTEGRITY, _rule

LAYER = INTEGRITY
MAX_PATHS = 4000  # paths looked up per host (collect_windows_files.yml reads at most 4000)
MAX_FINDINGS = 2000
_NAMES = {
    "persistence.unsigned_autorun": "Autostart program or library without a valid signature",
    "persistence.hijackable_autorun": "Autostart file another account may change",
    "persistence.replaced_program": "System program replaced by a copy of another",
    "persistence.redirected_program": "Program started as another program",
    "persistence.untraced_autorun": "Autostart entry whose code posture cannot name",
    "persistence.encoded_autorun": "Autostart entry that hides its code in an encoded command",
    "integrity.unsigned_system_file": "Executable in a system folder without a valid signature",
}
_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_VERBS = {"program": "runs", "script": "runs", "library": "loads", "file": "starts from"}


@dataclass(frozen=True)
class File:
    kind: str  # f file, d folder, n missing, x there but not readable
    sd: acl.Descriptor | None = None
    status: str | None = None
    component: bool = False  # a hard link into the component store: Windows' own (servicing keeps it)
    built: str | None = None  # the name its version resource gives
    twin: str | None = None  # the program of that name it is a byte-for-byte copy of
    up: str | None = None  # a missing path's nearest folder
    signer: bool = False  # a signer certificate came with its signature


# signature states that say Windows could not check, not that the file is unsigned: UnknownError is
# what Get-AuthenticodeSignature gives when the catalog check fails for the identity (a domain
# account on a domain controller, for Windows' own catalog-signed tools: no signer comes with it)
UNCHECKED = (None, "unreadable", "error", "UnknownError")


def unchecked(status: str | None, signer: bool) -> bool:
    """Windows could not check the signature. UnknownError with a signer certificate is a chain that
    ends in a root Windows does not trust (a self-signed certificate): checked, and not valid."""
    return status in UNCHECKED and not (status == "UnknownError" and signer)


def parent(path: str) -> str:
    head = path.rstrip("\\").rsplit("\\", 1)[0]
    return f"{head}\\" if len(head) == 2 and head[1] == ":" else head


def parse_files(stdout: str, domain: str | None) -> dict[str, File]:
    """{lower-case path: File} from collect_windows_files.yml's answer; raises we.EntriesError."""
    try:
        doc = json.loads(stdout)
    except (ValueError, RecursionError) as exc:
        raise we.EntriesError("the file lookup's answer is not the collector's JSON") from exc
    if not isinstance(doc, dict) or doc.get("v") != 1:
        raise we.EntriesError("the file lookup's answer is not the collector's JSON")
    raw = doc.get("files") or []
    found: dict[str, File] = {}
    for item in [raw] if isinstance(raw, dict) else raw:
        if not isinstance(item, dict) or not isinstance(item.get("p"), str):
            continue
        kind = item.get("e") if item.get("e") in ("f", "d", "n", "x") else "x"
        found[item["p"].lower()] = File(
            kind=str(kind),
            sd=acl.parse(item.get("sd"), domain),
            status=str(item["s"]) if item.get("s") is not None else None,
            component=item.get("cs") is True,
            built=str(item["o"])[:260] if item.get("o") else None,
            twin=str(item["tw"])[:260] if isinstance(item.get("tw"), str) and item.get("tw") else None,
            up=str(item["up"]) if item.get("up") else None,
            signer=bool(item.get("by")),
        )
    return found


def _all_entries(collected: we.Collected) -> tuple[list[we.Entry], list[str]]:
    cached, unread = we.cached_tasks(collected)
    return [*collected.entries, *cached], unread


def plan(collected: we.Collected) -> tuple[list[str], bool]:
    """(the paths to look up, whether some were left out): every candidate of every target, and the
    folder each sits in."""
    wanted: dict[str, str] = {}
    entries, _unread = _all_entries(collected)
    for entry in entries:  # built up to the bound, never past it: a host cannot make the plan large
        for target in we.starts(entry, collected.env).targets:
            if _planned(target, wanted):
                return list(wanted.values())[:MAX_PATHS], True
    return list(wanted.values()), False


def _planned(target: we.Target, wanted: dict[str, str]) -> bool:
    """Add a target's paths as the plan looks them up (absolute local ones and their folders);
    whether the plan is then past MAX_PATHS. The plan and the judge both count with this."""
    for path in target.candidates:
        if wc.absolute(path) and not path.startswith("\\\\"):
            wanted.setdefault(path.lower(), path)
            wanted.setdefault(parent(path).lower(), parent(path))
    return len(wanted) > MAX_PATHS


def _who(sids: list[str]) -> str:
    return ", ".join(acl.name(s, {}) for s in sids[:4]) + (" ..." if len(sids) > 4 else "")


class _Judge:
    def __init__(self, host_id: str, collected: we.Collected, files: dict[str, File]) -> None:
        self.host_id, self.collected, self.files = host_id, collected, files
        self.admins, self.env = collected.admins, collected.env
        self.found: list[dict[str, Any]] = []
        self.seen: dict[tuple[str, str], int] = {}
        self.also: dict[int, list[str]] = {}  # finding -> what else starts the same program (said, not dropped)
        self.unread: set[str] = set()
        self.logon = {
            t.candidates[-1].rsplit("\\", 1)[-1].lower()
            for e in collected.entries
            if e.m == "logon_screen"
            for t in we.starts(e, self.env).targets
        }

    def add(self, rule: str, path: str, title: str, package: str, severity: str | None = None) -> None:
        severity = severity or ("info" if rule == "persistence.untraced_autorun" else "high")
        key = (rule, path.lower())
        if key in self.seen:
            old = self.found[self.seen[key]]
            if _RANK[severity] > _RANK[old["rule"]["severity"]]:
                old["rule"]["severity"] = severity
            if title[:300] != old["title"] and len(self.also.setdefault(self.seen[key], [])) < MAX_ALSO:
                self.also[self.seen[key]].append(
                    title[:300]
                )  # one finding per program; every place that starts it named
            return
        if len(self.found) >= MAX_FINDINGS:
            return
        self.seen[key] = len(self.found)
        self.found.append(_rule(self.host_id, LAYER, rule, _NAMES[rule], severity, path, title, package))

    def file(self, path: str) -> File | None:
        info = self.files.get(path.lower())
        if info is None or info.kind == "x":
            self.unread.add(path.lower())
            return None
        return info

    def writers(self, info: File | None, wanted: int, but: str | None) -> list[str]:
        return acl.writers(info.sd if info else None, wanted, self.admins, but)

    def entry(self, entry: we.Entry, wanted: dict[str, str]) -> None:
        """Judge one entry: its targets as far as the plan looked them up (`wanted`, counted as
        plan() counts), and who may change the entry itself (which needs no lookup) always."""
        found = we.starts(entry, self.env)
        label = f"{entry.m} {entry.label()}"[:200]
        off = (entry.m == "task" and entry.s is False) or (entry.m == "service" and entry.s == 4)  # starts nothing
        for note in found.notes:
            if note.startswith(wc.ENCODED) and not off:  # code hidden from a reader: its own finding, the entry
                self.add("persistence.encoded_autorun", entry.label(), f"{label}: {note}", entry.m)  # turned off
                continue
            said = f"turned off; {note}" if note.startswith(wc.ENCODED) else note  # a lead: the code is still there
            self.add("persistence.untraced_autorun", entry.label(), f"{label}: {said}", entry.m)
        for target in found.targets:
            if len(wanted) <= MAX_PATHS:
                self.target(entry, label, target)
                _planned(target, wanted)
                continue
            # past where the plan stopped (`cut` says so): only what an earlier entry had looked up, in
            # order, as far as the answer goes (Windows uses the first that is there)
            known = tuple(itertools.takewhile(lambda c: c.lower() in self.files, target.candidates))
            if known:
                self.target(entry, label, we.Target(target.kind, known))
        self.registered(entry, label)

    def registered(self, entry: we.Entry, label: str) -> None:
        """Who may change the entry itself (a service's key and descriptor), and redirections. A
        task's own descriptor is not judged: the Task Scheduler checks the principal again when a
        task is registered, so a non-administrator who may write a task still cannot make it run
        as another account (Windows ships tasks whose descriptors let users write them)."""
        key = acl.parse(entry.kd, self.collected.domain_sid) if entry.m == "service" else None
        if key and (who := acl.writers(key, acl.KEY_WRITE, self.admins)):
            self.add("persistence.hijackable_autorun", entry.label(),
                     f"{label}: {_who(who)} may change its registry key, and so what it starts", entry.m)  # fmt: skip
        sd = acl.parse(entry.sd, self.collected.domain_sid) if entry.m == "service" else None
        if sd and (who := acl.writers(sd, acl.SERVICE_CHANGE, self.admins)):
            self.add("persistence.hijackable_autorun", entry.label(),
                     f"{label}: {_who(who)} may reconfigure the service (its security descriptor allows it), and "
                     f"so choose what it runs as {entry.u or 'its account'}", entry.m)  # fmt: skip
        if entry.m in ("ifeo", "silent_exit") and entry.c:
            image = entry.k.rstrip("\\").rsplit("\\", 1)[-1]
            how = "Image File Execution Options" if entry.m == "ifeo" else "silent-exit monitoring"
            severity = "high" if image.lower() in self.logon else "medium"
            self.add("persistence.redirected_program", entry.label(),
                     f"{image} starts {entry.c[:200]} in its place ({how})", entry.m, severity)  # fmt: skip

    def creatable(self, path: str, info: File, folder: bool = False) -> list[str]:
        """Who may create a missing path (`folder`: a folder): in its folder when that exists,
        else the folders down to it from the nearest one that does."""
        above = self.files.get(parent(path).lower())
        if above is not None and above.kind == "d":
            if above.sd is None:
                self.unread.add(path.lower())  # who may create it is not known
            return self.writers(above, acl.FOLDER_ADD_FOLDER if folder else acl.FOLDER_ADD_FILE, None)
        return self.writers(info, acl.FOLDER_ADD_FOLDER, None) if info.up else []

    def target(self, entry: we.Entry, label: str, target: we.Target) -> None:
        if target.kind == "folder":
            self.folder(entry, label, target.candidates[0])
            return
        for n, path in enumerate(target.candidates):
            info = self.file(path)
            if info is None:  # there, but the scan identity may not read it: named, never guessed
                self.add("persistence.untraced_autorun", path,
                         f"{label} {_VERBS.get(target.kind, 'runs')} {path}, which the scan identity may not read",
                         entry.m)  # fmt: skip
                return
            if info.kind == "f":
                self.present(entry, label, target, path, info)
                return
            if info.kind == "n" and (who := self.creatable(path, info)):
                first = " first" if n + 1 < len(target.candidates) else ""
                self.add("persistence.hijackable_autorun", path,
                         f"{label}: Windows looks for {path}{first}, and {_who(who)} may create it", entry.m)  # fmt: skip

    def folder(self, entry: we.Entry, label: str, path: str) -> None:
        info = self.file(path)
        if info is None:
            return
        if info.sd is None:
            self.unread.add(path.lower())  # a folder whose descriptor was not read
        who = (self.writers(info, acl.FOLDER_ADD_FILE, entry.o) if info.kind == "d"
               else self.creatable(path, info, folder=True) if info.kind == "n" else [])  # fmt: skip
        if who:
            what = ("a folder of the machine PATH, where programs and services look for programs and libraries"
                    if entry.m == "path" else "whose programs start at logon")  # fmt: skip
            self.add("persistence.hijackable_autorun", path, f"{label}: {_who(who)} may add files to {path}, {what}",
                     entry.m)  # fmt: skip

    def present(self, entry: we.Entry, label: str, target: we.Target, path: str, info: File) -> None:
        verb = _VERBS.get(target.kind, "runs")
        if info.sd is None:
            self.unread.add(path.lower())  # its descriptor was not read: who may change it is not known
        if (above := self.files.get(parent(path).lower())) is None or above.kind == "x" or above.sd is None:
            self.unread.add(path.lower())  # nor who may add to its folder (its findings are under its own path)
        if who := self.writers(info, acl.FILE_WRITE, entry.o):
            self.add("persistence.hijackable_autorun", path, f"{label} {verb} {path}, which {_who(who)} may change",
                     entry.m)  # fmt: skip
        folder = self.files.get(parent(path).lower())
        if folder is not None and folder.kind == "d":
            adds = self.writers(folder, acl.FOLDER_ADD_FILE, entry.o)
            removes = self.writers(folder, acl.FOLDER_DELETE_CHILD, entry.o) + self.writers(info, acl.DELETE, entry.o)
            if target.kind == "program" and adds:
                self.add("persistence.hijackable_autorun", path,
                         f"{label} {verb} {path}; {_who(adds)} may add files to its folder, where it loads its "
                         "libraries from first", entry.m)  # fmt: skip
            elif (
                adds and removes and (set(adds) & set(removes) or any(acl.low(s, frozenset()) for s in adds + removes))
            ):
                self.add("persistence.hijackable_autorun", path,
                         f"{label} {verb} {path}; {_who(adds)} may replace it in its folder", entry.m)  # fmt: skip
        if target.kind == "file":
            return
        if info.twin:
            self.add("persistence.replaced_program", path,
                     f"{path} is a byte-for-byte copy of {info.twin}, which {label} {verb} in its place",
                     entry.m)  # fmt: skip
        if info.status == "Valid" or info.component:
            return  # a publisher's valid signature, or Windows' own file (a component-store link)
        if unchecked(info.status, info.signer):
            self.unread.add(path.lower())  # its signature was not read: said, never taken as unsigned
            self.add("persistence.untraced_autorun", path, f"{label} {verb} {path}, whose content the scan identity "
                     "may not read", entry.m)  # fmt: skip
        else:
            self.add("persistence.unsigned_autorun", path,
                     f"{label} {verb} {path}, which has no valid signature ({info.status}) and is not one of "
                     "Windows' own files", entry.m)  # fmt: skip


MAX_ALSO = 8  # other places named on one finding that start the same program
# a gap that keeps the scan identity's own findings from retiring even when the administrator read all
HIDDEN = "files with findings the scan identity may no longer read"


def judge(
    host_id: str, collected: we.Collected, files: dict[str, File], cut: bool, held: frozenset[str] = frozenset()
) -> tuple[list[dict], list[str], list[str]]:
    """(findings, gaps: what keeps the host's coverage partial, what only an administrator may
    read: said, not counted against a run as the scan identity). `held`: the lower-case paths of
    the host's active findings: one this run could not read keeps the host partial, so a finding is
    never retired because its file became unreadable."""
    judging = _Judge(host_id, collected, files)
    entries, unread_tasks = _all_entries(collected)
    wanted: dict[str, str] = {}
    for entry in entries:
        judging.entry(entry, wanted)
    for path, status, signer in collected.unsigned:
        if unchecked(status, signer):  # Windows could not check it as this identity: named, never taken as unsigned
            judging.add("persistence.untraced_autorun", path, f"{path} in a system folder: its signature could not "
                        f"be checked as the scan identity ({status})", "system folder")  # fmt: skip
            continue
        judging.add("integrity.unsigned_system_file", path,
                    f"{path} in a system folder has no valid signature ({status}) and is not one of Windows' "
                    "own files", "system folder")  # fmt: skip
    gaps = list(collected.gaps[:10])
    gaps += ["more autostart entries than posture reads"] if collected.cut else []
    gaps += ["the host's Administrators group was not read: only broad groups' rights are judged"] * (
        collected.admins is None
    )
    gaps += [f"{len(unread_tasks)} scheduled tasks the scan identity may not read"] if unread_tasks else []
    gaps += ["more scheduled tasks the scan identity may not open than posture reads"] if collected.unread_cut else []
    gaps += ["more files than posture looks up"] if cut else []
    if hidden := judging.unread & held:
        gaps.append(f"{len(hidden)} {HIDDEN}")
    gaps += ["more findings than posture reports"] if len(judging.found) >= MAX_FINDINGS else []
    denied = list(collected.denied[:10])
    denied += [f"{len(judging.unread)} files or folders"] if judging.unread else []
    for index, more in judging.also.items():  # the title names the first; the rest are said with it
        judging.found[index]["advice"] = ("Also: " + "; ".join(dict.fromkeys(more)))[:600]
    return judging.found, gaps, denied
