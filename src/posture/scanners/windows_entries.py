"""The Windows autostart collection as sent (collect_windows_autostart.yml), read into entries,
and what each entry starts: the files Windows runs or loads for it, in the order it tries them
(scanners/windows_commands.py), for scanners/windows_autostart.py.

Host data only: whatever the host sent gives entries or an error the caller reports, never an
exception that stops the other hosts.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from src.posture.scanners import windows_commands as wc
from src.posture.scanners import windows_taskcache

MAX_ENTRIES = 20000
MAX_TEXT = 4096
MAX_ENV = 1024  # environment names posture keeps (and the folders Windows' own paths use, always)
MAX_ENV_VALUE = 32767  # Windows' own limit for one environment variable
_KNOWN_ENV = {"systemroot", "windir", "systemdrive", "programfiles", "programfiles(x86)", "programw6432",
              "commonprogramfiles", "commonprogramfiles(x86)", "commonprogramw6432", "programdata", "allusersprofile",
              "public", "path", "comspec", "temp", "tmp", "driverdata"}  # fmt: skip
MAX_BLOB = 90000  # characters of a cached task's actions (the collector sends at most 64 KiB, base64)
_PROGRAMS = re.compile(r"(?i)\.(?:exe|com|scr|pif)$")
_LIBRARIES = re.compile(r"(?i)\.(?:dll|ocx|cpl|sys|drv|ax|acm|tlb)$")
_DRIVER_TYPES = 0x0F  # kernel, file system, adapter and recognizer drivers
_DISABLED = 4  # a service's Start value


class EntriesError(ValueError):
    pass


@dataclass(frozen=True)
class Entry:
    m: str  # the mechanism (service, run, task ...)
    k: str  # where it is registered (a registry key, a task path, a folder)
    n: str  # its name there
    c: str | None = None  # a command line
    lib: str | None = None  # a library (sent as `l`)
    d: str | None = None  # a folder whose contents run
    x: str | None = None  # a file that runs (a startup file, a script)
    tg: str | None = None  # a shortcut's target and arguments
    a: str | None = None
    t: int | None = None  # a service's type
    s: Any = None  # a service's start type, a task's enabled state, a switch value
    u: str | None = None  # the account it runs as
    kd: str | None = None  # the security descriptor of its key (or task)
    sd: str | None = None  # a service's own security descriptor
    o: str | None = None  # the account it belongs to (one account's own autostart)
    w: str | None = None  # a task's working folder
    id: str | None = None  # a task's COM handler
    code: bool = False  # it runs script code given inline

    def label(self) -> str:
        return f"{self.k}\\{self.n}" if self.n else self.k


@dataclass(frozen=True)
class Target:
    kind: str  # program, library, script, folder or file
    candidates: tuple[str, ...]  # what Windows tries, in order (one path for all but programs)


@dataclass
class Starts:
    targets: list[Target] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Collected:
    user: str
    elevated: bool
    user_sid: str | None
    domain_sid: str | None
    admins: frozenset[str] | None
    env: dict[str, str]
    entries: tuple[Entry, ...]
    cut: bool
    unread: tuple[tuple[str, str | None], ...]  # tasks the identity may not open: (path, cached actions)
    unread_cut: bool  # more such tasks than the collector reads
    unsigned: tuple[tuple[str, str, bool], ...]  # system-folder executables without a valid signature: (path,
    # status, whether a signer certificate came with it)
    gaps: tuple[str, ...]  # places that could not be read
    user_gaps: tuple[str, ...]
    denied: tuple[str, ...] = ()  # places only an administrator may read (the audit identity reads them)
    orphans: int = 0  # task-cache names with no task definition behind them: left over, nothing runs


def _text(value: Any) -> str | None:
    return None if value is None else str(value)[:MAX_TEXT]


def _int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _entry(raw: Any) -> Entry | None:
    if not isinstance(raw, dict) or not isinstance(raw.get("m"), str):
        return None
    texts = {k: _text(raw.get(k)) for k in ("c", "d", "x", "tg", "a", "u", "kd", "sd", "o", "w", "id")}
    return Entry(m=raw["m"], k=str(raw.get("k") or ""), n=str(raw.get("n") or ""), t=_int(raw.get("t")),
                 s=raw.get("s"), lib=_text(raw.get("l")), code=raw.get("code") is True, **texts)  # fmt: skip


def _environment(env: dict[Any, Any]) -> dict[str, str]:
    """The host's environment as Windows has it: one value per name whatever its case (the first),
    strings only, each at most Windows' own limit. The first MAX_ENV names, and the names Windows'
    own paths use wherever they are."""
    kept: dict[str, str] = {}
    seen: set[str] = set()
    for key, value in env.items():
        low = str(key).lower()
        if not isinstance(value, str) or low in seen or (len(kept) >= MAX_ENV and low not in _KNOWN_ENV):
            continue
        seen.add(low)
        kept[str(key)] = value[:MAX_ENV_VALUE]
    return kept


def parse(stdout: str) -> Collected:
    """The collection as sent; raises EntriesError when it is not what the collector writes."""
    try:
        doc = json.loads(stdout)
    except (ValueError, RecursionError) as exc:
        raise EntriesError("the host's answer is not the collector's JSON") from exc
    if not isinstance(doc, dict) or doc.get("v") != 1 or not isinstance(doc.get("entries"), list | dict | None):
        raise EntriesError("the host's answer is not the collector's JSON")
    raw_entries = doc.get("entries") or []
    raw_entries = (
        [raw_entries] if isinstance(raw_entries, dict) else raw_entries
    )  # one entry: ConvertTo-Json drops the list
    entries = tuple(e for e in (_entry(r) for r in raw_entries[:MAX_ENTRIES]) if e is not None)
    admins = doc.get("admins")
    admins = [admins] if isinstance(admins, str) else admins
    raw_env = doc.get("env")
    env = raw_env if isinstance(raw_env, dict) else {}
    env = _environment(env)
    return Collected(
        user=str(doc.get("user") or ""),
        elevated=doc.get("elevated") is True,
        user_sid=_text(doc.get("user_sid")),
        domain_sid=_text(doc.get("domain_sid")),
        admins=frozenset(str(a) for a in admins) if isinstance(admins, list) else None,
        env={str(k): str(v)[:MAX_TEXT] for k, v in env.items() if v is not None},
        entries=entries,
        cut=bool(doc.get("cut")) or len(raw_entries) > MAX_ENTRIES,
        unread=tuple(
            (str(u.get("p") or "")[:MAX_TEXT], str(u["a"])[:MAX_BLOB] if u.get("a") else None)
            for u in _list(doc.get("unread"))[:MAX_ENTRIES]
            if isinstance(u, dict) and u.get("o") is not True
        ),
        orphans=sum(1 for u in _list(doc.get("unread"))[:MAX_ENTRIES] if isinstance(u, dict) and u.get("o") is True),
        unread_cut=doc.get("unread_cut") is True,
        unsigned=tuple(
            (str(u.get("p") or ""), str(u.get("s") or ""), u.get("b") is True)
            for u in _list(doc.get("unsigned"))
            if isinstance(u, dict)
        ),
        gaps=tuple(str(g)[:300] for g in _list(doc.get("gaps"))),
        user_gaps=tuple(str(g)[:300] for g in _list(doc.get("user_gaps"))),
        denied=tuple(dict.fromkeys(str(g)[:300] for g in _list(doc.get("denied")))),
    )


def _list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def cached_tasks(collected: Collected) -> tuple[list[Entry], list[str]]:
    """Entries for the tasks the identity may not open, from their cached actions; and the tasks
    whose actions it could not read either."""
    entries, unread = [], []
    for path, blob in collected.unread:
        read = windows_taskcache.actions(blob)
        if read is None:
            unread.append(path)
            continue
        principal, actions = read
        name = path.rsplit("\\", 1)[-1]
        for action in actions:
            if action.program is not None:
                command = f'"{action.program.strip(chr(34))}" {action.arguments}'
                entries.append(Entry(m="task", k=path, n=name, c=command, u=principal or None, w=action.folder or None))
            else:
                entries.append(Entry(m="task", k=path, n=name, id=action.handler, u=principal or None))
    return entries, unread


def _kind(path: str, default: str) -> str:
    if _PROGRAMS.search(path):
        return "program"
    if _LIBRARIES.search(path):
        return "library"
    return default


def _command(command: str, starts: Starts, env: dict[str, str], cwd: str = "") -> None:
    found = wc.runs(command, env, cwd)
    for n, candidates in enumerate(found.files):
        starts.targets.append(Target(_kind(candidates[-1], "program" if n == 0 else "script"), candidates))
    starts.notes += found.notes


def _library(path: str, starts: Starts, env: dict[str, str]) -> None:
    for candidates in wc.library(path, env).files:
        if wc.absolute(candidates[0]):
            starts.targets.append(Target(_kind(candidates[0], "library"), candidates))
        else:
            starts.notes.append(f"it loads {candidates[0][:100]!r}, which posture cannot place")


def _native(command: str, starts: Starts, env: dict[str, str]) -> None:
    """A Session Manager program: native, run from the system folder (`autocheck` marks a check)."""
    words = command.split()
    words = words[1:] if words[:1] == ["autocheck"] else words
    if words:
        name = words[0] if "." in words[0].rsplit("\\", 1)[-1] else f"{words[0]}.exe"
        root = env.get("SystemRoot") or "C:\\Windows"
        path = wc.windows_path(name, env)
        starts.targets.append(Target("program", (path if wc.absolute(path) else f"{root}\\System32\\{name}",)))


def _service(entry: Entry, starts: Starts, env: dict[str, str]) -> None:
    if entry.s == _DISABLED:
        return  # never started: who may change it is still judged (its key and its descriptor)
    if entry.t is not None and entry.t & _DRIVER_TYPES and not entry.t & 0x30:
        root = env.get("SystemRoot") or "C:\\Windows"
        image = (entry.c or "").strip().strip('"') or f"System32\\drivers\\{entry.n}.sys"
        path = wc.windows_path(image, env)
        starts.targets.append(Target("library", (path if wc.absolute(path) else f"{root}\\{path}",)))
        return
    if entry.c:
        _command(entry.c, starts, env)
    if entry.lib:
        _library(entry.lib, starts, env)


def _split(value: str) -> list[str]:
    return [part.strip() for part in value.split(",") if part.strip()]


def _winlogon(entry: Entry, found: Starts, env: dict[str, str]) -> None:
    if entry.c:
        for part in _split(entry.c):  # Userinit and Shell hold comma-separated programs
            _command(part, found, env)
    elif entry.lib:
        _library(entry.lib, found, env)


def _cmd(entry: Entry, found: Starts, env: dict[str, str]) -> None:
    if entry.c:
        _command(f'cmd.exe /c "{entry.c}"', found, env)  # what cmd runs each time it starts


def _folder(entry: Entry, found: Starts, env: dict[str, str]) -> None:
    if entry.d:
        found.targets.append(Target("folder", (wc.windows_path(entry.d, env),)))


def _startup(entry: Entry, found: Starts, env: dict[str, str]) -> None:
    if not entry.x:
        return
    found.targets.append(Target("file", (entry.x,)))
    if entry.tg:
        _command(f'"{entry.tg}" {entry.a or ""}', found, env)
    elif entry.x.lower().endswith(".lnk"):
        found.notes.append("a shortcut whose target posture cannot read")
    else:  # opened by its file type: the file itself is what runs
        found.targets.append(Target(_kind(entry.x, "script"), (entry.x,)))


def _script(entry: Entry, found: Starts, env: dict[str, str]) -> None:
    if entry.x:
        _command(f'"{entry.x}" {entry.a or ""}', found, env)


def _after_first_word(command: str) -> str:
    """A command line without its first word, argv[0], as CommandLineToArgvW reads it: to the next
    quote when it starts with one, else to the first space or tab (a leading blank: argv[0] is empty)."""
    if command.startswith('"'):
        end = command.find('"', 1)
        return command[end + 1 :] if end > 0 else ""
    cuts = [i for i in (command.find(" "), command.find("\t")) if i >= 0]
    return command[min(cuts) + 1 :] if cuts else ""


def _wmi(entry: Entry, found: Starts, env: dict[str, str]) -> None:
    if entry.code:
        found.notes.append("it runs script code kept in the subscription, which posture does not read")
    if entry.x:
        found.targets.append(Target("script", (wc.windows_path(entry.x, env),)))
    if entry.tg:  # ExecutablePath runs, given the template as its whole command line (argv[0] its first word)
        _command(f'"{entry.tg}" {_after_first_word(entry.c or "")}', found, env)
        if wc.windows_path(entry.tg, env).rsplit("\\", 1)[-1].lower() in ("cmd.exe", "cmd"):
            _command(f'"{entry.tg}" {entry.c or ""}', found, env)  # cmd reads its whole line: /c x.bat
        found.targets = list(dict.fromkeys(found.targets))
    elif entry.c:
        _command(entry.c, found, env)


def _switched(entry: Entry, found: Starts, env: dict[str, str]) -> None:
    if str(entry.s) == "1":  # loaded only while its switch is on
        _default(entry, found, env)


def _default(entry: Entry, found: Starts, env: dict[str, str]) -> None:
    if entry.c:
        _command(entry.c, found, env, entry.w or "")
    elif entry.lib and entry.lib.strip().strip('"'):
        _library(entry.lib.strip().strip('"'), found, env)
    elif entry.m == "task" and entry.id:
        found.notes.append(f"its COM handler {entry.id[:40]} names no library posture can read")


def _native_entry(entry: Entry, found: Starts, env: dict[str, str]) -> None:
    if entry.c:
        _native(entry.c, found, env)


def _ifeo(entry: Entry, found: Starts, env: dict[str, str]) -> None:
    if entry.lib:  # VerifierDlls: the libraries the verifier loads into the program, separated by blanks
        for name in entry.lib.split()[:32]:
            _library(name, found, env)
    else:
        _default(entry, found, env)


def _user_run(entry: Entry, found: Starts, env: dict[str, str]) -> None:
    (_cmd if entry.n == "AutoRun" else _default)(entry, found, env)


_MECHANISMS = {"service": _service, "winlogon": _winlogon, "native": _native_entry, "cmd_autorun": _cmd,
               "user_run": _user_run, "startup_folder": _folder, "path": _folder, "startup": _startup,
               "gpo_script": _script, "wmi": _wmi, "appinit": _switched, "profiler": _switched,
               "ifeo": _ifeo}  # fmt: skip


def starts(entry: Entry, env: dict[str, str]) -> Starts:
    """What an entry starts: its targets (files Windows runs or loads, folders whose contents run)
    and what posture can only say."""
    found = Starts()
    _MECHANISMS.get(entry.m, _default)(entry, found, env)
    kept = [Target(t.kind, tuple(c for c in t.candidates if len(c) <= wc.MAX_CANDIDATE)) for t in found.targets]
    if any(len(k.candidates) < len(t.candidates) for k, t in zip(kept, found.targets, strict=True)):
        found.notes.append("it names a path longer than posture looks up")
    found.targets = [t for t in kept if t.candidates]
    return found
