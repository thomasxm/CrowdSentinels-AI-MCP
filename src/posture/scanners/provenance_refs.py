"""What an autostart file makes root run, load or read, worked out on the controller from the
file's own text (src/posture/scanners/provenance.py).

Each mechanism's own syntax is read (systemd's Exec lines, cron lines, PAM module lines, the
loader's preload and library folders, udev's programs, apt's hook keys, NSS sources, inetd and
xinetd servers, sysctl's pipe programs, modprobe's install commands, logrotate's scripts, dpkg's
hooks, D-Bus and desktop Exec lines). Each reference is a list of candidate paths in the order
the mechanism searches them: the host then looks up exactly those (collect_provenance.yml), and
the first that exists is the one used. Every other absolute path in a file is looked up too, and
is judged only if the host says it is a program, a script or a library (`named`). No name of any
program, path or package is known here: only where each mechanism looks.

Host data only: every text is the host's, every path a string to look up.
"""

from __future__ import annotations

import base64
import binascii
import posixpath
import re
import shlex
from dataclasses import dataclass

from src.posture.scanners import interpreted, shell_read, systemd_read
from src.posture.scanners.provenance_paths import (  # the names other modules use through this one
    BUDGET,
    CRON_PATH,
    FOLDER,
    MAX_CANDIDATE,
    MAX_DIRS,
    MAX_TEXT,
    NAMED,
    PAM_DIRS,
    PATH_DIRS,
    READ,
    RUN,
    SHELL_FILES,
    SOURCED,
    TRUSTED_LIB,
    TRUSTED_LIB_DIRS,
    UDEV_DIRS,
    UNTRACED,
    Budget,
    Over,
    Ref,
    _abs,
    _found,
    _ref,
    direct_program,
)
from src.posture.scanners.provenance_shell import commands_run, note, shell
from src.posture.scanners.provenance_state import entry_budget
from src.posture.scanners.triage import _command, _cron_kind, program_at

__all__ = ["BUDGET", "FOLDER", "MAX_CANDIDATE", "MAX_DIRS", "NAMED", "PATH_DIRS", "READ", "RUN", "SHELL_FILES", "SOURCED",
           "UNTRACED", "Budget", "Over", "Ref", "commands_run", "folders", "references", "shell", "trusted"]  # fmt: skip

_ENVIRONMENT = re.compile(r"^\s*Environment\s*=\s*(.*)$")
_EXEC = re.compile(r"^\s*Exec[A-Za-z]*\s*=\s*(.*)$")
_ENV_FILE = re.compile(r"^\s*EnvironmentFile\s*=\s*-?(\S+)")
_LOADER_VAR = re.compile(r"\bLD_(?:PRELOAD|LIBRARY_PATH|AUDIT)\s*=\s*[\"']?([^\"'\s;]+)")
_UDEV = re.compile(r"\b(RUN|PROGRAM|IMPORT)(\{[^}]*\})?\s*(?:\+=|:=|==|=)\s*\"([^\"]*)\"")
_APT_HOOK = re.compile(r"(?:pre|post)-invoke(?:-success)?$|pre-install-pkgs$|::hooks::|^dir::bin::")
_APT_TOKEN = re.compile(r'"((?:[^"\\]|\\.)*)"|([{};])|([^\s{};"]+)')
_PATHS = re.compile(r"(?<![A-Za-z0-9_.~-])/[^\s'\"`;|&()<>,={}\[\]:*?$]+")
_LOGROTATE = ("prerotate", "postrotate", "firstaction", "lastaction", "preremove")
_TMPFILES_WRITE = re.compile(r"[wfF][-+!~^=]*")  # tmpfiles.d's writes (w, f, F), with any of their modifiers
# kernel settings whose value is a program the kernel runs as root (core_pattern runs one only when piped)
_PROGRAM_SETTINGS = ("/proc/sys/kernel/modprobe", "/proc/sys/kernel/hotplug", "/sys/kernel/uevent_helper")


def _exec(value: str) -> list[Ref]:
    """An Exec= value's commands, read with systemd's own quoting (scanners/systemd_read.py), each
    one's prefixes taken off (`@` gives argv[0] as the next word); a value systemd's rules refuse
    here is read as shell instead, so nothing in it goes unread."""
    commands = systemd_read.exec_commands(value.strip())
    if commands is None:
        return shell(re.sub(r"^[@\-:+!|]+", "", value.strip()))
    found = []
    for words, filled in commands:
        prefix = words[0][: len(words[0]) - len(words[0].lstrip("@-:+!|"))]
        skip = 2 if "@" in prefix else 1
        argv, marks = [words[0][len(prefix) :], *words[skip:]], [filled[0], *filled[skip:]]
        found += (shell(shlex.join(argv)) + direct_program(argv[0], PATH_DIRS)) if argv[0] else []
        if _fills_what_runs(argv, marks):
            found.append(note(f"it runs {shlex.join(argv)[:100]!r}, which systemd fills in from the environment "
                              "or the unit's name"))  # fmt: skip
    return found


_PATH_MAX = 4096  # Linux's longest path: a longer first word names no program


def _first_word(command: str) -> list[str]:  # noqa: C901, PLR0912 - shlex's POSIX rules, case by case
    """The first word as shlex.split reads it (POSIX: blanks split words, quotes are removed, a
    backslash escapes the next character, inside "..." only a quote or a backslash), in one linear
    pass; [] for no word. Like shlex.split, a quote or escape left open anywhere in the line refuses
    it, and the line's first blank-separated word is taken instead, as before."""
    word: list[str] = []
    words, quote, started, i, n = 0, "", False, 0, len(command)
    while i < n:
        c = command[i]
        keep = None
        if quote == "'":
            quote, keep = ("", None) if c == "'" else (quote, c)
        elif quote == '"':
            if c == '"':
                quote = ""
            elif c == "\\" and i + 1 < n and command[i + 1] in '"\\':
                i, keep = i + 1, command[i + 1]
            else:
                keep = c
        elif c in " \t\r\n":
            words += started
            started = False
        elif c in "'\"":
            quote, started = c, True
        elif c == "\\":
            if i + 1 >= n:
                return command.split()[:1]  # nothing left to escape: shlex refuses the line
            i, keep = i + 1, command[i + 1]
        else:
            keep = c
        if keep is not None:
            started = True
            if not words and len(word) <= _PATH_MAX:
                word.append(keep)
        i += 1
    if quote:
        return command.split()[:1]
    if not words and not started:
        return []
    return ["".join(word)] if len(word) <= _PATH_MAX else []  # longer than a path can be: no program


def _direct(command: str, dirs: tuple[str, ...]) -> list[Ref]:
    """A command a service executes itself (no shell): read as the shell reads it, and its first
    word also looked up as a program where a shell would take it for its own (`eval`, `if`). The
    first word is read in one pass (shlex takes time with the square of a word's length)."""
    first = _first_word(command)
    return shell(command, dirs) + (direct_program(first[0], dirs) if first else [])


def _fills_what_runs(argv: list[str], marks: list[bool]) -> bool:
    """Whether systemd fills in what runs: the program after any launchers (`env ${PROG}`), a path
    it is given, or a shell's command string; a mere argument ($MAINPID) is not."""
    placed = program_at(argv, keywords=False)
    program = [text for _k, text in placed]
    if program and marks[placed[0][0]]:
        return True
    if any(mark and word.startswith("/") for word, mark in zip(argv, marks)):
        return True
    if program and interpreted.is_shell(program[0]):
        return any(marks[k] for k, _text in placed[1:])
    return not program and any(marks)


def _systemd(text: str) -> list[Ref]:
    found = []
    for line in text.splitlines():
        if match := _EXEC.match(line):
            found += _exec(match[1])
        if match := _ENV_FILE.match(line):
            found += _found(match[1], (), READ)
        if match := _ENVIRONMENT.match(line):
            for words, _filled in systemd_read.exec_commands(match[1]) or []:
                found += [r for word in words for r in _startup_file(word, None)]
        found += _loader_vars(line)
    return found


def _startup_file(assignment: str, home: str | None) -> list[Ref]:
    """A shell's start file an environment line names (BASH_ENV, ENV): read in by every bash (or
    sh) started with it; a relative one is in the home folder (`home`: None when not known)."""
    name, eq, value = assignment.partition("=")
    if not eq or name not in ("BASH_ENV", "ENV") or not value:
        return []
    if value.startswith("/"):
        return [_ref(SOURCED, p) for p in [_abs(value)] if p]
    return [_ref(SOURCED, f"{home}/{value.removeprefix('./')}")] if home else [
        note(f"{name} names {value[:100]!r}, relative to a home folder posture does not know")]  # fmt: skip


def _loader_vars(line: str, dirs: tuple[str, ...] = TRUSTED_LIB_DIRS) -> list[Ref]:
    """LD_PRELOAD / LD_AUDIT libraries and LD_LIBRARY_PATH folders a line sets."""
    found = []
    for match in _LOADER_VAR.finditer(line):
        for word in re.split(r"[\s:]+", match[1]):
            found += [_ref(FOLDER, p) for p in [_abs(word)] if p] if "LIBRARY_PATH" in match[0] else _found(word, dirs)
    return found


def _cron(path: str, text: str) -> list[Ref]:
    kind, found, dialects = _cron_kind(path), list[Ref](), shell_read.dialects("/bin/sh")
    dirs: tuple[str, ...] = CRON_PATH
    spool = re.match(r"^/var/spool/cron/(?:crontabs/|tabs/)?([^/]+)$", path)
    home = "/root" if spool is None or spool[1] == "root" else None  # cron runs jobs in their account's home
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if match := re.match(r"^PATH\s*=\s*[\"']?([^\"']*)", stripped):
            dirs = tuple(d for d in (_abs(x) for x in match[1].split(":")) if d) or CRON_PATH
            continue
        if match := re.match(r"^SHELL\s*=\s*[\"']?([^\"'\s]*)", stripped):
            dialects = shell_read.dialects(match[1])  # the shell cron runs its commands with
            found += _found(match[1] if match[1].startswith("/") else f"{home}/{match[1]}", ()) if match[1] else []
            continue
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*=", stripped):
            found += _loader_vars(stripped) + _startup_file(
                re.sub(r"\s*=\s*[\"']?", "=", stripped, count=1).rstrip("\"'"), home
            )
            continue
        command, stdin = _cron_input(_command(stripped, kind))
        found += shell(command, dirs, dialects=dialects, stdin=stdin)
    return found


def _cron_input(line: str) -> tuple[str, str | None]:
    """crontab(5): a command's first unescaped `%` ends it, and what follows is its standard input,
    each further `%` a line feed; `\\%` is a `%`."""
    parts: list[list[str]] = [[]]
    i = 0
    while i < len(line):
        if line.startswith("\\%", i):
            parts[-1].append("%")
            i += 2
            continue
        if line[i] == "%":
            parts.append([])
        else:
            parts[-1].append(line[i])
        i += 1
    texts = ["".join(part) for part in parts]
    return texts[0], ("\n".join(texts[1:]) if len(texts) > 1 else None)


def _pam(text: str) -> list[Ref]:
    found = []
    for line in text.splitlines():
        words = line.split("#", 1)[0].split()
        if len(words) < 3 or words[0].lower().lstrip("-") not in ("auth", "account", "password", "session"):
            continue
        end = 2
        if words[1].startswith("["):  # [success=1 default=ignore]
            end = next((i + 1 for i, w in enumerate(words[1:], 1) if w.endswith("]")), len(words))
        if end >= len(words):
            continue
        module, args = words[end], words[end + 1 :]
        if module.startswith("/"):
            found += [_ref(RUN, module)]
        elif module and "\n" not in module:
            found += [_ref(RUN, word=module, dirs=PAM_DIRS)]
        if module.rsplit("/", 1)[-1] == "pam_exec.so":
            rest = [a for a in args if not re.match(r"^(?:debug|expose_authtok|seteuid|quiet|quiet_log|stdout|"
                                                    r"log=\S*|type=\S*)$", a)]  # fmt: skip
            found += shell(" ".join(shlex.quote(a) for a in rest)) if rest else []
        found += [_ref(READ, p) for a in args if (p := _abs(a.partition("=")[2]))]
    return found


def _apt(text: str) -> list[Ref]:
    """apt's configuration as apt reads it (keys any case, `A::B "v";` or nested `A { B { "v"; }; };`):
    the commands its hook keys run, and the programs `Dir::Bin` names."""
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.DOTALL)
    text = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith(("//", "#")))
    found, stack, key = [], [], ""
    for quoted, punct, word in _APT_TOKEN.findall(text[:MAX_TEXT]):
        if word:
            key = word
        elif punct == "{":
            stack.append(key)
            key = ""
        elif punct == "}":
            stack = stack[:-1]
        elif punct == ";":
            key = ""
        elif quoted is not None:
            full = "::".join([*stack, key] if key else stack).lower()
            if _APT_HOOK.search(full):
                found += shell(quoted.replace('\\"', '"'))
    return found


def _sections(text: str, starts: tuple[str, ...], end: str) -> list[str]:
    """The scripts inside `start ... end` blocks (logrotate's), each one whole."""
    found: list[str] = []
    inside: list[str] | None = None
    for line in text.splitlines():
        word = line.strip().split(maxsplit=1)[0] if line.strip() else ""
        if word in starts:
            inside = []
        elif word == end and inside is not None:
            found.append("\n".join(inside))
            inside = None
        elif inside is not None:
            inside.append(line)
    return [*found, "\n".join(inside)] if inside else found


def _kernel_setting(kind: str, target: str, value: str, hosted: bool = False) -> list[Ref]:
    """What a kernel setting written at boot makes root run (sysctl.d, or a tmpfiles.d write; `~`
    in its type means the argument is base64, tmpfiles.d(5)): a value piped to a program
    (core_pattern), or the program a setting names (modprobe, hotplug, uevent_helper)."""
    target = posixpath.normpath("/" + target.lstrip("/"))  # systemd-tmpfiles takes //proc and /proc/./sys too
    if not target.startswith(("/proc/sys/", "/sys/")):
        return []
    said = [note(f"it sets {target[:100]} to a value systemd fills in from the host")] if hosted else []
    return said + _kernel_value(kind, target, value)


def _kernel_value(kind: str, target: str, value: str) -> list[Ref]:
    if "~" in kind:
        try:
            value = base64.b64decode(value.strip(), validate=True).decode("utf-8", "replace")
        except (binascii.Error, ValueError):
            return []
    value = value.strip()
    if value.startswith("|"):
        return shell(value[1:])
    if target in _PROGRAM_SETTINGS:
        return [r for word in value.split()[:1] for r in _found(word, ())]
    return []


def _service_line(path: str, stripped: str, words: list[str], folders: tuple[str, ...]) -> list[Ref] | None:
    """A line naming what a service runs (NSS sources, inetd and xinetd servers, desktop, D-Bus and
    acpi Exec lines), or None."""
    name = path.rsplit("/", 1)[-1]
    if name == "nsswitch.conf" and words and words[0].endswith(":"):
        dirs = (*folders, *TRUSTED_LIB_DIRS)
        return [_ref(RUN, word=f"libnss_{w}.so.2", dirs=dirs) for w in words[1:] if not w.startswith("[")]
    if name == "inetd.conf" and len(words) >= 6:
        return _direct(" ".join(shlex.quote(w) for w in words[5:]), PATH_DIRS)
    if "/xinetd" in path and len(words) >= 3 and words[0] == "server" and words[1] == "=":
        return _found(words[2], ())
    if re.match(r"^Exec\s*=", stripped):  # desktop and D-Bus entries: executed without a shell
        return _direct(stripped.split("=", 1)[1], PATH_DIRS)
    if re.match(r"^action\s*=", stripped):  # acpid runs its action with /bin/sh -c
        return shell(stripped.split("=", 1)[1])
    return None


def _setting_line(path: str, stripped: str, words: list[str]) -> list[Ref]:
    """A line of the settings that run commands at boot or on events: sysctl.d, tmpfiles.d,
    modprobe's install and remove, dnf's post-transaction actions, dpkg's hooks."""
    if "sysctl" in path and (setting := re.match(r"^-?([A-Za-z0-9_./-]+)\s*=\s*(.*)$", stripped)):
        key = setting[1] if "/" in setting[1] else setting[1].replace(".", "/")  # sysctl.d(5): either separator
        return _kernel_setting("", f"/proc/sys/{key}", setting[2])
    if "modprobe" in path and words and words[0] in ("install", "remove") and len(words) > 2:
        return shell(" ".join(words[2:]))
    if "post-transaction-actions" in path and stripped.count(":") >= 2:  # dnf: glob:state:command
        return shell(stripped.split(":", 2)[2])
    if "tmpfiles" in path and (fields := systemd_read.read(stripped)) and _TMPFILES_WRITE.fullmatch(fields[0]):
        return _kernel_setting(*fields)
    if "dpkg" in path and (hook := re.match(r"^(?:pre-invoke|post-invoke|status-logger)\s*[= ]\s*(.*)$", stripped)):
        return shell(hook[1])
    return []


def _config(path: str, text: str, folders: tuple[str, ...]) -> list[Ref]:
    found: list[Ref] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        words = stripped.split("#", 1)[0].split()
        service = _service_line(path, stripped, words, folders)
        found += service if service is not None else _setting_line(path, stripped, words)
        found += _loader_vars(stripped)
    if "logrotate" in path:
        found += [r for script in _sections(text, _LOGROTATE, "endscript") for r in shell(script)]
    return found


def folders(entries: list[tuple[str, str, str]]) -> tuple[str, ...]:
    """The library folders the loader's configuration names (searched before its trusted ones)."""
    found = []
    for mechanism, _path, text in entries:
        if mechanism != "libpath":
            continue
        for line in text.splitlines():
            words = line.split("#", 1)[0].split()
            if words and words[0] != "include" and (folder := _abs(words[0])):
                found.append(folder)
    return tuple(dict.fromkeys(found))


def _binary(text: str) -> bool:
    """A program the kernel runs (ELF), not text: the shells skip a NUL byte in a script and read on."""
    return text.startswith("\x7fELF")


def _named(text: str) -> list[Ref]:
    """Every other absolute path in the file's lines that are not comments."""
    found = []
    for line in text.splitlines():
        if not line.lstrip().startswith(("#", ";", "//")) or line.startswith("#!"):
            found += [_ref(NAMED, p) for p in (_abs(m) for m in _PATHS.findall(line)) if p]
    return found


@dataclass(frozen=True)
class _Entry:
    path: str
    text: str
    loader: tuple[str, ...]  # the library folders ld.so.conf names on this host
    program: str | None  # the program its `#!` line names


def _shebang(text: str) -> tuple[list[Ref], str | None]:
    """The program a `#!` line names, and the one `env` finds in PATH (the kernel gives it the file:
    the line is no shell command)."""
    words = text[2:].split("\n", 1)[0].split()
    if not words:
        return [], None
    found, program = _found(words[0], ()), words[0]
    if program.rsplit("/", 1)[-1] == "env":
        named = [w for w in words[1:] if not w.startswith("-") and "=" not in w]
        program = named[0] if named else program
        found += _found(program, PATH_DIRS) if named else []
    return found, program


def _preload(entry: _Entry) -> list[Ref]:
    lines = "\n".join(x.split("#", 1)[0] for x in entry.text.splitlines())
    return [
        r for w in dict.fromkeys(re.split(r"[\s:]+", lines)) if w for r in _found(w, (*entry.loader, *TRUSTED_LIB_DIRS))
    ]


def _udev(entry: _Entry) -> list[Ref]:
    """RUN and PROGRAM run a program unless marked {builtin}; IMPORT only {program}."""
    return [r for key, kind, value in _UDEV.findall(entry.text)
            if kind in ("", "{program}") and (key != "IMPORT" or kind == "{program}") for r in _direct(value, UDEV_DIRS)]  # fmt: skip


def _script_entry(entry: _Entry) -> list[Ref]:
    """A script, read in both dialects: one a shell reads in (profile, bashrc) is read in that
    shell's dialect, whatever its own `#!` line says."""
    return shell(entry.text) + [r for line in entry.text.splitlines() for r in _loader_vars(line)]


_MECHANISMS = {
    "systemd": lambda e: _systemd(e.text),
    "cron": lambda e: _cron(e.path, e.text),
    "atjob": lambda e: shell(e.text),
    "pam": lambda e: _pam(e.text),
    "preload": _preload,
    "libpath": lambda e: [_ref(FOLDER, f) for f in folders([("libpath", e.path, e.text)])],
    "udev": _udev,
    "apt": lambda e: _apt(e.text),
    "script": _script_entry,
    "config": lambda e: _config(e.path, e.text, e.loader),
}


def references(mechanism: str, path: str, text: str, loader: tuple[str, ...]) -> list[Ref]:
    """What this entry makes root run, load or read, as candidate paths (`loader`: the folders
    ld.so.conf names on this host)."""
    text = text[:MAX_TEXT]
    if _binary(text) or mechanism == "trust":  # a trust file names hosts and accounts, never a path
        return []
    text = text.replace("\x00", "")
    with entry_budget(len(text)):  # one budget for every reading of this entry
        found, program = _shebang(text) if text.startswith("#!") else ([], None)
        reader = _MECHANISMS.get(mechanism)
        found += reader(_Entry(path, text, loader, program)) if reader else []
    return list(dict.fromkeys([*found, *_named(text)]))


def trusted(folder: str) -> bool:
    return bool(TRUSTED_LIB.fullmatch(posixpath.normpath(folder)))
