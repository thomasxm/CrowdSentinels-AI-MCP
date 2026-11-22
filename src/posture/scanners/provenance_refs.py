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

import posixpath
import re
import shlex
from contextvars import ContextVar
from dataclasses import dataclass, field

from src.posture.scanners.triage import INTERPRETERS, SHELL_WORDS, _command, _cron_kind, _inner, _program, _tokens

RUN, NAMED, READ, FOLDER = "run", "named", "read", "folder"
PATH_DIRS = ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin")
CRON_PATH = ("/usr/bin", "/bin")  # cron's own PATH when a crontab sets none
PAM_DIRS = ("/usr/lib/x86_64-linux-gnu/security", "/usr/lib/aarch64-linux-gnu/security", "/usr/lib64/security",
            "/lib/x86_64-linux-gnu/security", "/lib/aarch64-linux-gnu/security", "/lib64/security",
            "/lib/security", "/usr/lib/security")  # fmt: skip
# the loader's trusted folders (searched after every folder ld.so.conf names)
TRUSTED_LIB_DIRS = ("/usr/lib/x86_64-linux-gnu", "/usr/lib/aarch64-linux-gnu", "/lib/x86_64-linux-gnu",
                    "/lib/aarch64-linux-gnu", "/usr/lib64", "/lib64", "/usr/lib", "/lib")  # fmt: skip
TRUSTED_LIB = re.compile(r"/(?:usr/)?lib(?:32|64|x32)?(?:/[a-z0-9_]+-linux-gnu[a-z0-9_]*)?")
UDEV_DIRS = ("/usr/lib/udev", "/lib/udev")
# root's shell start files: shell code like any other, but people keep them (judged by what they run)
SHELL_FILES = ("/etc/profile", "/etc/bash.bashrc", "/etc/bashrc", "/etc/environment", "/root/.bashrc",
               "/root/.profile", "/root/.bash_profile", "/root/.bash_login", "/root/.bash_logout")  # fmt: skip
NOT_FILES = ("/proc/", "/sys/")  # kernel views, nothing planted there; /dev holds tmpfs folders (/dev/shm)
MAX_TEXT = 1 << 20
_EXEC = re.compile(r"^\s*Exec[A-Za-z]*\s*=\s*(.*)$")
_ENV_FILE = re.compile(r"^\s*EnvironmentFile\s*=\s*-?(\S+)")
_LOADER_VAR = re.compile(r"\bLD_(?:PRELOAD|LIBRARY_PATH|AUDIT)\s*=\s*[\"']?([^\"'\s;]+)")
_UDEV = re.compile(r"\b(RUN|PROGRAM|IMPORT)(\{[^}]*\})?\s*(?:\+=|:=|==|=)\s*\"([^\"]*)\"")
_APT_HOOK = re.compile(r"(?:pre|post)-invoke(?:-success)?$|pre-install-pkgs$|::hooks::|^dir::bin::")
_APT_TOKEN = re.compile(r'"((?:[^"\\]|\\.)*)"|([{};])|([^\s{};"]+)')
_PATHS = re.compile(r"(?<![A-Za-z0-9_.~-])/[^\s'\"`;|&()<>,={}\[\]:*?$]+")
_LOGROTATE = ("prerotate", "postrotate", "firstaction", "lastaction", "preremove")


@dataclass(frozen=True)
class Ref:
    candidates: tuple[str, ...]  # where the mechanism looks, in its order: the first that exists is used
    how: str  # RUN: root runs or loads it; NAMED: any path in the text; READ: a file root reads; FOLDER: loader folder


MAX_CANDIDATE = 1024  # characters in one path to look up


class Over(Exception):
    """A host's text asks for more lookups, or longer paths, than posture follows (the host is partial)."""


@dataclass
class Budget:
    """Candidate paths one host may cost, charged where every reference is made (`_ref`): the same
    reference twice is built once and charged once, so repeating a word costs nothing."""

    left: int
    made: dict[tuple, Ref] = field(default_factory=dict)


BUDGET: ContextVar[Budget | None] = ContextVar("provenance_budget", default=None)


def _ref(how: str, *paths: str, word: str = "", dirs: tuple[str, ...] = ()) -> Ref:
    """The one place a reference is made: `paths`, or `word` in each of `dirs` (built only once)."""
    budget, key = BUDGET.get(), (how, paths, word, dirs)
    if budget is not None and key in budget.made:
        return budget.made[key]
    candidates = paths or tuple(f"{d}/{word}" for d in dirs)
    if budget is not None:
        if any(len(c) > MAX_CANDIDATE for c in candidates):
            raise Over("a referenced path is longer than posture reads")
        budget.left -= len(candidates)
        if budget.left < 0:
            raise Over("more paths to look up than posture reads")
    ref = Ref(candidates, how)
    if budget is not None:
        budget.made[key] = ref
    return ref


def _abs(word: str) -> str | None:
    word = word.strip("'\"`")
    return None if not word.startswith("/") or word.startswith(NOT_FILES) or "\n" in word else word.rstrip("/") or "/"


# the shell's own words: never a program to look for
_SHELL_WORDS = SHELL_WORDS | {"case", "esac", "in", "function", "select", "[[", "]]"}


def _bare(word: str) -> bool:
    """A command name searched for in PATH: any word without a slash, a quote, an expansion or a
    control character (the host looks up whatever it is, safely)."""
    return (0 < len(word) <= 255 and word not in (".", "..") and word not in _SHELL_WORDS
            and not re.search(r"[/\s'\"`$\\]|[\x00-\x1f\x7f]", word))  # fmt: skip


def _found(word: str, dirs: tuple[str, ...], how: str = RUN) -> list[Ref]:
    """A word as the mechanism finds it: an absolute path as written, a bare name in `dirs`."""
    if path := _abs(word):
        return [_ref(how, path)]
    word = word.strip("'\"`")
    return [_ref(how, word=word, dirs=dirs)] if _bare(word) and dirs else []


def shell(command: str, dirs: tuple[str, ...] = PATH_DIRS, depth: int = 0) -> list[Ref]:
    """What a shell command line runs: each command's program, the scripts and files an
    interpreter (or `.`/`source`) is given, input redirections into one, inner command strings."""
    found: list[Ref] = []
    segment: list[str] = []
    cwd = None
    for token in [*_tokens(command[:MAX_TEXT]), ";"]:
        if token not in (";", "&&", "||", "|", "&", "(", ")", ";;", "\n"):
            segment.append(token)
            continue
        raw, segment = segment, []
        if depth < 4:
            for inner in _inner(raw):
                found += shell(inner, dirs, depth + 1)
        words = _program(raw)
        if not words:
            continue
        program = words[0].strip("`")
        name = program.rsplit("/", 1)[-1]
        if name == "cd" and len(words) > 1:
            cwd = _abs(words[1])
            continue
        if program.startswith(("./", "../")) or ("/" in program and not program.startswith("/")):
            found += [_ref(RUN, f"{cwd}/{program.removeprefix('./')}")] if cwd else []  # `..` the host resolves
        else:
            found += _found(program, dirs)
        if (program in (".", "source") or INTERPRETERS.fullmatch(name) or name == "exec") and "-m" not in words:
            # the script it is given: its first path (later ones are the script's own arguments)
            script = next(filter(None, map(_abs, words[1:])), None)
            found += [_ref(RUN, script)] if script else []
        found += [_ref(RUN, p) for i, w in enumerate(raw[:-1]) if w == "<" and (p := _abs(raw[i + 1]))]
    return found


def _systemd(text: str) -> list[Ref]:
    found = []
    for line in text.splitlines():
        if match := _EXEC.match(line):
            found += shell(re.sub(r"^[@\-:+!|]+", "", match[1].strip()))
        if match := _ENV_FILE.match(line):
            found += _found(match[1], (), READ)
        found += _loader_vars(line)
    return found


def _loader_vars(line: str, dirs: tuple[str, ...] = TRUSTED_LIB_DIRS) -> list[Ref]:
    """LD_PRELOAD / LD_AUDIT libraries and LD_LIBRARY_PATH folders a line sets."""
    found = []
    for match in _LOADER_VAR.finditer(line):
        for word in re.split(r"[\s:]+", match[1]):
            found += [_ref(FOLDER, p) for p in [_abs(word)] if p] if "LIBRARY_PATH" in match[0] else _found(word, dirs)
    return found


def _cron(path: str, text: str) -> list[Ref]:
    kind, found, dirs = _cron_kind(path), [], CRON_PATH
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if match := re.match(r"^PATH\s*=\s*[\"']?([^\"']*)", stripped):
            dirs = tuple(d for d in (_abs(x) for x in match[1].split(":")) if d) or CRON_PATH
            continue
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*=", stripped):
            found += _loader_vars(stripped)
            continue
        found += shell(_command(stripped, kind), dirs)
    return found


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
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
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
    """The lines inside `start ... end` blocks (logrotate's scripts)."""
    found, inside = [], False
    for line in text.splitlines():
        word = line.strip().split(maxsplit=1)[0] if line.strip() else ""
        if word in starts:
            inside = True
        elif word == end:
            inside = False
        elif inside:
            found.append(line)
    return found


def _config(path: str, text: str, folders: tuple[str, ...]) -> list[Ref]:
    found = []
    name = path.rsplit("/", 1)[-1]
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        words = stripped.split("#", 1)[0].split()
        if name == "nsswitch.conf" and words and words[0].endswith(":"):
            for source in (w for w in words[1:] if not w.startswith("[")):
                found.append(_ref(RUN, word=f"libnss_{source}.so.2", dirs=(*folders, *TRUSTED_LIB_DIRS)))
        elif name == "inetd.conf" and len(words) >= 6:
            found += shell(" ".join(shlex.quote(w) for w in words[5:]))
        elif "/xinetd" in path and len(words) >= 3 and words[0] == "server" and words[1] == "=":
            found += _found(words[2], ())
        elif re.match(r"^(?:Exec|action)\s*=", stripped):  # desktop and D-Bus services, acpi events
            found += shell(stripped.split("=", 1)[1])
        elif "sysctl" in path and re.match(r"^kernel\.(?:core_pattern|modprobe)\s*=", stripped):
            value = stripped.split("=", 1)[1].strip()
            found += shell(value[1:]) if value.startswith("|") else _found(value, ())
        elif "modprobe" in path and words and words[0] in ("install", "remove") and len(words) > 2:
            found += shell(" ".join(words[2:]))
        elif "post-transaction-actions" in path and stripped.count(":") >= 2:  # dnf: glob:state:command
            found += shell(stripped.split(":", 2)[2])
        elif "tmpfiles" in path and len(words) >= 7 and words[0] in ("w", "w+") and words[1].startswith("/proc/sys/"):
            value = stripped.split(None, 6)[6]  # a kernel setting written at boot (core_pattern, modprobe)
            found += shell(value[1:]) if value.startswith("|") else _found(value, ())
        elif "dpkg" in path and (
            hook := re.match(r"^(?:pre-invoke|post-invoke|status-logger)\s*[= ]\s*(.*)$", stripped)
        ):
            found += shell(hook[1])
        found += _loader_vars(stripped)
    if "logrotate" in path:
        found += [r for line in _sections(text, _LOGROTATE, "endscript") for r in shell(line)]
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
    return "\x00" in text[:4096]


def _named(text: str) -> list[Ref]:
    """Every other absolute path in the file's lines that are not comments."""
    found = []
    for line in text.splitlines():
        if not line.lstrip().startswith(("#", ";", "//")) or line.startswith("#!"):
            found += [_ref(NAMED, p) for p in (_abs(m) for m in _PATHS.findall(line)) if p]
    return found


def references(mechanism: str, path: str, text: str, loader: tuple[str, ...]) -> list[Ref]:
    """What this entry makes root run, load or read, as candidate paths (`loader`: the folders
    ld.so.conf names on this host)."""
    text = text[:MAX_TEXT]
    if _binary(text):
        return []
    lib_dirs = (*loader, *TRUSTED_LIB_DIRS)
    found: list[Ref] = []
    if text.startswith("#!"):
        found += shell(text[2:].split("\n", 1)[0])
    if mechanism == "systemd":
        found += _systemd(text)
    elif mechanism in ("cron", "atjob"):
        found += _cron(path, text) if mechanism == "cron" else [r for line in text.splitlines() for r in shell(line)]
    elif mechanism == "pam":
        found += _pam(text)
    elif mechanism == "preload":
        words = dict.fromkeys(re.split(r"[\s:]+", "\n".join(x.split("#", 1)[0] for x in text.splitlines())))
        found += [r for w in words if w for r in _found(w, lib_dirs)]
    elif mechanism == "libpath":
        found += [_ref(FOLDER, f) for f in folders([(mechanism, path, text)])]
    elif mechanism == "udev":  # RUN and PROGRAM run a program unless marked {builtin}; IMPORT only {program}
        for key, kind, value in _UDEV.findall(text):
            if kind in ("", "{program}") and (key != "IMPORT" or kind == "{program}"):
                found += shell(value, UDEV_DIRS)
    elif mechanism == "apt":
        found += _apt(text)
    elif mechanism == "script":
        found += [r for line in text.splitlines() if not line.lstrip().startswith("#") for r in shell(line)]
        found += [r for line in text.splitlines() for r in _loader_vars(line)]
    elif mechanism == "config":
        found += _config(path, text, loader)
    return list(dict.fromkeys([*found, *_named(text)]))


def trusted(folder: str) -> bool:
    return bool(TRUSTED_LIB.fullmatch(posixpath.normpath(folder)))
