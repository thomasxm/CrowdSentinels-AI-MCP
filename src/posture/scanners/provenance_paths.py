"""What the autostart check's references are made of (scanners/provenance_refs.py and
provenance_shell.py): the places mechanisms look, one budget for every candidate path a host may
cost, and what an absolute path or a bare name is. Host data only."""

from __future__ import annotations

import posixpath
import re
from contextvars import ContextVar
from dataclasses import dataclass, field

from src.posture.scanners.triage import SHELL_WORDS

# SOURCED: shell code a script reads into itself (`.`, `source`, `sh < file`): the vendor's design when
# the script is its package's own, and judged as code to run otherwise. UNTRACED: code root runs that
# posture cannot name (a module found by searching, code read from a pipe): said, never looked up
RUN, NAMED, READ, FOLDER, SOURCED, UNTRACED = "run", "named", "read", "folder", "sourced", "untraced"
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
NOT_FILES = ("/proc/", "/sys/", "/dev/fd/")  # kernel views and descriptors; /dev holds tmpfs folders (/dev/shm)
DESCRIPTORS = ("/dev/stdin", "/dev/stdout", "/dev/stderr")  # a process's own descriptors, named as files
# a process's own root, any number of times (/proc/self/root/x is /x): one match, never one per prefix
PROC_ROOTS = re.compile(r"(?:/proc/(?:self|thread-self|\d{1,10})/root(?=/|$))+")


def through_root(path: str) -> str:
    """A normalised absolute path without the /proc/<pid>/root prefixes it starts with."""
    roots = PROC_ROOTS.match(path)
    return (path[roots.end() :] or "/") if roots is not None else path


MAX_TEXT = 1 << 20


@dataclass(frozen=True)
class Ref:
    candidates: tuple[str, ...]  # where the mechanism looks, in its order: the first that exists is used
    how: str  # RUN: root runs or loads it; NAMED: any path in the text; READ: a file root reads; FOLDER: loader folder
    note: str = ""  # UNTRACED: what root runs that posture cannot name


MAX_CANDIDATE = 1024  # characters in one path to look up
MAX_DIRS = 64  # folders one search list (a crontab's PATH) may name


class Over(Exception):
    """A host's text asks for more lookups, or longer paths, than posture follows (the host is partial)."""


@dataclass
class Budget:
    """Candidate paths one host may cost, charged where every reference is made (`_ref`), before
    any is built: the same reference twice is built once and charged once, so repeating a word
    costs nothing. A path posture cannot name whole (too long, or one of too many folders) is left
    out and counted in `unnamed`: the host is then partial, and everything else is still judged."""

    left: int
    made: dict[tuple, Ref] = field(default_factory=dict)
    unnamed: int = 0


BUDGET: ContextVar[Budget | None] = ContextVar("provenance_budget", default=None)


def _ref(how: str, *paths: str, word: str = "", dirs: tuple[str, ...] = ()) -> Ref:
    """The one place a reference is made: `paths`, or `word` in each of `dirs` (built only once)."""
    budget, key = BUDGET.get(), (how, paths, word, dirs)
    if budget is not None and key in budget.made:
        return budget.made[key]
    if budget is not None:
        budget.left -= min(len(paths) or len(dirs), MAX_DIRS)
        if budget.left < 0:
            raise Over("more paths to look up than posture reads")
    if paths:
        candidates = tuple(p for p in paths if len(p) <= MAX_CANDIDATE)
    else:
        candidates = tuple(f"{d}/{word}" for d in dirs[:MAX_DIRS] if len(d) + len(word) < MAX_CANDIDATE)
    if budget is not None:
        budget.unnamed += (len(paths) or len(dirs)) - len(candidates)
    ref = Ref(candidates, how)
    if budget is not None:
        budget.made[key] = ref
    return ref


def _abs(word: str) -> str | None:
    """An absolute path as written (a glob too: not there as written, it is judged by the folder it
    expands in, where whoever may create a match makes root run it)."""
    word = word.strip("'\"`")
    normal = posixpath.normpath("/" + word.lstrip("/"))  # //proc and /x/../sys are the kernel's views too
    if word.startswith("/") and (rooted := through_root(normal)) != normal:  # through a process's own root
        word = normal = rooted
    if not word.startswith("/") or "\n" in word or f"{normal}/".startswith(NOT_FILES) or normal in DESCRIPTORS:
        return None
    return word.rstrip("/") or "/"


# the shell's own words: never a program to look for
_SHELL_WORDS = SHELL_WORDS | {"case", "esac", "in", "function", "select", "[[", "]]"}
# POSIX special builtins: as the shell's own command word they run before any PATH search; a
# launcher (env, nice, exec ...), a shebang or the loader looks a name like these up in PATH as any other
SPECIAL_BUILTINS = frozenset({":", "break", "continue", "eval", "exec", "exit", "export", "readonly", "return",
                              "set", "shift", "times", "trap", "unset"})  # fmt: skip


def _bare(word: str, shell: bool = True) -> bool:
    """A command name searched for in PATH: any word without a slash, a quote, an expansion or a
    control character (the host looks up whatever it is, safely); `shell`: as a shell's command
    word, which is never one of the shell's own words."""
    return (0 < len(word) <= 255 and word not in (".", "..") and not (shell and word in _SHELL_WORDS)
            and not re.search(r"[/\s'\"`$\\]|[\x00-\x1f\x7f]", word))  # fmt: skip


def direct_program(word: str, dirs: tuple[str, ...]) -> list[Ref]:
    """The program of a command a service executes itself, without a shell (systemd, udev, desktop
    and D-Bus entries, inetd): its first word is a program found in `dirs` even when a shell would
    take it for one of its own words (`ExecStart=eval` runs a program named eval)."""
    if word in _SHELL_WORDS or word in SPECIAL_BUILTINS:
        return [_ref(RUN, word=word, dirs=dirs)] if _bare(word, shell=False) and dirs else []
    return []


def _found(word: str, dirs: tuple[str, ...], how: str = RUN) -> list[Ref]:
    """A word as the mechanism finds it: an absolute path as written, a bare name in `dirs`."""
    if path := _abs(word):
        return [_ref(how, path)]
    word = word.strip("'\"`")
    return [_ref(how, word=word, dirs=dirs)] if _bare(word) and dirs else []
