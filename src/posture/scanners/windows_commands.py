"""What a Windows autostart command line runs, read with Windows' own rules
(scanners/windows_autostart.py): the files it runs or loads, in the order Windows tries them,
and what posture cannot name (said, never guessed).

- CreateProcess (services, Run keys, tasks): a quoted first word is the program; an unquoted
  path with blanks is tried at each blank, the shortest first (`C:\\Program Files\\A B\\x.exe`
  tries `C:\\Program.exe`, `C:\\Program Files\\A.exe` ...); a name without a folder is looked for in
  the system folder, the Windows folder and the machine PATH, in order; `.exe` is added to a name
  without an extension;
- %NAME% from the host's own environment (the values it sent); drivers' `\\SystemRoot\\`,
  `System32\\...` and `\\??\\` forms;
- interpreters run a file they are given: powershell/pwsh `-File` (or a first operand that is a
  script), cmd `/c` or `/k` (its commands, read again), wscript/cscript, mshta, rundll32's DLL,
  regsvr32's DLL; code given on the command line (an encoded or inline PowerShell command, a
  URL, a scriptlet) is said.

Host data only: every command is text the host sent.
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field

MAX_COMMAND = 8192  # characters of one command line posture reads
MAX_DEPTH = 3  # commands inside commands (cmd /c "cmd /c ...")
MAX_PIECES = 32  # blanks of an unquoted path tried (CreateProcess tries each)
MAX_CANDIDATE = 1024  # characters of one path posture looks up
MAX_FILES = 64  # files one command line may name (cmd /c a & b & ...)
_ENV = re.compile(r"%([A-Za-z_][A-Za-z0-9_()]{0,63})%")
_URL = re.compile(r"^(?:[A-Za-z][A-Za-z0-9+.-]{1,15}://|(?:javascript|vbscript|about):)", re.IGNORECASE)
_PROGRAM_FILE = re.compile(r"(?i)\.(?:exe|com|bat|cmd|scr|pif)$")
# powershell's options that take a value: (full name, shortest prefix it accepts)
_PS_VALUES = (("-executionpolicy", "-ex"), ("-ep", "-ep"), ("-windowstyle", "-w"), ("-version", "-v"),
              ("-inputformat", "-inp"), ("-outputformat", "-o"), ("-configurationname", "-config"),
              ("-psconsolefile", "-psc"), ("-workingdirectory", "-wo"), ("-settingsfile", "-settings"),
              ("-custompipename", "-cus"))  # fmt: skip


@dataclass(frozen=True)
class Runs:
    """What a command line runs: each file as candidate paths (Windows tries them in order, the
    first that exists is used), and what posture can only say."""

    files: tuple[tuple[str, ...], ...] = ()
    notes: tuple[str, ...] = ()


@dataclass
class _Found:
    env: dict[str, str]
    cwd: str = ""  # the folder it starts in (a task's working folder), when posture knows it
    files: list[tuple[str, ...]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    _search: list[str] | None = None

    def runs(self) -> Runs:
        """What was found, every path within MAX_CANDIDATE (a longer one is said, not looked up)."""
        files = [tuple(c for c in candidates if len(c) <= MAX_CANDIDATE) for candidates in self.files]
        if any(len(kept) < len(candidates) for kept, candidates in zip(files, self.files, strict=True)):
            self.notes.append("it names a path longer than posture looks up")
        return Runs(tuple(dict.fromkeys(f for f in files if f)), tuple(dict.fromkeys(self.notes)))

    @property
    def root(self) -> str:
        return self.env.get("SystemRoot") or self.env.get("windir") or "C:\\Windows"

    @property
    def search(self) -> list[str]:
        """The folders a bare program name is looked for in (worked out once per environment)."""
        if self._search is None:
            self._search = _searched(self.env)
        return self._search


_LOWERED: dict[int, tuple[dict[str, str], dict[str, str]]] = {}


def _lowered(env: dict[str, str]) -> dict[str, str]:
    """The environment by lower-case name, built once per environment (a host's is read once)."""
    hit = _LOWERED.get(id(env))
    if hit is None or hit[0] is not env:
        if len(_LOWERED) > 64:
            _LOWERED.clear()
        hit = _LOWERED[id(env)] = (env, {k.lower(): v for k, v in env.items()})
    return hit[1]


def expand(text: str, env: dict[str, str]) -> str:
    """%NAME% replaced by the host's value of it (names are case-insensitive); an unknown one stays.
    One pass, at most MAX_COMMAND characters (what posture reads of a command line): however often
    a value names another, or a line repeats one, the result stays within that."""
    if "%" not in text:
        return text[:MAX_COMMAND]
    lowered = _lowered(env)
    pieces, size, at = [], 0, 0
    for match in _ENV.finditer(text):
        piece = text[at : match.start()] + lowered.get(match[1].lower(), match[0])
        pieces.append(piece)
        size, at = size + len(piece), match.end()
        if size >= MAX_COMMAND:
            return "".join(pieces)[:MAX_COMMAND]
    pieces.append(text[at:])
    return "".join(pieces)[:MAX_COMMAND]


def windows_path(path: str, env: dict[str, str], expanded: bool = False) -> str:
    """A path as Windows opens it: drivers' `\\SystemRoot\\x`, `System32\\x` (relative to the
    Windows folder) and `\\??\\C:\\x`; forward slashes as backslashes; `.` and `..` resolved.
    `expanded`: taken from a command line already expanded (Windows expands once, never again)."""
    root = env.get("SystemRoot") or env.get("windir") or "C:\\Windows"
    path = (path[:MAX_COMMAND] if expanded else expand(path, env)).replace("/", "\\")
    if path[:4] in ("\\??\\", "\\\\?\\"):
        path = path[4:]
    if path.lower().startswith("\\systemroot\\"):
        path = root + path[len("\\systemroot") :]
    elif re.match(r"(?i)^system32\\", path):
        path = f"{root}\\{path}"
    unc = path.startswith("\\\\")
    parts: list[str] = []
    for part in path.split("\\"):
        if part == "..":
            if len(parts) > 1:
                parts.pop()
        elif part not in (".", ""):
            parts.append(part)
    return ("\\\\" if unc else "") + "\\".join(parts)


def absolute(path: str) -> bool:
    return bool(re.match(r"^[A-Za-z]:\\", path)) or path.startswith("\\\\")


def split_args(text: str) -> list[str]:
    """CommandLineToArgvW's reading of arguments: blanks separate, "..." groups, 2n backslashes
    before a quote are n backslashes (and the quote groups), 2n+1 are n and a literal quote."""
    words: list[str] = []
    word: list[str] = []
    quoted = started = False
    i = 0
    while i < len(text):
        c = text[i]
        if c == "\\":
            run = len(text) - i - len(text[i:].lstrip("\\"))
            if i + run < len(text) and text[i + run] == '"':
                word.append("\\" * (run // 2))
                if run % 2:
                    word.append('"')
                    i += run + 1
                else:
                    i += run
            else:
                word.append("\\" * run)
                i += run
            started = True
            continue
        if c == '"':
            quoted, started = not quoted, True
        elif c in " \t" and not quoted:
            if started:
                words.append("".join(word))
            word, started = [], False
        else:
            word.append(c)
            started = True
        i += 1
    if started:
        words.append("".join(word))
    return words


def _with_extension(path: str, extension: str = ".exe") -> str:
    return path if re.search(r"\.[A-Za-z0-9]{1,4}$", path.rsplit("\\", 1)[-1]) else f"{path}{extension}"


MAX_SEARCH = 64  # folders of the machine PATH posture follows


_SEARCHED: dict[int, tuple[dict[str, str], list[str]]] = {}


def _searched(env: dict[str, str]) -> list[str]:
    """search_path, worked out once per environment (a host's is read once), like _lowered."""
    hit = _SEARCHED.get(id(env))
    if hit is None or hit[0] is not env:
        if len(_SEARCHED) > 64:
            _SEARCHED.clear()
        hit = _SEARCHED[id(env)] = (env, search_path(env))
    return hit[1]


def search_path(env: dict[str, str]) -> list[str]:
    """The folders CreateProcess searches for a program named without one: the system folder, the
    Windows folder, then the machine PATH (the host's, as it sent it), in order."""
    root = env.get("SystemRoot") or env.get("windir") or "C:\\Windows"
    lowered = _lowered(env)
    folders = [f"{root}\\System32", root]
    for entry in str(lowered.get("path") or "").split(";")[:MAX_SEARCH]:
        folder = windows_path(entry.strip().strip('"'), env)
        if absolute(folder) and len(folder) < MAX_CANDIDATE:  # a longer one holds no path posture looks up
            folders.append(folder)
    unique: dict[str, str] = {}  # Windows' names ignore case
    for folder in folders:
        unique.setdefault(folder.rstrip("\\").lower(), folder.rstrip("\\"))
    return list(unique.values())


def _bare(name: str, found: _Found, extension: str = ".exe") -> tuple[str, ...]:
    """Where CreateProcess (or LoadLibrary, for a library: `.dll` added) finds a file named without a
    folder: each folder it searches, in order."""
    name = _with_extension(name, extension)
    return tuple(f"{folder}\\{name}" for folder in found.search)


def program(command: str, found: _Found) -> tuple[tuple[str, ...], str]:
    """(the paths CreateProcess tries for the program, in order; the rest of the line)."""
    text = expand(command.strip(), found.env)
    if text.startswith('"'):
        end = text.find('"', 1)
        end = end if end > 0 else len(text)
        name = windows_path(text[1:end], found.env, expanded=True)
        if not name:
            return (), text[end + 1 :]  # no program named
        if len(name) > MAX_CANDIDATE:
            found.notes.append("its program path is longer than posture looks up")
            return (), text[end + 1 :]
        return ((_with_extension(name),) if absolute(name) else _bare(name, found)), text[end + 1 :]
    first, _, rest = text.partition(" ")
    if first.startswith(("/", "-")):
        return (), text  # an option where a program belongs: no program named
    if "\\" not in first and ":" not in first:  # a name without a folder: its first word
        if len(first) > MAX_CANDIDATE:
            found.notes.append("its program name is longer than posture looks up")
            return (), rest
        return _bare(first, found), rest
    pieces = text.split(" ")
    candidates, at = [], 0
    for n, piece in enumerate(pieces[:MAX_PIECES], 1):
        at += len(piece) + (n > 1)
        head = text[:at]
        if len(head) > MAX_CANDIDATE:
            break
        candidates.append(_with_extension(windows_path(head, found.env, expanded=True)))
        if _PROGRAM_FILE.search(head):
            return tuple(candidates), text[at + 1 :]  # a piece naming a program file: what follows is its arguments
    if len(pieces) > len(candidates):
        found.notes.append("its unquoted program path has more blanks than posture follows")
    return tuple(candidates), text[at + 1 :]


def _file(word: str, found: _Found) -> None:
    """A file an interpreter is given (relative: to the folder it starts in, when posture knows it)."""
    path = windows_path(word.strip('"'), found.env, expanded=True)
    if path and not absolute(path) and absolute(found.cwd) and not path.startswith("\\"):
        path = windows_path(f"{found.cwd}\\{path}", found.env, expanded=True)
    if len(path) > MAX_CANDIDATE:
        found.notes.append("it runs a file whose path is longer than posture looks up")
    elif absolute(path):
        found.files.append((path,))
    elif path:
        found.notes.append(f"it runs {path[:100]!r}, relative to a folder posture does not know")


_SCRIPT_MARKS = re.compile(r"(?i)['\";|&]|\.ps1")
_DRIVE = re.compile(r"[A-Za-z]:\\")


def _scripts(code: str) -> list[str]:
    """The .ps1 paths a PowerShell command names: each .ps1 back to the first drive after the last
    separator (a quote, ;, | or &) or the end of the script before it. Linear, at most MAX_FILES."""
    found: list[str] = []
    start = 0
    for mark in _SCRIPT_MARKS.finditer(code):  # one pass: each stretch between marks is searched once
        if mark[0].lower() == ".ps1" and (drive := _DRIVE.search(code, start, mark.end())):
            found.append(code[drive.start() : mark.end()])
            if len(found) >= MAX_FILES:
                break
        start = mark.end()  # a separator or the end of a script: the next path starts after it
    return found


ENCODED = "it runs PowerShell code hidden in an encoded command, which decodes to "  # its own finding
MAX_ENCODED = 16384  # base64 characters decoded (Windows caps a command line at 32767)
MAX_SHOWN = 200  # decoded characters quoted in the finding
CUT = " (the command is cut short: posture decoded its start)"
_BASE64 = re.compile(r"[A-Za-z0-9+/]+={0,2}")


def _decoded(text: str) -> tuple[str, bool] | None:
    """-EncodedCommand's code, base64 of UTF-16LE as PowerShell reads it, and whether all of it was
    decoded; None when it is not base64. A command cut short (the collector reads the first 4096
    characters of a command line) decodes as far as it goes: hidden code is hidden however long."""
    body = text.strip("'\"")
    if not _BASE64.fullmatch(body):
        return None
    if len(body) <= MAX_ENCODED:
        try:
            return base64.b64decode(body, validate=True).decode("utf-16-le"), True
        except (ValueError, UnicodeDecodeError):
            pass  # cut short (or not UTF-16): its whole groups of four, below
    head = body.rstrip("=")[:MAX_ENCODED]
    raw = base64.b64decode(head[: len(head) // 4 * 4], validate=True)  # base64 characters only: decodes
    code = raw[: len(raw) // 2 * 2].decode("utf-16-le", errors="replace")
    return (code, False) if code else None


def _encoded(text: str, found: _Found) -> None:
    """-EncodedCommand: the code decoded and quoted (its own finding), the scripts it names judged as
    -Command's are; text that is not base64 is said, as before."""
    decoded = _decoded(text) if text else None
    if decoded is None:
        found.notes.append("it runs an encoded PowerShell command, which posture does not read")
        return
    code, whole = decoded
    for script in _scripts(code):
        _file(script, found)
    shown = "".join(c if c.isprintable() else " " for c in code)[:MAX_SHOWN]
    found.notes.append(f"{ENCODED}{shown!r}" + ("" if whole else CUT))


def _abbrev(arg: str, full: str, shortest: str) -> bool:
    """Whether a PowerShell parameter word names `full` (any prefix of it at least as long as `shortest`)."""
    return len(arg) >= len(shortest) and full.startswith(arg)


def _powershell(args: list[str], found: _Found, windows_powershell: bool = True) -> None:
    """powershell/pwsh: the script it runs (-File, or a first operand that is a script), and code
    it is given on its command line (-EncodedCommand, -Command), which is said. Windows PowerShell
    5.1 runs a first plain operand, and what follows it, as -Command (pwsh 7: as -File)."""
    i = 0
    while i < len(args):
        word = args[i]
        arg = "-" + word[1:].lower() if word[:1] in ("-", "/") else word
        if _abbrev(arg, "-file", "-f"):
            _file(args[i + 1], found) if i + 1 < len(args) else None
            return
        if arg == "-ec" or _abbrev(arg, "-encodedcommand", "-e"):
            _encoded(args[i + 1] if i + 1 < len(args) else "", found)
            return
        if _abbrev(arg, "-command", "-c"):
            for script in _scripts(" ".join(args[i + 1 :])):
                _file(script, found)
            found.notes.append("it runs a PowerShell command given on its command line, which posture does not read")
            return
        if any(_abbrev(arg, full, short) for full, short in _PS_VALUES):
            i += 2
            continue
        if arg.startswith("-"):
            i += 1
            continue
        if re.search(r"(?i)\.ps1$", word) or "\\" in word:
            _file(word, found)  # its script (pwsh: -File by default)
        for script in _scripts(" ".join(args[i:])) if windows_powershell else ():
            _file(script, found)  # 5.1: its operands are a command (`& 'C:\\x.ps1' -Arg`, `-File x.ps1`, a script)
        if not re.search(r"(?i)\.ps1$", word):
            found.notes.append("it runs a PowerShell command given on its command line, which posture does not read")
        return


def _rundll(args: list[str], found: _Found) -> None:
    if any(a.lower() in ("-sta", "-localserver") for a in args[:1]):
        found.notes.append("rundll32 starts a COM object by its class id, which posture does not follow")
        return
    words = [a for a in args if not a.startswith(("/", "-"))]  # options (/d) come before the library
    if not words:
        return
    target = words[0].split(",", 1)[0].strip('"')
    if _URL.match(target) or target.lower().startswith("javascript"):
        found.notes.append("it runs code rundll32 is given on its command line, which posture does not read")
        return
    path = windows_path(target, found.env, expanded=True)
    found.files.append((path,) if absolute(path) else _bare(path, found, ".dll"))


def _regsvr(args: list[str], found: _Found) -> None:
    for arg in args:
        if arg.lower().startswith("/i:") and _URL.match(arg[3:]):
            found.notes.append("regsvr32 runs a scriptlet from a URL, which posture does not read")
        elif arg and not arg.startswith(("/", "-")):
            if len(found.files) >= MAX_FILES:
                found.notes.append("it names more programs and files than posture follows")
                return
            path = windows_path(arg, found.env, expanded=True)
            found.files.append((path,) if absolute(path) else _bare(path, found, ".dll"))


def _cmd(rest: str, found: _Found, depth: int) -> None:
    match = re.search(r"(?i)(?:^|\s)/[ck]", rest)  # linear: the text after it is taken by index
    if match is None:
        return  # an interactive cmd: it runs only what someone types
    inner = rest[match.end() :].strip()
    if len(inner) >= 2 and inner.startswith('"') and inner.endswith('"'):
        inner = inner[1:-1]
    for part in re.split(r"&&|\|\||[&|]", inner):  # the separators alone (blanks around: stripped per part)
        command = _cmd_builtin(part)
        if command:
            _read(command, found, depth + 1)


_START_VALUES = ("node", "affinity", "machine")  # start's options that take a value (and /D, its folder)
_BUILTIN = re.compile(r"(?i)(start|call)(?=[\s/\"]|$)")


def _cmd_builtin(part: str) -> str | None:
    """What cmd runs for one of its commands: after `start` (its window title, the first quoted
    word among its switches, and its options skipped) or `call` (a label runs nothing), the
    command they are given; any other command itself. None: nothing runs (`start` alone opens an
    interactive cmd). `call start x` is read through: one pass over the text, however nested."""
    text = part.strip().lstrip("@").strip()
    while (match := _BUILTIN.match(text)) is not None:
        rest = text[match.end() :].strip()
        if match[1].lower() == "call":
            if not rest or rest.startswith(":"):
                return None
            text = rest
            continue
        text = _after_start(rest)
        if not text:
            return None
    return text or None


def _after_start(rest: str) -> str:
    """start's command: its switches (/MIN, /D path, /NODE n ...) and its title skipped (by index)."""
    i, n, titled = 0, len(rest), False
    while i < n:
        while i < n and rest[i].isspace():
            i += 1
        if i < n and rest[i] == '"' and not titled:  # the title: the first quoted word among the switches
            end = rest.find('"', i + 1)
            if end < 0:
                return ""  # an unbalanced title: nothing cmd can run
            i, titled = end + 1, True
            continue
        if i >= n or rest[i] != "/":
            return rest[i:]
        if rest[i + 1 : i + 2].lower() == "d":  # /D path, /Dpath or /D"path with blanks"
            i = _value_end(rest, i + 2)
            continue
        j = i + 1
        while j < n and rest[j].isalpha():
            j += 1
        i = _value_end(rest, j) if rest[i + 1 : j].lower() in _START_VALUES else j
    return ""


def _value_end(rest: str, i: int) -> int:
    """Where one option value ends: attached or after blanks, quoted or not."""
    n = len(rest)
    while i < n and rest[i].isspace():
        i += 1
    if i < n and rest[i] == '"':
        end = rest.find('"', i + 1)
        return end + 1 if end > 0 else n
    while i < n and not rest[i].isspace():
        i += 1
    return i


def _interpreter(name: str, rest: str, found: _Found, depth: int) -> None:
    args = split_args(rest)
    if name in ("powershell.exe", "pwsh.exe"):
        _powershell(args, found, windows_powershell=name == "powershell.exe")
    elif name == "cmd.exe":
        _cmd(rest, found, depth)
    elif name in ("wscript.exe", "cscript.exe"):
        scripts = [a for a in args if not a.startswith(("/", "-"))]
        _file(scripts[0], found) if scripts else found.notes.append(f"{name} is given no script posture can name")
    elif name == "mshta.exe":
        target = args[0] if args else ""
        if target and not _URL.match(target):
            _file(target, found)
        else:
            found.notes.append("mshta runs code from a URL or its command line, which posture does not read")
    elif name == "rundll32.exe":
        _rundll(args, found)
    elif name == "regsvr32.exe":
        _regsvr(args, found)


def _read(command: str, found: _Found, depth: int) -> None:
    if depth > MAX_DEPTH:
        found.notes.append("its commands nest more deeply than posture reads")
        return
    text = command.strip()[:MAX_COMMAND]
    if not text:
        return
    if _URL.match(text.strip('"')):
        found.notes.append(f"it opens {text[:80]!r}, which posture does not read")
        return
    if len(found.files) >= MAX_FILES:
        found.notes.append("it names more programs and files than posture follows")
        return
    candidates, rest = program(text, found)
    if not candidates:
        found.notes.append("it names no program")
        return
    found.files.append(candidates)
    _interpreter(candidates[-1].rsplit("\\", 1)[-1].lower(), rest, found, depth)


def runs(command: str, env: dict[str, str], cwd: str = "") -> Runs:
    """What one command line runs, read with Windows' rules (the host's environment `env`; `cwd`:
    the folder it starts in, when known)."""
    found = _Found(env, windows_path(cwd, env) if cwd else "")
    _read(command, found, 0)
    return found.runs()


def library(path: str, env: dict[str, str]) -> Runs:
    """A library an entry names (ServiceDll, AppInit_DLLs, an LSA package, a print monitor): its
    path, or a bare name found in the system folder."""
    found = _Found(env)
    text = windows_path(path.strip().strip('"'), env)
    if not text:
        return Runs()
    if absolute(text):
        return Runs(((text,),))
    name = text if "." in text.rsplit("\\", 1)[-1] else f"{text}.dll"
    return Runs(((f"{found.root}\\System32\\{name}",),))
