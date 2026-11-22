"""A shell script read the way the shell reads it (POSIX sh, and bash's additions), for what it runs.

posture must see every command a script on a host runs, so it never splits lines on blanks or
looks for `$(` with a pattern: a quote, a comment, a here-document or a `case` pattern changes what
the same characters mean, and a planted script would use exactly that to hide a command. The text
is read once, character by character, with the shell's own rules:

- quoting: '...' (nothing is special inside), "..." (only $, ` and \\ are), $'...' (C escapes), \\x;
- a comment starts at a word's first character and ends at the line's end (a backslash in it
  continues nothing); a backslash before a line feed joins the lines;
- substitutions ($(...), `...`, <(...), >(...), and those inside ${...}, $((...)) and unquoted
  here-documents) are scripts of their own: their commands run too;
- operators (; & && || | |& ( ) ;; ;& ;;& and line feeds) end commands, and a redirection
  (`2>&1`, `<file`, `<<EOF`, `<<<word`) is never one of the command's words;
- a here-document's body is the lines after its command's line, up to its delimiter (with its
  quotes removed: <<"E"OF ends at EOF);
- two dialects, as the shells differ: `bash` (its own syntax: $'...', <<<, &>, |&, ;&, ((...)),
  [[...]], arrays, <(...); a backslash-continued line can end a here-document; ' quotes inside
  "${...}") and POSIX `sh` as dash reads it (none of those). A script whose shell posture cannot
  know is read in both, and what either runs is what it runs.
- reserved words count only where a command starts: a `case` subject and patterns, and a `for`
  list, are words, never commands.

Bounds: the text is read once, and what turns out not to be arithmetic (`((` a subshell, `$((`
a substitution) is read again only within one budget for the whole text (RETRIES times its
length), past which `((` is read as two parentheses: what is inside is still read, as commands.
Everything nests at most MAX_NESTING deep, past which the rest is not read and `Script.cut` says so.
"""

from __future__ import annotations

import itertools
import re
from dataclasses import dataclass, field

MAX_TEXT = 1 << 20
MAX_NESTING = 32
MAX_PENDING = 256  # here-documents waiting for their lines at once: past it, the rest of the text is not read
RETRIES = 4  # times its length a text's characters may be read again (an arithmetic guess that was wrong)

_METACHARACTERS = frozenset(" \t\n;&|()<>")
_PLAIN = re.compile(r"[^ \t\n'\"\\$`;&|()<>]+")
_DOUBLE_PLAIN = re.compile(r'[^"\\$`]+')
_BACKTICK_PLAIN = re.compile(r"[^`\\]+")
_EXPANSION = re.compile(r"[\\$`]")
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_ARRAY = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?\+?=")
_C_NUMBER = re.compile(
    r"\\(?:x([0-9A-Fa-f]{1,2})|u([0-9A-Fa-f]{1,4})|U([0-9A-Fa-f]{1,8})|([0-7]{1,3})|c(.))", re.DOTALL
)
_C_ESCAPES = {"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v",
              "\\": "\\", "'": "'", '"': '"', "?": "?"}  # fmt: skip
_SPECIAL_PARAMETERS = frozenset("@*#?$!-0123456789")
_OPERATORS = (";;", "&&", "||", ";", "&", "|", "(", ")")  # longest first
_BASH_OPERATORS = (";;&", ";;", ";&", "&&", "||", "|&", ";", "&", "|", "(", ")")
_REDIRECTIONS = ("<<-", "<<", "<>", "<&", ">>", ">&", ">|", "<", ">")
_BASH_REDIRECTIONS = ("<<<", "<<-", "&>>", "<<", "<>", "<&", ">>", ">&", ">|", "&>", "<", ">")
_COMMAND_STARTS = frozenset({"if", "then", "else", "elif", "do", "while", "until", "!", "{", "time", "coproc"})
_CLOSERS = frozenset({"fi", "done", "}"})
PATTERN_ENDS = (";;", ";&", ";;&")


@dataclass(frozen=True)
class Word:
    text: str  # after quote removal; expansions ($x, ${x:-y}, $(...)) kept as written
    literal: bool = True  # nothing in it is expanded: `text` is exactly the word the shell uses
    plain: bool = True  # written without any quoting or expansion (only such a word is a reserved word)


@dataclass
class Redirect:
    fd: str  # as written ("" for the default)
    op: str  # < > >> >| <> <& >& &> &>> << <<- <<<
    target: Word | None = None  # the file, descriptor or here-string (None for a here-document)
    body: str | None = None  # a here-document's text, once its lines are read
    expands: bool = False  # a here-document whose substitutions run (its delimiter is unquoted)


@dataclass(frozen=True)
class _Op:
    text: str


Token = Word | Redirect | _Op


@dataclass(frozen=True)
class Command:
    words: tuple[Word, ...]  # from its first word on (reserved words not included)
    redirects: tuple[Redirect, ...]
    pipeline: int  # the commands of one pipeline share it
    piped: bool  # its standard input is the output of the command before it (`a | b`)
    loop: bool = False  # a `for` loop's own `NAME=value`: inside the loop, NAME is exactly one of its values


@dataclass
class _Work:
    """What one parse may read again, shared by every lexer of it."""

    left: int


@dataclass
class Script:
    commands: list[Command] = field(default_factory=list)  # every simple command, substitutions' too
    cut: bool = False  # substitutions nest more deeply than posture reads: the rest was not read


def _starts_command(found: list[Token]) -> bool:
    """Whether the next token is where a command starts (so `((` is arithmetic)."""
    if not found:
        return True
    last = found[-1]
    return isinstance(last, _Op) or (isinstance(last, Word) and last.plain and last.text in {*_COMMAND_STARTS, "for"})


class _Lexer:
    """One pass over a text: its tokens, and the token lists of every substitution in it."""

    def __init__(self, text: str, bash: bool, depth: int = 0, work: _Work | None = None) -> None:
        self.text, self.at, self.depth, self.bash = text, 0, depth, bash
        self.work = work if work is not None else _Work(RETRIES * len(text) + 65536)
        # here-documents whose lines come after the next line feed of the same nesting (one inside a
        # `$(` opened on their line is that substitution's)
        self.pending: list[tuple[Redirect, str, bool, int]] = []
        self.subs: list[list[Token]] = []
        self.cut = False

    def peek(self, offset: int = 0) -> str:
        at = self.at + offset
        return self.text[at] if at < len(self.text) else ""

    def _deeper(self) -> bool:
        """One more level of nesting; past MAX_NESTING the rest of the text is left unread."""
        if self.depth >= MAX_NESTING:
            self.cut, self.at = True, len(self.text)
            return False
        self.depth += 1
        return True

    def _shallower(self) -> None:
        """Back out of a nesting that closed: its here-documents still waiting (a `$(: <<E)` closed on
        its own line) wait for the next line feed out here, as the shells read them."""
        self.depth -= 1
        self.pending = [(r, d, tabs, min(depth, self.depth)) for r, d, tabs, depth in self.pending]

    def tokens(self, closing: bool = False) -> list[Token]:
        """The tokens up to the end of the text, or (`closing`) to the `)` that ends a substitution."""
        found: list[Token] = []
        parens = 0
        while self.at < len(self.text) and not self.cut:
            c = self.text[self.at]
            if c in " \t":
                self.at += 1
            elif c == "\\" and self.peek(1) == "\n":
                self.at += 2
            elif c == "#":
                end = self.text.find("\n", self.at)
                self.at = end if end >= 0 else len(self.text)
            elif c == "\n":
                self.at += 1
                found.append(_Op("\n"))
                self._bodies()
            elif c == ")" and closing and parens == 0:
                self.at += 1
                return found
            else:
                token = self._token(found)
                if isinstance(token, _Op) and token.text in ("(", ")"):
                    parens = parens + 1 if token.text == "(" else max(parens - 1, 0)
                found.append(token)
        return found

    def _token(self, found: list[Token]) -> Token:
        c, nxt, start = self.text[self.at], self.peek(1), self.at
        if self.bash and c in "<>" and nxt == "(":
            return self._process_substitution()
        if self.bash and c == "(" and nxt == "(" and _starts_command(found) and self._arithmetic(self.at + 2):
            return _Op("((")
        if c in "<>" or (self.bash and c == "&" and nxt == ">"):
            return self._redirect("")
        if c in ";&|()":
            op = next(o for o in (_BASH_OPERATORS if self.bash else _OPERATORS) if self.text.startswith(o, self.at))
            self.at += len(op)
            return _Op(op)
        word = self._word()
        if self.peek() in ("<", ">") and self.text[start : self.at].isdigit():
            return self._redirect(word.text)
        return word

    def _redirect(self, fd: str) -> Redirect:
        op = next(o for o in (_BASH_REDIRECTIONS if self.bash else _REDIRECTIONS) if self.text.startswith(o, self.at))
        self.at += len(op)
        while self.peek() in (" ", "\t"):
            self.at += 1
        if op in ("<<", "<<-"):
            start = self.at
            delimiter = self._word() if self.peek() not in _METACHARACTERS else None
            redirect = Redirect(fd, op)
            if delimiter is not None:
                redirect.expands = not any(q in self.text[start : self.at] for q in "'\"\\")
                self.pending.append((redirect, delimiter.text, op == "<<-", self.depth))
                if len(self.pending) > MAX_PENDING:
                    self.cut, self.at = True, len(self.text)
            return redirect
        if self.bash and self.peek() in ("<", ">") and self.peek(1) == "(":
            return Redirect(fd, op, self._process_substitution())
        target = self._word() if self.peek() not in _METACHARACTERS else None
        return Redirect(fd, op, target)

    def _word(self) -> Word:
        parts: list[str] = []
        literal, start = True, self.at
        while self.at < len(self.text):
            c = self.text[self.at]
            if c == "(" and self.bash and literal and _ARRAY.fullmatch("".join(parts)):
                self._array()
                parts.append("(...)")
                literal = False
                break
            if c in _METACHARACTERS:
                break
            if match := _PLAIN.match(self.text, self.at):
                parts.append(match[0])
                self.at = match.end()
            elif c == "'":
                end = self.text.find("'", self.at + 1)
                end = end if end >= 0 else len(self.text)
                parts.append(self.text[self.at + 1 : end])
                self.at = end + 1
            elif c == '"':
                literal = self._double(parts) and literal
            elif c == "\\":
                parts.append("" if self.peek(1) == "\n" else self.peek(1))
                self.at += 2
            elif c == "$":
                literal = self._dollar(parts, quoted=False) and literal
            else:
                self._backtick(parts, quoted=False)
                literal = False
        text = "".join(parts)
        if text == "~" or (text.startswith("~/") and self.text[start] == "~"):  # the home folder: an expansion
            return Word(text, literal=False, plain=False)
        return Word(text, literal, literal and self.text[start : self.at] == text)

    def _double(self, parts: list[str]) -> bool:
        """A "..." string's text into `parts`; whether nothing in it is expanded."""
        self.at += 1
        literal = True
        while self.at < len(self.text):
            if match := _DOUBLE_PLAIN.match(self.text, self.at):
                parts.append(match[0])
                self.at = match.end()
                continue
            c = self.text[self.at]
            if c == '"':
                self.at += 1
                break
            if c == "\\":
                nxt = self.peek(1)
                parts.append(nxt if nxt in ("$", "`", '"', "\\") else ("" if nxt == "\n" else c + nxt))
                self.at += 2
            elif c == "$":
                literal = self._dollar(parts, quoted=True) and literal
            else:
                self._backtick(parts, quoted=True)
                literal = False
        return literal

    def _dollar(self, parts: list[str], quoted: bool) -> bool:
        """What starts with a `$`, into `parts` as written; whether it is literal (expands to itself)."""
        nxt, start = self.peek(1), self.at
        if nxt == "'" and not quoted and self.bash:
            self.at += 2
            parts.append(self._ansi_c())
            return True
        if nxt == '"' and not quoted and self.bash:  # $"...": a string to translate, read like "..."
            self.at += 1
            return self._double(parts)
        if nxt == "(":
            if not (self.peek(2) == "(" and self._arithmetic(self.at + 3)):
                self.at += 2
                self._substitution()
        elif nxt == "{":
            self.at += 2
            self._braces(quoted)
        elif match := _NAME.match(self.text, self.at + 1):
            self.at = match.end()
        elif nxt and nxt in _SPECIAL_PARAMETERS:
            self.at += 2
        else:
            self.at += 1
            parts.append("$")
            return True
        parts.append(self.text[start : self.at])
        return False

    def _substitution(self) -> None:
        """The script of a `$(...)` (or `<(...)`), read to its closing `)`."""
        if self._deeper():
            self.subs.append(self.tokens(closing=True))
            self._shallower()

    def _process_substitution(self) -> Word:
        start = self.at
        self.at += 2
        self._substitution()
        return Word(self.text[start : self.at], literal=False, plain=False)

    def _backtick(self, parts: list[str], quoted: bool) -> None:
        """A `...` substitution: its text (a backslash quotes only $ ` \\, and " inside "..."), read
        as a script of its own."""
        start = self.at
        self.at += 1
        body: list[str] = []
        while self.at < len(self.text) and self.text[self.at] != "`":
            if match := _BACKTICK_PLAIN.match(self.text, self.at):
                body.append(match[0])
                self.at = match.end()
                continue
            nxt = self.peek(1)
            body.append(nxt if nxt in ("$", "`", "\\") or (quoted and nxt == '"') else "\\" + nxt)
            self.at += 2
        self.at += 1
        parts.append(self.text[start : self.at])
        self._read_apart("".join(body), whole=True)

    def _read_apart(self, text: str, whole: bool) -> None:
        """A text read by a lexer of its own (a backtick script, or a here-document's expansions)."""
        if self.depth >= MAX_NESTING:
            self.cut = True
            return
        inner = _Lexer(text, self.bash, self.depth + 1, self.work)
        if whole:
            self.subs.append(inner.tokens())
        else:
            inner.expansions()
        self.subs += inner.subs
        self.cut = self.cut or inner.cut

    def expansions(self) -> None:
        """Only what expands (an unquoted here-document's body): $..., `...` and backslashes."""
        while (match := _EXPANSION.search(self.text, self.at)) is not None and not self.cut:
            self.at = match.start()
            if match[0] == "\\":
                self.at += 2
            elif match[0] == "$":
                self._dollar([], quoted=True)
            else:
                self._backtick([], quoted=True)

    def _braces(self, quoted: bool) -> None:
        """A ${...} expansion, read to its closing brace (its own substitutions found on the way)."""
        if self._deeper():
            self._brace_body(quoted)
            self._shallower()

    def _brace_body(self, quoted: bool) -> None:
        depth = 0
        while self.at < len(self.text):
            c = self.text[self.at]
            if c == "}" and depth == 0:
                self.at += 1
                return
            if c in "{}":
                depth += 1 if c == "{" else -1
                self.at += 1
            elif c == "\\":
                self.at += 2
            elif c == "'" and (self.bash or not quoted):  # bash pairs them even inside "..."
                end = self.text.find("'", self.at + 1)
                self.at = end + 1 if end >= 0 else len(self.text)
            elif c == '"':
                self._double([])
            elif c == "$":
                self._dollar([], quoted=True)
            elif c == "`":
                self._backtick([], quoted=True)
            else:
                self.at += 1

    def _arithmetic(self, begin: int) -> bool:
        """Whether `((` (or `$((`) before `begin` is arithmetic, closed by `))`: then it is read, its
        substitutions found. Otherwise nothing is read (it is a subshell, or a `$(` substitution),
        and what was read is charged to the text's budget: once it is spent, nothing is arithmetic."""
        if self.work.left <= 0 or not self._deeper():
            return False
        try:
            return self._arithmetic_body(begin)
        finally:
            self._shallower()

    def _arithmetic_body(self, begin: int) -> bool:
        at, subs, pending = self.at, len(self.subs), list(self.pending)
        self.at, depth = begin, 0
        while self.at < len(self.text) and not self.cut:
            c = self.text[self.at]
            if c == ")" and depth == 0:
                if self.peek(1) == ")":
                    self.at += 2
                    return True
                break
            if c in "()":
                depth += 1 if c == "(" else -1
                self.at += 1
            elif c == "$":
                self._dollar([], quoted=True)
            elif c == "`":
                self._backtick([], quoted=True)
            else:
                self.at += 2 if c == "\\" else 1
        self.work.left -= self.at - begin + 1
        self.at, self.pending = at, pending
        del self.subs[subs:]
        return False

    def _array(self) -> None:
        """An array's values (`a=(x y)`): words, never commands (their substitutions are found)."""
        self.at += 1
        if self._deeper():
            self.tokens(closing=True)
            self._shallower()

    def _ansi_c(self) -> str:
        """A $'...' string's text, its C escapes decoded."""
        out: list[str] = []
        while self.at < len(self.text):
            c = self.text[self.at]
            if c == "'":
                self.at += 1
                break
            if c != "\\":
                out.append(c)
                self.at += 1
            elif (nxt := self.peek(1)) in _C_ESCAPES:
                out.append(_C_ESCAPES[nxt])
                self.at += 2
            elif match := _C_NUMBER.match(self.text, self.at):
                out.append(_c_number(match))
                self.at = match.end()
            else:
                out.append(c + nxt)
                self.at += 2
        return "".join(out)

    def _bodies(self) -> None:
        """The here-documents whose command line just ended: each one's lines, to its delimiter."""
        due = [p for p in self.pending if p[3] == self.depth]
        self.pending = [p for p in self.pending if p[3] != self.depth]
        for redirect, delimiter, tabs, _depth in due:
            redirect.body = self._here(delimiter, tabs, redirect.expands)
            if redirect.expands and ("$" in redirect.body or "`" in redirect.body):
                self._read_apart(redirect.body, whole=False)

    def _here(self, delimiter: str, tabs: bool, expands: bool) -> str:
        """One here-document's lines, to its delimiter. With an unquoted delimiter a line ending in a
        backslash goes on in the next: bash then compares the joined line with the delimiter, dash
        compares only a line that does not go on from the one before."""
        lines: list[str] = []
        joined, continued = "", False
        while self.at < len(self.text):
            end = self.text.find("\n", self.at)
            end = end if end >= 0 else len(self.text)
            line = self.text[self.at : end].lstrip("\t") if tabs else self.text[self.at : end]
            self.at = end + 1
            joined = joined + line if continued else line
            goes_on = expands and (len(line) - len(line.rstrip("\\"))) % 2 == 1
            if self.bash and not goes_on and joined == delimiter:
                break
            if not self.bash and not continued and line == delimiter:
                break
            lines.append(line)
            joined, continued = (joined[:-1], True) if goes_on else ("", False)
        return "\n".join(lines)


def _c_number(match: re.Match[str]) -> str:
    hexadecimal = match[1] or match[2] or match[3]
    if match[5] is not None:
        return chr(ord(match[5]) & 0x1F)
    value = int(hexadecimal, 16) if hexadecimal else int(match[4], 8)
    return chr(value) if value <= 0x10FFFF else "�"


class _Parser:
    """Tokens into simple commands: which words are a command's, and which are no command at all."""

    def __init__(self, pipelines: itertools.count, bash: bool) -> None:
        self.pipelines, self.bash = pipelines, bash
        self.commands: list[Command] = []
        self.words: list[Word] = []
        self.redirects: list[Redirect] = []
        self.start = True  # where a command starts (a reserved word counts here only)
        self.cases: list[str] = []  # each `case` it is in: "subject", "in", "pattern" or "body"
        self.header = False  # in a `for` or `select` header: its words are no commands
        self.listed: list[Word] = []  # that header's words: its variable takes each listed value
        self.cond = False  # inside [[ ... ]]
        self.named = False  # the next word names a function (`function name`)
        self.held: Word | None = None  # a word that may be a function's name (`name ( )`)
        self.joining = False  # after | && ||: a line feed does not end the pipeline or list
        self.after: str | None = None  # the reserved word just met whose next word is special (time, coproc)
        self.pipeline, self.piped = next(pipelines), False

    def run(self, tokens: list[Token]) -> list[Command]:
        for token in tokens:
            if self.held is not None:
                self._settle(token)
            if isinstance(token, Word):
                self._word(token)
            elif isinstance(token, Redirect):
                if not (self.cond or (self.cases and self.cases[-1] != "body")):
                    self.redirects.append(token)
            else:
                self._op(token.text)
        self._end()
        return self.commands

    def _settle(self, token: Token) -> None:
        """`name (` was a function's name only if `)` follows; otherwise `name` was a command."""
        held, self.held = self.held, None
        if not (isinstance(token, _Op) and token.text == ")") and held is not None:
            self.words = [held]
            self._end()

    def _word(self, word: Word) -> None:
        self.joining = False
        after, self.after = self.after, None
        if after == "time" and word.plain and word.text in ("-p", "--"):
            self.after = "time"  # time's own options: the command follows them
            return
        if after == "coproc":  # `coproc NAME { ...; }` or `coproc cmd`: the word is judged as a program either way
            self.words = [word]
            self._end()
            return
        if self.cond:  # its words are no commands, but kept (a subscript in them may run code)
            self.cond = not (word.plain and word.text == "]]")
            self.words.append(word)
        elif self.cases and self.cases[-1] != "body":
            self._case_word(word)
        elif self.header:
            if word.plain and word.text in ("do", "{"):  # bash: `for ((...)) { ...; }`
                self._listed()
            else:
                self.listed.append(word)
            self.start = not self.header
        elif self.named:
            self.named = False
        elif self.start and word.plain and self._reserved(word.text):
            return
        else:
            self.words.append(word)
            self.start = False

    def _reserved(self, text: str) -> bool:
        """A reserved word where a command starts: what it does to what follows."""
        if text in _COMMAND_STARTS:
            self.after = text if text in ("time", "coproc") else None
            return True
        if text in _CLOSERS or (text == "esac" and self.cases):
            if text == "esac":
                self.cases.pop()
            self.start = False
            return True
        if text == "[[" and self.bash:
            self.words.append(Word("[["))
        if text in ("case", "for") or (self.bash and text in ("select", "[[", "function")):
            self.cases += ["subject"] if text == "case" else []
            self.header = text in ("for", "select")
            self.cond = text == "[["
            self.named = text == "function"
            self.start = text != "[["
            return True
        return False

    def _case_word(self, word: Word) -> None:
        """A word of a `case`'s subject, its `in`, or a pattern: none is a command."""
        mode = self.cases[-1]
        if mode == "subject":
            self.cases[-1] = "in"
        elif mode == "in":
            self.cases[-1] = "pattern"
        elif word.plain and word.text == "esac":
            self.cases.pop()
            self.start = False

    def _op(self, op: str) -> None:
        if self.cond or (op == "\n" and self.joining):
            return
        self.joining = op in ("|", "|&", "&&", "||")
        if self.cases and self.cases[-1] != "body":
            if self.cases[-1] == "pattern" and op == ")":
                self.cases[-1] = "body"
                self.start = True
            return
        if op == "((":
            self.start = self.header  # an arithmetic command runs nothing
            return
        if op == "(" and self.start is False and len(self.words) == 1 and not self.redirects:
            self.held, self.words = self.words[0], []
            self.start = True
            return
        self._end()
        if op in ("|", "|&"):
            self.piped = True
        else:
            self.pipeline, self.piped = next(self.pipelines), False
        if op in PATTERN_ENDS and self.cases:
            self.cases[-1] = "pattern"
        if self.header and op in (";", "\n"):
            self._listed()
        self.start = True

    def _listed(self) -> None:
        """The end of a `for NAME in WORDS` header: NAME takes each value, as `NAME=value` would set it."""
        words, self.listed, self.header = self.listed, [], False
        if len(words) > 2 and words[1].plain and words[1].text == "in" and words[0].plain:
            for value in words[2:]:
                self.commands.append(Command((Word(f"{words[0].text}={value.text}", value.literal, False),), (),
                                             self.pipeline, False, loop=True))  # fmt: skip

    def _end(self) -> None:
        if self.words or self.redirects:
            self.commands.append(Command(tuple(self.words), tuple(self.redirects), self.pipeline, self.piped))
        self.words, self.redirects = [], []


def parse(text: str, bash: bool) -> Script:
    """Every simple command a shell text runs (its substitutions' too), as bash (or, `bash` false,
    dash) reads it."""
    lexer = _Lexer(text[:MAX_TEXT], bash)
    tokens = lexer.tokens()
    pipelines = itertools.count()
    commands = _Parser(pipelines, bash).run(tokens)
    for sub in lexer.subs:
        commands += _Parser(pipelines, bash).run(sub)
    return Script(commands, lexer.cut or len(text) > MAX_TEXT)


def dialects(program: str | None) -> tuple[bool, ...]:
    """The dialects (bash: True) a script run by this shell is read in: bash's or dash's own, and
    both for `sh` (dash on Debian, bash elsewhere) and any other or unknown shell."""
    name = (program or "").rsplit("/", 1)[-1]
    return (True,) if name == "bash" else (False,) if name == "dash" else (False, True)
