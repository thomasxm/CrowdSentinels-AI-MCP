"""Server code never touches the stdio stream.

Over stdio, fd 1 is the JSON-RPC channel and fd 0 carries the client's requests. One `print()` or
`os.write(1, ...)` in code a tool can reach puts text into the stream (a buffered `print()` lands
later, in the middle of some other reply), and one `input()` swallows a request. A child process
inherits fd 1 unless told otherwise. Server code logs through the `crowdsentinel...` loggers,
which `configure_logging` routes to the log file and stderr (and to the terminal for HTTP).

The interactive command-line modules are the only code allowed to use stdout: a person reads it.
Writing to `sys.stderr` is allowed everywhere (MCP clients read stderr as the server's log), and so
is pointing `sys.stdout` elsewhere (a forked child silencing itself).
"""

from __future__ import annotations

import ast
from collections.abc import Iterator
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"
INTERACTIVE = ("cli/", "posture/cli.py", "posture/cli_", "agent/auth.py")  # under src/: terminal commands, logins
DELIBERATE = {  # (module under src/, class or function): stdout use that never reaches an MCP stdio stream
    ("logging_config.py", "DirectStdoutHandler"),  # the HTTP transports' terminal fallback only
    ("posture/jobs.py", "_run_child"),  # inherits the queue runner's output: logs/jobs.log or the worker journal
    ("posture/setup/next_steps.py", "main"),  # terminal next-steps renderer: a person reads it after `setup`
    ("shared/watch.py", "run"),  # `crowdsentinel [posture] watch`: only the two CLIs call it, a person reads it
}
STDOUT = ("sys.stdout", "sys.__stdout__")
STDIO_PROMPTS = ("input", "breakpoint")
PRETTY_PRINTS = ("pprint", "pprint.pprint", "pp", "pprint.pp")
SPAWN_NAMES = ("run", "Popen", "call", "check_call")
SPAWNS = (
    *(f"subprocess.{name}" for name in SPAWN_NAMES),
    "asyncio.create_subprocess_exec",
    "asyncio.create_subprocess_shell",
)
ALWAYS_INHERIT = ("os.system", "pty.spawn")  # no way to redirect the child's stdout
ALWAYS_INHERIT_PREFIXES = ("os.exec", "os.spawn", "os.posix_spawn")
SCOPES = (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)


def _spawn_offence(name: str, keywords: dict[str | None, ast.expr]) -> str | None:
    if name in ALWAYS_INHERIT or name.startswith(ALWAYS_INHERIT_PREFIXES):
        return "child process inherits stdout"
    if name not in SPAWNS or "capture_output" in keywords:
        return None
    if "stdout" not in keywords or ast.unparse(keywords["stdout"]) == "None":
        return "child process inherits stdout (pass stdout=)"
    return None


def _import_offence(node: ast.Import | ast.ImportFrom) -> str | None:
    names = {alias.name for alias in node.names}
    if isinstance(node, ast.Import) and any(a.name == "subprocess" and a.asname for a in node.names):
        return "aliased subprocess import (hides its spawns from this guard)"
    if isinstance(node, ast.ImportFrom) and node.module == "subprocess" and names & set(SPAWN_NAMES):
        return "subprocess spawn imported by name (hides it from this guard)"
    if isinstance(node, ast.ImportFrom) and node.module == "sys" and names & {"stdout", "__stdout__"}:
        return "imports sys.stdout"
    return None


def _call_offence(node: ast.Call) -> str | None:
    name = ast.unparse(node.func)
    keywords = {kw.arg: kw.value for kw in node.keywords}
    if name == "print" and ("file" not in keywords or ast.unparse(keywords["file"]) != "sys.stderr"):
        return "print() to stdout"
    if name in PRETTY_PRINTS and "stream" not in keywords:
        return "pprint() to stdout"
    if name in STDIO_PROMPTS:
        return f"{name}() reads the request stream"
    if name.endswith("os.write") and node.args and ast.unparse(node.args[0]) == "1":
        return "write to fd 1"
    return _spawn_offence(name, keywords)


def _offences(node: ast.AST) -> str | None:
    if isinstance(node, ast.Call):
        return _call_offence(node)
    if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load) and ast.unparse(node) in STDOUT:
        return "uses sys.stdout"
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        return _import_offence(node)
    return None


def _module_offences(relative: str, tree: ast.AST) -> Iterator[str]:
    exempt = {
        id(inner)
        for node in ast.walk(tree)
        if isinstance(node, SCOPES) and (relative, node.name) in DELIBERATE
        for inner in ast.walk(node)
    }
    for node in ast.walk(tree):
        if id(node) not in exempt and (why := _offences(node)):
            yield f"src/{relative}:{node.lineno}: {why}: {ast.unparse(node)[:80]}"


def test_server_code_does_not_touch_the_stdio_stream():
    offenders = [
        offence
        for path in sorted(SRC.rglob("*.py"))
        if not (relative := path.relative_to(SRC).as_posix()).startswith(INTERACTIVE)
        for offence in _module_offences(relative, ast.parse(path.read_text(encoding="utf-8")))
    ]
    assert offenders == [], "server code touches the stdio stream (use a crowdsentinel logger):\n" + "\n".join(
        offenders
    )


def test_the_guard_sees_each_kind_of_stdout_use():
    samples = {
        "print('x')": "print() to stdout",
        "print('x', file=sys.stdout)": "print() to stdout",
        "pprint.pprint(x)": "pprint() to stdout",
        "input()": "input() reads the request stream",
        "self._os.write(1, b'x')": "write to fd 1",
        "subprocess.Popen(['x'])": "child process inherits stdout (pass stdout=)",
        "subprocess.run(['x'], stdout=None)": "child process inherits stdout (pass stdout=)",
        "os.system('x')": "child process inherits stdout",
        "os.execv('x', ['x'])": "child process inherits stdout",
        "os.posix_spawn('x', ['x'], {})": "child process inherits stdout",
        "pty.spawn('x')": "child process inherits stdout",
        "import subprocess as sp": "aliased subprocess import",
        "from subprocess import Popen": "subprocess spawn imported by name",
        "sys.stdout.buffer.write(b'x')": "uses sys.stdout",
        "logging.StreamHandler(sys.stdout)": "uses sys.stdout",
        "from sys import stdout": "imports sys.stdout",
    }
    for source, why in samples.items():
        found = list(_module_offences("sample.py", ast.parse(source)))
        assert found and why in found[0], f"{source!r} -> {found}"
    allowed = (
        "print('x', file=sys.stderr)",
        "sys.stdout = open(os.devnull, 'w')",
        "subprocess.run(['x'], capture_output=True)",
        "subprocess.Popen(['x'], stdout=log)",
        "pprint.pprint(x, stream=sys.stderr)",
        "import subprocess",
        "from subprocess import DEVNULL, PIPE, CalledProcessError",
    )
    for source in allowed:
        assert list(_module_offences("sample.py", ast.parse(source))) == [], source
    deliberate = "def _run_child():\n    subprocess.Popen(['x'], stdout=None)"
    assert list(_module_offences("posture/jobs.py", ast.parse(deliberate))) == []
    assert list(_module_offences("posture/other.py", ast.parse(deliberate))) != [], "the exemption is per module"
