"""Shellcheck the POSIX shell each posture playbook runs on a host, which no `.sh` file holds:
a task's `script` var run as `/bin/sh -c script ...`, the text after `-c` in an argv list that
starts with a shell, and an `ansible.builtin.raw` command (run by the host's own shell).

Jinja expressions are replaced by a plain word first (Ansible fills them in before the shell
reads the text). Each script is written to <out>/<playbook>-<n>.sh and checked as `sh`.

Usage: python scripts/ci/check_posture_shell.py [out-dir]   (exit 1 on any finding)
"""

from __future__ import annotations

import re
import shutil
import subprocess  # nosec B404 - runs shellcheck on files this script wrote
import sys
import tempfile
from pathlib import Path

import yaml

PLAYBOOKS = Path(__file__).resolve().parents[2] / "src" / "posture" / "ansible" / "playbooks"
COMMANDS = ("ansible.builtin.command", "command")
RAW = ("ansible.builtin.raw", "raw")
SHELLS = re.compile(r"(?:.*/)?(?:sh|bash|dash)")
JINJA = re.compile(r"\{\{.*?\}\}|\{%.*?%\}", re.S)


def _tasks(node: object) -> list[dict]:
    """Every task in a play or task list, blocks included."""
    found: list[dict] = []
    if isinstance(node, list):
        for item in node:
            found += _tasks(item)
    elif isinstance(node, dict):
        if any(m in node for m in (*COMMANDS, *RAW)):
            found.append(node)
        for key in ("tasks", "pre_tasks", "post_tasks", "handlers", "block", "rescue", "always"):
            found += _tasks(node.get(key))
    return found


def _scripts(task: dict) -> list[str]:
    """The shell code one task runs on the host."""
    raw = next((task[m] for m in RAW if m in task), None)
    if isinstance(raw, str):
        return [raw]
    body = next((task[m] for m in COMMANDS if m in task), None)
    argv = body.get("argv") if isinstance(body, dict) else None
    script = (task.get("vars") or {}).get("script")
    if (
        isinstance(argv, str)
        and isinstance(script, str)
        and re.search(r"['\"]/bin/sh['\"],\s*['\"]-c['\"],\s*script\b", argv)
    ):
        return [script]
    if isinstance(argv, list) and argv and SHELLS.fullmatch(str(argv[0])) and "-c" in argv[1:-1]:
        return [str(argv[argv.index("-c") + 1])]
    return []


def write(out: Path) -> list[Path]:
    """Every playbook's shell scripts, written to `out`."""
    out.mkdir(parents=True, exist_ok=True)
    written = []
    for playbook in sorted(PLAYBOOKS.glob("*.yml")):
        scripts = [s for task in _tasks(yaml.safe_load(playbook.read_text())) for s in _scripts(task)]
        for n, script in enumerate(scripts, 1):
            path = out / f"{playbook.stem}-{n}.sh"
            path.write_text("#!/bin/sh\n" + JINJA.sub("JINJA", script))
            written.append(path)
    return written


def main(argv: list[str]) -> int:
    shellcheck = shutil.which("shellcheck")
    if shellcheck is None:
        print("shellcheck is not installed", file=sys.stderr)
        return 1
    with tempfile.TemporaryDirectory() as temp:
        written = write(Path(argv[0]) if argv else Path(temp))
        if not written:
            print(f"no shell scripts found in {PLAYBOOKS}", file=sys.stderr)
            return 1
        result = subprocess.run([shellcheck, "--shell=sh", "--severity=warning", *map(str, written)], check=False)  # noqa: S603  # nosec B603
    print(
        f"shellcheck: {len(written)} playbook shell scripts, {'no findings' if result.returncode == 0 else 'findings above'}"
    )
    return result.returncode


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
