"""The shell reader against the shells themselves: every script below is run by bash (and the
POSIX ones by dash) with programs on PATH that only log their names, and every program the
shell really ran must be one the reader says the script runs. Programs named n* sit where no
shell runs anything (comments, quotes, data): the reader must not say they run either.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from src.posture.scanners import provenance_refs as refs
from src.posture.scanners import shell_read

BASH, DASH = shutil.which("bash"), shutil.which("dash")
PROGRAMS = [f"m{i}" for i in range(1, 6)] + [f"n{i}" for i in range(1, 4)]

# (script, bash only): each one's m* programs are what the shell runs
SCRIPTS = [
    # here-documents
    ("/bin/sh <<EOF\nm1\n. /dev/null\nEOF\n", False),
    ("/bin/sh -s <<EOF\nm1\nEOF\n", False),
    ("cat <<EOF | /bin/sh\nm1\nEOF\n", False),
    ("${SHELL:-/bin/sh} << 'marcinDELIMITER0a1b'\nm1\nmarcinDELIMITER0a1b\nm2\n", False),
    ("SHELL=/bin/sh; export SHELL\n${SHELL:-/bin/false} <<'END'\nm1\nEND\n", False),
    ("cat <<EOF'x'\nEOF\nn1\nEOFx\nm1\n", False),
    ('cat <<"E"OF\nn1\nEOF\nm1\n', False),
    ("cat <<\\EOF\nn1 $(n2)\nEOF\nm1\n", False),
    ("cat <<-EOF\n\tn1\n\tEOF\nm1\n", False),
    ("cat <<A <<B\nn1\nA\nn2\nB\nm1\n", False),
    ("cat <<EOF; m1\nn1\nEOF\nm2\n", False),
    ("cat <<EOF\n$(m1) `m2`\nEOF\nm3\n", False),
    ("cat <<'EOF'\n$(n1)\nEOF\nm1\n", False),
    (": <<'COMMENT'\nn1\nCOMMENT\nm1\n", False),
    ("x=$(cat <<EOF\nn1 )\nEOF\n)\nm1\n", False),
    ("cat <<EOF\nEO\\\nF\nm1\nEOF\nm2\n", False),
    ("cat <<< hi\nm1\n", True),
    ('m1 <<<"$(m2)"\n', True),
    ("/bin/bash <<< 'm1'\n", True),
    # what looks like a here-document but is none
    ("true # <<END\nm1\n", False),
    ('echo "<<EOF"\nm1\n', False),
    ("x=$((1<<4))\nm1\n", False),
    # quotes, comments and continued lines
    ("echo '$(' ; m1 ; echo ')'\n", False),
    ("echo '`' ; m1 ; echo '`'\n", False),
    ("true # \\\nm1\n", False),
    ("echo a#b; m1\n", False),
    ("echo 'n1; n2'\nm1\n", False),
    ('echo "a\nb $(m1)"; m2\n', False),
    ("m\\\n1\n", False),
    ("\\m1; 'm2'; \"m3\"\n", False),
    ("echo $'\\x27'; m1\n", True),
    ('echo "${x:-\'}"; m1; echo "\'}"\nm2\n', False),  # dash runs m1, bash does not
    ("x=${y:-$(m1)}\nm2\n", False),
    ("# n1\n  # n2 $(n3)\nm1\n", False),
    # reserved words only where a command starts
    ("for case in a b; do :; done\nm1\n", False),
    ("for x in n1 n2; do m1; done\n", False),
    ("set -- a\nfor x\ndo m1; done\n", False),
    ("for ((i=0; i<1; i++)); do m1; done\n", True),
    ("case x in x) m1 ;; esac\nm2\n", False),
    ("case x in (x) m1;; esac\n", False),
    ("case $(m1) in n1|n2) m3;; *) m2;; esac\n", False),
    ("case a in a) case b in b) m1;; esac;; esac; m2\n", False),
    ("case x in\n  x)\n    m1\n    ;;\nesac\n", False),
    ("if m1; then m2; elif false; then :; else :; fi\n", False),
    ("while m1; do m2; break; done\n", False),
    ("until m1; do :; done\n", False),
    ("[[ -n x && -n y ]] && m1\n", True),
    ("(( 1 )) && m1\n", True),
    ("f() { m1; }\nf\n", False),
    ("function g { m1; }\ng\n", True),
    ("{ m1; }\n(m2; (m3))\n", False),
    ("! m1\ntime m2\n", True),
    # operators and redirections
    ("m1 2>&1 | m2\n", False),
    ("m1 >/dev/null 2>/dev/null; m2 </dev/null\n", False),
    ("m1&&m2||m4;m3\n", False),
    ("m1 &\nwait\n", False),
    ("m1 |& m2\n", True),
    ("cat <(m1) >/dev/null\n", True),
    # substitutions, arrays, launchers, command strings
    ('x="$(m1)"; y=`m2`; z=$(echo $(m3))\n', False),
    ("x=(n1 $(m1))\nm2\n", True),
    ("env m1; nice m2; command m3\n", False),
    ('eval "m1"\n', False),
    ("/bin/sh -c 'm1'\n", False),
    ("/bin/sh -ec 'm1; m2'\n", False),
    ("/bin/bash -e -c 'm1'\n", True),
    ("declare -x X=1; m1\n", True),
    # where bash and dash read the same text differently
    ("echo $'\\''; m1; echo \\'\nm2\n", False),  # bash runs m1, dash does not
    ("m1 &>/dev/null m2\n", False),
    ("((m1))\nm2\n", False),
    ("[[ a ]] || m1\nm2\n", False),
    ("echo \"${x:-'}'}\"; m1\n", False),
    # substitutions, quotes and comments inside one another
    ('echo "$(echo ")"; m1)"\n', False),
    ("echo $(echo ')'; m1)\n", False),
    ("echo $(# )\nm1\n)\n", False),
    ("echo `echo \\`m1\\``\n", False),
    ('case x in x) echo ")" ; m1;; esac\n', False),
    ("cat <<E\\OF\n$(n1)\nEOF\nm1\n", False),
    ("cat << EOF >/dev/null\nn1\nEOF\nm1\n", False),
    ("cat 0<<EOF\nn1\nEOF\nm1\n", False),
    ("f() {\ncat <<EOF\nn1\nEOF\nm1\n}\nf\n", False),
    ("m1 # n1 ; n2\n", False),
    ("if [ -n x ]; then\n  m1\nfi\n", False),
]


def _stubs(root: Path) -> dict[str, str]:
    """A PATH of programs that only log their names (and the real cat), and the shells' environment."""
    stubs, tools = root / "bin", root / "tools"
    stubs.mkdir()
    tools.mkdir()
    for name in PROGRAMS:
        program = stubs / name
        program.write_text('#!/bin/sh\necho "${0##*/}" >> "$LOG"\n')
        program.chmod(0o755)
    (tools / "cat").symlink_to(shutil.which("cat") or "/bin/cat")
    return {"PATH": f"{stubs}:{tools}", "LOG": str(root / "log"), "HOME": str(root)}


def _ran(shell: str, script: str, root: Path) -> set[str]:
    env = _stubs(root)
    log = Path(env["LOG"])
    path = root / "script"
    path.write_text(script)
    subprocess.run([shell, str(path)], env=env, cwd=root, capture_output=True, timeout=20, check=False)  # noqa: S603
    return set(log.read_text().split()) if log.exists() else set()


def _said(script: str, root: Path, bash: bool) -> set[str]:
    """The names the reader, in one shell's dialect, says the script runs from the stub folder."""
    stubs = str(root / "bin")
    found = refs.shell(script, (stubs,), dialects=(bash,))
    return {path.rsplit("/", 1)[-1] for ref in found for path in ref.candidates if path.startswith(stubs)}


@pytest.mark.parametrize(("script", "bash_only"), SCRIPTS, ids=[s[:40] for s, _ in SCRIPTS])
@pytest.mark.parametrize("shell", ["bash", "dash"])
def test_every_program_the_shell_runs_is_one_the_reader_names(tmp_path, script, bash_only, shell):
    program = BASH if shell == "bash" else DASH
    if program is None or (bash_only and shell == "dash"):
        pytest.skip(f"{shell} is not installed" if program is None else "a bash script")
    ran = _ran(program, script, tmp_path)
    said = _said(script, tmp_path, bash=shell == "bash")
    assert ran, f"{shell} ran none of the programs: the case tests nothing"
    assert ran <= said, f"{shell} ran {sorted(ran - said)}, which the reader missed"
    assert not {n for n in said if n.startswith("n")}, f"the reader says {sorted(said)}: n* never run"


@pytest.mark.parametrize("bash", [True, False])
class TestBounds:
    def test_deep_nesting_is_cut_and_said(self, bash):
        depth = shell_read.MAX_NESTING + 5
        assert shell_read.parse("$(" * depth + "m1" + ")" * depth, bash).cut
        assert any(r.how == refs.UNTRACED for r in refs.shell("`" * 3 + "$(" * depth + "m1", dialects=(bash,)))

    def test_a_long_text_is_read_once(self, bash):
        text = "m1 'a' \"b\" $(m2) # c\n" * 40000
        script = shell_read.parse(text, bash)
        assert len(script.commands) == 80000 and not script.cut

    def test_a_text_past_the_bound_is_cut(self, bash):
        assert shell_read.parse("m1\n" * (shell_read.MAX_TEXT // 3 + 1), bash).cut

    def test_unclosed_quotes_and_substitutions_end_at_the_text_end(self, bash):
        for text in ("echo 'abc", 'echo "abc', "echo $(abc", "echo `abc", "echo ${abc", "cat <<EOF\nabc", "x=$((1"):
            shell_read.parse(text, bash)  # no error, no endless loop
