"""The shell reader against the shells themselves: every script below is run by bash (and the
POSIX ones by dash) with programs on PATH that only log their names, and every program the
shell really ran must be one the reader names, or the reading must say there is code it cannot
be sure of (a note): nothing a shell runs is passed over in silence. Programs named n* sit where
no shell runs anything (comments, quotes, data): the reader must not say they run either.
REVIEW_CASES are the reviews' own probes (bash and dash both).
"""

from __future__ import annotations

import shutil
import subprocess
import time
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
    # the eighth review's: here-documents waiting across a substitution, given through a descriptor
    ("cat <<'EOF'; x=$(\nm1\n)\nn1\nEOF\nm2\n", False),
    ("cat >/dev/null <<'EOF'; : $(\nm1\n)\nEOF\n", False),
    ("cat <<'EOF'; cat <(\nm1\n) >/dev/null\nn1\nEOF\nm2\n", True),
    ("/bin/sh /dev/stdin <<EOF\nm1\nEOF\n", False),
    ("/bin/sh /dev/fd/0 <<EOF\nm1\nEOF\n", False),
    ("/bin/sh /proc/self/fd/0 <<EOF\nm1\nEOF\n", False),
    (". /dev/stdin <<EOF\nm1\nEOF\n", False),
    ("source /dev/stdin <<<m1\n", True),
    ("exec 3<<EOF\nm1\nEOF\n/bin/sh <&3\n", False),
    ("/bin/sh 3<<EOF /dev/fd/3\nm1\nEOF\n", False),
    ("[[ a < b ]] <<EOF\nn1\nEOF\nm1\n", True),
    ("echo ${x:-<<EOF}\nm1\n", False),
    ("echo \"<<EOF\" '<<EOF' \\<<EOF\nm1\n", False),
    ("cat <<EOF >/dev/null; cat <<EOF2 >/dev/null\nn1\nEOF\nn2\nEOF2\nm1\n", False),
    ("cat <<EOF |\nm1\nEOF\n/bin/sh\n", False),
    ("echo m1 |\n\n/bin/sh\n", False),
    # what keeps a command to run later, names it through a variable, or launches it
    ("trap 'm1' EXIT\nm2\n", False),
    ("alias a=m1\na\nm2\n", False),
    ("u=1; m${u}\n", False),
    ("P=m; ${P}1\n", False),
    ("time -p m1\n", True),
    ("coproc C { m1; }\nwait\n", True),
    ("for ((i=0; i<1; i++)) { m1; }\n", True),
    ("builtin eval m1\n", True),
    ("exec -a name m1\n", True),
    ("nice --adjustment 5 m1\ntimeout --signal KILL 5 m2\nenv -u X m3\n", False),
    ("echo before\n\x00\nm1\n", False),
    ("for i in m1 m2; do $i; done\n", False),
    ("for p in m; do ${p}1; done\n", False),
]


REVIEW_CASES = [
    'x=m2\nx=m1\nsh -c "$x"\n',
    'x=m2\nx=m1\nbash -c "$x"\n',
    'x=m2\nx=m1\neval "$x"\n',
    "mkdir -p a b; cp bin/m2 a/m1; cp bin/m1 b/m1\nx=a; x=b\ncd $x\n./m1\n",
    "printf 'm1\\n' > s2; printf 'm2\\n' > s1\nx=$PWD/s1; x=$PWD/s2\nsh $x\n",
    "printf 'm1\\n' > s2; printf 'm2\\n' > s1\nx=$PWD/s1; x=$PWD/s2\n. $x\n",
    "cat() { echo m1; }\ncat <<E | sh\n:\nE\n",
    "tee() { echo m1; }\necho : | tee | sh\n",
    "alias cat='echo m1'\ncat <<E | sh\n:\nE\n",
    "cat() { printf 'm%s\\n' 1; }\ncat <<E | sh\n:\nE\n",
    "cat <<E | cat - | sh\nm1\nE\n",
    "cat <<E | sh\nm1\nE\n",
    "x=m1\ncat <<E | sh\n$x\nE\n",
    "cat <<E | sh\n$(echo m1)\nE\n",
    "cat <<'E' | sh\n$(echo m1)\nE\n",
    "x=m2; x=m1\ncat <<E | sh\n$x\nE\n",
    "sh <<E\n$x\nE\n",
    "x=m1\nsh <<E\n$x\nE\n",
    'x=m1\nsh <<<"$x"\n',
    'x=m2;x=m1\nsh <<<"$x"\n',
    "x=':;m1'\nsh <<E\n$x\nE\n",
    "x=';m1'\nsh <<E\n: $x\nE\n",
    "x=';m1'\nbash <<<\": $x\"\n",
    "x='$(m1)'\nsh <<E\n: $x\nE\n",
    "x='$(m1)'\neval \": $x\"\n",
    "x=';m1'\neval \": $x\"\n",
    "x=';m1'\neval : $x\n",
    "x='`m1`'\neval : $x\n",
    "x='|m1'\neval : $x\n",
    "x='&&m1'\neval true $x\n",
    "x=';m1'\ncat <<E | sh\n: $x\nE\n",
    "x=';m1'\ntrap \": $x\" EXIT\n",
    "x=';m1'\nalias a=\": $x\"\na\n",
    "x=';m1'\nPROMPT_COMMAND=\": $x\"\n",
    "x=';m1'\nfind /dev/null -exec sh -c \": $x\" \\;\n",
    "x=';m1'\nenv -S \": $x\"\n",
    "rbash -c m1\n",
    "script -qc m1 /dev/null\n",
    "chrt -o 0 m1\n",
    "taskset 1 m1\n",
    "setpriv --reuid=0 m1\n",
    "unshare -U m1\n",
    "busybox ash -c m1\n",
    "timeout 2 watch -n1 -t m1\n",
    "x='$(m1)'\n: \"${x@P}\"\n",
    "x='a[$(m1)]'\n: $((x))\n",
    "x='a[$(m1)]'\n[[ $x -eq 0 ]]\n",
    "printf -v 'a[$(m1)]' x\n",
    "unset 'a[$(m1)]'\n",
    "[[ -v 'a[$(m1)]' ]]\n",
    "x='a[$(m1)]'\n: ${!x}\n",
    "cp bin/m1 ./logger; PATH=.:$PATH; logger\n",
    "cp bin/m1 ./logger; PATH=:$PATH; logger\n",
    "mkdir -p b2; cp bin/m1 b2/logger; PATH=b2:$PATH; logger\n",
    "cp bin/m1 ./zz; hash -p ./zz logger; logger\n",
    "cp bin/m1 ./zz; d=.; BASH_CMDS[logger]=$d/zz; logger\n",
    "x=m2\nx=$(echo m1)\n$x\n",
    "x=m2\nread x <<E\nm1\nE\n$x\n",
    "x=a1;x=a2;x=a3;x=a4;x=a5;x=a6;x=a7;x=a8\nx=m1\n$x\n",
    "a=n;a=o;a=m\nb=2;b=3;b=1\n$a$b\n",
    "x=m2\nx=${x%2}1\n$x\n",
    "x=m2\nprintf -v x m1\n$x\n",
    "x=m2\nset -- m1\nx=$1\n$x\n",
    "x=m2\ngetopts m1 x\n$x\n",
    "x=m2; : ${x:=m3}\nunset x; : ${x:=m1}\n$x\n",
    "x=m2\nx+=1\n$x\n",
    "x=m\ny=${x}1\nunset x\n$y\n",
    "x=m2\nf() { x=m1; }\nf\n$x\n",
    "IFS=:\nx=m2:m1\nfor i in $x; do $i; done\n",
    "x='m2 m1'\nfor i in $x; do $i; done\n",
    "set -- m1\nfor i; do $i; done\n",
    "for i in m2; do :; done; i=$(echo m1); $i\n",
    ". <(echo m1)\n",
    "source <(printf m1)\n",
    "echo 1m | rev | sh\n",
    "echo bTE= | base64 -d | sh\n",
    "echo m2 | tr 2 1 | sh\n",
    "echo : | cat - /dev/null | sh\n",
    "echo m2 | sed s/2/1/ | sh\n",
    "printf '%s\\n' m2 | sed s/2/1/ | bash\n",
    'sh -c "$(echo m1)"\n',
    "echo m2 | xargs -I{} sh -c m1\n",
    "echo m1 | xargs sh -c\n",
    "echo m1 | xargs -0 env\n",
    "echo m1 | xargs\n",
    "echo m1 | sh\n",
    "echo m1 | xargs -n1 env\n",
    "echo m1 | cat | sh\n",
    "echo m1 > f\nsh f\n",
    "echo 'm1' | tee /dev/null | sh\n",
    "echo m1 | sh -s\n",
    "echo m2 | { read x; m1; }\n",
    "printf 'm%d\\n' 1 | sh\n",
    "printf 'm\\061' | sh\n",
    "echo -e 'm\\x31' | bash\n",
    "echo 'm\\061' | sh\n",
    "printf %s m2 m1 | sh\n",
    "echo m2 | sh -c 'read x; m1'\n",
    "cat <<E | sed s/2/1/ | sh\nm2\nE\n",
    "sh <<E\n$(echo m1)\nE\n",
    "cat >/dev/null <<EOF; a=(\nEOF\n)\nm1\nEOF\n",
    "cat >/dev/null <<EOF; a=(x\nEOF\ny)\nm1\nEOF\n",
    "cat >/dev/null <<EOF; [[ -n x &&\nEOF\n-n y ]]\nm1\nEOF\n",
    "cat >/dev/null <<EOF; (( 1 +\nEOF\n1 ))\nm1\nEOF\n",
    "cat >/dev/null <<EOF; x=$((1 +\nEOF\n1))\nm1\nEOF\n",
    "cat >/dev/null <<EOF; echo ${x:-\nEOF\n}\nm1\nEOF\n",
    "cat >/dev/null <<EOF; echo `\nEOF\n`\nm1\nEOF\n",
    "cat >/dev/null <<EOF; case x in\nEOF\n) :;; esac\nm1\nEOF\n",
    "cat >/dev/null <<EOF; for i in a\nEOF\ndo :; done\nm1\nEOF\n",
    "x='m1 a'\n$x\n",
    "cd /usr\npushd /tmp >/dev/null\n./m1\n",
    "f() { m1; }\nalias g=f\n",
    "trap -- 'm1' EXIT\n",
    "trap 'm1' 0\n",
    "trap m1 EXIT\n",
    "trap 'm1' ERR\nfalse\n",
    'trap "m1" INT TERM EXIT\n',
    "PS4='$(m1)'; set -x; :\n",
    "PROMPT_COMMAND=m1\n",
    "command -p m1\n",
    "command -- m1\n",
    "builtin command m1\n",
    "exec -c m1\n",
    "exec -l m1\n",
    "exec -cl m1\n",
    "nohup -- m1\n",
    "time -- m1\n",
    "time -p -- m1\n",
    "! m1\n",
    "env -i m1\n",
    "env -- m1\n",
    "env -iu X m1\n",
    "env -S'm1'\n",
    "env --ignore-environment m1\n",
    "nice -10 m1\n",
    "nice -n10 m1\n",
    "timeout -sKILL 5 m1\n",
    "timeout --preserve-status 5 m1\n",
    "timeout -v 5 m1\n",
    "setsid -f m1\n",
    "stdbuf -oL m1\n",
    "flock -n /dev/null m1\n",
    "flock /dev/null -c m1\n",
    "xargs -a /dev/null m1\n",
    "echo | xargs -r -- m1\n",
    "echo | xargs --null m1\n",
    "echo | xargs -i m1\n",
    "echo | xargs -t m1\n",
    "busybox sh -c m1\n",
    "coproc m1\nwait\n",
    "coproc { m1; }\nwait\n",
    "coproc N m1\nwait\n",
    ": $(( $(cat <<E) ) )\nE\n: $(: $(\nm1\nE\n))\n",
    ": $(( $(: <<E) ) )\n: $(: $(\nm1\nE\n))\n",
    "x=$(( $(: <<E) ) ); : $(: $(\nm1\nE\n))\nm2\n",
    ": $(( $(: <<E) ) )\nm2\nE\n: $(: $(\nm1\nE\n))\n",
    ": $( ( $(: <<E) ) )\nm2\nE\n: $(: $(\nm1\nE\n))\n",
    ": $(( : $(: <<E) ) )\nE\n: $(: $(\nm1\nE\n))\n",
    ": $(( : $(: <<E) ) )\nE\nx=$(: $(\nm1\nE\n))\n",
    ': $(( : $(: <<E) ) )\nE\n: "$(: "$(\nm1\nE\n)")"\n',
    ": $(: <<E)\nE\n: $(\nm1\nE\n)\n",
    "x=$(cat <<E)\nE\ny=$(\nm1\nE\n)\n",
    ": `: <<E`\nE\n: $(\nm1\nE\n)\n",
    ": $(: <<E)\nE\n: $(\nm1\n)\nE\n",
    ". /dev//stdin <<E\nm1\nE\n",
    ". /dev/./stdin <<E\nm1\nE\n",
    "/bin/sh /dev/fd/../fd/0 <<E\nm1\nE\n",
    "/bin/sh /dev//fd/0 <<E\nm1\nE\n",
    "cd /tmp\n. /proc/thread-self/fd/0 <<E\nm1\nE\n",
    "cd /tmp\n. /proc/self/fd//0 <<E\nm1\nE\n",
    "/bin/sh - <<E\nm1\nE\n",
    "/bin/sh /dev/stdin 0<&3 3<<E\nm1\nE\n",
    "exec 3<<E\nm1\nE\nexec 0<&3\n/bin/sh\n",
    "exec <<E\nm1\nE\n/bin/sh\n",
    # the twelfth review's: a command's own redirection, a trap behind words, a process's own root
    "exec 3</etc/hostname\nsh /dev/fd/3 3<<E\nm1\nE\n",
    "X=1 trap 'm1' EXIT\n",
    "command trap 'm1' EXIT\n",
    ". /proc/self/root/dev/stdin <<E\nm1\nE\n",
    "exec 3<<E\nm1\nE\nsh /proc/self/root/dev/fd/3\n",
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
    for tool in TOOLS:
        if found := shutil.which(tool):
            (tools / tool).symlink_to(found)
    return {"PATH": f"{stubs}:{tools}", "LOG": str(root / "log"), "HOME": str(root)}


TOOLS = ("cat", "nice", "timeout", "env", "printf", "echo", "base64", "tr", "rev", "sed", "xargs", "head", "tee",
         "find", "awk", "stdbuf", "setsid", "nohup", "flock", "ionice", "true", "false", "sleep", "sh", "bash",
         "dash", "busybox", "rbash", "chrt", "taskset", "unshare", "setpriv", "watch", "script", "cp", "mkdir")  # fmt: skip


def _ran(shell: str, script: str, root: Path) -> set[str]:
    env = _stubs(root)
    log = Path(env["LOG"])
    path = root / "script"
    path.write_text(script)
    try:
        subprocess.run([shell, str(path)], env=env, cwd=root, capture_output=True, timeout=20, check=False)  # noqa: S603
    except subprocess.TimeoutExpired:
        pass
    return set(log.read_text().split()) if log.exists() else set()


def _said(script: str, root: Path, bash: bool) -> tuple[set[str], bool]:
    """The names the reader, in one shell's dialect, says the script runs from the stub folder, and
    whether it says there is code it cannot be sure of."""
    stubs = str(root / "bin")
    found = refs.shell(script, (stubs,), dialects=(bash,))
    names = {path.rsplit("/", 1)[-1] for ref in found for path in ref.candidates if path.startswith(stubs)}
    return names, any(ref.how == refs.UNTRACED for ref in found)


@pytest.mark.parametrize(("script", "bash_only"), SCRIPTS, ids=[s[:40] for s, _ in SCRIPTS])
@pytest.mark.parametrize("shell", ["bash", "dash"])
def test_every_program_the_shell_runs_is_one_the_reader_names(tmp_path, script, bash_only, shell):
    program = BASH if shell == "bash" else DASH
    if program is None or (bash_only and shell == "dash"):
        pytest.skip(f"{shell} is not installed" if program is None else "a bash script")
    ran = _ran(program, script, tmp_path)
    said, noted = _said(script, tmp_path, bash=shell == "bash")
    assert ran, f"{shell} ran none of the programs: the case tests nothing"
    assert ran <= said or noted, f"{shell} ran {sorted(ran - said)}, which the reader missed without a note"
    assert not {n for n in said if n.startswith("n")}, f"the reader says {sorted(said)}: n* never run"


@pytest.mark.parametrize("script", REVIEW_CASES, ids=[c[:40] for c in REVIEW_CASES])
@pytest.mark.parametrize("shell", ["bash", "dash"])
def test_no_review_probe_runs_a_program_the_reader_passes_over(tmp_path, script, shell):
    program = BASH if shell == "bash" else DASH
    if program is None:
        pytest.skip(f"{shell} is not installed")
    ran = _ran(program, script, tmp_path)
    said, noted = _said(script, tmp_path, bash=shell == "bash")
    assert ran <= said or noted, f"{shell} ran {sorted(ran - said)}, which the reader missed without a note"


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

    @pytest.mark.parametrize(
        "text",
        ["$((" * 40, "(" * 20000, "((" * 10000 + ")", "${a:-" * 4000, '"${a:-' * 4000, "$((1+" * 4000, "a=(" * 8000,
         "echo a | " * 20000 + "sh\n", "cat <<E |\nx\nE\n" * 20000, "x=${a:-" + "y" * 200000],
        ids=["$((", "((", "(( )", "${", '"${', "$((1+", "a=(", "echo|", "<<|", "${long"],
    )  # fmt: skip
    def test_hostile_text_is_read_in_bounded_time_without_error(self, bash, text):
        """The eighth review's cases: re-reading, nesting and expansion are bounded (no RecursionError)."""
        start = time.process_time()
        refs.shell(text, dialects=(bash,))
        assert time.process_time() - start < 3, "linear in the text"

    @pytest.mark.parametrize(
        ("mechanism", "text"),
        [("script", "v0=x\n" + "".join(f"v{i}=$v{i - 1}$v{i - 1}\n" for i in range(1, 40)) + "$v39\n"),
         ("script", ": " + " ".join(f"{i}<&{i + 1}" for i in range(1200)) + "\n"),
         ("script", ": " + " ".join(f"{i}<&{i + 1} {i}<&{i + 1}" for i in range(2000)) + "\n"),
         ("script", "exec 3<<E\n" + "m1 a b c\n" * 500 + "E\n" + "sh <&3\n" * 2000),
         ("cron", "* * * * * root " + "sh;" * 3000 + "%" + "m1;" * 300 + "\n"),
         ("script", "echo '" + "m1;" * 500 + "'" + " | sh" * 2000 + "\n"),
         ("script", "$(:<<E)" * 16000 + "\n" * 16000),
         ("script", "v=" + "x" * 4000 + "\n: " + "$v" * 3000 + "\n"),
         ("script", "".join(f"read a{i}\n" for i in range(30000))),
         ("script", "".join(f"for a{i} in x; do :; done\n" for i in range(30000))),
         ("script", "".join(f"a{i}=1\n" for i in range(60000))),
         ("script", "exec " + " ".join(f"{i}<&{i + 1}" for i in range(10000)) + "\n")],
        ids=["doubling", "chain", "fanout", "fd3", "cron", "pipe", "stale", "products", "reads", "loops",
             "assignments", "exec-chain"],
    )  # fmt: skip
    def test_an_entry_read_again_and_again_costs_a_bound_of_its_length(self, bash, mechanism, text):
        """The ninth review's: variables that double, descriptor chains, the same text read again
        by every reader of it, here-documents left waiting: bounded per entry, no error."""
        start = time.process_time()
        found = refs.references(mechanism, "/etc/crontab" if mechanism == "cron" else "/root/.bashrc", text, ())
        assert time.process_time() - start < 10 and isinstance(found, list)

    def test_unclosed_quotes_and_substitutions_end_at_the_text_end(self, bash):
        for text in ("echo 'abc", 'echo "abc', "echo $(abc", "echo `abc", "echo ${abc", "cat <<EOF\nabc", "x=$((1"):
            shell_read.parse(text, bash)  # no error, no endless loop


class TestDialects:
    """A command string given to bash is read as bash, one given to dash as dash."""

    def test_the_shell_given_a_command_string_picks_its_dialect(self):
        def runs(command):
            return {c for r in refs.shell(command, ("/s",)) for c in r.candidates}

        assert "/s/m1" not in runs("bash -c '((m1))'"), "bash: arithmetic"
        assert "/s/m1" in runs("dash -c '((m1))'"), "dash: two subshells"
        assert "/s/m1" in runs("sh -c '((m1))'"), "sh may be either"
