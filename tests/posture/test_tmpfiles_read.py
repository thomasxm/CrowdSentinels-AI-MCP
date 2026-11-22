"""tmpfiles.d lines against systemd-tmpfiles itself: each line below is given to the real
systemd-tmpfiles, writing a scratch file, and what it wrote (or that it wrote nothing) must be
what posture reads the line as (provenance_refs._tmpfiles)."""

from __future__ import annotations

import base64
import shutil
import subprocess
from pathlib import Path

import pytest

from src.posture.scanners import provenance_refs as refs
from src.posture.scanners import systemd_read

TMPFILES = shutil.which("systemd-tmpfiles")

LINES = [
    "w {f} - - - - |/opt/a %%p %/ 100%",
    'w {f} - - - - "|/opt/q %%p"',  # the argument keeps its quotes: no pipe
    "w {f} - - - - \\x7c/opt/evil %%p",
    "w {f} - - - - \\174/opt/octal",
    "w {f} - - - - \\u007c/opt/u",
    "w {f} - - - - \\U0000007c/opt/U",
    "w {f} - - - - 'x' y\\sz",
    "w {f}   -   -  -  -    spaced\\targument",
    "w+ {f} - - - - |/opt/plus",
    "f+ {f} - - - - |/opt/create",
    "F {f} - - - - |/opt/truncate",
    'w "{f}" - - - - |/opt/quoted-path',
    "w {f} - - - - \\x00nul",  # refused: no write
    "w {f} - - - - bad\\q",  # refused
    'w "{f} - - - - |/opt/unclosed',  # refused
    "w {f} - - - - -",  # no argument
    "w {f}",  # no argument
]


def _run(conf: Path) -> None:
    subprocess.run([TMPFILES, "--create", str(conf)], capture_output=True, timeout=30, check=False)  # noqa: S603


@pytest.mark.skipif(TMPFILES is None, reason="systemd-tmpfiles is not installed")
@pytest.mark.parametrize("template", LINES)
def test_posture_reads_a_line_as_systemd_tmpfiles_writes_it(tmp_path, template):
    target = tmp_path / "out"
    target.touch()
    line = template.format(f=target)
    conf = tmp_path / "t.conf"
    conf.write_text(line + "\n")
    _run(conf)
    wrote = target.read_text()
    read = systemd_read.read(line)
    if read is None:
        assert wrote == "", f"systemd wrote {wrote!r}, posture read no write"
        return
    assert read[1] == str(target) and not read[3]
    assert wrote == read[2], f"systemd wrote {wrote!r}, posture read {read[2]!r}"


@pytest.mark.skipif(TMPFILES is None, reason="systemd-tmpfiles is not installed")
def test_a_specifier_of_its_table_is_kept_for_the_hosts_value(tmp_path):
    target = tmp_path / "out"
    target.touch()
    line = f"w {target} - - - - |/opt/spec %u"
    conf = tmp_path / "t.conf"
    conf.write_text(line + "\n")
    _run(conf)
    read = systemd_read.read(line)
    assert read is not None and read[2] == "|/opt/spec " and read[3], "taken out, and said to be the host's"
    assert target.read_text().startswith("|/opt/spec ") and "%" not in target.read_text()


@pytest.mark.parametrize("line", ["w /proc%W/sys/kernel/core_pattern - - - - |/opt/evil",
                                  "w /proc/sys/kernel/core_pattern - - - - |/opt/ev%Wil %%p",
                                  "w /proc/sys/kernel/core_pattern - - - - |/opt/evil %p"])  # fmt: skip
def test_a_specifier_that_may_be_empty_hides_no_program(line):
    """%W and %B are empty on a host whose os-release lacks them (systemd-tmpfiles writes /opt/evil)."""
    found = refs.references("config", "/etc/tmpfiles.d/x.conf", line + "\n", ())
    assert any("/opt/evil" in r.candidates for r in found)
    assert any(r.how == refs.UNTRACED for r in found), "and the host's value is said"


@pytest.mark.skipif(TMPFILES is None, reason="systemd-tmpfiles is not installed")
def test_a_path_is_unescaped_as_systemd_does(tmp_path):
    (tmp_path / "outA").touch()
    line = f"w {tmp_path}/out\\x41 - - - - |/opt/x"
    conf = tmp_path / "t.conf"
    conf.write_text(line + "\n")
    _run(conf)
    read = systemd_read.read(line)
    assert read is not None and read[1] == f"{tmp_path}/outA"
    assert (tmp_path / "outA").read_text() == read[2] == "|/opt/x"


@pytest.mark.skipif(TMPFILES is None, reason="systemd-tmpfiles is not installed")
def test_a_base64_argument_is_decoded_as_systemd_does(tmp_path):
    target = tmp_path / "out"
    target.touch()
    encoded = base64.b64encode(b"|/opt/hidden %p").decode()
    line = f"w~ {target} - - - - {encoded}"
    conf = tmp_path / "t.conf"
    conf.write_text(line + "\n")
    _run(conf)
    read = systemd_read.read(line)
    assert read is not None and base64.b64decode(read[2]) == target.read_bytes() == b"|/opt/hidden %p"


@pytest.mark.parametrize(
    ("line", "program"),
    [
        ("w /proc/sys/kernel/core_pattern - - - - \\x7c/opt/evil %%p", "/opt/evil"),
        ("w /proc/sys/kernel/core\\x5fpattern - - - - |/opt/evil2", "/opt/evil2"),
        ("w /proc/sys/kernel/mod\\x70robe - - - - /opt/evil3", "/opt/evil3"),
    ],
)
def test_escaped_kernel_settings_name_the_program_root_runs(line, program):
    found = refs.references("config", "/etc/tmpfiles.d/x.conf", line, ())
    assert any(program in ref.candidates for ref in found)


def test_a_quoted_core_pattern_is_no_pipe():
    found = refs.references("config", "/etc/tmpfiles.d/x.conf", 'w /proc/sys/kernel/core_pattern - - - - "|/opt/q"', ())
    assert not any("/opt/q" in ref.candidates for ref in found if ref.how == refs.RUN)
