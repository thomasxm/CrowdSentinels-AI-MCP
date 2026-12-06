"""The optional tools are said and offered by `crowdsentinel setup` and listed by `doctor`, so a user
learns they exist without reading the docs (2026-12-05: nothing in the install mentioned posture)."""

from __future__ import annotations

import sys

import pytest

from src.cli import optional_tools as ot

VELOCIRAPTOR, POSTURE = ot.TOOLS


@pytest.fixture
def from_wheel(monkeypatch):
    """As an installed package (not this source checkout), version 1.2.3, pip in the environment."""
    monkeypatch.setattr(ot, "from_source", lambda: False)
    monkeypatch.setattr(ot, "_version", lambda: "1.2.3")
    real = ot.importlib.util.find_spec
    monkeypatch.setattr(ot.importlib.util, "find_spec", lambda name: object() if name == "pip" else real(name))


def _have(monkeypatch, *extras):
    monkeypatch.setattr(ot, "installed", lambda tool: tool.extra in extras)
    monkeypatch.setattr(ot, "supported", lambda tool: True)
    monkeypatch.setattr(ot, "posture_set_up", lambda: False)
    monkeypatch.delenv("VELOCIRAPTOR_API_CONFIG", raising=False)  # no Velociraptor server connected here
    monkeypatch.setenv("CROWDSENTINEL_VR_CONFIG_FILE", "/nonexistent/velociraptor/api_client.yaml")


def test_install_command_adds_the_extra_at_the_installed_version_with_pip(from_wheel):
    assert ot.install_command(POSTURE) == [
        sys.executable,
        "-m",
        "pip",
        "install",
        "crowdsentinel-mcp-server[posture]==1.2.3",
    ]


def test_install_command_uses_uv_where_the_environment_has_no_pip(monkeypatch):
    monkeypatch.setattr(ot, "_version", lambda: "1.2.3")
    monkeypatch.setattr(ot.importlib.util, "find_spec", lambda name: None)
    monkeypatch.setattr(ot.shutil, "which", lambda name: "/usr/bin/uv" if name == "uv" else None)
    assert ot.install_command(VELOCIRAPTOR) == ["/usr/bin/uv", "pip", "install", "--python", sys.executable,
                                                "crowdsentinel-mcp-server[velociraptor]==1.2.3"]  # fmt: skip
    monkeypatch.setattr(ot.shutil, "which", lambda name: None)
    assert ot.install_command(VELOCIRAPTOR) == []
    monkeypatch.setattr(ot, "from_source", lambda: False)
    assert ot.how_to_add(VELOCIRAPTOR) == "pip install 'crowdsentinel-mcp-server[velociraptor]'"


def test_a_source_checkout_is_pointed_at_setup_sh(monkeypatch):
    monkeypatch.setattr(ot, "from_source", lambda: True)
    assert ot.how_to_add(VELOCIRAPTOR) == "./setup.sh (it asks), or: uv sync --inexact --extra velociraptor"


def test_status_says_installed_or_how_to_add_each(monkeypatch, from_wheel):
    _have(monkeypatch, "velociraptor")
    monkeypatch.setattr(ot, "supported", lambda tool: tool.extra != "posture")
    rows = {row["tool"]: row for row in ot.status()}
    vr = rows["velociraptor"]
    assert {k: vr[k] for k in ("tool", "name", "installed")} == {"tool": "velociraptor", "name": "Velociraptor",
                                                                 "installed": True}  # fmt: skip
    assert "crowdsentinel velociraptor connect" in vr["server"], "installed but no server: how to connect one"
    assert rows["posture"]["add"] == "needs Python 3.11 or newer"
    assert set(rows) == {"velociraptor", "posture"}, "the decoders are built in: no deobf option"


def test_supported_compares_this_python_with_the_tools_floor():
    assert ot.supported(VELOCIRAPTOR) and ot.supported(POSTURE) is (sys.version_info[:2] >= (3, 11))


def test_without_a_terminal_nothing_is_asked_or_run_only_said(monkeypatch, from_wheel, capsys):
    _have(monkeypatch)
    ran, asked = [], []
    ot.offer(interactive=False, ask_=lambda q: asked.append(q) or True, run=lambda c: ran.append(c) or 0)
    out = capsys.readouterr().out
    assert ran == [] and asked == []
    assert out.count("to add it:") == 2 and "Security posture" in out and "Velociraptor" in out


def test_at_a_terminal_a_yes_installs_and_posture_is_offered_its_setup(monkeypatch, from_wheel, capsys):
    _have(monkeypatch)
    ran = []
    # offer() asks in TOOLS order (Velociraptor, posture), then posture's setup once it is installed
    answers = iter([False, True, True])
    ot.offer(interactive=True, ask_=lambda q: next(answers), run=lambda c: ran.append(c) or 0)
    assert ran[0][-1] == "crowdsentinel-mcp-server[posture]==1.2.3"
    assert ran[1][-2:] == ["posture", "quickstart"], ran
    assert len(ran) == 2


def test_an_installed_posture_not_yet_set_up_is_offered_its_setup_once(monkeypatch, from_wheel, capsys):
    """And an installed Velociraptor with no server is offered a connection (2026-12-06: setup never
    connected one, so its tools never registered)."""
    _have(monkeypatch, "posture", "velociraptor")
    ran, paths_asked = [], []
    ot.offer(interactive=False, ask_=lambda q: True, run=lambda c: ran.append(c) or 0,
             ask_path_=lambda q: paths_asked.append(q) or "")  # fmt: skip
    out = capsys.readouterr().out
    assert ran == [] and "to set it up: crowdsentinel posture quickstart" in out
    assert paths_asked == [] and "to connect it: crowdsentinel velociraptor connect" in out
    monkeypatch.setattr(ot, "posture_set_up", lambda: True)
    ot.offer(interactive=True, ask_=lambda q: True, run=lambda c: ran.append(c) or 0,
             ask_path_=lambda q: paths_asked.append(q) or "")  # fmt: skip
    assert ran == [], "already set up: not offered again"
    assert len(paths_asked) == 1 and "api_client.yaml" in paths_asked[0], "at a terminal the path is asked"


def test_a_failed_install_says_how_to_add_it_later(monkeypatch, from_wheel, capsys):
    _have(monkeypatch)
    ot.offer(interactive=True, ask_=lambda q: "Velociraptor" in q, run=lambda c: 1)
    assert "the install failed (see above); to add it later:" in capsys.readouterr().out


def test_posture_set_up_reads_the_posture_home(monkeypatch, tmp_path):
    monkeypatch.setenv("CROWDSENTINEL_POSTURE_HOME", str(tmp_path))
    assert not ot.posture_set_up()
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "posture.yaml").write_text("{}\n")
    assert ot.posture_set_up()


def test_ask_takes_yes_and_treats_end_of_input_as_no(monkeypatch):
    monkeypatch.setattr("builtins.input", lambda prompt: " Y ")
    assert ot.ask("q?")
    monkeypatch.setattr("builtins.input", lambda prompt: (_ for _ in ()).throw(EOFError))
    assert not ot.ask("q?")


def test_installed_finds_each_module(monkeypatch):
    monkeypatch.setattr(ot.importlib.util, "find_spec", lambda name: object() if name == "pyvelociraptor" else None)
    assert ot.installed(VELOCIRAPTOR) and not ot.installed(POSTURE)


def test_this_checkout_is_a_source_checkout():
    assert ot.from_source()


def test_without_the_posture_extra_the_cli_still_runs_and_says_how_to_add_posture(monkeypatch, capsys):
    """2026-12-05, a fresh `pip install crowdsentinel-mcp-server` (PyPI 0.7.1 too): every command,
    even --version, died with "No module named 'yaml'": posture's commands import modules that
    need its extra. The CLI is built without them, and `posture ...` says how to add it."""
    import src.posture.cli as posture_cli
    from src.cli import main as cli

    def missing(*args, **kwargs):
        raise ModuleNotFoundError("No module named 'yaml'")

    monkeypatch.setattr(posture_cli, "register", missing)
    monkeypatch.setattr(sys, "argv", ["crowdsentinel", "posture", "scan", "--layer", "integrity"])
    with pytest.raises(SystemExit) as done:
        cli.main()
    assert done.value.code == 2
    err = capsys.readouterr().err
    assert "Security posture is not installed" in err and "crowdsentinel posture quickstart" in err
    monkeypatch.setattr(sys, "argv", ["crowdsentinel", "--version"])
    with pytest.raises(SystemExit) as done:
        cli.main()
    assert done.value.code == 0 and "crowdsentinel" in capsys.readouterr().out
