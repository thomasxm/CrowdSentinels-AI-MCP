"""The first-run quickstart (src/posture/quickstart.py): the answers it collects render to a
scope.yaml and a setup.answers.yaml that the real parsers accept, and the ISO dates survive a YAML
round-trip as strings (not datetimes)."""

from __future__ import annotations

import yaml

from src.posture import quickstart
from src.posture.config.loader import parse_scope
from src.posture.setup.answers import load_answers


def _scripted(answers: dict[str, str], confirms: dict[str, bool]):
    def ask(question: str, default: str) -> str:
        return answers.get(question, default)

    def confirm(question: str, default: bool) -> bool:
        return confirms.get(question, default)

    def say(_heading: str) -> None:
        pass

    return ask, confirm, say


def test_prompt_collects_lists_and_flags():
    ask, confirm, say = _scripted(
        {
            "Install mode (system/user)": "system",
            "Local users allowed to drive posture": "secops, deployer",
            "Authorised by (name/role or change ticket)": "CHG-1, Platform Eng",
            "Validity window in days": "45",
            "Included CIDR(s)": "198.51.100.0/24 203.0.113.0/24",
            "Excluded host(s), optional": "jump01",
            "Source (host_ca/file)": "host_ca",
            "Path to the host CA public key": "/etc/x/host_ca.pub",
        },
        {
            "Allow active network scanning/discovery of these CIDRs?": True,
            "Wire the AI-driven flow (Claude Code MCP)?": False,
        },
    )
    a = quickstart.prompt_answers(ask, confirm, say)
    assert a.mode == "system"
    assert a.operators == ("secops", "deployer")  # comma- or space-separated both split
    assert a.include_cidrs == ("198.51.100.0/24", "203.0.113.0/24")
    assert a.exclude_hosts == ("jump01",)
    assert a.valid_days == 45
    assert a.network_scanning is True
    assert a.mcp_clients == ("none",)  # declined the AI flow


def test_rendered_files_are_accepted_by_the_real_parsers(tmp_path):
    a = quickstart.QuickstartAnswers(
        mode="user",
        authorised_by="CHG-2",
        include_cidrs=("192.0.2.0/24",),
        inventory_sources=("/etc/posture/inventory/",),
        known_hosts_source="file",
        known_hosts_path="/etc/posture/known_hosts",
    )
    scope_path, answers_path = quickstart.write_files(a, tmp_path)

    # the setup answers parse through the real loader
    loaded = load_answers(answers_path, answers_path.read_bytes())
    assert loaded.install.mode == "user"
    assert loaded.posture.ssh.known_hosts.source == "file"
    assert loaded.posture.scope_file == str(scope_path)  # points at the scope it wrote, by abs path
    assert loaded.posture.inventory_sources == ("/etc/posture/inventory/",)

    # the scope parses through the REAL loader (strict pydantic model), not just yaml.safe_load
    parsed = parse_scope(scope_path.read_bytes(), scope_path)
    assert [str(c) for c in parsed.include.cidrs] == ["192.0.2.0/24"]

    # the dates are emitted as STRINGS not YAML datetimes, and the window is ordered
    scope = yaml.safe_load(scope_path.read_text())
    assert scope["version"] == 1
    assert isinstance(scope["valid_from"], str) and isinstance(scope["valid_until"], str)
    assert scope["valid_until"] > scope["valid_from"]


def test_quickstart_setup_namespace_has_everything_cmd_setup_reads():
    # the apply path hands a built namespace to _cmd_setup; if _cmd_setup grows a new attr read and
    # this namespace lacks it, apply would AttributeError. Lock the attribute set here.
    from pathlib import Path

    from src.posture import cli

    ns = cli._quickstart_setup_args(Path("/tmp/setup.answers.yaml"), "summary")
    for attr in (
        "answers",
        "bundle",
        "bundle_pubkey",
        "mode",
        "check",
        "diff",
        "json",
        "output",
        "purge",
        "uninstall",
        "yes",
        "lock_request",
        "steps",
        "skip_steps",
    ):
        assert hasattr(ns, attr), attr
    assert ns.output == "summary" and ns.answers == Path("/tmp/setup.answers.yaml")


def test_host_ca_vs_file_pick_the_right_key():
    ca = quickstart.answers_doc(quickstart.QuickstartAnswers(known_hosts_source="host_ca", known_hosts_path="/k.pub"))
    kf = quickstart.answers_doc(quickstart.QuickstartAnswers(known_hosts_source="file", known_hosts_path="/kh"))
    assert ca["posture"]["ssh"]["known_hosts"] == {"source": "host_ca", "host_ca_pubkey_file": "/k.pub"}
    assert kf["posture"]["ssh"]["known_hosts"] == {"source": "file", "file": "/kh"}
