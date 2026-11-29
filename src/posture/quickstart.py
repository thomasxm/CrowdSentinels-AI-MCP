"""First-run quickstart: ask a few questions, then write the two source-of-truth files a controller
needs — ``scope.yaml`` (what may be scanned) and ``setup.answers.yaml`` (how the controller is set
up). The CLI command wires the answers to the existing ``scope import`` and ``setup`` paths; nothing
here talks to a host or reads a secret. The rendering is pure so it can be tested without a terminal.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

_UTC = dt.timezone.utc


@dataclass
class QuickstartAnswers:
    """Everything the two files need, with safe defaults. Lists are already split."""

    mode: str = "user"
    operators: tuple[str, ...] = ()
    authorised_by: str = ""
    valid_days: int = 30
    include_cidrs: tuple[str, ...] = ()
    include_suffixes: tuple[str, ...] = ()
    include_ad_ous: tuple[str, ...] = ()
    exclude_cidrs: tuple[str, ...] = ()
    exclude_hosts: tuple[str, ...] = ()
    network_scanning: bool = False
    inventory_sources: tuple[str, ...] = ()
    known_hosts_source: str = "host_ca"  # or "file"
    known_hosts_path: str = ""
    remediation_enabled: bool = True
    feeds: str = "daily"
    mcp_clients: tuple[str, ...] = ("claude-code",)
    scope_file: str = "scope.yaml"  # the path written into answers' posture.scope_file


def _iso_midnight(offset_days: int = 0) -> str:
    day = dt.datetime.now(_UTC).replace(hour=0, minute=0, second=0, microsecond=0) + dt.timedelta(days=offset_days)
    return day.strftime("%Y-%m-%dT%H:%M:%S+00:00")


def scope_doc(a: QuickstartAnswers) -> dict[str, Any]:
    """The scope.yaml mapping (rules of engagement)."""
    return {
        "version": 1,
        "authorised_by": a.authorised_by,
        "valid_from": _iso_midnight(0),
        "valid_until": _iso_midnight(a.valid_days),
        "include": {
            "cidrs": list(a.include_cidrs),
            "fqdn_suffixes": list(a.include_suffixes),
            "ad_ous": list(a.include_ad_ous),
        },
        "exclude": {
            "cidrs": list(a.exclude_cidrs),
            "fqdn_suffixes": [],
            "hosts": list(a.exclude_hosts),
            "asset_classes": [],
        },
        "network_scanning": {"allowed": a.network_scanning},
    }


def answers_doc(a: QuickstartAnswers) -> dict[str, Any]:
    """The setup.answers.yaml mapping (controller state). Names where keys live; never a secret."""
    known_hosts: dict[str, Any] = {"source": a.known_hosts_source}
    known_hosts["host_ca_pubkey_file" if a.known_hosts_source == "host_ca" else "file"] = a.known_hosts_path
    install: dict[str, Any] = {"mode": a.mode}
    if a.operators:
        install["operators"] = list(a.operators)
    return {
        "setup_version": 1,
        "install": install,
        "posture": {
            "scope_file": a.scope_file,
            "inventory_sources": list(a.inventory_sources),
            "ssh": {"known_hosts": known_hosts},
            "remediation_enabled": a.remediation_enabled,
            "schedule": {"feeds": a.feeds},
            "mcp_clients": list(a.mcp_clients),
        },
    }


def render(doc: dict[str, Any]) -> str:
    """YAML text for a doc. PyYAML quotes the ISO timestamps, so they load back as strings."""
    return yaml.safe_dump(doc, sort_keys=False, default_flow_style=False)


def write_files(a: QuickstartAnswers, out_dir: Path) -> tuple[Path, Path]:
    """Write scope.yaml and setup.answers.yaml into out_dir; return their paths. The answers file
    points at the scope file by absolute path so setup finds it wherever it runs."""
    out_dir.mkdir(parents=True, exist_ok=True)
    scope_path = (out_dir / "scope.yaml").resolve()
    answers_path = (out_dir / "setup.answers.yaml").resolve()
    a = QuickstartAnswers(**{**a.__dict__, "scope_file": str(scope_path)})
    scope_path.write_text("# Rules of engagement. Written by `posture quickstart`; edit and re-import freely.\n"
                          + render(scope_doc(a)))  # fmt: skip
    answers_path.write_text("# Controller state. Written by `posture quickstart`; safe to re-run. No secret is read here.\n"
                            + render(answers_doc(a)))  # fmt: skip
    return scope_path, answers_path


# --- interactive front end (terminal only) ----------------------------------


def _split(raw: str) -> tuple[str, ...]:
    return tuple(tok for tok in raw.replace(",", " ").split() if tok)


def _is_yes(raw: str, default: bool) -> bool:
    raw = raw.strip().lower()
    return default if not raw else raw[0] == "y"


def prompt_answers(
    ask: Callable[[str, str], str], confirm: Callable[[str, bool], bool], say: Callable[[str], None]
) -> QuickstartAnswers:
    """Collect answers through ``ask(question, default) -> str`` and ``confirm(question, default) -> bool``.
    Pure of I/O itself, so a test drives it with scripted callables."""
    a = QuickstartAnswers()
    say("Controller")
    a.mode = ask("Install mode (system/user)", "user")
    if a.mode == "system":
        a.operators = _split(ask("Local users allowed to drive posture", ""))
    say("Scope — what you are authorised to scan")
    a.authorised_by = ask("Authorised by (name/role or change ticket)", "CHANGE-ME")
    raw_days = (ask("Validity window in days", "30") or "30").strip()
    if raw_days.isdigit() and int(raw_days) > 0:
        a.valid_days = int(raw_days)
    else:
        say(f"'{raw_days}' is not a whole number of days; using {a.valid_days}")
    a.include_cidrs = _split(ask("Included CIDR(s)", "192.0.2.0/24"))
    a.include_suffixes = _split(ask("Included DNS suffix(es), optional", ""))
    a.include_ad_ous = _split(ask("Included AD OU(s), optional", ""))
    a.exclude_cidrs = _split(ask("Excluded CIDR(s), optional", ""))
    a.exclude_hosts = _split(ask("Excluded host(s), optional", ""))
    a.network_scanning = confirm("Allow active network scanning/discovery of these CIDRs?", False)
    say("Inventory — which hosts (resolved through the scope; a dynamic inventory fills a whole CIDR)")
    a.inventory_sources = _split(ask("Inventory path(s): Ansible file or directory", "inventory/"))
    say("Host-key trust — trust a host CA that signs every host key, or a known_hosts file")
    a.known_hosts_source = ask("Source (host_ca/file)", "host_ca")
    where = "host CA public key" if a.known_hosts_source == "host_ca" else "known_hosts file"
    a.known_hosts_path = ask(f"Path to the {where}", "")
    say("Behaviour")
    a.remediation_enabled = confirm('Enable remediation (signed, approved fixes)? "no" = report-only', True)
    a.feeds = ask("Refresh vulnerability feeds automatically (daily/weekly/off)", "daily")
    a.mcp_clients = ("claude-code",) if confirm("Wire the AI-driven flow (Claude Code MCP)?", True) else ("none",)
    return a
